// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { BandwidthGraph, type Sample } from "./BandwidthGraph";
import { Sparkline } from "./Sparkline";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function fixture(size: number) {
  let hidden = false;
  let next = 0;
  let resize: () => void = () => {};
  const frames = new Map<number, FrameRequestCallback>();
  const draw = vi.fn();
  const lineTo = vi.fn();
  const moveTo = vi.fn();
  const disconnect = vi.fn();
  const gradient = { addColorStop() {} };
  const context = new Proxy({ clearRect: draw, lineTo, moveTo, createLinearGradient: () => gradient }, {
    get: (target, key) => Reflect.get(target, key) ?? (() => {}),
  });
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(context as unknown as CanvasRenderingContext2D);
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockImplementation(() => size);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockImplementation(() => size);
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  vi.stubGlobal("requestAnimationFrame", (fn: FrameRequestCallback) => {
    frames.set(next, fn);
    return next++;
  });
  vi.stubGlobal("cancelAnimationFrame", (id: number) => frames.delete(id));
  vi.stubGlobal("ResizeObserver", class {
    constructor(fn: () => void) { resize = fn; }
    observe() {}
    disconnect = disconnect;
  });
  const flush = () => {
    const queue = [...frames.values()];
    frames.clear();
    queue.forEach((f) => f(0));
  };
  const show = (visible: boolean) => {
    hidden = !visible;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  return { frames, draw, lineTo, moveTo, flush, show, disconnect, layout: (n: number) => { size = n; resize(); } };
}

it("cancels a pending graph frame and paints the latest state on return", () => {
  const ui = fixture(100);
  const [data, setData] = createSignal<Sample[]>([]);
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  try {
    expect(ui.frames.size).toBe(1);
    expect(ui.draw).toHaveBeenCalledTimes(1); // titlebar paints synchronously
    ui.show(false);
    setData([{ sent: 1, recv: 2 }, { sent: 3, recv: 4 }]);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(0);
    expect(ui.draw).toHaveBeenCalledTimes(1);
    ui.layout(200);
    ui.show(true);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(2);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(3);
    expect(ui.draw).toHaveBeenLastCalledWith(0, 0, 200, 200);
    setData([]);
    expect(ui.draw).toHaveBeenCalledTimes(5); // both charts paint with the data
    expect(ui.frames.size).toBe(0);
  } finally {
    dispose();
  }
  expect(ui.frames.size).toBe(0);
  ui.show(true);
  expect(ui.frames.size).toBe(0);
});

it("waits for a collapsed sparkline to be sized without polling frames", () => {
  const ui = fixture(0);
  const dispose = render(() => <Sparkline />, document.createElement("div"));
  try {
    ui.layout(0);
    expect(ui.frames.size).toBe(0);
    ui.layout(80);
    expect(ui.frames.size).toBe(1);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(1);
    expect(ui.disconnect).toHaveBeenCalledTimes(1);
  } finally {
    dispose();
  }
});

it("releases a pending size observer and never wakes an unmounted panel", () => {
  const ui = fixture(0);
  ui.show(false);
  const dispose = render(() => <Sparkline />, document.createElement("div"));
  expect(ui.frames.size).toBe(0);
  ui.show(true);
  ui.flush();
  expect(ui.frames.size).toBe(0);
  dispose();
  expect(ui.disconnect).toHaveBeenCalledTimes(1);
  ui.layout(80); // a late observer callback
  expect(ui.frames.size).toBe(0);
});

it("retains a resize retry without ResizeObserver and suspends it while hidden", () => {
  const ui = fixture(0);
  vi.stubGlobal("ResizeObserver", undefined);
  const dispose = render(() => <Sparkline />, document.createElement("div"));
  try {
    expect(ui.frames.size).toBe(1);
    ui.show(false);
    expect(ui.frames.size).toBe(0);
    ui.layout(80);
    ui.show(true);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(1);
    expect(ui.frames.size).toBe(0);
  } finally {
    dispose();
  }
});

it("reuses only identical quiet plots, never a spike or the no-signal marker", () => {
  const ui = fixture(100);
  const silence = (n = 300): Sample[] => Array.from({ length: n }, () => ({ sent: 0, recv: 0 }));
  const [data, setData] = createSignal(silence());
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  const tick = (samples: Sample[], paints: number) => {
    ui.draw.mockClear();
    setData(samples);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(paints);
  };
  try {
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
    tick(silence(), 0);
    for (const index of [0, 153, 299]) {
      const samples = silence();
      samples[index] = index ? { sent: 1, recv: 0 } : { sent: 0, recv: 1 };
      tick(samples, 2);
      tick(silence(), 2);
      tick(silence(), 0);
    }
    tick(silence(299), 2);
    tick(silence(1), 2);
    tick(silence(1), 2);
    tick(silence(), 2);
  } finally {
    dispose();
  }
});

it("paints a growing silent window once per chart and redraws when a packet arrives", () => {
  const ui = fixture(100);
  const silence = { sent: 0, recv: 0 };
  const [data, setData] = createSignal<Sample[]>([silence]);
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  try {
    ui.flush(); // the single-sample no-signal marker
    ui.draw.mockClear();
    for (let n = 2; n <= 300; n++) {
      setData(Array<Sample>(n).fill(silence));
      ui.flush();
    }
    expect(ui.draw).toHaveBeenCalledTimes(2);
    setData([...data().slice(1), { sent: 1, recv: 0 }]);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(4);
  } finally {
    dispose();
  }
});

it("repaints quiet canvases on theme, scale, bitmap reset, visibility and context recovery", () => {
  const ui = fixture(100);
  const quiet = [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const [data, setData] = createSignal(quiet);
  const host = document.createElement("div");
  const theme = document.documentElement.dataset;
  const oldTheme = theme.theme;
  vi.stubGlobal("devicePixelRatio", 1);
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  const canvases = host.querySelectorAll("canvas");
  const repaint = (action: () => void) => {
    ui.draw.mockClear();
    action();
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
  };
  const tick = () => setData([...quiet]);
  const restore = () => canvases.forEach((canvas) => canvas.dispatchEvent(new Event("contextrestored")));
  try {
    ui.flush();
    theme.theme = oldTheme === "light" ? "dark" : "light";
    repaint(tick);
    vi.stubGlobal("devicePixelRatio", 1.001); // same integer backing dimensions
    repaint(tick);
    for (const canvas of canvases) canvas.width = 20;
    repaint(tick);
    repaint(() => window.dispatchEvent(new Event("resize")));
    repaint(restore);
    ui.show(false);
    restore();
    tick();
    expect(ui.frames.size).toBe(0);
    repaint(() => ui.show(true));
  } finally {
    dispose();
    if (oldTheme === undefined) delete theme.theme;
    else theme.theme = oldTheme;
  }
  restore();
  expect(ui.frames.size).toBe(0);
});

it("recolors static samples on a resolved theme change without waking hidden canvases", async () => {
  const ui = fixture(100);
  const theme = document.documentElement.dataset;
  const previous = theme.theme;
  theme.theme = "dark";
  const samples = [{ sent: 1, recv: 0 }, { sent: 0, recv: 2 }];
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={() => samples} /><Sparkline data={() => samples} /></>, host);
  try {
    ui.flush();
    ui.draw.mockClear();
    theme.theme = "light";
    await Promise.resolve();
    expect(ui.frames.size).toBe(2);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(2);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);

    theme.theme = "dark";
    theme.theme = "light";
    await Promise.resolve();
    expect(ui.frames.size).toBe(0);
    ui.show(false);
    theme.theme = "dark";
    await Promise.resolve();
    expect(ui.frames.size).toBe(0);
    ui.show(true);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(4);
  } finally {
    dispose();
    if (previous === undefined) delete theme.theme;
    else theme.theme = previous;
  }
  await Promise.resolve();
  expect(ui.frames.size).toBe(0);
});

it("reads one style declaration for a graph paint, including the idle marker", () => {
  const ui = fixture(100);
  const style = vi.spyOn(window, "getComputedStyle");
  const [data, setData] = createSignal<Sample[]>([]);
  const dispose = render(() => <BandwidthGraph data={data} />, document.createElement("div"));
  try {
    ui.flush();
    expect(style).toHaveBeenCalledTimes(1);
    setData([{ sent: 1, recv: 2 }, { sent: 3, recv: 4 }]);
    ui.flush();
    expect(style).toHaveBeenCalledTimes(2);
  } finally {
    dispose();
  }
});

it("reuses unchanged bitmaps during a vertical drag but honors concurrent invalidations", () => {
  const ui = fixture(100);
  vi.stubGlobal("innerWidth", 1024);
  vi.stubGlobal("innerHeight", 720);
  vi.stubGlobal("devicePixelRatio", 1);
  const [data, setData] = createSignal([{ sent: 1, recv: 3 }, { sent: 2, recv: 5 }]);
  const host = document.createElement("div");
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, host);
  const canvases = host.querySelectorAll("canvas");
  const resize = () => {
    vi.stubGlobal("innerHeight", window.innerHeight + 1);
    window.dispatchEvent(new Event("resize"));
  };
  const drag = (paints: number, invalidate?: () => void) => {
    ui.draw.mockClear();
    resize();
    invalidate?.();
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(paints);
  };
  try {
    ui.flush();
    drag(2);
    drag(0);
    drag(0);
    drag(2, () => { for (const canvas of canvases) canvas.dispatchEvent(new Event("contextrestored")); });
    drag(0);
    drag(2, () => { for (const canvas of canvases) canvas.width = 20; });
    drag(2, () => vi.stubGlobal("devicePixelRatio", 1.001));
    drag(2, () => vi.stubGlobal("innerWidth", 1025));
    drag(2, () => ui.layout(85));
    drag(0);
    drag(2, () => setData([{ sent: 4, recv: 0 }, { sent: 7, recv: 5 }]));
    ui.draw.mockClear();
    setData([{ sent: 5, recv: 8 }, { sent: 8, recv: 7 }]);
    resize();
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
    ui.show(false);
    drag(0);
    ui.show(true);
    drag(2);
    drag(2);
    drag(0);
  } finally {
    dispose();
  }
});

it("picks points by keyboard and click, and repaints a quiet graph when the cursor moves", () => {
  const ui = fixture(100);
  const pick = vi.fn();
  const data = () => [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(() => <BandwidthGraph data={data} onPick={pick} describe={(i) => `point ${i}`} />, host);
  try {
    const scope = host.querySelector<HTMLElement>(".scope")!;
    expect(scope.getAttribute("role")).toBe("slider");
    expect(scope.tabIndex).toBe(0);
    expect(scope.getAttribute("aria-valuetext")).toBe("point 2");
    ui.flush();
    const painted = ui.draw.mock.calls.length;
    ui.flush();
    scope.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
    ui.flush();
    expect(ui.draw.mock.calls.length).toBe(painted + 1);
    expect(scope.getAttribute("aria-valuetext")).toBe("point 1");
    scope.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    expect(pick).toHaveBeenLastCalledWith(1);
    scope.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
    scope.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
    scope.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true }));
    expect(pick).toHaveBeenLastCalledWith(0);
    const click = new MouseEvent("click", { bubbles: true });
    Object.defineProperty(click, "offsetX", { value: 80 });
    scope.dispatchEvent(click);
    expect(pick).toHaveBeenLastCalledWith(2);
  } finally {
    dispose();
    host.remove();
  }
});

it("places live points by when they were taken, for drawing and for picking", () => {
  const ui = fixture(100);
  const pick = vi.fn();
  const data = () => [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const times = [1_000, 9_000, 11_000];
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(() => <BandwidthGraph data={data} timeAt={(i) => times[i]} onPick={pick} />, host);
  try {
    ui.flush();
    expect(ui.lineTo).toHaveBeenCalledWith(80, 99);
    const click = (offsetX: number) => {
      const event = new MouseEvent("click", { bubbles: true });
      Object.defineProperty(event, "offsetX", { value: offsetX });
      host.querySelector(".scope")!.dispatchEvent(event);
    };
    click(55);
    expect(pick).toHaveBeenLastCalledWith(1);
    click(95);
    expect(pick).toHaveBeenLastCalledWith(2);
    click(30);
    expect(pick).toHaveBeenLastCalledWith(0);
  } finally {
    dispose();
    host.remove();
  }
});

it("breaks the lines where the window was hidden, and closes up once that has scrolled away", () => {
  const ui = fixture(100);
  // a sample every four seconds is a slow tab, not a gap
  let times = [0, 4_000, 8_000, 60_000, 64_000, 80_000];
  const [data, setData] = createSignal<Sample[]>(times.map((_, i) => ({ sent: 0, recv: i < 3 ? 8 : 4 })));
  const dispose = render(() => <BandwidthGraph data={data} timeAt={(i) => times[i]} />, document.createElement("div"));
  const at = (calls: unknown[][], x: number) => calls.filter(([cx]) => Math.abs((cx as number) - x) < 0.01).map(([, y]) => y);
  const heights = (recv: number) => 100 - (recv / 8) * 96 - 1;
  try {
    ui.flush();
    // the fill drops to the base and runs along it across the gap
    expect(at(ui.lineTo.mock.calls, 10)).toContain(100);
    expect(at(ui.lineTo.mock.calls, 75)).toEqual([100, heights(4)]);
    // both lines start again after it
    expect(at(ui.moveTo.mock.calls, 75)).toEqual([heights(4), heights(0)]);
    expect(at(ui.moveTo.mock.calls, 5)).toEqual([]);

    // a quiet graph is flat, so it is only redrawn while a gap is on it
    const quiet = () => times.map(() => ({ sent: 0, recv: 0 }));
    const paints = (next: number[]) => {
      ui.draw.mockClear();
      times = next;
      setData(quiet());
      return ui.draw.mock.calls.length;
    };
    expect(paints([0, 30_000, 34_000])).toBe(1);
    expect(paints([0, 30_000, 34_000, 38_000])).toBe(1);
    expect(paints([30_000, 34_000, 38_000, 42_000])).toBe(1);
    expect(paints([34_000, 38_000, 42_000, 46_000])).toBe(0);
  } finally {
    dispose();
  }
});
