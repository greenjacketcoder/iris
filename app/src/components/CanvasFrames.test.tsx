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
    disconnect() {}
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
  return { frames, draw, lineTo, moveTo, flush, show, layout: (n: number) => { size = n; resize(); } };
}

it("cancels a pending graph frame and paints the latest state on return", () => {
  const ui = fixture(100);
  const quiet = () => [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const [data, setData] = createSignal<Sample[]>(quiet());
  const dispose = render(() => <><BandwidthGraph data={data} /><Sparkline data={data} /></>, document.createElement("div"));
  try {
    ui.show(false);
    expect(ui.frames.size).toBe(0);
    ui.draw.mockClear();
    setData([{ sent: 1, recv: 2 }, { sent: 3, recv: 4 }]);
    window.dispatchEvent(new Event("resize"));
    expect(ui.frames.size).toBe(0);
    expect(ui.draw).not.toHaveBeenCalled();
    ui.layout(200);
    ui.show(true);
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(2);
    expect(ui.draw).toHaveBeenLastCalledWith(0, 0, 200, 200);

    // a quiet minute paints once, not every second, and the next packet shows
    setData(quiet());
    ui.draw.mockClear();
    for (let i = 0; i < 60; i++) setData(quiet());
    expect(ui.draw).not.toHaveBeenCalled();
    setData([{ sent: 0, recv: 0 }, { sent: 1, recv: 0 }]);
    expect(ui.draw).toHaveBeenCalledTimes(2);
  } finally {
    dispose();
  }
  // nothing keeps drawing once the graph has gone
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
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(1);
  } finally {
    dispose();
  }
});

it("repaints quiet canvases on theme, scale, bitmap reset, visibility and context recovery", async () => {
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
  try {
    ui.flush();
    // a past day gets no new samples, so the theme has to repaint it by itself
    theme.theme = oldTheme === "light" ? "dark" : "light";
    await Promise.resolve();
    repaint(() => {});
    vi.stubGlobal("devicePixelRatio", 1.001); // same integer backing dimensions
    repaint(tick);
    for (const canvas of canvases) canvas.width = 20;
    repaint(tick);
    repaint(() => window.dispatchEvent(new Event("resize")));
    repaint(() => canvases.forEach((canvas) => canvas.dispatchEvent(new Event("contextrestored"))));
    ui.show(false);
    repaint(() => ui.show(true));
  } finally {
    dispose();
    if (oldTheme === undefined) delete theme.theme;
    else theme.theme = oldTheme;
  }
});

it("picks points by keyboard and click, and repaints a quiet graph when the cursor moves", () => {
  const ui = fixture(100);
  const pick = vi.fn();
  const data = () => [{ sent: 0, recv: 0 }, { sent: 0, recv: 0 }, { sent: 0, recv: 0 }];
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(() => <BandwidthGraph data={data} onPick={pick} describe={(i) => `point ${i}`} />, host);
  const scope = host.querySelector<HTMLElement>(".scope")!;
  const press = (key: string) => scope.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
  try {
    scope.focus();
    expect(document.activeElement).toBe(scope);
    ui.flush();
    ui.draw.mockClear();
    press("ArrowLeft");
    ui.flush();
    expect(ui.draw).toHaveBeenCalledTimes(1);
    expect(scope.getAttribute("aria-valuetext")).toBe("point 1");
    press("Enter");
    expect(pick).toHaveBeenLastCalledWith(1);
    press("Home");
    press("ArrowLeft");
    press(" ");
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
  const [data, setData] = createSignal<Sample[]>(times.map(() => ({ sent: 0, recv: 4 })));
  const dispose = render(() => <BandwidthGraph data={data} timeAt={(i) => times[i]} />, document.createElement("div"));
  const startsAt = (x: number) => ui.moveTo.mock.calls.filter(([cx]) => Math.abs(cx - x) < 0.01).length;
  try {
    ui.flush();
    // the fill runs along the base across the gap, and both lines start again after it
    expect(ui.lineTo).toHaveBeenCalledWith(75, 100);
    expect(startsAt(75)).toBe(2);
    expect(startsAt(5)).toBe(0);

    // a quiet graph is flat, so it is only redrawn while a gap is on it
    const paints = (next: number[]) => {
      ui.draw.mockClear();
      times = next;
      setData(next.map(() => ({ sent: 0, recv: 0 })));
      return ui.draw.mock.calls.length;
    };
    paints([0, 30_000, 34_000]);
    expect(paints([0, 30_000, 34_000, 38_000])).toBe(1);
    expect(paints([30_000, 34_000, 38_000, 42_000])).toBe(1);
  } finally {
    dispose();
  }
});
