// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine, initEngine, type AdapterSample, type AppSample } from "../lib/engine";
import * as format from "../lib/format";
import { Graph } from "./Graph";
import { closeDrill, drill } from "../lib/drill";

const mock = vi.hoisted(() => ({
  tick: undefined as undefined | ((event: { payload: unknown }) => void),
  slow: Promise.withResolvers<string>(),
  icons: [] as string[],
  history: vi.fn(),
}));

let series: () => unknown;
let pick: (index: number) => void;
let timeAt: (index: number) => number | undefined;
vi.mock("../components/BandwidthGraph", () => ({
  BandwidthGraph(props: { data: () => unknown; onPick: (index: number) => void; timeAt?: (index: number) => number | undefined }) {
    series = props.data;
    pick = props.onPick;
    timeAt = (index) => props.timeAt?.(index);
    return null;
  },
}));
vi.mock("../lib/host", () => ({
  listen(name: string, handler: typeof mock.tick) {
    if (name === "engine-tick") mock.tick = handler;
  },
  invoke(name: string, args?: { path: string }) {
    if (name === "get_graph_usage") return mock.history(args);
    if (name === "engine_status") return Promise.resolve({ online: false, version: null, mismatch: false });
    if (name === "app_icon" && args) {
      mock.icons.push(args.path);
      return args.path === "/slow" ? mock.slow.promise : Promise.resolve("data:,fast");
    }
    return Promise.resolve(undefined);
  },
}));

it("keeps live Graph slots while updating ranks, adapter labels, rates and icons", async () => {
  initEngine();
  const host = document.createElement("div");
  const dispose = render(Graph, host);
  const app = (path: string, down: number, up: number) => ({ app: path, rate_recv: down, rate_sent: up });
  const wifi = { kind: "wifi", rate_recv: 40, rate_sent: 2 };
  const ethernet = { kind: "ethernet", rate_recv: 10, rate_sent: 0 };
  let at_ms = 0;
  const tick = (apps: ReturnType<typeof app>[], adapters: typeof wifi[]) => {
    at_ms += 1000;
    mock.tick!({ payload: { at_ms, apps, adapters, total_rate_recv: 50, total_rate_sent: 2 } });
  };
  const rows = () => host.querySelectorAll(".top-row");
  const tile = () => host.querySelector(".adapters .tile");
  try {
    tick([app("/slow", 80, 20), app("/fast", 50, 0)], [wifi]);
    const [first, second] = Array.from(rows());
    const device = tile();
    expect(device?.textContent).toContain("Wi-Fi");
    expect(first.querySelector(".name")?.textContent).toBe("slow");
    expect(first.querySelector(".up")?.textContent).toContain("20 B/s");

    tick([app("/slow", 20, 0), app("/fast", 80, 0)], [ethernet]);
    expect(rows()[0]).toBe(first);
    expect(rows()[1]).toBe(second);
    expect(tile()).toBe(device);
    expect(device?.textContent).toContain("Ethernet");
    expect(device?.textContent).toContain("10 B/s");
    expect(first.querySelector(".name")?.textContent).toBe("fast");
    expect(first.querySelector(".up")).toBeNull();
    const bar = second.querySelector<HTMLElement>(".meter span")!;
    expect(bar.style.width).toBe("25%");
    expect(bar.style.transition).toBe("none");

    mock.slow.resolve("data:,slow");
    await vi.waitFor(() => expect(second.querySelector("img")?.src).toBe("data:,slow"));
    expect(first.querySelector("img")?.src).toBe("data:,fast");
    expect(mock.icons.slice().sort()).toEqual(["/fast", "/slow"]);

    // A late leader displaces only the last tie, not the earliest one.
    const ranked = [
      app("/idle", 0, 0),
      app("/first", 7, 3),
      app("C:\\second", 0, 10),
      app("/third", 2, 8),
      app("/fourth", 10, 0),
      app("/fifth", 1, 9),
      app("/sixth", 6, 4),
      { ...app("/leader", 80, 20), name: "Leader" },
      app("/last", 10, 0),
    ];
    const order = ranked.map((a) => a.app);
    tick(ranked, []);
    expect(Array.from(rows(), (r) => r.querySelector(".name")?.textContent)).toEqual([
      "Leader", "first", "second", "third", "fourth", "fifth",
    ]);
    expect(first.querySelector<HTMLElement>(".meter span")?.style.width).toBe("100%");
    expect(bar.style.width).toBe("10%");
    expect(ranked.map((a) => a.app)).toEqual(order);

    tick([], []);
    expect(rows()).toHaveLength(0);
    expect(tile()).toBeNull();
    const idle = host.querySelector(".top-apps .picker-empty");
    expect(idle?.textContent).toBe("No traffic right now");
    tick([app("/idle", 0, 0)], [wifi]);
    expect(host.querySelector(".top-apps .picker-empty")).toBe(idle);
    tick([], []);
    expect(host.querySelector(".top-apps .picker-empty")).toBe(idle);
  } finally {
    dispose();
  }
});

it("uses compact history totals and scales each direction by the bucket width", async () => {
  const now = 1_800_000_012_345;
  vi.spyOn(Date, "now").mockReturnValue(now);
  mock.history.mockResolvedValue([[0, 13, 71], [1, 0, 0], [2, 91, 7]]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  try {
    const buttons = host.querySelectorAll<HTMLButtonElement>(".seg button");
    expect(mock.history).not.toHaveBeenCalled();
    for (const [index, unit, span, width] of [
      [1, "minute", 3_600_000, 60],
      [2, "hour", 86_400_000, 3_600],
      [3, "day", 604_800_000, 86_400],
    ] as const) {
      buttons[index].click();
      expect(mock.history).toHaveBeenLastCalledWith({
        fromMs: now - span, toMs: now, granularity: unit,
      });
      await vi.waitFor(() => expect(series()).toEqual([
        { sent: 13 / width, recv: 71 / width },
        { sent: 0, recv: 0 },
        { sent: 91 / width, recv: 7 / width },
      ]));
    }
    mock.history.mockRejectedValueOnce(new Error("offline"));
    buttons[1].click();
    await vi.waitFor(() => expect(series()).toEqual([]));
    buttons[0].click();
    expect(mock.history).toHaveBeenCalledTimes(4);
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});

it("never displays a previous history window or peak under a newly selected range", async () => {
  const day = Promise.withResolvers<number[][]>();
  const back = Promise.withResolvers<number[][]>();
  const week = Promise.withResolvers<number[][]>();
  const late = Promise.withResolvers<number[][]>();
  mock.history.mockReset()
    .mockResolvedValueOnce([[0, 6000, 0], [1, 0, 60]])
    .mockReturnValueOnce(day.promise)
    .mockReturnValueOnce(back.promise)
    .mockReturnValueOnce(week.promise)
    .mockReturnValueOnce(late.promise);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const settle = async () => {
    for (let i = 0; i < 6; i++) await Promise.resolve();
  };
  const peak = () => host.querySelector(".scope-foot b:last-child")?.textContent;
  try {
    const buttons = host.querySelectorAll<HTMLButtonElement>(".seg button");
    const live = series();
    buttons[1].click();
    await settle();
    const hour = series();
    expect(hour).toEqual([{ sent: 100, recv: 0 }, { sent: 0, recv: 1 }]);
    expect(peak()).toBe("100 B/s");

    buttons[2].click();
    expect(buttons[2].getAttribute("aria-pressed")).toBe("true");
    expect(series()).toEqual([]);
    expect(peak()).toBe("–");
    buttons[1].click();
    expect(series()).toBe(hour);
    expect(peak()).toBe("100 B/s");

    buttons[3].click();
    back.resolve([[0, 60, 120]]);
    day.resolve([[0, 3600, 7200], [1, 0, 3600]]);
    await settle();
    expect(series()).toEqual([]);
    week.resolve([[0, 0, 864000], [1, 86400, 0]]);
    await settle();
    expect(series()).toEqual([{ sent: 0, recv: 10 }, { sent: 1, recv: 0 }]);
    expect(peak()).toBe("10 B/s");

    buttons[1].click();
    expect(series()).toEqual([]);
    buttons[0].click();
    expect(series()).toBe(live);
    late.reject(new Error("late offline result"));
    await settle();
    expect(series()).toBe(live);
    expect(mock.history).toHaveBeenCalledTimes(5);
  } finally {
    day.resolve([]);
    back.resolve([]);
    week.resolve([]);
    late.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
  }
});

it("keeps the selected window on reconnect until its latest refresh settles", async () => {
  const [online, setOnline] = createSignal(false);
  vi.spyOn(engine, "online").mockImplementation(online);
  const old = Promise.withResolvers<number[][]>();
  const current = Promise.withResolvers<number[][]>();
  mock.history.mockReset()
    .mockResolvedValueOnce([[0, 6000, 0]])
    .mockReturnValueOnce(old.promise)
    .mockReturnValueOnce(current.promise)
    .mockRejectedValueOnce(new Error("offline"));
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const peak = () => host.querySelector(".scope-foot b:last-child")?.textContent;
  try {
    host.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(peak()).toBe("100 B/s"));
    const first = series();
    setOnline(true);
    expect(series()).toBe(first);
    expect(peak()).toBe("100 B/s");
    setOnline(false);
    current.resolve([[0, 120, 0]]);
    await vi.waitFor(() => expect(peak()).toBe("2 B/s"));
    old.resolve([[0, 600, 0]]);
    for (let i = 0; i < 6; i++) await Promise.resolve();
    expect(peak()).toBe("2 B/s");
    setOnline(true);
    expect(peak()).toBe("2 B/s");
    await vi.waitFor(() => expect(series()).toEqual([]));
    expect(peak()).toBe("–");
    expect(mock.history).toHaveBeenCalledTimes(4);
  } finally {
    old.resolve([]);
    current.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
    vi.restoreAllMocks();
  }
});

it("skips repeated idle ranks, peak and tile text without hiding adapter or traffic changes", () => {
  const readApp = vi.fn(() => 0);
  const readHistory = vi.fn(() => 0);
  const idle: AppSample = {
    app: "/idle", name: null, online: true, connections: 1, total: { sent: 0, recv: 0 },
    rate_sent: 0, get rate_recv() { return readApp(); }, hosts: [], processes: [],
  };
  const wifi: AdapterSample = { kind: "wifi", rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 } };
  const [apps, updateApps] = createSignal([idle], { equals: false });
  const [ring, updateRing] = createSignal([{ sent: 0, get recv() { return readHistory(); } }], { equals: false });
  const [adapters, updateAdapters] = createSignal([wifi]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(engine, "ring").mockImplementation(ring);
  vi.spyOn(engine, "adapters").mockImplementation(adapters);
  const rate = vi.spyOn(format, "rate");
  const host = document.createElement("div");
  const dispose = render(Graph, host);
  try {
    expect(host.querySelector(".adapters .k")?.textContent).toBe("Wi-Fi");
    readApp.mockClear();
    readHistory.mockClear();
    rate.mockClear();
    updateApps(apps());
    updateRing(ring());
    updateAdapters([{ ...wifi, total: { sent: 1, recv: 2 } }]);
    expect(readApp).not.toHaveBeenCalled();
    expect(readHistory).not.toHaveBeenCalled();
    expect(rate).not.toHaveBeenCalled();
    expect(engine.adapters()[0].total.recv).toBe(2);

    updateAdapters([{ ...wifi, kind: "ethernet", rate_sent: 12 }]);
    expect(host.querySelector(".adapters .k")?.textContent).toBe("Ethernet");
    expect(host.querySelector(".adapters .v")?.textContent).toBe("12 B/s");
    updateRing([{ sent: 12, recv: 0 }]);
    expect(host.querySelector(".scope-foot b:last-child")?.textContent).toBe("12 B/s");
    updateApps([{ ...idle, rate_sent: 12 }]);
    expect(host.querySelector(".top-row .name")?.textContent).toBe("idle");
    updateAdapters([]);
    expect(host.querySelector(".adapters")).toBeNull();
  } finally {
    dispose();
    vi.restoreAllMocks();
  }
});

it("opens the clicked bucket at the graph's own size, and plots a picked day by the hour", async () => {
  const now = new Date(2026, 11, 18, 15, 30).getTime();
  vi.spyOn(Date, "now").mockReturnValue(now);
  mock.history.mockReset().mockResolvedValue([[3_600_000, 10, 20], [7_200_000, 0, 5]]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  try {
    host.querySelectorAll<HTMLButtonElement>(".seg button")[2].click();
    await vi.waitFor(() => expect(series()).toHaveLength(2));
    pick(1);
    expect(drill()).toEqual({ kind: "moment", from: 7_200_000, to: 10_800_000, granularity: "hour" });
    closeDrill();

    const yesterday = host.querySelector<HTMLButtonElement>('[aria-label="day"] button:last-child')!;
    yesterday.click();
    expect(yesterday.getAttribute("aria-pressed")).toBe("true");
    expect(host.querySelector('[aria-pressed="true"]')).toBe(yesterday);
    expect(mock.history).toHaveBeenLastCalledWith({
      fromMs: new Date(2026, 11, 17).getTime(),
      toMs: new Date(2026, 11, 18).getTime(),
      granularity: "hour",
    });
    expect(host.querySelector(".scope-foot b")?.textContent).toBe("Yesterday");

    const input = host.querySelector<HTMLInputElement>(".day-pick")!;
    input.value = "2026-01-01";
    input.dispatchEvent(new Event("change"));
    input.dispatchEvent(new Event("blur"));
    expect(yesterday.getAttribute("aria-pressed")).toBe("true");
    expect(input.value).toBe("2026-12-17");

    host.querySelectorAll<HTMLButtonElement>(".seg button")[0].click();
    expect(yesterday.getAttribute("aria-pressed")).toBe("false");
    vi.spyOn(engine, "ringAt").mockReturnValue(now - 9 * 60_000 + 5_000);
    pick(0);
    expect(drill()).toEqual({ kind: "moment", from: now - 9 * 60_000, to: now - 8 * 60_000, granularity: "minute" });
  } finally {
    closeDrill();
    dispose();
    host.remove();
    mock.history.mockReset();
    vi.restoreAllMocks();
  }
});

it("says when history is loading, missing or unavailable, and retries it", async () => {
  const hour = Promise.withResolvers<number[][]>();
  mock.history.mockReset().mockReturnValueOnce(hour.promise).mockResolvedValueOnce([]).mockResolvedValueOnce([[0, 60, 0], [1, 0, 60]]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const note = () => host.querySelector('[role="status"]')?.textContent;
  try {
    expect(note()).toBe("");
    host.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    expect(note()).toBe("Loading…");
    hour.reject("engine offline");
    await vi.waitFor(() => expect(note()).toContain("Couldn't load this history"));
    host.querySelector<HTMLButtonElement>(".scope-note button")!.click();
    await vi.waitFor(() => expect(note()).toBe("No traffic recorded in this window"));
    host.querySelectorAll<HTMLButtonElement>(".seg button")[2].click();
    await vi.waitFor(() => expect(series()).toHaveLength(2));
    expect(note()).toBe("");
  } finally {
    hour.resolve([]);
    dispose();
    host.remove();
    mock.history.mockReset();
  }
});

it("reads out a window with a single recorded point, but never the first live one", async () => {
  const live = [{ sent: 18, recv: 24 }];
  vi.spyOn(engine, "ring").mockReturnValue(live);
  mock.history.mockReset().mockResolvedValue([[3_600_000, 3_600, 7_200]]);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const note = () => host.querySelector('[role="status"]')?.textContent;
  try {
    expect(note()).toBe("");
    host.querySelectorAll<HTMLButtonElement>(".seg button")[2].click();
    await vi.waitFor(() => expect(note()).toContain("2 B/s received, 1 B/s sent"));
  } finally {
    dispose();
    host.remove();
    mock.history.mockReset();
    vi.restoreAllMocks();
  }
});

it("gives the time of live points without leaving a computation behind for each", () => {
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Graph, host);
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(engine, "ringAt").mockImplementation((index) => index * 1000);
  try {
    // a frame has no owner, so Solid warns about anything made while painting it
    expect([timeAt(0), timeAt(3)]).toEqual([0, 3000]);
    expect(warn).not.toHaveBeenCalled();
    host.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    expect(timeAt(3)).toBeUndefined();
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
  }
});
