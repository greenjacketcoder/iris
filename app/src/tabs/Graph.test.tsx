// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { engine, type AdapterSample, type AppSample } from "../lib/engine";
import { Graph } from "./Graph";
import { closeDrill, drill } from "../lib/drill";

const history = vi.hoisted(() => vi.fn());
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
  listen: vi.fn(),
  invoke: async (name: string, args?: unknown) => (name === "get_graph_usage" ? history(args) : null),
}));

const host = document.createElement("div");
let dispose: () => void;
const ranges = () => host.querySelectorAll<HTMLButtonElement>(".seg button");
const peak = () => host.querySelector(".scope-foot b:last-child")?.textContent;
// called by each test, once its engine spies are in place
const open = () => {
  dispose = render(Graph, host);
};

beforeEach(() => {
  history.mockReset();
  document.body.append(host);
});
afterEach(() => {
  closeDrill();
  dispose();
  host.remove();
  vi.restoreAllMocks();
});

it("ranks the six busiest apps and keeps each adapter's rates current", () => {
  const app = (path: string, rate_recv: number, rate_sent: number, name: string | null = null): AppSample => ({
    app: path, name, online: true, connections: 1, total: { sent: 0, recv: 0 }, rate_recv, rate_sent, hosts: [], processes: [],
  });
  const wifi: AdapterSample = { kind: "wifi", rate_recv: 10, rate_sent: 0, total: { sent: 0, recv: 0 } };
  const [adapters, setAdapters] = createSignal([wifi]);
  vi.spyOn(engine, "adapters").mockImplementation(adapters);
  const [apps, setApps] = createSignal([
    app("/idle", 0, 0), app("/first", 7, 3), app("C:\\second", 0, 10), app("/third", 2, 8), app("/fourth", 10, 0),
    app("/fifth", 1, 9), app("/sixth", 6, 4), app("/leader", 80, 20, "Leader"), app("/last", 10, 0),
  ]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  open();
  const rows = () => Array.from(host.querySelectorAll(".top-row"));
  const names = () => rows().map((row) => row.querySelector(".name")?.textContent);
  // equal rates keep the engine's order
  expect(names()).toEqual(["Leader", "first", "second", "third", "fourth", "fifth"]);
  expect(rows()[0].querySelector(".top-rate")?.textContent).toBe("↓ 80 B/s↑ 20 B/s");
  expect(rows()[1].querySelector<HTMLElement>(".meter span")?.style.width).toBe("10%");
  setApps([app("/last", 10, 0), app("/idle", 30, 0)]);
  expect(names()).toEqual(["idle", "last"]);

  let now = wifi;
  for (const [change, tile] of [
    [{ rate_recv: 12 }, "Wi-Fi12 B/s↓ 12 B/s↑ 0 B/s"],
    [{ rate_sent: 3 }, "Wi-Fi15 B/s↓ 12 B/s↑ 3 B/s"],
    [{ kind: "ethernet" }, "Ethernet15 B/s↓ 12 B/s↑ 3 B/s"],
  ] as const) {
    now = { ...now, ...change };
    setAdapters([now]);
    expect(host.querySelector(".adapters .tile")?.textContent).toBe(tile);
  }
});

it("never displays a previous history window or peak under a newly selected range", async () => {
  const now = 1_800_000_012_345;
  vi.spyOn(Date, "now").mockReturnValue(now);
  const [hour, late, week, day] = Array.from({ length: 4 }, () => Promise.withResolvers<number[][]>());
  for (const { promise } of [hour, late, week, day]) history.mockReturnValueOnce(promise);
  const live = [{ sent: 18, recv: 24 }];
  vi.spyOn(engine, "ring").mockReturnValue(live);
  open();
  expect(series()).toEqual(live);
  expect(peak()).toBe("24 B/s");
  const choose = (index: number, span: number, granularity: string) => {
    ranges()[index].click();
    expect(history).toHaveBeenLastCalledWith({ fromMs: now - span, toMs: now, granularity });
    expect(series()).toEqual([]);
    expect(peak()).toBe("–");
  };

  // the bytes of each bucket become an average rate over its width
  choose(1, 3_600_000, "minute");
  hour.resolve([[0, 6_000, 0], [1, 0, 60]]);
  await vi.waitFor(() => expect(series()).toEqual([{ sent: 100, recv: 0 }, { sent: 0, recv: 1 }]));
  expect(peak()).toBe("100 B/s");

  choose(2, 86_400_000, "hour");
  choose(3, 604_800_000, "day");
  late.resolve([[0, 3_600, 7_200]]);
  for (let i = 0; i < 6; i++) await Promise.resolve();
  expect(series()).toEqual([]);
  week.resolve([[0, 0, 864_000], [1, 86_400, 0]]);
  await vi.waitFor(() => expect(series()).toEqual([{ sent: 0, recv: 10 }, { sent: 1, recv: 0 }]));
  expect(peak()).toBe("10 B/s");

  choose(2, 86_400_000, "hour");
  day.resolve([[0, 3_600, 7_200]]);
  await vi.waitFor(() => expect(series()).toEqual([{ sent: 1, recv: 2 }]));
});

it("opens the clicked bucket at the graph's own size, and plots a picked day by the hour", async () => {
  const now = new Date(2026, 11, 18, 15, 30).getTime();
  vi.spyOn(Date, "now").mockReturnValue(now);
  vi.spyOn(engine, "ringAt").mockReturnValue(now - 9 * 60_000 + 5_000);
  history.mockResolvedValue([[3_600_000, 10, 20], [7_200_000, 0, 5]]);
  open();
  pick(0);
  expect(drill()).toEqual({ kind: "moment", from: now - 9 * 60_000, to: now - 8 * 60_000, granularity: "minute" });
  ranges()[2].click();
  await vi.waitFor(() => expect(series()).toHaveLength(2));
  pick(1);
  expect(drill()).toEqual({ kind: "moment", from: 7_200_000, to: 10_800_000, granularity: "hour" });

  const yesterday = host.querySelector<HTMLButtonElement>('[aria-label="day"] button:last-child')!;
  yesterday.click();
  expect(history).toHaveBeenLastCalledWith({
    fromMs: new Date(2026, 11, 17).getTime(),
    toMs: new Date(2026, 11, 18).getTime(),
    granularity: "hour",
  });
  // a day that is no longer kept is refused, and the field names the one shown
  const input = host.querySelector<HTMLInputElement>(".day-pick")!;
  input.value = "2026-01-01";
  input.dispatchEvent(new Event("change"));
  input.dispatchEvent(new Event("blur"));
  expect(yesterday.getAttribute("aria-pressed")).toBe("true");
  expect(input.value).toBe("2026-12-17");
});

it("says when history is loading, missing or unavailable, and retries it", async () => {
  const [online, setOnline] = createSignal(false);
  vi.spyOn(engine, "online").mockImplementation(online);
  history
    .mockRejectedValueOnce("engine offline")
    .mockRejectedValueOnce("engine offline")
    .mockResolvedValueOnce([])
    .mockResolvedValueOnce([[3_600_000, 3_600, 7_200]]);
  open();
  const note = () => host.querySelector('[role="status"]')?.textContent;
  expect(note()).toBe("");
  ranges()[1].click();
  expect(note()).toBe("Loading…");
  await vi.waitFor(() => expect(note()).toContain("Couldn't load this history"));
  host.querySelector<HTMLButtonElement>(".scope-note button")!.click();
  expect(note()).toBe("Loading…");
  await vi.waitFor(() => expect(note()).toContain("Couldn't load this history"));
  // and by itself once the engine is back
  setOnline(true);
  await vi.waitFor(() => expect(note()).toBe("No traffic recorded in this window"));
  // a plot takes two points, so a single one is read out
  ranges()[2].click();
  await vi.waitFor(() => expect(note()).toContain("2 B/s received, 1 B/s sent"));
});

it("gives the time of live points without leaving a computation behind for each", () => {
  vi.spyOn(engine, "ringAt").mockImplementation((index) => index * 1000);
  open();
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  // a frame has no owner, so Solid warns about anything made while painting it
  expect([timeAt(0), timeAt(3)]).toEqual([0, 3000]);
  expect(warn).not.toHaveBeenCalled();
  ranges()[1].click();
  expect(timeAt(3)).toBeUndefined();
});
