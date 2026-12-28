// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { momentLabel, stamp, time } from "../lib/drill";
import { invoke } from "../lib/host";
import { Usage } from "./Usage";
import { slots } from "./UsageSummary";

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async () => undefined),
  revealItemInDir: vi.fn(),
}));

// set again before each test: Windows keeps a zone in use after the stub is gone
const ZONE = "America/New_York";
vi.stubEnv("TZ", ZONE);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const now = new Date(2026, 11, 25, 15, 30).getTime();
const at = (day: number, hour = 0, minute = 0) => new Date(2026, 11, day, hour, minute).getTime();
// a week starts on the hour, as hosts and countries are saved by the hour
const weekStart = at(18, 15);
const root = document.createElement("div");
let dispose: () => void;

// what the engine has saved; a request gets only what falls in its range
let traffic: { at: number; sent: number; recv: number }[];
let hosts: { app: string; host: string; bytes: { sent: number; recv: number } }[];
let places: { place: string | null; app: string; host: string; bytes: { sent: number; recv: number } }[];
let apps: { app: string; name: string | null; first_seen: number; last_seen: number; installed: boolean }[];
let alerts: number[];
let keptDays: number;

const within = (ms: number, from: number, to: number) => ms >= from && ms < to;
async function answer(command: string, args?: unknown): Promise<unknown> {
  if (command === "get_graph_usage") {
    const { fromMs, toMs } = args as { fromMs: number; toMs: number };
    // as the engine does: a bucket per UTC day, only where there was traffic
    const buckets = new Map<number, [number, number, number]>();
    for (const row of traffic.filter((row) => within(row.at, fromMs, toMs))) {
      const start = row.at - (row.at % DAY);
      const [, sent, recv] = buckets.get(start) ?? [0, 0, 0];
      buckets.set(start, [start, sent + row.sent, recv + row.recv]);
    }
    return [...buckets.values()];
  }
  if (command === "search_history") {
    const { query } = args as { query: { kind: string; from_ms: number; to_ms: number; offset: number; limit: number } };
    expect(query.kind).toBe("alert");
    const found = alerts.filter((ms) => within(ms, query.from_ms, query.to_ms));
    const end = query.offset + query.limit;
    return { entries: found.slice(query.offset, end).map((at_ms) => ({ alert: { at_ms } })), more: found.length > end };
  }
  if (command === "get_host_usage") return hosts;
  if (command === "get_place_usage") return places;
  if (command === "list_apps") return apps;
  if (command === "retention") return { days: keptDays, max_db_mb: 500, log_connections: true };
  if (command === "windows_country") return "";
  return [];
}

const app = (name: string, first_seen: number) => ({ app: `/${name}.exe`, name, first_seen, last_seen: now, installed: true });
const pressed = (group: string, label: string) =>
  Array.from(root.querySelectorAll<HTMLButtonElement>(`${group} button`)).find((b) => b.textContent === label)!;
const bars = () => Array.from(root.querySelectorAll(".usage-bar"), (bar) => bar.getAttribute("aria-label"));
const stat = (label: string) => {
  const tile = Array.from(root.querySelectorAll(".usage-summary .tile")).find((t) => t.querySelector(".k")!.textContent === label);
  return [tile?.querySelector(".v")?.textContent, tile?.querySelector(".sub")?.textContent];
};
const asked = (command: string) => vi.mocked(invoke).mock.calls.filter(([name]) => name === command).map(([, args]) => args);
const shown = () => vi.waitFor(() => {
  expect(root.querySelector(".usage-summary")).not.toBeNull();
  expect(root.querySelector(".usage-stale")).toBeNull();
});

function mount(span: "day" | "week" | "month", view = "summary") {
  localStorage.setItem("usage.span", JSON.stringify(span));
  localStorage.setItem("usage.view", JSON.stringify(view));
  document.body.append(root);
  dispose = render(Usage, root);
}

beforeEach(() => {
  vi.stubEnv("TZ", ZONE);
  vi.spyOn(Date, "now").mockReturnValue(now);
  vi.mocked(invoke).mockImplementation(answer);
  [traffic, hosts, places, apps, alerts, keptDays] = [[], [], [], [], [], 90];
});

afterEach(() => {
  dispose?.();
  root.remove();
  localStorage.removeItem("usage.span");
  localStorage.removeItem("usage.view");
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

describe("Summary bars", () => {
  it("follow local days and hours when the clocks change", () => {
    const midnight = (day: number) => new Date(2026, 9, day).getTime();
    const from = new Date(2026, 9, 29, 15, 30).getTime();
    // clocks go back on November 1
    const days = slots({ fromMs: from, toMs: midnight(34) }, false);
    expect(days.map((slot) => slot.fromMs)).toEqual([from, midnight(30), midnight(31), midnight(32), midnight(33)]);
    expect(days.map((slot) => (slot.toMs - slot.fromMs) / HOUR)).toEqual([8.5, 24, 24, 25, 24]);
    expect(slots({ fromMs: midnight(32), toMs: midnight(33) }, true)).toHaveLength(25);
  });

  it("start at local midnight where that is not a whole UTC hour", () => {
    vi.stubEnv("TZ", "Asia/Kolkata");
    const midnight = (day: number) => new Date(2026, 11, day).getTime();
    expect(midnight(2) % HOUR).toBe(HOUR / 2);
    expect(slots({ fromMs: midnight(1), toMs: midnight(3) }, false)).toEqual([
      { fromMs: midnight(1), toMs: midnight(2) },
      { fromMs: midnight(2), toMs: midnight(3) },
    ]);
  });
});

describe("Usage summary", () => {
  it("sums a week by local day and counts only what the week holds", async () => {
    traffic = [
      { at: weekStart - 60_000, sent: 0, recv: 90_000 },
      { at: at(18, 23, 59), sent: 1, recv: 2 },
      // the two ends of one local day, whatever the UTC day
      { at: at(22), sent: 100, recv: 400 },
      { at: at(22, 23, 59), sent: 24, recv: 500 },
      { at: at(23), sent: 0, recv: 900 },
    ];
    hosts = [
      { app: "/a", host: "192.0.2.7", bytes: { sent: 0, recv: 9_000 } },
      { app: "/a", host: "files.example.net", bytes: { sent: 0, recv: 8_000 } },
      { app: "/a", host: "www.example.org", bytes: { sent: 0, recv: 600 } },
      { app: "/a", host: "cdn.example.com", bytes: { sent: 0, recv: 500 } },
      { app: "/b", host: "cdn.example.com", bytes: { sent: 100, recv: 300 } },
    ];
    places = [
      { place: "Private network", app: "/a", host: "files.example.net", bytes: { sent: 0, recv: 8_000 } },
      // saved before Iris kept the place, so this says nothing about where it is
      { place: null, app: "/a", host: "files.example.net", bytes: { sent: 0, recv: 1_000 } },
      { place: null, app: "/a", host: "192.0.2.7", bytes: { sent: 0, recv: 9_000 } },
      { place: "Japan", app: "/a", host: "www.example.org", bytes: { sent: 0, recv: 600 } },
      { place: "Canada", app: "/a", host: "cdn.example.com", bytes: { sent: 0, recv: 500 } },
      { place: "Canada", app: "", host: "", bytes: { sent: 100, recv: 300 } },
    ];
    apps = [
      app("Old", weekStart - 1),
      app("One", weekStart),
      app("Two", at(20)),
      app("Three", at(21)),
      app("four.exe", at(24)),
      app("Later", now),
    ];
    alerts = [weekStart - 1, weekStart, at(20), now - 1, now];
    mount("week");
    await shown();

    expect(bars()).toHaveLength(8);
    expect(bars()[0]).toBe(`${stamp(weekStart)} to midnight: 2 B downloaded, 1 B uploaded`);
    expect(bars()[1]).toBe(`${momentLabel(at(19), "day")}: 0 B downloaded, 0 B uploaded`);
    expect(bars()[4]).toBe(`${momentLabel(at(22), "day")}: 900 B downloaded, 124 B uploaded`);
    expect(asked("get_graph_usage").at(-1)).toEqual({ fromMs: at(25), toMs: now, granularity: "day" });
    expect(asked("get_host_usage")).toEqual([{ path: null, fromMs: weekStart, toMs: now }]);
    expect(stat("Busiest day")).toEqual([momentLabel(at(22), "day"), "1.0 KiB"]);
    // names may break after a dot
    expect(stat("Top site")).toEqual(["cdn.\u200bexample.\u200bcom", "900 B"]);
    expect(stat("Top country")).toEqual(["Canada", "900 B"]);
    expect(stat("New apps")).toEqual(["4", "four.\u200bexe, Three, Two and 1 more"]);
    expect(stat("Alerts")).toEqual(["3", undefined]);
  });

  it("shows the hours of a past day, and an old answer never replaces it", async () => {
    traffic = [
      { at: at(24, 9, 59), sent: 0, recv: 10 },
      { at: at(24, 10), sent: 5, recv: 20 },
      { at: at(24, 10, 59), sent: 5, recv: 20 },
      { at: at(25, 1), sent: 0, recv: 7_000 },
    ];
    const today = Promise.withResolvers<unknown>();
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      command === "get_host_usage" && (args as { fromMs: number }).fromMs === at(25) ? today.promise : answer(command, args));
    mount("day");
    expect(root.textContent).toContain("Loading summary");
    root.querySelector<HTMLButtonElement>('[aria-label="Previous day"]')!.click();
    await shown();
    expect(bars()).toHaveLength(24);
    const busiest = [`${time(at(24, 10))} to ${time(at(24, 11))}`, "50 B"];
    expect(stat("Busiest hour")).toEqual(busiest);

    today.resolve([]);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(stat("Busiest hour")).toEqual(busiest);
  });

  it("says at least when the engine's lists are cut or alerts are kept for less time", async () => {
    hosts = Array.from({ length: 500 }, (_, i) => ({ app: "/a", host: `host-${i}.example.com`, bytes: { sent: 0, recv: 900 - i } }));
    alerts = Array.from({ length: 1_300 }, (_, i) => now - 1 - i);
    mount("month");
    await shown();
    expect(stat("Top site")).toEqual(["host-0.\u200bexample.\u200bcom", "At least 900 B"]);
    expect(stat("Alerts")[0]).toBe(`At least ${(1_000).toLocaleString()}`);

    alerts = [at(20)];
    keptDays = 7;
    pressed('[aria-label="period"]', "Week").click();
    await vi.waitFor(() => expect(stat("Alerts")).toEqual(["1", undefined]));
    pressed('[aria-label="period"]', "Month").click();
    await vi.waitFor(() => expect(stat("Alerts")).toEqual(["At least 1", "Kept for 7 days"]));
    alerts = [];
    pressed('[aria-label="period"]', "Day").click();
    await vi.waitFor(() => expect(stat("Alerts")).toEqual(["0", undefined]));
    pressed('[aria-label="period"]', "Month").click();
    await vi.waitFor(() => expect(stat("Alerts")).toEqual(["–", "Kept for 7 days"]));
  });

  it("says why there is no top site when addresses fill the engine's list", async () => {
    hosts = Array.from({ length: 500 }, (_, i) => ({ app: "/a", host: `203.0.113.${i % 250}`, bytes: { sent: 0, recv: 900 } }));
    mount("day");
    await shown();
    expect(stat("Top site")).toEqual(["–", "Too many hosts to tell"]);
  });

  it("asks for one thing at a time, so each has the engine's full time limit", async () => {
    let [open, most] = [0, 0];
    const own = ["get_graph_usage", "get_host_usage", "get_place_usage", "list_apps", "search_history", "retention"];
    mount("month", "apps");
    await vi.waitFor(() => expect(root.textContent).toContain("No history yet"));
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (!own.includes(command)) return answer(command, args);
      most = Math.max(most, ++open);
      await new Promise((resolve) => setTimeout(resolve, 0));
      open--;
      return answer(command, args);
    });
    pressed(".usage-view", "Summary").click();
    await shown();
    expect(most).toBe(1);
  });

  it.each([
    ["another period is chosen", () => pressed('[aria-label="period"]', "Day").click()],
    ["another view is chosen", () => pressed(".usage-view", "Apps").click()],
    ["the tab is left", () => dispose()],
  ])("stops asking about a month once %s", async (_, leave) => {
    const held = Promise.withResolvers<unknown>();
    const ofMonth = (args: unknown) => (args as { fromMs: number }).fromMs < at(25);
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      command === "get_graph_usage" && ofMonth(args) ? held.promise : answer(command, args));
    mount("month");
    await vi.waitFor(() => expect(asked("get_graph_usage")).toHaveLength(1));
    leave();
    held.resolve([]);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(asked("get_graph_usage").filter(ofMonth)).toHaveLength(1);
  });

  it("asks for nothing while another view is shown", async () => {
    const own = ["get_graph_usage", "get_host_usage", "search_history", "retention"];
    const calls = () => vi.mocked(invoke).mock.calls.filter(([command]) => own.includes(command)).length;
    mount("week", "apps");
    pressed('[aria-label="period"]', "Month").click();
    await vi.waitFor(() => expect(root.textContent).toContain("No history yet"));
    expect(calls()).toBe(0);
    pressed(".usage-view", "Summary").click();
    await shown();
    const loaded = calls();
    expect(loaded).toBeGreaterThan(0);
    pressed(".usage-view", "Apps").click();
    pressed('[aria-label="period"]', "Day").click();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(calls()).toBe(loaded);
  });

  it("says when a period has no traffic", async () => {
    mount("week");
    await shown();
    expect(root.querySelector(".usage-summary")!.textContent).toContain("No traffic saved for this period");
    expect(bars()).toEqual([]);
    expect(["Busiest day", "Top site", "Top country", "New apps", "Alerts"].map((label) => stat(label)[0])).toEqual(["–", "–", "–", "0", "0"]);
  });

  it("offers Retry when a part can't be read", async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "retention") throw new Error("offline");
      return answer(command, args);
    });
    mount("day");
    await vi.waitFor(() => expect(root.querySelector('[role="alert"]')?.textContent).toContain("Couldn't load the summary"));
    expect(root.querySelector(".usage-summary")).toBeNull();
    vi.mocked(invoke).mockImplementation(answer);
    root.querySelector<HTMLButtonElement>('[role="alert"] button')!.click();
    await shown();
    expect(root.querySelector('[role="alert"]')).toBeNull();
  });
});
