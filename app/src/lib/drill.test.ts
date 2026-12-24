// @vitest-environment jsdom
import { afterEach, expect, it } from "vitest";
import {
  closeDrill,
  dayLabel,
  dayWindow,
  drill,
  firstDay,
  isoDay,
  momentLabel,
  openAppHosts,
  openAppRules,
  openMoment,
  sortHosts,
  type HostHistory,
} from "./drill";

afterEach(closeDrill);

const now = new Date(2026, 11, 18, 15, 30).getTime();

it("snaps a moment to the bucket that holds it, start included and end excluded", () => {
  openMoment(120_000, "minute");
  expect(drill()).toEqual({ kind: "moment", from: 120_000, to: 180_000, granularity: "minute" });
  openMoment(3_600_000 * 5 - 1, "hour");
  expect(drill()).toEqual({ kind: "moment", from: 3_600_000 * 4, to: 3_600_000 * 5, granularity: "hour" });
});

it("opens an app from a moment with a way back, and from a list without one", () => {
  openMoment(60_000, "minute");
  const moment = drill();
  openAppHosts("c:/a.exe");
  expect(drill()).toEqual({ kind: "app", path: "c:/a.exe", back: moment });
  closeDrill();
  openAppHosts("c:/a.exe");
  expect(drill()).toEqual({ kind: "app", path: "c:/a.exe", back: undefined });
});

it("opens an app's rules", () => {
  openAppRules("c:/a.exe");
  expect(drill()).toEqual({ kind: "rules", path: "c:/a.exe" });
});

it("returns focus to what opened the panel", () => {
  const button = document.createElement("button");
  document.body.append(button);
  button.focus();
  openAppHosts("c:/a.exe");
  document.body.focus();
  closeDrill();
  expect(document.activeElement).toBe(button);
  button.remove();
});

it("puts the focus on the selected tab when what opened the panel has gone", () => {
  const tab = document.createElement("button");
  tab.setAttribute("role", "tab");
  tab.setAttribute("aria-selected", "true");
  const row = document.createElement("button");
  document.body.append(tab, row);
  row.focus();
  openAppRules("c:/a.exe");
  row.remove();
  closeDrill();
  expect(document.activeElement).toBe(tab);
  // with no panel open there is nothing to hand back
  tab.blur();
  closeDrill();
  expect(document.activeElement).toBe(document.body);
  tab.remove();
});

it("names the year of a moment in another year", () => {
  const at = (year: number) => new Date(year, 11, 23, 14, 2).getTime();
  const year = new Date().getFullYear();
  expect(momentLabel(at(year), "minute")).not.toContain(String(year));
  expect(momentLabel(at(year - 1), "minute")).toContain(String(year - 1));
});

it("covers whole local days within retention, and today only up to now", () => {
  expect(dayWindow("2026-12-17", now)).toEqual([
    new Date(2026, 11, 17).getTime(),
    new Date(2026, 11, 18).getTime(),
  ]);
  expect(dayWindow(isoDay(now), now)).toEqual([new Date(2026, 11, 18).getTime(), now]);
  expect(firstDay(now)).toBe("2026-11-04");
  expect(dayWindow("2026-11-04", now)).not.toBeNull();
  expect(dayWindow("2026-11-03", now)).toBeNull();
  expect(dayWindow("2026-12-19", now)).toBeNull();
  expect(dayWindow("2026-02-30", now)).toBeNull();
  expect(dayWindow("yesterday", now)).toBeNull();
  expect(dayLabel("2026-12-18", now)).toBe("Today");
  expect(dayLabel("2026-12-17", now)).toBe("Yesterday");
});

it("sorts hosts by any column and keeps the engine order for ties", () => {
  const row = (host: string, first_ms: number, last_ms: number, total: number): HostHistory => ({
    host,
    first_ms,
    last_ms,
    bytes: { sent: 0, recv: total },
  });
  const rows = [row("b.example", 3, 9, 50), row("a.example", 1, 9, 50), row("c.example", 2, 4, 10)];
  const hosts = (sorted: HostHistory[]) => sorted.map((r) => r.host);
  expect(hosts(sortHosts(rows, "total", true))).toEqual(["b.example", "a.example", "c.example"]);
  expect(hosts(sortHosts(rows, "total", false))).toEqual(["c.example", "b.example", "a.example"]);
  expect(hosts(sortHosts(rows, "host", false))).toEqual(["a.example", "b.example", "c.example"]);
  expect(hosts(sortHosts(rows, "first", true))).toEqual(["b.example", "c.example", "a.example"]);
  expect(hosts(sortHosts(rows, "last", false))).toEqual(["c.example", "b.example", "a.example"]);
  expect(hosts(rows)).toEqual(["b.example", "a.example", "c.example"]);
});
