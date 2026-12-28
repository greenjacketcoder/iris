// @vitest-environment jsdom
import { createRoot } from "solid-js";
import { afterEach, expect, it } from "vitest";
import { closeDrill, dayWindow, firstDay, isoDay, openAppRules } from "./drill";
import { closeOnEscape } from "./escape";

afterEach(closeDrill);

it("puts the focus on the selected tab when what opened the panel has gone", () => {
  const tab = document.createElement("button");
  tab.setAttribute("role", "tab");
  tab.setAttribute("aria-selected", "true");
  const row = document.createElement("button");
  document.body.append(tab, row);
  row.focus();
  openAppRules("c:/a.exe");
  row.blur();
  closeDrill();
  expect(document.activeElement).toBe(row);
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

it("closes only the topmost panel per press", () => {
  const under = document.createElement("aside");
  const over = document.createElement("aside");
  document.body.append(under, over);
  const closed: string[] = [];
  // the later panel registers first: the page order decides, not the order opened
  const dispose = createRoot((dispose) => {
    closeOnEscape(() => over, () => closed.push("over"));
    closeOnEscape(() => under, () => closed.push("under"));
    return dispose;
  });
  const press = () => window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  press();
  expect(closed).toEqual(["over"]);
  over.remove();
  press();
  expect(closed).toEqual(["over", "under"]);
  dispose();
  under.remove();
});

it("covers whole local days within retention, and today only up to now", () => {
  const now = new Date(2026, 11, 18, 15, 30).getTime();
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
});
