// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import * as inventory from "../lib/apps";
import { engine, type AppSample } from "../lib/engine";
import { invoke } from "../lib/host";
import { isBlocked, refreshRules } from "../lib/rules";
import {
  isDormantRule,
  isInactive,
  Protect,
  PROTECT_OVERSCAN,
  PROTECT_ROW_HEIGHT,
  visibleRowWindow,
  type AppRow,
} from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

const row = (over: Partial<AppRow> = {}): AppRow => ({ app: "/apps/tool", rules: [], ...over });
const stored = (app: string, action: "allow" | "block", over = {}) => ({
  id: 1, enabled: true, filter_ids: [1], rule: { app, action, direction: "outbound" as const, label: null }, ...over,
});
const sample = (app: string, over: Partial<AppSample> = {}): AppSample => ({
  app, name: null, online: true, connections: 1, rate_sent: 0, rate_recv: 0,
  total: { sent: 0, recv: 0 }, hosts: [], processes: [], ...over,
});
const known = (app: string) => ({ app, name: null, installed: true, last_seen: Date.now(), first_seen: 1 });

let root: HTMLElement;
let dispose = () => {};

function mount() {
  root = document.createElement("main");
  root.className = "content";
  document.body.append(root);
  dispose = render(Protect, root);
}

afterEach(() => {
  dispose();
  dispose = () => {};
  root?.remove();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const paths = () => Array.from(root.querySelectorAll(".protect-app-meta small"), (el) => el.textContent);
const search = (value: string) => {
  const input = root.querySelector<HTMLInputElement>(".protect-search input")!;
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
};
const answer = (rules: unknown[] = []) =>
  vi.mocked(invoke).mockImplementation(async (name) => (name === "list_rules" ? rules : name === "list_caps" ? [] : null));

it("calls a rule dormant only when it is on, goes that way and no filter backs it", () => {
  const dormant = (over: object, direction: "inbound" | "outbound" = "outbound") =>
    isDormantRule(row({ rules: [stored("/apps/tool", "block", { filter_ids: [], ...over })] }), direction);
  expect(dormant({})).toBe(true);
  expect(dormant({}, "inbound")).toBe(false);
  expect(dormant({ filter_ids: [1] })).toBe(false);
  expect(dormant({ enabled: false })).toBe(false);
});

it("counts an app as inactive after thirty quiet days or once uninstalled, never while online or of unknown age", () => {
  const now = 1_800_000_000_000;
  const inactive = (quietDays: number, over: Partial<AppRow> = {}) =>
    isInactive(row({ installed: true, lastSeen: now - quietDays * 86_400_000, ...over }), now);
  expect([inactive(29), inactive(31), inactive(0, { installed: false })]).toEqual([false, true, true]);
  expect(inactive(400, { installed: false, sample: sample("/apps/tool") })).toBe(false);
  expect(inactive(0, { lastSeen: undefined })).toBe(false);
});

it("mounts the rows in view and keeps the full height at every scroll position", () => {
  for (const [rows, scroll, top] of [[0, 0, 200], [7, 0, 200], [200, 0, 200], [200, 2_000, 200], [200, 12_000, 200], [50, 0, 10_000]]) {
    const { start, end, topPx, bottomPx } = visibleRowWindow(rows, scroll, 620, top);
    expect(topPx + (end - start) * PROTECT_ROW_HEIGHT + bottomPx).toBe(rows * PROTECT_ROW_HEIGHT);
    expect(end - start).toBeLessThanOrEqual(Math.ceil(620 / PROTECT_ROW_HEIGHT) + 1 + 2 * PROTECT_OVERSCAN);
    for (let i = 0; i < rows; i++) {
      const y = top + i * PROTECT_ROW_HEIGHT - scroll;
      if (y + PROTECT_ROW_HEIGHT > 0 && y < 620) expect(i >= start && i < end).toBe(true);
    }
  }
});

it("keeps apps in name order through a rename, and finds one by a host its row shows", () => {
  const hosts = ["first.example", "second.example", "third.example", "fourth.example"];
  const [apps, setApps] = createSignal([sample("/b", { hosts })]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(inventory, "knownApps").mockReturnValue([known("/c"), known("/a"), known("/b")]);
  answer();
  mount();
  expect(paths()).toEqual(["/a", "/b", "/c"]);
  setApps([sample("/b", { hosts, name: "0 renamed" })]);
  expect(paths()).toEqual(["/b", "/a", "/c"]);
  expect(root.querySelector(".remote-field")!.textContent).toBe("first.example, second.example +2");
  search("second.example");
  expect(paths()).toEqual(["/b"]);
  setApps([]);
  expect(paths()).toEqual([]);
});

it("also lists apps known only from a rule or from live traffic, and drops the live one once it is gone", async () => {
  const [apps, setApps] = createSignal([sample("/live")]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(inventory, "knownApps").mockReturnValue([known("/known")]);
  answer([stored("/ruled", "block")]);
  await refreshRules();
  mount();
  expect(paths()).toEqual(["/known", "/live", "/ruled"]);
  expect(root.querySelector("tr.blocked .protect-app-meta small")!.textContent).toBe("/ruled");
  setApps([]);
  expect(paths()).toEqual(["/known", "/ruled"]);
});

it("offers apps without a rule that way in the picker, and keeps the focus while traffic comes in", async () => {
  const [apps, setApps] = createSignal([sample("/first"), sample("/second"), sample("/third")]);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  answer([stored("/first", "allow")]);
  await refreshRules();
  mount();
  root.querySelector<HTMLButtonElement>(".protect-command button")!.click();
  const names = () => Array.from(root.querySelectorAll(".picker-row .name"), (el) => el.textContent);
  expect(names()).toEqual(["second", "third"]);
  const third = root.querySelectorAll<HTMLButtonElement>(".picker-row")[1];
  third.focus();
  setApps((items) => items.map((item) => ({ ...item, rate_recv: 900 })));
  expect(document.activeElement).toBe(third);
  root.querySelectorAll<HTMLButtonElement>('[aria-label="direction"] button')[1].click();
  expect(names()).toEqual(["first", "second", "third"]);
});

it("shows the rows scrolled to, and the first ones again once the list gets short", async () => {
  vi.useFakeTimers({ toFake: ["requestAnimationFrame", "cancelAnimationFrame"] });
  const make = (length: number) => Array.from({ length }, (_, i) => sample("/fixture/" + String(i).padStart(2, "0")));
  const [apps, setApps] = createSignal(make(60));
  vi.spyOn(engine, "apps").mockImplementation(apps);
  vi.spyOn(inventory, "knownApps").mockReturnValue([]);
  answer();
  await refreshRules();
  mount();
  await Promise.resolve();
  root.scrollTop = 30 * PROTECT_ROW_HEIGHT;
  root.dispatchEvent(new Event("scroll"));
  expect(paths()[0]).toBe("/fixture/" + (30 - PROTECT_OVERSCAN));
  setApps(make(8));
  root.scrollTop = 0; // the browser clamps an out-of-range scroll on layout
  vi.advanceTimersByTime(20);
  expect(paths()[0]).toBe("/fixture/00");
});

it("refreshes on reconnect without losing a typed port or taking an older reply", async () => {
  const [online, setOnline] = createSignal(false);
  vi.spyOn(engine, "online").mockImplementation(online);
  const old = Promise.withResolvers<void>();
  let version = "first";
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_caps") return [];
    if (!["list_rules", "list_apps", "list_proposals"].includes(name)) return null;
    const label = version;
    if (label === "delayed") await old.promise;
    const app = "/fixture-" + label;
    const { rule, ...rest } = stored(app, "block");
    if (name === "list_apps") return [{ ...known(app), name: "App " + label }];
    if (name === "list_rules") return [{ rule, ...rest }];
    return [{ id: 2, source: "fixture", rule, reason: "Proposal " + label, state: "pending" }];
  });
  mount();
  const visible = (label: string) => {
    expect(root.querySelector(".protect-app-meta b")?.textContent).toBe("App " + label);
    expect(root.querySelector(".proposal-entry small")?.textContent).toContain("Proposal " + label);
    expect(isBlocked("/fixture-" + label)).toBe(true);
  };
  setOnline(true);
  await vi.waitFor(() => visible("first"));
  root.querySelector<HTMLButtonElement>(".protect-command button.btn:not(.proposal-count)")!.click();
  const port = root.querySelector<HTMLInputElement>('[aria-label="Remote port"]')!;
  port.value = "8443";
  port.dispatchEvent(new Event("input", { bubbles: true }));

  for (const label of ["delayed", "current"]) {
    setOnline(false);
    version = label;
    setOnline(true);
  }
  await vi.waitFor(() => visible("current"));
  old.resolve();
  await new Promise((resolve) => setTimeout(resolve, 0));
  visible("current");
  expect(isBlocked("/fixture-delayed")).toBe(false);
  expect(root.querySelector<HTMLInputElement>('[aria-label="Remote port"]')!.value).toBe("8443");
});
