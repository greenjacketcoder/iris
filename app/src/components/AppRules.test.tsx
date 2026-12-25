// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { closeDrill, drill, momentLabel, openAppRules } from "../lib/drill";
import { refreshProfiles } from "../lib/profiles";
import type { Rule, StoredRule } from "../lib/rules";
import { DrillPanel } from "./DrillPanel";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));

const APP = "c:\\apps\\game.exe";
const stored = (id: number, rule: Partial<Rule> = {}, over: Partial<StoredRule> = {}): StoredRule => ({
  id,
  rule: { app: APP, direction: "outbound", action: "block", label: null, ...rule },
  filter_ids: [id],
  enabled: true,
  ...over,
});
const net = (addr: string) => ({ remote: { addr, prefix: 24 } });

const host = document.createElement("div");
let dispose = () => {};
let listed: StoredRule[];
let active: string;
let change: (name: string, args: Record<string, unknown>) => Promise<unknown>;

beforeEach(async () => {
  vi.useFakeTimers();
  listed = [];
  active = "Home";
  change = async () => undefined;
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name === "list_rules") return structuredClone(listed);
    if (name === "get_profiles") return { profiles: [{ name: "Home", networks: [] }], manual: null, active, network: null, mode: "notify" };
    if (name.startsWith("rule_")) return change(name, args as Record<string, unknown>);
    return null;
  });
  await refreshProfiles();
  document.body.append(host);
  dispose = render(DrillPanel, host);
});
afterEach(() => {
  closeDrill();
  dispose();
  host.remove();
  vi.mocked(invoke).mockReset();
  vi.useRealTimers();
});

const settle = () => vi.advanceTimersByTimeAsync(0);
const open = async (...rules: StoredRule[]) => {
  listed = rules;
  openAppRules(APP);
  await settle();
};
const entries = () => Array.from(host.querySelectorAll<HTMLElement>(".rule-entry"));
const button = (text: string) =>
  Array.from(host.querySelectorAll("button")).find((b) => b.textContent === text || b.getAttribute("aria-label") === text)!;
const field = () => host.querySelector<HTMLInputElement>(".rule-entry input");
const press = (target: EventTarget, key: string) =>
  target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
const reads = () => vi.mocked(invoke).mock.calls.filter(([name]) => name === "list_rules").length;
const typeNote = async (label: string, text: string) => {
  button(label).click();
  await settle();
  field()!.value = text;
};

it("lists only this app's rules, whole-app ones first, with scope, lifetime and state", async () => {
  await open(
    stored(1, { scope: net("203.0.113.0"), lifetime: { kind: "until_restart" } }),
    stored(2, { app: "c:\\apps\\other.exe" }),
    stored(3, { app: APP.toUpperCase(), action: "allow", direction: "inbound" }, { enabled: false }),
    stored(4, { profile: "Work", scope: { protocol: "udp" } }),
    stored(5, { profile: "Home", scope: { ports: { start: 443, end: 443 } } }),
  );
  expect(host.querySelector("h3")?.textContent).toBe("game.exe");
  expect(host.querySelector(".sub")?.textContent).toBe("Rules for this app");
  expect(entries().map((entry) => entry.querySelector(".decision-mark")?.textContent)).toEqual([
    "allow in", "block out", "block out", "block out",
  ]);
  expect(entries().map((entry) => entry.querySelector("b")?.textContent)).toEqual([
    "All traffic", "203.0.113.0/24", "UDP · Work profile", "Port 443 · Home profile",
  ]);
  expect(entries().map((entry) => entry.querySelector("small")?.textContent)).toEqual([
    "Permanent · paused", "Until restart", "Permanent · profile not active", "Permanent",
  ]);
});

it("counts what each block rule has stopped, and nothing for allow rules", async () => {
  const at = new Date(2026, 11, 23, 14, 2).getTime();
  await open(
    stored(1, {}, { blocked: { count: 12, last_ms: at } }),
    stored(2, { direction: "inbound" }, { blocked: { count: 1, last_ms: at } }),
    stored(3, { scope: net("203.0.113.0") }, { blocked: null }),
    stored(4, { scope: net("198.51.100.0"), action: "allow" }),
  );
  const [many, once, none, allow] = entries().map((entry) => entry.textContent);
  expect(many).toContain(`Blocked 12 times, last on ${momentLabel(at, "minute")}`);
  expect(once).toContain(`Blocked once, on ${momentLabel(at, "minute")}`);
  expect(none).toContain("No blocks counted yet");
  expect(allow).not.toMatch(/block(ed|s)/i);
});

it("says in words which rule wins, and shows notes as plain text", async () => {
  await open(
    stored(1),
    stored(2, { action: "allow", profile: "Home" }, { overridden: { by: 1, fully: true } }),
    stored(3, { action: "allow", profile: "Work", label: "<b>printer</b> & scanner" }, { overridden: { by: 1, fully: false } }),
  );
  const conflicts = entries().map((entry) => entry.querySelector(".rule-conflict")?.textContent);
  expect(conflicts).toEqual([
    undefined,
    "No effect. A block rule for all traffic decides this traffic.",
    "Partly overridden by the block rule for all traffic.",
  ]);
  // the host names an element by its text only when that is all it holds
  expect(entries()[1].querySelector(".rule-conflict span")?.childElementCount).toBe(0);
  expect(entries()[2].querySelector(".rule-note")?.textContent).toBe("<b>printer</b> & scanner");
  expect(entries()[2].querySelector(".rule-note b")).toBeNull();
});

it("adds a note on Enter, trimmed, and hands the focus back to the button", async () => {
  await open(stored(7));
  expect(document.activeElement).toBe(button("close"));
  await typeNote("Add note", "  sends too much  ");
  expect(document.activeElement).toBe(field());
  expect(field()!.getAttribute("aria-label")).toBe("Note");
  expect(field()!.maxLength).toBe(200);

  const saving = Promise.withResolvers<void>();
  change = async (_name, args) => {
    await saving.promise;
    listed = [stored(7, { label: args.note as string })];
  };
  press(field()!, "Enter");
  await settle();
  expect(invoke).toHaveBeenCalledWith("rule_set_note", { id: 7, note: "sends too much" });
  expect([field()!.disabled, button("Save").disabled, button("Cancel").disabled]).toEqual([true, true, true]);

  saving.resolve();
  await settle();
  expect(field()).toBeNull();
  expect(host.querySelector(".rule-note")?.textContent).toBe("sends too much");
  expect(document.activeElement).toBe(button("Edit note"));
});

it("clears an emptied note, and saves nothing when the text is the same", async () => {
  await open(stored(7, { label: "old" }));
  await typeNote("Edit note", " old ");
  // left to its default, Enter would click the button the focus moves to
  expect(press(field()!, "Enter")).toBe(false);
  expect(field()).toBeNull();
  expect(invoke).not.toHaveBeenCalledWith("rule_set_note", expect.anything());

  button("Edit note").click();
  expect(field()!.value).toBe("old");
  field()!.value = "  ";
  button("Save").click();
  await settle();
  expect(invoke).toHaveBeenCalledWith("rule_set_note", { id: 7, note: null });
});

it("cancels the edit on Escape without closing the panel, wherever the focus is", async () => {
  await open(stored(7, { label: "keep" }));
  for (const target of [() => field()!, () => button("Save"), () => document.body]) {
    await typeNote("Edit note", "changed");
    press(target(), "Escape");
    expect(field()).toBeNull();
    expect(drill()).not.toBeNull();
    expect(host.querySelector(".rule-note")?.textContent).toBe("keep");
    expect(document.activeElement).toBe(button("Edit note"));
  }
  button("Edit note").click();
  button("Cancel").click();
  expect(document.activeElement).toBe(button("Edit note"));
  press(button("Edit note"), "Escape");
  expect(drill()).toBeNull();
});

it("keeps the panel and the text while saving, and shows why a save failed", async () => {
  await open(stored(7));
  await typeNote("Add note", "try this");
  const saving = Promise.withResolvers<void>();
  change = () => saving.promise;
  button("Save").click();
  press(document.body, "Escape");
  expect(field()!.value).toBe("try this");

  saving.reject("engine offline");
  await settle();
  expect(entries()[0].querySelector('[role="alert"]')?.textContent).toBe("engine offline");
  expect([field()!.value, field()!.disabled]).toEqual(["try this", false]);
  press(field()!, "Escape");
  expect(entries()[0].querySelector('[role="alert"]')).toBeNull();
});

it("refreshes on open and every 10 seconds while visible, without touching an edit", async () => {
  await open(stored(1), stored(7, { label: "old", scope: net("203.0.113.0") }));
  expect(reads()).toBe(1);
  button("Edit note").click();
  const input = field()!;
  input.value = "half typed";
  input.setSelectionRange(4, 4);

  listed = [stored(1, {}, { blocked: { count: 3, last_ms: 0 } }), stored(7, { label: "new", scope: net("203.0.113.0") }), stored(8, { direction: "inbound" })];
  await vi.advanceTimersByTimeAsync(10_000);
  expect(reads()).toBe(2);
  expect(entries()).toHaveLength(3);
  expect(entries()[0].textContent).toContain("Blocked 3 times");
  expect(field()).toBe(input);
  expect([input.value, input.selectionStart]).toEqual(["half typed", 4]);
  expect(document.activeElement).toBe(input);

  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(reads()).toBe(2);
  hidden.mockRestore();
  closeDrill();
  document.dispatchEvent(new Event("visibilitychange"));
  await vi.advanceTimersByTimeAsync(60_000);
  expect(reads()).toBe(2);
});

it("keeps a half-typed note when the rule is replaced by one of the other action", async () => {
  await open(stored(7, { label: "old" }));
  await typeNote("Edit note", "half typed");
  listed = [stored(8, { action: "allow", label: "old" })];
  await vi.advanceTimersByTimeAsync(10_000);
  expect(entries()[0].querySelector(".decision-mark")?.textContent).toBe("allow out");
  expect(field()!.value).toBe("half typed");
  button("Save").click();
  await settle();
  expect(invoke).toHaveBeenCalledWith("rule_set_note", { id: 8, note: "half typed" });
});

it("follows a network profile switch while it is open", async () => {
  await open(stored(1, { profile: "Work" }));
  expect(entries()[0].textContent).toContain("profile not active");
  active = "Work";
  await vi.advanceTimersByTimeAsync(10_000);
  expect(entries()[0].textContent).not.toContain("profile not active");
});

it("moves the focus to the next rule after a removal, or the one before at the end", async () => {
  await open(stored(1), stored(2, { scope: net("198.51.100.0") }), stored(3, { scope: net("203.0.113.0") }));
  change = async (_name, args) => { listed = listed.filter((rule) => rule.id !== args.id); };
  const removeButtons = () => entries().map((entry) => entry.querySelector<HTMLElement>('[aria-label="remove rule"]')!);
  for (const [at, next] of [[1, 1], [1, 0]]) {
    removeButtons()[at].focus();
    removeButtons()[at].click();
    await settle();
    expect(document.activeElement).toBe(removeButtons()[next]);
  }
});

it("removes a rule, keeps the focus in the panel, and says when none are left", async () => {
  await open(stored(7));
  change = async () => Promise.reject("declined");
  button("remove rule").focus();
  button("remove rule").click();
  await settle();
  expect(host.querySelector('[role="alert"]')?.textContent).toBe("declined");

  change = async () => { listed = []; };
  button("remove rule").click();
  await settle();
  expect(invoke).toHaveBeenLastCalledWith("list_rules");
  expect(entries()).toHaveLength(0);
  expect(host.querySelector("aside")?.textContent).toContain("No rules for this app");
  expect(document.activeElement).toBe(button("close"));
});
