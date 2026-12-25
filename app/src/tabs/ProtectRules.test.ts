// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { closeDrill, drill } from "../lib/drill";
import { invoke } from "../lib/host";
import { refreshKnownApps } from "../lib/apps";
import { refreshRules, type Rule, type StoredRule } from "../lib/rules";
import { Protect } from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

const stored = (id: number, app: string, rule: Partial<Rule> = {}, over: Partial<StoredRule> = {}): StoredRule => ({
  id,
  rule: { app, direction: "outbound", action: "block", label: null, ...rule },
  filter_ids: [id],
  enabled: true,
  ...over,
});
const scope = { remote: { addr: "203.0.113.0", prefix: 24 } };

const root = document.createElement("div");
let dispose: () => void;
let listed: StoredRule[];
let active: string | null;

beforeEach(async () => {
  active = null;
  listed = [
    stored(1, "/plain"),
    stored(2, "/none"),
    stored(3, "/none", { action: "allow", profile: "Home", label: "guest wifi" }, { overridden: { by: 2, fully: true } }),
    stored(4, "/part", { scope }),
    stored(5, "/part", { action: "allow", scope: { ...scope, protocol: "tcp" } }, { overridden: { by: 4, fully: false } }),
  ];
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_rules") return structuredClone(listed);
    if (name === "list_caps") return [];
    if (name === "get_profiles") return { profiles: [{ name: "Home", networks: [] }], manual: null, active, network: null, mode: "notify" };
    if (name === "list_apps") return ["/plain", "/none", "/part", "/free"].map((app) => ({ app, name: null, installed: true, last_seen: Date.now(), first_seen: 1 }));
    return null;
  });
  await refreshRules();
  await refreshKnownApps();
  document.body.append(root);
  dispose = render(Protect, root);
});
afterEach(() => {
  closeDrill();
  dispose();
  root.remove();
  vi.useRealTimers();
});

const rulesButton = (app: string) => root.querySelector<HTMLButtonElement>(`[aria-label^="rules for ${app}"]`);

it("opens an app's rules from its row, and marks the button when one of them loses", () => {
  expect(rulesButton("free")).toBeNull();
  expect([rulesButton("plain")!.title, rulesButton("plain")!.classList.contains("warn")]).toEqual(["Rules", false]);
  expect([rulesButton("none")!.title, rulesButton("none")!.classList.contains("warn")]).toEqual(["1 rule has no effect", true]);
  expect([rulesButton("part")!.title, rulesButton("part")!.classList.contains("warn")]).toEqual(["1 rule is partly overridden", true]);
  // the host reads out only the name, not the title
  expect(rulesButton("plain")!.getAttribute("aria-label")).toBe("rules for plain");
  expect(rulesButton("none")!.getAttribute("aria-label")).toBe("rules for none, 1 rule has no effect");
  // the mark is a different icon, not only a different colour
  expect(rulesButton("none")!.innerHTML).not.toBe(rulesButton("plain")!.innerHTML);
  rulesButton("none")!.click();
  expect(drill()).toEqual({ kind: "rules", path: "/none" });
});

it("counts the rules with no effect in the Rules gauge", async () => {
  const caption = () => root.querySelectorAll(".protect-caption")[2].textContent;
  expect(caption()).toBe("1 rule has no effect");
  listed = listed.map((rule) => ({ ...rule, overridden: null }));
  await refreshRules();
  expect(caption()).toBe("inbound and outbound decisions");
});

it("shows notes and conflicts in the scoped list and keeps the focus there across a refresh", async () => {
  const rows = () => Array.from(root.querySelectorAll(".scoped-rule"));
  expect(rows().map((row) => row.querySelector(".rule-note")?.textContent)).toEqual(["guest wifi", undefined, undefined]);
  expect(rows().map((row) => row.querySelector(".rule-conflict")?.textContent)).toEqual([
    "No effect. A block rule for all traffic decides this traffic.",
    undefined,
    "Partly overridden by the block rule for 203.0.113.0/24.",
  ]);
  const remove = rows()[0].querySelector<HTMLButtonElement>('[aria-label="remove rule"]')!;
  remove.focus();
  await refreshRules();
  expect(document.activeElement).toBe(remove);
});

it("exports each rule's note and profile but not its count or conflict", async () => {
  listed[2].blocked = { count: 4, last_ms: 5 };
  await refreshRules();
  root.querySelector<HTMLButtonElement>('[title="Export rules"]')!.click();
  await vi.waitFor(() => expect(invoke).toHaveBeenCalledWith("save_download", expect.anything()));
  const [, args] = vi.mocked(invoke).mock.calls.find(([name]) => name === "save_download")!;
  const saved = JSON.parse((args as { contents: string }).contents);
  expect(saved).toHaveLength(5);
  expect(saved[2]).toEqual({
    app: "/none", direction: "outbound", action: "allow", label: "guest wifi", profile: "Home", enabled: true,
  });
});

it("rereads the rules and the profile in force while it is on screen", async () => {
  vi.useFakeTimers();
  dispose();
  dispose = render(Protect, root);
  await vi.advanceTimersByTimeAsync(0);
  root.querySelector<HTMLButtonElement>(".protect-command button.btn")!.click();
  const home = () => Array.from(root.querySelectorAll<HTMLButtonElement>('[aria-label="profile"] button')).find((b) => b.textContent === "Home")!;
  const focused = home();
  focused.focus();
  expect(rulesButton("none")!.title).toBe("1 rule has no effect");

  // away from home the allow rule is not in force, so nothing overrides it
  active = "Work";
  listed = listed.map((rule) => ({ ...rule, overridden: null }));
  await vi.advanceTimersByTimeAsync(10_000);
  expect(rulesButton("none")!.title).toBe("Rules");
  // a read rebuilds nothing under the focus
  expect(home()).toBe(focused);
  expect(document.activeElement).toBe(focused);
});

it("pauses a block with a note when Internet goes back on, and brings it back when it goes off", async () => {
  listed = [stored(1, "/plain", { label: "off on school nights" })];
  await refreshRules();
  const answer = vi.mocked(invoke).getMockImplementation()!;
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name === "rule_set_enabled") listed = listed.map((rule) => ({ ...rule, enabled: (args as { enabled: boolean }).enabled }));
    return answer(name, args);
  });
  const internet = () => root.querySelector<HTMLButtonElement>('[role="switch"][aria-label$="for plain"]')!;
  const outbound = () => root.querySelector<HTMLSelectElement>('select[aria-label^="outbound rule for plain"]')!;
  expect(outbound().value).toBe("block");
  internet().click();
  await vi.waitFor(() => expect(outbound().value).toBe("paused"));
  expect(internet().getAttribute("aria-checked")).toBe("true");
  expect(invoke).not.toHaveBeenCalledWith("rule_remove", expect.anything());

  await vi.waitFor(() => expect(internet().disabled).toBe(false));
  internet().click();
  await vi.waitFor(() => expect(invoke).toHaveBeenCalledWith("rule_add", { path: "/plain", direction: "outbound", action: "block" }));
});

it("imports a file only after its preview is confirmed, then shows the new rules", async () => {
  const answer = vi.mocked(invoke).getMockImplementation()!;
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name === "backup_open") {
      return { id: 9, notes: [], sections: [{ title: "Rules", changes: [{ what: "new", path: "/new", before: null, after: "Block" }] }] };
    }
    if (name === "backup_restore") listed = [stored(9, "/new")];
    return answer(name, args);
  });
  const importButton = root.querySelector<HTMLButtonElement>('[title="Import rules"]')!;
  const dialog = () => root.querySelector('[role="dialog"]');
  importButton.click();
  await vi.waitFor(() => expect(dialog()?.textContent).toContain("/new"));
  expect(invoke).not.toHaveBeenCalledWith("backup_restore", expect.anything());
  Array.from(dialog()!.querySelectorAll("button")).find((b) => b.textContent === "Restore")!.click();
  await vi.waitFor(() => expect(root.querySelector(".tool-note")?.textContent).toBe("Restored from the file."));
  expect(invoke).toHaveBeenCalledWith("backup_restore", { id: 9 });
  expect(dialog()).toBeNull();
  expect(rulesButton("new")).not.toBeNull();
  expect(document.activeElement).toBe(importButton);
});
