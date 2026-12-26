// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { refreshKnownApps } from "../lib/apps";
import type { BackupPreview } from "../lib/backup";
import { groupSummary, refreshGroups, type AppGroup } from "../lib/groups";
import { invoke } from "../lib/host";
import { refreshRules, type Rule, type StoredRule } from "../lib/rules";
import { Protect } from "./Protect";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

const stored = (id: number, app: string, rule: Partial<Rule> = {}, enabled = true): StoredRule => ({
  id,
  rule: { app, direction: "outbound", action: "block", label: null, ...rule },
  filter_ids: [id],
  enabled,
});
const preview: BackupPreview = {
  id: 7,
  notes: [],
  sections: [{ title: "Rules", changes: [{ what: "doom, outbound", path: "/doom", before: null, after: "Block" }] }],
};

const root = document.createElement("div");
let dispose: () => void;
let saved: AppGroup[];
let listed: StoredRule[];
let known: string[];
let previewed: () => Promise<BackupPreview>;
let restore: () => Promise<null>;

beforeEach(async () => {
  saved = [{ name: "Games", apps: ["/doom", "/gone"] }, { name: "Work", apps: ["/mail"] }];
  listed = [];
  known = ["/mail", "/doom", "/chat"];
  previewed = async () => preview;
  restore = async () => {
    listed = [stored(1, "/doom")];
    return null;
  };
  vi.mocked(invoke).mockReset().mockImplementation(async (name, args) => {
    switch (name) {
      case "list_groups": return structuredClone(saved);
      case "save_groups": saved = (args as { groups: AppGroup[] }).groups; return null;
      case "group_preview": return previewed();
      case "backup_restore": return restore();
      case "list_rules": return structuredClone(listed);
      case "list_caps": return [];
      case "list_apps": return known.map((app) => ({ app, name: null, installed: true, last_seen: Date.now(), first_seen: 1 }));
      default: return null;
    }
  });
  await Promise.all([refreshRules(), refreshKnownApps(), refreshGroups()]);
  document.body.append(root);
  dispose = render(Protect, root);
});
afterEach(() => {
  dispose();
  root.remove();
});

const panel = () => root.querySelector<HTMLElement>(".app-groups");
const dialog = () => root.querySelector<HTMLElement>('[role="dialog"]');
const button = (label: string) =>
  Array.from(root.querySelectorAll<HTMLButtonElement>(".protect-command button, .app-groups button")).find(
    (b) => (b.getAttribute("aria-label") ?? b.textContent!.trim()) === label,
  )!;
const field = (label: string) => root.querySelector<HTMLInputElement>(`input[aria-label="${label}"]`)!;
const type = (label: string, value: string) => {
  field(label).value = value;
  field(label).dispatchEvent(new Event("input", { bubbles: true }));
};
const lines = () => Array.from(root.querySelectorAll<HTMLLabelElement>(".app-groups .picker-row"));
const line = (path: string) => lines().find((row) => row.querySelector("small")!.textContent === path)!;
const calls = (command: string) => vi.mocked(invoke).mock.calls.filter(([name]) => name === command);

it("counts only the rules a group action sets", () => {
  const group = { name: "Games", apps: ["/a", "/b", "/c", "/d"] };
  const rules = [
    stored(1, "/a"),
    stored(2, "/B"),
    stored(3, "/c", { action: "allow" }),
    stored(4, "/other"),
    stored(5, "/d", {}, false),
    stored(6, "/d", { direction: "inbound" }),
    stored(7, "/d", { profile: "Home" }),
    stored(8, "/d", { lifetime: { kind: "until_restart" } }),
    stored(9, "/d", { scope: { protocol: "tcp" } }),
  ];
  expect(groupSummary(group, rules)).toBe("4 apps · 2 blocked, 1 allowed");
  expect(groupSummary({ name: "One", apps: ["/x"] }, rules)).toBe("1 app");
});

it("shows no panel until the first group is made, and keeps a chosen app the search hides", async () => {
  saved = [];
  await refreshGroups();
  expect(panel()).toBeNull();

  button("New group").click();
  expect(document.activeElement).toBe(field("Group name"));
  type("Group name", " Chat ");
  line("/chat").click();
  type("Search apps to add", "MAIL");
  expect(lines().map((row) => row.querySelector("small")!.textContent)).toEqual(["/mail"]);
  line("/mail").click();
  button("Save").click();

  await vi.waitFor(() => expect(dialog()).toBeNull());
  expect(saved).toEqual([{ name: "Chat", apps: ["/chat", "/mail"] }]);
  expect(panel()!.textContent).toContain("Chat2 apps");
  expect(document.activeElement).toBe(button("New group"));
});

it("edits one group and keeps a change made elsewhere to the others", async () => {
  button("Edit Games").click();
  // its own apps lead, also the one Iris no longer knows
  expect(lines().map((row) => [row.querySelector("small")!.textContent, row.querySelector("input")!.checked])).toEqual([
    ["/doom", true], ["/gone", true], ["/chat", false], ["/mail", false],
  ]);
  saved = [...saved, { name: "Elsewhere", apps: ["/x"] }];
  type("Group name", " Play  time ");
  line("/gone").click();
  button("Save").click();

  await vi.waitFor(() => expect(dialog()).toBeNull());
  expect(saved).toEqual([
    { name: "Play time", apps: ["/doom"] },
    { name: "Work", apps: ["/mail"] },
    { name: "Elsewhere", apps: ["/x"] },
  ]);
  expect(document.activeElement).toBe(button("Edit Play time"));
  expect(calls("group_preview")).toEqual([]);
});

it("keeps the editor open with the reason when saving fails, and cancels on Escape", async () => {
  const answer = vi.mocked(invoke).getMockImplementation()!;
  vi.mocked(invoke).mockImplementation((name, args) =>
    name === "save_groups" ? Promise.reject("There is already a group named Work.") : answer(name, args),
  );
  button("Edit Games").click();
  type("Group name", "Work");
  button("Save").click();
  await vi.waitFor(() => expect(dialog()!.querySelector('[role="alert"]')?.textContent).toBe("There is already a group named Work."));
  expect(field("Group name").value).toBe("Work");

  field("Group name").dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
  expect(dialog()).toBeNull();
  expect(document.activeElement).toBe(button("Edit Games"));
});

it("asks once before it deletes a group", async () => {
  button("Edit Games").click();
  button("Delete group").click();
  expect(dialog()!.querySelector('[role="alert"]')!.textContent).toContain("The rules of its apps stay as they are.");
  expect(saved).toHaveLength(2);
  button("Delete").click();

  await vi.waitFor(() => expect(dialog()).toBeNull());
  expect(saved).toEqual([{ name: "Work", apps: ["/mail"] }]);
  expect(calls("rule_remove")).toEqual([]);
  expect(document.activeElement).toBe(button("New group"));
});

it("offers an app seen since Protect opened, and one only a rule names", async () => {
  known = [...known, "/new"];
  listed = [stored(1, "/ruled")];
  await refreshRules();
  button("New group").click();
  await vi.waitFor(() => expect(line("/new")).toBeDefined());
  expect(line("/ruled")).toBeDefined();
});

it("undoes the last step on Escape before it closes the editor", () => {
  const escape = () =>
    document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
  button("Edit Games").click();
  type("Group name", "Play");
  button("Delete group").click();
  expect(document.activeElement).toBe(button("Keep"));
  escape();
  expect(document.activeElement).toBe(button("Delete group"));
  expect(field("Group name").value).toBe("Play");

  type("Search apps to add", "mail");
  field("Search apps to add").focus();
  escape();
  expect(field("Search apps to add").value).toBe("");
  escape();
  expect(dialog()).toBeNull();
});

it("caps a long list and says how to narrow it", async () => {
  known = Array.from({ length: 101 }, (_, i) => `/app${i}`);
  await refreshKnownApps();
  button("New group").click();
  const status = () => dialog()!.querySelector('[role="status"]')!.textContent;
  expect(lines()).toHaveLength(100);
  expect(status()).toBe("0 apps chosen · Type to narrow the list");
  type("Search apps to add", "app10");
  expect(lines()).toHaveLength(2);
  expect(status()).toBe("0 apps chosen");
});

it("changes rules only after the preview is confirmed, one preview at a time", async () => {
  button("Block the apps in Games").click();
  await vi.waitFor(() => expect(panel()!.contains(dialog())).toBe(true));
  expect(calls("group_preview")).toEqual([["group_preview", { name: "Games", action: "block" }]]);
  expect(dialog()!.querySelector("h3")!.textContent).toBe('Block "Games"');
  expect(dialog()!.textContent).toContain("Nothing changes until you select Block.");
  expect(calls("backup_restore")).toEqual([]);
  expect(button("Allow the apps in Work").disabled).toBe(true);
  expect(root.querySelector<HTMLButtonElement>('[title="Import rules"]')!.disabled).toBe(true);

  button("Block").click();
  expect(dialog()!.textContent).toContain("Changing the rules.");
  expect(dialog()!.textContent).not.toContain("Restoring");
  await vi.waitFor(() => expect(root.querySelector(".tool-note")?.textContent).toBe('Block rules set for the apps in "Games".'));
  expect(calls("backup_restore")).toEqual([["backup_restore", { id: 7 }]]);
  expect(dialog()).toBeNull();
  expect(panel()!.textContent).toContain("2 apps · 1 blocked");
  expect(document.activeElement).toBe(button("Block the apps in Games"));
});

it("keeps a failure in the preview, and a preview that can't be made above the panel", async () => {
  restore = () => Promise.reject("Windows approval was declined, so nothing was changed.");
  button("Open the apps in Games").click();
  await vi.waitFor(() => expect(dialog()).not.toBeNull());
  expect(calls("group_preview")).toEqual([["group_preview", { name: "Games", action: null }]]);
  button("Open").click();
  await vi.waitFor(() => expect(dialog()!.querySelector('[role="alert"]')?.textContent).toContain("Windows approval was declined"));
  button("Cancel").click();
  expect(root.querySelector(".tool-note")).toBeNull();

  previewed = () => Promise.reject("engine offline");
  button("Block the apps in Games").click();
  await vi.waitFor(() => expect(root.querySelector(".tool-err")?.textContent).toBe("engine offline"));
  expect(document.activeElement).toBe(button("Block the apps in Games"));
});

it("keeps the preview and its error when the last group goes meanwhile", async () => {
  restore = () => {
    saved = [];
    return Promise.reject("Your settings changed since the preview.");
  };
  button("Block the apps in Games").click();
  await vi.waitFor(() => expect(dialog()).not.toBeNull());
  button("Block").click();
  await vi.waitFor(() => expect(dialog()!.querySelector('[role="alert"]')?.textContent).toContain("settings changed"));
  button("Cancel").click();
  expect(panel()).toBeNull();
  expect(button("New group").disabled).toBe(false);
});

it("has nothing to confirm when every app is already in that state", async () => {
  previewed = async () => ({ id: 8, notes: [], sections: [] });
  button("Allow the apps in Work").click();
  await vi.waitFor(() => expect(dialog()?.textContent).toContain("Nothing to change: every app in this group already has a permanent Allow rule."));
  expect(button("Allow").disabled).toBe(true);
});
