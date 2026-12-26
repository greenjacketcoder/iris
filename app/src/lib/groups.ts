import { createSignal } from "solid-js";
import type { BackupPreview } from "./backup";
import { logUnlessOffline } from "./errors";
import { invoke } from "./host";
import { pathKey } from "./path";
import { coversWholeApp, isPermanent, type Rule, type StoredRule } from "./rules";

export type AppGroup = { name: string; apps: string[] };
/// null takes the rules out of force, the Open of the Protect table
export type GroupAction = Rule["action"] | null;

const [groups, setGroups] = createSignal<AppGroup[]>([]);
export { groups };

export async function refreshGroups(): Promise<void> {
  try {
    const next = await invoke<AppGroup[]>("list_groups");
    if (Array.isArray(next)) setGroups(next);
  } catch (error) {
    logUnlessOffline("list_groups", error);
  }
}

export async function saveGroups(next: AppGroup[]): Promise<void> {
  try {
    await invoke("save_groups", { groups: next });
  } finally {
    await refreshGroups();
  }
}

/// put `next` in the place of the group named `old`. without an old one it is
/// added, without a next one the old one goes. it starts from the saved list,
/// so a change made elsewhere is kept
export async function replaceGroup(old: string | null, next: AppGroup | null): Promise<void> {
  const saved = await invoke<AppGroup[]>("list_groups");
  const at = saved.findIndex((group) => group.name === old);
  const added = next ? [next] : [];
  await saveGroups(at < 0 ? [...saved, ...added] : saved.toSpliced(at, 1, ...added));
}

/// what the action would do to the rules; restoreBackup applies it
export const previewGroup = (name: string, action: GroupAction) =>
  invoke<BackupPreview>("group_preview", { name, action });

/// "4 apps · 2 blocked, 1 allowed", from the rules a group action sets
export function groupSummary(group: AppGroup, rules: StoredRule[]): string {
  const apps = new Set(group.apps.map(pathKey));
  const count = (action: Rule["action"]) =>
    rules.filter(
      ({ enabled, rule }) =>
        enabled &&
        rule.action === action &&
        rule.direction === "outbound" &&
        !rule.profile &&
        isPermanent(rule) &&
        coversWholeApp(rule) &&
        apps.has(pathKey(rule.app)),
    ).length;
  const [blocked, allowed] = [count("block"), count("allow")];
  const decided = [blocked && `${blocked} blocked`, allowed && `${allowed} allowed`].filter(Boolean).join(", ");
  return [`${apps.size} ${apps.size === 1 ? "app" : "apps"}`, decided].filter(Boolean).join(" · ");
}
