import { createSignal } from "solid-js";
import { setEngineTask } from "./engine";
import { refreshGroups } from "./groups";
import { invoke } from "./host";
import { refreshProfiles } from "./profiles";
import { refreshQuotas } from "./quota";
import { refreshCaps, refreshRules } from "./rules";

// null before is an addition, null after a removal, both set a change
export type BackupChange = { what: string; path: string | null; before: string | null; after: string | null };
export type BackupSection = { title: string; changes: BackupChange[] };
export type BackupPreview = { id: number; sections: BackupSection[]; notes: string[] };

// moves after every restore, so a view that keeps its own copy of a restored
// setting reads it again instead of showing, or saving back, the old one
const [restores, setRestores] = createSignal(0);
export { restores };

// local time to the second, so a backup never lands on an earlier one
export function backupName(now: Date): string {
  const local = new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString();
  return `iris-settings-${local.slice(0, 19).replace("T", "-").replaceAll(":", "")}.json`;
}

/// the settings as a file in Downloads; returns its path
export async function saveBackup(): Promise<string> {
  const contents = await invoke<string>("settings_backup");
  return invoke<string>("save_download", { name: backupName(new Date()), contents });
}

/// asks for a file; null when the picker was cancelled
export const openBackup = () => invoke<BackupPreview | null>("backup_open");

export async function restoreBackup(id: number): Promise<void> {
  setEngineTask("backup");
  try {
    await invoke("backup_restore", { id });
  } finally {
    await Promise.all([refreshRules(), refreshProfiles(), refreshCaps(), refreshQuotas(), refreshGroups()]);
    setRestores((count) => count + 1);
    setEngineTask("");
  }
}
