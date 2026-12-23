import { createMemo, createRoot, createSignal } from "solid-js";
import { invoke } from "./host";
import { logUnlessOffline } from "./errors";
import { fileName, pathKey } from "./path";

export interface KnownApp {
  app: string;
  name: string | null;
  last_seen: number;
  first_seen: number;
  /// whether the executable is still on disk; a rule cannot be enforced without it
  installed: boolean;
}

const [knownApps, setKnownApps] = createSignal<KnownApp[]>([]);
export { knownApps };

// built once per apps read, so a name per row is a lookup rather than a scan
const appsByKey = createRoot(() =>
  createMemo(() => {
    const byKey = new Map<string, KnownApp>();
    for (const app of knownApps()) {
      const key = pathKey(app.app);
      if (!byKey.has(key)) byKey.set(key, app);
    }
    return byKey;
  }),
);

/// the name an app shows under, from its version info when the engine has seen it
export function appName(path: string): string {
  return appsByKey().get(pathKey(path))?.name ?? fileName(path);
}

/// when Iris first saw the app on the network, if its inventory has been read
export function firstSeen(path: string): number | undefined {
  return appsByKey().get(pathKey(path))?.first_seen;
}

// A newer read supersedes the old one. Remember successful removals only
// until this read settles, since a later connection may see the app again.
let pendingRemovals: Set<string> | undefined;
export async function refreshKnownApps(): Promise<void> {
  const removed = new Set<string>();
  pendingRemovals = removed;
  try {
    const next = await invoke<KnownApp[]>("list_apps");
    if (pendingRemovals !== removed) return;
    if (!Array.isArray(next)) return;
    setKnownApps(removed.size ? next.filter((app) => !removed.has(app.app)) : next);
  } catch (error) {
    logUnlessOffline("list_apps", error);
  } finally {
    if (pendingRemovals === removed) pendingRemovals = undefined;
  }
}

// rejects with the engine's message, for the caller to show
export async function forgetKnownApp(path: string): Promise<void> {
  await invoke("forget_app", { path });
  pendingRemovals?.add(path);
  setKnownApps((apps) => apps.filter((app) => app.app !== path));
}

/// clear a whole group of apps in one engine round trip; returns how many went
export async function forgetKnownApps(paths: string[]): Promise<number> {
  if (paths.length === 0) return 0;
  const gone = new Set(paths);
  const removed = await invoke<number>("forget_apps", { paths });
  if (pendingRemovals) {
    for (const path of gone) pendingRemovals.add(path);
  }
  setKnownApps((apps) => apps.filter((app) => !gone.has(app.app)));
  return removed;
}
