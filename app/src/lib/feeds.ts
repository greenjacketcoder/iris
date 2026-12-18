import { invoke } from "./host";
import type { Alert } from "./alerts";

export type Feed = {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  entries: number;
  updated_ms: number | null;
  error: string | null;
};
export type FeedState = { feeds: Feed[]; auto_refresh: boolean; exceptions: string[] };

export const listFeeds = () => invoke<FeedState>("list_feeds");

export const addException = (entry: string) => invoke("feed_exception", { add: true, entry });
export const removeException = (entry: string) => invoke("feed_exception", { add: false, entry });

// the address or host a threat-feed alert names, for its "Allow" button.
// shortcut: reads the engine's own wording (monitor.rs feed_alerts); move to a
// structured alert kind if that wording ever has to change
export function feedAlertTarget(alert: Alert): string | null {
  const k = alert.kind;
  if (k.kind !== "plugin" || !k.source.startsWith("Threat feed")) return null;
  const m =
    /from reaching (\S+), an address on a threat feed$/.exec(k.message) ??
    /^Blocked (\S+), an address on a threat feed,/.exec(k.message);
  return m ? m[1] : null;
}
