import { invoke } from "./host";
import type { Alert } from "./alerts";

export type Feed = {
  id: string;
  name: string;
  kind: "ip" | "domain";
  // null for a list that can only be imported from a file
  url: string | null;
  enabled: boolean;
  entries: number;
  updated_ms: number | null;
  error: string | null;
};
export type FeedState = { feeds: Feed[]; auto_refresh: boolean; exceptions: string[] };

export const listFeeds = () => invoke<FeedState>("list_feeds");

const DAY_MS = 86_400_000;
// a refreshed list should be a day old; one imported by hand is allowed a week
const STALE_REFRESHED_DAYS = 3;
const STALE_IMPORTED_DAYS = 7;

// whether an enabled list is old enough to be missing current threats
export function isStale(feed: Feed, auto_refresh: boolean, nowMs: number): boolean {
  if (!feed.enabled || feed.updated_ms === null) return false;
  const days = auto_refresh && feed.url ? STALE_REFRESHED_DAYS : STALE_IMPORTED_DAYS;
  return nowMs - feed.updated_ms > days * DAY_MS;
}

// "today", "1 day", "12 days"
export function ageText(updatedMs: number, nowMs: number): string {
  const days = Math.floor(Math.max(0, nowMs - updatedMs) / DAY_MS);
  return days === 0 ? "today" : days === 1 ? "1 day ago" : `${days} days ago`;
}

export type FeedLookup = { feeds: string[]; exception: string | null };
export const lookupFeeds = (query: string) => invoke<FeedLookup>("feed_lookup", { query });

// one plain sentence for a lookup result
export function describeLookup(query: string, found: FeedLookup, feeds: Feed[]): string {
  const name = (id: string) => {
    const feed = feeds.find((f) => f.id === id);
    return feed ? `${feed.name}${feed.enabled ? "" : " (switched off)"}` : id;
  };
  if (found.feeds.length === 0) return `${query} is not on any loaded list.`;
  const listed = `${query} is on ${found.feeds.map(name).join(", ")}.`;
  return found.exception ? `${listed} The exception ${found.exception} lets it through.` : listed;
}

// the merged blocks in force as a text file in Downloads; returns its path
export async function exportRanges(): Promise<string> {
  const contents = await invoke<string>("feed_ranges");
  const header = "# Iris threat-feed blocks in force, exceptions removed, one CIDR per line\n";
  return invoke<string>("save_download", { name: "iris-blocked-ranges.txt", contents: header + contents });
}

export const addException = (entry: string) => invoke("feed_exception", { add: true, entry });
// whether an exception entry or a history host is an address or network rather than a name
export const isAddress = (entry: string): boolean => /^[\d.]+(\/\d+)?$/.test(entry) || entry.includes(":");

export const removeException = (entry: string) => invoke("feed_exception", { add: false, entry });

// the address or host a threat-feed alert names, for its "Allow" button.
// shortcut: reads the engine's own wording (monitor.rs feed_alerts); move to a
// structured alert kind if that wording ever has to change
export function feedAlertTarget(alert: Alert): string | null {
  const k = alert.kind;
  if (k.kind !== "plugin" || !k.source.startsWith("Threat feed")) return null;
  const m =
    /from reaching (\S+), an address on a threat feed$/.exec(k.message) ??
    /^Blocked (\S+), an address on a threat feed,/.exec(k.message) ??
    /looked up (\S+), which is on /.exec(k.message);
  return m ? m[1] : null;
}
