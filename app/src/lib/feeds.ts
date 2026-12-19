import { invoke } from "./host";
import type { Alert } from "./alerts";

export type Feed = {
  id: string;
  name: string;
  kind: "ip" | "domain" | "hash";
  // null for a list that can only be imported from a file
  url: string | null;
  enabled: boolean;
  entries: number;
  updated_ms: number | null;
  error: string | null;
  // added by the user by URL, so it can be removed
  custom: boolean;
};
export type FeedState = {
  feeds: Feed[];
  auto_refresh: boolean;
  exceptions: string[];
  // addresses and networks the user blocked for every app; older engines send none
  blocked?: string[];
};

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

// the most entries one bulk lookup may carry; the engine enforces it too
export const LOOKUP_BATCH_MAX = 500;

// the entries of a bulk lookup box: one per line, blank lines and # comments
// skipped. a string when there are too many
export function batchEntries(text: string): string[] | string {
  const entries = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
  return entries.length > LOOKUP_BATCH_MAX
    ? `${entries.length} entries; at most ${LOOKUP_BATCH_MAX} can be checked at once.`
    : entries;
}

// the engine answers each entry with its result or why it could not be checked
export type BatchAnswer = { Ok: FeedLookup } | { Err: string };
export const lookupMany = (queries: string[]) => invoke<BatchAnswer[]>("feed_lookup_many", { queries });

export type LookupRow = { entry: string; verdict: "listed" | "not listed" | "invalid" | "not checked"; detail: string };

const isHash = (entry: string) => /^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(entry);

// one table row per bulk lookup entry
export function lookupRows(entries: string[], answers: BatchAnswer[], feeds: Feed[]): LookupRow[] {
  const name = (id: string) => feeds.find((f) => f.id === id)?.name ?? id;
  return entries.map((entry, index) => {
    const answer = answers[index];
    if (!answer || "Err" in answer) {
      const why = answer ? answer.Err : "no answer from the engine";
      return { entry, verdict: isHash(entry) ? "not checked" : "invalid", detail: why };
    }
    const found = answer.Ok;
    if (found.feeds.length === 0) return { entry, verdict: "not listed", detail: "" };
    const lists = found.feeds.map(name).join(", ");
    return { entry, verdict: "listed", detail: found.exception ? `${lists}; the exception ${found.exception} lets it through` : lists };
  });
}

export const addCustomFeed = (url: string, kind: "ip" | "domain") => invoke("feed_add_custom", { url, kind });
export const removeCustomFeed = (id: string) => invoke("feed_remove_custom", { id });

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
  const feed =
    (k.kind === "plugin" && k.source.startsWith("Threat feed")) ||
    (k.kind === "watch" && (k.reason === "threat_feed" || k.reason === "threat_feed_domain"));
  if (!feed) return null;
  const m =
    /from reaching (\S+), an address on a threat feed$/.exec(k.message) ??
    /^Blocked (\S+), an address on a threat feed,/.exec(k.message) ??
    /looked up (\S+), which is on /.exec(k.message);
  return m ? m[1] : null;
}
