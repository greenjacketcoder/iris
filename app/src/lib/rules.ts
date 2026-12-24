import { batch, createSignal } from "solid-js";
import { invoke } from "./host";
import { logUnlessOffline } from "./errors";
import { pathKey } from "./path";
import { refreshProfiles } from "./profiles";

export interface RuleScope {
  remote?: { addr: string; prefix: number } | null;
  ports?: { start: number; end: number } | null;
  protocol?: "tcp" | "udp" | null;
}
export type FirewallMode = "ask" | "notify" | "lockdown";
export type RuleLifetime =
  | { kind: "permanent" }
  | { kind: "until_restart" }
  | { kind: "until"; at_ms: number };
export interface Rule {
  app: string;
  direction: "inbound" | "outbound";
  action: "allow" | "block";
  label: string | null;
  scope?: RuleScope;
  lifetime?: RuleLifetime;
  profile?: string | null;
}

/// what the rule editor sends besides app, direction, and action
export interface RuleOptions {
  remote?: string;
  ports?: string;
  protocol?: "tcp" | "udp";
  /// minutes until it lapses; 0 lasts until the engine restarts
  minutes?: number;
  profile?: string;
}
export interface StoredRule {
  id: number;
  rule: Rule;
  filter_ids: number[];
  enabled: boolean;
  /// what this block rule has stopped so far
  blocked?: { count: number; last_ms: number } | null;
  /// the rule that wins over this one, for all of its traffic or part of it
  overridden?: { by: number; fully: boolean } | null;
}

const [rules, setRules] = createSignal<StoredRule[]>([]);
const [blockedApps, setBlockedApps] = createSignal<Set<string>>(new Set());
export { rules };

/// a rule over all of an app's traffic in its direction, the kind the Protect
/// matrix shows as that direction's decision
export const coversWholeApp = (rule: Rule): boolean =>
  !rule.scope?.remote && !rule.scope?.ports && !rule.scope?.protocol;

export const isPermanent = (rule: Rule): boolean => (rule.lifetime?.kind ?? "permanent") === "permanent";

/// whether the engine enforces the rule while `active` is the profile in force
export const appliesIn = (rule: Rule, active: string | null): boolean => !rule.profile || rule.profile === active;

export function describeScope(rule: Rule): string {
  const { remote, ports, protocol } = rule.scope ?? {};
  const parts = [
    remote && (remote.prefix === (remote.addr.includes(":") ? 128 : 32) ? remote.addr : `${remote.addr}/${remote.prefix}`),
    ports && (ports.start === ports.end ? `port ${ports.start}` : `ports ${ports.start}-${ports.end}`),
    protocol?.toUpperCase(),
  ].filter(Boolean);
  if (rule.profile) parts.push(`${rule.profile} profile`);
  return parts.length ? parts.join(" · ") : "all traffic";
}

export function describeLifetime(rule: Rule, now = Date.now()): string {
  const lifetime = rule.lifetime ?? { kind: "permanent" };
  if (lifetime.kind === "permanent") return "permanent";
  if (lifetime.kind === "until_restart") return "until restart";
  const minutes = Math.max(0, Math.ceil((lifetime.at_ms - now) / 60_000));
  return minutes >= 120 ? `${Math.round(minutes / 60)} h left` : `${minutes} min left`;
}

/// what the rule that wins over this one takes from it, "" when none does
export function describeConflict(stored: StoredRule): string {
  if (!stored.overridden) return "";
  const { by, fully } = stored.overridden;
  // only a rule with the other action can win, so that much is known even
  // after the winner has left the list
  const allowWins = stored.rule.action === "block";
  const winner = rules().find((other) => other.id === by);
  const scope = winner ? ` for ${describeScope(winner.rule)}` : "";
  return fully
    ? `No effect. ${allowWins ? "An allow" : "A block"} rule${scope} decides this traffic.`
    : `Partly overridden by the ${allowWins ? "allow" : "block"} rule${scope}.`;
}

/// the conflicts among these rules in a few words, "" when there are none
export function conflictSummary(list: StoredRule[]): string {
  const fully = list.filter((stored) => stored.overridden?.fully).length;
  if (fully) return fully === 1 ? "1 rule has no effect" : `${fully} rules have no effect`;
  const partly = list.filter((stored) => stored.overridden).length;
  if (partly) return partly === 1 ? "1 rule is partly overridden" : `${partly} rules are partly overridden`;
  return "";
}

// A delayed reply from an older connection must not overwrite a newer read.
let latestRulesRead = 0;
export async function refreshRules(): Promise<void> {
  const read = ++latestRulesRead;
  let next: StoredRule[];
  try {
    next = await invoke<StoredRule[]>("list_rules");
  } catch (error) {
    logUnlessOffline("list_rules", error);
    return;
  }
  if (read !== latestRulesRead) return;
  const blocked = new Set<string>();
  for (const r of next) {
    if (r.enabled && r.rule.action === "block" && coversWholeApp(r.rule)) {
      blocked.add(r.rule.app);
    }
  }
  batch(() => {
    setRules(next);
    setBlockedApps(blocked);
  });
}

/// how often a view of the rules reads them again: block counts rise, timed
/// rules lapse and the network changes without the app doing anything
export const RULES_REFRESH_MS = 10_000;

/// the rules, with the profile in force that their conflicts are for
export const refreshRulesAndProfile = () => void Promise.all([refreshRules(), refreshProfiles()]);

/// is there an enabled block rule covering this app path?
export function isBlocked(path: string): boolean {
  return blockedApps().has(pathKey(path));
}

const blocksOnly = (rule: Rule, addr: string): boolean => {
  const { remote, ports, protocol } = rule.scope ?? {};
  return remote?.addr === addr && remote.prefix === (addr.includes(":") ? 128 : 32) && !ports && !protocol;
};

/// does each address have an enabled outbound block rule of its own for this app?
export function blocksHosts(path: string, addresses: string[]): boolean {
  const p = pathKey(path);
  return (
    addresses.length > 0 &&
    addresses.every((addr) =>
      rules().some(
        (r) =>
          r.enabled &&
          pathKey(r.rule.app) === p &&
          r.rule.direction === "outbound" &&
          r.rule.action === "block" &&
          !r.rule.profile &&
          blocksOnly(r.rule, addr),
      ),
    )
  );
}

/// one outbound block rule per address not blocked yet, so a name that resolved
/// to several hosts is blocked at each
export async function blockHosts(path: string, addresses: string[]): Promise<void> {
  try {
    for (const remote of addresses.filter((addr) => !blocksHosts(path, [addr]))) {
      await invoke("rule_add", { path, direction: "outbound", action: "block", options: { remote } });
    }
  } finally {
    await refreshRules();
  }
}

// rule mutations are privileged and only accepted over the admin endpoint
export async function addRule(
  path: string,
  direction: "inbound" | "outbound",
  action: "allow" | "block",
  options?: RuleOptions,
): Promise<void> {
  await invoke("rule_add", { path, direction, action, options });
  await refreshRules();
}

export interface RateCap {
  app: string;
  up_bytes_per_sec: number | null;
  down_bytes_per_sec: number | null;
}

const [caps, setCaps] = createSignal<RateCap[]>([]);
const [capsByKey, setCapsByKey] = createSignal<Map<string, RateCap>>(new Map());
export { caps };

export function capFor(path: string): RateCap | undefined {
  return capsByKey().get(pathKey(path));
}

export async function refreshCaps(): Promise<void> {
  let next: RateCap[];
  try {
    next = await invoke<RateCap[]>("list_caps");
  } catch (error) {
    logUnlessOffline("list_caps", error);
    return;
  }
  const map = new Map<string, RateCap>();
  for (const cap of next) map.set(pathKey(cap.app), cap);
  batch(() => {
    setCaps(next);
    setCapsByKey(map);
  });
}

/// cap an app's upload and download in bytes per second, lifting each with null
export async function setCap(path: string, upBytesPerSec: number | null, downBytesPerSec: number | null): Promise<void> {
  try {
    await invoke("set_cap", { path, upBytesPerSec, downBytesPerSec });
  } finally {
    await refreshCaps();
  }
}

export async function blockApp(path: string): Promise<void> {
  await invoke("rule_add", { path, direction: "outbound", action: "block" });
  await refreshRules();
}

/// take rules out of force. a permanent one with a note is paused, so blocking
/// or allowing again brings the note back. the rest go, one already paused too
export async function liftRules(list: StoredRule[]): Promise<void> {
  // one round trip per rule, but never leave a half-finished unblock behind:
  // a failure on the second rule (engine restart, declined prompt) must still
  // report, and the caller's catch shows it
  try {
    for (const { id, rule, enabled } of list) {
      if (enabled && rule.label && isPermanent(rule)) await invoke("rule_set_enabled", { id, enabled: false });
      else await invoke("rule_remove", { id });
    }
  } finally {
    await refreshRules();
  }
}

export async function unblockApp(path: string): Promise<void> {
  const p = pathKey(path);
  await liftRules(
    rules().filter((r) => r.enabled && r.rule.action === "block" && pathKey(r.rule.app) === p && coversWholeApp(r.rule)),
  );
}

export async function removeRule(id: number): Promise<void> {
  await invoke("rule_remove", { id });
  await refreshRules();
}

/// save why a rule exists; null clears it
export async function setRuleNote(id: number, note: string | null): Promise<void> {
  await invoke("rule_set_note", { id, note });
  await refreshRules();
}
