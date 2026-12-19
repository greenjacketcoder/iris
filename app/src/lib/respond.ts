import { invoke } from "./host";
import { pathKey } from "./path";
import { addRule, blockApp, refreshRules, removeRule, rules } from "./rules";
import type { Alert, Flagged, WatchReason } from "./alerts";

// the checks whose alerts carry response actions
const RESPONDABLE: ReadonlySet<WatchReason> = new Set<WatchReason>([
  "suspicious_port",
  "beaconing",
  "dns_long_name",
  "dns_random_name",
  "dns_flood",
  "threat_feed",
  "threat_feed_domain",
]);

// alerts about a looked-up name rather than an address. Iris filters by
// address, so "block" on these means the app, or the addresses the name resolved to
const BY_NAME: ReadonlySet<WatchReason> = new Set<WatchReason>(["dns_long_name", "dns_random_name", "dns_flood", "threat_feed_domain"]);

export const ISOLATE_MINUTES = 60;

export interface Respondable {
  id: number;
  check: WatchReason;
  // none when the alert names no app; the app actions are then disabled
  app: string | null;
  // the flagged address, for "Block this address"
  addr: string | null;
  // the looked-up name, whose resolved addresses a DNS alert can block
  host: string | null;
  // the open TCP connection to cut, when the alert carries one
  conn: { localPort: number; remoteAddr: string; remotePort: number } | null;
  isolatedUntil: number | null;
  notIsolated: string | null;
}

// what a suspicious or threat-feed alert offers, or none for any other alert
export function respondable(alert: Alert): Respondable | null {
  const k = alert.kind;
  if (k.kind !== "watch" || !RESPONDABLE.has(k.reason)) return null;
  const d: Partial<Flagged> = k.detail ?? {};
  const byName = BY_NAME.has(k.reason);
  return {
    id: alert.id,
    check: k.reason,
    app: k.app,
    addr: byName ? null : (d.addr ?? null),
    host: byName ? (d.host ?? null) : null,
    conn:
      d.addr && d.local_port && d.remote_port
        ? { localPort: d.local_port, remoteAddr: d.addr, remotePort: d.remote_port }
        : null,
    isolatedUntil: d.isolated_until ?? null,
    notIsolated: d.not_isolated ?? null,
  };
}

const sameApp = (path: string) => (stored: { rule: { app: string } }) => pathKey(stored.rule.app) === pathKey(path);

// the timed blocks an isolation that lapses at `until` put in force
export const isolationRules = (path: string, until: number) =>
  rules().filter(
    (stored) =>
      sameApp(path)(stored) &&
      stored.rule.action === "block" &&
      stored.rule.lifetime?.kind === "until" &&
      stored.rule.lifetime.at_ms === until,
  );

// block all of the app's traffic both ways for an hour, as Protect's timed rules
export async function isolateApp(path: string): Promise<void> {
  await addRule(path, "outbound", "block", { minutes: ISOLATE_MINUTES });
  await addRule(path, "inbound", "block", { minutes: ISOLATE_MINUTES });
}

export const blockAppForever = (path: string) => blockApp(path);

// lift an automatic isolation: remove the timed rules it added
export async function undoIsolation(path: string, until: number): Promise<number> {
  await refreshRules();
  const found = isolationRules(path, until);
  for (const stored of found) await removeRule(stored.id);
  return found.length;
}

// block each address for every app, in both directions
export async function blockAddresses(addresses: string[]): Promise<void> {
  for (const entry of addresses) await invoke("address_block", { blocked: true, entry });
}

export const unblockAddress = (entry: string) => invoke("address_block", { blocked: false, entry });

// the addresses Iris saw `host` resolve to
export const resolvedAddresses = (host: string) => invoke<string[]>("host_addresses", { host });

export const killConnection = (conn: NonNullable<Respondable["conn"]>) => invoke("kill_connection", conn);

export interface Heuristics {
  bad_port: boolean;
  beaconing: boolean;
  dns_long_label: boolean;
  dns_random: boolean;
  dns_flood: boolean;
  quiet_localhost: boolean;
  fine: { app: string; check: WatchReason }[];
  isolate_bad_port: boolean;
  isolate_threat_feed: boolean;
}

export const getHeuristics = () => invoke<Heuristics>("heuristics");
export const setHeuristics = (heuristics: Heuristics) => invoke("set_heuristics", { heuristics });

// stop `check` flagging `app`. read fresh so a change made elsewhere is kept
export async function markFine(app: string, check: WatchReason): Promise<void> {
  const current = await getHeuristics();
  const fine = current.fine ?? [];
  if (fine.some((f) => f.check === check && pathKey(f.app) === pathKey(app))) return;
  await setHeuristics({ ...current, fine: [...fine, { app, check }] });
}

export async function removeFine(app: string, check: WatchReason): Promise<Heuristics> {
  const current = await getHeuristics();
  const next = { ...current, fine: (current.fine ?? []).filter((f) => !(f.check === check && pathKey(f.app) === pathKey(app))) };
  await setHeuristics(next);
  return next;
}

// the name each check goes by in Threats
export const CHECK_NAMES: Record<WatchReason, string> = {
  binary_changed: "App changed on disk",
  traffic_spike: "Traffic spike",
  new_host: "New destination",
  gateway_changed: "Gateway changed",
  quota: "Data quota",
  caps_paused: "Download caps",
  suspicious_port: "Known-bad ports",
  beaconing: "Regular check-ins",
  dns_long_name: "Very long DNS names",
  dns_random_name: "Random-looking names",
  dns_flood: "DNS floods",
  threat_feed: "Threat feed addresses",
  threat_feed_domain: "Threat feed domains",
  dns_changed: "DNS server changes",
  proxy_changed: "Proxy changes",
};
