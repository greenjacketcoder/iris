import { createSignal } from "solid-js";
import { invoke, listen } from "./host";
import { logUnlessOffline } from "./errors";
import { fileName } from "./path";
import { sentence } from "./format";
import { engine } from "./engine";
import type { FirewallMode } from "./rules";

export type AlertKind =
  | {
      kind: "new_app";
      app: string;
      remote: { addr: string; port: number; protocol: "tcp" | "udp" } | null;
      direction: "inbound" | "outbound" | null;
    }
  | { kind: "blocked"; app: string; remote: { addr: string; port: number } }
  | { kind: "plugin"; source: string; message: string }
  | {
      kind: "watch";
      reason:
        | "binary_changed"
        | "traffic_spike"
        | "new_host"
        | "gateway_changed"
        | "quota"
        | "caps_paused"
        | "suspicious_port"
        | "beaconing"
        | "dns_long_name"
        | "dns_random_name"
        | "dns_flood"
        | "threat_feed"
        | "threat_feed_domain"
        | "dns_changed"
        | "proxy_changed"
        | "upload_spike"
        | "destination_burst";
      app: string | null;
      message: string;
      // what a suspicious or threat-feed alert flagged
      detail: Flagged | null;
    };

export type WatchReason = Extract<AlertKind, { kind: "watch" }>["reason"];

export interface Flagged {
  addr: string | null;
  remote_port: number | null;
  // set only for a TCP connection that may still be open to cut
  local_port: number | null;
  host: string | null;
  // when Iris isolated the app on its own, the moment that lapses
  isolated_until: number | null;
  // why Iris did not isolate it on its own though asked to
  not_isolated: string | null;
}

export type Triage = "new" | "resolved" | "ignored";

export interface Alert {
  id: number;
  at_ms: number;
  kind: AlertKind;
  acknowledged: boolean;
  triage: Triage;
}

export const triageOf = (alert: Alert): Triage => alert.triage;
// the engine stores two ways to be done with an alert; the UI shows one
export const isDismissed = (alert: Alert): boolean => triageOf(alert) !== "new";

// what reading an alert does to its triage: a new one counts as resolved
const read = (alert: Alert): Alert => ({
  ...alert,
  acknowledged: true,
  triage: triageOf(alert) === "new" ? "resolved" : triageOf(alert),
});

export async function setTriage(id: number, triage: Triage): Promise<void> {
  await invoke("set_alert_triage", { id, triage });
  setAlerts((current) =>
    current.map((x) => (x.id === id ? { ...x, triage, acknowledged: x.acknowledged || triage !== "new" } : x)),
  );
}

const WATCH_LABEL: Record<WatchReason, string> = {
  binary_changed: "App changed on disk",
  traffic_spike: "Traffic spike",
  new_host: "New destination",
  gateway_changed: "Gateway changed",
  quota: "Data quota",
  caps_paused: "Download caps",
  suspicious_port: "Suspicious: known-bad port",
  beaconing: "Suspicious: regular check-ins",
  dns_long_name: "Suspicious: very long DNS name",
  dns_random_name: "Suspicious: random-looking name",
  dns_flood: "Suspicious: DNS flood",
  threat_feed: "Threat feed",
  threat_feed_domain: "Threat feed (domain)",
  dns_changed: "DNS servers changed",
  proxy_changed: "Proxy settings changed",
  upload_spike: "Suspicious: unusual upload",
  destination_burst: "Suspicious: unusually many destinations",
};

// what a log row shows for an alert. the heading names the app and the kind,
// so the text drops both
export function alertRow(alert: Alert): { app: string | null; label: string; icon: string; text?: string; block?: boolean } {
  const k = alert.kind;
  if (k.kind === "plugin") return { app: null, label: k.source, icon: "flag", text: k.message };
  if (k.kind === "new_app") return { app: k.app, label: "First connection", icon: "bell" };
  if (k.kind === "blocked") return { app: k.app, label: "Blocked connection", icon: "block", block: true };
  return { app: k.app, label: WATCH_LABEL[k.reason], icon: "eye", text: watchText(k.message, k.app) };
}

function watchText(message: string, app: string | null): string {
  const lead = app ? `${fileName(app)} ` : "";
  const text = lead && message.toLowerCase().startsWith(lead.toLowerCase()) ? sentence(message.slice(lead.length)) : message;
  return /[.!?]$/.test(text) ? text : `${text}.`;
}

// repeated drops of one connection by an iris filter, folded into one row
export interface BlockedConnection {
  app: string;
  remote: { addr: string; port: number; protocol: "tcp" | "udp" };
  direction: "inbound" | "outbound";
  first_ms: number;
  last_ms: number;
  count: number;
}

export function blockedSummary(row: BlockedConnection): string {
  const { addr, port } = row.remote;
  const host = addr.includes(":") ? `[${addr}]` : addr;
  const remote = port ? `${host}:${port}` : addr;
  const verb = row.direction === "inbound" ? "accepting" : "reaching";
  const times = row.count > 1 ? `, ${row.count} times` : "";
  return `Was blocked from ${verb} ${remote}${times}.`;
}

export async function listBlocked(limit: number): Promise<BlockedConnection[]> {
  try {
    return await invoke<BlockedConnection[]>("list_blocked", { limit });
  } catch {
    return [];
  }
}

// one app's lookups of one hostname
export interface DnsLookup {
  app: string;
  host: string;
  first_ms: number;
  last_ms: number;
  count: number;
}

export const dnsSummary = (row: DnsLookup): string => `Looked up ${row.host}${row.count > 1 ? `, ${row.count} times` : ""}.`;

export async function listDns(limit: number): Promise<DnsLookup[]> {
  try {
    return await invoke<DnsLookup[]>("list_dns", { limit });
  } catch {
    return [];
  }
}

// the text a row's search box looks in
export function alertText(alert: Alert): string {
  const k = alert.kind;
  if (k.kind === "plugin") return `${k.source} ${k.message}`;
  if (k.kind === "watch") return `${k.app ?? ""} ${k.message}`;
  return `${k.app} ${k.remote ? k.remote.addr : ""}`;
}

// every space-separated word must appear, case-insensitively
export function matchesText(haystack: string, query: string): boolean {
  const lower = haystack.toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .every((word) => lower.includes(word));
}

// from/to are yyyy-mm-dd, typed in text fields: the window never draws the value
// of an <input type="date">. the range covers both whole local days, as
// [start, end) milliseconds. a missing or invalid date leaves that end open
export function dayRange(from: string, to: string): [number | null, number | null] {
  const day = (value: string, plus: number): number | null => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
    if (!m) return null;
    const [y, mo, d] = [Number(m[1]), Number(m[2]) - 1, Number(m[3])];
    // reject overflow dates like 2026-13-40, which Date silently rolls over
    if (new Date(y, mo, d).getMonth() !== mo) return null;
    return new Date(y, mo, d + plus).getTime();
  };
  return [day(from, 0), day(to, 1)];
}

/// false for text a date filter cannot use, so the field can say so
export const isDateOrEmpty = (value: string): boolean => !value || dayRange(value, "")[0] !== null;

export const inRange = (ms: number, start: number | null, end: number | null): boolean =>
  (start === null || ms >= start) && (end === null || ms < end);

const [alerts, setAlerts] = createSignal<Alert[]>([]);
export { alerts };

export const unackedCount = () =>
  alerts().reduce((count, a) => a.acknowledged ? count : count + 1, 0);

// the engine's mode, from its ticks; none until the first one lands
export const firewallMode = (): FirewallMode | undefined => engine.tick()?.mode;

// only Ask holds a connection for an answer; in Notify or Lockdown a first
// connection is a plain notice. an unknown mode counts as Ask, so nothing that
// may be held is ever read away unanswered. mirrors decides_in in notify.rs
export const needsDecision = (alert: Alert, mode: FirewallMode | undefined = firewallMode()): boolean =>
  (mode === undefined || mode === "ask") &&
  !alert.acknowledged &&
  alert.kind.kind === "new_app" &&
  alert.kind.remote !== null &&
  alert.kind.direction !== null;

// the code the host returns for the engine's typed "not pending" reply
export const decisionAlreadySettled = (reason: unknown): boolean =>
  String(reason) === "decision-not-pending";

export const visibleDecisionPrompts = (
  alerts: Alert[],
  dismissed: ReadonlySet<number>,
  limit = 3,
): Alert[] =>
  alerts
    .filter((alert) => needsDecision(alert) && !dismissed.has(alert.id))
    .slice(0, limit)
    .reverse();

export type InfoRank = "new_app" | "normal" | "urgent";
// a suspicious or threat-feed card carries its alert, for the response actions
export type InfoCard = { id: number; title: string; body: string; rank: InfoRank; alert?: Alert | null };
const RANKS: InfoRank[] = ["new_app", "normal", "urgent"];

// the `room` info cards worth showing: higher ranks first, then the newest,
// kept in arrival order so the stack does not reshuffle
export const visibleInfoCards = (info: InfoCard[], room: number): InfoCard[] => {
  if (room <= 0) return [];
  const chosen = new Set(
    info
      .map((card, index) => ({ card, index }))
      .sort((a, b) => RANKS.indexOf(b.card.rank) - RANKS.indexOf(a.card.rank) || b.index - a.index)
      .slice(0, room)
      .map(({ card }) => card.id),
  );
  return info.filter((card) => chosen.has(card.id));
};

// the one host a prompt answer may be limited to; an unspecified address
// names no host
export const promptHost = (alert: Alert): string | undefined => {
  const remote = alert.kind.kind === "new_app" ? alert.kind.remote : null;
  return remote && remote.addr !== "0.0.0.0" && remote.addr !== "::" ? remote.addr : undefined;
};

export { fileName };

let started = false;
export function initAlerts() {
  if (started) return;
  started = true;
  void refreshAlerts();
  listen<Alert>("engine-alert", (e) => {
    setAlerts((a) => [e.payload, ...a.filter((x) => x.id !== e.payload.id)].slice(0, 500));
  });
}

export async function refreshAlerts(): Promise<void> {
  try {
    setAlerts(await invoke<Alert[]>("list_alerts", { unackedOnly: false }));
  } catch (error) {
    logUnlessOffline("list_alerts", error);
  }
}

export async function ackAlert(id: number): Promise<void> {
  try {
    await invoke("ack_alert", { id });
    setAlerts((a) => a.map((x) => (x.id === id ? read(x) : x)));
  } catch (error) {
    logUnlessOffline("ack_alert", error);
  }
}

export async function ackAll(): Promise<void> {
  const ids = alerts()
    .filter((x) => !x.acknowledged && !needsDecision(x))
    .map((x) => x.id);
  if (ids.length === 0) return;
  const acked = new Set<number>();
  await Promise.all(
    ids.map((id) =>
      invoke("ack_alert", { id })
        .then(() => void acked.add(id))
        .catch(() => {}),
    ),
  );
  setAlerts((current) => current.map((x) => (acked.has(x.id) ? read(x) : x)));
}

export async function decideAlert(id: number, action: "allow" | "block"): Promise<void> {
  await invoke("decide_alert", { id, action });
  setAlerts((current) =>
    current.map((alert) => (alert.id === id ? read(alert) : alert)),
  );
}
