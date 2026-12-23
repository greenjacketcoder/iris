import { invoke } from "./host";
import { dayRange, isDismissed, type Alert, type BlockedConnection, type DnsLookup } from "./alerts";
import { fileName } from "./path";
import { csvCell } from "./csv";
import { bytes } from "./format";

export type HistoryKind = "alert" | "blocked" | "dns" | "connection" | "traffic";

export interface ByteCounts {
  sent: number;
  recv: number;
}

// an app's connections with one address and port, folded together while less
// than about ten minutes passed between them
export interface LoggedConnection {
  id: number;
  app: string;
  // null for the row that counts what is past the app's hourly limit
  remote: BlockedConnection["remote"] | null;
  host: string | null;
  // the port on this PC, for inbound connections
  local_port: number | null;
  direction: "inbound" | "outbound";
  country: string | null;
  first_ms: number;
  last_ms: number;
  count: number;
  bytes: ByteCounts;
}

// an app's saved traffic with one host over the searched days; the times are
// the starts of the first and last hour with traffic
export interface HostTraffic {
  app: string;
  host: string;
  first_ms: number;
  last_ms: number;
  bytes: ByteCounts;
}

export type HistoryEntry =
  | { alert: Alert }
  | { blocked: BlockedConnection }
  | { dns: DnsLookup }
  | { connection: LoggedConnection }
  | { traffic: HostTraffic };
export interface HistoryPage {
  entries: HistoryEntry[];
  more: boolean;
}

// what the History view searches: text, one log or all, and a day range
export interface HistoryFilter {
  text: string;
  kind: HistoryKind | null;
  from: string;
  to: string;
}

// the engine caps a page at 200 and a page's depth at 100,000
export const PAGE_SIZE = 100;
const EXPORT_MAX = 100_000;
// every page makes the engine read all the newer rows again, and this log can
// hold hundreds of thousands
const EXPORT_CONNECTIONS_MAX = 20_000;

export function historyQuery(filter: HistoryFilter, offset: number, limit = PAGE_SIZE) {
  const [from, to] = dayRange(filter.from, filter.to);
  return { text: filter.text.trim(), kind: filter.kind, from_ms: from, to_ms: to, offset, limit };
}

export const searchHistory = (filter: HistoryFilter, offset: number, limit = PAGE_SIZE) =>
  invoke<HistoryPage>("search_history", { query: historyQuery(filter, offset, limit) });

export const when = (ms: number) =>
  new Date(ms).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

export function connectionSummary(row: LoggedConnection): string {
  const times = row.count > 1 ? `${row.count.toLocaleString()} times ` : "";
  const parts: string[] = [];
  if (row.remote) {
    const { addr, port, protocol } = row.remote;
    const place = row.host ? `${row.host} (${addr})` : addr;
    parts.push(
      row.local_port === null
        ? `Connected ${times}to ${place}, port ${port}`
        : `Accepted a connection ${times}from ${place} on this PC's port ${row.local_port}`,
      protocol.toUpperCase(),
    );
    if (row.country) parts.push(row.country);
  } else {
    parts.push(`${row.count.toLocaleString()} more ${row.count === 1 ? "connection" : "connections"} not listed one by one`);
  }
  // no figure at all beats a wrong 0 B while the engine could not count
  const data = row.bytes.sent || row.bytes.recv ? ` Sent ${bytes(row.bytes.sent)}, received ${bytes(row.bytes.recv)}.` : "";
  return `${parts.join(", ")}.${data} From ${when(row.first_ms)} to ${when(row.last_ms)}.`;
}

export const trafficSummary = (row: HostTraffic): string =>
  `Sent ${bytes(row.bytes.sent)} to ${row.host} and received ${bytes(row.bytes.recv)} since ${when(row.first_ms)}.`;

// the app an alert is about, if any
export const alertApp = (alert: Alert): string | null =>
  alert.kind.kind === "plugin" ? null : alert.kind.app;

export function alertSummary(alert: Alert): string {
  const k = alert.kind;
  if (k.kind === "plugin" || k.kind === "watch") return k.message;
  if (k.kind === "blocked") return `${fileName(k.app)} was blocked from connecting.`;
  return `${fileName(k.app)} made its first network connection.`;
}

export const alertType = (alert: Alert): string =>
  ({ new_app: "First connection", blocked: "Blocked", plugin: "Plugin", watch: "Watch" })[alert.kind.kind];

export function alertsCsv(alerts: Alert[]): string {
  const lines = [["time", "type", "state", "app", "remote", "message"].join(",")];
  for (const alert of alerts) {
    const k = alert.kind;
    const remote = (k.kind === "new_app" || k.kind === "blocked") && k.remote ? `${k.remote.addr}:${k.remote.port}` : "";
    const state = isDismissed(alert) ? "dismissed" : "new";
    lines.push(
      [new Date(alert.at_ms).toISOString(), alertType(alert), state, alertApp(alert) ?? "", remote, alertSummary(alert)]
        .map(csvCell)
        .join(","),
    );
  }
  return lines.join("\n");
}

const CONNECTION_COLUMNS =
  "start,end,app,host,address,remote_port,local_port,protocol,direction,country,connections,sent_bytes,received_bytes";

export function connectionsCsv(rows: LoggedConnection[]): string {
  const lines = rows.map((row) => {
    const counted = row.bytes.sent > 0 || row.bytes.recv > 0;
    return [
      new Date(row.first_ms).toISOString(),
      new Date(row.last_ms).toISOString(),
      row.app,
      row.host ?? "",
      row.remote?.addr ?? "",
      row.remote?.port ?? "",
      row.local_port ?? "",
      row.remote?.protocol ?? "",
      row.direction,
      row.country ?? "",
      row.count,
      counted ? row.bytes.sent : "",
      counted ? row.bytes.recv : "",
    ]
      .map(csvCell)
      .join(",");
  });
  return [CONNECTION_COLUMNS, ...lines].join("\n");
}

async function matching(filter: HistoryFilter, max: number): Promise<{ entries: HistoryEntry[]; more: boolean }> {
  const entries: HistoryEntry[] = [];
  for (let offset = 0; offset < max; offset += 200) {
    const page = await searchHistory(filter, offset, 200);
    entries.push(...page.entries);
    if (!page.more) return { entries, more: false };
  }
  return { entries, more: true };
}

// every alert matching the filter's text and days, saved to Downloads as CSV.
// returns the saved path and how many alerts went in
export async function exportAlerts(filter: HistoryFilter): Promise<{ path: string; count: number }> {
  const { entries } = await matching({ ...filter, kind: "alert" }, EXPORT_MAX);
  const alerts = entries.flatMap((entry) => ("alert" in entry ? [entry.alert] : []));
  const path = await invoke<string>("save_download", { name: "iris-alerts.csv", contents: alertsCsv(alerts) });
  return { path, count: alerts.length };
}

// the same for the connection log, newest first. `more` when older ones were left out
export async function exportConnections(filter: HistoryFilter): Promise<{ path: string; count: number; more: boolean }> {
  const { entries, more } = await matching({ ...filter, kind: "connection" }, EXPORT_CONNECTIONS_MAX);
  // a connection logged between two pages pushes a row onto the next one too
  const rows = new Map(entries.flatMap((entry) => ("connection" in entry ? [[entry.connection.id, entry.connection] as const] : [])));
  const contents = connectionsCsv([...rows.values()]);
  const path = await invoke<string>("save_download", { name: "iris-connections.csv", contents });
  return { path, count: rows.size, more };
}

export interface Retention {
  days: number;
  max_db_mb: number;
  log_connections: boolean;
}

export const getRetention = () => invoke<Retention>("retention");
export const setRetention = (retention: Retention) => invoke("set_retention", { retention });
export const clearConnectionLog = () => invoke("clear_connection_log");

export interface Diagnostics {
  db_bytes: number;
  rows: [string, number][];
  // already stripped of names, profile paths and host names by the engine
  log_tail: string;
}

export const getDiagnostics = () => invoke<Diagnostics>("diagnostics");

export function bugReport(diagnostics: Diagnostics, appVersion: string, engineVersion: string | undefined): string {
  const rows = diagnostics.rows.map(([table, count]) => `${table}: ${count}`).join(", ");
  return [
    `Iris ${appVersion}, engine ${engineVersion ?? "offline"}`,
    `Database: ${diagnostics.db_bytes} bytes (${rows})`,
    "",
    "Engine log (last lines):",
    diagnostics.log_tail,
  ].join("\n");
}
