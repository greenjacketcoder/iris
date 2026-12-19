import { invoke } from "./host";
import { dayRange, type Alert, type BlockedConnection, type DnsLookup } from "./alerts";
import { fileName } from "./path";
import { csvCell } from "./csv";

export type HistoryKind = "alert" | "blocked" | "dns";
export type HistoryEntry = { alert: Alert } | { blocked: BlockedConnection } | { dns: DnsLookup };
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

export function historyQuery(filter: HistoryFilter, offset: number, limit = PAGE_SIZE) {
  const [from, to] = dayRange(filter.from, filter.to);
  return { text: filter.text.trim(), kind: filter.kind, from_ms: from, to_ms: to, offset, limit };
}

export const searchHistory = (filter: HistoryFilter, offset: number, limit = PAGE_SIZE) =>
  invoke<HistoryPage>("search_history", { query: historyQuery(filter, offset, limit) });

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
    const state = alert.triage ?? (alert.acknowledged ? "resolved" : "new");
    lines.push(
      [new Date(alert.at_ms).toISOString(), alertType(alert), state, alertApp(alert) ?? "", remote, alertSummary(alert)]
        .map(csvCell)
        .join(","),
    );
  }
  return lines.join("\n");
}

// every alert matching the filter's text and days, saved to Downloads as CSV.
// returns the saved path and how many alerts went in
export async function exportAlerts(filter: HistoryFilter): Promise<{ path: string; count: number }> {
  const alerts: Alert[] = [];
  for (let offset = 0; offset < EXPORT_MAX; offset += 200) {
    const page = await searchHistory({ ...filter, kind: "alert" }, offset, 200);
    for (const entry of page.entries) if ("alert" in entry) alerts.push(entry.alert);
    if (!page.more) break;
  }
  const path = await invoke<string>("save_download", { name: "iris-alerts.csv", contents: alertsCsv(alerts) });
  return { path, count: alerts.length };
}

export interface Retention {
  days: number;
  max_db_mb: number;
}

export const getRetention = () => invoke<Retention>("retention");
export const setRetention = (retention: Retention) => invoke("set_retention", { retention });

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
