import { createSignal } from "solid-js";
import { appName } from "./apps";
import type { Alert } from "./alerts";

// the side panel the graph and the app lists open: one moment of traffic, one
// app's host history, or one app's rules. only one is open at a time.

export type Granularity = "minute" | "hour" | "day";

export const BUCKET_MS: Record<Granularity, number> = {
  minute: 60_000,
  hour: 3_600_000,
  day: 86_400_000,
};

/// how many days of usage the engine keeps
export const RETENTION_DAYS = 45;

export type Drill =
  | { kind: "moment"; from: number; to: number; granularity: Granularity }
  | { kind: "app"; path: string; back?: Drill }
  | { kind: "rules"; path: string };

const [drill, setDrill] = createSignal<Drill | null>(null);
export { drill };

// focus goes back to whatever opened the panel once it closes
let opener: HTMLElement | null = null;

function open(next: Drill) {
  if (!drill()) opener = document.activeElement as HTMLElement | null;
  setDrill(next);
}

/// open the bucket that holds `at`, snapped the way the engine buckets usage
export function openMoment(at: number, granularity: Granularity) {
  const width = BUCKET_MS[granularity];
  const from = at - (at % width);
  open({ kind: "moment", from, to: from + width, granularity });
}

export function openAppHosts(path: string) {
  const current = drill();
  open({ kind: "app", path, back: current?.kind === "moment" ? current : undefined });
}

export function openAppRules(path: string) {
  open({ kind: "rules", path });
}

export function showDrill(next: Drill) {
  setDrill(next);
}

export function closeDrill() {
  setDrill(null);
  // the opener may have left the page (a re-rendered row, another tab, an app
  // whose last rule was removed), and the selected tab is always there
  const selected = '[role="tab"][aria-selected="true"]';
  if (opener) (opener.isConnected ? opener : document.querySelector<HTMLElement>(selected))?.focus();
  opener = null;
}

/// a local day as yyyy-mm-dd, the value an <input type="date"> uses
export function isoDay(at: number): string {
  const d = new Date(at);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/// the oldest day usage history still covers
export function firstDay(now: number): string {
  const d = new Date(now);
  d.setDate(d.getDate() - (RETENTION_DAYS - 1));
  return isoDay(d.getTime());
}

/// [start, end) of a local day, or null for a malformed or out-of-range value.
/// today ends now, since nothing later is recorded yet
export function dayWindow(day: string, now: number): [number, number] | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]) - 1, Number(m[3])];
  const start = new Date(y, mo, d);
  if (start.getMonth() !== mo || day < firstDay(now) || day > isoDay(now)) return null;
  return [start.getTime(), Math.min(new Date(y, mo, d + 1).getTime(), now)];
}

/// a short label for a day: Today, Yesterday, or the date
export function dayLabel(day: string, now: number): string {
  if (day === isoDay(now)) return "Today";
  const yesterday = new Date(now);
  yesterday.setDate(yesterday.getDate() - 1);
  if (day === isoDay(yesterday.getTime())) return "Yesterday";
  const window = dayWindow(day, now);
  return window ? new Date(window[0]).toLocaleDateString([], { month: "short", day: "numeric" }) : day;
}

const time = (at: number) => new Date(at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
// a rule's last block can be years back
const date = (at: number) => {
  const day = new Date(at);
  const year = day.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
  return day.toLocaleDateString([], { month: "short", day: "numeric", year });
};

/// what the panel calls a moment: "Dec 16, 10:23", "Dec 16, 10:00 to 11:00",
/// "Dec 16", with the year when it is not this one
export function momentLabel(from: number, granularity: Granularity): string {
  if (granularity === "day") return date(from);
  if (granularity === "minute") return `${date(from)}, ${time(from)}`;
  return `${date(from)}, ${time(from)} to ${time(from + BUCKET_MS.hour)}`;
}

export function stamp(at: number): string {
  return `${date(at)} ${time(at)}`;
}

/// a date and hour, for history kept by the hour: "Dec 16, 9 PM"
export function hourStamp(at: number): string {
  return new Date(at).toLocaleString([], { month: "short", day: "numeric", hour: "numeric" });
}

/// one alert as a sentence for the moment panel
export function alertLine(alert: Alert): string {
  const k = alert.kind;
  if (k.kind === "plugin") return `${k.source}: ${k.message}`;
  if (k.kind === "watch") return k.app ? `${appName(k.app)}: ${k.message}` : k.message;
  if (k.kind === "blocked") return `${appName(k.app)} was blocked from ${k.remote.addr}`;
  return `${appName(k.app)} made its first connection`;
}

export interface HostHistory {
  host: string;
  first_ms: number;
  last_ms: number;
  bytes: { sent: number; recv: number };
}

export type HostSort = "host" | "first" | "last" | "total";

const sortValue: Record<Exclude<HostSort, "host">, (row: HostHistory) => number> = {
  first: (row) => row.first_ms,
  last: (row) => row.last_ms,
  total: (row) => row.bytes.sent + row.bytes.recv,
};

/// a sorted copy; ties keep the engine's biggest-first order
export function sortHosts(rows: HostHistory[], key: HostSort, descending: boolean): HostHistory[] {
  const sign = descending ? -1 : 1;
  const compare =
    key === "host"
      ? (a: HostHistory, b: HostHistory) => a.host.localeCompare(b.host)
      : (a: HostHistory, b: HostHistory) => sortValue[key](a) - sortValue[key](b);
  return rows.slice().sort((a, b) => sign * compare(a, b));
}
