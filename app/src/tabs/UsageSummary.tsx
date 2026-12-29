import { createMemo, For, Show } from "solid-js";
import { dayRange } from "../lib/alerts";
import type { KnownApp } from "../lib/apps";
import { BUCKET_MS, isoDay, momentLabel, stamp, time } from "../lib/drill";
import { isAddress } from "../lib/feeds";
import { bytes } from "../lib/format";
import { getRetention, type ByteCounts, type HistoryPage } from "../lib/history";
import { invoke } from "../lib/host";
import { fileName } from "../lib/path";
import { localScopes, type PlaceUsage } from "../lib/places";

type Range = { fromMs: number; toMs: number };
type Bar = ByteCounts & { from: number; to: number };
type Top = { name: string; total: number };
type Ask = typeof invoke;

export interface Summary {
  hourly: boolean;
  bars: Bar[];
  site?: Top;
  /// the engine left out the smallest hosts, so the site's total may miss some
  hostsCut: boolean;
  country?: Top;
  newApps: string[];
  alerts: number;
  moreAlerts: boolean;
  /// how many days alerts are kept, when that is less than the period
  alertDays?: number;
}

// the most rows get_host_usage returns, biggest first
const HOSTS_MAX = 500;
const ALERT_PAGE = 200;
const ALERTS_MAX = 1_000;
const NAMES_SHOWN = 3;
const BAR_PX = 120;

const total = ({ sent, recv }: ByteCounts) => sent + recv;

/// the hours of a day, or the local days of a longer period, cut to the period
export function slots({ fromMs, toMs }: Range, hourly: boolean): Range[] {
  const out: Range[] = [];
  for (let at = fromMs; at < toMs; ) {
    const d = new Date(at);
    // not in steps of 24 hours, which miss when the clocks change
    const next = hourly ? at + BUCKET_MS.hour : new Date(d.getFullYear(), d.getMonth(), d.getDate() + 1).getTime();
    out.push({ fromMs: at, toMs: Math.min(next, toMs) });
    at = next;
  }
  return out;
}

// the engine's own days are UTC days, so each bar is asked for by its exact times
async function loadBars(ask: Ask, period: Range, hourly: boolean): Promise<Bar[]> {
  const bars: Bar[] = [];
  for (const slot of slots(period, hourly)) {
    const buckets = await ask<[number, number, number][]>("get_graph_usage", { ...slot, granularity: "day" });
    const sum = (key: 1 | 2) => buckets.reduce((all, bucket) => all + bucket[key], 0);
    bars.push({ from: slot.fromMs, to: slot.toMs, sent: sum(1), recv: sum(2) });
  }
  return bars;
}

async function countAlerts(ask: Ask, { fromMs, toMs }: Range) {
  for (let count = 0; ; ) {
    const query = { text: "", kind: "alert", from_ms: fromMs, to_ms: toMs, offset: count, limit: ALERT_PAGE };
    const page = await ask<HistoryPage>("search_history", { query });
    count += page.entries.length;
    if (!page.more || count >= ALERTS_MAX) return { count, more: page.more };
  }
}

function biggest(rows: { name: string; bytes: ByteCounts }[]): Top | undefined {
  const totals = new Map<string, number>();
  for (const row of rows) totals.set(row.name, (totals.get(row.name) ?? 0) + total(row.bytes));
  let top: Top | undefined;
  for (const [name, sum] of totals) if (sum > (top?.total ?? 0)) top = { name, total: sum };
  return top;
}

/// `hours` is the period for history kept by the hour. nobody waits for the
/// answer any more once `replaced` is true
export async function loadSummary(period: Range, hours: Range, now: number, hourly: boolean, replaced: () => boolean): Promise<Summary> {
  // one request at a time: the engine answers in turn, so more would only use up
  // each other's time limit
  const ask: Ask = (command, args) => replaced() ? Promise.reject(new Error("no longer shown")) : invoke(command, args);
  const bars = await loadBars(ask, period, hourly);
  const hosts = await ask<{ host: string; bytes: ByteCounts }[]>("get_host_usage", { path: null, ...hours });
  const places = await ask<PlaceUsage[]>("get_place_usage", hours);
  const apps = await ask<KnownApp[]>("list_apps");
  const alerts = await countAlerts(ask, period);
  const retention = await getRetention();
  const isLocal = ({ place }: PlaceUsage) => place !== null && place in localScopes;
  const inside = new Set(places.filter(isLocal).map((row) => row.host));
  const outside = new Set(places.filter((row) => row.place !== null && !isLocal(row)).map((row) => row.host));
  // an address is no site: before 0.7.2 downloads were saved under this PC's own
  const isSite = (host: string) => !isAddress(host) && (!inside.has(host) || outside.has(host));
  return {
    hourly,
    bars,
    site: biggest(hosts.filter(({ host }) => isSite(host)).map(({ host, bytes }) => ({ name: host, bytes }))),
    hostsCut: hosts.length >= HOSTS_MAX,
    country: biggest(places.flatMap((row) =>
      row.place && row.place !== "Undefined" && !isLocal(row) ? [{ name: row.place, bytes: row.bytes }] : [])),
    newApps: apps
      .filter((app) => app.first_seen >= period.fromMs && app.first_seen < period.toMs)
      .sort((a, b) => b.first_seen - a.first_seen)
      .map((app) => app.name ?? fileName(app.app)),
    alerts: alerts.count,
    moreAlerts: alerts.more,
    // a week or month starts on the hour, so up to an hour before the days kept
    alertDays: period.fromMs < now - retention.days * BUCKET_MS.day - BUCKET_MS.hour ? retention.days : undefined,
  };
}

// lets a site name too long for its tile break after a dot instead of in
// mid-word. not for app names: the mono font draws the mark as a space
const breakable = (name: string) => name.replaceAll(".", ".\u200b");

const Stat = (props: { label: string; value: string; note?: string }) => (
  <div class="tile">
    <div class="k">{props.label}</div>
    <div class="v">{props.value}</div>
    <Show when={props.note}><div class="sub">{props.note}</div></Show>
  </div>
);

export function UsageSummary(props: { data: Summary }) {
  const label = (bar: Bar) => {
    if (props.data.hourly) return `${time(bar.from)} to ${time(bar.to)}`;
    // a week or month starts at this time of day, so its first day is a part
    const whole = dayRange(isoDay(bar.from), "")[0] === bar.from;
    return whole ? momentLabel(bar.from, "day") : `${stamp(bar.from)} to midnight`;
  };
  const describe = (bar: Bar) => `${label(bar)}: ${bytes(bar.recv)} downloaded, ${bytes(bar.sent)} uploaded`;
  const busiest = createMemo(() =>
    props.data.bars.reduce<Bar | undefined>((best, bar) => (total(bar) > (best ? total(best) : 0) ? bar : best), undefined));
  const height = (part: number) => `${(part / total(busiest()!)) * BAR_PX}px`;
  const names = () => {
    const more = props.data.newApps.length - NAMES_SHOWN;
    return props.data.newApps.slice(0, NAMES_SHOWN).join(", ") + (more > 0 ? ` and ${more} more` : "");
  };
  const alerts = () => {
    const { alerts, moreAlerts, alertDays } = props.data;
    if (!moreAlerts && !alertDays) return alerts.toLocaleString();
    return alerts ? `At least ${alerts.toLocaleString()}` : "–";
  };
  const siteNote = () => {
    const { site, hostsCut } = props.data;
    if (!site) return hostsCut ? "Too many hosts to tell" : undefined;
    return `${hostsCut ? "At least " : ""}${bytes(site.total)}`;
  };
  return (
    <div class="usage-summary">
      <Show when={busiest()} fallback={<div class="usage-hosts-empty">No traffic saved for this period</div>}>
        <div class="usage-chart">
          <div class="legend"><span class="key recv" /> Downloaded <span class="key sent" /> Uploaded</div>
          <div class="usage-bars" role="group" aria-label={`Downloaded and uploaded per ${props.data.hourly ? "hour" : "day"}`}>
            <For each={props.data.bars}>
              {(bar) => (
                <div class="usage-bar" role="img" aria-label={describe(bar)} title={describe(bar)}>
                  <span class="sent" style={{ height: height(bar.sent) }} />
                  <span class="recv" style={{ height: height(bar.recv) }} />
                </div>
              )}
            </For>
          </div>
          <div class="usage-axis" aria-hidden="true">
            <span>{label(props.data.bars[0])}</span>
            <Show when={props.data.bars.length > 1}><span>{label(props.data.bars[props.data.bars.length - 1])}</span></Show>
          </div>
        </div>
      </Show>
      <div class="tiles">
        <Stat
          label={props.data.hourly ? "Busiest hour" : "Busiest day"}
          value={busiest() ? label(busiest()!) : "–"}
          note={busiest() && bytes(total(busiest()!))}
        />
        <Stat label="Top site" value={breakable(props.data.site?.name ?? "–")} note={siteNote()} />
        <Stat label="Top country" value={props.data.country?.name ?? "–"} note={props.data.country && bytes(props.data.country.total)} />
        <Stat label="New apps" value={props.data.newApps.length.toLocaleString()} note={names()} />
        <Stat label="Alerts" value={alerts()} note={props.data.alertDays ? `Kept for ${props.data.alertDays} days` : undefined} />
      </div>
    </div>
  );
}
