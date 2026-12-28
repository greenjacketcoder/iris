import { createEffect, createMemo, createResource, createSignal, For, lazy, onCleanup, onMount, Show, Suspense } from "solid-js";
import { appName, refreshKnownApps } from "../lib/apps";
import { invoke, revealItemInDir } from "../lib/host";
import { Icon } from "../components/Icon";
import { AppIcon } from "../components/AppIcon";
import { dayRange } from "../lib/alerts";
import { BUCKET_MS, dayWindow, firstDay, isoDay, openAppHosts, RETENTION_DAYS } from "../lib/drill";
import { adapterLabel, engine, type AdapterKind } from "../lib/engine";
import { persisted } from "../lib/persist";
import { bytes, sentence } from "../lib/format";
import { fileName } from "../lib/path";
import { formatGb, quota } from "../lib/quota";
import { blockHosts, blocksHosts, refreshRules } from "../lib/rules";
import { isAddress } from "../lib/feeds";
import { csvCell } from "../lib/csv";
import { visibleClock } from "../lib/visibleClock";
import type { PlaceUsage } from "../lib/places";
import { loadSummary, UsageSummary, type Summary } from "./UsageSummary";

const NetworkMap = lazy(() => import("../components/NetworkMap"));

const SPANS = ["day", "week", "month"] as const;
type Span = (typeof SPANS)[number];
/// `day` is a past day as in a date field, "" for the span up to now
type Period = { span: Span; day: string; now: number };

interface AppTotal {
  app: string;
  sent: number;
  recv: number;
}
interface HostSummary {
  rows: { host: string; bytes: { sent: number; recv: number } }[];
  hidden: number;
  peak: number;
}
const NO_HOSTS: HostSummary = { rows: [], hidden: 0, peak: 1 };
interface AdapterUsageRow {
  kind: AdapterKind;
  bytes: { sent: number; recv: number };
}

function since(span: Span, now = Date.now()): number {
  if (span === "day") {
    const d = new Date(now);
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }
  // from a whole hour, as hosts and countries are saved by the hour
  const start = now - (span === "week" ? 7 : 30) * 86_400_000;
  return start - (start % BUCKET_MS.hour);
}

/// the day `days` after `day`; not in steps of 24 hours, which miss when the clocks change
const dayAfter = (day: string, days: number) => {
  const [year, month, date] = day.split("-").map(Number);
  return isoDay(new Date(year, month - 1, date + days).getTime());
};

function range({ span, day, now }: Period): { fromMs: number; toMs: number } {
  const [from, to] = dayRange(day, day);
  return from !== null && to !== null ? { fromMs: from, toMs: to } : { fromMs: since(span, now), toMs: now };
}

/// the range for history kept by the hour. midnight falls inside an hour in some
/// time zones, and that hour then belongs to the day it starts, not to both
function hourlyRange(period: Period) {
  const { fromMs, toMs } = range(period);
  return { fromMs, toMs: period.day ? toMs - (toMs % BUCKET_MS.hour) : toMs };
}

function Comparison(props: Period & { sent: number; recv: number }) {
  const [previous] = createResource(() => ({ span: props.span, day: props.day, now: props.now }), async ({ span, day, now }) => {
    // the day before the oldest one is already partly deleted
    if (day && day <= firstDay(now)) return null;
    const start = since(span, now);
    const yesterday = new Date(now);
    yesterday.setDate(yesterday.getDate() - 1);
    // Only 45 days are retained, so compare the two halves of the 30-day view.
    const before = day ? range({ span, day: dayAfter(day, -1), now })
      : span === "day" ? { fromMs: since("day", +yesterday), toMs: +yesterday }
      : span === "week" ? { fromMs: 2 * start - now, toMs: start }
      : { fromMs: start, toMs: Math.floor((start + now) / 2) };
    try {
      const rows = await invoke<AppTotal[]>("get_usage_totals", before);
      if (!rows.length) return null;
      return rows.reduce((sum, row) => ({ sent: sum.sent + row.sent, recv: sum.recv + row.recv }), { sent: 0, recv: 0 });
    } catch {
      return undefined;
    }
  });
  const change = (key: "sent" | "recv") => {
    const before = previous()![key];
    const current = props.span === "month" && !props.day ? props[key] - before : props[key];
    if (current < 0) return "History changed, refresh to compare";
    const delta = current - before;
    return `${bytes(current)} vs ${bytes(before)} · ${delta === 0 ? "unchanged" : bytes(Math.abs(delta)) + (delta > 0 ? " more" : " less")}`;
  };
  return (
    <div class="tile" role="status">
      <div class="k">{props.day ? "This day vs the day before" : props.span === "day" ? "Today vs yesterday at this time" : props.span === "week"
        ? "Last 7 days vs previous 7 days" : "Last 15 days vs previous 15 days"} · Recorded traffic only</div>
      <Show when={!previous.loading && previous()} fallback={
        previous.loading ? "Comparing…" : previous() === null ? "No earlier traffic recorded" : "Couldn't load comparison"
      }>
        <div class="sub">Downloaded {change("recv")}</div>
        <div class="sub">Uploaded {change("sent")}</div>
      </Show>
    </div>
  );
}

// historical data usage per app, backed by the SQLite rollup store.
export function Usage() {
  onMount(() => void refreshKnownApps());
  const [span, setSpan] = persisted<Span>("usage.span", "day");
  const [day, setDay] = createSignal("");
  const [view, setView] = persisted<"apps" | "countries" | "summary">("usage.view", "apps");
  const [compare, setCompare] = createSignal(false);
  const [retries, setRetries] = createSignal(0);
  // the window can stay open past midnight
  const [today, setToday] = createSignal(isoDay(Date.now()));
  visibleClock(30_000, (now) => setToday(isoDay(now)));
  const period = createMemo(() => ({ span: span(), day: day(), today: today(), online: engine.online(), retries: retries(), now: Date.now() }));
  // the day on screen, "" while that is a week or month
  const shownDay = () => day() || (span() === "day" ? today() : "");
  const chooseSpan = (next: Span) => {
    setDay("");
    setSpan(next);
  };
  const chooseDay = (next: string) => {
    if (!dayWindow(next, period().now)) return;
    // today is what Day shows
    if (next === today()) chooseSpan("day");
    else setDay(next);
  };
  const stepDay = (days: number) => chooseDay(dayAfter(shownDay() || today(), days));

  // key on the engine's online state too, so history loads once the service
  // connects even if this tab was opened during startup
  const [totals] = createResource(
    period,
    async (shown): Promise<AppTotal[] | null> => {
      try {
        const rows = await invoke<AppTotal[]>("get_usage_totals", range(shown));
        return rows.sort((a, b) => b.sent + b.recv - (a.sent + a.recv));
      } catch {
        // A late failure must not replace the current period's empty state.
        return null;
      }
    },
  );

  const [byAdapter] = createResource(
    period,
    async (shown): Promise<AdapterUsageRow[]> => {
      try {
        return await invoke<AdapterUsageRow[]>("get_adapter_usage", range(shown));
      } catch {
        return [];
      }
    },
  );

  const [places] = createResource(
    () => view() === "countries" && period(),
    async (shown): Promise<PlaceUsage[] | null> => {
      try {
        return await invoke<PlaceUsage[]>("get_place_usage", hourlyRange(shown));
      } catch {
        return null;
      }
    },
  );
  // the last day stays, dimmed, while the next one loads: a new map would lose
  // the chosen country and the globe's position at every step
  const destinations = createMemo(() => places.latest?.map(({ place, app, host, bytes }) => ({
    country: place ?? undefined,
    scope: place ?? undefined,
    app: app ? appName(app) : "Other apps and hosts",
    path: app,
    host,
    bytes,
  })));

  const [summary] = createResource(
    () => view() === "summary" && period(),
    async (shown): Promise<Summary | null> => {
      let replaced = false;
      onCleanup(() => (replaced = true));
      try {
        return await loadSummary(range(shown), hourlyRange(shown), shown.now, !!shown.day || shown.span === "day", () => replaced);
      } catch {
        return null;
      }
    },
  );

  const [opened, setOpened] = createSignal<string>();
  const [hosts, { refetch: retryHosts }] = createResource(
    () => {
      const path = opened();
      // Totals refresh on period changes and reconnects. Remember the open
      // path, but don't query host history for a row this period can't show.
      if (!path || totals.loading || !totals()?.some((row) => row.app === path)) return;
      return { path, ...period() };
    },
    async ({ path, ...shown }): Promise<HostSummary | null> => {
      try {
        return await invoke<HostSummary>("get_host_summary", { path, ...hourlyRange(shown) });
      } catch {
        return null;
      }
    },
  );
  createEffect(() => {
    if (engine.online()) void refreshRules();
  });
  const [blockErr, setBlockErr] = createSignal("");

  const HostBlock = (props: { app: string; host: string }) => {
    // a name can only be blocked at the addresses this session saw it resolve to
    const [addresses] = createResource(
      () => engine.online() && props.host,
      async (host): Promise<string[]> =>
        isAddress(host) ? [host] : await invoke<string[]>("host_addresses", { host }).catch(() => []),
    );
    const [busy, setBusy] = createSignal(false);
    const known = () => addresses() ?? [];
    const block = async () => {
      setBusy(true);
      setBlockErr("");
      try {
        await blockHosts(props.app, known());
      } catch (error) {
        setBlockErr(`Could not block ${props.host}: ${String(error)}`);
      } finally {
        setBusy(false);
      }
    };
    return (
      <Show
        when={!blocksHosts(props.app, known())}
        fallback={<span class="usage-blocked" title="Unblock it from the Protect tab">blocked</span>}
      >
        <button
          class="block-btn"
          title={known().length ? "block" : "No address is known for this host yet"}
          aria-label={`Block ${props.host}`}
          aria-busy={busy()}
          disabled={busy() || !known().length}
          onClick={() => void block()}
        >
          <Icon name="block" size={13} />
        </button>
      </Show>
    );
  };
  // Solid keeps a resource's previous value while refreshing. Never label or
  // export those rows under the newly selected period or app.
  const loadError = () => totals() === null;
  const list = () => (totals.loading ? [] : totals() ?? []);
  const adapterRows = () =>
    byAdapter.loading ? [] : (byAdapter() ?? []).filter((a) => a.bytes.sent + a.bytes.recv > 0);
  const hostSummary = () => (hosts.loading ? NO_HOSTS : hosts() ?? NO_HOSTS);
  const traffic = (key: "recv" | "sent") => createMemo(() => {
    let total = 0;
    let leader: AppTotal | undefined;
    for (const row of list()) {
      total += row[key];
      if (row[key] > (leader?.[key] ?? 0)) leader = row;
    }
    return { total, leader, share: leader ? Math.round(100 * leader[key] / total) : 0 };
  });
  const down = traffic("recv");
  const up = traffic("sent");
  const peak = createMemo(() => list().reduce((m, a) => Math.max(m, a.sent + a.recv), 1));

  const [exportErr, setExportErr] = createSignal("");
  const exportCsv = async () => {
    setExportErr("");
    const header = ["app", "path", "sent_bytes", "recv_bytes", "total_bytes"];
    const lines = [header.join(",")];
    for (const a of list()) {
      lines.push(
        [fileName(a.app), a.app, a.sent, a.recv, a.sent + a.recv].map(csvCell).join(","),
      );
    }
    try {
      const path = await invoke<string>("save_download", {
        name: `iris-usage-${day() || span()}.csv`,
        contents: lines.join("\n"),
      });
      await revealItemInDir(path);
    } catch (e) {
      setExportErr(String(e));
    }
  };

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Usage</h2>
        </div>
        <div class="actions">
          <div class="seg" role="group" aria-label="period">
            <For each={SPANS}>
              {(s) => (
                <button
                  classList={{ on: !day() && span() === s }}
                  aria-pressed={!day() && span() === s}
                  onClick={() => chooseSpan(s)}
                >
                  {sentence(s)}
                </button>
              )}
            </For>
          </div>
          <div class="usage-day" role="group" aria-label="one day">
            <button class="btn icon" title="Previous day" aria-label="Previous day"
              disabled={!!day() && day() <= firstDay(period().now)} onClick={() => stepDay(-1)}>‹</button>
            <input
              class="day-pick"
              type="text"
              placeholder="YYYY-MM-DD"
              aria-label="Pick a day"
              value={shownDay()}
              onChange={(event) => chooseDay(event.currentTarget.value)}
              onBlur={(event) => (event.currentTarget.value = shownDay())}
            />
            <button class="btn icon" title="Next day" aria-label="Next day" disabled={!day()} onClick={() => stepDay(1)}>›</button>
          </div>
          <button class="btn" onClick={exportCsv} disabled={list().length === 0} title="Export each app's totals for this period to CSV in Downloads">
            <Icon name="download" /> Export
          </button>
          <button class="btn" aria-pressed={compare()} disabled={!list().length} onClick={() => setCompare(!compare())}>
            {compare() ? "Hide comparison" : "Compare"}
          </button>
        </div>
      </div>
      <Show when={exportErr()}>
        <div class="tool-err">{exportErr()}</div>
      </Show>
      <Show when={blockErr()}>
        <div class="tool-err" role="alert">{blockErr()}</div>
      </Show>

      <Show when={quota.plan()}>
        {(plan) => (
        <div class="quota" classList={{ warn: quota.fraction() >= 0.8, over: quota.fraction() >= 1 }}>
          <div class="quota-head">
            <span class="label">Data plan this period</span>
            <span class="quota-nums">{formatGb(plan().used)} <span class="of">of</span> {formatGb(plan().limit.bytes)}</span>
          </div>
          <div class="meter quota-bar">
            <span style={{ width: `${Math.min(quota.fraction(), 1) * 100}%` }} />
          </div>
          <div class="quota-foot">
            {Math.round(quota.fraction() * 100)}% used, {formatGb(quota.remaining())} left
          </div>
        </div>
        )}
      </Show>

      <div class="tiles">
        <For each={[down, up]}>
          {(direction) => (
            <div class="tile">
              <div class="k">{direction === down ? "Downloaded" : "Uploaded"}</div>
              <div class="v">{totals.loading || loadError() ? "–" : bytes(direction().total)}</div>
              <Show when={direction().leader}>
                {(leader) => <div class="sub leader" title={leader().app}>{direction().share}% · {appName(leader().app)}</div>}
              </Show>
            </div>
          )}
        </For>
        <div class="tile">
          <div class="k">Top app</div>
          <div class="v" style={{ "font-size": "var(--fz-h)", "font-family": "var(--ui)" }}>{list()[0] ? appName(list()[0].app) : "–"}</div>
          <Show when={list()[0]}>
            {(top) => <div class="sub">{bytes(top().sent + top().recv)} combined</div>}
          </Show>
        </div>
      </div>

      <Show when={compare() && list().length > 0}>
        <div class="tiles">
          <Comparison span={span()} day={day()} now={period().now} sent={up().total} recv={down().total} />
        </div>
      </Show>
      <Show when={adapterRows().length > 0}>
        <div class="tiles">
          <For each={adapterRows()}>
            {(a) => (
              <div class="tile">
                <div class="k">{adapterLabel(a.kind)}</div>
                <div class="v">{bytes(a.bytes.sent + a.bytes.recv)}</div>
                <div class="sub">
                  <span class="dn">↓ {bytes(a.bytes.recv)}</span>
                  <span class="up">↑ {bytes(a.bytes.sent)}</span>
                </div>
              </div>
            )}
          </For>
        </div>
      </Show>

      <div class="seg usage-view" role="group" aria-label="Show traffic by">
        <button classList={{ on: view() === "apps" }} aria-pressed={view() === "apps"} onClick={() => setView("apps")}>Apps</button>
        <button classList={{ on: view() === "countries" }} aria-pressed={view() === "countries"} onClick={() => setView("countries")}>Countries</button>
        <button classList={{ on: view() === "summary" }} aria-pressed={view() === "summary"} onClick={() => setView("summary")}>Summary</button>
      </div>
      <Show when={view() === "summary"}>
        <Show when={summary.latest} fallback={
          <Show when={!summary.loading} fallback={<div role="status">Loading summary…</div>}>
            <div class="tool-err" role="alert">
              Couldn't load the summary. <button class="btn" onClick={() => setRetries((n) => n + 1)}>Retry</button>
            </div>
          </Show>
        }>
          {(shown) => (
            <div classList={{ "usage-stale": summary.loading }} aria-busy={summary.loading}>
              <UsageSummary data={shown()} />
            </div>
          )}
        </Show>
      </Show>
      <Show when={view() === "countries"}>
        <Show when={destinations()} fallback={
          <Show when={!places.loading} fallback={<div role="status">Loading countries…</div>}>
            <div class="tool-err" role="alert">
              Couldn't load the countries. <button class="btn" onClick={() => setRetries((n) => n + 1)}>Retry</button>
            </div>
          </Show>
        }>
          {(shown) => (
            <div classList={{ "usage-stale": places.loading }} aria-busy={places.loading}>
              <Suspense fallback="Loading map…"><NetworkMap measured connections={shown()} /></Suspense>
            </div>
          )}
        </Show>
      </Show>
      <Show when={view() === "apps"}>
      <Show
        when={list().length > 0}
        fallback={
          <div class="empty">
            <Icon name="clock" class="glyph" size={44} />
            <h3>{totals.loading ? "Loading history…" : loadError() ? "Couldn't load history" : "No history yet"}</h3>
            <p>
              {loadError() && !totals.loading
                ? "The engine couldn't return usage history. It may be offline, or the history store is unavailable."
                : day()
                  ? `Iris has no traffic saved for this day. Usage is kept for ${RETENTION_DAYS} days.`
                  : `Iris keeps a rolling record of how much each app sends and receives. This ${span()}'s totals show up here once traffic is recorded.`}
            </p>
            <Show when={loadError() && !totals.loading}>
              <button class="btn" onClick={() => setRetries((n) => n + 1)}>Retry</button>
            </Show>
          </div>
        }
      >
        <div class="rows">
          <For each={list()}>
            {(a) => (
              <>
              <button
                class="row usage"
                aria-expanded={opened() === a.app}
                title="Show the hosts this app exchanged data with"
                onClick={() => setOpened((current) => (current === a.app ? undefined : a.app))}
              >
                <AppIcon path={a.app} />
                <div class="meta">
                  <span class="name">{appName(a.app)}</span>
                  <div class="meter"><span style={{ width: `${((a.sent + a.recv) / peak()) * 100}%` }} /></div>
                </div>
                <span class="grow" />
                <span class="usage-nums">
                  <span class="dn">↓ {bytes(a.recv)}</span>
                  <span class="up">↑ {bytes(a.sent)}</span>
                </span>
              </button>
              <Show when={opened() === a.app}>
                <div class="usage-hosts">
                  <Show
                    when={hostSummary().rows.length > 0}
                    fallback={<span class="usage-hosts-empty">
                      {hosts.loading ? "Loading hosts…" : hosts() === null
                        ? <>Couldn't load hosts. <button class="btn" onClick={() => void retryHosts()}>Retry</button></>
                        : "No per-host history for this period yet"}
                    </span>}
                  >
                    <For each={hostSummary().rows}>
                      {(h) => (
                        <div class="usage-host">
                          <span class="name" title={h.host}>{h.host}</span>
                          <div class="meter"><span style={{ width: `${((h.bytes.sent + h.bytes.recv) / hostSummary().peak) * 100}%` }} /></div>
                          <span class="usage-nums">
                            <span class="dn">↓ {bytes(h.bytes.recv)}</span>
                            <span class="up">↑ {bytes(h.bytes.sent)}</span>
                          </span>
                          <HostBlock app={a.app} host={h.host} />
                        </div>
                      )}
                    </For>
                    <Show when={hostSummary().hidden > 0}>
                      <span class="usage-hosts-empty">and {hostSummary().hidden} more</span>
                    </Show>
                  </Show>
                  <button class="usage-history" onClick={() => openAppHosts(a.app)}>
                    All hosts and when it talked to them
                  </button>
                </div>
              </Show>
              </>
            )}
          </For>
        </div>
      </Show>
      </Show>
    </section>
  );
}
