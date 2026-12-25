import { createMemo, createResource, createSignal, For, Index, Show } from "solid-js";
import { mountedList } from "../lib/mountedList";
import { invoke } from "../lib/host";
import { BandwidthGraph, type Sample } from "../components/BandwidthGraph";
import { AppIcon } from "../components/AppIcon";
import { adapterLabel, engine, type AppSample } from "../lib/engine";
import { rate } from "../lib/format";
import { fileName } from "../lib/path";
import { dayLabel, dayWindow, isoDay, momentLabel, openMoment, type Granularity } from "../lib/drill";

const RANGES = ["5m", "1h", "24h", "7d"] as const;
type GraphRange = (typeof RANGES)[number];
const NO_CONSUMERS = [] as const;

// Byte totals per occupied time bucket, oldest first.
type GraphBucket = [start: number, sent: number, recv: number];

// history windows past the live 5m ring come from the usage rollups: pick the
// bucket granularity, then turn each bucket's byte total back into an average
// rate (bytes/sec) so the same graph renders history and live data the same way
const HISTORY: Record<string, { granularity: Granularity; ms: number; widthSec: number }> = {
  "1h": { granularity: "minute", ms: 3_600_000, widthSec: 60 },
  "24h": { granularity: "hour", ms: 86_400_000, widthSec: 3_600 },
  "7d": { granularity: "day", ms: 7 * 86_400_000, widthSec: 86_400 },
};
// a picked day plots its hours, the resolution hosts are kept at
const DAY = { granularity: "hour", widthSec: 3_600 } as const;

interface History {
  view: string;
  samples: Sample[];
  /// each sample's bucket start
  starts: number[];
  failed?: boolean;
}


// the scope: a live, scrolling picture of bandwidth, with the apps driving it
// right now listed underneath.
export function Graph() {
  const [range, setRange] = createSignal<GraphRange>("5m");
  // a picked past day replaces the range while set
  const [day, setDay] = createSignal<string | null>(null);
  const view = () => (day() ? `day:${day()}` : range());
  const pickRange = (r: GraphRange) => {
    setDay(null);
    setRange(r);
  };
  const pickDay = (value: string) => {
    if (dayWindow(value, Date.now())) setDay(value);
  };
  const granularity = (): Granularity => (day() ? DAY.granularity : HISTORY[range()]?.granularity ?? "minute");

  const [history, { refetch }] = createResource(
    () => ({ view: view(), day: day(), range: range(), online: engine.online() }),
    async ({ view: v, day: d, range: r }): Promise<History> => {
      const now = Date.now();
      const window = d ? dayWindow(d, now) : null;
      const cfg = d ? { ...DAY, ms: 0 } : HISTORY[r];
      if (!cfg || (d && !window)) return { view: v, samples: [], starts: [] }; // 5m uses the live ring
      try {
        const buckets = await invoke<GraphBucket[]>("get_graph_usage", {
          fromMs: window ? window[0] : now - cfg.ms,
          toMs: window ? window[1] : now,
          granularity: cfg.granularity,
        });
        const samples = buckets.map(([, sent, recv]) => ({
          sent: sent / cfg.widthSec,
          recv: recv / cfg.widthSec,
        }));
        return { view: v, samples, starts: buckets.map(([start]) => start) };
      } catch {
        return { view: v, samples: [], starts: [], failed: true };
      }
    },
  );

  // A refresh retains the last result. Keep it on reconnect, but don't
  // show it or its peak under another window while that one is loading.
  const current = (): History | undefined => {
    const result = history();
    return result?.view === view() ? result : undefined;
  };
  const series = (): Sample[] => (view() === "5m" ? engine.ring() : current()?.samples ?? []);
  // the start of a point's bucket. a live sample opens the minute it falls in
  const startOf = (index: number): number | undefined =>
    view() === "5m" ? engine.ringAt(index) : current()?.starts[index];
  // read for every point: a condition in the prop itself leaves a memo behind each time
  const timeAt = (index: number) => (view() === "5m" ? engine.ringAt(index) : undefined);
  const pick = (index: number) => {
    const at = startOf(index);
    if (at !== undefined) openMoment(at, granularity());
  };
  const describe = (index: number) => {
    const at = startOf(index);
    const sample = series()[index];
    if (at === undefined || !sample) return "";
    return `${momentLabel(at, granularity())}: ${rate(sample.recv)} received, ${rate(sample.sent)} sent`;
  };
  const failed = () => !history.loading && current()?.failed;
  // stands in for a plot, which takes two points
  const note = () => {
    const result = current();
    if (view() === "5m" || (result && result.samples.length > 1)) return "";
    if (history.loading || !result) return "Loading…";
    if (result.failed) return "Couldn't load this history. The engine may be offline.";
    return result.samples.length ? `Only one ${granularity()} recorded. ${describe(0)}` : "No traffic recorded in this window";
  };
  const today = () => isoDay(Date.now());
  const yesterday = () => {
    const d = new Date(Date.now());
    d.setDate(d.getDate() - 1);
    return isoDay(d.getTime());
  };
  // Keep the chart subscribed to every frame for DPR changes, but
  // don't rescan an identical ring or rank an unchanged compact list.
  const samples = mountedList(series);
  const apps = mountedList(engine.apps);
  // Adapter totals change independently of the rates shown by these tiles.
  const adapters = mountedList(engine.adapters, (a, b) =>
    a.length === b.length && a.every((row, i) =>
      row.kind === b[i].kind && row.rate_sent === b[i].rate_sent && row.rate_recv === b[i].rate_recv),
  );
  const peak = createMemo(() => samples().reduce((m, s) => Math.max(m, s.sent, s.recv), 0));

  const top = createMemo(() => {
    const limit = 6;
    const ranked: AppSample[] = [];
    // Only the six visible rows need labels. Insert after equal rates to
    // preserve engine order, just like a stable descending sort.
    for (const app of apps()) {
      const rate = app.rate_recv + app.rate_sent;
      if (!(rate > 0)) continue;
      let rank = ranked.length;
      while (rank > 0) {
        const previous = ranked[rank - 1];
        if (previous.rate_recv + previous.rate_sent >= rate) break;
        if (rank < limit) ranked[rank] = previous;
        rank--;
      }
      if (rank < limit) ranked[rank] = app;
    }
    // Keep the existing fallback mounted while every app is idle.
    if (!ranked.length) return NO_CONSUMERS;
    return ranked.map((a) => ({
      app: a.app,
      name: a.name ?? fileName(a.app),
      dn: a.rate_recv,
      up: a.rate_sent,
      total: a.rate_recv + a.rate_sent,
    }));
  });
  const topPeak = () => Math.max(1, top()[0]?.total ?? 0);

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Graph</h2>
        </div>
        <div class="actions">
          <div class="legend">
            <span class="key recv" /> Received
            <span class="key sent" /> Sent
          </div>
          <div class="seg" role="group" aria-label="time range">
            <For each={RANGES}>
              {(r) => (
                <button
                  classList={{ on: !day() && range() === r }}
                  aria-pressed={!day() && range() === r}
                  onClick={() => pickRange(r)}
                >
                  {r}
                </button>
              )}
            </For>
          </div>
          <div class="seg" role="group" aria-label="day">
            <For each={[["Today", today], ["Yesterday", yesterday]] as const}>
              {([label, value]) => (
                <button classList={{ on: day() === value() }} aria-pressed={day() === value()} onClick={() => pickDay(value())}>
                  {label}
                </button>
              )}
            </For>
          </div>
          <input
            class="day-pick"
            type="text"
            placeholder="YYYY-MM-DD"
            aria-label="Pick a day"
            value={day() ?? ""}
            onChange={(event) => pickDay(event.currentTarget.value)}
            onBlur={(event) => (event.currentTarget.value = day() ?? "")}
          />
        </div>
      </div>

      <div class="scope-wrap">
        <BandwidthGraph height={300} data={series} timeAt={timeAt} onPick={pick} describe={describe} />
        <div classList={{ "scope-note": !!note() }} role="status">
          {note()}
          <Show when={failed()}>
            <button class="btn" onClick={() => void refetch()}>Retry</button>
          </Show>
        </div>
      </div>

      <div class="scope-foot">
        <span class="label">Window</span>
        <b>{day() ? dayLabel(day()!, Date.now()) : range()}</b>
        <span class="sp" />
        <span class="label">Peak</span>
        <b>{peak() > 0 ? rate(peak()) : "–"}</b>
      </div>

      <Show when={adapters().length > 0}>
        <div class="tiles adapters">
          <Index each={adapters()}>
            {(a) => (
              <div class="tile">
                <div class="k">{adapterLabel(a().kind)}</div>
                <div class="v">{rate(a().rate_recv + a().rate_sent)}</div>
                <div class="sub">
                  <span class="dn">↓ {rate(a().rate_recv)}</span>
                  <span class="up">↑ {rate(a().rate_sent)}</span>
                </div>
              </div>
            )}
          </Index>
        </div>
      </Show>

      <div class="top-apps">
        <div class="label">Top consumers</div>
        <Index each={top()} fallback={<div class="picker-empty">No traffic right now</div>}>
          {(a) => (
            <div class="top-row">
              <AppIcon path={a().app} />
              <span class="name">{a().name}</span>
              {/* A rank can switch apps; never animate from the previous occupant. */}
              <div class="meter"><span style={{ transition: "none", width: `${(a().total / topPeak()) * 100}%` }} /></div>
              <span class="top-rate">
                <span class="dn">↓ {rate(a().dn)}</span>
                <Show when={a().up > 0}><span class="up">↑ {rate(a().up)}</span></Show>
              </span>
            </div>
          )}
        </Index>
      </div>
    </section>
  );
}
