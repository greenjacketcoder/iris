import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { Icon } from "../components/Icon";
import { AlertRow } from "../components/AlertRow";
import { alertRow, blockedSummary, dnsSummary, isDateOrEmpty } from "../lib/alerts";
import { refreshKnownApps } from "../lib/apps";
import { revealItemInDir } from "../lib/host";
import {
  connectionSummary,
  entryKey,
  exportAlerts,
  exportConnections,
  searchHistory,
  trafficSummary,
  when,
  type HistoryEntry,
  type HistoryFilter,
  type HistoryKind,
} from "../lib/history";

const KINDS: { id: HistoryKind | null; label: string }[] = [
  { id: null, label: "All" },
  { id: "alert", label: "Alerts" },
  { id: "blocked", label: "Blocks" },
  { id: "dns", label: "DNS" },
  { id: "connection", label: "Connections" },
  { id: "traffic", label: "Traffic" },
];

// typing waits this long before the engine is asked
const SEARCH_DELAY_MS = 250;
// rows kept on the page; past this, a narrower search beats a longer list
const MAX_ROWS = 1_000;

// every stored alert, blocked connection, DNS lookup and connection, and the
// saved traffic per app and host, searched by the engine a page at a time,
// newest first
export function History() {
  const [text, setText] = createSignal("");
  const [kind, setKind] = createSignal<HistoryKind | null>(null);
  const [from, setFrom] = createSignal("");
  const [to, setTo] = createSignal("");
  const [entries, setEntries] = createSignal<HistoryEntry[]>([]);
  const [more, setMore] = createSignal(false);
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal("");
  const [note, setNote] = createSignal("");
  const filter = (): HistoryFilter => ({ text: text(), kind: kind(), from: from(), to: to() });
  // a newer search wins over a slower older one
  let generation = 0;
  // rows the engine sent, repeats included, which is where the next page starts
  let loaded = 0;

  const load = async (append: boolean) => {
    const mine = ++generation;
    setLoading(true);
    setError("");
    try {
      const page = await searchHistory(filter(), append ? loaded : 0);
      if (mine !== generation) return;
      loaded = (append ? loaded : 0) + page.entries.length;
      const shown = new Set(append ? entries().map(entryKey) : []);
      const fresh = page.entries.filter((entry) => !shown.has(entryKey(entry)));
      setEntries((current) => (append ? current.concat(fresh) : fresh));
      setMore(page.more);
    } catch (reason) {
      if (mine === generation) setError(String(reason));
    }
    if (mine === generation) setLoading(false);
  };

  onMount(() => void refreshKnownApps());
  createEffect(
    on([text, kind, from, to], () => {
      const timer = setTimeout(() => void load(false), SEARCH_DELAY_MS);
      onCleanup(() => clearTimeout(timer));
    }),
  );

  const connections = () => kind() === "connection";
  const [exporting, setExporting] = createSignal(false);
  const exportCsv = async () => {
    setExporting(true);
    setNote("");
    setError("");
    try {
      const noun = connections() ? "connection" : "alert";
      const saved = connections() ? await exportConnections(filter()) : { ...(await exportAlerts(filter())), more: false };
      const { path, count } = saved;
      const left = saved.more ? " Older ones were left out; pick earlier dates to save them." : "";
      setNote(`Saved ${count.toLocaleString()} ${count === 1 ? noun : `${noun}s`} to ${path}.${left}`);
      await revealItemInDir(path);
    } catch (reason) {
      setError(String(reason));
    }
    setExporting(false);
  };

  const entryRow = (entry: HistoryEntry) => {
    if ("blocked" in entry) {
      const b = entry.blocked;
      return <AlertRow app={b.app} label="Blocked connection" icon="block" block text={blockedSummary(b)} time={when(b.last_ms)} />;
    }
    if ("dns" in entry) {
      const d = entry.dns;
      return <AlertRow app={d.app} label="DNS lookup" icon="globe" text={dnsSummary(d)} time={when(d.last_ms)} />;
    }
    if ("connection" in entry) {
      const c = entry.connection;
      return <AlertRow app={c.app} label="Connection" icon="globe" text={connectionSummary(c)} time={when(c.last_ms)} />;
    }
    if ("traffic" in entry) {
      const t = entry.traffic;
      return <AlertRow app={t.app} label="Traffic" icon="globe" text={trafficSummary(t)} time={when(t.last_ms)} />;
    }
    return <AlertRow {...alertRow(entry.alert)} time={when(entry.alert.at_ms)} />;
  };

  const filtered = () => text().trim() !== "" || from() !== "" || to() !== "";

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>History</h2>
        </div>
        <div class="actions">
          <div class="seg" role="group" aria-label="log">
            <For each={KINDS}>
              {(k) => (
                <button classList={{ on: kind() === k.id }} aria-pressed={kind() === k.id} onClick={() => setKind(k.id)}>
                  {k.label}
                </button>
              )}
            </For>
          </div>
          <button
            class="btn"
            onClick={exportCsv}
            disabled={exporting()}
            title={`Save the matching ${connections() ? "connections" : "alerts"} as CSV in Downloads`}
          >
            <Icon name="download" /> {exporting() ? "Exporting…" : connections() ? "Export connections" : "Export alerts"}
          </button>
        </div>
      </div>
      <div class="alerts-tools">
        <label class="field alerts-search">
          <Icon name="search" />
          <input
            type="search"
            placeholder="Search history"
            aria-label="Search by app, path, host, or address"
            value={text()}
            onInput={(e) => setText(e.currentTarget.value)}
          />
        </label>
        <label class="field alerts-date">
          <span>From</span>
          <input type="text" placeholder="YYYY-MM-DD" aria-label="from date" aria-invalid={!isDateOrEmpty(from())} value={from()} onInput={(e) => setFrom(e.currentTarget.value)} />
        </label>
        <label class="field alerts-date">
          <span>To</span>
          <input type="text" placeholder="YYYY-MM-DD" aria-label="to date" aria-invalid={!isDateOrEmpty(to())} value={to()} onInput={(e) => setTo(e.currentTarget.value)} />
        </label>
        <Show when={filtered()}>
          <button
            class="btn"
            onClick={() => {
              setText("");
              setFrom("");
              setTo("");
            }}
          >
            <Icon name="close" /> Clear
          </button>
        </Show>
      </div>

      <Show when={error()}>
        <div class="alert-decision-error">{error()}</div>
      </Show>
      <Show when={note()}>
        <div class="tool-note">{note()}</div>
      </Show>

      <Show
        when={entries().length > 0}
        fallback={
          <Show when={!loading()}>
            <div class="empty">
              <Icon name="clock" class="glyph" size={44} />
              <h3>{filtered() ? "Nothing matches" : "No history yet"}</h3>
              <p>
                Alerts, blocked connections, DNS lookups and connections are kept here for as long as Settings says, 90
                days unless you change it. Traffic is kept for 45 days. Connections and traffic may be removed
                sooner to stay within the size limit.
              </p>
            </div>
          </Show>
        }
      >
        <div class="rows">
          <For each={entries()}>{(entry) => entryRow(entry)}</For>
        </div>
        <Show when={more()}>
          <div class="rows-more">
            <Show
              when={entries().length < MAX_ROWS}
              fallback={<span>Showing the first {MAX_ROWS.toLocaleString()}. Refine the search or the dates to see older entries.</span>}
            >
              <button class="btn" disabled={loading()} onClick={() => void load(true)}>
                {loading() ? "Loading…" : "Load more"}
              </button>
            </Show>
          </div>
        </Show>
      </Show>
    </section>
  );
}
