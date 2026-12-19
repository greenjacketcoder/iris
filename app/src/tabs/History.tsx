import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { Icon } from "../components/Icon";
import { AppIcon } from "../components/AppIcon";
import { blockedSummary } from "../lib/alerts";
import { appName, refreshKnownApps } from "../lib/apps";
import { revealItemInDir } from "../lib/host";
import {
  alertApp,
  alertSummary,
  alertType,
  exportAlerts,
  searchHistory,
  type HistoryEntry,
  type HistoryFilter,
  type HistoryKind,
} from "../lib/history";

const KINDS: { id: HistoryKind | null; label: string }[] = [
  { id: null, label: "All" },
  { id: "alert", label: "Alerts" },
  { id: "blocked", label: "Blocks" },
  { id: "dns", label: "DNS" },
];

// typing waits this long before the engine is asked
const SEARCH_DELAY_MS = 250;
// rows kept on the page; past this, a narrower search beats a longer list
const MAX_ROWS = 1_000;

const when = (ms: number) =>
  new Date(ms).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

// every stored alert, blocked connection and DNS lookup, searched by the
// engine a page at a time, newest first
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

  const load = async (append: boolean) => {
    const mine = ++generation;
    setLoading(true);
    setError("");
    try {
      const page = await searchHistory(filter(), append ? entries().length : 0);
      if (mine !== generation) return;
      setEntries((current) => (append ? current.concat(page.entries) : page.entries));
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

  const [exporting, setExporting] = createSignal(false);
  const exportCsv = async () => {
    setExporting(true);
    setNote("");
    setError("");
    try {
      const { path, count } = await exportAlerts(filter());
      setNote(`Saved ${count.toLocaleString()} ${count === 1 ? "alert" : "alerts"} to ${path}.`);
      await revealItemInDir(path);
    } catch (reason) {
      setError(String(reason));
    }
    setExporting(false);
  };

  const row = (icon: string, app: string | null, body: string, category: string, at: number, block = false) => (
    <div class="row alert">
      <span class="unread-dot" />
      <span class="alert-badge" classList={{ block }}>
        <Icon name={icon} />
      </span>
      <Show when={app}>{(path) => <AppIcon path={path()} />}</Show>
      <div class="alert-body">
        <Show when={app} fallback={body}>
          {(path) => (
            <>
              <b>{appName(path())}</b> {body}
            </>
          )}
        </Show>
      </div>
      <div class="alert-when">
        <span class="alert-cat">{category}</span>
        <span class="alert-time">{when(at)}</span>
      </div>
    </div>
  );

  const entryRow = (entry: HistoryEntry) => {
    if ("blocked" in entry) {
      const b = entry.blocked;
      return row("block", b.app, blockedSummary(b), "Blocked connection", b.last_ms, true);
    }
    if ("dns" in entry) {
      const d = entry.dns;
      return row("globe", d.app, `looked up ${d.host}${d.count > 1 ? `, ${d.count} times` : ""}.`, "DNS lookup", d.last_ms);
    }
    const a = entry.alert;
    const app = alertApp(a);
    const k = a.kind;
    // an app's own alerts lead with its name, so the sentence drops the file name
    const body = k.kind === "new_app" ? "made its first network connection." : k.kind === "blocked" ? "was blocked from connecting." : alertSummary(a);
    return row(k.kind === "blocked" ? "block" : k.kind === "watch" ? "eye" : k.kind === "plugin" ? "flag" : "bell", app, body, alertType(a), a.at_ms, k.kind === "blocked");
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
          <button class="btn" onClick={exportCsv} disabled={exporting()} title="Save the matching alerts as CSV in Downloads">
            <Icon name="download" /> {exporting() ? "Exporting…" : "Export alerts"}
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
          <input type="date" aria-label="from date" value={from()} onInput={(e) => setFrom(e.currentTarget.value)} />
        </label>
        <label class="field alerts-date">
          <span>To</span>
          <input type="date" aria-label="to date" value={to()} onInput={(e) => setTo(e.currentTarget.value)} />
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
                Alerts, blocked connections and DNS lookups are kept here for as long as Settings says, 90 days unless
                you change it.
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
