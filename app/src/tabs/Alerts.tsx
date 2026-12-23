import { createMemo, createResource, createSignal, For, Index, onMount, Show } from "solid-js";
import { visibleClock } from "../lib/visibleClock";
import { Icon } from "../components/Icon";
import { AppIcon } from "../components/AppIcon";
import { AlertActions } from "../components/AlertActions";
import {
  ackAlert,
  ackAll,
  alertText,
  alerts,
  blockedSummary,
  dayRange,
  decideAlert,
  initAlerts,
  inRange,
  isDismissed,
  listBlocked,
  listDns,
  matchesText,
  needsDecision,
  refreshAlerts,
  setTriage,
  triageOf,
  type Alert,
  type Triage,
  type BlockedConnection,
  type DnsLookup,
} from "../lib/alerts";
import { persisted } from "../lib/persist";
import { addException, feedAlertTarget, isAddress } from "../lib/feeds";
import { appName, refreshKnownApps } from "../lib/apps";
import { sentence } from "../lib/format";

const FILTERS = ["all", "new apps", "blocks", "dns", "flags"] as const;
const TRIAGE_FILTERS = ["any", "new", "dismissed"] as const;

// A refresh returns fresh objects even for notices already on screen.
// Keep the original For key only for an exact match, never a pending prompt.
function sameNotice(old: Alert, fresh: Alert): boolean {
  if (old.at_ms !== fresh.at_ms || old.acknowledged !== fresh.acknowledged || triageOf(old) !== triageOf(fresh)) return false;
  const a = old.kind;
  const b = fresh.kind;
  if (a.kind === "plugin") {
    return b.kind === "plugin" && a.source === b.source && a.message === b.message;
  }
  if (a.kind === "watch") {
    return b.kind === "watch" && a.app === b.app && a.reason === b.reason && a.message === b.message;
  }
  if (a.kind !== "new_app" || b.kind !== "new_app" || needsDecision(old) || needsDecision(fresh)) return false;
  if (a.app !== b.app || a.direction !== b.direction) return false;
  if (!a.remote || !b.remote) return a.remote === b.remote;
  return a.remote.protocol === b.remote.protocol && a.remote.addr === b.remote.addr && a.remote.port === b.remote.port;
}

function ago(atMs: number, nowMs: number): string {
  const s = Math.max(0, Math.floor((nowMs - atMs) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

// first-seen "new app connected" events and block notices, mirrored to tray
// toasts. durable, so alerts raised while the window was closed appear on launch.
export function Alerts() {
  const [filter, setFilter] = persisted<(typeof FILTERS)[number]>("alerts.filter", "all");
  const [storedTriage, setTriageFilter] = persisted<(typeof TRIAGE_FILTERS)[number] | "resolved" | "ignored">("alerts.triage", "any");
  // a filter saved before resolved and ignored became dismissed
  const triage = () => {
    const t = storedTriage();
    return t === "resolved" || t === "ignored" ? "dismissed" : t;
  };
  // a coarse clock so relative timestamps re-derive instead of freezing at the
  // value they had when their row first rendered
  const [now, setNow] = createSignal(Date.now());
  // in-flight decisions as a set of alert ids, so acting on one row never
  // disables the buttons on the others
  const [deciding, setDeciding] = createSignal<Set<number>>(new Set());
  const isDeciding = (id: number) => deciding().has(id);
  const [decisionError, setDecisionError] = createSignal("");
  const [decisionNote, setDecisionNote] = createSignal("");
  onMount(() => {
    initAlerts();
    refreshAlerts();
    void refreshKnownApps();
    visibleClock(30_000, setNow, { since: now() });
  });

  // the store can hold hundreds of alerts; render a bounded window so we don't
  // mount that many rows (each with its own icon lookup) at once
  const RENDER_CAP = 200;
  // search and date range filter the rows already fetched; while one is set the
  // logs are fetched deeper so it can reach past the newest RENDER_CAP rows
  const [query, setQuery] = createSignal("");
  const [from, setFrom] = createSignal("");
  const [to, setTo] = createSignal("");
  const searching = () => query().trim() !== "" || from() !== "" || to() !== "";
  const fits = (text: string, ms: number) => {
    const [start, end] = dayRange(from(), to());
    return matchesText(text, query()) && inRange(ms, start, end);
  };
  const SEARCH_FETCH = 5000;
  const list = createMemo(() => {
    const f = filter();
    if (f === "blocks" || f === "dns") return []; // separate logs; release hidden notice rows
    let a = alerts();
    if (f === "new apps") a = a.filter((x) => x.kind.kind === "new_app");
    else if (f === "flags") a = a.filter((x) => x.kind.kind === "plugin" || x.kind.kind === "watch");
    const t = triage();
    if (t !== "any") a = a.filter((x) => isDismissed(x) === (t === "dismissed"));
    return searching() ? a.filter((x) => fits(alertText(x), x.at_ms)) : a;
  });
  const shown = createMemo<Alert[]>((previous) => {
    const rows = list().slice(0, RENDER_CAP);
    if (!previous.length || !rows.length) return rows;
    // Same order or one new arrival: no index needed. For a larger
    // reshuffle (including filters), match by durable id rather than slot.
    const offset = rows[0].id === previous[0].id ? 0 : 1;
    const aligned = rows.length > offset && rows.every((row, i) => i < offset || row.id === previous[i - offset]?.id);
    const byId = aligned ? null : new Map<number, Alert>();
    if (byId) for (const old of previous) byId.set(old.id, old);
    for (let i = aligned ? offset : 0; i < rows.length; i++) {
      const row = rows[i];
      if (row.id <= 0) continue; // id 0 is shared by alerts the store could not persist
      const old = byId ? byId.get(row.id) : previous[i - offset];
      if (!old) continue;
      byId?.delete(row.id);
      if (row !== old && sameNotice(old, row)) rows[i] = old;
    }
    return rows;
  }, []);
  // the blocks filter reads the blocked log rather than alerts, refetched on
  // the coarse clock while it is open
  const [blocked] = createResource(
    () => filter() === "blocks" && { at: now(), deep: searching() },
    ({ deep }) => listBlocked(deep ? SEARCH_FETCH : RENDER_CAP),
  );
  const [dns] = createResource(
    () => filter() === "dns" && { at: now(), deep: searching() },
    ({ deep }) => listDns(deep ? SEARCH_FETCH : RENDER_CAP),
  );
  const blockedShown = createMemo(() =>
    (blocked() ?? []).filter((b) => !searching() || fits(`${b.app} ${b.remote.addr}`, b.last_ms)).slice(0, RENDER_CAP),
  );
  const dnsShown = createMemo(() =>
    (dns() ?? []).filter((d) => !searching() || fits(`${d.app} ${d.host}`, d.last_ms)).slice(0, RENDER_CAP),
  );

  const title = (a: Alert) =>
    a.kind.kind === "new_app"
      ? "initiated its first network connection."
      : "was blocked from connecting.";

  const decide = async (event: MouseEvent, alert: Alert, action: "allow" | "block") => {
    event.stopPropagation();
    if (isDeciding(alert.id)) return;
    setDeciding((current) => new Set(current).add(alert.id));
    setDecisionError("");
    try {
      await decideAlert(alert.id, action);
    } catch (reason) {
      setDecisionError(String(reason));
    } finally {
      setDeciding((current) => {
        const next = new Set(current);
        next.delete(alert.id);
        return next;
      });
    }
  };

  // lift a threat-feed block for one address; the engine asks for elevation
  // when there is no rule grant, like any other feed change
  const allowTarget = async (event: MouseEvent, target: string) => {
    event.stopPropagation();
    setDecisionError("");
    setDecisionNote("");
    try {
      await addException(target);
      setDecisionNote(`${target} is now an exception; no feed will block or flag it.`);
    } catch (reason) {
      setDecisionError(String(reason));
    }
  };

  // a pending decision is settled by answering it, not by dismissing it
  const triageButtons = (a: Alert) => (
    <Show when={!needsDecision(a)}>
      <div class="alert-triage">
        <Show
          when={!isDismissed(a)}
          fallback={
            <button class="alert-triage-btn" onClick={(event) => retriage(event, a.id, "new")}>
              Reopen
            </button>
          }
        >
          <button
            class="alert-triage-btn"
            title="Only clears this alert. It blocks nothing, and Iris can alert you about this again."
            onClick={(event) => retriage(event, a.id, "resolved")}
          >
            Dismiss
          </button>
        </Show>
      </div>
    </Show>
  );
  const retriage = async (event: MouseEvent, id: number, next: Triage) => {
    event.stopPropagation();
    setDecisionError("");
    try {
      await setTriage(id, next);
    } catch (reason) {
      setDecisionError(String(reason));
    }
  };

  const flagRow = (a: Alert, k: Extract<Alert["kind"], { kind: "plugin" }>) => (
    <div class="row alert" classList={{ unread: !a.acknowledged }} onClick={() => ackAlert(a.id)}>
      <span class="unread-dot" />
      <span class="alert-badge flag">
        <Icon name="flag" />
      </span>
      <div class="alert-body">{k.message}</div>
      <Show when={feedAlertTarget(a)}>
        {(target) => (
          <div class="alert-decisions">
            <button class="alert-decision allow" onClick={(event) => allowTarget(event, target())}>
              {isAddress(target()) ? "Allow this address" : "Allow this host"}
            </button>
          </div>
        )}
      </Show>
      {triageButtons(a)}
      <div class="alert-when">
        <span class="alert-cat">{k.source}</span>
        <span class="alert-time">{ago(a.at_ms, now())}</span>
      </div>
    </div>
  );

  const WATCH_LABEL = {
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
  } as const;

  const watchRow = (a: Alert, k: Extract<Alert["kind"], { kind: "watch" }>) => (
    <div class="row alert" classList={{ unread: !a.acknowledged }} onClick={() => ackAlert(a.id)}>
      <span class="unread-dot" />
      <span class="alert-badge">
        <Icon name="eye" />
      </span>
      <Show when={k.app}>{(path) => <AppIcon path={path()} />}</Show>
      <div class="alert-body">
        {k.message}
        <AlertActions alert={a} />
      </div>
      <Show when={feedAlertTarget(a)}>
        {(target) => (
          <div class="alert-decisions">
            <button class="alert-decision allow" onClick={(event) => allowTarget(event, target())}>
              {isAddress(target()) ? "Allow this address" : "Allow this host"}
            </button>
          </div>
        )}
      </Show>
      {triageButtons(a)}
      <div class="alert-when">
        <span class="alert-cat">{WATCH_LABEL[k.reason]}</span>
        <span class="alert-time">{ago(a.at_ms, now())}</span>
      </div>
    </div>
  );

  // These read-only slots have no per-connection controls. A poll returns
  // fresh objects, so bind every field to the current occupant of each slot.
  const blockedRow = (b: () => BlockedConnection) => (
    <div class="row alert">
      <span class="unread-dot" />
      <span class="alert-badge block">
        <Icon name="block" />
      </span>
      <AppIcon path={b().app} />
      <div class="alert-body">
        <b>{appName(b().app)}</b> {blockedSummary(b())}
      </div>
      <div class="alert-when">
        <span class="alert-cat">Blocked connection</span>
        <span class="alert-time">{ago(b().last_ms, now())}</span>
      </div>
    </div>
  );

  const dnsRow = (d: () => DnsLookup) => (
    <div class="row alert">
      <span class="unread-dot" />
      <span class="alert-badge">
        <Icon name="globe" />
      </span>
      <AppIcon path={d().app} />
      <div class="alert-body">
        <b>{appName(d().app)}</b> looked up {d().host}
        {d().count > 1 ? `, ${d().count} times` : ""}.
      </div>
      <div class="alert-when">
        <span class="alert-cat">DNS lookup</span>
        <span class="alert-time">{ago(d().last_ms, now())}</span>
      </div>
    </div>
  );

  const dnsView = () => (
    <Show
      when={dnsShown().length > 0}
      fallback={
        <div class="empty">
          <Icon name="bell" class="glyph" size={44} />
          <h3>{searching() ? "No matching lookups" : "No lookups yet"}</h3>
          <p>
            Iris lists the hostnames each app looks up here, with how often. History has the older ones.
          </p>
        </div>
      }
    >
      <div class="rows">
        <Index each={dnsShown()}>{dnsRow}</Index>
      </div>
    </Show>
  );

  const blocksView = () => (
    <Show
      when={blockedShown().length > 0}
      fallback={
        <div class="empty">
          <Icon name="block" class="glyph" size={44} />
          <h3>Nothing blocked</h3>
          <p>
            When a block rule, lockdown, or ask mode stops a connection, Iris lists it here with how often it was tried.
          </p>
        </div>
      }
    >
      <div class="rows">
        <Index each={blockedShown()}>{blockedRow}</Index>
      </div>
    </Show>
  );

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Alerts</h2>
        </div>
        <div class="actions">
          <div class="seg" role="group" aria-label="filter">
            <For each={FILTERS}>
              {(f) => (
                <button classList={{ on: filter() === f }} aria-pressed={filter() === f} onClick={() => setFilter(f)}>{f === "dns" ? "DNS" : sentence(f)}</button>
              )}
            </For>
          </div>
          <label class="decision-select triage-select">
            <select
              aria-label="triage filter"
              value={triage()}
              disabled={filter() === "blocks" || filter() === "dns"}
              onChange={(e) => setTriageFilter(e.currentTarget.value as (typeof TRIAGE_FILTERS)[number])}
            >
              <For each={TRIAGE_FILTERS}>{(t) => <option value={t}>{t === "any" ? "Any state" : sentence(t)}</option>}</For>
            </select>
          </label>
          <button class="btn" onClick={ackAll}>
            <Icon name="check" /> Mark all read
          </button>
        </div>
      </div>
      <div class="alerts-tools">
        <label class="field alerts-search">
          <Icon name="search" />
          <input
            type="search"
            placeholder="Search alerts"
            aria-label="Search apps, hosts, or messages"
            value={query()}
            onInput={(e) => setQuery(e.currentTarget.value)}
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
        <Show when={searching()}>
          <button
            class="btn"
            onClick={() => {
              setQuery("");
              setFrom("");
              setTo("");
            }}
          >
            <Icon name="close" /> Clear
          </button>
        </Show>
      </div>

      <Show
        when={filter() !== "blocks" && filter() !== "dns" && list().length > 0}
        fallback={
          filter() === "blocks" ? blocksView() : filter() === "dns" ? dnsView() : <div class="empty">
            <Icon name="bell" class="glyph" size={44} />
            <h3>{searching() ? "Nothing matches" : "Nothing to report"}</h3>
            <p>
              The first time a new program reaches the network, Iris flags it here and raises a tray
              notification, so nothing connects without you knowing.
            </p>
          </div>
        }
      >
        <div class="rows">
          <For each={shown()}>
            {(a) => {
              const k = a.kind;
              if (k.kind === "plugin") return flagRow(a, k);
              if (k.kind === "watch") return watchRow(a, k);
              const blocked = k.kind === "blocked";
              return (
                <div
                  class="row alert"
                  classList={{ unread: !a.acknowledged, decision: needsDecision(a) }}
                  onClick={() => !needsDecision(a) && ackAlert(a.id)}
                >
                  <span class="unread-dot" />
                  <span class="alert-badge" classList={{ block: blocked }}>
                    <Icon name={blocked ? "block" : "bell"} />
                  </span>
                  <AppIcon path={k.app} />
                  <div class="alert-body">
                    <b>{appName(k.app)}</b> {title(a)}
                    <Show when={!needsDecision(a)}>
                      <AlertActions alert={a} />
                    </Show>
                  </div>
                  <Show when={needsDecision(a)}>
                    <div class="alert-decisions">
                      <button
                        class="alert-decision block"
                        disabled={isDeciding(a.id)}
                        onClick={(event) => decide(event, a, "block")}
                      >
                        Block
                      </button>
                      <button
                        class="alert-decision allow"
                        disabled={isDeciding(a.id)}
                        onClick={(event) => decide(event, a, "allow")}
                      >
                        {isDeciding(a.id) ? "Applying…" : "Allow"}
                      </button>
                    </div>
                  </Show>
                  {triageButtons(a)}
                  <div class="alert-when">
                    <span class="alert-cat">{blocked ? "Blocked connection" : "First network activity"}</span>
                    <span class="alert-time">{ago(a.at_ms, now())}</span>
                  </div>
                </div>
              );
            }}
          </For>
        </div>
        <Show when={list().length > shown().length}>
          <div class="rows-more">showing {shown().length} of {list().length} · mark read to clear the rest</div>
        </Show>
        <Show when={decisionError()}>
          <div class="alert-decision-error">{decisionError()}</div>
        </Show>
        <Show when={decisionNote()}>
          <div class="tool-note">{decisionNote()}</div>
        </Show>
      </Show>
    </section>
  );
}
