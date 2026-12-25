import { createResource, createSignal, For, Match, onMount, Show, Switch, type JSX } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { invoke } from "../lib/host";
import { appName } from "../lib/apps";
import type { Alert } from "../lib/alerts";
import { bytes, sentence } from "../lib/format";
import { pathKey } from "../lib/path";
import { activeProfile } from "../lib/profiles";
import {
  appliesIn,
  coversWholeApp,
  describeLifetime,
  describeScope,
  refreshRulesAndProfile,
  removeRule,
  rules,
  RULES_REFRESH_MS,
  setRuleNote,
  type StoredRule,
} from "../lib/rules";
import { visibleClock } from "../lib/visibleClock";
import {
  alertLine,
  closeDrill,
  drill,
  momentLabel,
  openAppHosts,
  showDrill,
  sortHosts,
  hourStamp,
  stamp,
  type Drill,
  type Granularity,
  type HostHistory,
  type HostSort,
} from "../lib/drill";
import { AppIcon } from "./AppIcon";
import { closeOnEscape } from "../lib/escape";
import { Icon } from "./Icon";
import { RuleRemarks } from "./RuleRemarks";

interface Part<T> {
  rows: T[];
  hidden: number;
}
interface Moment {
  apps: Part<{ app: string; sent: number; recv: number }>;
  hosts: Part<{ app: string; host: string; bytes: { sent: number; recv: number } }>;
  alerts: Part<Alert>;
}

const Nums = (props: { sent: number; recv: number }) => (
  <span class="usage-nums">
    <span class="dn">↓ {bytes(props.recv)}</span>
    <span class="up">↑ {bytes(props.sent)}</span>
  </span>
);

const More = (props: { hidden: number }) => (
  <Show when={props.hidden > 0}>
    <span class="usage-hosts-empty">and {props.hidden} more</span>
  </Show>
);

// the side panel for one moment of the graph, one app's hosts or its rules. Esc closes it
// and focus returns to whatever opened it. a new moment or app of the same
// kind updates the open view in place, keeping focus and scroll
export function DrillPanel() {
  const moment = () => {
    const d = drill();
    return d?.kind === "moment" ? d : undefined;
  };
  const app = () => {
    const d = drill();
    return d?.kind === "app" ? d : undefined;
  };
  const appRules = () => {
    const d = drill();
    return d?.kind === "rules" ? d : undefined;
  };
  return (
    <Switch>
      <Match when={moment()}>
        {(m) => <MomentView from={m().from} to={m().to} granularity={m().granularity} />}
      </Match>
      <Match when={app()}>
        {(a) => <HostHistoryView path={a().path} back={a().back} />}
      </Match>
      <Match when={appRules()}>
        {(a) => <AppRulesView path={a().path} />}
      </Match>
    </Switch>
  );
}

function Frame(props: { title: string; sub: string; back?: Drill; children: JSX.Element; wide?: boolean }) {
  let close!: HTMLButtonElement;
  let panel: HTMLElement | undefined;
  closeOnEscape(() => panel, closeDrill);
  onMount(() => close.focus());
  return (
    <aside ref={panel} class="details drill" classList={{ wide: props.wide }} role="complementary" aria-labelledby="drill-title">
      <div class="details-head">
        <Show when={props.back}>
          {(back) => (
            <button class="iconbtn" onClick={() => showDrill(back())} aria-label="back">
              <Icon name="chevron" class="back" />
            </button>
          )}
        </Show>
        <div class="titles">
          <h3 id="drill-title">{props.title}</h3>
          <span class="sub">{props.sub}</span>
        </div>
        <button ref={close} class="iconbtn" onClick={closeDrill} aria-label="close">
          <Icon name="x" />
        </button>
      </div>
      {props.children}
    </aside>
  );
}

function MomentView(props: { from: number; to: number; granularity: Granularity }) {
  const [moment] = createResource(
    () => ({ fromMs: props.from, toMs: props.to, granularity: props.granularity }),
    (args) => invoke<Moment>("get_moment", args).catch(() => null),
  );
  const hostNote = () =>
    props.granularity === "minute" ? "Hosts are recorded by the hour, so this covers the whole hour." : "";
  return (
    <Frame title={momentLabel(props.from, props.granularity)} sub={`Traffic in this ${props.granularity}`}>
      <Show
        when={moment()}
        fallback={<p class="drill-note">{moment.loading ? "Loading…" : "Couldn't load this moment. The engine may be offline."}</p>}
      >
        {(m) => (
          <>
            <div class="props">
              <div class="plabel">Apps</div>
              <For each={m().apps.rows} fallback={<span class="usage-hosts-empty">No traffic recorded</span>}>
                {(a) => (
                  <button class="drill-row" title="Show this app's host history" onClick={() => openAppHosts(a.app)}>
                    <AppIcon path={a.app} />
                    <span class="name">{appName(a.app)}</span>
                    <Nums sent={a.sent} recv={a.recv} />
                  </button>
                )}
              </For>
              <More hidden={m().apps.hidden} />
            </div>
            <div class="props">
              <div class="plabel">Hosts</div>
              <Show when={hostNote()}>
                <p class="drill-note">{hostNote()}</p>
              </Show>
              <For each={m().hosts.rows} fallback={<span class="usage-hosts-empty">No hosts recorded</span>}>
                {(h) => (
                  <div class="drill-row">
                    <span class="name" title={h.host}>
                      {h.host}
                      <small>{appName(h.app)}</small>
                    </span>
                    <Nums sent={h.bytes.sent} recv={h.bytes.recv} />
                  </div>
                )}
              </For>
              <More hidden={m().hosts.hidden} />
            </div>
            <div class="props">
              <div class="plabel">Alerts</div>
              <For each={m().alerts.rows} fallback={<span class="usage-hosts-empty">No alerts</span>}>
                {(a) => (
                  <div class="drill-row">
                    <span class="name" title={alertLine(a)}>{alertLine(a)}</span>
                    <span class="drill-time">{stamp(a.at_ms)}</span>
                  </div>
                )}
              </For>
              <More hidden={m().alerts.hidden} />
            </div>
          </>
        )}
      </Show>
    </Frame>
  );
}

const COLUMNS: { key: HostSort; label: string }[] = [
  { key: "host", label: "Host" },
  { key: "first", label: "First seen" },
  { key: "last", label: "Last seen" },
  { key: "total", label: "Data" },
];

function HostHistoryView(props: { path: string; back?: Drill }) {
  const [rows] = createResource(
    () => props.path,
    (path) => invoke<HostHistory[]>("get_host_history", { path }).catch(() => null),
  );
  const [sort, setSort] = createSignal<HostSort>("total");
  const [descending, setDescending] = createSignal(true);
  const choose = (key: HostSort) => {
    if (sort() === key) setDescending((d) => !d);
    else {
      setSort(key);
      setDescending(key !== "host");
    }
  };
  const sorted = () => sortHosts(rows() ?? [], sort(), descending());
  return (
    <Frame title={appName(props.path)} sub="Every host it has talked to" back={props.back} wide>
      <Show
        when={rows()?.length}
        fallback={
          <p class="drill-note">
            {rows.loading ? "Loading…" : rows() === null ? "Couldn't load host history. The engine may be offline." : "No hosts recorded for this app yet."}
          </p>
        }
      >
        <table class="tbl drill-hosts">
          <thead>
            <tr>
              <For each={COLUMNS}>
                {(c) => (
                  <th aria-sort={sort() === c.key ? (descending() ? "descending" : "ascending") : "none"}>
                    <button class="col-sort" onClick={() => choose(c.key)}>
                      {c.label}
                    </button>
                  </th>
                )}
              </For>
            </tr>
          </thead>
          <tbody>
            <For each={sorted()}>
              {(h) => (
                <tr>
                  <td class="host" title={h.host}>{h.host}</td>
                  <td>{hourStamp(h.first_ms)}</td>
                  <td>{hourStamp(h.last_ms)}</td>
                  <td class="num">{bytes(h.bytes.sent + h.bytes.recv)}</td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
        <p class="drill-note">Times are to the hour. Up to 500 hosts, biggest first, from the last 45 days.</p>
      </Show>
    </Frame>
  );
}

function AppRulesView(props: { path: string }) {
  // since 0 makes the first read due at once
  visibleClock(RULES_REFRESH_MS, refreshRulesAndProfile, { since: 0 });
  const list = () =>
    rules()
      .filter((stored) => pathKey(stored.rule.app) === pathKey(props.path))
      .sort((a, b) => Number(coversWholeApp(b.rule)) - Number(coversWholeApp(a.rule)));
  return (
    <Frame title={appName(props.path)} sub="Rules for this app" wide>
      <Show when={list().length > 0} fallback={<p class="drill-note">No rules for this app</p>}>
        <div class="props">
          {/* by slot, not id: a rule replaced by one of the other action gets a
              new id, and a note being typed must not go with the old one */}
          <Key each={list()} by={({ rule }) => JSON.stringify([rule.direction, rule.scope, rule.profile])}>
            {(stored) => <RuleEntry stored={stored()} />}
          </Key>
        </div>
      </Show>
    </Frame>
  );
}

function blockedLine(blocked: StoredRule["blocked"]): string {
  if (!blocked?.count) return "No blocks counted yet";
  const at = momentLabel(blocked.last_ms, "minute");
  return blocked.count === 1 ? `Blocked once, on ${at}` : `Blocked ${blocked.count.toLocaleString()} times, last on ${at}`;
}

// for a control that went away or was disabled while it had the focus. if the
// user has moved on to something else since, that keeps it
const catchFocus = (element: HTMLElement) => {
  if (!document.activeElement || document.activeElement === document.body) element.focus();
};

function RuleEntry(props: { stored: StoredRule }) {
  const [editing, setEditing] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  let entry!: HTMLDivElement;
  let form: HTMLDivElement | undefined;
  let field!: HTMLInputElement;
  let noteButton!: HTMLButtonElement;
  const rule = () => props.stored.rule;
  const mark = () => `${rule().action} ${rule().direction === "outbound" ? "out" : "in"}`;
  const state = () =>
    !props.stored.enabled ? " · paused" : appliesIn(rule(), activeProfile()) ? "" : " · profile not active";

  const run = async (change: () => Promise<void>): Promise<boolean> => {
    setBusy(true);
    setError("");
    try {
      await change();
      return true;
    } catch (reason) {
      setError(String(reason));
      return false;
    } finally {
      setBusy(false);
    }
  };
  const edit = () => {
    setError("");
    setEditing(true);
    // set here rather than bound, so a refresh never touches what is typed
    field.value = rule().label ?? "";
    field.focus();
  };
  const stopEditing = () => {
    if (busy()) return;
    setError("");
    setEditing(false);
    catchFocus(noteButton);
  };
  const save = async () => {
    const note = field.value.trim() || null;
    if (note === rule().label) return stopEditing();
    if (await run(() => setRuleNote(props.stored.id, note))) stopEditing();
    else catchFocus(field);
  };
  const remove = async () => {
    const panel = entry.closest("aside")!;
    const near = entry.nextElementSibling ?? entry.previousElementSibling;
    await run(() => removeRule(props.stored.id));
    // the close button is at the top, so focusing it scrolls a long list away
    const left = [entry, near].find((one) => one?.isConnected);
    catchFocus((left ?? panel).querySelector<HTMLElement>(`[aria-label="${left ? "remove rule" : "close"}"]`)!);
  };
  // Esc in the field is the field's own; this takes it from the form's buttons
  closeOnEscape(() => form, stopEditing);

  return (
    <div ref={entry} class="rule-entry" role="group" aria-label={`${mark()}, ${describeScope(rule())}`}>
      <span class={`decision-mark ${rule().action}`}>{mark()}</span>
      <div class="rule-text">
        <b>{sentence(describeScope(rule()))}</b>
        <small>{sentence(describeLifetime(rule()))}{state()}</small>
        <Show when={rule().action === "block"}>
          <small>{blockedLine(props.stored.blocked)}</small>
        </Show>
        <RuleRemarks stored={props.stored} hideNote={editing()} />
        <Show
          when={editing()}
          fallback={
            <button ref={noteButton} class="rule-note-btn" onClick={edit}>{rule().label ? "Edit note" : "Add note"}</button>
          }
        >
          <div ref={form} class="rule-note-edit">
            <label class="field">
              <input
                ref={field}
                aria-label="Note"
                placeholder="Why this rule exists"
                maxlength={200}
                disabled={busy()}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    // or it clicks the button an unchanged note hands the focus to
                    event.preventDefault();
                    void save();
                  } else if (event.key === "Escape") stopEditing();
                }}
              />
            </label>
            <button class="btn" disabled={busy()} onClick={() => void save()}>Save</button>
            <button class="btn ghost" disabled={busy()} onClick={stopEditing}>Cancel</button>
          </div>
        </Show>
        <Show when={error()}><div class="tool-err" role="alert">{error()}</div></Show>
      </div>
      <button class="iconbtn" aria-label="remove rule" disabled={busy()} onClick={() => void remove()}>
        <Icon name="x" />
      </button>
    </div>
  );
}
