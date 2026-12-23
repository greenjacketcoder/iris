import { batch, createEffect, createMemo, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { invoke, listen } from "../lib/host";
import {
  type Alert,
  type AlertKind,
  decisionAlreadySettled,
  fileName,
  type InfoCard,
  promptHost,
  visibleDecisionPrompts,
  visibleInfoCards,
} from "../lib/alerts";
import type { RuleOptions } from "../lib/rules";
import { AppIcon } from "./AppIcon";
import { AlertActions } from "./AlertActions";
import { Icon } from "./Icon";
import { sentence } from "../lib/format";
import { useCardTheme } from "../lib/theme";

// keep in sync with MAX_CARDS in prompt.rs
const MAX_CARDS = 3;
const INFO_TIMEOUT_MS = 8_000;
// longer once the pointer has been on a card: someone may be reading it
const POINTER_TIMEOUT_MS = 15_000;
// keep in sync with the card-out animation in styles.css
const EXIT_MS = 160;

const DURATIONS: Array<{ label: string; minutes?: number }> = [
  { label: "Always" },
  { label: "1 hour", minutes: 60 },
  { label: "Until restart", minutes: 0 },
];

type Answer = { host: boolean; minutes?: number };
// hosts: the name Iris saw each decision's address looked up as, by alert id
type PromptCards = { decisions: Alert[]; hosts?: Record<string, string>; info: InfoCard[]; error: string | null };

type Rect = { x: number; y: number; width: number; height: number };

// the height the stacked cards take, gaps included; 0 with none
export function stackHeight(rects: Rect[]): number {
  if (rects.length === 0) return 0;
  const top = Math.min(...rects.map((rect) => rect.y));
  return Math.max(...rects.map((rect) => rect.y + rect.height)) - top;
}

// the looked-up host name when Iris saw one, else the address
export function destination(remote: Extract<AlertKind, { kind: "new_app" }>["remote"], host?: string): string {
  return remote ? `${host ?? remote.addr}:${remote.port}` : "Network access";
}

export function ConnectionPrompt() {
  useCardTheme();
  const [decisions, setDecisions] = createSignal<Alert[]>([]);
  const [hosts, setHosts] = createSignal<Record<string, string>>({});
  const [info, setInfo] = createSignal<InfoCard[]>([]);
  const [loadError, setLoadError] = createSignal<string>();
  // the host closes when the count reaches zero, so stay quiet until the
  // first read lands
  const [loaded, setLoaded] = createSignal(false);
  // decisions answered or set aside here, hidden until the host's own list
  // catches up
  const [hidden, setHidden] = createSignal<Set<number>>(new Set());
  const [busy, setBusy] = createSignal<Set<number>>(new Set());
  const [error, setError] = createSignal<{ id: number; message: string }>();
  // each answer's choices, by alert id
  const [answers, setAnswers] = createSignal<Record<number, Answer>>({});
  const answerFor = (id: number): Answer => answers()[id] ?? { host: false };
  const choose = (id: number, change: Partial<Answer>) =>
    setAnswers((current) => ({ ...current, [id]: { ...(current[id] ?? { host: false }), ...change } }));
  let refreshSequence = 0;
  let resizeQueue = Promise.resolve();

  // a suspicious, threat or other alert card always keeps one slot, however
  // many decisions wait
  const reserved = () => (info().some((card) => card.rank !== "new_app") ? 1 : 0);
  const visibleDecisions = () =>
    visibleDecisionPrompts(decisions(), hidden(), MAX_CARDS - (loadError() ? 1 : 0) - reserved());
  const visibleInfo = () =>
    visibleInfoCards(info(), MAX_CARDS - visibleDecisions().length - (loadError() ? 1 : 0));
  // cards on their way out, keyed "i<id>" or "d<id>", so the host shrinks
  // only once they have faded
  const [leaving, setLeaving] = createSignal<Set<string>>(new Set());
  const leave = (key: string, done: () => void) => {
    if (leaving().has(key)) return;
    setLeaving((current) => new Set(current).add(key));
    window.setTimeout(
      () =>
        batch(() => {
          done();
          setLeaving((current) => {
            const next = new Set(current);
            next.delete(key);
            return next;
          });
        }),
      EXIT_MS,
    );
  };
  // each stacked prompt decides independently, so track in-flight ids as a set
  // rather than a single value that would freeze the whole stack
  const isBusy = (id: number) => busy().has(id);

  const refresh = async () => {
    const sequence = ++refreshSequence;
    try {
      const next = await invoke<PromptCards>("prompt_cards");
      if (sequence !== refreshSequence) return;
      setDecisions(next.decisions);
      setHosts(next.hosts ?? {});
      setHidden((current) => new Set(next.decisions.filter((alert) => current.has(alert.id)).map((alert) => alert.id)));
      setInfo(next.info);
      setLoadError(next.error ?? undefined);
    } catch (reason) {
      if (sequence === refreshSequence) setLoadError(String(reason));
    }
    setLoaded(true);
  };

  let stack: HTMLElement | undefined;
  // offset geometry forces layout and ignores any animation transform,
  // so the clip matches where each card settles, even before the host shows
  const cards = () => Array.from(stack?.querySelectorAll<HTMLElement>(".connection-prompt") ?? []);
  const cardRects = (): Rect[] =>
    cards().map((element) => ({
      x: element.offsetLeft,
      y: element.offsetTop,
      width: element.offsetWidth,
      height: element.offsetHeight,
    }));
  const reportHitRegion = () => {
    void invoke("set_prompt_hit_region", { rects: cardRects() }).catch(() => undefined);
  };
  // size the host to the cards as measured, then clip it to where they
  // settled in the resized window
  const fit = (count: number) => {
    resizeQueue = resizeQueue
      .then(() => invoke<void>("resize_connection_prompts", { count, height: stackHeight(cardRects()) || null }))
      .then(reportHitRegion)
      .catch(() => undefined);
  };
  const shownCount = () => visibleDecisions().length + visibleInfo().length + (loadError() ? 1 : 0);
  // one fit per burst of changes. a microtask, not a frame: the host may still
  // be hidden, and a hidden window gets no animation frames
  let fitQueued = false;
  const queueFit = () => {
    if (fitQueued) return;
    fitQueued = true;
    queueMicrotask(() => {
      fitQueued = false;
      fit(shownCount());
    });
  };
  // a card that grows or shrinks in place (a merged batch, an error, an
  // action's result) refits the host without a change in count
  const resized = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(queueFit);
  const observed = new Set<HTMLElement>();
  onCleanup(() => resized?.disconnect());

  const hide = (id: number) => setHidden((current) => new Set(current).add(id));
  const unhide = (id: number) =>
    setHidden((current) => {
      if (!current.has(id)) return current;
      const next = new Set(current);
      next.delete(id);
      return next;
    });

  const setDecisionAside = (id: number) =>
    leave(`d${id}`, () => {
      hide(id);
      void invoke("set_prompt_aside", { id }).catch(() => undefined);
    });

  const dismissInfo = (id: number) =>
    leave(`i${id}`, () => {
      setInfo((current) => current.filter((card) => card.id !== id));
      void invoke("dismiss_info_card", { id }).catch(() => undefined);
    });

  // dismisses an info card once its time is up, unless the focus is on it. moving
  // the pointer over it, the focus leaving and new text each start the time again.
  // the page is not told when the pointer leaves the card window, so a hover must
  // never hold a card
  const timeOut = (section: HTMLElement, card: () => InfoCard) => {
    let timer: number | undefined;
    const restart = (ms: number) => {
      window.clearInterval(timer);
      timer = window.setInterval(() => {
        // looked up, not tracked: a focused button that disables itself reports no focusout
        if (!document.hasFocus() || !section.contains(document.activeElement)) dismissInfo(card().id);
      }, ms);
    };
    section.addEventListener("pointermove", () => restart(POINTER_TIMEOUT_MS));
    section.addEventListener("focusout", () => restart(INFO_TIMEOUT_MS));
    createEffect(on(createMemo(() => card().body), () => restart(INFO_TIMEOUT_MS)));
    onCleanup(() => window.clearInterval(timer));
  };

  const openAlerts = (id: number) => {
    void invoke("open_alerts").catch(() => undefined);
    dismissInfo(id);
  };

  onMount(() => {
    // register cleanup synchronously: an onCleanup after an await runs outside
    // the owner scope and would silently fail to unregister these listeners
    let disposed = false;
    const unlisteners: Array<() => void> = [];
    const track = (pending: Promise<() => void>) => {
      void pending.then((unlisten) => (disposed ? unlisten() : unlisteners.push(unlisten)));
    };
    track(listen("connection-prompts-refresh", refresh));
    // the app asking again brings a set-aside card back; a decision settled
    // elsewhere arrives acknowledged and leaves
    track(
      listen<Alert>("engine-alert", ({ payload }) => {
        if (!payload.acknowledged) unhide(payload.id);
        void refresh();
      }),
    );
    // Escape sets the front decision aside (same as its X); it never decides,
    // so a stray key can't allow or block a connection
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      const shown = visibleDecisions();
      if (shown.length) setDecisionAside(shown[shown.length - 1].id);
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => {
      disposed = true;
      for (const unlisten of unlisteners) unlisten();
      window.removeEventListener("keydown", onKey);
    });
    void refresh();
  });

  createEffect(() => {
    if (!loaded()) return;
    shownCount();
    error();
    const now = new Set(cards());
    for (const card of observed) {
      if (!now.has(card)) {
        resized?.unobserve(card);
        observed.delete(card);
      }
    }
    const fresh = [...now].filter((card) => !observed.has(card));
    for (const card of fresh) {
      resized?.observe(card);
      observed.add(card);
    }
    // observing a new card reports its size, which fits the host; a card that
    // only left needs the fit asked for here
    if (!resized || fresh.length === 0) queueFit();
  });

  const decide = async (alert: Alert, action: "allow" | "block") => {
    if (isBusy(alert.id)) return;
    setBusy((current) => new Set(current).add(alert.id));
    setError(undefined);
    try {
      const answer = answerFor(alert.id);
      const options: RuleOptions = {
        remote: answer.host ? promptHost(alert) : undefined,
        minutes: answer.minutes,
      };
      await invoke("decide_alert", { id: alert.id, action, options });
      leave(`d${alert.id}`, () => hide(alert.id));
    } catch (reason) {
      if (decisionAlreadySettled(reason)) {
        hide(alert.id);
        void refresh();
      } else {
        setError({ id: alert.id, message: String(reason) });
      }
    } finally {
      setBusy((current) => {
        const next = new Set(current);
        next.delete(alert.id);
        return next;
      });
    }
  };

  return (
    <main class="connection-prompt-stack" ref={stack}>
      {/* keyed by id, not slot or object: a refresh brings new objects, and a
          card must stay bound to its own alert when others arrive or leave */}
      <Key each={visibleInfo()} by="id">
        {(card) => (
          <section
            class="connection-prompt info"
            classList={{ urgent: card().rank === "urgent", leaving: leaving().has(`i${card().id}`) }}
            role="status"
            ref={(section) => timeOut(section, card)}
          >
            <header>
              <span class="prompt-mark"><Icon name={card().rank === "urgent" ? "flag" : "shield"} /></span>
              <span><b>{card().title}</b></span>
              <button class="prompt-open" onClick={() => openAlerts(card().id)}>
                Open
              </button>
              <button class="iconbtn" aria-label="dismiss" onClick={() => dismissInfo(card().id)}>
                <Icon name="x" />
              </button>
            </header>
            <p class="prompt-body">{card().body}</p>
            {/* keyed by alert id: a card whose alert changes starts clean */}
            <Show when={card().alert?.id} keyed>
              {(_id: number) => (
                <div class="prompt-actions">
                  <AlertActions alert={card().alert!} />
                </div>
              )}
            </Show>
          </section>
        )}
      </Key>
      <Show when={loadError()}>
        {(message) => (
          <section class="connection-prompt info" role="alert">
            <header>
              <span class="prompt-mark"><Icon name="shield" /></span>
              <span><b>Could not load pending connections</b></span>
              <button class="iconbtn" aria-label="dismiss" onClick={() => setLoadError(undefined)}>
                <Icon name="x" />
              </button>
            </header>
            <p class="prompt-body prompt-error">{message()}</p>
          </section>
        )}
      </Show>
      <Key each={visibleDecisions()} by="id">
        {(alert) => {
          const application = () => alert().kind as Extract<AlertKind, { kind: "new_app" }>;
          return (
            <section
              class="connection-prompt"
              classList={{ leaving: leaving().has(`d${alert().id}`) }}
              role="alertdialog"
              aria-label={`New network connection from ${fileName(application().app)}`}
            >
              <header>
                <span class="prompt-mark"><Icon name="shield" /></span>
                <span><b>New network connection</b><small>Choose how Iris should handle this application</small></span>
                <button class="iconbtn" aria-label="dismiss" onClick={() => setDecisionAside(alert().id)}>
                  <Icon name="x" />
                </button>
              </header>
              <div class="prompt-app">
                <AppIcon path={application().app} />
                <span><b>{fileName(application().app)}</b><small>{application().app}</small></span>
              </div>
              <div class="prompt-target">
                <span><small>Destination</small><b>{destination(application().remote, hosts()[alert().id])}</b></span>
                <span><small>Protocol</small><b>{application().remote?.protocol.toUpperCase() ?? "Unknown"}</b></span>
                <span><small>Direction</small><b>{sentence(application().direction ?? "outbound")}</b></span>
              </div>
              <div class="prompt-options">
                <Show when={promptHost(alert())}>
                  {(host) => (
                    <div class="seg" role="group" aria-label="applies to">
                      <button classList={{ on: !answerFor(alert().id).host }} aria-pressed={!answerFor(alert().id).host} onClick={() => choose(alert().id, { host: false })}>
                        Any host
                      </button>
                      <button classList={{ on: answerFor(alert().id).host, "prompt-host": true }} aria-pressed={answerFor(alert().id).host} title={host()} onClick={() => choose(alert().id, { host: true })}>
                        {host()}
                      </button>
                    </div>
                  )}
                </Show>
                <div class="seg" role="group" aria-label="duration">
                  <For each={DURATIONS}>
                    {(duration) => (
                      <button
                        classList={{ on: answerFor(alert().id).minutes === duration.minutes }}
                        aria-pressed={answerFor(alert().id).minutes === duration.minutes}
                        onClick={() => choose(alert().id, { minutes: duration.minutes })}
                      >
                        {duration.label}
                      </button>
                    )}
                  </For>
                </div>
              </div>
              <Show when={error()?.id === alert().id}>
                <div class="prompt-error" role="alert">{error()?.message}</div>
              </Show>
              <footer>
                <button class="prompt-btn block" disabled={isBusy(alert().id)} onClick={() => decide(alert(), "block")}>Block</button>
                <button class="prompt-btn allow" disabled={isBusy(alert().id)} onClick={() => decide(alert(), "allow")}>
                  {isBusy(alert().id) ? "Applying…" : "Allow"}
                </button>
              </footer>
            </section>
          );
        }}
      </Key>
    </main>
  );
}
