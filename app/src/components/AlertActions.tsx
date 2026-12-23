import { createSignal, onMount, Show, type JSX } from "solid-js";
import { setTriage, triageOf, type Alert } from "../lib/alerts";
import { fileName } from "../lib/path";
import { isBlocked, refreshRules } from "../lib/rules";
import {
  blockAddresses,
  blockAppForever,
  isolateApp,
  isolationRules,
  killConnection,
  markFine,
  resolvedAddresses,
  respondable,
  runsTheNetwork,
  undoIsolation,
} from "../lib/respond";

const NO_APP = "This alert names no app, so there is no app to act on.";
const NETWORK_HOST = "This is part of Windows and runs your network. Blocking it can cut off the internet, so Iris does not offer it here.";

// every row with actions wants the rules (to offer Undo, or to see the app is
// already blocked); one read serves a screenful
const RULES_FRESH_MS = 5_000;
let rulesReadAt = 0;
const readRules = () => {
  if (Date.now() - rulesReadAt < RULES_FRESH_MS) return;
  rulesReadAt = Date.now();
  void refreshRules();
};

// the response actions on an alert, for its Alerts row and, when suspicious or
// from a threat feed, its pop-up card. each result shows inline and dismisses
// it. children are further buttons for the end of the row
export function AlertActions(props: { alert: Alert; children?: JSX.Element }) {
  const target = () => respondable(props.alert);
  const [busy, setBusy] = createSignal(false);
  const [note, setNote] = createSignal("");
  const [error, setError] = createSignal("");
  const [undone, setUndone] = createSignal(false);
  onMount(() => target() && readRules());

  const name = (path: string) => fileName(path);
  // the row and the card both open on a click, so keep it to the button
  const act = (run: () => Promise<string>) => async (event: MouseEvent) => {
    event.stopPropagation();
    if (busy()) return;
    setBusy(true);
    setError("");
    setNote("");
    try {
      setNote(await run());
      if (triageOf(props.alert) === "new") await setTriage(props.alert.id, "resolved").catch(() => undefined);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Show when={target()}>
      {(t) => {
        const app = () => t().app;
        const appTitle = (what: string) => (app() ? what : NO_APP);
        const cannotCut = () => (!app() ? NO_APP : runsTheNetwork(app()!) ? NETWORK_HOST : null);
        const isolated = () => {
          const until = t().isolatedUntil;
          const path = app();
          return until !== null && path !== null ? { path, until } : null;
        };
        const blockAddressLabel = () => (t().host ? "Block the address it resolved to" : "Block this address");
        const blockAddressTitle = () =>
          t().host
            ? `Iris filters by address, not by name: this blocks the addresses ${t().host} resolved to, for every app.`
            : `Block ${t().addr} for every app, both ways.`;
        const blockAddress = act(async () => {
          const host = t().host;
          const addresses = host ? await resolvedAddresses(host) : [t().addr!];
          if (addresses.length === 0) throw `Iris has not seen ${host} resolve to an address, so there is nothing to block yet.`;
          await blockAddresses(addresses);
          const list = addresses.join(", ");
          return host ? `Blocked ${list}, which ${host} resolved to, for every app.` : `Blocked ${list} for every app.`;
        });
        return (
          <div class="alert-actions" onClick={(event) => event.stopPropagation()}>
            <Show when={isolated()}>
              {(iso) => (
                <div class="alert-isolated">
                  Iris isolated {name(iso().path)} for 1 hour.
                  <Show when={!undone() && isolationRules(iso().path, iso().until).length > 0}>
                    <button
                      class="alert-triage-btn"
                      disabled={busy()}
                      onClick={act(async () => {
                        const lifted = await undoIsolation(iso().path, iso().until);
                        setUndone(true);
                        return lifted ? `${name(iso().path)} can connect again.` : "The isolation had already ended.";
                      })}
                    >
                      Undo
                    </button>
                  </Show>
                </div>
              )}
            </Show>
            <Show when={t().notIsolated && app()}>
              <div class="alert-isolated">
                Iris did not isolate {name(app()!)} automatically: {t().notIsolated}.
              </div>
            </Show>
            <div class="alert-action-row">
              <Show when={!isolated() || undone()}>
                <button
                  class="alert-triage-btn"
                  disabled={busy() || cannotCut() !== null || isBlocked(app()!)}
                  title={cannotCut() ?? (isBlocked(app()!) ? "This app is already blocked." : "Block all of this app's traffic both ways for an hour. It shows in Protect as a timed rule.")}
                  onClick={act(async () => {
                    await isolateApp(app()!);
                    return `${name(app()!)} is isolated for 1 hour. The rule is in Protect.`;
                  })}
                >
                  Isolate app (1 hour)
                </button>
              </Show>
              <button
                class="alert-triage-btn"
                disabled={busy() || cannotCut() !== null}
                title={cannotCut() ?? `Block this app's ${t().direction === "inbound" ? "incoming" : "outgoing"} connections until you lift it in Protect.`}
                onClick={act(async () => {
                  await blockAppForever(app()!, t().direction);
                  return `${name(app()!)} is blocked. Lift it in Protect.`;
                })}
              >
                Block app
              </button>
              <Show when={t().addr || t().host}>
                <button class="alert-triage-btn" disabled={busy()} title={blockAddressTitle()} onClick={blockAddress}>
                  {blockAddressLabel()}
                </button>
              </Show>
              <Show when={t().conn}>
                {(conn) => (
                  <button
                    class="alert-triage-btn"
                    disabled={busy()}
                    title="Cut this connection now. The app may open a new one."
                    onClick={act(async () => {
                      await killConnection(conn());
                      return "The connection is cut.";
                    })}
                  >
                    Kill connection
                  </button>
                )}
              </Show>
              <Show when={t().check}>
                {(check) => (
                  <button
                    class="alert-triage-btn"
                    disabled={busy() || !app()}
                    title={appTitle("Stop this check flagging this app. Undo it under Threats > Suspicious behaviour.")}
                    onClick={act(async () => {
                      await markFine(app()!, check());
                      return `This check will not flag ${name(app()!)} again. Undo it under Threats.`;
                    })}
                  >
                    This is fine
                  </button>
                )}
              </Show>
              {props.children}
            </div>
            <Show when={note()}>
              <div class="tool-note">{note()}</div>
            </Show>
            <Show when={error()}>
              <div class="alert-decision-error">{error()}</div>
            </Show>
          </div>
        );
      }}
    </Show>
  );
}
