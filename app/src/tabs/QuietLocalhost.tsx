import { createEffect, createSignal, on as watch, Show } from "solid-js";
import { invoke } from "../lib/host";
import { restores } from "../lib/backup";
import { engine } from "../lib/engine";
import { shownUnlessOffline } from "../lib/errors";

type Heuristics = Record<string, boolean> & { quiet_localhost?: boolean };

export const QUIET_WARNING =
  "Programs that only talk to other programs on this PC won't raise a first-seen alert. You'll still be alerted the " +
  "first time they reach anything outside this PC. Be aware: some malware runs a local proxy or relay and talks to " +
  "it over localhost, and debugging or remote-control tools often listen locally. With this on, you won't see those " +
  "local connections announced. Check Activity if something looks off.";

// Settings > Notifications: skip first-seen alerts for localhost-only apps.
// it travels with the suspicious-behaviour switches, so the engine asks for
// elevation to turn it on, as it does to turn a check off
export function QuietLocalhost() {
  const [checks, setChecks] = createSignal<Heuristics>();
  const [confirming, setConfirming] = createSignal(false);
  const [msg, setMsg] = createSignal("");
  const on = () => checks()?.quiet_localhost ?? false;
  const load = async () => {
    try {
      setChecks(await invoke<Heuristics>("heuristics"));
    } catch (error) {
      setMsg(shownUnlessOffline(error));
    }
  };
  // now, after a settings file is restored, and when the engine comes back
  createEffect(watch([restores, engine.online], () => void load()));
  const apply = async (quiet: boolean) => {
    setConfirming(false);
    setMsg("");
    try {
      // read fresh, so a restore that has just finished is kept
      const next = { ...(await invoke<Heuristics>("heuristics")), quiet_localhost: quiet };
      await invoke("set_heuristics", { heuristics: next });
      setChecks(next);
    } catch (error) {
      setMsg(String(error));
    }
  };
  return (
    <>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Ignore apps that only talk to this PC (localhost)</span>
          <span class="set-desc">Skip the first-seen alert while an app only connects to this PC itself.</span>
          <Show when={on()}>
            <span class="set-desc">On: localhost-only apps are not announced.</span>
          </Show>
          <Show when={msg()}>
            <span class="set-desc">{msg()}</span>
          </Show>
        </div>
        <button
          class="rocker"
          role="switch"
          aria-checked={on()}
          aria-label="Ignore apps that only talk to this PC"
          disabled={!checks()}
          onClick={() => (on() ? void apply(false) : setConfirming(true))}
        >
          <span class="knob" />
        </button>
      </div>
      <Show when={confirming()}>
        <div class="set-row sub set-warning" role="alert">
          <div class="set-meta">
            <span class="set-desc">{QUIET_WARNING}</span>
          </div>
          <div class="set-confirm">
            <button class="btn" onClick={() => setConfirming(false)}>
              Cancel
            </button>
            <button class="btn" data-variant="danger" onClick={() => void apply(true)}>
              Turn on
            </button>
          </div>
        </div>
      </Show>
    </>
  );
}
