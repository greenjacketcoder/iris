import { createEffect, createSignal, Show } from "solid-js";
import { invoke } from "../lib/host";
import { engine, engineTask, setEngineTask } from "../lib/engine";

export const RESTORE_WARNING =
  "This stops Iris's engine and lifts every Iris block and speed limit. Nothing is blocked or recorded until the " +
  "engine next starts. Your rules and mode are kept and apply again then, including after Windows restarts. If the " +
  "mode is Ask or Lockdown, blocking comes back then too.";

// the way back online when the engine is down and its blocks are not. it never
// asks the engine anything, so it works with nothing connected. startLabel is
// the button beside it that starts the engine again
export function RestoreInternet(props: { startLabel: string }) {
  const [confirming, setConfirming] = createSignal(false);
  const [msg, setMsg] = createSignal("");
  let trigger!: HTMLButtonElement;
  // a running engine enforces again, so an earlier outcome no longer holds
  createEffect(() => engine.online() && setMsg(""));
  // the question takes its focused button with it when it closes
  const close = () => {
    setConfirming(false);
    trigger.focus();
  };
  const restore = async () => {
    close();
    setEngineTask("restore");
    setMsg("");
    try {
      await invoke("restore_internet");
      setMsg(
        `Iris is stopped and no longer blocks anything. Your rules and mode are kept. To turn protection back on, select ${props.startLabel}.`,
      );
    } catch (error) {
      setMsg(String(error));
    }
    setEngineTask("");
  };
  return (
    <>
      <button ref={trigger} class="btn" disabled={!!engineTask()} onClick={() => setConfirming(true)}>
        {engineTask() === "restore" ? "Restoring…" : "Restore internet"}
      </button>
      <Show when={confirming()}>
        <div class="set-row sub set-warning restore" role="alert">
          <div class="set-meta">
            <span class="set-desc">{RESTORE_WARNING}</span>
          </div>
          <div class="set-confirm">
            <button class="btn" onClick={close}>
              Cancel
            </button>
            <button class="btn" data-variant="danger" disabled={!!engineTask()} onClick={() => void restore()}>
              Restore internet
            </button>
          </div>
        </div>
      </Show>
      <Show when={msg()}>
        <span class="set-msg restore" role="alert">{msg()}</span>
      </Show>
    </>
  );
}
