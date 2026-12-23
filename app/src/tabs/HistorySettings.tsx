import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { Icon } from "../components/Icon";
import { engine } from "../lib/engine";
import { bytes } from "../lib/format";
import { shownUnlessOffline } from "../lib/errors";
import { bugReport, clearConnectionLog, getDiagnostics, getRetention, setRetention, type Diagnostics as Diag, type Retention } from "../lib/history";

// Settings > History: how long the logs are kept, how large they may grow and
// whether connections are logged. a shorter time deletes history, so the engine
// asks for elevation without the rule grant
export function HistorySettings() {
  const [retention, setValue] = createSignal<Retention>();
  const [msg, setMsg] = createSignal("");
  const load = async () => {
    setMsg("");
    try {
      setValue(await getRetention());
    } catch (error) {
      setMsg(shownUnlessOffline(error));
    }
  };
  // now, and again whenever the engine comes back
  createEffect(on(engine.online, () => void load()));
  const save = async (next: Retention) => {
    setMsg("");
    try {
      await setRetention(next);
      setValue(await getRetention());
    } catch (error) {
      setMsg(String(error));
      // a fresh object puts the saved values back in the fields
      setValue(retention() && { ...retention()! });
    }
  };
  const [confirming, setConfirming] = createSignal(false);
  const [cleared, setCleared] = createSignal("");
  let trigger!: HTMLButtonElement;
  // the question takes its focused button with it when it closes
  const close = () => {
    setConfirming(false);
    trigger.focus();
  };
  const clear = async () => {
    close();
    setCleared("");
    try {
      await clearConnectionLog();
      setCleared("Connection log cleared.");
    } catch (error) {
      setCleared(String(error));
    }
  };
  const field = (label: string, key: "days" | "max_db_mb", min: number, max: number, unit: string, desc: string) => (
    <div class="set-row">
      <div class="set-meta">
        <span class="set-name">{label}</span>
        <span class="set-desc">{desc}</span>
      </div>
      <label class="num-field">
        <input
          type="number"
          min={min}
          max={max}
          step="1"
          aria-label={label}
          disabled={!retention()}
          value={retention()?.[key] ?? ""}
          onChange={(e) => {
            const current = retention();
            if (!current) return;
            const value = e.currentTarget.valueAsNumber;
            // an empty or unreadable box is not a request for the minimum, which
            // would delete history; put the saved value back instead
            if (e.currentTarget.value.trim() === "" || !Number.isFinite(value)) {
              e.currentTarget.value = String(current[key]);
              return;
            }
            void save({ ...current, [key]: Math.min(max, Math.max(min, Math.round(value))) });
          }}
        />
        <span class="unit">{unit}</span>
      </label>
    </div>
  );
  return (
    <div class="set-group">
      <div class="set-section">History</div>
      <Show when={msg()}>
        <div class="tool-err">{msg()}</div>
      </Show>
      {field("Keep history for", "days", 7, 365, "days", "Alerts, blocked connections, DNS lookups and logged connections older than this are deleted (7 to 365). Connections may be removed sooner to stay within the size limit.")}
      {field(
        "Largest database size",
        "max_db_mb",
        50,
        10240,
        "MB",
        "Past this, the oldest history and usage go first, whatever their age (50 to 10240).",
      )}
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Connection log</span>
          <span class="set-desc">
            Save which addresses each app connected to, when, and how much data it moved. It stays on this PC and is never
            sent anywhere. Turning it off keeps what is already saved.
          </span>
        </div>
        {/* an unread setting must not look like one that is off */}
        <Show when={retention()} fallback={<span class="set-status">Not available</span>}>
          <button
            class="rocker"
            role="switch"
            aria-checked={retention()?.log_connections}
            aria-label="Connection log"
            onClick={() => {
              const current = retention();
              if (current) void save({ ...current, log_connections: !current.log_connections });
            }}
          >
            <span class="knob" />
          </button>
        </Show>
      </div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Clear the connection log</span>
          <span class="set-desc">Delete every saved connection. Alerts, blocks, DNS lookups and usage are kept.</span>
          <span class="set-desc" role="status">{cleared()}</span>
        </div>
        <button ref={trigger} class="btn set-end" disabled={!retention() || confirming()} onClick={() => setConfirming(true)}>
          Clear
        </button>
      </div>
      <Show when={confirming()}>
        <div class="set-row sub set-warning" role="alert">
          <div class="set-meta">
            <span class="set-desc">Delete every saved connection? You can't undo this.</span>
          </div>
          <div class="set-confirm">
            <button class="btn" onClick={close}>
              Cancel
            </button>
            <button class="btn" data-variant="danger" onClick={() => void clear()}>
              Delete
            </button>
          </div>
        </div>
      </Show>
    </div>
  );
}

// Settings > Diagnostics: what a bug report needs, with personal details
// already removed by the engine
export function Diagnostics() {
  const [diag, setDiag] = createSignal<Diag>();
  const [msg, setMsg] = createSignal("");
  const load = async () => {
    setMsg("");
    try {
      setDiag(await getDiagnostics());
    } catch (error) {
      setMsg(String(error));
    }
  };
  onMount(() => void load());
  const copy = async () => {
    const current = diag();
    if (!current) return;
    setMsg("");
    try {
      await navigator.clipboard.writeText(bugReport(current, __APP_VERSION__, engine.version() ?? undefined));
      setMsg("Copied. User names, profile paths and host names were taken out.");
    } catch (error) {
      setMsg(`Could not copy: ${String(error)}`);
    }
  };
  return (
    <div class="set-group">
      <div class="set-section">Diagnostics</div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Database</span>
          <span class="set-desc">
            <Show when={diag()} fallback="Not available while the engine is offline.">
              {(d) => (
                <>
                  {bytes(d().db_bytes)} ·{" "}
                  <For each={d().rows}>
                    {([table, count], i) => (
                      <>
                        {i() > 0 ? ", " : ""}
                        {table.replace(/_/g, " ")} {count.toLocaleString()}
                      </>
                    )}
                  </For>
                </>
              )}
            </Show>
          </span>
        </div>
      </div>
      <Show when={diag()}>
        {(d) => (
          <pre class="diag-log" tabindex="0" aria-label="Engine log, last lines">
            {d().log_tail || "The engine log is empty."}
          </pre>
        )}
      </Show>
      <div class="set-actions">
        <button class="btn" onClick={() => void load()}>
          Refresh
        </button>
        <button class="btn" disabled={!diag()} onClick={() => void copy()}>
          <Icon name="check" /> Copy for bug report
        </button>
        <span class="set-msg" role="status">{msg()}</span>
      </div>
    </div>
  );
}
