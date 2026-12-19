import { createSignal, For, onMount, Show } from "solid-js";
import { Icon } from "../components/Icon";
import { engine } from "../lib/engine";
import { bytes } from "../lib/format";
import { shownUnlessOffline } from "../lib/errors";
import { bugReport, getDiagnostics, getRetention, setRetention, type Diagnostics as Diag, type Retention } from "../lib/history";

// Settings > History: how long the logs are kept and how large they may grow.
// a shorter time deletes history, so the engine asks for elevation without
// the rule grant
export function HistorySettings() {
  const [retention, setValue] = createSignal<Retention>();
  const [msg, setMsg] = createSignal("");
  onMount(async () => {
    try {
      setValue(await getRetention());
    } catch (error) {
      setMsg(shownUnlessOffline(error));
    }
  });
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
  const field = (label: string, key: keyof Retention, min: number, max: number, unit: string, desc: string) => (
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
      {field("Keep history for", "days", 7, 365, "days", "Alerts, blocked connections and DNS lookups older than this are deleted (7 to 365).")}
      {field(
        "Largest database size",
        "max_db_mb",
        50,
        10240,
        "MB",
        "Past this, the oldest history and usage go first, whatever their age (50 to 10240).",
      )}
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
        <Show when={msg()}>
          <span class="set-msg">{msg()}</span>
        </Show>
      </div>
    </div>
  );
}
