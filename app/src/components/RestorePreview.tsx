import { createSignal, For, onMount, Show } from "solid-js";
import { restoreBackup, type BackupChange, type BackupPreview } from "../lib/backup";
import { engineTask } from "../lib/engine";
import { closeOnEscape } from "../lib/escape";

const kind = ({ before, after }: BackupChange) => (before === null ? "Added" : after === null ? "Removed" : "Changed");
const value = ({ before, after }: BackupChange) =>
  before === null || after === null ? (after ?? before) : `${before} → ${after}`;

// what restoring a settings file would change, and the question whether to.
// close hears whether it was restored, and hands the focus back. an app group
// brings its own words: the title, the button and the line when nothing changes
export function RestorePreview(props: {
  preview: BackupPreview;
  close: (restored: boolean) => void;
  title?: string;
  confirm?: string;
  unchanged?: string;
}) {
  const [error, setError] = createSignal("");
  const restoring = () => engineTask() === "backup";
  const empty = () => props.preview.sections.length === 0;
  let panel!: HTMLDivElement;
  const cancel = () => {
    if (!restoring()) props.close(false);
  };
  closeOnEscape(() => panel, cancel);
  onMount(() => panel.focus());
  const restore = async () => {
    setError("");
    const done = restoreBackup(props.preview.id);
    // the buttons switch off while it runs, and a disabled button drops the focus
    panel.focus();
    try {
      await done;
    } catch (reason) {
      setError(String(reason));
      return;
    }
    props.close(true);
  };
  return (
    <div
      ref={panel}
      class="restore-preview"
      role="dialog"
      aria-labelledby="restore-title"
      aria-describedby="restore-about"
      tabindex="-1"
    >
      <h3 id="restore-title">{props.title ?? "Restore from a file"}</h3>
      <div id="restore-about">
        <Show when={props.preview.notes.length > 0}>
          <div class="set-row sub set-warning restore">
            <div class="set-meta">
              <For each={props.preview.notes}>{(note) => <span class="set-desc">{note}</span>}</For>
            </div>
          </div>
        </Show>
        <span class="set-desc" role="status">
          {restoring()
            ? `${props.confirm ? "Changing the rules" : "Restoring your settings"}. This can take a few minutes.`
            : empty()
              ? (props.unchanged ?? "This file matches your current settings.")
              : `Nothing changes until you select ${props.confirm ?? "Restore"}.`}
        </span>
      </div>
      <Show when={!empty()}>
        <div class="restore-list" role="group" tabindex="0" aria-label="What would change">
          <For each={props.preview.sections}>
            {(section) => (
              <section>
                <h4 class="label">
                  {section.title} · {section.changes.length.toLocaleString()}{" "}
                  {section.changes.length === 1 ? "change" : "changes"}
                </h4>
                <ul>
                  <For each={section.changes}>
                    {(change) => (
                      <li>
                        <span class="decision-mark">{kind(change)}</span>
                        <span class="rule-text">
                          <b>{change.what}</b>
                          <Show when={value(change)}><span>{value(change)}</span></Show>
                          <Show when={change.path}><small>{change.path}</small></Show>
                        </span>
                      </li>
                    )}
                  </For>
                </ul>
              </section>
            )}
          </For>
        </div>
      </Show>
      <Show when={error()}><div class="tool-err" role="alert">{error()}</div></Show>
      <div class="set-confirm">
        <button class="btn" disabled={restoring()} onClick={cancel}>Cancel</button>
        <button class="btn" disabled={empty() || !!engineTask()} onClick={() => void restore()}>
          {restoring() ? (props.confirm ? "Working…" : "Restoring…") : (props.confirm ?? "Restore")}
        </button>
      </div>
    </div>
  );
}
