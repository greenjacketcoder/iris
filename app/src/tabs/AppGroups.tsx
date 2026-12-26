import { createEffect, createMemo, createSignal, For, onMount, Show } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { AppIcon } from "../components/AppIcon";
import { Icon } from "../components/Icon";
import { RestorePreview } from "../components/RestorePreview";
import { appName, knownApps, refreshKnownApps } from "../lib/apps";
import type { BackupPreview } from "../lib/backup";
import { engine, engineTask } from "../lib/engine";
import { closeOnEscape } from "../lib/escape";
import { sentence } from "../lib/format";
import { groups, groupSummary, refreshGroups, replaceGroup, type AppGroup, type GroupAction } from "../lib/groups";
import { pathKey } from "../lib/path";
import { rules } from "../lib/rules";

export type GroupPreview = { name: string; action: GroupAction; preview: BackupPreview };

// these speak of rules: a timed, profile or quota block can still hold an app
const ACTIONS: Array<{ action: GroupAction; label: string; title?: string; unchanged: string; done: string }> = [
  {
    action: "block",
    label: "Block",
    unchanged: "Nothing to change: every app in this group already has a permanent Block rule.",
    done: "Block rules set for the apps in",
  },
  {
    action: "allow",
    label: "Allow",
    unchanged: "Nothing to change: every app in this group already has a permanent Allow rule.",
    done: "Allow rules set for the apps in",
  },
  {
    action: null,
    label: "Open",
    title: "Lift the permanent outgoing rules of these apps. Timed, profile and quota blocks stay.",
    unchanged: "Nothing to change: no app in this group has a permanent outgoing rule in force.",
    done: "Permanent outgoing rules lifted for the apps in",
  },
];
const wordsFor = (action: GroupAction) => ACTIONS.find((choice) => choice.action === action)!;

const MAX_LINES = 100;
const { compare } = new Intl.Collator();

// Protect > App groups. Protect holds what is open here, since that moves its
// table and it shows only one preview at a time
export function AppGroups(props: {
  /// the group in the editor, "" for a new one, null while it is closed
  editing: string | null;
  edit: (name: string | null) => void;
  preview: GroupPreview | null;
  ask: (name: string, action: GroupAction) => Promise<void>;
  /// hears what was done, "" when nothing was
  closePreview: (note: string) => void;
  locked: boolean;
  focusNew: () => void;
}) {
  let panel!: HTMLDivElement;
  let asked: HTMLButtonElement | undefined;
  // a restart or a change made elsewhere can leave another list behind
  createEffect(() => {
    engine.online();
    void refreshGroups();
  });

  const ask = async (button: HTMLButtonElement, name: string, action: GroupAction) => {
    asked = button;
    await props.ask(name, action);
    if (!props.preview) button.focus();
  };
  // back to the button that opened it: a renamed group has a new row by now, a
  // new or deleted one goes back to New group
  const closeEditor = (name: string | null) => {
    props.edit(null);
    const row = groups().findIndex((group) => group.name === name);
    const button = panel?.querySelectorAll<HTMLButtonElement>(".group-edit")[row];
    if (button) button.focus();
    else props.focusNew();
  };

  return (
    <Show when={groups().length > 0 || props.editing !== null || props.preview !== null}>
      <div ref={panel} class="panel scoped-rules app-groups">
        <span class="label">App groups</span>
        <Key each={groups()} by={(group) => group.name}>
          {(group) => (
            <div class="set-row">
              <div class="set-meta">
                <span class="set-name">{group().name}</span>
                <span class="set-desc">{groupSummary(group(), rules())}</span>
              </div>
              <For each={ACTIONS}>
                {({ action, label, title }) => (
                  <button
                    class="btn"
                    disabled={props.locked}
                    title={title}
                    aria-label={`${label} the apps in ${group().name}`}
                    onClick={(event) => void ask(event.currentTarget, group().name, action)}
                  >
                    {label}
                  </button>
                )}
              </For>
              <button
                class="btn icon group-edit"
                disabled={props.locked}
                title="Edit group"
                aria-label={`Edit ${group().name}`}
                onClick={() => props.edit(group().name)}
              >
                <Icon name="edit" />
              </button>
            </div>
          )}
        </Key>
        <Show when={props.editing !== null}>
          <GroupEditor group={groups().find((group) => group.name === props.editing)} close={closeEditor} />
        </Show>
        <Show when={props.preview} keyed>
          {({ name, action, preview }) => {
            const { label, unchanged, done } = wordsFor(action);
            return (
              <RestorePreview
                preview={preview}
                title={`${label} "${name}"`}
                confirm={label}
                unchanged={unchanged}
                close={(applied) => {
                  props.closePreview(applied ? `${done} "${name}".` : "");
                  asked?.focus();
                }}
              />
            );
          }}
        </Show>
      </div>
    </Show>
  );
}

// close hears the name the edited group has now, null for a new or deleted one
function GroupEditor(props: { group?: AppGroup; close: (name: string | null) => void }) {
  // the group as it was opened: a refresh must not replace what is being edited
  const group = props.group;
  const own = (group?.apps ?? []).map(pathKey);
  const [name, setName] = createSignal(group?.name ?? "");
  const [query, setQuery] = createSignal("");
  const [chosen, setChosen] = createSignal(own);
  const [deleting, setDeleting] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  let editor!: HTMLDivElement;
  let nameField!: HTMLInputElement;
  let searchField!: HTMLInputElement;
  let deleteButton!: HTMLButtonElement;
  let keepButton!: HTMLButtonElement;

  const byName = (paths: string[]) => paths.toSorted((a, b) => compare(appName(a), appName(b)));
  // the group's own apps lead, also those Iris no longer knows
  const paths = createMemo(() => {
    const others = [...knownApps().map((known) => known.app), ...rules().map(({ rule }) => rule.app)];
    return [...new Set([...byName(own), ...byName(others.map(pathKey))])];
  });
  const matching = createMemo(() => {
    const needle = query().trim().toLowerCase();
    return needle
      ? paths().filter((path) => path.includes(needle) || appName(path).toLowerCase().includes(needle))
      : paths();
  });

  const cancel = () => {
    if (!busy()) props.close(group?.name ?? null);
  };
  const keep = () => {
    if (busy()) return;
    setDeleting(false);
    deleteButton.focus();
  };
  // Esc undoes the last step before it closes the editor
  const back = () => {
    if (deleting()) keep();
    else if (query() && document.activeElement === searchField) setQuery("");
    else cancel();
  };
  closeOnEscape(() => editor, back);
  onMount(() => {
    nameField.focus();
    // an app can have shown up since Protect read the list
    void refreshKnownApps();
  });

  const replace = async (next: AppGroup | null) => {
    setBusy(true);
    setError("");
    try {
      await replaceGroup(group?.name ?? null, next);
    } catch (reason) {
      setError(sentence(String(reason)));
      setBusy(false);
      nameField.focus();
      return;
    }
    props.close(group && next ? next.name : null);
  };
  const save = () => {
    if (chosen().length === 0) setError("Choose at least one app.");
    else void replace({ name: name().trim().replace(/\s+/g, " "), apps: chosen() });
  };

  return (
    <div
      ref={editor}
      class="restore-preview"
      role="dialog"
      aria-labelledby="group-title"
      onKeyDown={(event) => {
        // closeOnEscape leaves Esc in a field to that field
        if (event.key !== "Escape") return;
        event.preventDefault();
        back();
      }}
    >
      <h3 id="group-title">{group ? "Edit group" : "New group"}</h3>
      <div class="tool-row">
        <label class="field">
          <input
            ref={nameField}
            aria-label="Group name"
            placeholder="Group name"
            maxlength={200}
            value={name()}
            onInput={(event) => setName(event.currentTarget.value)}
          />
        </label>
        <label class="field">
          <Icon name="search" />
          <input
            ref={searchField}
            aria-label="Search apps to add"
            placeholder="Search apps or paths"
            value={query()}
            onInput={(event) => setQuery(event.currentTarget.value)}
          />
        </label>
      </div>
      <div class="picker-list" role="group" aria-label="Apps in this group">
        <For
          each={matching().slice(0, MAX_LINES)}
          fallback={<div class="picker-empty">{query().trim() ? "No app matches" : "No apps seen yet"}</div>}
        >
          {(path) => (
            <label class="picker-row">
              <input
                type="checkbox"
                checked={chosen().includes(path)}
                onChange={(event) =>
                  setChosen(
                    event.currentTarget.checked ? [...chosen(), path] : chosen().filter((other) => other !== path),
                  )
                }
              />
              <AppIcon path={path} />
              <span class="rule-text">
                <b>{appName(path)}</b>
                <small>{path}</small>
              </span>
            </label>
          )}
        </For>
      </div>
      <span class="set-desc" role="status">
        {chosen().length} {chosen().length === 1 ? "app" : "apps"} chosen
        {matching().length > MAX_LINES ? " · Type to narrow the list" : ""}
      </span>
      <Show when={error()}><div class="tool-err" role="alert">{error()}</div></Show>
      <Show
        when={deleting()}
        fallback={
          <div class="set-confirm">
            <Show when={group}>
              <button
                ref={deleteButton}
                class="btn"
                data-variant="danger"
                disabled={busy()}
                onClick={() => {
                  setDeleting(true);
                  keepButton.focus();
                }}
              >
                Delete group
              </button>
            </Show>
            <button class="btn" disabled={busy()} onClick={cancel}>Cancel</button>
            <button class="btn" disabled={busy() || !!engineTask()} onClick={save}>Save</button>
          </div>
        }
      >
        <div class="set-confirm" role="alert">
          <span class="set-desc">Delete this group? The rules of its apps stay as they are.</span>
          <button ref={keepButton} class="btn" disabled={busy()} onClick={keep}>Keep</button>
          <button class="btn" data-variant="danger" disabled={busy() || !!engineTask()} onClick={() => void replace(null)}>
            Delete
          </button>
        </div>
      </Show>
    </div>
  );
}
