import { Show } from "solid-js";
import { describeConflict, type StoredRule } from "../lib/rules";
import { Icon } from "./Icon";

// the rule that wins over this one, if any, and the rule's note
export function RuleRemarks(props: { stored: StoredRule; hideNote?: boolean }) {
  return (
    <>
      <Show when={describeConflict(props.stored)}>
        {(line) => <small class="rule-conflict"><Icon name="warning" size={12} />{line()}</small>}
      </Show>
      <Show when={!props.hideNote && props.stored.rule.label}>
        {(note) => <small class="rule-note">{note()}</small>}
      </Show>
    </>
  );
}
