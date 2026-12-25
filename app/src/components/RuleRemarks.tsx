import { Show } from "solid-js";
import { describeConflict, type StoredRule } from "../lib/rules";
import { Icon } from "./Icon";

// the rule that wins over this one, if any, and the rule's note. the line has
// a span of its own because the host reads out no text that sits beside an icon
export function RuleRemarks(props: { stored: StoredRule; hideNote?: boolean }) {
  return (
    <>
      <Show when={describeConflict(props.stored)}>
        {(line) => <small class="rule-conflict"><Icon name="warning" size={12} /><span>{line()}</span></small>}
      </Show>
      <Show when={!props.hideNote && props.stored.rule.label}>
        {(note) => <small class="rule-note">{note()}</small>}
      </Show>
    </>
  );
}
