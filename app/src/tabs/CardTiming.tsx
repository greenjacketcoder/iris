import { createSignal, For, Show } from "solid-js";
import { endQuietDay, quietUntil, snoozeCards, snoozeUntil, type SnoozeSpan } from "../lib/settings";
import { visibleClock } from "../lib/visibleClock";

const SPANS: { id: SnoozeSpan; label: string }[] = [
  { id: "snooze-1h", label: "1 hour" },
  { id: "snooze-8h", label: "8 hours" },
  { id: "snooze-tomorrow", label: "Until tomorrow" },
];

// "15:40", or "Fri 08:00" when it is not today
export function endLabel(until: number, now: number): string {
  const at = new Date(until);
  const time = at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return at.toDateString() === new Date(now).toDateString()
    ? time
    : `${at.toLocaleDateString([], { weekday: "short" })} ${time}`;
}

// the quiet first day and the card snooze, beside the card switches
export function CardTiming() {
  const [now, setNow] = createSignal(Date.now());
  visibleClock(30_000, setNow);
  const quiet = () => quietUntil() > now();
  const snoozed = () => snoozeUntil() > now();
  return (
    <>
      <Show when={quiet()}>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Quiet first day</span>
            <span class="set-desc">
              New apps go to Alerts without a card until {endLabel(quietUntil(), now())}, while Iris learns what you run.
            </span>
          </div>
          <button class="btn" onClick={endQuietDay}>Show cards now</button>
        </div>
      </Show>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Snooze cards</span>
          <span class="set-desc">
            {snoozed()
              ? `Snoozed until ${endLabel(snoozeUntil(), now())}. Alerts are still recorded.`
              : "Hold every card for a while. Alerts are still recorded. The tray menu has the same choices."}
          </span>
        </div>
        <Show
          when={snoozed()}
          fallback={
            <div class="seg" role="group" aria-label="snooze cards">
              <For each={SPANS}>{(span) => <button onClick={() => void snoozeCards(span.id)}>{span.label}</button>}</For>
            </div>
          }
        >
          <button class="btn" onClick={() => void snoozeCards("snooze-off")}>Resume</button>
        </Show>
      </div>
    </>
  );
}
