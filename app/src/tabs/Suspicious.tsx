import { createEffect, createSignal, For, on, Show } from "solid-js";
import { Icon } from "../components/Icon";
import { fileName } from "../lib/path";
import { restores } from "../lib/backup";
import { engine } from "../lib/engine";
import { shownUnlessOffline } from "../lib/errors";
import { CHECK_NAMES, getHeuristics, removeFine, setHeuristics, type Heuristics } from "../lib/respond";

type Switch = "bad_port" | "beaconing" | "dns_long_label" | "dns_random" | "dns_flood" | "upload_spike" | "destination_burst";
type AutoSwitch = "isolate_bad_port" | "isolate_threat_feed";

const CHECKS: { id: Switch; name: string; desc: string; auto?: AutoSwitch }[] = [
  {
    id: "bad_port",
    name: "Known-bad ports",
    desc: "An app connects out to a port malware is known for, like 4444 (Metasploit) or 31337 (Back Orifice).",
    auto: "isolate_bad_port",
  },
  {
    id: "beaconing",
    name: "Regular check-ins",
    desc: "An app contacts the same server like clockwork, at least six times, 10 seconds to an hour apart.",
  },
  {
    id: "dns_long_label",
    name: "Very long DNS names",
    desc: "An app looks up a name with a part over 50 characters, which can carry data out hidden in DNS.",
  },
  {
    id: "dns_random",
    name: "Random-looking names",
    desc: "An app looks up a name that looks made up, the way some malware finds its controller.",
  },
  {
    id: "dns_flood",
    name: "DNS floods",
    desc: "An app looks up 60 different names under one domain within a minute, a sign of DNS tunneling.",
  },
  {
    id: "upload_spike",
    name: "Unusual uploads",
    desc: "An app sends at least 1 GB to the internet in a day, and at least five times what it sent on its busiest day in the past 6 weeks. Iris learns each app for two weeks first.",
  },
  {
    id: "destination_burst",
    name: "Unusually many destinations",
    desc: "An app exchanges data with at least 500 internet hosts in a day, and at least five times as many as on its busiest day in the past 6 weeks. Iris learns each app for two weeks first.",
  },
];

// alert only, or isolate the flagged app for an hour. off by default
function AutoResponse(props: { label: string; on: boolean; disabled: boolean; choose: (on: boolean) => void }) {
  return (
    <label class="decision-select">
      <select
        aria-label={`When ${props.label} flags an app`}
        value={props.on ? "isolate" : "alert"}
        disabled={props.disabled}
        onChange={(event) => props.choose(event.currentTarget.value === "isolate")}
      >
        <option value="alert">Alert only</option>
        <option value="isolate">Isolate the app for 1 hour automatically</option>
      </select>
    </label>
  );
}

// Threats > Suspicious behaviour: one switch per heuristic, all on unless
// turned off; the automatic response for the two that are more than guesses;
// and the apps the user called fine. anything that hides alerts or changes
// what Iris enforces asks for elevation, like a feed change
export function Suspicious() {
  const [checks, setChecks] = createSignal<Heuristics>();
  const [msg, setMsg] = createSignal("");
  const load = async () => {
    try {
      setChecks(await getHeuristics());
    } catch (error) {
      setMsg(shownUnlessOffline(error));
    }
  };
  // now, after a settings file is restored, and when the engine comes back
  createEffect(on([restores, engine.online], () => void load()));
  const change = async (part: Partial<Heuristics>) => {
    setMsg("");
    try {
      // read fresh, so a restore that has just finished is kept
      const next = { ...(await getHeuristics()), ...part };
      await setHeuristics(next);
      setChecks(next);
    } catch (error) {
      setMsg(String(error));
    }
  };
  const toggle = (id: Switch) => {
    const current = checks();
    if (current) void change({ [id]: !current[id] });
  };
  const unfine = async (fine: Heuristics["fine"][number]) => {
    setMsg("");
    try {
      setChecks(await removeFine(fine.app, fine.check));
    } catch (error) {
      setMsg(String(error));
    }
  };
  return (
    <div class="set-group">
      <div class="set-section">Suspicious behaviour</div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Warn about behaviour malware shows</span>
          <span class="set-desc">
            These are guesses: each alert says what was seen and that it may be malware. Normal programs sometimes do
            the same, so turn off any check that keeps flagging something you trust, or answer "This is fine" on its
            alert.
          </span>
          <span class="set-desc">
            Known-bad ports and threat-feed hits can also isolate the app for an hour on their own. The other checks
            only alert: they are guesses that normal software trips. Iris never isolates Windows, its service host,
            or itself.
          </span>
          <Show when={msg()}><span class="set-desc">{msg()}</span></Show>
        </div>
      </div>
      <For each={CHECKS}>
        {(check) => (
          <div class="set-row sub">
            <div class="set-meta">
              <span class="set-name">{check.name}</span>
              <span class="set-desc">{check.desc}</span>
            </div>
            <Show when={check.auto}>
              {(auto) => (
                <AutoResponse
                  label={check.name}
                  on={checks()?.[auto()] ?? false}
                  disabled={!checks() || !(checks()?.[check.id] ?? true)}
                  choose={(on) => void change({ [auto()]: on })}
                />
              )}
            </Show>
            <button
              class="rocker"
              role="switch"
              aria-checked={checks()?.[check.id] ?? true}
              aria-label={check.name}
              disabled={!checks()}
              onClick={() => toggle(check.id)}
            >
              <span class="knob" />
            </button>
          </div>
        )}
      </For>
      <div class="set-row sub">
        <div class="set-meta">
          <span class="set-name">Threat-feed hits</span>
          <span class="set-desc">An app reaches an address, or looks up a domain, that an enabled threat feed lists.</span>
        </div>
        <AutoResponse
          label="a threat feed"
          on={checks()?.isolate_threat_feed ?? false}
          disabled={!checks()}
          choose={(on) => void change({ isolate_threat_feed: on })}
        />
      </div>
      <Show when={(checks()?.fine ?? []).length > 0}>
        <div class="set-row sub">
          <div class="set-meta">
            <span class="set-name">Marked "This is fine"</span>
            <span class="set-desc">These checks no longer flag these apps. Remove one to be warned again.</span>
          </div>
        </div>
        <For each={checks()?.fine ?? []}>
          {(fine) => (
            <div class="set-row sub">
              <div class="set-meta">
                <span class="set-name">{fileName(fine.app)}</span>
                <span class="set-desc">
                  {CHECK_NAMES[fine.check]} · {fine.app}
                </span>
              </div>
              <button class="btn" aria-label={`Remove "This is fine" for ${fileName(fine.app)}`} onClick={() => void unfine(fine)}>
                <Icon name="x" /> Remove
              </button>
            </div>
          )}
        </For>
      </Show>
    </div>
  );
}
