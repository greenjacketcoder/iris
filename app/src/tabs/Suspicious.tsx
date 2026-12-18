import { createSignal, For, onMount, Show } from "solid-js";
import { invoke } from "../lib/host";

type Heuristics = {
  bad_port: boolean;
  beaconing: boolean;
  dns_long_label: boolean;
  dns_random: boolean;
  dns_flood: boolean;
};

const CHECKS: { id: keyof Heuristics; name: string; desc: string }[] = [
  {
    id: "bad_port",
    name: "Known-bad ports",
    desc: "An app connects out to a port malware is known for, like 4444 (Metasploit) or 31337 (Back Orifice).",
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
];

// Settings > Suspicious behaviour: one switch per heuristic, all on unless
// turned off. turning one off could hide malware, so the engine asks for
// elevation then, like a feed change; turning one on never does
export function Suspicious() {
  const [checks, setChecks] = createSignal<Heuristics>();
  const [msg, setMsg] = createSignal("");
  onMount(async () => {
    try {
      setChecks(await invoke<Heuristics>("heuristics"));
    } catch {
      /* engine offline */
    }
  });
  const toggle = async (id: keyof Heuristics) => {
    const current = checks();
    if (!current) return;
    const next = { ...current, [id]: !current[id] };
    setMsg("");
    try {
      await invoke("set_heuristics", { heuristics: next });
      setChecks(next);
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
            the same, so turn off any check that keeps flagging something you trust.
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
            <button
              class="rocker"
              role="switch"
              aria-checked={checks()?.[check.id] ?? true}
              aria-label={check.name}
              disabled={!checks()}
              onClick={() => void toggle(check.id)}
            >
              <span class="knob" />
            </button>
          </div>
        )}
      </For>
    </div>
  );
}
