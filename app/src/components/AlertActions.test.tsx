// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import type { Alert, Flagged, WatchReason } from "../lib/alerts";
import { refreshRules } from "../lib/rules";
import { AlertActions } from "./AlertActions";
import { Suspicious } from "../tabs/Suspicious";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn() }));

const BOT = "C:\\Apps\\bot.exe";
const heuristics = {
  bad_port: true,
  beaconing: true,
  dns_long_label: true,
  dns_random: true,
  dns_flood: true,
  upload_spike: true,
  destination_burst: false,
  quiet_localhost: false,
  fine: [{ app: BOT, check: "beaconing" }],
  isolate_bad_port: false,
  isolate_threat_feed: false,
};
// what the engine answers to a read; anything else is a change
const reads: Record<string, unknown> = { list_rules: [], host_addresses: ["198.51.100.1", "198.51.100.2"], heuristics };

function alert(reason: WatchReason, detail: Partial<Flagged>, app: string | null = BOT): Alert {
  const full: Flagged = { addr: null, remote_port: null, local_port: null, host: null, isolated_until: null, not_isolated: null, ...detail };
  return { id: 4, at_ms: 0, acknowledged: false, triage: "new", kind: { kind: "watch", reason, app, message: "m", detail: full } };
}

const everyday = (kind: Alert["kind"]): Alert => ({ id: 4, at_ms: 0, acknowledged: false, triage: "new", kind });

// solid delegates click events to the document
function mount(a: Alert) {
  const host = document.body.appendChild(document.createElement("div"));
  const dispose = render(() => <AlertActions alert={a} />, host);
  return {
    host,
    labels: () => Array.from(host.querySelectorAll("button"), (b) => b.textContent?.trim()),
    button: (label: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === label)!,
    done: () => {
      dispose();
      host.remove();
    },
  };
}

const changes = () => vi.mocked(invoke).mock.calls.filter(([name]) => !(name in reads)).map(([name, args]) => [name, args]);

beforeEach(() => {
  vi.mocked(invoke).mockReset().mockImplementation(async (name) => reads[name] ?? null);
});

const port = alert("suspicious_port", { addr: "198.51.100.7", remote_port: 4444, local_port: 50000 });

describe("which actions an alert offers", () => {
  it.each<[string, Alert, string[]]>([
    ["a known-bad port with an open connection offers every action", port,
      ["Isolate app (1 hour)", "Block app", "Block this address", "Kill connection", "This is fine"]],
    ["a beacon names an address but no connection to cut", alert("beaconing", { addr: "203.0.113.7" }),
      ["Isolate app (1 hour)", "Block app", "Block this address", "This is fine"]],
    ["a DNS alert blocks what the name resolved to, saying it filters by address", alert("dns_random_name", { host: "xkqzjvbplmtr.com" }),
      ["Isolate app (1 hour)", "Block app", "Block the address it resolved to", "This is fine"]],
    ["an unusual upload is about the app, so it offers no address", alert("upload_spike", {}),
      ["Isolate app (1 hour)", "Block app", "This is fine"]],
    ["an everyday alert about one app offers to isolate or block it, and no check to silence",
      everyday({ kind: "watch", reason: "new_host", app: BOT, message: "m", detail: null }), ["Isolate app (1 hour)", "Block app"]],
    ["other alerts get no actions", everyday({ kind: "watch", reason: "quota", app: BOT, message: "m", detail: null }), []],
  ])("%s", (_, shown, labels) => {
    const view = mount(shown);
    expect(view.labels()).toEqual(labels);
    view.done();
  });

  it("never offers to cut off Windows or its service host", () => {
    // null: an alert that names no app has nothing to cut off either
    for (const app of ["System", "C:\\Windows\\System32\\svchost.exe", "c:\\windows\\system32\\ntoskrnl.exe", null]) {
      const view = mount(alert("threat_feed", { addr: "198.51.100.7", not_isolated: "it runs your network" }, app));
      for (const label of ["Isolate app (1 hour)", "Block app"]) expect(view.button(label).disabled).toBe(true);
      if (app) expect(view.host.textContent).toContain("automatically: it runs your network.");
      view.done();
    }
    // the same name somewhere else is not Windows
    const fake = mount(alert("suspicious_port", {}, "C:\\Users\\me\\svchost.exe"));
    expect(fake.button("Block app").disabled).toBe(false);
    fake.done();
  });

  it("an automatic isolation says so, offers Undo, and Undo removes both timed rules", async () => {
    const until = Date.now() + 3_600_000;
    const timed = (id: number, direction: string) => ({
      id,
      enabled: true,
      filter_ids: [],
      rule: { app: BOT.toLowerCase(), direction, action: "block", label: null, lifetime: { kind: "until", at_ms: until } },
    });
    let stored = [timed(1, "outbound"), timed(2, "inbound")];
    vi.mocked(invoke).mockImplementation(async (name, args) => {
      if (name === "list_rules") return stored;
      if (name === "rule_remove") stored = stored.filter((r) => r.id !== (args as { id: number }).id);
      return null;
    });
    await refreshRules();
    const view = mount(alert("suspicious_port", { addr: "198.51.100.7", isolated_until: until }));
    expect(view.host.textContent).toContain("Iris isolated bot.exe for 1 hour.");
    expect(view.labels()).not.toContain("Isolate app (1 hour)");
    view.button("Undo").click();
    await vi.waitFor(() => expect(view.host.textContent).toContain("bot.exe can connect again."));
    expect(changes().filter(([name]) => name === "rule_remove")).toEqual([
      ["rule_remove", { id: 1 }],
      ["rule_remove", { id: 2 }],
    ]);
    view.done();
  });
});

describe("what each action calls", () => {
  it.each<[string, Alert, string, unknown[]]>([
    ["isolates with two timed blocks through the rule path and resolves the alert", port, "Isolate app (1 hour)", [
      ["rule_add", { path: BOT, direction: "outbound", action: "block", options: { minutes: 60 } }],
      ["rule_add", { path: BOT, direction: "inbound", action: "block", options: { minutes: 60 } }],
    ]],
    ["blocks the app like Protect's Block", port, "Block app",
      [["rule_add", { path: BOT, direction: "outbound", action: "block" }]]],
    ["blocks incoming connections when the alert is about one",
      everyday({ kind: "new_app", app: BOT, remote: null, direction: "inbound" }), "Block app",
      [["rule_add", { path: BOT, direction: "inbound", action: "block" }]]],
    ["blocks the address for every app", port, "Block this address",
      [["address_block", { blocked: true, entry: "198.51.100.7" }]]],
    ["blocks each address a DNS name resolved to", alert("dns_flood", { host: "tunnel.example" }), "Block the address it resolved to", [
      ["address_block", { blocked: true, entry: "198.51.100.1" }],
      ["address_block", { blocked: true, entry: "198.51.100.2" }],
    ]],
    ["cuts the connection through the Activity kill path", port, "Kill connection",
      [["kill_connection", { localPort: 50000, remoteAddr: "198.51.100.7", remotePort: 4444 }]]],
    ["marks the app fine for that one check through set_heuristics", port, "This is fine",
      [["set_heuristics", { heuristics: { ...heuristics, fine: [...heuristics.fine, { app: BOT, check: "suspicious_port" }] } }]]],
  ])("%s", async (_, shown, label, asked) => {
    const view = mount(shown);
    view.button(label).click();
    await vi.waitFor(() => expect(view.host.querySelector(".tool-note, .alert-decision-error")).not.toBeNull());
    view.done();
    expect(changes()).toEqual([...asked, ["set_alert_triage", { id: 4, triage: "resolved" }]]);
  });
});

describe("Threats > Suspicious behaviour", () => {
  const host = document.createElement("div");
  let dispose: () => void;
  beforeEach(async () => {
    document.body.append(host);
    dispose = render(Suspicious, host);
    await vi.waitFor(() => expect(host.textContent).toContain("bot.exe"));
  });
  afterEach(() => {
    dispose();
    host.remove();
  });

  it("has each switch change its own check", async () => {
    for (const [name, id] of [
      ["Known-bad ports", "bad_port"], ["Regular check-ins", "beaconing"], ["Very long DNS names", "dns_long_label"],
      ["Random-looking names", "dns_random"], ["DNS floods", "dns_flood"], ["Unusual uploads", "upload_spike"],
      ["Unusually many destinations", "destination_burst"],
    ] as const) {
      vi.mocked(invoke).mockClear();
      host.querySelector<HTMLButtonElement>(`[role="switch"][aria-label="${name}"]`)!.click();
      await vi.waitFor(() => expect(changes()).toEqual([["set_heuristics", { heuristics: { ...heuristics, [id]: !heuristics[id] } }]]));
    }
  });

  it("offers auto-isolation only for known-bad ports and threat feeds", async () => {
    const selects = Array.from(host.querySelectorAll("select"));
    expect(selects.map((s) => s.getAttribute("aria-label"))).toEqual([
      "When Known-bad ports flags an app",
      "When a threat feed flags an app",
    ]);
    selects[1].value = "isolate";
    selects[1].dispatchEvent(new Event("change", { bubbles: true }));
    await vi.waitFor(() => expect(changes()).toEqual([["set_heuristics", { heuristics: { ...heuristics, isolate_threat_feed: true } }]]));
  });

  it("lists the apps marked fine and removes one", async () => {
    host.querySelector<HTMLButtonElement>('[aria-label="Remove \\"This is fine\\" for bot.exe"]')!.click();
    await vi.waitFor(() => expect(changes()).toEqual([["set_heuristics", { heuristics: { ...heuristics, fine: [] } }]]));
  });
});
