// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, describe, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import type { Alert, Flagged, WatchReason } from "../lib/alerts";
import { refreshRules } from "../lib/rules";
import { AlertActions } from "./AlertActions";
import { Suspicious } from "../tabs/Suspicious";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async (name: string) => (name === "list_rules" ? [] : null)), listen: vi.fn() }));

const BOT = "C:\\Apps\\bot.exe";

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

const calls = () => vi.mocked(invoke).mock.calls.map(([name, args]) => [name, args]);

afterEach(() => {
  vi.mocked(invoke).mockReset();
  // a list read answers an empty list, as the engine does with nothing stored
  vi.mocked(invoke).mockImplementation(async (name) => (name === "list_rules" ? [] : null));
});

describe("which actions an alert offers", () => {
  it("a known-bad port with an open connection offers every action", () => {
    const view = mount(alert("suspicious_port", { addr: "198.51.100.7", remote_port: 4444, local_port: 50000 }));
    expect(view.labels()).toEqual(["Isolate app (1 hour)", "Block app", "Block this address", "Kill connection", "This is fine"]);
    view.done();
  });

  it("a beacon names an address but no connection to cut", () => {
    const view = mount(alert("beaconing", { addr: "203.0.113.7" }));
    expect(view.labels()).toEqual(["Isolate app (1 hour)", "Block app", "Block this address", "This is fine"]);
    view.done();
  });

  it("a DNS alert blocks what the name resolved to, saying it filters by address", () => {
    const view = mount(alert("dns_random_name", { host: "xkqzjvbplmtr.com" }));
    expect(view.labels()).toEqual(["Isolate app (1 hour)", "Block app", "Block the address it resolved to", "This is fine"]);
    expect(view.button("Block the address it resolved to").title).toContain("filters by address, not by name");
    view.done();
  });

  it("an unusual upload or destination burst is about the app, so it offers no address", () => {
    for (const reason of ["upload_spike", "destination_burst"] as const) {
      const view = mount(alert(reason, {}));
      expect(view.labels()).toEqual(["Isolate app (1 hour)", "Block app", "This is fine"]);
      view.done();
    }
  });

  it("an alert with no app path disables the app actions with a reason", () => {
    const view = mount(alert("threat_feed_domain", { host: "evil.example.com" }, null));
    for (const label of ["Isolate app (1 hour)", "Block app", "This is fine"]) {
      expect(view.button(label).disabled).toBe(true);
      expect(view.button(label).title).toContain("names no app");
    }
    expect(view.button("Block the address it resolved to").disabled).toBe(false);
    view.done();
  });

  it("other alerts get no actions", () => {
    for (const reason of ["quota", "gateway_changed", "dns_changed", "proxy_changed", "caps_paused"] as const) {
      const view = mount(everyday({ kind: "watch", reason, app: BOT, message: "m", detail: null }));
      expect(view.labels()).toEqual([]);
      view.done();
    }
  });

  it("an everyday alert about one app offers to isolate or block it, and no check to silence", () => {
    const kinds: Alert["kind"][] = [
      { kind: "new_app", app: BOT, remote: { addr: "198.51.100.7", port: 443, protocol: "tcp" }, direction: "outbound" },
      ...(["binary_changed", "traffic_spike", "new_host"] as const).map((reason) => ({ kind: "watch" as const, reason, app: BOT, message: "m", detail: null })),
    ];
    for (const kind of kinds) {
      const view = mount(everyday(kind));
      expect(view.labels()).toEqual(["Isolate app (1 hour)", "Block app"]);
      expect(view.button("Block app").disabled).toBe(false);
      view.done();
    }
  });

  it("never offers to cut off Windows or its service host", () => {
    for (const app of ["System", "C:\\Windows\\System32\\svchost.exe", "c:\\windows\\system32\\ntoskrnl.exe"]) {
      const view = mount(everyday({ kind: "watch", reason: "new_host", app, message: "m", detail: null }));
      for (const label of ["Isolate app (1 hour)", "Block app"]) {
        expect(view.button(label).disabled).toBe(true);
        expect(view.button(label).title).toContain("can cut off the internet");
      }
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
    expect(calls().filter(([name]) => name === "rule_remove")).toEqual([
      ["rule_remove", { id: 1 }],
      ["rule_remove", { id: 2 }],
    ]);
    expect(calls()).toContainEqual(["set_alert_triage", { id: 4, triage: "resolved" }]);
    view.done();
  });

  it("an app Iris would not isolate says why", () => {
    const view = mount(alert("threat_feed", { addr: "198.51.100.7", not_isolated: "it hosts core Windows services" }, "C:\\Windows\\System32\\svchost.exe"));
    expect(view.host.textContent).toContain("Iris did not isolate svchost.exe automatically: it hosts core Windows services.");
    view.done();
  });
});

describe("what each action calls", () => {
  const press = async (a: Alert, label: string) => {
    const view = mount(a);
    view.button(label).click();
    await vi.waitFor(() => expect(view.host.querySelector(".tool-note, .alert-decision-error")).not.toBeNull());
    const note = view.host.querySelector(".tool-note")?.textContent;
    view.done();
    return note;
  };
  const port = alert("suspicious_port", { addr: "198.51.100.7", remote_port: 4444, local_port: 50000 });

  it("isolates with two timed blocks through the rule path and resolves the alert", async () => {
    expect(await press(port, "Isolate app (1 hour)")).toContain("isolated for 1 hour");
    const added = calls().filter(([name]) => name === "rule_add");
    expect(added).toEqual([
      ["rule_add", { path: BOT, direction: "outbound", action: "block", options: { minutes: 60 } }],
      ["rule_add", { path: BOT, direction: "inbound", action: "block", options: { minutes: 60 } }],
    ]);
    expect(calls()).toContainEqual(["set_alert_triage", { id: 4, triage: "resolved" }]);
  });

  it("blocks the app like Protect's Block", async () => {
    await press(port, "Block app");
    expect(calls()).toContainEqual(["rule_add", { path: BOT, direction: "outbound", action: "block" }]);
  });

  it("blocks incoming connections when the alert is about one", async () => {
    await press(everyday({ kind: "new_app", app: BOT, remote: null, direction: "inbound" }), "Block app");
    expect(calls()).toContainEqual(["rule_add", { path: BOT, direction: "inbound", action: "block" }]);
    expect(calls()).toContainEqual(["set_alert_triage", { id: 4, triage: "resolved" }]);
  });

  it("blocks the address for every app", async () => {
    await press(port, "Block this address");
    expect(calls()).toContainEqual(["address_block", { blocked: true, entry: "198.51.100.7" }]);
  });

  it("blocks each address a DNS name resolved to", async () => {
    vi.mocked(invoke).mockImplementation(async (name) => (name === "host_addresses" ? ["198.51.100.1", "198.51.100.2"] : name === "list_rules" ? [] : null));
    await press(alert("dns_flood", { host: "tunnel.example" }), "Block the address it resolved to");
    expect(calls()).toContainEqual(["host_addresses", { host: "tunnel.example" }]);
    expect(calls().filter(([name]) => name === "address_block")).toEqual([
      ["address_block", { blocked: true, entry: "198.51.100.1" }],
      ["address_block", { blocked: true, entry: "198.51.100.2" }],
    ]);
  });

  it("cuts the connection through the Activity kill path", async () => {
    await press(port, "Kill connection");
    expect(calls()).toContainEqual(["kill_connection", { localPort: 50000, remoteAddr: "198.51.100.7", remotePort: 4444 }]);
  });

  it("marks the app fine for that one check through set_heuristics", async () => {
    const current = { bad_port: true, beaconing: true, dns_long_label: true, dns_random: true, dns_flood: true, upload_spike: true, destination_burst: true, quiet_localhost: false, fine: [], isolate_bad_port: false, isolate_threat_feed: false };
    vi.mocked(invoke).mockImplementation(async (name) => (name === "heuristics" ? current : name === "list_rules" ? [] : null));
    await press(port, "This is fine");
    expect(calls()).toContainEqual(["set_heuristics", { heuristics: { ...current, fine: [{ app: BOT, check: "suspicious_port" }] } }]);
  });
});

describe("Threats > Suspicious behaviour", () => {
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

  it("offers auto-isolation only for known-bad ports and threat feeds, off by default", async () => {
    vi.mocked(invoke).mockImplementation(async (name) => (name === "heuristics" ? heuristics : name === "list_rules" ? [] : null));
    const host = document.body.appendChild(document.createElement("div"));
    const dispose = render(Suspicious, host);
    try {
      await vi.waitFor(() => expect(host.textContent).toContain("bot.exe"));
      expect(host.querySelector('[aria-label="Unusual uploads"]')?.getAttribute("aria-checked")).toBe("true");
      expect(host.querySelector('[aria-label="Unusually many destinations"]')?.getAttribute("aria-checked")).toBe("false");
      const selects = Array.from(host.querySelectorAll("select"));
      expect(selects.map((s) => s.getAttribute("aria-label"))).toEqual(["When Known-bad ports flags an app", "When a threat feed flags an app"]);
      expect(selects.map((s) => s.value)).toEqual(["alert", "alert"]);
      selects[1].value = "isolate";
      selects[1].dispatchEvent(new Event("change", { bubbles: true }));
      await vi.waitFor(() => expect(calls()).toContainEqual(["set_heuristics", { heuristics: { ...heuristics, isolate_threat_feed: true } }]));
    } finally {
      dispose();
      host.remove();
    }
  });

  it("lists the apps marked fine and removes one", async () => {
    vi.mocked(invoke).mockImplementation(async (name) => (name === "heuristics" ? heuristics : name === "list_rules" ? [] : null));
    const host = document.body.appendChild(document.createElement("div"));
    const dispose = render(Suspicious, host);
    try {
      await vi.waitFor(() => expect(host.textContent).toContain("Regular check-ins"));
      host.querySelector<HTMLButtonElement>('[aria-label="Remove \\"This is fine\\" for bot.exe"]')!.click();
      await vi.waitFor(() => expect(calls()).toContainEqual(["set_heuristics", { heuristics: { ...heuristics, fine: [] } }]));
    } finally {
      dispose();
      host.remove();
    }
  });
});
