// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { refreshAlerts, type Alert, type BlockedConnection } from "../lib/alerts";
import { engine, type StatsTick } from "../lib/engine";
import { invoke } from "../lib/host";
import { Alerts } from "./Alerts";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn() }));

it("pauses blocked-log polling while hidden, preserves short deadlines and catches up once", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval", "setTimeout", "clearTimeout"] });
  let hidden = false;
  const visibility = vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  const show = (visible: boolean) => {
    hidden = !visible;
    document.dispatchEvent(new Event("visibilitychange"));
  };
  localStorage.setItem("alerts.filter", JSON.stringify("blocks"));
  const start = Date.now();
  const blocked = (app: string, last_ms: number, count = 1): BlockedConnection => ({
    app, remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
    direction: app === "/second" ? "inbound" : "outbound", first_ms: start, last_ms, count,
  });
  let reads = 0;
  const delayed = Promise.withResolvers<BlockedConnection[]>();
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name !== "list_blocked") return name === "list_alerts" ? [] : null;
    reads++;
    if (reads === 2) return delayed.promise;
    return reads === 1
      ? [blocked("/first", start), blocked("/second", start)]
      : [blocked("/second", Date.now(), 9), blocked("/first", start)];
  });
  const host = document.createElement("div");
  const dispose = render(Alerts, host);
  const rows = () => Array.from(host.querySelectorAll(".row.alert"), (row) => row.textContent);
  const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  try {
    await advance(10_000);
    expect(reads).toBe(1);
    show(false);
    await advance(10_000);
    show(true);
    await advance(9_999);
    expect(reads).toBe(1);
    await advance(1);
    expect(reads).toBe(2);
    expect(rows()[0]).toMatch(/^first.*30s ago$/);

    show(false);
    await advance(3_600_000);
    expect(reads).toBe(2);
    show(true);
    show(true);
    await advance(0);
    expect(reads).toBe(3);
    // the two changed places, and every part of a row has to follow
    const latest = [
      expect.stringMatching(/^second.* accepting 192\.0\.2\.1:443, 9 times\.0s ago$/),
      expect.stringMatching(/^first.* reaching 192\.0\.2\.1:443\.1h ago$/),
    ];
    expect(rows()).toEqual(latest);
    delayed.resolve([]);
    await advance(0);
    expect(rows()).toEqual(latest);
    await advance(30_000);
    expect(reads).toBe(4);
  } finally {
    delayed.resolve([]);
    dispose();
    show(false);
    show(true);
    await advance(60_000);
    visibility.mockRestore();
    vi.useRealTimers();
    localStorage.removeItem("alerts.filter");
  }
  expect(reads).toBe(4);
});

it("shows what a refresh changed, and asks only while a connection waits for an answer", async () => {
  const [mode, setMode] = createSignal<StatsTick["mode"]>("ask");
  vi.spyOn(engine, "tick").mockImplementation(() =>
    ({ at_ms: 0, total_rate_sent: 0, total_rate_recv: 0, apps: [], adapters: [], mode: mode() }));
  const notice = (id: number, message: string, acknowledged = false): Alert => ({
    id, at_ms: 1000, acknowledged, triage: "new", kind: { kind: "plugin", source: "fixture", message },
  });
  const prompt = (id: number, acknowledged = false): Alert => ({
    id, at_ms: 1000, acknowledged, triage: "new",
    kind: {
      kind: "new_app", app: "/fixture", direction: "outbound",
      remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
    },
  });
  let log = [notice(4, "old message"), notice(3, "other"), prompt(2), prompt(1)];
  vi.mocked(invoke).mockImplementation(async (name) =>
    name === "list_alerts" ? structuredClone(log) : name === "list_rules" ? [] : null,
  );
  const host = document.createElement("div");
  const dispose = render(Alerts, host);
  const rows = () => Array.from(host.querySelectorAll(".row.alert"));
  const answers = () => rows().map((row) => row.querySelectorAll(".alert-decision").length);
  const unread = () => rows().map((row) => row.classList.contains("unread"));
  try {
    await refreshAlerts();
    expect(answers()).toEqual([0, 0, 2, 2]);
    expect(unread()).toEqual([true, true, true, true]);

    // read and answered in another window
    log = [notice(4, "new message"), notice(3, "other", true), prompt(2, true), prompt(1)];
    await refreshAlerts();
    expect(rows()[0].textContent).toContain("new message");
    expect(unread()).toEqual([true, false, false, true]);
    expect(answers()).toEqual([0, 0, 0, 2]);

    // outside Ask mode nothing is held
    setMode("notify");
    expect(answers()).toEqual([0, 0, 0, 0]);
  } finally {
    dispose();
    vi.restoreAllMocks();
  }
});

it("dismisses and reopens an alert, and reads a filter saved as resolved or ignored", async () => {
  localStorage.setItem("alerts.filter", JSON.stringify("all"));
  localStorage.setItem("alerts.triage", JSON.stringify("ignored"));
  const alert = (id: number, triage: Alert["triage"]): Alert => ({
    id, at_ms: 1000, acknowledged: triage !== "new", triage,
    kind: { kind: "watch", reason: "new_host", app: "/fixture", message: `alert ${id}`, detail: null },
  });
  vi.mocked(invoke).mockClear().mockImplementation(async (name) =>
    name === "list_alerts" ? [alert(3, "new"), alert(2, "resolved"), alert(1, "ignored")] : name === "list_rules" ? [] : null,
  );
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Alerts, host);
  const messages = () => Array.from(host.querySelectorAll(".alert-body"), (row) => row.textContent?.match(/alert \d/)?.[0]);
  const button = (label: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === label)!;
  const select = host.querySelector<HTMLSelectElement>('[aria-label="triage filter"]')!;
  const show = (value: string) => {
    select.value = value;
    select.dispatchEvent(new Event("change", { bubbles: true }));
  };
  try {
    await refreshAlerts();
    expect(select.value).toBe("dismissed");
    expect(messages()).toEqual(["alert 2", "alert 1"]);
    button("New apps").click();
    expect(messages()).toEqual([]);
    button("Flags").click();
    expect(messages()).toEqual(["alert 2", "alert 1"]);

    show("new");
    expect(messages()).toEqual(["alert 3"]);
    button("Dismiss").click();
    await vi.waitFor(() => expect(messages()).toEqual([]));
    expect(vi.mocked(invoke)).toHaveBeenCalledWith("set_alert_triage", { id: 3, triage: "resolved" });

    show("dismissed");
    expect(messages()).toEqual(["alert 3", "alert 2", "alert 1"]);
    button("Reopen").click();
    await vi.waitFor(() => expect(messages()).toEqual(["alert 2", "alert 1"]));
    expect(vi.mocked(invoke)).toHaveBeenCalledWith("set_alert_triage", { id: 3, triage: "new" });
  } finally {
    dispose();
    host.remove();
    localStorage.removeItem("alerts.filter");
    localStorage.removeItem("alerts.triage");
  }
});
