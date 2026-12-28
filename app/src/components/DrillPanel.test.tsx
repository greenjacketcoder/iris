// @vitest-environment jsdom
import { createSignal, type JSX } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Conn } from "../lib/engine";
import { invoke } from "../lib/host";
import { closeDrill, drill, openAppRules, openMoment } from "../lib/drill";
import { refreshProfiles } from "../lib/profiles";
import type { Rule, StoredRule } from "../lib/rules";
import { AppIcon } from "./AppIcon";
import { ConnDetails } from "./ConnDetails";
import { DrillPanel } from "./DrillPanel";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));

const APP = "c:\\apps\\game.exe";
const host = document.createElement("div");
let dispose = () => {};
const mount = (view: () => JSX.Element) => {
  document.body.append(host);
  dispose = render(view, host);
};
afterEach(() => {
  closeDrill();
  dispose();
  host.remove();
  vi.mocked(invoke).mockReset();
  vi.useRealTimers();
});

const button = (text: string) =>
  Array.from(host.querySelectorAll("button")).find((b) => b.textContent === text || b.getAttribute("aria-label") === text)!;
const loaded = () => vi.waitFor(() => expect(host.textContent).not.toContain("Loading"));

it("shows a moment's apps, hosts and alerts, and opens an app's history with a way back", async () => {
  vi.mocked(invoke).mockImplementation(async (name: string) => {
    if (name === "get_moment") {
      return {
        apps: { rows: [{ app: APP, sent: 10, recv: 2048 }], hidden: 2 },
        hosts: { rows: [{ app: APP, host: "cdn.example", bytes: { sent: 1, recv: 2 } }], hidden: 0 },
        alerts: { rows: [], hidden: 0 },
      };
    }
    if (name === "get_host_history") {
      return [
        { host: "old.example", first_ms: 1, last_ms: 2, bytes: { sent: 0, recv: 10 } },
        { host: "big.example", first_ms: 3, last_ms: 4, bytes: { sent: 0, recv: 900 } },
      ];
    }
    return null;
  });
  mount(DrillPanel);
  openMoment(60_000 * 5 + 30_000, "minute");
  await loaded();
  expect(invoke).toHaveBeenCalledWith("get_moment", { fromMs: 300_000, toMs: 360_000, granularity: "minute" });
  expect(document.activeElement).toBe(button("close"));
  for (const text of ["game.exe", "and 2 more", "cdn.example", "Hosts are recorded by the hour", "No alerts"]) {
    expect(host.textContent).toContain(text);
  }

  host.querySelector<HTMLButtonElement>("button.drill-row")!.click();
  await loaded();
  expect(invoke).toHaveBeenCalledWith("get_host_history", { path: APP });
  const hosts = () => Array.from(host.querySelectorAll("td.host"), (cell) => cell.textContent);
  expect(hosts()).toEqual(["big.example", "old.example"]);
  button("Data").click();
  expect(hosts()).toEqual(["old.example", "big.example"]);
  button("back").click();
  expect(drill()?.kind).toBe("moment");

  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  expect(drill()).toBeNull();
  expect(host.querySelector("aside")).toBeNull();
});

it("says when the engine could not answer", async () => {
  vi.mocked(invoke).mockRejectedValue(new Error("offline"));
  mount(DrillPanel);
  openMoment(0, "hour");
  await vi.waitFor(() => expect(host.textContent).toContain("Couldn't load this moment"));
});

it("updates in place for another moment and leaves Esc in a text field alone", async () => {
  const none = { rows: [], hidden: 0 };
  vi.mocked(invoke).mockResolvedValue({ apps: none, hosts: none, alerts: none });
  const search = document.createElement("input");
  document.body.append(search);
  mount(DrillPanel);
  openMoment(0, "hour");
  await loaded();

  search.focus();
  openMoment(7_200_000, "hour");
  await loaded();
  expect(document.activeElement).toBe(search);

  search.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  expect(drill()).not.toBeNull();
  search.remove();
});

describe("an app's rules", () => {
  const stored = (id: number, rule: Partial<Rule> = {}, over: Partial<StoredRule> = {}): StoredRule => ({
    id,
    rule: { app: APP, direction: "outbound", action: "block", label: null, ...rule },
    filter_ids: [id],
    enabled: true,
    ...over,
  });
  const net = (addr: string) => ({ remote: { addr, prefix: 24 } });

  let listed: StoredRule[];
  let active: string;
  let change: (args: Record<string, unknown>) => Promise<unknown>;

  beforeEach(async () => {
    vi.useFakeTimers();
    listed = [];
    active = "Home";
    change = async () => undefined;
    vi.mocked(invoke).mockImplementation(async (name, args) => {
      if (name === "list_rules") return structuredClone(listed);
      if (name === "get_profiles") return { profiles: [{ name: "Home", networks: [] }], manual: null, active, network: null, mode: "notify" };
      if (name.startsWith("rule_")) return change(args as Record<string, unknown>);
      return null;
    });
    await refreshProfiles();
    mount(DrillPanel);
  });

  const settle = () => vi.advanceTimersByTimeAsync(0);
  const open = async (...rules: StoredRule[]) => {
    listed = rules;
    openAppRules(APP);
    await settle();
  };
  const entries = () => Array.from(host.querySelectorAll<HTMLElement>(".rule-entry"));
  const field = () => host.querySelector<HTMLInputElement>(".rule-entry input");
  const press = (target: EventTarget, key: string) =>
    target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
  const reads = () => vi.mocked(invoke).mock.calls.filter(([name]) => name === "list_rules").length;
  const typeNote = async (label: string, text: string) => {
    button(label).click();
    await settle();
    field()!.value = text;
  };

  it("lists only this app's rules, whole-app ones first, with scope, lifetime and state", async () => {
    await open(
      stored(1, { scope: net("203.0.113.0"), lifetime: { kind: "until_restart" } }),
      stored(2, { app: "c:\\apps\\other.exe" }),
      stored(3, { app: APP.toUpperCase(), action: "allow", direction: "inbound" }, { enabled: false }),
      stored(4, { profile: "Work", scope: { protocol: "udp" } }),
      stored(5, { profile: "Home", scope: { ports: { start: 443, end: 443 } } }),
    );
    const texts = (selector: string) => entries().map((entry) => entry.querySelector(selector)?.textContent);
    expect(texts(".decision-mark")).toEqual(["allow in", "block out", "block out", "block out"]);
    expect(texts("b")).toEqual(["All traffic", "203.0.113.0/24", "UDP · Work profile", "Port 443 · Home profile"]);
    expect(texts("small")).toEqual(["Permanent · paused", "Until restart", "Permanent · profile not active", "Permanent"]);
  });

  it("adds a note on Enter, trimmed, and hands the focus back to the button", async () => {
    await open(stored(7));
    change = async (args) => { listed = [stored(7, { label: args.note as string | null })]; };
    await typeNote("Add note", "  sends too much  ");
    expect(document.activeElement).toBe(field());
    // let through, Enter would click the button the focus goes to
    expect(press(field()!, "Enter")).toBe(false);
    await settle();
    expect(invoke).toHaveBeenCalledWith("rule_set_note", { id: 7, note: "sends too much" });
    expect(field()).toBeNull();
    expect(host.querySelector(".rule-note")?.textContent).toBe("sends too much");
    expect(document.activeElement).toBe(button("Edit note"));

    await typeNote("Edit note", " ");
    button("Save").click();
    await settle();
    expect(invoke).toHaveBeenCalledWith("rule_set_note", { id: 7, note: null });
  });

  it("cancels the edit on Escape without closing the panel, wherever the focus is", async () => {
    await open(stored(7, { label: "keep" }));
    for (const target of [() => field()!, () => button("Save"), () => document.body]) {
      await typeNote("Edit note", "changed");
      press(target(), "Escape");
      expect(field()).toBeNull();
      expect(drill()).not.toBeNull();
      expect(host.querySelector(".rule-note")?.textContent).toBe("keep");
      expect(document.activeElement).toBe(button("Edit note"));
    }
  });

  it("keeps the panel and the text while saving, and shows why a save failed", async () => {
    await open(stored(7));
    await typeNote("Add note", "try this");
    const saving = Promise.withResolvers<void>();
    change = () => saving.promise;
    button("Save").click();
    press(document.body, "Escape");
    expect(field()!.value).toBe("try this");

    saving.reject("engine offline");
    await settle();
    expect(entries()[0].querySelector('[role="alert"]')?.textContent).toBe("engine offline");
    expect([field()!.value, field()!.disabled]).toEqual(["try this", false]);
  });

  it("refreshes on open and every 10 seconds while visible, without touching an edit", async () => {
    const scope = net("203.0.113.0");
    await open(stored(1, { profile: "Work" }), stored(7, { label: "old", scope }));
    expect(host.textContent).toContain("profile not active");
    await typeNote("Edit note", "half typed");

    // meanwhile the network changed, and an allow with a new id took over the edited rule
    active = "Work";
    listed = [stored(1, { profile: "Work" }, { blocked: { count: 3, last_ms: 0 } }), stored(8, { action: "allow", label: "old", scope })];
    await vi.advanceTimersByTimeAsync(10_000);
    expect(entries()[0].textContent).toContain("Blocked 3 times");
    expect(host.textContent).not.toContain("profile not active");
    expect(entries()[1].textContent).toContain("allow out");
    expect(field()!.value).toBe("half typed");
    expect(document.activeElement).toBe(field());
    button("Save").click();
    await settle();
    expect(invoke).toHaveBeenCalledWith("rule_set_note", { id: 8, note: "half typed" });

    const before = reads();
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads()).toBe(before);
    hidden.mockRestore();
    closeDrill();
    document.dispatchEvent(new Event("visibilitychange"));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads()).toBe(before);
  });

  it("moves the focus to the next rule after a removal, or the one before at the end", async () => {
    await open(stored(1), stored(2, { scope: net("198.51.100.0") }), stored(3, { scope: net("203.0.113.0") }));
    change = async (args) => { listed = listed.filter((rule) => rule.id !== args.id); };
    const removeButton = (at: number) => entries()[at].querySelector<HTMLElement>('[aria-label="remove rule"]')!;
    const remove = async (at: number) => {
      removeButton(at).focus();
      removeButton(at).click();
      await settle();
    };
    await remove(1);
    expect(document.activeElement).toBe(removeButton(1));
    await remove(1);
    expect(document.activeElement).toBe(removeButton(0));
    await remove(0);
    expect(entries()).toHaveLength(0);
    expect(document.activeElement).toBe(button("close"));
  });
});

it("says when the address could not be copied, and clears that on a retry", async () => {
  vi.mocked(invoke).mockResolvedValue(null);
  const writeText = vi.fn().mockRejectedValueOnce(new Error("Clipboard denied")).mockResolvedValueOnce(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  const conn: Conn = {
    remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
    local_port: 12345, host: null, direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
  };
  const status = () => host.querySelector('[role="status"]')?.textContent;
  try {
    mount(() => <ConnDetails app="Editor" conn={conn} onClose={() => {}} />);
    button("Copy address").click();
    await vi.waitFor(() => expect(status()).toBe("Could not copy the address. Select it above to copy it yourself."));
    button("Copy address").click();
    expect(status()).toBe("");
    await vi.waitFor(() => expect(status()).toBe("Address copied."));
    expect(writeText).toHaveBeenLastCalledWith("192.0.2.1:443");
  } finally {
    Reflect.deleteProperty(navigator, "clipboard");
  }
});

it("bounds old icons while preserving visible ones, shared reads and late replies", async () => {
  const slow = Promise.withResolvers<string>();
  const asked: string[] = [];
  vi.mocked(invoke).mockImplementation(async (_, args) => {
    const { path } = args as { path: string };
    asked.push(path);
    return path === "/slow" ? slow.promise : `data:,${path.slice(1)}`;
  });
  const [path, setPath] = createSignal("/slow");
  mount(() => <><AppIcon path="/pinned" /><AppIcon path={path()} /></>);
  const show = async (value: string) => {
    setPath(value);
    await Promise.resolve();
    await Promise.resolve();
  };
  const times = (value: string) => asked.filter((one) => one === value).length;

  await show("/first");
  slow.resolve("data:,slow");
  await new Promise((done) => setTimeout(done));
  expect(host.querySelectorAll("img")[1]?.src).toBe("data:,first");
  for (let i = 0; i < 160; i++) await show(`/row-${i}`);
  await show("/pinned");
  await show("/first");
  expect([times("/pinned"), times("/first")]).toEqual([1, 2]);
});

it("bounds host reads, drops abandoned work and drains shared icons after failures", async () => {
  const started: string[] = [];
  const firstWave = Promise.withResolvers<string>();
  vi.mocked(invoke).mockImplementation(async (_, args) => {
    const { path } = args as { path: string };
    started.push(path);
    return path.startsWith("/busy-") ? firstWave.promise : `data:,${path.slice(1)}`;
  });
  const [last, setLast] = createSignal("/abandoned");
  mount(() => (
    <>
      {Array.from({ length: 8 }, (_, i) => <AppIcon path={`/busy-${i}`} />)}
      <AppIcon path={last()} />
      <AppIcon path="/shared" />
    </>
  ));
  expect(started).toHaveLength(8);
  setLast("/shared");
  firstWave.reject(new Error("host unavailable"));
  await vi.waitFor(() => expect(host.querySelectorAll("img")).toHaveLength(2));
  expect(started).not.toContain("/abandoned");
});
