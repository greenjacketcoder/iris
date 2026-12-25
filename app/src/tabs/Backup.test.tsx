// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { initEngine } from "../lib/engine";
import { invoke, revealItemInDir } from "../lib/host";
import { quota } from "../lib/quota";
import { capFor, rules } from "../lib/rules";
import { Settings } from "./Settings";
import { Threats } from "./Threats";

// the app registers its listeners once, so the first call is the only one
const heard = vi.hoisted(() => new Map<string, (event: unknown) => void>());
vi.mock("../lib/host", () => ({
  invoke: vi.fn(),
  listen: async (name: string, handler: (event: unknown) => void) => {
    heard.set(name, handler);
    return () => {};
  },
  revealItemInDir: vi.fn(async () => {}),
}));

const root = document.createElement("div");
let dispose: () => void;
let restored: boolean;
let picked: () => Promise<unknown>;

// what the engine answers before and after the file is put in force
const answer = (name: string): unknown => {
  switch (name) {
    case "engine_status": return { online: true, version: "1", mismatch: false };
    case "firewall_mode": return restored ? "lockdown" : "notify";
    case "get_profiles":
      return { profiles: restored ? [{ name: "Home", networks: [] }] : [], manual: null, active: null, network: null, mode: "notify" };
    case "list_rules":
      return restored
        ? [{ id: 1, rule: { app: "/a", direction: "outbound", action: "block", label: null }, filter_ids: [], enabled: true }]
        : [];
    case "list_caps": return restored ? [{ app: "/a", up_bytes_per_sec: 1024, down_bytes_per_sec: null }] : [];
    case "list_quotas":
      return restored
        ? [{ app: null, limit: { period: "month", bytes: 5e9, reset_day: 3 }, used: 0, period_start_ms: 0, period_end_ms: 1 }]
        : [];
    case "heuristics": return { bad_port: !restored, quiet_localhost: restored, fine: [] };
    case "list_feeds": return { feeds: [], auto_refresh: restored, exceptions: restored ? ["203.0.113.9"] : [], blocked: [] };
    case "settings_backup": return '{"version":1}';
    case "save_download": return "C:\\Users\\me\\Downloads\\saved.json";
    case "backup_open": return picked();
    case "backup_restore": restored = true; return null;
    default: throw "engine offline";
  }
};

beforeEach(() => {
  restored = false;
  picked = async () => ({ id: 3, notes: [], sections: [{ title: "Firewall mode", changes: [{ what: "New applications", path: null, before: "Allow and notify", after: "Lockdown" }] }] });
  vi.mocked(invoke).mockReset().mockImplementation(async (name) => answer(name) as never);
  initEngine();
  document.body.append(root);
  dispose = render(() => <><Settings /><Threats /></>, root);
});
afterEach(() => {
  dispose();
  root.remove();
});

const button = (label: string) => Array.from(root.querySelectorAll("button")).find((b) => b.textContent === label)!;
const status = () => button("Back up settings").parentElement!.querySelector('[role="status"]')!.textContent;
const mode = () => root.querySelector('[aria-label="Firewall mode"] [aria-pressed="true"]')?.textContent;
const checked = (name: string) => root.querySelector(`[role="switch"][aria-label="${name}"]`)?.getAttribute("aria-checked");

it("saves the engine's file under a dated name and shows it", async () => {
  button("Back up settings").click();
  await vi.waitFor(() => expect(revealItemInDir).toHaveBeenCalledWith("C:\\Users\\me\\Downloads\\saved.json"));
  expect(invoke).toHaveBeenCalledWith("save_download", {
    name: expect.stringMatching(/^iris-settings-\d{4}-\d\d-\d\d-\d{6}\.json$/),
    contents: '{"version":1}',
  });
  expect(status()).toBe("Saved to C:\\Users\\me\\Downloads\\saved.json.");
});

it("reads every restored setting again without a reload", async () => {
  await vi.waitFor(() => expect([mode(), checked("Known-bad ports")]).toEqual(["Allow and notify", "true"]));
  button("Restore from a file").click();
  await vi.waitFor(() => expect(root.querySelector('[role="dialog"]')).not.toBeNull());
  expect(button("Restore from a file").disabled).toBe(true);
  button("Restore").click();
  await vi.waitFor(() => expect(status()).toBe("Settings restored."));
  expect(root.querySelector('[role="dialog"]')).toBeNull();
  expect(document.activeElement).toBe(button("Restore from a file"));

  await vi.waitFor(() => expect(mode()).toBe("Lockdown"));
  expect(root.querySelector('[aria-label="Home mode"]')).not.toBeNull();
  expect(rules()).toHaveLength(1);
  expect(capFor("/a")?.up_bytes_per_sec).toBe(1024);
  expect(quota.plan()?.limit.reset_day).toBe(3);
  expect(checked("Known-bad ports")).toBe("false");
  expect(checked("Ignore apps that only talk to this PC")).toBe("true");
  expect(root.textContent).toContain("203.0.113.9");
});

it("reads the settings again when the engine comes back, in case a restore finished meanwhile", async () => {
  await vi.waitFor(() => expect([mode(), checked("Known-bad ports")]).toEqual(["Allow and notify", "true"]));
  const connected = (online: boolean) => heard.get("engine-status")!({ payload: { online, version: "1", mismatch: false } });
  connected(false);
  restored = true;
  connected(true);
  await vi.waitFor(() => expect(checked("Known-bad ports")).toBe("false"));
  expect(checked("Ignore apps that only talk to this PC")).toBe("true");
  expect(root.querySelector('[aria-label="Home mode"]')).not.toBeNull();
  expect(root.textContent).toContain("203.0.113.9");
});

it("gives the focus back when the picker is cancelled, and shows why a file can't be read", async () => {
  picked = async () => null;
  button("Restore from a file").click();
  await vi.waitFor(() => expect(document.activeElement).toBe(button("Restore from a file")));
  expect(root.querySelector('[role="dialog"]')).toBeNull();
  expect(status()).toBe("");

  picked = () => Promise.reject("This is not an Iris settings file.");
  button("Restore from a file").click();
  await vi.waitFor(() => expect(status()).toBe("This is not an Iris settings file."));
});
