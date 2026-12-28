// @vitest-environment jsdom
import { createSignal, Show } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import type { BackupPreview } from "../lib/backup";
import { initEngine } from "../lib/engine";
import { invoke, listen } from "../lib/host";
import { panelPlugins, type PluginInfo } from "../lib/plugins";
import { Settings } from "../tabs/Settings";
import { RestorePreview } from "./RestorePreview";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn(async () => () => {}) }));
vi.mock("../lib/plugins", () => ({ panelPlugins: vi.fn(), refreshPlugins: vi.fn() }));
vi.mock("./Titlebar", () => ({ Titlebar: () => null }));
vi.mock("./PanelView", () => ({ PanelView: (props: { name: string }) => <button>{props.name} details</button> }));
vi.mock("../tabs/Protect", () => ({ Protect: () => <h2>Protect</h2> }));

const DECLINED = "Windows approval was declined, so nothing was changed.";
const [catalog, setCatalog] = createSignal<PluginInfo[]>([]);
let answers: Record<string, () => Promise<unknown>>;
let root: HTMLElement;
let dispose = () => {};
let setOnline: (online: boolean) => void;

beforeAll(() => {
  vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  vi.mocked(invoke).mockRejectedValue("engine offline");
  initEngine();
  const report = vi.mocked(listen).mock.calls.find(([name]) => name === "engine-status")![1];
  setOnline = (online) =>
    report({ payload: { online, version: online ? __APP_VERSION__ : null, mismatch: false } } as never);
});

// every other command fails the way the host fails it while the engine is down
beforeEach(() => {
  const done = async () => null;
  answers = { restore_internet: done, install_service: done, backup_restore: done };
  vi.mocked(invoke).mockImplementation((name: string) => answers[name]?.() ?? Promise.reject("engine offline"));
  setCatalog([]);
  vi.mocked(panelPlugins).mockImplementation(catalog);
  root = document.body.appendChild(document.createElement("div"));
});
afterEach(() => {
  dispose();
  root.remove();
  setOnline(false);
  vi.useRealTimers();
  vi.mocked(invoke).mockReset();
});

const button = (label: string, within: ParentNode = root) =>
  Array.from(within.querySelectorAll("button")).find((b) => b.textContent?.trim() === label);
const question = () => root.querySelector<HTMLElement>('.set-warning[role="alert"]');
const outcome = () => root.querySelector('.set-msg[role="alert"]')?.textContent;
const runs = (command: string) => vi.mocked(invoke).mock.calls.filter(([name]) => name === command).map(([, args]) => args);
const confirm = () => {
  button("Restore internet")!.click();
  button("Restore internet", question()!)!.click();
};
const settings = () => (dispose = render(() => <Settings />, root));

it("does nothing on cancel and hands focus back", () => {
  settings();
  button("Restore internet")!.click();
  button("Cancel", question()!)!.click();
  expect(question()).toBeNull();
  expect(document.activeElement).toBe(button("Restore internet"));
  expect(runs("restore_internet")).toHaveLength(0);
});

it("restores with the engine offline, then says how to turn protection back on", async () => {
  settings();
  const declined = Promise.withResolvers<null>();
  answers.restore_internet = () => declined.promise;
  confirm();
  expect(button("Restoring…")?.disabled).toBe(true);
  declined.reject(DECLINED);
  await vi.waitFor(() => expect(outcome()).toBe(DECLINED));

  answers.restore_internet = async () => null;
  confirm();
  await vi.waitFor(() => expect(outcome()).toContain("select Install / repair"));
  expect(runs("restore_internet")).toHaveLength(2);
  setOnline(true);
  expect(outcome()).toBeUndefined();
});

it("is on the engine-not-running banner, which goes once the engine is back", async () => {
  vi.useFakeTimers();
  dispose = render(() => <App />, root);
  expect(button("Restore internet")).toBeUndefined();
  await vi.advanceTimersByTimeAsync(8000);
  const banner = root.querySelector(".install-banner")!;
  expect(button("Install service", banner)).toBeDefined();
  confirm();
  await vi.advanceTimersByTimeAsync(0);
  expect(banner.querySelector('.set-msg[role="alert"]')?.textContent).toContain("select Install service");

  // an install started here also holds back the buttons in Settings
  const installed = Promise.withResolvers<null>();
  answers.install_service = () => installed.promise;
  button("Install service", banner)!.click();
  expect(button("Restore internet", banner)?.disabled).toBe(true);
  document.getElementById("tab-settings")!.click();
  const view = document.getElementById("panel-settings")!;
  expect(button("Uninstall", view)?.disabled).toBe(true);
  installed.reject(DECLINED);
  await vi.advanceTimersByTimeAsync(0);
  expect(button("Uninstall", view)?.disabled).toBe(false);
  expect(banner.textContent).toContain(DECLINED);

  setOnline(true);
  expect(root.querySelector(".install-banner")).toBeNull();
});

it("never runs beside an install or uninstall", async () => {
  settings();
  const installed = Promise.withResolvers<null>();
  answers.install_service = () => installed.promise;
  button("Restore internet")!.click(); // the question is open when the install starts
  button("Install / repair")!.click();
  expect(button("Installing…")?.disabled).toBe(true);
  expect(button("Restore internet")?.disabled).toBe(true);
  expect(button("Restore internet", question()!)?.disabled).toBe(true);
  installed.resolve(null);
  await vi.waitFor(() => expect(button("Install / repair")?.disabled).toBe(false));

  const restored = Promise.withResolvers<null>();
  answers.restore_internet = () => restored.promise;
  button("Restore internet", question()!)!.click();
  expect(button("Restoring…")?.disabled).toBe(true);
  expect(button("Install / repair")?.disabled).toBe(true);
  expect(button("Uninstall")?.disabled).toBe(true);
  restored.resolve(null);
  await vi.waitFor(() => expect(button("Uninstall")?.disabled).toBe(false));
});

describe("the preview of a backup", () => {
  const PREVIEW: BackupPreview = {
    id: 7,
    notes: ["Lockdown turns on, so every connection stops."],
    sections: [
      {
        title: "Rules",
        changes: [
          { what: "chrome.exe, outbound", path: "C:\\Apps\\chrome.exe", before: null, after: "Block" },
          { what: "old.exe, inbound", path: "C:\\Apps\\old.exe", before: "Allow", after: null },
        ],
      },
      { title: "Firewall mode", changes: [{ what: "New applications", path: null, before: "Ask", after: "Lockdown" }] },
    ],
  };
  const close = vi.fn();
  const panel = () => root.querySelector<HTMLElement>('[role="dialog"]')!;
  const escape = () =>
    document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));

  beforeEach(() => {
    const [open, setOpen] = createSignal(true);
    close.mockReset().mockImplementation(() => setOpen(false));
    dispose = render(() => <Show when={open()}><RestorePreview preview={PREVIEW} close={close} /></Show>, root);
  });

  it("shows the notes first, then what is added, removed and changed, in words", () => {
    expect(document.activeElement).toBe(panel());
    const lines = Array.from(root.querySelectorAll("li"), (line) =>
      Array.from(line.querySelectorAll(".decision-mark, .rule-text > *"), (part) => part.textContent),
    );
    expect(lines).toEqual([
      ["Added", "chrome.exe, outbound", "Block", "C:\\Apps\\chrome.exe"],
      ["Removed", "old.exe, inbound", "Allow", "C:\\Apps\\old.exe"],
      ["Changed", "New applications", "Ask → Lockdown"],
    ]);
    const text = panel().textContent!;
    expect(text).toContain(PREVIEW.notes[0]);
    expect(text.indexOf(PREVIEW.notes[0])).toBeLessThan(text.indexOf("chrome.exe"));

    escape();
    expect(close.mock.calls).toEqual([[false]]);
    expect(runs("backup_restore")).toHaveLength(0);
  });

  it("stays open with the reason when a restore fails, and can be tried again", async () => {
    const failed = Promise.withResolvers<null>();
    answers.backup_restore = () => failed.promise;
    button("Restore")!.click();
    expect(button("Restoring…")!.disabled).toBe(true);
    expect(button("Cancel")!.disabled).toBe(true);
    // a running restore can't be called off
    escape();
    expect(close).not.toHaveBeenCalled();

    failed.reject(DECLINED);
    await vi.waitFor(() => expect(root.querySelector('[role="alert"]')?.textContent).toBe(DECLINED));
    expect(document.activeElement).toBe(panel());

    answers.backup_restore = async () => null;
    await vi.waitFor(() => expect(button("Restore")!.disabled).toBe(false));
    button("Restore")!.click();
    await vi.waitFor(() => expect(close).toHaveBeenCalledWith(true));
    expect(runs("backup_restore")).toEqual([{ id: 7 }, { id: 7 }]);
  });
});

describe("an open plugin tab", () => {
  const lab: PluginInfo = {
    id: "lab", name: "Lab", version: "1", description: "", capabilities: ["ui:panel"], egress: [], granted: true, enabled: true,
  };
  const pluginTab = () => document.getElementById("tab-panel%3Alab")!;
  const panelButton = () => root.querySelector<HTMLElement>("[role=tabpanel] button")!;
  const protectTab = () => document.getElementById("tab-protect")!;

  beforeEach(() => {
    setCatalog([lab]);
    dispose = render(App, root);
    pluginTab().click();
  });

  it("keeps a plugin's focused tab and open panel when the plugin list is read again", () => {
    for (const focused of [pluginTab, panelButton]) {
      focused().focus();
      setCatalog([{ ...lab, name: "Renamed" }]);
      expect(document.activeElement).toBe(focused());
    }
    expect(pluginTab().textContent).toBe("Renamed");
    expect(panelButton().textContent).toBe("Renamed details");
  });

  it.each([["tab", pluginTab], ["panel", panelButton]])("moves to Protect when the open plugin goes away with focus in its %s", (_, focused) => {
    focused().focus();
    setCatalog([]);
    expect(protectTab().getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(protectTab());

    setCatalog([lab]);
    expect(protectTab().getAttribute("aria-selected")).toBe("true");
  });

  it("leaves the focus alone elsewhere when the open plugin goes away", () => {
    const elsewhere = document.getElementById("tab-activity")!;
    elsewhere.focus();
    setCatalog([]);
    expect(protectTab().getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(elsewhere);
  });
});
