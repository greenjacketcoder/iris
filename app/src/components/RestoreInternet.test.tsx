// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { App } from "../App";
import { initEngine } from "../lib/engine";
import { invoke, listen } from "../lib/host";
import { Settings } from "../tabs/Settings";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn(async () => () => {}) }));

let restore: () => Promise<unknown>;
let install: () => Promise<unknown>;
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
  restore = async () => null;
  install = async () => null;
  vi.mocked(invoke).mockImplementation((name: string) =>
    name === "restore_internet" ? restore()
      : name === "install_service" ? install()
        : Promise.reject("engine offline"),
  );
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
const runs = () => vi.mocked(invoke).mock.calls.filter(([name]) => name === "restore_internet").length;
const confirm = () => {
  button("Restore internet")!.click();
  button("Restore internet", question()!)!.click();
};
const settings = () => (dispose = render(() => <Settings />, root));

it("asks first, and says the rules and mode come back", () => {
  settings();
  button("Restore internet")!.click();
  expect(question()?.textContent).toContain("Your rules and mode are kept");
  expect(question()?.textContent).toContain("Ask or Lockdown");
  expect(runs()).toBe(0);
});

it("does nothing on cancel and hands focus back", () => {
  settings();
  button("Restore internet")!.click();
  button("Cancel", question()!)!.click();
  expect(question()).toBeNull();
  expect(document.activeElement).toBe(button("Restore internet"));
  expect(runs()).toBe(0);
});

it("restores with the engine offline, then says how to turn protection back on", async () => {
  settings();
  expect(root.textContent).toContain("offline");
  let finish!: (value: null) => void;
  restore = () => new Promise((resolve) => (finish = resolve));
  confirm();
  expect(button("Restoring…")?.disabled).toBe(true);
  finish(null);
  await vi.waitFor(() => expect(outcome()).toContain("select Install / repair"));
  expect(runs()).toBe(1);
  expect(button("Restore internet")?.disabled).toBe(false);
});

it.each([
  "Windows approval was declined, so nothing was changed.",
  "Iris could not finish lifting its blocks, so some may still apply. Try again.",
])("shows why it did not work: %s", async (message) => {
  settings();
  restore = () => Promise.reject(message);
  confirm();
  await vi.waitFor(() => expect(outcome()).toBe(message));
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

  setOnline(true);
  expect(root.querySelector(".install-banner")).toBeNull();
});

it("drops the outcome in Settings once the engine is back", async () => {
  settings();
  confirm();
  await vi.waitFor(() => expect(outcome()).toContain("Install / repair"));
  setOnline(true);
  expect(outcome()).toBeUndefined();
});

it("never runs beside an install or uninstall", async () => {
  settings();
  const installed = Promise.withResolvers<null>();
  install = () => installed.promise;
  button("Restore internet")!.click(); // the question is open when the install starts
  button("Install / repair")!.click();
  expect(button("Installing…")?.disabled).toBe(true);
  expect(button("Restore internet")?.disabled).toBe(true);
  expect(button("Restore internet", question()!)?.disabled).toBe(true);
  installed.resolve(null);
  await vi.waitFor(() => expect(button("Install / repair")?.disabled).toBe(false));

  const restored = Promise.withResolvers<null>();
  restore = () => restored.promise;
  button("Restore internet", question()!)!.click();
  expect(button("Restoring…")?.disabled).toBe(true);
  expect(button("Install / repair")?.disabled).toBe(true);
  expect(button("Uninstall")?.disabled).toBe(true);
  restored.resolve(null);
  await vi.waitFor(() => expect(button("Uninstall")?.disabled).toBe(false));
});

it("shares what is running between the banner and Settings", async () => {
  vi.useFakeTimers();
  dispose = render(() => <App />, root);
  await vi.advanceTimersByTimeAsync(8000);
  const installed = Promise.withResolvers<null>();
  install = () => installed.promise;
  const banner = root.querySelector<HTMLElement>(".install-banner")!;
  button("Install service", banner)!.click();
  expect(button("Restore internet", banner)?.disabled).toBe(true);
  root.querySelector<HTMLElement>("#tab-settings")!.click();
  const view = root.querySelector<HTMLElement>("#panel-settings")!;
  expect(button("Installing…", view)?.disabled).toBe(true);
  expect(button("Uninstall", view)?.disabled).toBe(true);
  expect(button("Restore internet", view)?.disabled).toBe(true);
  installed.reject("declined");
  await vi.advanceTimersByTimeAsync(0);
  expect(button("Install / repair", view)?.disabled).toBe(false);
  expect(banner.textContent).toContain("declined");
});
