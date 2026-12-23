// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { initEngine } from "../lib/engine";
import { listen } from "../lib/host";
import { Settings } from "./Settings";

const mock = vi.hoisted(() => ({ save: vi.fn<(command: string, args: unknown) => Promise<void>>(), online: false }));
vi.mock("../lib/host", () => ({
  listen: vi.fn(async () => () => {}),
  invoke: vi.fn((command: string, args: unknown) => {
    if (command === "host_prefs") {
      return Promise.resolve({ notifications: true, tray_graph: false, info_cards: { quota: false } });
    }
    if (command === "get_launch_at_login") return Promise.resolve(false);
    if (command === "rule_grant" && mock.online) return Promise.resolve(true);
    return command.startsWith("set_") ? mock.save(command, args) : Promise.reject("engine offline");
  }),
}));

const root = document.createElement("div");
let dispose: () => void;
beforeEach(() => {
  mock.save.mockReset();
  document.body.append(root);
  dispose = render(Settings, root);
});
afterEach(() => {
  dispose();
  root.remove();
});

const toggle = (name: string) => root.querySelector<HTMLButtonElement>(`[role="switch"][aria-label="${name}"]`)!;
const checked = (name: string) => toggle(name).getAttribute("aria-checked");
const alert = () => root.querySelector('[role="alert"]');

it.each([
  ["Live graph in the tray", "set_tray_graph", "false", { enabled: true }],
  ["Info cards", "set_notifications_enabled", "true", { enabled: false }],
  ["Launch at login", "set_launch_at_login", "false", { enabled: true }],
])("moves %s only once it is saved, and says when it is not", async (name, command, before, args) => {
  const after = before === "true" ? "false" : "true";
  const failed = Promise.withResolvers<void>();
  const saved = Promise.withResolvers<void>();
  mock.save.mockReturnValueOnce(failed.promise).mockReturnValueOnce(saved.promise);
  await vi.waitFor(() => expect(checked(name)).toBe(before));

  toggle(name).focus();
  toggle(name).click();
  expect(mock.save).toHaveBeenLastCalledWith(command, args);
  expect(checked(name)).toBe(before);
  failed.reject("disk full");
  await vi.waitFor(() => expect(alert()?.textContent).toBe("Could not save this: disk full"));
  expect(alert()!.closest(".set-row")).toBe(toggle(name).closest(".set-row"));
  expect(checked(name)).toBe(before);
  expect(document.activeElement).toBe(toggle(name));

  toggle(name).click();
  expect(alert()).toBeNull();
  saved.resolve();
  await vi.waitFor(() => expect(checked(name)).toBe(after));
  expect(mock.save).toHaveBeenCalledTimes(2);
  if (name === "Info cards") {
    mock.save.mockResolvedValueOnce();
    toggle(name).click(); // the settings outlive this page, so put it back
    await vi.waitFor(() => expect(checked(name)).toBe(before));
  }
});

it("saves the card switches one at a time, each on top of what is really saved", async () => {
  const failed = Promise.withResolvers<void>();
  mock.save.mockReturnValueOnce(failed.promise).mockResolvedValue(undefined);
  await vi.waitFor(() => expect(checked("Data quotas")).toBe("false"));

  toggle("Data quotas").click();
  expect(toggle("Proxy changes").getAttribute("aria-disabled")).toBe("true");
  toggle("Proxy changes").click();
  expect(mock.save).toHaveBeenCalledTimes(1);
  failed.reject("disk full");
  await vi.waitFor(() => expect(alert()).not.toBeNull());
  expect(alert()!.closest(".set-row")).toBe(toggle("Data quotas").closest(".set-row"));
  expect(checked("Data quotas")).toBe("false");

  toggle("Proxy changes").click();
  expect(mock.save).toHaveBeenLastCalledWith("set_info_cards", {
    cards: expect.objectContaining({ quota: false, proxy: false, dns: true }),
  });
  await vi.waitFor(() => expect(checked("Proxy changes")).toBe("false"));
});

it("reads the rule grant once the engine is back, and never shows an unread one as off", async () => {
  initEngine();
  const report = vi.mocked(listen).mock.calls.find(([name]) => name === "engine-status")![1];
  const setOnline = (online: boolean) => {
    mock.online = online;
    report({ payload: { online, version: online ? "1" : null, mismatch: false } } as never);
  };
  await vi.waitFor(() => expect(checked("Launch at login")).toBe("false"));
  expect(toggle("Change rules without asking")).toBeNull();
  try {
    setOnline(true);
    await vi.waitFor(() => expect(checked("Change rules without asking")).toBe("true"));
  } finally {
    setOnline(false);
  }
});
