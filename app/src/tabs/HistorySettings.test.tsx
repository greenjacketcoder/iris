// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { initEngine } from "../lib/engine";
import { invoke, listen } from "../lib/host";
import { Diagnostics, HistorySettings } from "./HistorySettings";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn(async () => () => {}) }));

const host = document.createElement("div");
let dispose = () => {};
afterEach(() => {
  dispose();
  host.remove();
  vi.mocked(invoke).mockReset();
});

const change = (input: HTMLInputElement, value: string) => {
  input.value = value;
  input.dispatchEvent(new Event("change", { bubbles: true }));
};

it("ignores a cleared or unreadable retention box and shows the saved value again", async () => {
  vi.mocked(invoke).mockImplementation(async (name: string) => (name === "retention" ? { days: 90, max_db_mb: 500, log_connections: true } : undefined));
  document.body.append(host);
  dispose = render(HistorySettings, host);
  const days = host.querySelector<HTMLInputElement>('input[aria-label="Keep history for"]')!;
  await vi.waitFor(() => expect(days.value).toBe("90"));

  change(days, "");
  expect(days.value).toBe("90");
  change(days, "abc");
  expect(days.value).toBe("90");
  expect(vi.mocked(invoke).mock.calls.filter(([name]) => name === "set_retention")).toEqual([]);

  change(days, "3");
  await vi.waitFor(() =>
    expect(vi.mocked(invoke)).toHaveBeenCalledWith("set_retention", { retention: { days: 7, max_db_mb: 500, log_connections: true } }),
  );
});

it("moves the connection log switch only once saved, and clears the log after a confirmation", async () => {
  let saved = { days: 90, max_db_mb: 500, log_connections: true };
  let refuse = true;
  vi.mocked(invoke).mockImplementation(async (name: string, args?: unknown) => {
    if (name === "retention") return saved;
    if (name === "set_retention") {
      if (refuse) throw "The Windows approval prompt was declined.";
      saved = (args as { retention: typeof saved }).retention;
    }
    return undefined;
  });
  document.body.append(host);
  dispose = render(HistorySettings, host);
  const toggle = await vi.waitFor(() => {
    const found = host.querySelector<HTMLButtonElement>('button[aria-label="Connection log"]');
    expect(found).not.toBeNull();
    return found!;
  });
  const button = (text: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === text);
  const cleared = () => vi.mocked(invoke).mock.calls.filter(([name]) => name === "clear_connection_log").length;
  expect(toggle.getAttribute("aria-checked")).toBe("true");

  toggle.click();
  await vi.waitFor(() => expect(host.querySelector(".tool-err")?.textContent).toContain("declined"));
  expect(toggle.getAttribute("aria-checked")).toBe("true");
  refuse = false;
  toggle.click();
  await vi.waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("false"));
  expect(saved).toEqual({ days: 90, max_db_mb: 500, log_connections: false });

  button("Clear")!.click();
  button("Cancel")!.click();
  expect(button("Delete")).toBeUndefined();
  expect(document.activeElement).toBe(button("Clear"));
  button("Clear")!.click();
  expect(cleared()).toBe(0);
  button("Delete")!.click();
  expect(document.activeElement).toBe(button("Clear"));
  await vi.waitFor(() => expect(host.querySelector('[role="status"]')?.textContent).toBe("Connection log cleared."));
  expect(cleared()).toBe(1);
});

it("loads once the engine is back, and never shows an unread connection log as off", async () => {
  let online = false;
  vi.mocked(invoke).mockImplementation(async (name: string) => {
    if (!online) throw "engine offline";
    return name === "retention" ? { days: 90, max_db_mb: 500, log_connections: true } : undefined;
  });
  initEngine();
  const report = vi.mocked(listen).mock.calls.find(([name]) => name === "engine-status")![1];
  const setOnline = (next: boolean) => {
    online = next;
    report({ payload: { online, version: online ? "1" : null, mismatch: false } } as never);
  };
  document.body.append(host);
  dispose = render(HistorySettings, host);
  const toggle = () => host.querySelector('button[aria-label="Connection log"]');
  const row = () => Array.from(host.querySelectorAll(".set-row")).find((r) => r.textContent?.includes("Connection log"))!;
  try {
    await new Promise((resolve) => setTimeout(resolve));
    expect(toggle()).toBeNull();
    expect(row().textContent).toContain("Not available");
    expect(host.querySelector(".tool-err")).toBeNull();

    setOnline(true);
    await vi.waitFor(() => expect(toggle()?.getAttribute("aria-checked")).toBe("true"));
    expect(host.querySelector<HTMLInputElement>('input[aria-label="Keep history for"]')!.value).toBe("90");
    expect(row().textContent).not.toContain("Not available");
  } finally {
    setOnline(false);
  }
});

it("announces the result of copying a bug report", async () => {
  vi.mocked(invoke).mockResolvedValue({ db_bytes: 1, rows: [], log_tail: "", engine_version: "1" });
  const writeText = vi.fn().mockRejectedValueOnce("denied").mockResolvedValueOnce(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  document.body.append(host);
  dispose = render(Diagnostics, host);
  const status = () => host.querySelector('[role="status"]')?.textContent;
  const button = Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.includes("Copy for bug report"))!;
  try {
    expect(status()).toBe("");
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    await vi.waitFor(() => expect(status()).toBe("Could not copy: denied"));
    button.click();
    expect(status()).toBe("");
    await vi.waitFor(() => expect(status()).toContain("Copied."));
  } finally {
    Reflect.deleteProperty(navigator, "clipboard");
  }
});
