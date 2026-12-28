// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { initEngine } from "../lib/engine";
import { invoke, listen } from "../lib/host";
import { History } from "./History";
import { Diagnostics, HistorySettings } from "./HistorySettings";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn(async () => () => {}), revealItemInDir: vi.fn() }));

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
  vi.mocked(invoke).mockResolvedValue({ db_bytes: 4096, rows: [["alerts", 3]], log_tail: "INFO ready" });
  const writeText = vi.fn().mockRejectedValueOnce("denied").mockResolvedValueOnce(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  document.body.append(host);
  dispose = render(Diagnostics, host);
  const status = () => host.querySelector('[role="status"]')?.textContent;
  const button = Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.includes("Copy for bug report"))!;
  try {
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    await vi.waitFor(() => expect(status()).toBe("Could not copy: denied"));
    button.click();
    await vi.waitFor(() => expect(status()).toContain("Copied."));
    expect(writeText).toHaveBeenLastCalledWith(expect.stringMatching(/4096 bytes \(alerts: 3\).*INFO ready$/s));
  } finally {
    Reflect.deleteProperty(navigator, "clipboard");
  }
});

it("lists connections and traffic, loads more, and exports the connections it shows", async () => {
  // a search waits a moment before it asks the engine
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const row = { app: "/a.exe", first_ms: 0, last_ms: 0, bytes: { sent: 1024, recv: 2048 } };
  const connection = {
    connection: {
      ...row, id: 1, remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" }, host: "example.com", local_port: null,
      direction: "outbound", country: null, count: 1,
    },
  };
  const traffic = { traffic: { ...row, host: "cdn.example.com" } };
  vi.mocked(invoke).mockImplementation(async (name: string, args?: unknown) => {
    if (name === "save_download") return "C:\\Downloads\\iris-connections.csv";
    if (name !== "search_history") return undefined;
    const { offset, kind } = (args as { query: { offset: number; kind: string | null } }).query;
    if (kind) return { entries: [connection], more: false };
    // the connection was used again, so it comes back on the second page too
    return { entries: offset === 0 ? [connection] : [connection, traffic], more: true };
  });
  document.body.append(host);
  dispose = render(History, host);
  const button = (text: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === text)!;
  const rows = () => host.querySelectorAll(".row.alert");
  try {
    await vi.advanceTimersByTimeAsync(1_000);
    expect(rows()).toHaveLength(1);
    button("Load more").click();
    await vi.advanceTimersByTimeAsync(0);
    expect(rows()).toHaveLength(2);
    // the next page starts after every row the engine sent, also the repeated one
    button("Load more").click();
    expect(invoke).toHaveBeenCalledWith("search_history", { query: expect.objectContaining({ offset: 3 }) });

    button("Connections").click();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(rows()).toHaveLength(1);
    button("Export connections").click();
    await vi.waitFor(() => expect(host.querySelector(".tool-note")?.textContent).toContain("Saved 1 connection to"));
    expect(invoke).toHaveBeenCalledWith("save_download", expect.objectContaining({ name: "iris-connections.csv" }));
  } finally {
    vi.useRealTimers();
  }
});
