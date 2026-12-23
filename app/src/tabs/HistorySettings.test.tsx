// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { Diagnostics, HistorySettings } from "./HistorySettings";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));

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
  vi.mocked(invoke).mockImplementation(async (name: string) => (name === "retention" ? { days: 90, max_db_mb: 500 } : undefined));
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
    expect(vi.mocked(invoke)).toHaveBeenCalledWith("set_retention", { retention: { days: 7, max_db_mb: 500 } }),
  );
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
