// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { HistorySettings } from "./HistorySettings";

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
