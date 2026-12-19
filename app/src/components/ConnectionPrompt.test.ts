// @vitest-environment jsdom
import { createRoot } from "solid-js";
import { describe, expect, it, vi } from "vitest";
import { invoke, listen } from "../lib/host";
import { destination, stackHeight } from "./ConnectionPrompt";
import { useCardTheme } from "../lib/theme";
import { endLabel } from "../tabs/CardTiming";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn(async () => () => undefined) }));

describe("card host sizing", () => {
  it("measures the stacked cards with their gaps", () => {
    expect(stackHeight([])).toBe(0);
    expect(stackHeight([{ x: 0, y: 400, width: 420, height: 120 }])).toBe(120);
    expect(
      stackHeight([
        { x: 0, y: 300, width: 420, height: 90 },
        { x: 0, y: 398, width: 420, height: 122 },
      ]),
    ).toBe(220);
  });
});

describe("decision destination", () => {
  const remote = { addr: "203.0.113.7", port: 443, protocol: "tcp" as const };
  it("names the host Iris saw looked up and falls back to the address", () => {
    expect(destination(remote, "updates.example")).toBe("updates.example:443");
    expect(destination(remote)).toBe("203.0.113.7:443");
    expect(destination(null)).toBe("Network access");
  });
});

describe("card theme", () => {
  it("starts from the saved theme and follows the main window live", async () => {
    window.matchMedia = vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })) as never;
    localStorage.setItem("iris-theme", "light");
    let changed: ((event: { payload: string }) => void) | undefined;
    vi.mocked(listen).mockImplementation(async (_name, handler) => {
      changed = handler as typeof changed;
      return () => undefined;
    });
    const dispose = createRoot((dispose) => {
      useCardTheme();
      return dispose;
    });
    expect(document.documentElement.dataset.theme).toBe("light");
    changed?.({ payload: "dark" });
    expect(document.documentElement.dataset.theme).toBe("dark");
    changed?.({ payload: "nonsense" });
    expect(document.documentElement.dataset.theme).toBe("dark");
    dispose();
    expect(invoke).not.toHaveBeenCalledWith("theme_changed", expect.anything());
  });
});

describe("snooze and quiet day labels", () => {
  it("adds the weekday only when the end is not today", () => {
    const now = new Date(2026, 11, 18, 15, 0).getTime();
    expect(endLabel(new Date(2026, 11, 18, 15, 40).getTime(), now)).not.toMatch(/[A-Za-z]{3} /);
    expect(endLabel(new Date(2026, 11, 19, 8, 0).getTime(), now)).toMatch(/^\S+ /);
  });
});
