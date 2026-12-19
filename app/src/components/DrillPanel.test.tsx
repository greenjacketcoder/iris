// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { closeDrill, drill, openAppHosts, openMoment } from "../lib/drill";
import { DrillPanel } from "./DrillPanel";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));
vi.mock("./AppIcon", () => ({ AppIcon: () => null }));

const host = document.createElement("div");
let dispose = () => {};
afterEach(() => {
  closeDrill();
  dispose();
  host.remove();
  vi.mocked(invoke).mockReset();
});

const mount = () => {
  document.body.append(host);
  dispose = render(DrillPanel, host);
};
const settle = () => vi.waitFor(() => expect(host.textContent).not.toContain("Loading"));

it("shows a moment's apps, hosts and alerts, and opens an app's history with a way back", async () => {
  vi.mocked(invoke).mockImplementation(async (name: string) => {
    if (name === "get_moment") {
      return {
        apps: { rows: [{ app: "c:\\apps\\game.exe", sent: 10, recv: 2048 }], hidden: 2 },
        hosts: { rows: [{ app: "c:\\apps\\game.exe", host: "cdn.example", bytes: { sent: 1, recv: 2 } }], hidden: 0 },
        alerts: { rows: [], hidden: 0 },
      };
    }
    if (name === "get_host_history") return [];
    return undefined;
  });
  mount();
  openMoment(60_000 * 5 + 30_000, "minute");
  await settle();
  expect(invoke).toHaveBeenCalledWith("get_moment", { fromMs: 300_000, toMs: 360_000, granularity: "minute" });
  expect(document.activeElement?.getAttribute("aria-label")).toBe("close");
  expect(host.querySelector(".drill-row .name")?.textContent).toBe("game.exe");
  expect(host.textContent).toContain("and 2 more");
  expect(host.textContent).toContain("cdn.example");
  expect(host.textContent).toContain("Hosts are recorded by the hour");
  expect(host.textContent).toContain("No alerts");

  host.querySelector<HTMLButtonElement>("button.drill-row")!.click();
  await settle();
  expect(invoke).toHaveBeenLastCalledWith("get_host_history", { path: "c:\\apps\\game.exe" });
  expect(host.textContent).toContain("No hosts recorded for this app yet.");
  host.querySelector<HTMLButtonElement>('[aria-label="back"]')!.click();
  expect(drill()?.kind).toBe("moment");

  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  expect(drill()).toBeNull();
  expect(host.querySelector("aside")).toBeNull();
});

it("sorts an app's host history by the chosen column", async () => {
  const row = (host: string, first_ms: number, total: number) => ({ host, first_ms, last_ms: first_ms, bytes: { sent: 0, recv: total } });
  vi.mocked(invoke).mockResolvedValue([row("big.example", 7_200_000, 900), row("old.example", 3_600_000, 10)]);
  mount();
  openAppHosts("c:\\apps\\game.exe");
  await settle();
  const hosts = () => Array.from(host.querySelectorAll(".drill-hosts .host"), (cell) => cell.textContent);
  expect(hosts()).toEqual(["big.example", "old.example"]);
  const first = host.querySelectorAll<HTMLButtonElement>(".drill-hosts th button")[1];
  first.click();
  expect(first.parentElement?.getAttribute("aria-sort")).toBe("descending");
  first.click();
  expect(first.parentElement?.getAttribute("aria-sort")).toBe("ascending");
  expect(hosts()).toEqual(["old.example", "big.example"]);
});

it("says when the engine could not answer", async () => {
  vi.mocked(invoke).mockRejectedValue(new Error("offline"));
  mount();
  openMoment(0, "hour");
  await vi.waitFor(() => expect(host.textContent).toContain("Couldn't load this moment"));
});

it("updates in place for another moment and leaves Esc in a text field alone", async () => {
  vi.mocked(invoke).mockResolvedValue({ apps: { rows: [], hidden: 0 }, hosts: { rows: [], hidden: 0 }, alerts: { rows: [], hidden: 0 } });
  const search = document.createElement("input");
  document.body.append(search);
  mount();
  openMoment(0, "hour");
  await settle();
  const panel = host.querySelector("aside");

  search.focus();
  openMoment(7_200_000, "hour");
  await settle();
  expect(host.querySelector("aside")).toBe(panel);
  expect(document.activeElement).toBe(search);

  search.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  expect(drill()).not.toBeNull();
  search.remove();
});
