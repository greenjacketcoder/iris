// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, describe, expect, it, vi } from "vitest";
import { engine } from "../lib/engine";
import { invoke } from "../lib/host";
import { GB, refreshQuotas } from "../lib/quota";
import { Usage } from "./Usage";
// the page loads the map on demand; loaded here, no test waits for it to compile
import "../components/NetworkMap";

vi.mock("../lib/host", () => ({
  invoke: vi.fn(async () => undefined),
  revealItemInDir: vi.fn(),
}));

const bytes = { sent: 5, recv: 10 };
const total = (app: string) => ({ app, ...bytes });
const root = document.createElement("div");
let dispose: () => void;

function mount() {
  document.body.append(root);
  dispose = render(Usage, root);
}

afterEach(() => {
  dispose();
  root.remove();
  localStorage.removeItem("usage.span");
  localStorage.removeItem("usage.view");
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

const named = (label: string) => root.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`)!;
const labelled = (text: string) => Array.from(root.querySelectorAll("button")).find((b) => b.textContent === text)!;
const period = (index: number) => root.querySelectorAll<HTMLButtonElement>('[aria-label="period"] button')[index];
const exportButton = () => root.querySelector<HTMLButtonElement>('[title^="Export"]')!;

describe("Usage of a past day", () => {
  const now = new Date(2026, 11, 25, 15, 30).getTime();
  const at = (day: number) => new Date(2026, 11, day).getTime();
  const dayField = () => root.querySelector<HTMLInputElement>('input[aria-label="Pick a day"]')!;
  const pressed = () => Array.from(root.querySelectorAll('[aria-label="period"] [aria-pressed="true"]'), (b) => b.textContent);
  const pick = (value: string) => {
    dayField().value = value;
    dayField().dispatchEvent(new Event("change", { bubbles: true }));
    dayField().dispatchEvent(new Event("blur"));
  };

  it("asks for that whole day, compares it with the one before, and returns to today", async () => {
    vi.spyOn(Date, "now").mockReturnValue(now);
    const ranges: unknown[] = [];
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command !== "get_usage_totals") return [];
      ranges.push(args);
      return [total("/browser")];
    });
    mount();
    expect(dayField().value).toBe("2026-12-25");
    expect(named("Next day").disabled).toBe(true);
    named("Previous day").click();
    expect(dayField().value).toBe("2026-12-24");
    expect(pressed()).toEqual([]);
    expect(ranges.at(-1)).toEqual({ fromMs: at(24), toMs: at(25) });
    await vi.waitFor(() => expect(exportButton().disabled).toBe(false));
    exportButton().click();
    expect(invoke).toHaveBeenCalledWith("save_download", expect.objectContaining({ name: "iris-usage-2026-12-24.csv" }));

    labelled("Compare").click();
    await vi.waitFor(() => expect(root.textContent).toContain("This day vs the day before"));
    expect(ranges.at(-1)).toEqual({ fromMs: at(23), toMs: at(24) });
    named("Next day").click();
    expect([dayField().value, pressed()]).toEqual(["2026-12-25", ["Day"]]);
  });

  it("takes a typed day that is still kept, and never compares it with one being deleted", async () => {
    vi.spyOn(Date, "now").mockReturnValue(now);
    vi.mocked(invoke).mockImplementation(async (command) => (command === "get_usage_totals" ? [total("/browser")] : []));
    mount();
    pick("2026-12-01");
    for (const ignored of ["", "2026-11-10", "2026-12-26"]) {
      pick(ignored);
      expect([dayField().value, pressed()]).toEqual(["2026-12-01", []]);
    }
    pick("2026-11-11");
    expect([dayField().value, named("Previous day").disabled]).toEqual(["2026-11-11", true]);
    await vi.waitFor(() => expect(labelled("Compare").disabled).toBe(false));
    labelled("Compare").click();
    await vi.waitFor(() => expect(root.textContent).toContain("No earlier traffic recorded"));
    period(1).click();
    expect([dayField().value, pressed()]).toEqual(["", ["Week"]]);
  });

  it("moves on to the new day at midnight", async () => {
    const clock = vi.spyOn(Date, "now").mockReturnValue(at(26) - 60_000);
    vi.mocked(invoke).mockResolvedValue([]);
    mount();
    expect(dayField().value).toBe("2026-12-25");
    clock.mockReturnValue(at(26) + 60_000);
    document.dispatchEvent(new Event("visibilitychange"));
    expect([dayField().value, pressed()]).toEqual(["2026-12-26", ["Day"]]);
    expect(invoke).toHaveBeenLastCalledWith(expect.anything(), { fromMs: at(26), toMs: at(26) + 60_000 });
  });

  it("gives an hour that spans midnight to one day only", async () => {
    vi.stubEnv("TZ", "Asia/Kolkata");
    try {
      expect(new Date(now).getTimezoneOffset()).toBe(-330);
      vi.spyOn(Date, "now").mockReturnValue(at(25) + 3_600_000);
      localStorage.setItem("usage.view", JSON.stringify("countries"));
      vi.mocked(invoke).mockResolvedValue([]);
      mount();
      named("Previous day").click();
      const asked = (command: string) => vi.mocked(invoke).mock.calls.findLast(([name]) => name === command)![1];
      expect(asked("get_usage_totals")).toEqual({ fromMs: at(24), toMs: at(25) });
      expect(asked("get_place_usage")).toEqual({ fromMs: at(24), toMs: at(25) - 1_800_000 });
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

it("shows measured traffic per place, and keeps the chosen one from day to day", async () => {
  localStorage.setItem("usage.view", JSON.stringify("countries"));
  const line = (place: string | null, app: string, host: string, recv: number, sent = 0) => ({ place, app, host, bytes: { sent, recv } });
  let answer: Promise<unknown> = Promise.resolve([
    line("Japan", "/browser", "a.example", 100),
    line("Canada", "/browser", "b.example", 2_000, 48),
    line("Canada", "", "", 1_000),
    line("Private network", "/files", "192.168.1.9", 500),
    line(null, "/browser", "198.51.100.1", 7),
  ]);
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "windows_country") return "";
    return command === "get_place_usage" ? answer : [];
  });
  mount();
  const entries = () => Array.from(root.querySelectorAll<HTMLButtonElement>(".map-list button"));
  await vi.waitFor(() => expect(entries()).toHaveLength(4));
  expect(entries().map((b) => b.textContent)).toEqual([
    expect.stringMatching(/^Canada↓ .+ ↑ 48 B/),
    expect.stringMatching(/^Japan/),
    expect.stringMatching(/^Local network↓ 500 B/),
    expect.stringContaining("Unknown location↓ 7 B"),
  ]);
  entries()[0].click();
  const rows = Array.from(root.querySelectorAll(".map-list > div"), (row) => row.textContent);
  expect(rows).toEqual([expect.stringMatching(/^browserb\.example2/), expect.stringMatching(/^Other apps and hosts/)]);

  answer = Promise.resolve([line("Canada", "/a", "a.example", 20), line("Japan", "/a", "b.example", 1)]);
  named("Previous day").click();
  await vi.waitFor(() => expect(root.querySelector(".map-caption")!.textContent).toBe("Canada · 20 B"));

  // a day that can't be read is not a day without traffic
  answer = Promise.reject(new Error("offline"));
  named("Previous day").click();
  await vi.waitFor(() => expect(root.querySelector('[role="alert"]')?.textContent).toContain("Couldn't load the countries"));
});

it("shows how much of the data plan is used, also past its cap", async () => {
  vi.spyOn(engine, "online").mockReturnValue(true);
  let used: number | null = 1.5;
  vi.mocked(invoke).mockImplementation(async (command) =>
    command === "list_quotas" && used !== null
      ? [{ app: null, limit: { period: "month", bytes: 2 * GB, reset_day: 1 }, used: used * GB, period_start_ms: 0, period_end_ms: 1 }]
      : [],
  );
  mount();
  const card = async () => {
    await refreshQuotas();
    return root.querySelector(".quota-foot")?.textContent;
  };
  expect(await card()).toBe("75% used, 0.5 GB left");
  used = 2.5;
  expect(await card()).toBe("125% used, 0.0 GB left");
  used = null;
  expect(await card()).toBeUndefined();
});

describe("Usage selection", () => {
  it("compares adjacent weeks and uses two retained halves for a month", async () => {
    const ranges: { fromMs: number; toMs: number }[] = [];
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command !== "get_usage_totals") return [];
      ranges.push(args as { fromMs: number; toMs: number });
      return [total("/browser")];
    });
    localStorage.setItem("usage.span", JSON.stringify("week"));
    mount();
    const button = root.querySelector<HTMLButtonElement>(".actions .btn[aria-pressed]")!;
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    await vi.waitFor(() => expect(root.textContent).toContain("unchanged"));
    const length = ({ fromMs, toMs }: { fromMs: number; toMs: number }) => toMs - fromMs;
    expect(ranges[0].fromMs % 3_600_000).toBe(0);
    expect(ranges[1].toMs).toBe(ranges[0].fromMs);
    expect(length(ranges[1])).toBe(length(ranges[0]));
    period(2).click();
    await vi.waitFor(() => expect(root.textContent).toContain("10 B less"));
    const [month, half] = ranges.slice(-2);
    expect(half.fromMs).toBe(month.fromMs);
    expect(length(half)).toBe(Math.floor(length(month) / 2));
  });

  it("names the busiest app each way, and exports every app, busiest first", async () => {
    vi.mocked(invoke).mockImplementation(async (command) =>
      command === "get_usage_totals"
        ? [{ app: "/back,up", sent: 8, recv: 10 }, { app: "/browser", sent: 2, recv: 90 }]
        : [],
    );
    mount();
    await vi.waitFor(() => expect(root.textContent).toContain("90% · browser"));
    expect(root.textContent).toContain("80% · back,up");
    exportButton().click();
    expect(invoke).toHaveBeenCalledWith("save_download", {
      name: "iris-usage-day.csv",
      contents: 'app,path,sent_bytes,recv_bytes,total_bytes\nbrowser,/browser,2,90,92\n"back,up","/back,up",8,10,18',
    });
  });

  it("does not display or export the previous period while loading the next", async () => {
    const week = Promise.withResolvers<unknown[]>();
    let day = true;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return day ? [total("/old")] : week.promise;
      if (command === "get_adapter_usage") return day ? [{ kind: "wifi", bytes }] : week.promise.then(() => []);
    });
    mount();
    await vi.waitFor(() => expect(exportButton().disabled).toBe(false));
    expect(root.textContent).toContain("Wi-Fi");

    day = false;
    period(1).click();
    expect(root.textContent).not.toContain("old");
    expect(root.textContent).not.toContain("Wi-Fi");
    expect(exportButton().disabled).toBe(true);
    week.resolve([total("/new")]);
    await vi.waitFor(() => expect(root.querySelector(".row.usage .name")?.textContent).toBe("new"));
  });

  it("says when a period can't be read, shows no made-up zeros, and Retry reads it up to now", async () => {
    localStorage.setItem("usage.span", JSON.stringify("week"));
    const clock = vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
    const ranges: unknown[] = [];
    let up = false;
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") ranges.push(args);
      if (!up) throw new Error("unavailable");
      return command === "get_usage_totals" ? [{ app: "/idle", sent: 0, recv: 0 }] : [{ kind: "wifi", bytes }];
    });
    mount();
    const amounts = () => Array.from(root.querySelectorAll(".tile .v"), (cell) => cell.textContent).slice(0, 2);
    expect(amounts()).toEqual(["–", "–"]);
    await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load history"));
    expect([amounts(), exportButton().disabled]).toEqual([["–", "–"], true]);

    up = true;
    clock.mockReturnValue(1_800_000_060_000);
    root.querySelector<HTMLButtonElement>(".empty button")!.click();
    await vi.waitFor(() => expect(amounts()).toEqual(["0 B", "0 B"]));
    expect(root.textContent).toContain("Wi-Fi");
    expect(ranges.slice(1)).toEqual([{ fromMs: 1_800_000_000_000 - 7 * 86_400_000, toMs: 1_800_000_060_000 }]);
  });

  it("ignores an error that arrives after switching to an empty period", async () => {
    const day = Promise.withResolvers<never>();
    let first = true;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals" && first) {
        first = false;
        return day.promise;
      }
      return [];
    });
    mount();
    period(1).click();
    await vi.waitFor(() => expect(root.textContent).toContain("No history yet"));
    day.reject(new Error("delayed failure"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(root.textContent).toContain("No history yet");
  });

  it("does not show the previous app's hosts while another app opens", async () => {
    const next = Promise.withResolvers<unknown>();
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return [total("/a"), total("/b")];
      if (command !== "get_host_summary") return [];
      return (args as { path: string }).path === "/a" ? { rows: [{ host: "first.test", bytes }], hidden: 1, peak: 15 } : next.promise;
    });
    mount();
    const rows = () => root.querySelectorAll<HTMLButtonElement>(".row.usage");
    await vi.waitFor(() => expect(rows()).toHaveLength(2));
    rows()[0].click();
    await vi.waitFor(() => expect(root.textContent).toContain("first.test"));
    rows()[1].click();
    expect(root.textContent).not.toContain("first.test");
    next.resolve({ rows: [{ host: "second.test", bytes }], hidden: 0, peak: 15 });
    await vi.waitFor(() => expect(root.textContent).toContain("second.test"));

    // hosts that can't be read are not hosts that aren't there
    vi.mocked(invoke).mockRejectedValue(new Error("offline"));
    rows()[0].click();
    await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load hosts"));
  });
});
