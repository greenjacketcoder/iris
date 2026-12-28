// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, describe, expect, it, vi } from "vitest";
import { engine } from "../lib/engine";
import { invoke } from "../lib/host";
import { GB, refreshQuotas } from "../lib/quota";
import { Usage } from "./Usage";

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
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

describe("Usage data plan", () => {
  it("shows how far over the cap the plan is without overflowing the bar", async () => {
    let used = 1.5 * GB;
    vi.spyOn(engine, "online").mockReturnValue(true);
    vi.mocked(invoke).mockImplementation(async (command) =>
      command === "list_quotas"
        ? [{ app: null, limit: { period: "month", bytes: 2 * GB, reset_day: 1 }, used, period_start_ms: 0, period_end_ms: 1 }]
        : [],
    );
    mount();
    const card = () => root.querySelector(".quota")!;
    const width = () => card().querySelector<HTMLElement>(".quota-bar span")!.style.width;
    try {
      await refreshQuotas();
      expect(card().textContent).toContain("75% used");
      expect(card().classList.contains("over")).toBe(false);
      expect(width()).toBe("75%");

      used = 2.5 * GB;
      await refreshQuotas();
      expect(card().textContent).toContain("125% used");
      expect(card().textContent).toContain("0.0 GB left");
      expect(card().classList.contains("over")).toBe(true);
      expect(width()).toBe("100%");
    } finally {
      vi.mocked(invoke).mockResolvedValue([]);
      await refreshQuotas();
    }
  });
});

describe("Usage of a past day", () => {
  const now = new Date(2026, 11, 25, 15, 30).getTime();
  const at = (day: number) => new Date(2026, 11, day).getTime();
  const dayField = () => root.querySelector<HTMLInputElement>('input[aria-label="Pick a day"]')!;
  const named = (label: string) => root.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`)!;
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
    const exportButton = root.querySelector<HTMLButtonElement>('[title^="Export"]')!;
    await vi.waitFor(() => expect(exportButton.disabled).toBe(false));
    exportButton.click();
    expect(invoke).toHaveBeenCalledWith("save_download", expect.objectContaining({ name: "iris-usage-2026-12-24.csv" }));

    Array.from(root.querySelectorAll("button")).find((b) => b.textContent === "Compare")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("This day vs the day before"));
    expect(ranges.at(-1)).toEqual({ fromMs: at(23), toMs: at(24) });
    named("Next day").click();
    expect([dayField().value, pressed()]).toEqual(["2026-12-25", ["Day"]]);
  });

  it("takes a typed day, ignores one after today or no longer kept, and a period button leaves the day", async () => {
    vi.spyOn(Date, "now").mockReturnValue(now);
    vi.mocked(invoke).mockResolvedValue([]);
    mount();
    pick("2026-12-01");
    await vi.waitFor(() => expect(root.textContent).toContain("no traffic saved for this day"));
    for (const ignored of ["", "2026-11-10", "2026-12-26"]) {
      pick(ignored);
      expect([dayField().value, pressed()]).toEqual(["2026-12-01", []]);
    }
    pick("2026-11-11");
    expect([dayField().value, named("Previous day").disabled]).toEqual(["2026-11-11", true]);
    pick("2026-12-25");
    expect([dayField().value, pressed()]).toEqual(["2026-12-25", ["Day"]]);
    pick("2026-12-01");
    root.querySelectorAll<HTMLButtonElement>('[aria-label="period"] button')[1].click();
    expect([dayField().value, pressed()]).toEqual(["", ["Week"]]);
    named("Previous day").click();
    expect(dayField().value).toBe("2026-12-24");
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

  it("does not compare the oldest day with one that is already being deleted", async () => {
    vi.spyOn(Date, "now").mockReturnValue(now);
    vi.mocked(invoke).mockImplementation(async (command) => (command === "get_usage_totals" ? [total("/browser")] : []));
    mount();
    pick("2026-11-11");
    const compare = Array.from(root.querySelectorAll("button")).find((b) => b.textContent === "Compare")!;
    await vi.waitFor(() => expect(compare.disabled).toBe(false));
    compare.click();
    await vi.waitFor(() => expect(root.textContent).toContain("No earlier traffic recorded"));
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
      localStorage.removeItem("usage.view");
    }
  });
});

describe("Usage by country", () => {
  afterEach(() => localStorage.removeItem("usage.view"));
  const line = (place: string | null, app: string, host: string, recv: number, sent = 0) => ({ place, app, host, bytes: { sent, recv } });
  const entries = () => Array.from(root.querySelectorAll(".map-list button"), (b) => b.textContent);
  const view = (label: string) =>
    Array.from(root.querySelectorAll<HTMLButtonElement>(".usage-view button")).find((b) => b.textContent === label)!;
  const country = (name: string) =>
    Array.from(root.querySelectorAll<HTMLButtonElement>(".map-list button")).find((b) => b.textContent!.startsWith(name))!;

  it("shows measured traffic per place, and each one's apps and hosts", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "windows_country") return "";
      if (command === "get_usage_totals") return [total("/browser")];
      if (command !== "get_place_usage") return [];
      return [
        line("Japan", "/browser", "a.example", 100),
        line("Canada", "/browser", "b.example", 2_000, 48),
        line("Canada", "", "", 1_000),
        line("Private network", "/files", "192.168.1.9", 500),
        line(null, "/browser", "198.51.100.1", 7),
      ];
    });
    mount();
    await vi.waitFor(() => expect(root.querySelector(".row.usage")).not.toBeNull());
    expect(invoke).not.toHaveBeenCalledWith("get_place_usage", expect.anything());
    view("Countries").click();
    await vi.waitFor(() => expect(entries()).toHaveLength(4), { timeout: 15000 });
    expect(entries()[0]).toMatch(/^Canada↓ .+ ↑ 48 B/);
    expect(entries()[1]).toMatch(/^Japan/);
    expect(entries()[2]).toMatch(/^Local network↓ 500 B ↑ 0 B · Devices on your network or VPN500 B$/);
    expect(entries()[3]).toContain("Unknown location↓ 7 B");
    expect(root.querySelector(".map-caption")!.textContent).toMatch(/^All locations · .+B · 500 B local$/);
    expect(root.querySelector(".map-key")!.textContent).toMatch(/More traffic .+ Excludes traffic inside this PC/);
    expect(root.querySelector(".row.usage")).toBeNull();

    country("Canada").click();
    const rows = Array.from(root.querySelectorAll(".map-list > div"), (row) => row.textContent);
    expect(rows[0]).toMatch(/^browserb\.example2/);
    expect(rows[1]).toMatch(/^Other apps and hosts/);
  }, 20000);

  it("keeps the chosen country from day to day, and says so when a day can't be read", async () => {
    localStorage.setItem("usage.view", JSON.stringify("countries"));
    let answer: () => Promise<unknown> = async () => [line("Canada", "/a", "a.example", 10)];
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "windows_country") return "";
      return command === "get_place_usage" ? answer() : [];
    });
    mount();
    await vi.waitFor(() => expect(country("Canada")).toBeDefined(), { timeout: 15000 });
    country("Canada").click();
    const next = Promise.withResolvers<unknown>();
    answer = () => next.promise;
    root.querySelector<HTMLButtonElement>('[aria-label="Previous day"]')!.click();
    expect(root.querySelector('[aria-busy="true"] .map-caption')!.textContent).toContain("Canada · 10 B");
    next.resolve([line("Canada", "/a", "a.example", 20), line("Japan", "/a", "b.example", 1)]);
    await vi.waitFor(() => expect(root.querySelector(".map-caption")!.textContent).toBe("Canada · 20 B"));
    expect(root.querySelector('[aria-busy="true"]')).toBeNull();

    answer = async () => { throw new Error("offline"); };
    root.querySelector<HTMLButtonElement>('[aria-label="Previous day"]')!.click();
    await vi.waitFor(() => expect(root.querySelector('[role="alert"]')?.textContent).toContain("Couldn't load the countries"));
    expect(root.querySelector(".map-list")).toBeNull();
    answer = async () => [];
    root.querySelector<HTMLButtonElement>('[role="alert"] button')!.click();
    await vi.waitFor(() => expect(root.querySelector(".map-list")?.textContent).toBe("No traffic saved"));
  }, 20000);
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
    root.querySelectorAll<HTMLButtonElement>(".seg button")[2].click();
    await vi.waitFor(() => expect(root.textContent).toContain("10 B less"));
    const [month, half] = ranges.slice(-2);
    expect(half.fromMs).toBe(month.fromMs);
    expect(length(half)).toBe(Math.floor(length(month) / 2));
  });

  it("separates upload and download leaders and retries a failed host lookup", async () => {
    let failed = false;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [
        { app: "/browser", recv: 90, sent: 2 },
        { app: "/backup", recv: 10, sent: 8 },
      ];
      if (command === "get_host_summary") {
        if (failed) return { rows: [], hidden: 0, peak: 1 };
        failed = true;
        throw new Error("offline");
      }
      return [];
    });
    mount();
    await vi.waitFor(() => expect(root.textContent).toContain("90% · browser"));
    expect(root.textContent).toContain("80% · backup");
    root.querySelector<HTMLButtonElement>(".row.usage")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load hosts"));
    root.querySelector<HTMLButtonElement>(".usage-hosts-empty button")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("No per-host history"));
  });

  it("does not display or export the previous period while loading the next", async () => {
    const week = Promise.withResolvers<unknown[]>();
    let day = true;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return day ? [total("/old")] : week.promise;
      if (command === "get_adapter_usage") {
        return day ? [{ kind: "wifi", bytes }] : week.promise.then(() => []);
      }
    });
    mount();
    const exportButton = root.querySelector<HTMLButtonElement>('[title^="Export"]')!;
    await vi.waitFor(() => expect(exportButton.disabled).toBe(false));
    expect(root.textContent).toContain("Wi-Fi");

    day = false;
    root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    expect(root.textContent).not.toContain("old");
    expect(root.textContent).not.toContain("Wi-Fi");
    expect(exportButton.disabled).toBe(true);
    exportButton.click();
    expect(invoke).not.toHaveBeenCalledWith("save_download", expect.anything());

    week.resolve([total("/new")]);
    await vi.waitFor(() => expect(exportButton.disabled).toBe(false));
    exportButton.click();
    expect(invoke).toHaveBeenCalledWith("save_download", {
      name: "iris-usage-week.csv",
      contents: "app,path,sent_bytes,recv_bytes,total_bytes\nnew,/new,5,10,15",
    });
  });

  it("exports the exact sorted paths, preserving first-seen order for ties", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [
        { app: "/z,one", sent: 5, recv: 1 },
        { app: "/a", sent: 2, recv: 4 },
        { app: "/top", sent: 10, recv: 7 },
      ];
      return [];
    });
    mount();
    const button = root.querySelector<HTMLButtonElement>('[title^="Export"]')!;
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    button.click();
    expect(invoke).toHaveBeenCalledWith("save_download", {
      name: "iris-usage-day.csv",
      contents: [
        "app,path,sent_bytes,recv_bytes,total_bytes",
        "top,/top,10,7,17",
        '"z,one","/z,one",5,1,6',
        "a,/a,2,4,6",
      ].join("\n"),
    });
  });

  it("reports a failed request for the selected period rather than an empty history", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") throw new Error("offline");
      return [];
    });
    mount();
    await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load history"));
    expect(root.querySelector<HTMLButtonElement>('[title^="Export"]')!.disabled).toBe(true);
  });

  it("shows no totals while loading or after a failure, and real zeros once loaded", async () => {
    const pending = Promise.withResolvers<unknown[]>();
    let requests = 0;
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command !== "get_usage_totals") return [];
      return requests++ ? [{ app: "/idle", sent: 0, recv: 0 }] : pending.promise;
    });
    mount();
    const amounts = () => Array.from(root.querySelectorAll(".tile .v"), (cell) => cell.textContent).slice(0, 2);
    expect(amounts()).toEqual(["–", "–"]);
    pending.reject(new Error("unavailable"));
    await vi.waitFor(() => expect(root.textContent).toContain("Couldn't load history"));
    expect(amounts()).toEqual(["–", "–"]);
    root.querySelector<HTMLButtonElement>(".empty button")!.click();
    await vi.waitFor(() => expect(amounts()).toEqual(["0 B", "0 B"]));
  });

  it("retries a failed period up to now, adapters included", async () => {
    localStorage.setItem("usage.span", JSON.stringify("week"));
    const clock = vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
    const ranges: { fromMs: number; toMs: number }[] = [];
    let up = false;
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") ranges.push(args as { fromMs: number; toMs: number });
      if (!up) throw new Error("unavailable");
      return command === "get_usage_totals" ? [total("/recovered")] : [{ kind: "wifi", bytes }];
    });
    mount();
    const retry = () => root.querySelector<HTMLButtonElement>(".empty button");
    await vi.waitFor(() => expect(retry()?.textContent).toBe("Retry"));
    up = true;
    clock.mockReturnValue(1_800_000_060_000);
    retry()!.click();
    expect(retry()).toBeNull();
    await vi.waitFor(() => expect(root.querySelector(".row.usage .name")?.textContent).toBe("recovered"));
    expect(root.textContent).toContain("Wi-Fi");
    expect(ranges).toHaveLength(2);
    expect(ranges[1]).toEqual({ fromMs: 1_800_000_000_000 - 7 * 86_400_000, toMs: 1_800_000_060_000 });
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
    root.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(root.textContent).toContain("No history yet"));

    day.reject(new Error("delayed failure"));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(root.textContent).toContain("No history yet");
  });

  it("uses the full history peak and hidden count for the visible hosts", async () => {
    vi.mocked(invoke).mockImplementation(async (command) => {
      if (command === "get_usage_totals") return [total("/a")];
      if (command === "get_host_summary") return {
        rows: Array.from({ length: 12 }, (_, i) => ({ host: "host-" + i + ".test", bytes })),
        hidden: 488,
        peak: 60,
      };
      return [];
    });
    mount();
    await vi.waitFor(() => expect(root.querySelector(".row.usage")).not.toBeNull());
    root.querySelector<HTMLButtonElement>(".row.usage")!.click();
    await vi.waitFor(() => expect(root.querySelectorAll(".usage-host")).toHaveLength(12));
    expect(root.textContent).toContain("and 488 more");
    expect(root.querySelector(".usage-host .name")?.textContent).toBe("host-0.test");
    expect(root.querySelector<HTMLElement>(".usage-host .meter span")?.style.width).toBe("25%");
    expect(invoke).toHaveBeenCalledWith("get_host_summary", expect.objectContaining({ path: "/a" }));
  });

  it("skips hosts for a missing app but restores its open row when it returns", async () => {
    localStorage.setItem("usage.span", JSON.stringify("month"));
    let month = true;
    const queries: string[] = [];
    const [online, setOnline] = createSignal(false);
    vi.spyOn(engine, "online").mockImplementation(online);
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return month ? [total("/rare")] : [total("/other")];
      if (command === "get_host_summary") {
        queries.push((args as { path: string }).path);
        return { rows: [{ host: "rare.test", bytes }], hidden: 0, peak: 15 };
      }
      return [];
    });
    mount();
    const periods = root.querySelectorAll<HTMLButtonElement>(".seg button");
    await vi.waitFor(() => expect(root.querySelector(".row.usage")).not.toBeNull());
    root.querySelector<HTMLButtonElement>(".row.usage")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("rare.test"));
    month = false;
    periods[0].click();
    await vi.waitFor(() => expect(root.textContent).toContain("other"));
    expect(root.querySelector(".usage-hosts")).toBeNull();
    expect(queries).toEqual(["/rare"]);
    month = true;
    periods[2].click();
    await vi.waitFor(() => expect(root.textContent).toContain("rare.test"));
    expect(queries).toEqual(["/rare", "/rare"]);
    setOnline(true);
    await vi.waitFor(() => expect(queries).toEqual(["/rare", "/rare", "/rare"]));
  });

  it("does not reuse the previous app's hosts while expanding another app", async () => {
    const next = Promise.withResolvers<unknown>();
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "get_usage_totals") return [total("/a"), total("/b")];
      if (command === "get_host_summary") {
        return (args as { path: string }).path === "/a"
          ? { rows: [{ host: "first.test", bytes }], hidden: 1, peak: 15 }
          : next.promise;
      }
    });
    mount();
    const rows = () => root.querySelectorAll<HTMLButtonElement>(".row.usage");
    await vi.waitFor(() => expect(rows()).toHaveLength(2));
    rows()[0].click();
    await vi.waitFor(() => expect(root.textContent).toContain("first.test"));

    rows()[1].click();
    expect(root.textContent).not.toContain("first.test");
    expect(root.textContent).toContain("Loading hosts");
    expect(root.textContent).not.toContain("and 1 more");
    next.resolve({ rows: [{ host: "second.test", bytes }], hidden: 0, peak: 15 });
    await vi.waitFor(() => expect(root.textContent).toContain("second.test"));
  });
});
