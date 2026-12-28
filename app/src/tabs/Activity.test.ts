// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { activityExpanded, engine, type Annotation, type AppSample, type Conn } from "../lib/engine";
import { invoke, openUrl } from "../lib/host";
import { RULES_REFRESH_MS } from "../lib/rules";
import { setRateUnits } from "../lib/settings";
import { Activity } from "./Activity";
// the page loads the map on demand; loaded here, no test waits for it to compile
import "../components/NetworkMap";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn(), openUrl: vi.fn() }));

const stats = { online: true, rate_sent: 0, rate_recv: 0, total: { sent: 8, recv: 12 } };
const app = (path: string, change: Partial<AppSample> = {}): AppSample =>
  ({ ...stats, app: path, name: null, connections: 0, hosts: [], processes: [], ...change });
const conn = (addr: string, local_port = 1000): Conn => ({
  remote: { addr, port: 443, protocol: "tcp" }, local_port, host: addr + ".example",
  direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
});
// processes are only sent while an app is open
const running = (conns: Conn[], change: Partial<AppSample> = {}) =>
  app("/a.exe", { connections: conns.length, processes: [{ ...stats, pid: 42, service: null, conns }], ...change });

const [apps, setApps] = createSignal<AppSample[]>([]);
const root = document.createElement("div");
let dispose: () => void;

beforeEach(() => {
  vi.mocked(invoke).mockReset().mockResolvedValue(null);
  vi.spyOn(engine, "apps").mockImplementation(apps);
  document.body.append(root);
  dispose = render(Activity, root);
});
afterEach(() => {
  dispose();
  root.remove();
  setApps([]);
  setRateUnits("bytes");
  localStorage.clear();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const search = () => root.querySelector<HTMLInputElement>('input[aria-label="Filter apps"]')!;
const filter = (text: string) => {
  search().value = text;
  search().dispatchEvent(new Event("input", { bubbles: true }));
};
const press = (target: EventTarget, key: string) =>
  target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
const openProcess = () => {
  root.querySelector<HTMLElement>(".app-row")!.click();
  root.querySelector<HTMLElement>(".proc-row")!.click();
};
const details = () => root.querySelector(".process-details")!.textContent;
const drawer = () => root.querySelector<HTMLElement>(".details");

it("shows each change to a quiet app", () => {
  let one = app("/one");
  setApps([one]);
  const row = root.querySelector<HTMLTableRowElement>(".app-row")!;
  for (const [change, column, text] of [
    [{ connections: 3 }, 6, "3"],
    [{ total: { sent: 101, recv: 200 } }, 7, "301 B"],
    [{ total: { sent: 101, recv: 201 } }, 7, "302 B"],
    [{ rate_sent: 10 }, 2, "10 B/s"],
    [{ rate_sent: 0 }, 2, "0 B/s"],
    [{ rate_recv: 20 }, 1, "20 B/s"],
  ] as const) {
    one = { ...structuredClone(one), ...change };
    setApps([one]);
    expect(row.cells[column].textContent).toBe(text);
  }
  setRateUnits("bits");
  expect(row.cells[1].textContent).toBe("160 bit/s");
  setApps([app("/one")]);
  expect(row.cells[1].textContent).toBe("0 bit/s");

  setApps([app("/one", { name: "Renamed" })]);
  expect(row.querySelector(".name")?.textContent).toBe("Renamed");
  setApps([app("/one", { name: "Renamed", online: false })]);
  expect(row.classList.contains("off")).toBe(true);
});

it("keeps apps in name order with their latest numbers, however ticks list them", () => {
  const rows = () => Array.from(root.querySelectorAll<HTMLTableRowElement>(".app-row"), (row) =>
    `${row.querySelector(".name")!.textContent} ${row.cells[6].textContent}`);
  // the order worked out on one tick is tried first on the next
  [["/b", "/c", "/a"], ["/b", "/c", "/a"], ["/b", "/c", "/a"], ["/c", "/a", "/b"]].forEach((paths, connections) => {
    setApps(paths.map((path) => app(path, { connections })));
    expect(rows()).toEqual([`a ${connections}`, `b ${connections}`, `c ${connections}`]);
  });
});

it("requests details only for visible expanded apps and restores expansion when they return", () => {
  const [alpha, beta] = [app("/alpha"), app("/beta")];
  setApps([alpha, beta]);
  const button = () => root.querySelector<HTMLButtonElement>('[aria-label="Processes of alpha"]')!;
  expect(button().getAttribute("aria-expanded")).toBe("false");
  expect(activityExpanded()).toBe(false);
  button().click();
  expect(button().getAttribute("aria-expanded")).toBe("true");
  expect(activityExpanded()).toBe(true);
  filter("beta");
  expect(root.querySelector(".app-row .name")?.textContent).toBe("beta");
  expect(activityExpanded()).toBe(false);
  filter("");
  expect(activityExpanded()).toBe(true);
  setApps([beta]);
  expect(activityExpanded()).toBe(false);
  setApps([alpha, beta]);
  expect(activityExpanded()).toBe(true);
  expect(button().getAttribute("aria-expanded")).toBe("true");
  dispose();
  expect(activityExpanded()).toBe(false);
});

it("says when the filters hide every app, and clears them", () => {
  setApps([app("/editor")]);
  const status = root.querySelectorAll<HTMLButtonElement>('[aria-label="status"] button');
  filter("browser");
  status[2].click();
  expect(root.querySelector(".empty h3")?.textContent).toBe("No apps match");
  root.querySelector<HTMLButtonElement>(".empty button")!.click();
  expect(root.querySelector(".app-row .name")?.textContent).toBe("editor");
  expect(search().value).toBe("");
  expect(status[0].getAttribute("aria-pressed")).toBe("true");
  expect(document.activeElement).toBe(search());
});

it("shows an app's first-seen date, product and script once opened", async () => {
  const first_seen = new Date(2026, 2, 4, 15).getTime();
  const answers: Record<string, unknown> = {
    list_apps: [{ app: "C:\\Tools\\node.exe", name: null, last_seen: Date.now(), first_seen, installed: true }],
    process_product: { name: "Example Runtime", version: "4.2.1" },
    process_script: "server.js in shop-api",
  };
  vi.mocked(invoke).mockImplementation(async (name) => answers[name] ?? null);
  setApps([running([], { app: "c:\\tools\\node.exe" })]);
  root.querySelector<HTMLElement>(".app-row")!.click();
  const asked = vi.mocked(invoke).mock.calls.map(([name]) => name);
  expect(asked.filter((name) => name === "list_apps" || name.startsWith("process_"))).toEqual([]);
  root.querySelector<HTMLElement>(".proc-row")!.click();
  const day = new Date(first_seen).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
  await vi.waitFor(() => {
    expect(details()).toContain(`First seen by Iris ${day}`);
    expect(details()).toContain("Example Runtime · Version 4.2.1 · Stated by the file, not verified");
    expect(details()).toContain("Script · server.js in shop-api · From its command line; arguments are not shown");
  });
});

it("keeps the parents and signature result while a process is idle", async () => {
  vi.mocked(invoke).mockImplementation(async (name) => name === "process_parents" ? [{ pid: 12, path: "/p.exe" }]
    : name === "process_signature" ? { status: "Verified", publisher: "Example Ltd" } : null);
  setApps([running([conn("192.0.2.1")])]);
  openProcess();
  await vi.waitFor(() => expect(details()).toContain("Parent · /p.exe (PID 12)"));
  expect(details()).toContain("Downloaded 12 B · Uploaded 8 B");
  // what Iris does not know is left out, and a signature is only checked on request
  expect(details()).not.toMatch(/First seen|Script/);
  expect(invoke).not.toHaveBeenCalledWith("process_signature", expect.anything());
  root.querySelector<HTMLButtonElement>(".process-details button")!.click();
  await vi.waitFor(() => expect(details()).toContain("Example Ltd"));
  for (const next of [running([], { online: false }), running([conn("192.0.2.1")])]) {
    setApps([next]);
    expect(details()).toContain("Example Ltd");
    expect(details()).toContain("Parent · /p.exe");
  }
});

it("drops the old parent when the PID was reused behind a hidden window or between ticks", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  let parent: string | null = "/old.exe";
  let calls = 0;
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "process_script") return parent && `${parent}.js`;
    if (name !== "process_parents") return null;
    calls++;
    return parent && [{ pid: 12, path: parent }];
  });
  setApps([running([conn("192.0.2.1")])]);
  openProcess();
  await vi.waitFor(() => expect(details()).toContain("Parent · /old.exe"));

  parent = "/second.exe";
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  vi.advanceTimersByTime(60_000);
  expect(calls).toBe(1);
  hidden.mockReturnValue(false);
  document.dispatchEvent(new Event("visibilitychange"));
  await vi.waitFor(() => expect(details()).toContain("Parent · /second.exe"));
  await vi.waitFor(() => expect(details()).toContain("Script · /second.exe.js"));
  expect(details()).not.toContain("/old.exe");

  parent = "/third.exe";
  vi.advanceTimersByTime(10_000);
  await vi.waitFor(() => expect(details()).toContain("Parent · /third.exe"));

  // the process exited but its row lingers: what it showed is still true
  parent = null;
  vi.advanceTimersByTime(10_000);
  await new Promise((resolve) => setTimeout(resolve));
  expect(calls).toBe(4);
  expect(details()).toContain("Parent · /third.exe");

  root.querySelector<HTMLElement>(".proc-row")!.click();
  vi.advanceTimersByTime(60_000);
  document.dispatchEvent(new Event("visibilitychange"));
  expect(calls).toBe(4);
});

it("keeps the focused connection through ticks, and opens the one that was chosen", () => {
  let first = conn("192.0.2.1", 1111);
  const second = conn("192.0.2.1", 2222);
  setApps([running([first, second])]);
  openProcess();
  const row = root.querySelector<HTMLTableRowElement>(".conn-row")!;
  row.focus();
  for (const [change, text] of [
    [{ rate_recv: 100 }, "100 B/s"],
    [{ rate_sent: 7 }, "7 B/s"],
    [{ state: "closing" }, "closing"],
    [{ host: null }, "192.0.2.1:443"],
    [{ host: "resolved.example" }, "resolved.example:443"],
  ] as const) {
    first = { ...first, ...change };
    setApps([running([first, structuredClone(second)])]);
    expect(row.textContent).toContain(text);
    expect(document.activeElement).toBe(row);
  }

  // the two change places
  setApps([running([second, first])]);
  for (const choose of [() => row.click(), () => press(row, "Enter"), () => press(row, " ")]) {
    choose();
    expect(drawer()?.textContent).toContain("Local port:1111");
    press(document.body, "Escape");
    expect(drawer()).toBeNull();
  }
});

it("moves focus into the named connection details and back to the row on Escape", () => {
  setApps([running([conn("192.0.2.1")])]);
  openProcess();
  const row = root.querySelector<HTMLTableRowElement>(".conn-row")!;
  const close = () => drawer()!.querySelector<HTMLButtonElement>('[aria-label="close"]')!;
  const open = () => {
    row.focus();
    press(row, "Enter");
    expect(document.activeElement).toBe(close());
  };

  open();
  expect(document.getElementById(drawer()!.getAttribute("aria-labelledby")!)?.textContent).toBe("Outgoing connection");
  press(close(), "Escape");
  expect(drawer()).toBeNull();
  expect(document.activeElement).toBe(row);

  // a button that disables itself drops the focus to the page
  open();
  close().blur();
  press(document.body, "Escape");
  expect(document.activeElement).toBe(row);

  // focus that has moved elsewhere stays there
  open();
  const elsewhere = root.querySelector<HTMLButtonElement>(".seg button")!;
  elsewhere.focus();
  press(elsewhere, "Escape");
  expect(drawer()).toBeNull();
  expect(document.activeElement).toBe(elsewhere);

  // the connection ends while its details are open, so its row is gone
  open();
  setApps([running([])]);
  expect(row.isConnected).toBe(false);
  close().click();
  expect(document.activeElement).toBe(search());
});

it("opens a plugin's link only when it leads to the web", () => {
  const link = (url: string): Annotation => ({ key: url, label: "Report", severity: "info", value: { Link: { label: url, url } } });
  const urls = ["https://example.com/report", "file:///C:/Windows/System32/calc.exe", "ms-settings:privacy", "javascript:alert(1)", "no link"];
  vi.spyOn(engine, "annotationsFor").mockReturnValue(urls.map(link));
  setApps([running([conn("192.0.2.1")])]);
  openProcess();
  root.querySelector<HTMLElement>(".conn-row")!.click();
  drawer()!.querySelectorAll<HTMLButtonElement>(".linklike").forEach((button) => button.click());
  expect(vi.mocked(openUrl).mock.calls).toEqual([["https://example.com/report"]]);
});

const countries: Record<string, string> = { "192.0.2.1": "Canada", "192.0.2.2": "France", "192.0.2.3": "Japan" };
const country = (ip: string): Annotation[] =>
  [{ key: "geo.country", label: "Country", value: { Text: countries[ip] }, severity: "info" }];
const openRanks = async () => {
  root.querySelector("details")!.open = true;
  await vi.waitFor(() => expect(root.querySelector(".activity-ranks .seg")).toBeTruthy());
};
const openMap = async () => {
  await openRanks();
  root.querySelectorAll<HTMLButtonElement>(".activity-ranks .seg button")[1].click();
  await vi.waitFor(() => expect(root.querySelector(".map-list button")).toBeTruthy());
};
const place = (name: string) =>
  [...root.querySelectorAll<HTMLButtonElement>(".map-list button")].find((b) => b.textContent!.startsWith(name))!;

it("keeps keyboard focus through re-ranking, selecting and going back", async () => {
  vi.spyOn(engine, "annotationsFor").mockImplementation(country);
  const [a, f, j] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
  const start = [conn(a, 1), conn(a, 2), conn(f, 3), conn(j, 4)];
  setApps([running(start)]);
  await openMap();
  // each step takes the focused country from the bottom of the list to the top
  const steps: [string, Conn[]][] = [
    ["Japan", [conn(a, 1), conn(f, 3), conn(j, 4), conn(j, 5)]],
    ["France", [conn(a, 1), conn(f, 3), conn(f, 6), conn(f, 7), conn(j, 4), conn(j, 5)]],
    ["Canada", start],
  ];
  for (const [name, conns] of steps) {
    const button = place(name);
    button.focus();
    setApps([running(conns)]);
    expect(root.querySelector(".map-list button")).toBe(button);
    expect(document.activeElement).toBe(button);
  }
  place("France").focus();
  place("France").click();
  expect(document.activeElement).toBe(root.querySelector(".map-back"));
  root.querySelector<HTMLButtonElement>(".map-back")!.click();
  expect(document.activeElement).toBe(place("France"));
  // the focused country's connections all closed
  setApps([running([conn(a)])]);
  expect(document.activeElement).toBe(root.querySelector(".map-list"));

  search().focus();
  setApps([running(start)]);
  expect(document.activeElement).toBe(search());
});

it("lists local connections apart from the countries", async () => {
  const scopes: Record<string, string> = {
    "127.0.0.1": "Loopback", "192.168.1.9": "Private network", "224.0.0.251": "Multicast", "198.51.100.7": "Public internet",
  };
  vi.spyOn(engine, "annotationsFor").mockImplementation((ip) => scopes[ip]
    ? [{ key: "net.scope", label: "Network", value: { Text: scopes[ip] }, severity: "info" as const }]
    : country(ip));
  setApps([running([
    conn("127.0.0.1", 1), conn("127.0.0.1", 2), conn("127.0.0.1", 3),
    conn("192.168.1.9", 4), conn("224.0.0.251", 5), conn("198.51.100.7", 6), conn("192.0.2.1", 7),
  ])]);
  await openRanks();
  const top = Array.from(root.querySelectorAll(".activity-ranks .tile"), (tile) => tile.querySelector(".sub")?.textContent);
  expect(top).toEqual(["127.0.0.1.example3", "Canada1"]);

  await openMap();
  const listed = [...root.querySelectorAll(".map-list > *")].map((el) =>
    [(el.querySelector("span") ?? el).firstChild!.textContent, el.querySelector("strong")?.textContent]);
  expect(listed).toEqual([
    ["Canada", "1"], ["Not on the map", undefined], ["This PC", "3"], ["Local network", "2"], ["Unknown location", "1"],
  ]);
  expect(root.querySelector(".map-caption")!.textContent).toBe("All locations · 7 active · 5 local");
  place("This PC").click();
  expect(root.querySelector(".map-caption")!.textContent).toBe("This PC · 3 active");
  expect(root.querySelector(".map-list > div strong")!.textContent).toBe("3");
  filter("another app");
  expect(root.querySelector(".map-list")!.textContent).toContain("No active connections");
});

it("asks for a country again after a failed or skipped lookup", async () => {
  let calls = 0;
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name !== "get_enrichment") return null;
    if (++calls === 1) throw new Error("timeout");
    return calls === 2 ? [] : [{ target: { Endpoint: "192.0.2.1" }, annotations: country("192.0.2.1") }];
  });
  const tick = (conns = [conn("192.0.2.1")]) => setApps([running(conns)]);
  const known = () => root.querySelectorAll(".activity-ranks .tile")[1].textContent;
  tick();
  await openRanks();
  expect(known()).toContain("No data");
  tick();
  await vi.waitFor(() => expect(calls).toBe(2));
  await new Promise((resolve) => setTimeout(resolve));
  tick();
  await vi.waitFor(() => expect(known()).toContain("Canada"));
  tick();
  expect(calls).toBe(3);
  // while an address is away, its country can be dropped to save memory
  tick([]);
  tick();
  expect(calls).toBe(4);
});

it("shows a block Iris added by itself until that block ends", async () => {
  dispose();
  vi.useFakeTimers();
  vi.spyOn(engine, "online").mockReturnValue(true);
  const block = { id: 1, rule: { app: "/editor", direction: "outbound", action: "block", label: null }, filter_ids: [1], enabled: true };
  const rules = [[block], []];
  vi.mocked(invoke).mockImplementation(async (name) => (name === "list_rules" ? rules.shift() : null));
  setApps([app("/editor")]);
  dispose = render(Activity, root);
  const action = () => root.querySelector(".block-btn")!.getAttribute("aria-label");
  await vi.advanceTimersByTimeAsync(0);
  expect(action()).toBe("Unblock editor");
  await vi.advanceTimersByTimeAsync(RULES_REFRESH_MS);
  expect(action()).toBe("Block editor");
});
