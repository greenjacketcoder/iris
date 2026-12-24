// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { engine, fetchEnrichment, type AppSample, type Conn } from "../lib/engine";
import * as format from "../lib/format";
import { invoke } from "../lib/host";
import { setRateUnits } from "../lib/settings";
import { Activity } from "./Activity";

const selected = vi.hoisted(() => vi.fn());
vi.mock("../components/ConnDetails", () => ({
  ConnDetails(props: { conn: Conn }) {
    selected(props.conn);
    return null;
  },
}));
vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn() }));

it("shows parent details on demand even without an open socket", async () => {
  const stats = { online: true, rate_sent: 0, rate_recv: 0, total: { sent: 8, recv: 12 } };
  vi.spyOn(engine, "apps").mockReturnValue([{
    ...stats, app: "/node.exe", connections: 0, name: null, hosts: [],
    processes: [{ ...stats, pid: 34, service: null, conns: [] }],
  }]);
  vi.mocked(invoke).mockImplementation(async (name) =>
    name === "process_parents" ? [{ pid: 12, path: "/editor.exe" }]
      : name === "process_signature" ? { status: "Verified", publisher: "Example Ltd" } : null,
  );
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  try {
    host.querySelector<HTMLElement>(".app-row")!.click();
    expect(host.querySelector(".process-details")).toBeNull();
    host.querySelector<HTMLButtonElement>(".proc-row button")!.click();
    await vi.waitFor(() => expect(host.textContent).toContain("Parent · /editor.exe (PID 12)"));
    expect(host.textContent).toContain("Downloaded 12 B · Uploaded 8 B");
    expect(invoke).not.toHaveBeenCalledWith("process_signature", expect.anything());
    host.querySelector<HTMLButtonElement>(".process-details button")!.click();
    await vi.waitFor(() => expect(host.textContent).toContain("Example Ltd"));
  } finally {
    dispose();
    host.remove();
    vi.restoreAllMocks();
    vi.clearAllMocks();
  }
});

describe("what an app is", () => {
  const stats = { online: true, rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 } };
  const show = async (answers: Record<string, unknown>, check: (text: string) => void) => {
    vi.spyOn(engine, "apps").mockReturnValue([{
      ...stats, app: "c:\\tools\\node.exe", connections: 0, name: null, hosts: [],
      processes: [{ ...stats, pid: 34, service: null, conns: [] }],
    }]);
    vi.mocked(invoke).mockImplementation(async (name) => answers[name] ?? null);
    const host = document.createElement("div");
    document.body.append(host);
    const dispose = render(Activity, host);
    try {
      host.querySelector<HTMLElement>(".app-row")!.click();
      const asked = vi.mocked(invoke).mock.calls.map(([name]) => name);
      expect(asked.filter((name) => name === "list_apps" || name.startsWith("process_"))).toEqual([]);
      host.querySelector<HTMLElement>(".proc-row")!.click();
      await vi.waitFor(() => check(host.querySelector(".process-details")!.textContent!));
    } finally {
      dispose();
      host.remove();
      vi.restoreAllMocks();
      vi.clearAllMocks();
    }
  };

  it("says nothing about a script or date it does not know", () => show({
    list_apps: [], process_product: { name: null, version: null }, process_script: "",
  }, (text) => {
    expect(text).toContain("No product name or version available");
    expect(text).not.toContain("First seen");
    expect(text).not.toContain("Script");
  }));

  it("shows its first-seen date, product and script once opened", () => {
    const first_seen = new Date(2026, 2, 4, 15).getTime();
    return show({
      list_apps: [{ app: "C:\\Tools\\node.exe", name: null, last_seen: Date.now(), first_seen, installed: true }],
      process_product: { name: "Example Runtime", version: "4.2.1" },
      process_script: "server.js in shop-api",
    }, (text) => {
      const day = new Date(first_seen).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
      expect(text).toContain(`First seen by Iris ${day}`);
      expect(text).toContain("Example Runtime · Version 4.2.1 · Stated by the file, not verified");
      expect(text).toContain("Script · server.js in shop-api · From its command line; arguments are not shown");
    });
  });
});

it("keeps direction icons stable but inspects the latest connection", async () => {
  const first: Conn = {
    remote: { addr: "2001:db8::1", port: 443, protocol: "tcp" },
    local_port: 12345, host: "service.invalid", direction: "outbound",
    state: "active", rate_sent: 0, rate_recv: 0,
  };
  const appsFor = (conn: Conn, ...others: Conn[]): AppSample[] => {
    const stats = { online: true, rate_sent: 0, rate_recv: conn.rate_recv, total: { sent: 0, recv: 500 } };
    return [{
      ...stats, app: "/fixture", connections: 1 + others.length, name: null, hosts: [],
      processes: [{ ...stats, pid: 42, service: null, conns: [conn, ...others] }],
    }];
  };
  const [apps, setApps] = createSignal(appsFor(first));
  vi.spyOn(engine, "apps").mockImplementation(apps);
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(Activity, host);
  const observer = new MutationObserver(() => {});
  try {
    host.querySelector<HTMLElement>(".app-row")!.click();
    host.querySelector<HTMLElement>(".proc-row")!.click();
    const row = host.querySelector<HTMLTableRowElement>(".conn-row")!;
    row.focus();
    expect(row.getAttribute("aria-label")).toBe("Inspect connection service.invalid:443");
    const arrow = row.querySelector(".dir svg")!;
    const path = arrow.firstChild;
    observer.observe(arrow, { subtree: true, childList: true });
    const readHost = vi.fn(() => first.host);
    const updated = { ...structuredClone(first), get host() { return readHost(); } };
    setApps(appsFor(updated));
    expect(readHost).toHaveBeenCalledTimes(1);
    expect(observer.takeRecords()).toHaveLength(0);
    expect(document.activeElement).toBe(row);
    row.click();
    expect(selected.mock.calls[0][0]).toBe(updated);

    const named: Conn = { ...updated, host: null, direction: "inbound", state: "closing", rate_recv: 100 };
    setApps(appsFor(named));
    expect(host.querySelector(".conn-row")).toBe(row);
    expect(row.classList.contains("in")).toBe(true);
    expect(arrow.firstChild).not.toBe(path);
    expect(row.querySelector(".state")?.textContent).toBe("closing");
    expect(row.getAttribute("aria-label")).toBe("Inspect connection 2001:db8::1:443");
    expect(row.querySelector(".addr")?.getAttribute("title")).toBe("2001:db8::1:443");
    expect(row.cells[1].textContent).toBe("100 B/s");
    setRateUnits("bits");
    expect(row.cells[1].textContent).toBe("800 bit/s");
    const enter = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    row.dispatchEvent(enter);
    expect(enter.defaultPrevented).toBe(true);
    expect(selected.mock.calls[1][0]).toBe(named);
    const next = { ...named, direction: "outbound" as const };
    setApps(appsFor(next));
    expect(row.classList.contains("out")).toBe(true);
    row.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true }));
    expect(selected.mock.calls[2][0]).toBe(next);
    expect(document.activeElement).toBe(row);
    const moved: Conn = {
      ...next, remote: { addr: "192.0.2.7", port: 53, protocol: "udp" }, local_port: 12346,
    };
    setApps(appsFor(moved));
    const replacement = host.querySelector<HTMLTableRowElement>(".conn-row")!;
    expect(replacement).not.toBe(row);
    expect(replacement.querySelector(".addr")?.textContent).toBe("192.0.2.7:53");
    expect(replacement.querySelector(".proto")?.textContent).toBe("udp");
    expect(replacement.querySelector(".local")?.textContent).toBe(":12346");
    replacement.click();
    expect(selected.mock.calls[3][0]).toBe(moved);
    // A copy of an idle connection should not be reformatted just because
    // its sibling changed. After reordering, inspect the new sample by key.
    const idle = { ...moved, local_port: 12347, rate_sent: 47 };
    setApps(appsFor(moved, idle));
    const sibling = host.querySelectorAll<HTMLTableRowElement>(".conn-row")[1];
    const rate = vi.spyOn(format, "rate");
    const fresh = structuredClone(idle);
    setApps(appsFor({ ...moved, rate_recv: 15 }, fresh));
    expect(rate).not.toHaveBeenCalledWith(47);
    expect(replacement.cells[1].textContent).toBe("120 bit/s");
    sibling.click();
    expect(selected.mock.calls.at(-1)?.[0]).toBe(fresh);
    setApps(appsFor(fresh, moved));
    expect(host.querySelector(".conn-row")).toBe(sibling);
    const latest = structuredClone(fresh);
    setApps(appsFor(latest, structuredClone(moved)));
    sibling.click();
    expect(selected.mock.calls.at(-1)?.[0]).toBe(latest);
    setApps(appsFor({ ...latest, rate_sent: 55 }, moved));
    expect(sibling.cells[2].textContent).toBe("440 bit/s");
    setApps(appsFor({ ...latest, host: "resolved.invalid", rate_sent: 55 }, moved));
    expect(sibling.getAttribute("aria-label")).toBe("Inspect connection resolved.invalid:53");
    setApps(appsFor(moved));
    expect(host.querySelectorAll(".conn-row")).toHaveLength(1);
    expect(host.querySelector(".conn-row")).toBe(replacement);
    expect(vi.mocked(invoke).mock.calls.filter(([name]) => name === "process_parents"))
      .toEqual([["process_parents", { pid: 42, path: "/fixture" }]]);
    expect(host.querySelector(".process-details")?.textContent).toContain("Downloaded 500 B");
    expect(vi.mocked(invoke).mock.calls.every(([name]) => ["app_icon", "host_prefs", "list_apps", "process_parents", "process_product", "process_script"].includes(name))).toBe(true);
    vi.spyOn(engine, "annotationsFor").mockReturnValue([
      { key: "geo.country", label: "Country", value: { Text: "Canada" }, severity: "info" },
    ]);
    const details = host.querySelector("details")!;
    details.open = true;
    await vi.waitFor(() => expect(details.textContent).toContain("No data"));
    setApps(appsFor({ ...moved, state: "active" }));
    await vi.waitFor(() => expect(details.textContent).toContain("Canada"));
    expect(details.textContent).toContain("192.0.2.7");
    // the map loads on demand, and compiling it first can outlast the wait below
    await import("../components/NetworkMap");
    details.querySelectorAll<HTMLButtonElement>(".seg button")[1].click();
    await vi.waitFor(() => expect(details.querySelector(".network-map path.busy title")?.textContent).toBe("Canada · 1 active"));
    details.querySelector<HTMLButtonElement>(".map-list button")!.click();
    expect(details.querySelector(".map-list")?.textContent).toContain("192.0.2.7");
    const filter = host.querySelector<HTMLInputElement>('input[aria-label="Filter apps"]')!;
    filter.value = "no matching app";
    filter.dispatchEvent(new Event("input", { bubbles: true }));
    expect(details.querySelector(".map-list")?.textContent).toContain("No active connections");
    expect(details.querySelector(".network-map path.busy")).toBeNull();
    filter.value = "";
    filter.dispatchEvent(new Event("input", { bubbles: true }));
    expect(details.querySelector(".map-back")).toBeNull();
    expect(details.querySelector(".map-caption")?.textContent).toContain("All locations");
    details.querySelector(".network-map path.busy")!.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    expect(details.querySelector(".map-caption")?.textContent).toContain("Canada");
    details.querySelector<HTMLButtonElement>(".map-back")!.click();
    expect(details.querySelector(".map-caption")?.textContent).toContain("All locations");
    details.querySelector<HTMLButtonElement>(".seg button")!.click();
    expect(details.querySelector(".network-map")).toBeNull();
    // A later process can reuse PID 42 after the old row has disappeared.
    setApps([{ ...appsFor(first)[0], processes: [] }]);
    expect(host.querySelector(".proc-row")).toBeNull();
    setApps(appsFor(first));
    expect(host.querySelector(".proc-row button")?.getAttribute("aria-expanded")).toBe("false");
    expect(host.querySelector(".process-details")).toBeNull();
  } finally {
    observer.disconnect();
    dispose();
    host.remove();
    setRateUnits("bytes");
    localStorage.removeItem("settings.rateUnits");
    vi.restoreAllMocks();
  }
});

describe("live process details and map", () => {
  const conn = (addr: string, port = 1000): Conn => ({
    remote: { addr, port: 443, protocol: "tcp" }, local_port: port, host: addr + ".example",
    direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
  });
  const app = (conns: Conn[], online = true): AppSample[] => {
    const stats = { online, rate_sent: 0, rate_recv: 0, total: { sent: 1, recv: 1 } };
    return [{ ...stats, app: "/a.exe", name: null, connections: conns.length, hosts: [],
      processes: [{ ...stats, pid: 42, service: null, conns }] }];
  };
  const countries: Record<string, string> = { "192.0.2.1": "Canada", "192.0.2.2": "France", "192.0.2.3": "Japan" };
  const country = (ip: string) =>
    [{ key: "geo.country", label: "Country", value: { Text: countries[ip] }, severity: "info" as const }];
  const [apps, setApps] = createSignal<AppSample[]>([]);
  let root: HTMLElement;
  let dispose: () => void;

  beforeEach(() => {
    vi.spyOn(engine, "apps").mockImplementation(apps);
    vi.mocked(invoke).mockImplementation(async () => null);
    root = document.createElement("div");
    document.body.append(root);
    dispose = render(Activity, root);
  });
  afterEach(() => {
    dispose();
    root.remove();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const openProcess = async (text: string) => {
    root.querySelector<HTMLElement>(".app-row")!.click();
    root.querySelector<HTMLElement>(".proc-row")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain(text));
  };
  const openMap = async () => {
    root.querySelector("details")!.open = true;
    await vi.waitFor(() => expect(root.querySelector(".activity-ranks .seg")).toBeTruthy());
    root.querySelectorAll<HTMLButtonElement>(".activity-ranks .seg button")[1].click();
    await vi.waitFor(() => expect(root.querySelector(".map-list button")).toBeTruthy());
  };
  const row = (name: string) =>
    [...root.querySelectorAll<HTMLButtonElement>(".map-list button")].find((b) => b.textContent!.startsWith(name))!;

  it("keeps the parents and signature result while a process is idle", async () => {
    vi.mocked(invoke).mockImplementation(async (name) => name === "process_parents" ? [{ pid: 12, path: "/p.exe" }]
      : name === "process_signature" ? { status: "Verified", publisher: "Example Ltd" } : null);
    setApps(app([conn("192.0.2.1")]));
    await openProcess("Parent · /p.exe");
    root.querySelector<HTMLButtonElement>(".process-details button")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("Example Ltd"));
    for (const next of [app([], false), app([conn("192.0.2.1")])]) {
      setApps(next);
      expect(root.querySelector(".process-details")!.textContent).toContain("Example Ltd");
      expect(root.querySelector(".process-details")!.textContent).toContain("Parent · /p.exe");
    }
  });

  it("drops the old parent when the PID was reused behind a hidden window or between ticks", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    let parent: string | null = "/old.exe";
    let script = "first.js in a";
    let calls = 0;
    vi.mocked(invoke).mockImplementation(async (name) =>
      name === "process_script" ? parent && script : name === "process_parents" ? (calls++, parent && [{ pid: 12, path: parent }]) : null);
    setApps(app([conn("192.0.2.1")]));
    await openProcess("Parent · /old.exe");

    parent = "/second.exe";
    script = "second.js in b";
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
    vi.advanceTimersByTime(60_000);
    expect(calls).toBe(1);
    hidden.mockReturnValue(false);
    document.dispatchEvent(new Event("visibilitychange"));
    await vi.waitFor(() => expect(root.textContent).toContain("Parent · /second.exe"));
    expect(root.textContent).not.toContain("/old.exe");
    await vi.waitFor(() => expect(root.textContent).toContain("second.js in b"));
    expect(root.textContent).not.toContain("first.js");

    parent = "/third.exe";
    vi.advanceTimersByTime(10_000);
    await vi.waitFor(() => expect(root.textContent).toContain("Parent · /third.exe"));

    // the process exited but its row lingers: what it showed is still true
    parent = null;
    vi.advanceTimersByTime(10_000);
    await new Promise((resolve) => setTimeout(resolve));
    expect(calls).toBe(4);
    expect(root.textContent).toContain("Parent · /third.exe");
    expect(root.textContent).toContain("second.js in b");

    root.querySelector<HTMLElement>(".proc-row")!.click();
    const before = calls;
    vi.advanceTimersByTime(60_000);
    document.dispatchEvent(new Event("visibilitychange"));
    expect(calls).toBe(before);
  });

  it("keeps keyboard focus through re-ranking, selecting and going back", async () => {
    vi.spyOn(engine, "annotationsFor").mockImplementation(country);
    const [a, f, j] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
    const order = [
      [conn(a, 1), conn(a, 2), conn(f, 3), conn(j, 4)],
      [conn(a, 1), conn(f, 3), conn(j, 4), conn(j, 5), conn(j, 6)],
      [conn(a, 1), conn(f, 3), conn(f, 7), conn(f, 8), conn(j, 4), conn(j, 5)],
    ];
    setApps(app(order[0]));
    await openMap();
    for (const name of ["Canada", "France", "Japan"]) {
      const button = row(name);
      button.focus();
      for (const conns of [...order, order[0]]) {
        setApps(app(conns));
        expect(document.activeElement, name).toBe(button);
      }
    }
    row("France").focus();
    row("France").click();
    expect(document.activeElement).toBe(root.querySelector(".map-back"));
    root.querySelector<HTMLButtonElement>(".map-back")!.click();
    expect(document.activeElement).toBe(row("France"));
    // the focused country's connections all closed
    setApps(app([conn(a)]));
    expect(document.activeElement).toBe(root.querySelector(".map-list"));

    root.querySelector<HTMLElement>(".proc-row button, .app-row button")!.focus();
    const elsewhere = document.activeElement;
    setApps(app(order[1]));
    expect(document.activeElement).toBe(elsewhere);
  });

  it("reuses a country's rows when nothing changed and updates their counts", async () => {
    vi.spyOn(engine, "annotationsFor").mockImplementation(country);
    const conns = [conn("192.0.2.1", 1), { ...conn("192.0.2.1", 2), host: "other.example" }];
    setApps(app(conns));
    await openMap();
    row("Canada").click();
    const rows = () => [...root.querySelectorAll(".map-list > div")];
    const before = rows();
    expect(before).toHaveLength(2);
    setApps(app(structuredClone(conns)));
    expect(rows()).toEqual(before);
    rows().forEach((r, i) => expect(r).toBe(before[i]));
    setApps(app([...conns, { ...conn("192.0.2.1", 3), host: "other.example" }]));
    expect(rows()[0]).toBe(before[1]);
    expect(rows()[0].querySelector("strong")!.textContent).toBe("2");
  });

  it("lists local connections apart from the countries", async () => {
    const scopes: Record<string, string> = {
      "127.0.0.1": "Loopback", "192.168.1.9": "Private network", "224.0.0.251": "Multicast", "198.51.100.7": "Public internet",
    };
    vi.spyOn(engine, "annotationsFor").mockImplementation((ip) => scopes[ip]
      ? [{ key: "net.scope", label: "Network", value: { Text: scopes[ip] }, severity: "info" as const }]
      : country(ip));
    setApps(app([
      conn("127.0.0.1", 1), conn("127.0.0.1", 2), conn("127.0.0.1", 3),
      conn("192.168.1.9", 4), conn("224.0.0.251", 5), conn("198.51.100.7", 6), conn("192.0.2.1", 7),
    ]));
    await openMap();
    const listed = [...root.querySelectorAll(".map-list > *")].map((el) =>
      [(el.querySelector("span") ?? el).firstChild!.textContent, el.querySelector("strong")?.textContent]);
    expect(listed).toEqual([
      ["Canada", "1"], ["Not on the map", undefined], ["This PC", "3"], ["Local network", "2"], ["Unknown location", "1"],
    ]);
    expect(root.querySelector(".map-caption")!.textContent).toBe("All locations · 7 active · 5 local");
    row("This PC").click();
    expect(root.querySelector(".map-caption")!.textContent).toBe("This PC · 3 active");
  });

  it("asks for a country again after a failed or skipped lookup", async () => {
    let calls = 0;
    vi.mocked(invoke).mockImplementation(async (name) => {
      if (name !== "get_enrichment") return null;
      if (++calls === 1) throw new Error("timeout");
      if (calls === 2) return [];
      return [{ target: { Endpoint: "192.0.2.1" }, annotations: country("192.0.2.1") }];
    });
    setApps(app([conn("192.0.2.1")]));
    await openMap();
    expect(row("Unknown location")).toBeTruthy();
    setApps(app([conn("192.0.2.1")]));
    await vi.waitFor(() => expect(calls).toBe(2));
    await new Promise((resolve) => setTimeout(resolve));
    setApps(app([conn("192.0.2.1")]));
    await vi.waitFor(() => expect(row("Canada")).toBeTruthy());
    setApps(app([conn("192.0.2.1")]));
    expect(calls).toBe(3);
  });

  it("asks again for an address that returns after its country was dropped", async () => {
    const answer = async (_: string, args?: unknown) =>
      (args as { ips?: string[] } | undefined)?.ips?.map((ip) => ({ target: { Endpoint: ip }, annotations: country(ip) })) ?? null;
    vi.mocked(invoke).mockImplementation(answer);
    setApps(app([conn("192.0.2.2")]));
    await openMap();
    await vi.waitFor(() => expect(row("France")).toBeTruthy());
    setApps(app([]));
    await fetchEnrichment(Array.from({ length: 5000 }, (_, i) => "2001:db8::" + i.toString(16)));
    expect(engine.annotationsFor("192.0.2.2")).toBeUndefined();
    setApps(app([conn("192.0.2.2")]));
    await vi.waitFor(() => expect(row("France")).toBeTruthy());
  });
});
