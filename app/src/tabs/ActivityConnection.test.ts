// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { engine, type AppSample, type Conn } from "../lib/engine";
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
    expect(vi.mocked(invoke).mock.calls.every(([name]) => ["app_icon", "host_prefs", "process_parents"].includes(name))).toBe(true);
    vi.spyOn(engine, "annotationsFor").mockReturnValue([
      { key: "geo.country", label: "Country", value: { Text: "Canada" }, severity: "info" },
    ]);
    const details = host.querySelector("details")!;
    details.open = true;
    await vi.waitFor(() => expect(details.textContent).toContain("No data"));
    setApps(appsFor({ ...moved, state: "active" }));
    await vi.waitFor(() => expect(details.textContent).toContain("Canada"));
    expect(details.textContent).toContain("192.0.2.7");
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
