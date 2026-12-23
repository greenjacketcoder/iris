import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "./host";
import { csvCell } from "./csv";
import {
  alertsCsv,
  bugReport,
  connectionsCsv,
  connectionSummary,
  exportAlerts,
  exportConnections,
  historyQuery,
  trafficSummary,
  when,
  type HistoryFilter,
  type LoggedConnection,
} from "./history";
import type { Alert } from "./alerts";

vi.mock("./host", () => ({ invoke: vi.fn() }));

const none: HistoryFilter = { text: "", kind: null, from: "", to: "" };

describe("csvCell", () => {
  it("quotes commas, quotes and line breaks", () => {
    expect(csvCell("plain")).toBe("plain");
    expect(csvCell(42)).toBe("42");
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell("two\nlines")).toBe('"two\nlines"');
  });

  it("defuses values a spreadsheet would run as a formula", () => {
    expect(csvCell("=HYPERLINK(\"x\")")).toBe("\"'=HYPERLINK(\"\"x\"\")\"");
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("-2")).toBe("'-2");
    expect(csvCell("@SUM(A1)")).toBe("'@SUM(A1)");
    expect(csvCell("\tx")).toBe("'\tx");
    expect(csvCell("a=b")).toBe("a=b");
  });
});

describe("alertsCsv", () => {
  it("writes one escaped row per alert under a header", () => {
    const alerts: Alert[] = [
      {
        id: 1,
        at_ms: Date.UTC(2026, 0, 2, 3, 4, 5),
        acknowledged: false,
        triage: "new",
        kind: { kind: "new_app", app: "C:\\apps\\a,b.exe", remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" }, direction: "outbound" },
      },
      { id: 2, at_ms: 0, acknowledged: true, triage: "ignored", kind: { kind: "plugin", source: "p", message: "=cmd|' /C calc'!A0" } },
    ];
    expect(alertsCsv(alerts).split("\n")).toEqual([
      "time,type,state,app,remote,message",
      '2026-01-02T03:04:05.000Z,First connection,new,"C:\\apps\\a,b.exe",203.0.113.7:443,"a,b.exe made its first network connection."',
      "1970-01-01T00:00:00.000Z,Plugin,dismissed,,,'=cmd|' /C calc'!A0",
    ]);
  });
});

const connection = (over: Partial<LoggedConnection> = {}): LoggedConnection => ({
  id: 1,
  app: "c:\\apps\\a.exe",
  remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" },
  host: "example.com",
  local_port: null,
  direction: "outbound",
  country: "Canada",
  first_ms: 0,
  last_ms: 60_000,
  count: 1,
  bytes: { sent: 1024, recv: 2048 },
  ...over,
});
const span = `From ${when(0)} to ${when(60_000)}.`;

describe("connection and traffic rows", () => {
  it("say where, how much and when", () => {
    expect(connectionSummary(connection())).toBe(
      `Connected to example.com (203.0.113.7), port 443, TCP, Canada. Sent 1.0 KiB, received 2.0 KiB. ${span}`,
    );
    const inbound = connection({ direction: "inbound", local_port: 3389, host: null, country: null, count: 1200 });
    expect(connectionSummary(inbound)).toContain(`Accepted a connection ${(1200).toLocaleString()} times from 203.0.113.7 on this PC's port 3389, TCP. Sent`);
  });

  it("leave data out when none was counted, and count what is past the limit", () => {
    const none = { sent: 0, recv: 0 };
    expect(connectionSummary(connection({ bytes: none }))).toBe(`Connected to example.com (203.0.113.7), port 443, TCP, Canada. ${span}`);
    const rest = connection({ remote: null, host: null, country: null, count: 40, bytes: none });
    expect(connectionSummary(rest)).toBe(`40 more connections not listed one by one. ${span}`);
  });

  it("sum an app's data with a host", () => {
    const row = { app: "a", host: "example.com", first_ms: 0, last_ms: 0, bytes: { sent: 1024, recv: 0 } };
    expect(trafficSummary(row)).toBe(`Sent 1.0 KiB to example.com and received 0 B since ${when(0)}.`);
  });

  it("export with formula cells defused and unknown data empty", () => {
    const rows = [connection({ host: "=evil.example" }), connection({ remote: null, host: null, country: null, bytes: { sent: 0, recv: 0 } })];
    expect(connectionsCsv(rows).split("\n").slice(1)).toEqual([
      "1970-01-01T00:00:00.000Z,1970-01-01T00:01:00.000Z,c:\\apps\\a.exe,'=evil.example,203.0.113.7,443,,tcp,outbound,Canada,1,1024,2048",
      "1970-01-01T00:00:00.000Z,1970-01-01T00:01:00.000Z,c:\\apps\\a.exe,,,,,,outbound,,1,,",
    ]);
  });
});

describe("history queries", () => {
  beforeEach(() => vi.mocked(invoke).mockReset());

  it("send trimmed text, the kind and whole local days", () => {
    const query = historyQuery({ text: "  chrome ", kind: "dns", from: "2026-03-01", to: "2026-03-01" }, 100);
    expect(query).toEqual({
      text: "chrome",
      kind: "dns",
      from_ms: new Date(2026, 2, 1).getTime(),
      to_ms: new Date(2026, 2, 2).getTime(),
      offset: 100,
      limit: 100,
    });
    expect(historyQuery(none, 0)).toMatchObject({ from_ms: null, to_ms: null, kind: null });
  });

  it("export pages through every matching alert before saving", async () => {
    const alert = (id: number): Alert => ({ id, at_ms: id, acknowledged: true, triage: "resolved", kind: { kind: "plugin", source: "p", message: `m${id}` } });
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === "save_download") return "C:\\Downloads\\iris-alerts.csv";
      // other commands (app display names) are not part of this test
      if (command !== "search_history") return undefined;
      const { offset } = (args as { query: { offset: number } }).query;
      return offset === 0 ? { entries: [{ alert: alert(2) }], more: true } : { entries: [{ alert: alert(1) }], more: false };
    });
    const saved = await exportAlerts({ ...none, text: "m" });
    expect(saved).toEqual({ path: "C:\\Downloads\\iris-alerts.csv", count: 2 });
    expect(invoke).toHaveBeenCalledWith("search_history", { query: expect.objectContaining({ kind: "alert", text: "m", offset: 200, limit: 200 }) });
    const contents = vi.mocked(invoke).mock.calls.find(([command]) => command === "save_download")?.[1] as { contents: string };
    expect(contents.contents.split("\n")).toHaveLength(3);
  });
});

it("a connection export drops the row two pages share and stops at its limit", async () => {
  let pages = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "save_download") return "C:\\Downloads\\iris-connections.csv";
    if (command !== "search_history") return undefined;
    pages += 1;
    return { entries: [{ connection: connection({ id: pages }) }, { connection: connection({ id: pages + 1 }) }], more: true };
  });
  expect(await exportConnections(none)).toEqual({ path: "C:\\Downloads\\iris-connections.csv", count: 101, more: true });
  expect(pages).toBe(100);
});

it("a bug report carries versions, sizes and the already redacted log", () => {
  const report = bugReport({ db_bytes: 4096, rows: [["alerts", 3]], log_tail: "INFO <profile>\\...\\x.exe" }, "0.3.0", undefined);
  expect(report).toBe("Iris 0.3.0, engine offline\nDatabase: 4096 bytes (alerts: 3)\n\nEngine log (last lines):\nINFO <profile>\\...\\x.exe");
});
