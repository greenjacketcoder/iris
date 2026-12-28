import { afterEach, describe, expect, it, vi } from "vitest";
import { invoke } from "./host";
import {
  ackAll,
  alertRow,
  alerts,
  alertText,
  dayRange,
  isDateOrEmpty,
  inRange,
  matchesText,
  needsDecision,
  refreshAlerts,
  visibleInfoCards,
  promptHost,
  visibleDecisionPrompts,
  type Alert,
} from "./alerts";

vi.mock("./host", () => ({ invoke: vi.fn(), listen: vi.fn() }));
let mode: string | undefined;
vi.mock("./engine", () => ({ engine: { tick: () => (mode ? { mode } : null) } }));
afterEach(() => {
  mode = undefined;
});

const pending = {
  id: 7,
  at_ms: 1,
  acknowledged: false,
  triage: "new",
  kind: {
    kind: "new_app",
    app: "/usr/bin/browser",
    remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" },
    direction: "outbound",
  },
} satisfies Alert;

describe("needsDecision", () => {
  it("asks only in Ask mode, and treats an unknown mode as Ask", () => {
    expect(needsDecision(pending, "ask")).toBe(true);
    expect(needsDecision(pending, undefined)).toBe(true);
    expect(needsDecision(pending, "notify")).toBe(false);
    expect(needsDecision(pending, "lockdown")).toBe(false);
    expect(needsDecision({ ...pending, acknowledged: true })).toBe(false);
    expect(needsDecision({ ...pending, kind: { ...pending.kind, remote: null } })).toBe(false);
  });

  it("leaves held connection prompts for an answer when everything is marked read", async () => {
    vi.mocked(invoke).mockImplementation(async (name) => (name === "list_alerts" ? [pending] : undefined));
    for (const [current, read] of [["ask", false], [undefined, false], ["notify", true]] as const) {
      mode = current;
      await refreshAlerts();
      await ackAll();
      expect(alerts()[0].acknowledged, current).toBe(read);
    }
    expect(vi.mocked(invoke).mock.calls.filter(([name]) => name === "ack_alert")).toEqual([["ack_alert", { id: 7 }]]);
  });

  it("shows suspicious cards ahead of new-app cards, in arrival order", () => {
    const card = (id: number, rank: "new_app" | "normal" | "urgent") => ({ id, title: "", body: "", rank });
    const info = [card(1, "urgent"), card(2, "new_app"), card(3, "normal"), card(4, "new_app"), card(5, "urgent")];
    expect(visibleInfoCards(info, 2).map((c) => c.id)).toEqual([1, 5]);
    expect(visibleInfoCards(info, 4).map((c) => c.id)).toEqual([1, 3, 4, 5]);
    expect(visibleInfoCards(info, 0)).toEqual([]);
  });

  it("keeps two prompts visible and pulls the queue down after dismissal", () => {
    const queued = [4, 3, 2, 1].map((id) => ({ ...pending, id }));
    expect(visibleDecisionPrompts(queued, new Set(), 2).map((alert) => alert.id)).toEqual([3, 4]);
    expect(visibleDecisionPrompts(queued, new Set([4]), 2).map((alert) => alert.id)).toEqual([2, 3]);
  });
});

it("offers no host when the prompt has no usable address", () => {
  expect(promptHost(pending)).toBe("203.0.113.7");
  expect(promptHost({ ...pending, kind: { ...pending.kind, remote: null } })).toBeUndefined();
  const anywhere = { ...pending.kind.remote, addr: "::" };
  expect(promptHost({ ...pending, kind: { ...pending.kind, remote: anywhere } })).toBeUndefined();
});

describe("search and date range", () => {
  it("matches every word, ignoring case, against the app, host and message", () => {
    const watch: Alert = {
      ...pending,
      kind: { kind: "watch", reason: "new_host", app: "C:\\Apps\\Chrome.exe", message: "reached cdn.example.net", detail: null },
    };
    expect(matchesText(alertText(watch), "chrome CDN")).toBe(true);
    expect(matchesText(alertText(watch), "chrome other")).toBe(false);
    expect(matchesText(alertText(pending), "203.0.113.7")).toBe(true);
    expect(matchesText("anything", "   ")).toBe(true);
  });

  it("covers whole local days, open at either end, and rejects bad dates", () => {
    const [from, to] = dayRange("2026-03-01", "2026-03-02");
    expect(from).toBe(new Date(2026, 2, 1).getTime());
    expect(to).toBe(new Date(2026, 2, 3).getTime());
    expect(inRange(from!, from, to)).toBe(true);
    expect(inRange(to! - 1, from, to)).toBe(true);
    expect(inRange(to!, from, to)).toBe(false);
    expect(inRange(5, null, null)).toBe(true);
    expect(dayRange("", "")).toEqual([null, null]);
    expect(dayRange("garbage", "2026-13-40")).toEqual([null, null]);
    expect(["", "2026-03-01", "2026-3-1", "2026-13-40"].map(isDateOrEmpty)).toEqual([true, true, false, false]);
  });
});

it("does not repeat the app the heading names", () => {
  const watch = (message: string, reason: "new_host" | "threat_feed") =>
    alertRow({ ...pending, kind: { kind: "watch", reason, app: "C:\\Apps\\Sync.exe", message, detail: null } });
  expect(watch("sync.exe reached example.com for the first time", "new_host")).toMatchObject({
    app: "C:\\Apps\\Sync.exe",
    text: "Reached example.com for the first time.",
  });
  // a name inside the sentence stays
  const blocked = "Blocked sync.exe from reaching 203.0.113.7, an address on a threat feed";
  expect(watch(blocked, "threat_feed").text).toBe(`${blocked}.`);
});
