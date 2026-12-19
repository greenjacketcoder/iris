import { describe, expect, it } from "vitest";
import {
  alertText,
  blockedSummary,
  dayRange,
  inRange,
  matchesText,
  decisionAlreadySettled,
  needsDecision,
  needsNativeNotification,
  visibleInfoCards,
  promptHost,
  visibleDecisionPrompts,
  type Alert,
} from "./alerts";

const pending = {
  id: 7,
  at_ms: 1,
  acknowledged: false,
  kind: {
    kind: "new_app",
    app: "/usr/bin/browser",
    remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" },
    direction: "outbound",
  },
} satisfies Alert;

describe("needsDecision", () => {
  it("recognizes a decision settled by another prompt", () => {
    expect(decisionAlreadySettled("decision-not-pending")).toBe(true);
    expect(decisionAlreadySettled("connection decision is no longer pending")).toBe(false);
    expect(decisionAlreadySettled("the engine is offline")).toBe(false);
  });

  it("keeps live connection requests actionable until they are decided", () => {
    expect(needsDecision(pending)).toBe(true);
    expect(needsDecision({ ...pending, acknowledged: true })).toBe(false);
    expect(
      needsDecision({
        ...pending,
        kind: { ...pending.kind, remote: null },
      }),
    ).toBe(false);
  });

  it("asks only in Ask mode, and treats an unknown mode as Ask", () => {
    expect(needsDecision(pending, "ask")).toBe(true);
    expect(needsDecision(pending, undefined)).toBe(true);
    expect(needsDecision(pending, "notify")).toBe(false);
    expect(needsDecision(pending, "lockdown")).toBe(false);
  });

  it("shows suspicious cards ahead of new-app cards, in arrival order", () => {
    const card = (id: number, rank: "new_app" | "normal" | "urgent") => ({ id, title: "", body: "", rank });
    const info = [card(1, "urgent"), card(2, "new_app"), card(3, "normal"), card(4, "new_app"), card(5, "urgent")];
    expect(visibleInfoCards(info, 2).map((c) => c.id)).toEqual([1, 5]);
    expect(visibleInfoCards(info, 4).map((c) => c.id)).toEqual([1, 3, 4, 5]);
    expect(visibleInfoCards(info, 0)).toEqual([]);
  });

  it("uses the actionable prompt without also raising a generic notification", () => {
    expect(needsNativeNotification(pending)).toBe(false);
    expect(needsNativeNotification({ ...pending, acknowledged: true })).toBe(true);
    expect(
      needsNativeNotification({
        ...pending,
        kind: {
          kind: "blocked",
          app: pending.kind.app,
          remote: { addr: "203.0.113.7", port: 443 },
        },
      }),
    ).toBe(true);
  });

  it("keeps two prompts visible and pulls the queue down after dismissal", () => {
    const queued = [4, 3, 2, 1].map((id) => ({ ...pending, id }));
    expect(visibleDecisionPrompts(queued, new Set(), 2).map((alert) => alert.id)).toEqual([3, 4]);
    expect(visibleDecisionPrompts(queued, new Set([4]), 2).map((alert) => alert.id)).toEqual([2, 3]);
  });

  it("summarizes a blocked row with its remote and how often it was tried", () => {
    const row = {
      app: "c:\apps\game.exe",
      remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" as const },
      direction: "outbound" as const,
      first_ms: 1,
      last_ms: 2,
      count: 40,
    };
    expect(blockedSummary(row)).toBe("was blocked from reaching 203.0.113.7:443, 40 times.");
    expect(blockedSummary({ ...row, count: 1, direction: "inbound" })).toBe(
      "was blocked from accepting 203.0.113.7:443.",
    );
    expect(blockedSummary({ ...row, count: 1, remote: { ...row.remote, addr: "2001:db8::1" } })).toBe(
      "was blocked from reaching [2001:db8::1]:443.",
    );
  });
});

describe("promptHost", () => {
  it("offers the prompt's own address as the host to limit an answer to", () => {
    expect(promptHost(pending)).toBe("203.0.113.7");
  });

  it("offers no host when the prompt has no usable address", () => {
    expect(promptHost({ ...pending, kind: { ...pending.kind, remote: null } })).toBeUndefined();
    const anywhere = { ...pending.kind.remote, addr: "::" };
    expect(promptHost({ ...pending, kind: { ...pending.kind, remote: anywhere } })).toBeUndefined();
  });
});

describe("search and date range", () => {
  it("matches every word, ignoring case, against the app, host and message", () => {
    const watch: Alert = {
      ...pending,
      kind: { kind: "watch", reason: "new_host", app: "C:\\Apps\\Chrome.exe", message: "reached cdn.example.net" },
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
    expect(dayRange("", "")).toEqual([null, null]);
    expect(dayRange("garbage", "2026-13-40")).toEqual([null, null]);
    expect(inRange(5, null, null)).toBe(true);
  });
});
