import { beforeEach, describe, expect, it, vi } from "vitest";

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock("./host", () => ({ invoke }));

import {
  blockHosts,
  blocksHosts,
  capFor,
  conflictSummary,
  coversWholeApp,
  describeConflict,
  describeLifetime,
  describeScope,
  isBlocked,
  liftRules,
  refreshCaps,
  refreshRules,
  setRuleNote,
  unblockApp,
  type StoredRule,
} from "./rules";

const blockedRule = {
  id: 1,
  rule: {
    app: "/opt/Foo/app",
    direction: "outbound" as const,
    action: "block" as const,
    label: null,
  },
  filter_ids: [1],
  enabled: true,
};

describe("scoped rules", () => {
  const scoped = {
    ...blockedRule.rule,
    scope: { remote: { addr: "203.0.113.0", prefix: 24 }, ports: { start: 443, end: 443 }, protocol: "tcp" as const },
  };

  it("keeps a narrowed block out of the whole-app decision", async () => {
    invoke.mockResolvedValueOnce([{ ...blockedRule, rule: scoped }]);
    await refreshRules();
    expect(coversWholeApp(scoped)).toBe(false);
    expect(isBlocked("/opt/Foo/app")).toBe(false);
  });

  it("describes scope and remaining lifetime", () => {
    expect(describeScope(scoped)).toBe("203.0.113.0/24 · port 443 · TCP");
    expect(describeScope({ ...scoped, scope: { remote: { addr: "1.2.3.4", prefix: 32 } } })).toBe("1.2.3.4");
    expect(describeScope(blockedRule.rule)).toBe("all traffic");
    expect(describeLifetime({ ...scoped, lifetime: { kind: "until", at_ms: 90 * 60_000 } }, 0)).toBe("90 min left");
    expect(describeLifetime({ ...scoped, lifetime: { kind: "until_restart" } })).toBe("until restart");
  });
});

describe("host blocks", () => {
  const hostRule = (addr: string, prefix: number) => ({
    ...blockedRule,
    rule: { ...blockedRule.rule, scope: { remote: { addr, prefix } } },
  });

  beforeEach(async () => {
    invoke.mockReset();
    invoke.mockResolvedValue([hostRule("203.0.113.7", 32), hostRule("198.51.100.0", 24)]);
    await refreshRules();
  });

  it("counts a host as blocked only by a rule for that one address", () => {
    expect(blocksHosts("/opt/Foo/app", ["203.0.113.7"])).toBe(true);
    expect(blocksHosts("/opt/Foo/app", ["203.0.113.7", "198.51.100.0"])).toBe(false);
    expect(blocksHosts("/opt/Foo/app", [])).toBe(false);
    expect(blocksHosts("/opt/Foo/other", ["203.0.113.7"])).toBe(false);
  });

  it("adds a block rule for each address not blocked yet", async () => {
    invoke.mockClear();
    await blockHosts("/opt/Foo/app", ["203.0.113.7", "2001:db8::7"]);
    expect(invoke).toHaveBeenCalledWith("rule_add", {
      path: "/opt/Foo/app",
      direction: "outbound",
      action: "block",
      options: { remote: "2001:db8::7" },
    });
    expect(invoke.mock.calls.filter(([command]) => command === "rule_add")).toHaveLength(1);
  });
});

describe("conflicts and notes", () => {
  const scoped = (id: number, action: "allow" | "block", over: Partial<StoredRule> = {}): StoredRule => ({
    ...blockedRule,
    id,
    rule: { ...blockedRule.rule, action, scope: { remote: { addr: "203.0.113.0", prefix: 24 } } },
    ...over,
  });
  const list = async (...stored: StoredRule[]) => {
    invoke.mockReset();
    invoke.mockResolvedValue(stored);
    await refreshRules();
  };

  it("names the winning rule and how much of this one it takes", async () => {
    await list(blockedRule, scoped(2, "allow"));
    expect(describeConflict(scoped(3, "allow"))).toBe("");
    expect(describeConflict(scoped(3, "allow", { overridden: { by: 1, fully: true } }))).toBe(
      "No effect. A block rule for all traffic decides this traffic.",
    );
    expect(describeConflict({ ...blockedRule, overridden: { by: 2, fully: true } })).toBe(
      "No effect. An allow rule for 203.0.113.0/24 decides this traffic.",
    );
    expect(describeConflict({ ...blockedRule, overridden: { by: 2, fully: false } })).toBe(
      "Partly overridden by the allow rule for 203.0.113.0/24.",
    );
  });

  it("leaves the scope out once the winning rule has gone", async () => {
    await list(blockedRule);
    expect(describeConflict(scoped(3, "allow", { overridden: { by: 9, fully: true } }))).toBe(
      "No effect. A block rule decides this traffic.",
    );
    expect(describeConflict(scoped(3, "block", { overridden: { by: 9, fully: false } }))).toBe(
      "Partly overridden by the allow rule.",
    );
  });

  it("counts rules with no effect ahead of partly overridden ones", () => {
    const fully = scoped(1, "allow", { overridden: { by: 9, fully: true } });
    const partly = scoped(2, "allow", { overridden: { by: 9, fully: false } });
    expect(conflictSummary([blockedRule])).toBe("");
    expect(conflictSummary([partly])).toBe("1 rule is partly overridden");
    expect(conflictSummary([partly, partly])).toBe("2 rules are partly overridden");
    expect(conflictSummary([partly, fully])).toBe("1 rule has no effect");
    expect(conflictSummary([fully, fully, fully])).toBe("3 rules have no effect");
  });

  it("saves a note and reads the rules again", async () => {
    await list();
    invoke.mockClear();
    await setRuleNote(4, "printer only");
    expect(invoke.mock.calls).toEqual([["rule_set_note", { id: 4, note: "printer only" }], ["list_rules"]]);
  });
});

describe("lifting rules", () => {
  const rule = (id: number, over: Partial<StoredRule["rule"]> = {}, enabled = true): StoredRule => ({
    ...blockedRule,
    id,
    enabled,
    rule: { ...blockedRule.rule, ...over },
  });
  const changes = () => invoke.mock.calls.filter(([command]) => command !== "list_rules");

  it("pauses a rule with a note and removes the rest, a paused one included", async () => {
    invoke.mockReset();
    invoke.mockResolvedValue([]);
    await liftRules([
      rule(1, { label: "off on school nights" }),
      rule(2),
      rule(3, { label: "off on school nights" }, false),
      rule(4, { label: "Isolated by Iris", lifetime: { kind: "until", at_ms: 1 } }),
    ]);
    expect(changes()).toEqual([
      ["rule_set_enabled", { id: 1, enabled: false }],
      ["rule_remove", { id: 2 }],
      ["rule_remove", { id: 3 }],
      ["rule_remove", { id: 4 }],
    ]);
    expect(invoke).toHaveBeenLastCalledWith("list_rules");
  });

  it("unblocks an app without touching a block that is already paused", async () => {
    invoke.mockReset();
    invoke.mockResolvedValue([rule(1), rule(2, { direction: "inbound", label: "kept" }, false), rule(3, { action: "allow" })]);
    await refreshRules();
    await unblockApp("/opt/Foo/app");
    expect(changes()).toEqual([["rule_remove", { id: 1 }]]);
  });
});

describe("rate cap index", () => {
  it("resolves caps in constant time ignoring path casing", async () => {
    invoke.mockResolvedValueOnce([
      { app: "C:\\Program Files\\App\\app.exe", up_bytes_per_sec: 1024, down_bytes_per_sec: 2048 },
    ]);
    await refreshCaps();
    expect(capFor("c:\\program files\\app\\app.exe")?.down_bytes_per_sec).toBe(2048);
    expect(capFor("c:\\program files\\other\\other.exe")).toBeUndefined();
  });
});
