import { beforeEach, describe, expect, it, vi } from "vitest";

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock("./host", () => ({ invoke }));

import { withNetwork } from "./profiles";
import {
  blockHosts,
  blocksHosts,
  coversWholeApp,
  describeConflict,
  describeLifetime,
  isBlocked,
  liftRules,
  refreshRules,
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

it("keeps a narrowed block out of the whole-app decision", async () => {
  const scoped = {
    ...blockedRule.rule,
    scope: { remote: { addr: "203.0.113.0", prefix: 24 }, ports: { start: 443, end: 443 }, protocol: "tcp" as const },
  };
  invoke.mockResolvedValueOnce([{ ...blockedRule, rule: scoped }]);
  await refreshRules();
  expect(coversWholeApp(scoped)).toBe(false);
  expect(isBlocked("/opt/Foo/app")).toBe(false);
});

it("describes the remaining lifetime", () => {
  const left = (minutes: number) =>
    describeLifetime({ ...blockedRule.rule, lifetime: { kind: "until", at_ms: minutes * 60_000 } }, 0);
  expect([left(90), left(180)]).toEqual(["90 min left", "3 h left"]);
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
    expect(invoke.mock.calls.filter(([command]) => command === "rule_add")).toEqual([
      ["rule_add", { path: "/opt/Foo/app", direction: "outbound", action: "block", options: { remote: "2001:db8::7" } }],
    ]);
  });
});

it("names the winning rule and how much of this one it takes", async () => {
  const allow = (over: Partial<StoredRule> = {}): StoredRule => ({
    ...blockedRule,
    id: 2,
    rule: { ...blockedRule.rule, action: "allow", scope: { remote: { addr: "203.0.113.0", prefix: 24 } } },
    ...over,
  });
  invoke.mockReset();
  invoke.mockResolvedValue([blockedRule, allow()]);
  await refreshRules();
  expect(describeConflict(allow())).toBe("");
  expect(describeConflict(allow({ overridden: { by: 1, fully: true } }))).toBe(
    "No effect. A block rule for all traffic decides this traffic.",
  );
  expect(describeConflict({ ...blockedRule, overridden: { by: 2, fully: false } })).toBe(
    "Partly overridden by the allow rule for 203.0.113.0/24.",
  );
  // the winner has been removed since
  expect(describeConflict(allow({ overridden: { by: 9, fully: true } }))).toBe("No effect. A block rule decides this traffic.");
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

it("moves a network to the chosen profile so it never matches two", () => {
  const home = { key: "mac:aa", label: "Ethernet via 192.168.1.1" };
  const next = withNetwork([{ name: "Home", networks: [] }, { name: "Public", networks: [home] }], "Home", home);
  expect(next.map((profile) => profile.networks)).toEqual([[home], []]);
  expect(withNetwork(next, "Home", home)[0].networks).toHaveLength(1);
});
