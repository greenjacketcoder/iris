import { describe, expect, it } from "vitest";
import { ageText, batchEntries, describeLookup, feedAlertTarget, isAddress, isStale, LOOKUP_BATCH_MAX, lookupRows, type Feed } from "./feeds";
import type { Alert } from "./alerts";

const plugin = (source: string, message: string): Alert => ({
  id: 1,
  at_ms: 1,
  acknowledged: false,
  kind: { kind: "plugin", source, message },
});

const DAY = 86_400_000;
const feed = (over: Partial<Feed>): Feed => ({
  id: "cins",
  name: "CINS Score bad guys",
  kind: "ip",
  url: "https://cinsscore.com/list/ci-badguys.txt",
  enabled: true,
  entries: 10,
  updated_ms: 0,
  error: null,
  custom: false,
  ...over,
});

describe("isStale", () => {
  it("allows a refreshed list three days and an imported one a week", () => {
    expect(isStale(feed({}), true, 3 * DAY)).toBe(false);
    expect(isStale(feed({}), true, 3 * DAY + 1)).toBe(true);
    expect(isStale(feed({}), false, 6 * DAY)).toBe(false);
    expect(isStale(feed({}), false, 7 * DAY + 1)).toBe(true);
    expect(isStale(feed({ url: null }), true, 5 * DAY)).toBe(false);
  });

  it("never calls a switched-off or unloaded list stale", () => {
    expect(isStale(feed({ enabled: false }), true, 30 * DAY)).toBe(false);
    expect(isStale(feed({ updated_ms: null }), true, 30 * DAY)).toBe(false);
  });

  it("states the age in days", () => {
    expect(ageText(0, DAY - 1)).toBe("today");
    expect(ageText(0, DAY)).toBe("1 day ago");
    expect(ageText(0, 12 * DAY)).toBe("12 days ago");
  });
});

describe("describeLookup", () => {
  const feeds = [feed({}), feed({ id: "feodo", name: "abuse.ch Feodo Tracker", enabled: false })];
  it("names the lists, marks switched-off ones, and the exception", () => {
    expect(describeLookup("1.2.3.4", { feeds: [], exception: null }, feeds)).toBe("1.2.3.4 is not on any loaded list.");
    expect(describeLookup("1.2.3.4", { feeds: ["cins", "feodo"], exception: null }, feeds)).toBe(
      "1.2.3.4 is on CINS Score bad guys, abuse.ch Feodo Tracker (switched off).",
    );
    expect(describeLookup("1.2.3.4", { feeds: ["cins"], exception: "1.2.3.0/24" }, feeds)).toBe(
      "1.2.3.4 is on CINS Score bad guys. The exception 1.2.3.0/24 lets it through.",
    );
  });
});

describe("feedAlertTarget", () => {
  it("finds the address in both directions of a threat-feed block", () => {
    expect(feedAlertTarget(plugin("Threat feed", "Blocked bot.exe from reaching 198.51.100.7, an address on a threat feed"))).toBe(
      "198.51.100.7",
    );
    expect(feedAlertTarget(plugin("Threat feed", "Blocked 2001:db8::1, an address on a threat feed, from reaching svc.exe"))).toBe(
      "2001:db8::1",
    );
  });

  it("finds the host a domain-feed alert names", () => {
    expect(
      feedAlertTarget(plugin("Threat feed (domain)", "bot.exe looked up cdn.evil.example.com, which is on Botvrij.eu domains (listed as evil.example.com)")),
    ).toBe("cdn.evil.example.com");
    expect(isAddress("cdn.evil.example.com")).toBe(false);
    expect(isAddress("198.51.100.0/24")).toBe(true);
    expect(isAddress("2001:db8::1")).toBe(true);
  });

  it("ignores other plugin alerts and unknown wording", () => {
    expect(feedAlertTarget(plugin("Watchlist", "Blocked bot.exe from reaching 198.51.100.7, an address on a threat feed"))).toBeNull();
    expect(feedAlertTarget(plugin("Threat feed", "something else"))).toBeNull();
    const watch: Alert = {
      id: 2,
      at_ms: 1,
      acknowledged: false,
      kind: { kind: "watch", reason: "threat_feed", app: "c:\\apps\\bot.exe", message: "Blocked bot.exe from reaching 198.51.100.7, an address on a threat feed" },
    };
    expect(feedAlertTarget(watch)).toBe("198.51.100.7");
  });
});

describe("bulk lookup", () => {
  it("skips blank lines and comments and refuses more than the engine takes", () => {
    expect(batchEntries("  198.51.100.7 \r\n\n# notes\nhttps://evil.example.com/x\n")).toEqual(["198.51.100.7", "https://evil.example.com/x"]);
    expect(batchEntries("")).toEqual([]);
    expect(batchEntries(Array(LOOKUP_BATCH_MAX).fill("a.example.com").join("\n"))).toHaveLength(LOOKUP_BATCH_MAX);
    expect(batchEntries(Array(LOOKUP_BATCH_MAX + 1).fill("a.example.com").join("\n"))).toBe("501 entries; at most 500 can be checked at once.");
  });

  it("gives each entry a verdict and names its lists", () => {
    const sha = "a".repeat(64);
    const rows = lookupRows(
      ["198.51.100.7", "203.0.113.7", "nope", sha, "198.51.100.8"],
      [
        { Ok: { feeds: ["cins", "custom-1"], exception: null } },
        { Ok: { feeds: [], exception: null } },
        { Err: "nope is not an IP address, network, domain or file hash" },
        { Err: "no hash list is loaded" },
        { Ok: { feeds: ["cins"], exception: "198.51.100.0/24" } },
      ],
      [feed({})],
    );
    expect(rows.map((row) => row.verdict)).toEqual(["listed", "not listed", "invalid", "not checked", "listed"]);
    expect(rows[0].detail).toBe("CINS Score bad guys, custom-1");
    expect(rows[3].detail).toBe("no hash list is loaded");
    expect(rows[4].detail).toContain("the exception 198.51.100.0/24 lets it through");
  });
});
