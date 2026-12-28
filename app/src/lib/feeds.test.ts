import { describe, expect, it } from "vitest";
import { batchEntries, describeLookup, feedAlertTarget, isAddress, isStale, LOOKUP_BATCH_MAX, lookupRows, type Feed } from "./feeds";
import type { Alert, Flagged, WatchReason } from "./alerts";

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

it("allows a refreshed list three days and an imported one a week", () => {
  expect(isStale(feed({}), true, 3 * DAY)).toBe(false);
  expect(isStale(feed({}), true, 3 * DAY + 1)).toBe(true);
  expect(isStale(feed({}), false, 6 * DAY)).toBe(false);
  expect(isStale(feed({}), false, 7 * DAY + 1)).toBe(true);
  expect(isStale(feed({ url: null }), true, 5 * DAY)).toBe(false);
  expect(isStale(feed({ enabled: false }), true, 30 * DAY)).toBe(false);
});

it("names the lists, marks switched-off ones, and the exception", () => {
  const feeds = [feed({}), feed({ id: "feodo", name: "abuse.ch Feodo Tracker", enabled: false })];
  expect(describeLookup("1.2.3.4", { feeds: ["cins", "feodo"], exception: "1.2.3.0/24" }, feeds)).toBe(
    "1.2.3.4 is on CINS Score bad guys, abuse.ch Feodo Tracker (switched off). The exception 1.2.3.0/24 lets it through.",
  );
});

it("reads the flagged address or host from the alert's detail", () => {
  const watch = (reason: WatchReason, detail: Partial<Flagged>): Alert => ({
    id: 2,
    at_ms: 1,
    acknowledged: false,
    triage: "new",
    kind: {
      kind: "watch",
      reason,
      app: "c:\\apps\\bot.exe",
      message: "wording the button must not depend on",
      detail: { addr: null, remote_port: null, local_port: null, host: null, isolated_until: null, not_isolated: null, ...detail },
    },
  });
  expect(feedAlertTarget(watch("threat_feed", { addr: "2001:db8::1", remote_port: 443 }))).toBe("2001:db8::1");
  expect(feedAlertTarget(watch("threat_feed_domain", { host: "cdn.evil.example.com" }))).toBe("cdn.evil.example.com");
  expect(feedAlertTarget(watch("beaconing", { addr: "198.51.100.7" }))).toBeNull();
  expect(["2001:db8::1", "198.51.100.0/24", "cdn.evil.example.com"].map(isAddress)).toEqual([true, true, false]);
});

describe("bulk lookup", () => {
  it("skips blank lines and comments and refuses more than the engine takes", () => {
    expect(batchEntries("  198.51.100.7 \r\n\n# notes\nhttps://evil.example.com/x\n")).toEqual(["198.51.100.7", "https://evil.example.com/x"]);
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
