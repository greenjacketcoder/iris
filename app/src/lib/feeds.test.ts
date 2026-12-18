import { describe, expect, it } from "vitest";
import { feedAlertTarget, isAddress } from "./feeds";
import type { Alert } from "./alerts";

const plugin = (source: string, message: string): Alert => ({
  id: 1,
  at_ms: 1,
  acknowledged: false,
  kind: { kind: "plugin", source, message },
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
  });
});
