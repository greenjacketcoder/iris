import { describe, expect, it } from "vitest";
import { feedAlertTarget } from "./feeds";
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

  it("ignores other plugin alerts and unknown wording", () => {
    expect(feedAlertTarget(plugin("Watchlist", "Blocked bot.exe from reaching 198.51.100.7, an address on a threat feed"))).toBeNull();
    expect(feedAlertTarget(plugin("Threat feed", "something else"))).toBeNull();
  });
});
