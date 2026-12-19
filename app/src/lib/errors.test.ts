import { expect, it, vi } from "vitest";
import { isOffline, logUnlessOffline, shownUnlessOffline } from "./errors";

it("tells an offline engine apart from a real failure", () => {
  const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
  expect(isOffline("engine offline")).toBe(true);
  expect(isOffline("engine timed out")).toBe(false);
  logUnlessOffline("list_rules", "engine offline");
  expect(log).not.toHaveBeenCalled();
  logUnlessOffline("list_rules", "database is locked");
  expect(log).toHaveBeenCalledWith("list_rules failed:", "database is locked");
  expect(shownUnlessOffline("engine offline")).toBe("");
  expect(shownUnlessOffline("database is locked")).toBe("database is locked");
  log.mockRestore();
});
