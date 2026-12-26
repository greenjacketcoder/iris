import { expect, it } from "vitest";
import { backupName } from "./backup";

it("names a backup after its local date and time, to the second", () => {
  expect(backupName(new Date(2026, 0, 5, 3, 7, 9))).toBe("iris-settings-2026-01-05-030709.json");
  // late evening, when the date elsewhere can already be the next one
  expect(backupName(new Date(2026, 11, 31, 23, 59, 58))).toBe("iris-settings-2026-12-31-235958.json");
});
