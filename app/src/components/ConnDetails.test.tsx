// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Conn } from "../lib/engine";
import { ConnDetails } from "./ConnDetails";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn(), openUrl: vi.fn() }));

const conn: Conn = {
  remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
  local_port: 12345, host: null, direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
};
const host = document.createElement("div");
let dispose: () => void;

const setClipboard = (value: unknown) => Object.defineProperty(navigator, "clipboard", { configurable: true, value });
const copy = () => Array.from(host.querySelectorAll("button")).find((b) => b.textContent === "Copy address")!;
const status = () => host.querySelector('[role="status"]')?.textContent;

beforeEach(() => {
  document.body.append(host);
  dispose = render(() => <ConnDetails app="Editor" conn={conn} onClose={() => {}} />, host);
});
afterEach(() => {
  dispose();
  host.remove();
  Reflect.deleteProperty(navigator, "clipboard");
});

it("says the address was copied only once it is on the clipboard", async () => {
  const pending = Promise.withResolvers<void>();
  const writeText = vi.fn(() => pending.promise);
  setClipboard({ writeText });
  expect(status()).toBe("");
  copy().click();
  expect(writeText).toHaveBeenCalledWith("192.0.2.1:443");
  expect(status()).toBe("");
  pending.resolve();
  await vi.waitFor(() => expect(status()).toBe("Address copied."));
});

it("says when the address could not be copied, and clears that on a retry", async () => {
  const writeText = vi.fn().mockRejectedValueOnce(new Error("Clipboard denied")).mockResolvedValueOnce(undefined);
  setClipboard({ writeText });
  copy().click();
  await vi.waitFor(() => expect(status()).toBe("Could not copy the address. Select it above to copy it yourself."));
  copy().click();
  expect(status()).toBe("");
  await vi.waitFor(() => expect(status()).toBe("Address copied."));
});

it("says so when there is no clipboard at all", async () => {
  setClipboard(undefined);
  copy().click();
  await vi.waitFor(() => expect(status()).toContain("Could not copy the address"));
});
