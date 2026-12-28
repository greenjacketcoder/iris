// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { QuietLocalhost } from "./QuietLocalhost";
import { Threats } from "./Threats";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn(async () => () => {}) }));

let host: HTMLElement;
let dispose = () => {};
beforeEach(() => {
  vi.mocked(invoke).mockReset();
  // solid delegates input and click events to the document
  host = document.body.appendChild(document.createElement("div"));
});
afterEach(() => {
  dispose();
  host.remove();
});
const press = (selector: string) => host.querySelector<HTMLButtonElement>(selector)!.click();

it("checks a pasted list in one engine call and adds and removes lists by URL", async () => {
  const custom = {
    id: "custom-1",
    name: "lists.example.com/bad.txt",
    kind: "ip",
    url: "https://lists.example.com/bad.txt",
    enabled: true,
    entries: 0,
    updated_ms: null,
    error: null,
    custom: true,
  };
  const hashes = { ...custom, id: "hashes", name: "File hashes", kind: "hash", url: null, custom: false };
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_feeds") return { feeds: [custom, hashes], auto_refresh: false, exceptions: [], blocked: [] };
    if (name === "feed_lookup_many") return [{ Ok: { feeds: ["custom-1"], exception: null } }, { Err: "bad is not an IP address" }];
    return null;
  });
  dispose = render(Threats, host);
  const type = (selector: string, value: string) => {
    const field = host.querySelector<HTMLInputElement | HTMLTextAreaElement>(selector)!;
    field.value = value;
    field.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const click = (label: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === label)!.click();
  await vi.waitFor(() => expect(host.textContent).toContain("lists.example.com/bad.txt"));
  // a hash list blocks nothing, so it has no switch that says it does
  expect(host.querySelector('[aria-label="Block lists.example.com/bad.txt"]')).not.toBeNull();
  expect(host.querySelector('[aria-label="Block File hashes"]')).toBeNull();

  type('[aria-label="Entries to look up, one per line"]', "# pasted\n198.51.100.7\n\nbad\n");
  click("Check all");
  await vi.waitFor(() => expect(host.querySelectorAll(".lookup-results tbody tr")).toHaveLength(2));
  expect(invoke).toHaveBeenCalledWith("feed_lookup_many", { queries: ["198.51.100.7", "bad"] });
  const cells = Array.from(host.querySelectorAll(".lookup-results td"), (td) => td.textContent);
  expect(cells).toEqual(["198.51.100.7", "listed", "lists.example.com/bad.txt", "bad", "invalid", "bad is not an IP address"]);

  click("Domains");
  type('[aria-label="List address"]', "https://lists.example.com/hosts.txt");
  click("Add");
  await vi.waitFor(() => expect(host.textContent).toContain("Added https://lists.example.com/hosts.txt"));
  expect(invoke).toHaveBeenCalledWith("feed_add_custom", { url: "https://lists.example.com/hosts.txt", kind: "domain" });
  press('[aria-label="Remove lists.example.com/bad.txt"]');
  await vi.waitFor(() => expect(invoke).toHaveBeenCalledWith("feed_remove_custom", { id: "custom-1" }));
});

it("lists addresses blocked for every app and unblocks one", async () => {
  vi.mocked(invoke).mockImplementation(async (name) =>
    name === "list_feeds" ? { feeds: [], auto_refresh: false, exceptions: [], blocked: ["198.51.100.7/32"] } : null,
  );
  dispose = render(Threats, host);
  await vi.waitFor(() => expect(host.querySelector('[aria-label="Unblock 198.51.100.7/32"]')).not.toBeNull());
  press('[aria-label="Unblock 198.51.100.7/32"]');
  await vi.waitFor(() => expect(invoke).toHaveBeenCalledWith("address_block", { blocked: false, entry: "198.51.100.7/32" }));
});

it("quiets localhost-only apps only on confirm, and keeps the switches a restore changed meanwhile", async () => {
  let saved = { beaconing: false, quiet_localhost: false };
  vi.mocked(invoke).mockImplementation(async (name) => (name === "heuristics" ? saved : undefined));
  dispose = render(QuietLocalhost, host);
  const settle = () => new Promise((resolve) => setTimeout(resolve));
  await settle();
  press('[role="switch"]');
  expect(host.querySelector('[role="alert"]')).not.toBeNull();
  expect(invoke).not.toHaveBeenCalledWith("set_heuristics", expect.anything());

  saved = { beaconing: true, quiet_localhost: false };
  press('[data-variant="danger"]');
  await settle();
  expect(invoke).toHaveBeenCalledWith("set_heuristics", { heuristics: { beaconing: true, quiet_localhost: true } });
  expect(host.querySelector('[role="switch"]')!.getAttribute("aria-checked")).toBe("true");
});
