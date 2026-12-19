// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { Settings } from "./Settings";
import { Threats } from "./Threats";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn() }));

const sections = (host: HTMLElement) => Array.from(host.querySelectorAll(".set-section"), (el) => el.textContent);

it("renders the threat sections in order: lookup first, export last", async () => {
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_feeds") return { feeds: [], auto_refresh: false, exceptions: ["203.0.113.7"], blocked: [] };
    if (name === "heuristics") return { bad_port: true, beaconing: true, dns_long_label: true, dns_random: true, dns_flood: false };
    return null;
  });
  const host = document.createElement("div");
  const dispose = render(Threats, host);
  try {
    await vi.waitFor(() => expect(host.textContent).toContain("203.0.113.7"));
    expect(host.querySelector("h2")?.textContent).toBe("Threats");
    expect(sections(host)).toEqual(["Look up", "Threat feeds", "Exceptions", "Suspicious behaviour", "Export"]);
    expect(host.querySelector('[aria-label="Refresh the lists daily"]')).not.toBeNull();
    expect(host.querySelector('[aria-label="DNS floods"]')?.getAttribute("aria-checked")).toBe("false");
  } finally {
    dispose();
  }
});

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
  const hashes = { ...custom, id: "malwarebazaar", name: "abuse.ch MalwareBazaar file hashes", kind: "hash", url: null, custom: false };
  vi.mocked(invoke).mockReset();
  vi.mocked(invoke).mockImplementation(async (name) => {
    if (name === "list_feeds") return { feeds: [custom, hashes], auto_refresh: false, exceptions: [], blocked: [] };
    if (name === "feed_lookup_many") return [{ Ok: { feeds: ["custom-1"], exception: null } }, { Err: "bad is not an IP address" }];
    return null;
  });
  // solid delegates input and click events to the document
  const host = document.body.appendChild(document.createElement("div"));
  const dispose = render(Threats, host);
  const type = (selector: string, value: string) => {
    const field = host.querySelector<HTMLInputElement | HTMLTextAreaElement>(selector)!;
    field.value = value;
    field.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const click = (label: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === label)!.click();
  try {
    await vi.waitFor(() => expect(host.textContent).toContain("lists.example.com/bad.txt"));
    // a hash list blocks nothing, so it has no block switch
    expect(host.querySelector('[aria-label="Block abuse.ch MalwareBazaar file hashes"]')).toBeNull();

    type('[aria-label="Entries to look up, one per line"]', "# pasted\n198.51.100.7\n\nbad\n");
    click("Check all");
    await vi.waitFor(() => expect(host.querySelectorAll(".lookup-results tbody tr")).toHaveLength(2));
    expect(vi.mocked(invoke)).toHaveBeenCalledWith("feed_lookup_many", { queries: ["198.51.100.7", "bad"] });
    const cells = Array.from(host.querySelectorAll(".lookup-results td"), (td) => td.textContent);
    expect(cells).toEqual(["198.51.100.7", "listed", "lists.example.com/bad.txt", "bad", "invalid", "bad is not an IP address"]);

    click("Domains");
    type('[aria-label="List address"]', "https://lists.example.com/hosts.txt");
    click("Add");
    await vi.waitFor(() =>
      expect(vi.mocked(invoke)).toHaveBeenCalledWith("feed_add_custom", { url: "https://lists.example.com/hosts.txt", kind: "domain" }),
    );
    await vi.waitFor(() => expect(host.textContent).toContain("Added https://lists.example.com/hosts.txt"));
    host.querySelector<HTMLButtonElement>('[aria-label="Remove lists.example.com/bad.txt"]')!.click();
    await vi.waitFor(() => expect(vi.mocked(invoke)).toHaveBeenCalledWith("feed_remove_custom", { id: "custom-1" }));
  } finally {
    dispose();
    host.remove();
  }
});

it("lists addresses blocked for every app and unblocks one", async () => {
  vi.mocked(invoke).mockReset();
  vi.mocked(invoke).mockImplementation(async (name) =>
    name === "list_feeds" ? { feeds: [], auto_refresh: false, exceptions: [], blocked: ["198.51.100.7/32"] } : null,
  );
  const host = document.body.appendChild(document.createElement("div"));
  const dispose = render(Threats, host);
  try {
    await vi.waitFor(() => expect(sections(host)).toContain("Blocked addresses"));
    host.querySelector<HTMLButtonElement>('[aria-label="Unblock 198.51.100.7/32"]')!.click();
    await vi.waitFor(() => expect(vi.mocked(invoke)).toHaveBeenCalledWith("address_block", { blocked: false, entry: "198.51.100.7/32" }));
  } finally {
    dispose();
    host.remove();
  }
});

it("keeps threat protection out of Settings", () => {
  const host = document.createElement("div");
  const dispose = render(Settings, host);
  try {
    const names = sections(host);
    expect(names).toContain("Firewall");
    expect(names).not.toContain("Threat feeds");
    expect(names).not.toContain("Suspicious behaviour");
    expect(host.querySelector('[aria-label="Address or domain to look up"]')).toBeNull();
  } finally {
    dispose();
  }
});
