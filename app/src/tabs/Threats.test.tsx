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
    if (name === "list_feeds") return { feeds: [], auto_refresh: false, exceptions: ["203.0.113.7"] };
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
