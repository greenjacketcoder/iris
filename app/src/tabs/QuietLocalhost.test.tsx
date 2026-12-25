// @vitest-environment jsdom
import { render } from "solid-js/web";
import { expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { QuietLocalhost } from "./QuietLocalhost";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn(async () => () => {}) }));

const settle = () => new Promise((resolve) => setTimeout(resolve));

it("warns before quieting localhost-only apps, and applies only on confirm", async () => {
  vi.mocked(invoke).mockImplementation(async (name) => (name === "heuristics" ? { beaconing: true, quiet_localhost: false } : undefined));
  const root = document.body.appendChild(document.createElement("div"));
  const dispose = render(() => <QuietLocalhost />, root);
  await settle();
  const toggle = root.querySelector<HTMLButtonElement>('[role="switch"]')!;
  toggle.click();
  expect(root.querySelector('[role="alert"]')?.textContent).toContain("some malware runs a local proxy");
  expect(invoke).not.toHaveBeenCalledWith("set_heuristics", expect.anything());

  root.querySelector<HTMLButtonElement>('[data-variant="danger"]')!.click();
  await settle();
  expect(invoke).toHaveBeenCalledWith("set_heuristics", { heuristics: { beaconing: true, quiet_localhost: true } });
  expect(root.textContent).toContain("On: localhost-only apps are not announced.");
  expect(toggle.getAttribute("aria-checked")).toBe("true");
  dispose();
});

it("keeps the switches a restore changed after they were read", async () => {
  let saved = { beaconing: false, quiet_localhost: true };
  vi.mocked(invoke).mockImplementation(async (name) => (name === "heuristics" ? saved : undefined));
  const root = document.body.appendChild(document.createElement("div"));
  const dispose = render(() => <QuietLocalhost />, root);
  await settle();
  saved = { beaconing: true, quiet_localhost: true };
  root.querySelector<HTMLButtonElement>('[role="switch"]')!.click();
  await settle();
  expect(invoke).toHaveBeenCalledWith("set_heuristics", { heuristics: { beaconing: true, quiet_localhost: false } });
  dispose();
});
