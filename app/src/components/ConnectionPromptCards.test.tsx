// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { invoke, listen } from "../lib/host";
import type { Alert } from "../lib/alerts";
import { ConnectionPrompt } from "./ConnectionPrompt";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock("./AppIcon", () => ({ AppIcon: () => null }));

const decision = (id: number, app: string): Alert => ({
  id,
  at_ms: id,
  acknowledged: false,
  triage: "new",
  kind: { kind: "new_app", app, remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" }, direction: "outbound" },
});

const host = document.createElement("div");
let dispose = () => {};
afterEach(() => {
  dispose();
  host.remove();
  vi.mocked(invoke).mockReset();
  vi.mocked(listen).mockReset();
});

const calls = (name: string) => vi.mocked(invoke).mock.calls.filter(([called]) => called === name);

const mount = (initial: Alert[]) => {
  let decisions = initial;
  const handlers = new Map<string, () => void>();
  window.matchMedia = vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })) as never;
  vi.mocked(listen).mockImplementation(async (name, handler) => {
    handlers.set(name, handler as () => void);
    return () => undefined;
  });
  vi.mocked(invoke).mockImplementation(async (name: string) =>
    name === "prompt_cards" ? { decisions, info: [], error: null } : undefined,
  );
  document.body.append(host);
  dispose = render(ConnectionPrompt, host);
  return {
    push(next: Alert[]) {
      decisions = next;
      handlers.get("connection-prompts-refresh")?.();
    },
  };
};

const card = (name: string) => host.querySelector<HTMLElement>(`[aria-label="New network connection from ${name}"]`);

it("keeps each card bound to its own alert when a new one arrives", async () => {
  const cards = mount([decision(1, "c:\\a.exe"), decision(2, "c:\\b.exe"), decision(3, "c:\\c.exe")]);
  await vi.waitFor(() => expect(card("b.exe")).not.toBeNull());
  const shownB = card("b.exe")!;

  // a newer decision takes a slot and shifts the others along
  cards.push([decision(4, "c:\\d.exe"), decision(1, "c:\\a.exe"), decision(2, "c:\\b.exe"), decision(3, "c:\\c.exe")]);
  await vi.waitFor(() => expect(card("d.exe")).not.toBeNull());

  expect(shownB.isConnected).toBe(true);
  expect(shownB.getAttribute("aria-label")).toContain("b.exe");
  shownB.querySelector<HTMLButtonElement>(".prompt-btn.allow")!.click();
  await vi.waitFor(() => expect(calls("decide_alert")).toHaveLength(1));
  expect(calls("decide_alert")[0][1]).toMatchObject({ id: 2, action: "allow" });
});

it("fits the card window once per change, not once per card", async () => {
  mount([decision(1, "c:\\a.exe"), decision(2, "c:\\b.exe"), decision(3, "c:\\c.exe")]);
  await vi.waitFor(() => expect(calls("resize_connection_prompts")).toHaveLength(1));
  await new Promise((resolve) => setTimeout(resolve, 20));
  expect(calls("resize_connection_prompts")).toHaveLength(1);
  expect(calls("resize_connection_prompts")[0][1]).toMatchObject({ count: 3 });
});
