// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { Alert } from "../lib/alerts";
import { invoke, listen } from "../lib/host";
import { ConnectionPrompt, stackHeight } from "./ConnectionPrompt";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock("./AppIcon", () => ({ AppIcon: () => null }));

const host = document.createElement("div");
const outside = document.createElement("button");
let refresh: () => Promise<void>;
let dispose = () => {};

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  window.matchMedia = vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })) as never;
  vi.mocked(listen).mockImplementation(async (name, handler) => {
    if (name === "connection-prompts-refresh") refresh = handler as never;
    return () => undefined;
  });
  document.body.append(outside, host);
});
afterEach(() => {
  dispose();
  host.remove();
  outside.remove();
  vi.mocked(invoke).mockReset();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const wait = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const open = async (cards: () => object) => {
  vi.mocked(invoke).mockImplementation(async (name: string) =>
    name === "prompt_cards" ? { decisions: [], info: [], error: null, ...cards() } : undefined,
  );
  dispose = render(ConnectionPrompt, host);
  await wait(0);
};
const openNotice = () =>
  open(() => ({ info: [{ id: 1, rank: "normal", title: "Data plan", body: "A new period started." }] }));
const card = () => host.querySelector<HTMLElement>(".connection-prompt.info");
const dismiss = () => card()!.querySelector<HTMLButtonElement>('[aria-label="dismiss"]')!;
const leaving = () => !card() || card()!.classList.contains("leaving");

it("measures the stacked cards with their gaps", () => {
  expect(
    stackHeight([
      { x: 0, y: 300, width: 420, height: 90 },
      { x: 0, y: 398, width: 420, height: 122 },
    ]),
  ).toBe(220);
});

it("keeps a focused card through a refresh and gives it its full time after", async () => {
  await openNotice();
  await wait(4_000);
  dismiss().focus();
  await refresh();
  await wait(20_000);
  expect(leaving()).toBe(false);
  outside.focus();
  await wait(7_999);
  expect(leaving()).toBe(false);
  await wait(1);
  expect(leaving()).toBe(true);
  await wait(200);
  expect(card()).toBeNull();
  expect(invoke).toHaveBeenCalledWith("dismiss_info_card", { id: 1 });
});

it("closes once the pointer has left the window, with no word that it did", async () => {
  await openNotice();
  await wait(7_000);
  // the card window ends at its cards, and ceri tells the page nothing when the
  // pointer leaves the window: a card sees enter and moves, then silence
  for (const type of ["pointerenter", "pointermove", "pointermove"]) card()!.dispatchEvent(new Event(type));
  await wait(10_000);
  // the same text read again does not start the time over
  await refresh();
  await wait(4_999);
  expect(leaving()).toBe(false);
  await wait(1);
  expect(leaving()).toBe(true);
});

it("does not stay for a card window that is no longer in front", async () => {
  await openNotice();
  dismiss().focus();
  vi.spyOn(document, "hasFocus").mockReturnValue(false);
  await wait(8_000);
  expect(leaving()).toBe(true);
});

const decision = (id: number, app: string): Alert => ({
  id,
  at_ms: id,
  acknowledged: false,
  triage: "new",
  kind: { kind: "new_app", app, remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" }, direction: "outbound" },
});
const cardOf = (name: string) => host.querySelector<HTMLElement>(`[aria-label="New network connection from ${name}"]`);

it("keeps a card whose answer was not taken, and drops one answered elsewhere", async () => {
  await open(() => ({ decisions: [decision(1, "c:\\a.exe")] }));
  const answer = vi.mocked(invoke).getMockImplementation()!;
  let refusal = "the engine is offline";
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name === "decide_alert") throw refusal;
    return answer(name, args);
  });
  const allow = async () => {
    cardOf("a.exe")!.querySelector<HTMLButtonElement>(".prompt-btn.allow")!.click();
    await wait(0);
  };
  await allow();
  expect(cardOf("a.exe")?.textContent).toContain(refusal);
  refusal = "decision-not-pending";
  await allow();
  expect(cardOf("a.exe")).toBeNull();
});

it("keeps each card bound to its own alert when a new one arrives", async () => {
  let decisions = [decision(1, "c:\\a.exe"), decision(2, "c:\\b.exe"), decision(3, "c:\\c.exe")];
  await open(() => ({ decisions, hosts: { 2: "updates.example" } }));
  const shownB = cardOf("b.exe")!;

  // a newer decision takes a slot and shifts the others along
  decisions = [decision(4, "c:\\d.exe"), ...decisions];
  await refresh();
  await wait(0);
  expect(cardOf("d.exe")).not.toBeNull();
  // the window shows only what it was last sized for
  expect(vi.mocked(invoke).mock.calls.filter(([name]) => name === "resize_connection_prompts").at(-1)?.[1]).toMatchObject({ count: 3 });

  expect(shownB.isConnected).toBe(true);
  expect(shownB.textContent).toContain("updates.example:443");
  shownB.querySelector<HTMLButtonElement>(".prompt-btn.allow")!.click();
  await wait(0);
  const decided = vi.mocked(invoke).mock.calls.filter(([name]) => name === "decide_alert");
  expect(decided).toHaveLength(1);
  expect(decided[0][1]).toMatchObject({ id: 2, action: "allow" });
});
