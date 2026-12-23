// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke, listen } from "../lib/host";
import { ConnectionPrompt } from "./ConnectionPrompt";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), listen: vi.fn() }));

const host = document.createElement("div");
const outside = document.createElement("button");
const notice = { id: 1, rank: "normal", title: "Data plan", body: "A new period started." };
let refresh: () => Promise<void>;
let shown: typeof notice;
let dispose: () => void;

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  window.matchMedia = vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })) as never;
  shown = notice;
  vi.mocked(listen).mockImplementation(async (name, handler) => {
    if (name === "connection-prompts-refresh") refresh = handler as never;
    return () => undefined;
  });
  vi.mocked(invoke).mockImplementation(async (name: string) =>
    name === "prompt_cards" ? { decisions: [], info: [{ ...shown }], error: null } : undefined,
  );
  document.body.append(outside, host);
  dispose = render(ConnectionPrompt, host);
  await wait(0);
});
afterEach(() => {
  dispose();
  host.remove();
  outside.remove();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const wait = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const card = () => host.querySelector<HTMLElement>(".connection-prompt.info");
const dismiss = () => card()!.querySelector<HTMLButtonElement>('[aria-label="dismiss"]')!;
const leaving = () => !card() || card()!.classList.contains("leaving");

it("keeps a focused card through a refresh and gives it its full time after", async () => {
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

// the card window ends at its cards, and ceri tells the page nothing when the
// pointer leaves the window: a card sees enter and moves, then silence
const passOver = () => {
  for (const type of ["pointerenter", "pointermove", "pointermove"]) card()!.dispatchEvent(new Event(type));
};

it("closes once the pointer has left the window, with no word that it did", async () => {
  await wait(7_000);
  passOver();
  await wait(14_999);
  expect(leaving()).toBe(false);
  await wait(1);
  expect(leaving()).toBe(true);
  await wait(200);
  expect(invoke).toHaveBeenCalledWith("dismiss_info_card", { id: 1 });
});

it("stays while the pointer keeps moving over it", async () => {
  for (let i = 0; i < 5; i++) {
    passOver();
    await wait(10_000);
    expect(leaving()).toBe(false);
  }
  await refresh();
  await wait(5_000);
  expect(leaving()).toBe(true);
});

it("keeps a focused card after the pointer has gone, until the focus goes too", async () => {
  passOver();
  dismiss().focus();
  await wait(40_000);
  expect(leaving()).toBe(false);
  outside.focus();
  await wait(8_000);
  expect(leaving()).toBe(true);
});

it("does not stay for a card window that is no longer in front", async () => {
  dismiss().focus();
  vi.spyOn(document, "hasFocus").mockReturnValue(false);
  await wait(8_000);
  expect(leaving()).toBe(true);
});

it("times out through a refresh, and starts over only when the text changed", async () => {
  await wait(5_000);
  await refresh();
  await wait(2_999);
  expect(leaving()).toBe(false);
  shown = { ...notice, body: "Two new periods started." };
  await refresh();
  await wait(7_999);
  expect(leaving()).toBe(false);
  await wait(1);
  expect(leaving()).toBe(true);
});
