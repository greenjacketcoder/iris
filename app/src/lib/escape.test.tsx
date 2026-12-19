// @vitest-environment jsdom
import { createRoot } from "solid-js";
import { expect, it, vi } from "vitest";
import { closeOnEscape } from "./escape";

it("closes only the topmost panel per press", () => {
  const under = document.createElement("aside");
  const over = document.createElement("aside");
  document.body.append(under, over);
  const closeUnder = vi.fn();
  const closeOver = vi.fn();
  // the later panel registers first: the page order decides, not the order opened
  const dispose = createRoot((dispose) => {
    closeOnEscape(() => over, closeOver);
    closeOnEscape(() => under, closeUnder);
    return dispose;
  });
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  expect(closeOver).toHaveBeenCalledTimes(1);
  expect(closeUnder).not.toHaveBeenCalled();

  over.remove();
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  expect(closeUnder).toHaveBeenCalledTimes(1);
  dispose();
  under.remove();
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
  expect(closeUnder).toHaveBeenCalledTimes(1);
});
