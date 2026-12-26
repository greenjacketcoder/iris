// @vitest-environment jsdom
import { createSignal, Show } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { BackupPreview } from "../lib/backup";
import { invoke } from "../lib/host";
import { RestorePreview } from "./RestorePreview";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));

const PREVIEW: BackupPreview = {
  id: 7,
  notes: ["Lockdown turns on, so every connection stops."],
  sections: [
    {
      title: "Rules",
      changes: [
        { what: "chrome.exe, outbound", path: "C:\\Apps\\chrome.exe", before: null, after: "Block" },
        { what: "old.exe, inbound", path: "C:\\Apps\\old.exe", before: "Allow", after: null },
      ],
    },
    { title: "Firewall mode", changes: [{ what: "New applications", path: null, before: "Ask", after: "Lockdown" }] },
  ],
};

const root = document.createElement("div");
const close = vi.fn();
let dispose = () => {};
let restore: () => Promise<unknown>;

beforeEach(() => {
  restore = async () => null;
  vi.mocked(invoke).mockImplementation((name: string) =>
    name === "backup_restore" ? restore() : Promise.reject("engine offline"),
  );
  document.body.append(root);
});
afterEach(() => {
  dispose();
  root.remove();
  close.mockReset();
  vi.mocked(invoke).mockReset();
});

const show = (preview: BackupPreview) => {
  const [open, setOpen] = createSignal(true);
  close.mockImplementation(() => setOpen(false));
  dispose = render(() => <Show when={open()}><RestorePreview preview={preview} close={close} /></Show>, root);
};
const panel = () => root.querySelector<HTMLElement>('[role="dialog"]');
const button = (label: string) => Array.from(root.querySelectorAll("button")).find((b) => b.textContent === label);
const escape = () =>
  document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
const restores = () => vi.mocked(invoke).mock.calls.filter(([name]) => name === "backup_restore");

it("shows the notes first, then what is added, removed and changed, in words", () => {
  show(PREVIEW);
  expect(document.activeElement).toBe(panel());
  const lines = Array.from(root.querySelectorAll("li")).map((line) =>
    Array.from(line.querySelectorAll(".decision-mark, .rule-text > *")).map((part) => part.textContent),
  );
  expect(lines).toEqual([
    ["Added", "chrome.exe, outbound", "Block", "C:\\Apps\\chrome.exe"],
    ["Removed", "old.exe, inbound", "Allow", "C:\\Apps\\old.exe"],
    ["Changed", "New applications", "Ask → Lockdown"],
  ]);
  expect(Array.from(root.querySelectorAll("h4")).map((title) => title.textContent)).toEqual([
    "Rules · 2 changes",
    "Firewall mode · 1 change",
  ]);
  const text = panel()!.textContent!;
  expect(text.indexOf(PREVIEW.notes[0])).toBeGreaterThan(-1);
  expect(text.indexOf(PREVIEW.notes[0])).toBeLessThan(text.indexOf("chrome.exe"));
});

it("has nothing to restore when the file matches", () => {
  show({ id: 1, sections: [], notes: [] });
  expect(root.textContent).toContain("This file matches your current settings.");
  expect(button("Restore")!.disabled).toBe(true);
  expect(button("Cancel")!.disabled).toBe(false);
});

it("stays open with the reason when a restore fails, and can be tried again", async () => {
  show(PREVIEW);
  const failed = Promise.withResolvers<null>();
  restore = () => failed.promise;
  button("Restore")!.click();
  expect(button("Restoring…")!.disabled).toBe(true);
  expect(root.querySelector('[role="status"]')!.textContent).toBe("Restoring your settings. This can take a few minutes.");
  expect(button("Cancel")!.disabled).toBe(true);
  // a running restore can't be called off
  escape();
  expect(close).not.toHaveBeenCalled();

  failed.reject("Windows approval was declined, so nothing was changed.");
  await vi.waitFor(() =>
    expect(root.querySelector('[role="alert"]')?.textContent).toBe("Windows approval was declined, so nothing was changed."),
  );
  expect(root.querySelectorAll("li")).toHaveLength(3);
  expect(document.activeElement).toBe(panel());

  restore = async () => null;
  await vi.waitFor(() => expect(button("Restore")!.disabled).toBe(false));
  button("Restore")!.click();
  await vi.waitFor(() => expect(close).toHaveBeenCalledWith(true));
  expect(restores()).toEqual([["backup_restore", { id: 7 }], ["backup_restore", { id: 7 }]]);
});

it("cancels on Escape without restoring", () => {
  show(PREVIEW);
  escape();
  expect(close).toHaveBeenCalledExactlyOnceWith(false);
  expect(restores()).toEqual([]);
});
