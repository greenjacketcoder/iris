// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fetchPanel, type Panel, type Widget } from "../lib/plugins";
import { PanelView } from "./PanelView";

vi.mock("../lib/plugins", () => ({ fetchPanel: vi.fn() }));
vi.mock("../lib/engine", () => ({ engine: { online: () => true } }));
vi.mock("./Sparkline", () => ({
  Sparkline: (props: { data: () => { sent: number }[] }) => document.createTextNode(props.data().map((s) => s.sent).join()),
}));

let root: HTMLElement;
let dispose = () => {};
let hidden = false;
let reads = 0;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
  hidden = false;
  reads = 0;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
});
afterEach(() => {
  dispose();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const show = (visible: boolean) => {
  hidden = !visible;
  document.dispatchEvent(new Event("visibilitychange"));
};
function open(answer: () => Promise<Panel>) {
  vi.mocked(fetchPanel).mockImplementation(() => {
    reads++;
    return answer();
  });
  root = document.createElement("div");
  dispose = render(() => PanelView({ id: "fixture", name: "Example" }), root);
}

it("keeps unchanged table scroll on stat updates and replaces changed content", async () => {
  const panel: Panel = {
    title: "Test",
    widgets: [
      { Stat: { label: "Counter", value: "1" } },
      { Table: { columns: ["Label"], rows: [["old"]] } },
      { Kv: [["Key", "old"]] },
      { BadgeRow: [["Status", "info"]] },
      { Sparkline: { label: "Series", points: [1, 2] } },
      { Note: "old" },
    ],
  };
  open(async () => structuredClone(panel));
  await advance(0);
  root.querySelector(".scrollx")!.scrollLeft = 42;
  panel.widgets[0] = { Stat: { label: "Counter", value: "2" } };
  await advance(5_000);
  expect(root.querySelector(".tile .v")!.textContent).toBe("2");
  expect(root.querySelector(".scrollx")!.scrollLeft).toBe(42);

  // every kind of widget shows its own change, and a place can change kind
  const edits: [number, Widget, string, string][] = [
    [1, { Table: { columns: ["Label"], rows: [["new"]] } }, "tbody td", "new"],
    [2, { Kv: [["Key", "new"]] }, ".pv", "new"],
    [3, { BadgeRow: [["Status", "danger"]] }, ".tag.danger", "Status"],
    [4, { Sparkline: { label: "Series", points: [1, 3] } }, ".spark-well", "1,3"],
    [5, { Note: "new" }, ".panel-note", "new"],
    [1, { Note: "No table" }, ".panel-note", "No table"],
  ];
  for (const [place, widget, where, text] of edits) {
    panel.widgets[place] = widget;
    await advance(5_000);
    expect(root.querySelector(where)?.textContent).toBe(text);
  }
});

it("coalesces overdue panel reads without letting stale results overwrite the visible panel", async () => {
  const old = Promise.withResolvers<Panel>();
  const staleError = Promise.withResolvers<Panel>();
  open(async () => {
    if (reads === 2) return old.promise;
    if (reads === 4) return staleError.promise;
    return { title: `Panel ${reads}`, widgets: [] };
  });
  await advance(5_000);
  show(false);
  await advance(3_600_000);
  expect(reads).toBe(2);
  show(true);
  await advance(0);
  expect(reads).toBe(3);
  old.resolve({ title: "Old", widgets: [] });
  await advance(0);
  expect(root.textContent).toContain("Panel 3");

  await advance(10_000);
  staleError.reject(new Error("late"));
  await advance(0);
  expect(root.textContent).toContain("Panel 5");
  expect(root.querySelector(".tool-err")).toBeNull();

  // a closed tab asks for nothing more
  dispose();
  show(false);
  show(true);
  await advance(60_000);
  expect(reads).toBe(5);
});

it("counts overlapping timeouts and preserves the one-minute retry through a hide", async () => {
  const first = Promise.withResolvers<Panel>();
  open(async () => {
    if (reads === 1) return first.promise;
    if (reads === 2) return new Promise((_, reject) => setTimeout(() => reject(new Error("second")), 100));
    if (reads === 3) throw new Error("third");
    return { title: "Recovered", widgets: [] };
  });
  await advance(5_001);
  first.reject(new Error("first"));
  await advance(4_999);
  expect(root.textContent).toContain("not responding");
  show(false);
  await advance(59_999);
  show(true);
  await advance(0);
  expect(reads).toBe(3);
  await advance(1);
  expect(reads).toBe(4);
  expect(root.textContent).toContain("Recovered");
  expect(root.querySelector(".tool-err")).toBeNull();
  await advance(5_000);
  expect(reads).toBe(5);
});
