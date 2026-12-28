// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import "./Globe"; // the map loads it on demand, and compiling it can outlast a wait
import NetworkMap from "./NetworkMap";

vi.mock("../lib/host", () => ({ invoke: vi.fn() }));

const to = (country?: string, scope?: string) =>
  ({ country, scope, app: "App", path: "/app", host: `${country ?? scope}.example.com` });
const everywhere = () => [to("Canada"), to("Canada"), to("Japan"), to(undefined, "Loopback")];

let hidden = false;
let frames: FrameRequestCallback[] = [];
let traced: [number, number][] = [];
let hit = false;
const paints = vi.fn();
const context = {
  stroke: paints,
  moveTo: (x: number, y: number) => traced.push([x, y]),
  isPointInPath: () => hit,
};
const flush = () => frames.splice(0).forEach((frame) => frame(0));

beforeEach(() => {
  hidden = hit = false;
  frames = [];
  paints.mockClear();
  localStorage.clear();
  vi.mocked(invoke).mockReset().mockResolvedValue("");
  const canvas = new Proxy(context, { get: (target, key) => Reflect.get(target, key) ?? (() => {}), set: () => true });
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(canvas as unknown as CanvasRenderingContext2D);
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(404);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(404);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 404, 404));
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  HTMLElement.prototype.setPointerCapture = () => {};
  vi.stubGlobal("requestAnimationFrame", (frame: FrameRequestCallback) => frames.push(frame));
  vi.stubGlobal("cancelAnimationFrame", () => { frames = []; });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.body.replaceChildren();
});

function open() {
  const [connections, setConnections] = createSignal(everywhere());
  const host = document.createElement("div");
  document.body.append(host);
  const dispose = render(() => <NetworkMap connections={connections()} />, host);
  const button = (text: string) => [...host.querySelectorAll("button")].find((b) => b.textContent!.startsWith(text))!;
  const caption = () => host.querySelector(".map-caption")!.textContent;
  const globe = async () => {
    button("Globe").click();
    await vi.waitFor(() => expect(host.querySelector("canvas")).not.toBeNull());
    // the answer about the Windows country turns the globe once more
    await new Promise((done) => setTimeout(done));
    flush();
  };
  const pointer = (type: string, x: number, y: number, buttons = 1) =>
    host.querySelector("canvas")!.dispatchEvent(new PointerEvent(type, { clientX: x, clientY: y, buttons, bubbles: true }));
  const key = (name: string) =>
    host.querySelector(".globe-view")!.dispatchEvent(new KeyboardEvent("keydown", { key: name, bubbles: true, cancelable: true }));
  // where the drawing put its first outline, to tell two views apart
  const seen = () => {
    traced = [];
    flush();
    return JSON.stringify(traced.slice(0, 50));
  };
  return { host, dispose, setConnections, button, caption, globe, pointer, key, seen };
}

it("draws once per frame while dragging, and not at all while nothing changes or the window is hidden", async () => {
  const ui = open();
  await ui.globe();
  // the next tick says the same thing in a new list
  ui.setConnections(everywhere());
  expect(frames).toHaveLength(0);
  ui.pointer("pointerdown", 200, 200);
  for (let x = 210; x < 260; x += 5) ui.pointer("pointermove", x, 200);
  expect(frames).toHaveLength(1);
  flush();
  ui.pointer("pointerup", 260, 200, 0);
  expect(frames).toHaveLength(0);
  hidden = true;
  document.dispatchEvent(new Event("visibilitychange"));
  ui.setConnections([to("Canada"), to("Japan"), to("Japan")]);
  expect(frames).toHaveLength(0);
  hidden = false;
  document.dispatchEvent(new Event("visibilitychange"));
  expect(frames).toHaveLength(1);
  ui.dispose();
  expect(frames).toHaveLength(0);
});

it("turns, zooms and resets from the keyboard and leaves other keys alone", async () => {
  const ui = open();
  await ui.globe();
  ui.button("Reset").click();
  const home = ui.seen();
  for (const name of ["ArrowLeft", "ArrowUp", "+"]) {
    expect(ui.key(name)).toBe(false);
    expect(ui.seen(), name).not.toBe(home);
    ui.key("0");
    expect(ui.seen()).toBe(home);
  }
  expect(ui.key("Tab")).toBe(true);
  ui.dispose();
});

it("zooms with the wheel up to a limit, then lets the page scroll", async () => {
  const ui = open();
  await ui.globe();
  const wheel = (deltaY: number) =>
    ui.host.querySelector("canvas")!.dispatchEvent(new WheelEvent("wheel", { deltaY, cancelable: true }));
  expect(wheel(100)).toBe(true);
  expect(wheel(-100)).toBe(false);
  for (let i = 0; i < 20; i++) wheel(-100);
  expect(wheel(-100)).toBe(true);
  ui.dispose();
});

it("opens the same details from the globe and the list, and turns only for the list", async () => {
  const ui = open();
  await ui.globe();
  ui.button("Reset").click();
  const home = ui.seen();
  ui.button("Japan").click();
  expect(ui.caption()).toContain("Japan · 1 active");
  expect(ui.host.querySelector(".map-list")!.textContent).toContain("Japan.example.com");
  expect(ui.seen()).not.toBe(home);
  // the next tick must not pull the globe back
  ui.key("ArrowLeft");
  const turned = ui.seen();
  ui.setConnections([to("Canada"), to("Canada"), to("Canada"), to("Japan")]);
  expect(ui.seen()).toBe(turned);
  ui.button("← All").click();
  ui.button("Reset").click();
  flush();

  const canvas = ui.host.querySelector("canvas")!;
  hit = true;
  ui.pointer("pointerdown", 200, 200);
  ui.pointer("pointermove", 260, 200);
  ui.pointer("pointerup", 260, 200, 0);
  canvas.click();
  expect(ui.caption()).toContain("All locations");
  ui.button("Reset").click();
  flush();
  // Japan is drawn over Canada here, so it takes the click
  ui.pointer("pointerdown", 200, 200);
  ui.pointer("pointerup", 200, 200, 0);
  canvas.click();
  expect(ui.caption()).toContain("Japan · 1 active");
  expect(ui.seen()).toBe(home);
  ui.dispose();
});

it("draws lines from the country set in Windows, from another one, or none", async () => {
  vi.mocked(invoke).mockResolvedValue("US");
  const ui = open();
  await ui.globe();
  // the borders are one stroke, and each line is another
  const strokes = () => {
    paints.mockClear();
    ui.button("Reset").click();
    flush();
    return paints.mock.calls.length - 1;
  };
  const select = ui.host.querySelector("select")!;
  const choose = (value: string) => {
    select.value = value;
    select.dispatchEvent(new Event("change", { bubbles: true }));
  };
  expect(select.selectedOptions[0].textContent).toBe("United States (Windows)");
  expect(strokes()).toBe(2);
  // no line from a country to itself
  choose("Canada");
  expect(strokes()).toBe(1);
  choose("none");
  expect(strokes()).toBe(0);
  ui.dispose();
});
