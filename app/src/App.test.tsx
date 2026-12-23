// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { App } from "./App";
import { panelPlugins, type PluginInfo } from "./lib/plugins";

vi.mock("./lib/plugins", () => ({ panelPlugins: vi.fn(), refreshPlugins: vi.fn() }));
vi.mock("./lib/host", () => ({ invoke: vi.fn(() => Promise.reject("engine offline")), listen: vi.fn(async () => () => {}) }));
vi.mock("./components/Titlebar", () => ({ Titlebar: () => <button>Theme</button> }));
vi.mock("./components/PanelView", () => ({
  PanelView: (props: { name: string }) => <button>{props.name} details</button>,
}));
vi.mock("./tabs/Protect", () => ({ Protect: () => <h2>Protect</h2> }));

const lab: PluginInfo = {
  id: "lab", name: "Lab", version: "1", description: "", capabilities: ["ui:panel"], egress: [], granted: true, enabled: true,
};
const [catalog, setCatalog] = createSignal<PluginInfo[]>([]);
const root = document.createElement("div");
let dispose: () => void;

const pluginTab = () => document.getElementById("tab-panel%3Alab")!;
const protectTab = () => document.getElementById("tab-protect")!;
const panel = () => root.querySelector<HTMLElement>("[role=tabpanel]")!;

beforeEach(() => {
  vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  setCatalog([lab]);
  vi.mocked(panelPlugins).mockImplementation(catalog);
  document.body.append(root);
  dispose = render(App, root);
});
afterEach(() => {
  dispose();
  root.remove();
  vi.unstubAllGlobals();
});

it("keeps a plugin's focused tab and open panel when the plugin list is read again", () => {
  const tab = pluginTab();
  tab.click();
  tab.focus();
  const view = panel();

  setCatalog([{ ...lab, name: "Renamed" }]);
  expect(pluginTab()).toBe(tab);
  expect(document.activeElement).toBe(tab);
  expect(panel()).toBe(view);
  expect(tab.textContent).toBe("Renamed");
  expect(view.textContent).toBe("Renamed details");
});

it.each(["tab", "panel"])("moves to Protect when the open plugin goes away with focus in its %s", (where) => {
  pluginTab().click();
  (where === "tab" ? pluginTab() : panel().querySelector("button")!).focus();
  setCatalog([]);
  expect(protectTab().getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(protectTab());

  setCatalog([lab]);
  expect(protectTab().getAttribute("aria-selected")).toBe("true");
  expect(pluginTab().getAttribute("aria-selected")).toBe("false");
});

it("leaves focus alone elsewhere when the open plugin goes away", () => {
  pluginTab().click();
  const theme = root.querySelector("button")!;
  theme.focus();
  setCatalog([]);
  expect(protectTab().getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(theme);
});
