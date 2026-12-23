// @vitest-environment jsdom
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { engine, type AppSample, type Conn } from "../lib/engine";
import { Activity } from "./Activity";

vi.mock("../lib/host", () => ({ invoke: vi.fn(async () => null), listen: vi.fn(), openUrl: vi.fn() }));

const conn: Conn = {
  remote: { addr: "192.0.2.1", port: 443, protocol: "tcp" },
  local_port: 12345, host: null, direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
};
const traffic = { online: true, rate_sent: 0, rate_recv: 0, total: { sent: 0, recv: 0 } };
const samples = (conns: Conn[]): AppSample[] => [{
  ...traffic, app: "/fixture/editor", name: "Editor", connections: conns.length, hosts: [],
  processes: [{ ...traffic, pid: 42, service: null, conns }],
}];

const host = document.createElement("div");
let dispose: () => void;
let endConnection: () => void;

beforeEach(() => {
  const [apps, setApps] = createSignal(samples([conn]));
  endConnection = () => setApps(samples([]));
  vi.spyOn(engine, "apps").mockImplementation(apps);
  document.body.append(host);
  dispose = render(Activity, host);
  host.querySelector<HTMLElement>(".app-row")!.click();
  host.querySelector<HTMLElement>(".proc-row")!.click();
});
afterEach(() => {
  dispose();
  host.remove();
  vi.restoreAllMocks();
});

const search = () => host.querySelector<HTMLInputElement>('input[aria-label="Filter apps"]')!;
const details = () => host.querySelector<HTMLElement>(".details");
const close = () => details()!.querySelector<HTMLButtonElement>('[aria-label="close"]')!;
const press = (target: EventTarget, key: string) =>
  target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
const open = () => {
  const row = host.querySelector<HTMLTableRowElement>(".conn-row")!;
  row.focus();
  press(row, "Enter");
  return row;
};

it("moves focus into the named connection details and back to the row on Escape", () => {
  const row = open();
  expect(document.activeElement).toBe(close());
  expect(document.getElementById(details()!.getAttribute("aria-labelledby")!)?.textContent).toBe("Outgoing connection");
  press(close(), "Escape");
  expect(details()).toBeNull();
  expect(document.activeElement).toBe(row);
});

it("returns focus to the search box when the connection has ended", () => {
  const row = open();
  endConnection();
  expect(row.isConnected).toBe(false);
  close().click();
  expect(document.activeElement).toBe(search());
});

it("returns focus when a disabled button dropped it, but not from elsewhere on the page", () => {
  const row = open();
  close().blur();
  press(document.body, "Escape");
  expect(document.activeElement).toBe(row);

  open();
  const elsewhere = host.querySelector<HTMLButtonElement>(".seg button")!;
  elsewhere.focus();
  press(elsewhere, "Escape");
  expect(details()).toBeNull();
  expect(document.activeElement).toBe(elsewhere);
});
