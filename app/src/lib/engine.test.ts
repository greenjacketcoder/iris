import { createComputed, createRoot, createSignal } from "solid-js";
import { beforeEach, expect, it, vi } from "vitest";
import { engine, initEngine, serviceOffer, setTickCadence, type AppSample, type StatsTick } from "./engine";
import { mountedList } from "./mountedList";

type Handler = (event: { payload: unknown }) => void;
const { heard } = vi.hoisted(() => ({ heard: {} as Record<string, Handler> }));
vi.mock("./host", () => ({
  listen: (name: string, handler: Handler) => { heard[name] = handler; },
  invoke: async () => ({ online: false, mismatch: false, version: null }),
}));
// all that the engine's state asks of a page
vi.stubGlobal("document", { hidden: false });

const offline = () => heard["engine-status"]({ payload: { online: false, mismatch: false, version: null } });
const push = (at_ms: number, rest: Partial<StatsTick> = {}) => heard["engine-tick"]({
  payload: { apps: [], adapters: [], at_ms, mode: "ask", total_rate_sent: 0, total_rate_recv: 0, ...rest },
});

beforeEach(() => {
  initEngine();
  offline();
});

it("waits before calling an unreachable engine not running", () => {
  expect(serviceOffer(true, "0.2.2", false, "0.2.2")).toBeNull();
  expect(serviceOffer(true, "0.2.1", false, "0.2.2")?.delayMs).toBe(0);
  const mismatch = serviceOffer(false, null, true, "0.2.2");
  expect(mismatch?.delayMs).toBe(0);
  expect(mismatch?.message).toContain("needs to be updated");
  expect(serviceOffer(false, null, false, "0.2.2")?.delayMs).toBe(8000);
});

it("shares only unchanged idle app lists, not timestamps, mode, adapters or detailed trees", () => {
  const total = { sent: 123, recv: 456 };
  const app = (): AppSample => ({
    app: "/editor", name: null, online: true, connections: 3, rate_sent: 0, rate_recv: 0,
    total, hosts: ["one.test", "two.test"], hidden_hosts: 1, processes: [],
  });
  let at_ms = 0;
  const show = (apps: AppSample[], rest: Partial<StatsTick> = {}) => push((at_ms += 4000), { apps, ...rest });
  for (const change of [
    { app: "/other" }, { name: "Editor" }, { online: false }, { connections: 2 },
    { total: { sent: 124, recv: 456 } }, { rate_recv: 1 }, { hidden_hosts: 2 },
    { hosts: ["two.test", "one.test"] }, { hosts: ["one.test"] },
    { processes: [{ pid: 7, service: null, online: true, total, rate_sent: 0, rate_recv: 0, conns: [] }] },
  ]) {
    show([app()]);
    show([{ ...app(), ...change }]);
    expect(engine.apps()).toEqual([{ ...app(), ...change }]);
  }
  const adapters: StatsTick["adapters"] = [{ kind: "wifi", rate_sent: 0, rate_recv: 0, total }];
  show([app()]);
  // the same list again, so an idle tick redraws nothing that shows the apps
  const shown = engine.apps();
  show([app()], { adapters, mode: "notify" });
  expect(engine.apps()).toBe(shown);
  expect(engine.tick()).toMatchObject({ at_ms, adapters, mode: "notify" });
});

it("shows a corrected timestamp immediately and resumes the selected cadence from it", () => {
  const start = 1_800_000_000_000;
  const corrected = start - 300_000;
  const shown = (at_ms: number, total_rate_recv: number) => {
    push(at_ms, { total_rate_recv });
    return engine.down();
  };
  setTickCadence(4000);
  try {
    expect(shown(start, 1)).toBe(1);
    expect(shown(corrected, 2)).toBe(2);
    expect(shown(corrected + 3999, 3)).toBe(2);
    expect(shown(corrected + 4000, 4)).toBe(4);
  } finally {
    setTickCadence(1000);
  }
});

it("keeps five minutes of samples and when each was taken, however slow the feed is", () => {
  for (let second = 4; second <= 1_200; second += 4) push(second * 1000);
  expect(engine.ring()).toHaveLength(75);
  push(1_201_000, { total_rate_recv: 42 });
  expect([engine.ringAt(0), engine.ringAt(75)]).toEqual([904_000, 1_201_000]);
  push(1_201_000, { total_rate_recv: 55 }); // the same moment again, with details
  expect(engine.ring()[75].recv).toBe(42);
  push(20_000, { total_rate_recv: 7 }); // the clock was set back
  expect(engine.ring()).toEqual([{ sent: 0, recv: 7 }]);
  expect(engine.ringAt(0)).toBe(20_000);
  offline();
  expect(engine.ring()).toEqual([]);
});

it("releases a closed page's rows, even if something still reads them", () => {
  const [source, update] = createSignal([{ app: "/editor" }]);
  const { rows, close } = createRoot((close) => ({ rows: mountedList(source), close }));
  update([{ app: "/new" }]);
  expect(rows()).toBe(source());
  close();
  expect(rows()).toEqual([]);
  update([{ app: "/later" }]);
  expect(rows()).toEqual([]);
});

it("keeps the newest addresses and those in the current tick, and tells open details", () => {
  const note = (address: string, text: string) => heard["engine-enrichment"]({ payload: {
    target: { Endpoint: address },
    annotations: [{ key: "scope", label: "Scope", severity: "info", value: { Text: text } }],
  } });
  const textOf = (address: string) => engine.annotationsFor(address)?.[0].value;
  const shown: unknown[] = [];
  const dispose = createRoot((stop) => {
    createComputed(() => shown.push(textOf("2001:db8:2::1")));
    return stop;
  });
  note("2001:db8:2::1", "gone quiet");
  dispose();
  expect(shown).toEqual([undefined, { Text: "gone quiet" }]);

  note("2001:db8:2::2", "still connected");
  const processes = [{ pid: 1, conns: [{ remote: { addr: "2001:db8:2::2" } }] }];
  push(1000, { apps: [{ app: "/sample", processes }] as unknown as AppSample[] });
  for (let i = 0; i < 5000; i++) note("2001:db8:3::" + i.toString(16), "crowd");
  expect(engine.enrichment().size).toBeLessThan(5000);
  expect(textOf("2001:db8:3::" + (4999).toString(16))).toEqual({ Text: "crowd" });
  expect(textOf("2001:db8:2::1")).toBeUndefined();
  expect(textOf("2001:db8:2::2")).toEqual({ Text: "still connected" });
});
