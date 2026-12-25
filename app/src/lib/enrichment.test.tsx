// @vitest-environment jsdom
import { render } from "solid-js/web";
import { beforeAll, expect, it, vi } from "vitest";
import { ConnDetails } from "../components/ConnDetails";
import { engine, fetchEnrichment, initEngine, type Conn } from "./engine";

const mock = vi.hoisted(() => ({
  push: undefined as undefined | ((event: { payload: unknown }) => void),
  tick: undefined as undefined | ((event: { payload: unknown }) => void),
  cached: [] as unknown[],
}));

vi.mock("./host", () => ({
  listen(name: string, handler: typeof mock.push) {
    if (name === "engine-enrichment") mock.push = handler;
    if (name === "engine-tick") mock.tick = handler;
  },
  invoke: async (name: string) => {
    if (name === "get_enrichment") return mock.cached;
    if (name === "engine_status") return { online: false, version: null, mismatch: false };
    return null;
  },
  openUrl: vi.fn(),
}));
vi.mock("./proposals", () => ({ upsertProposal: vi.fn() }));

beforeAll(() => initEngine());

const ip = "2001:db8::1";
const entry = (address: string, text: string) => ({
  target: { Endpoint: address },
  annotations: [{ key: "scope", label: "Scope", severity: "info", value: { Text: text } }],
});
const push = (payload: unknown) => mock.push!({ payload });

it("preserves snapshots and annotation identity across filtered, repeated and cached events", async () => {
  const first = entry(ip, "original");
  push(first);
  const old = engine.enrichment();
  push({ target: { App: "example" }, annotations: [] });
  push(entry("", "empty"));
  expect(engine.enrichment()).toBe(old);
  const last = entry(ip, "cached");
  mock.cached = [entry(ip, "older"), last];
  try {
    await fetchEnrichment([ip]);
  } finally {
    mock.cached = [];
  }
  expect(old.get(ip)).toBe(first.annotations);
  expect(engine.annotationsFor(ip)).toBe(last.annotations);
  expect(engine.enrichment()).not.toBe(old);
});

it("does not copy the full endpoint map on every push or point lookup", () => {
  push(entry(ip, "existing"));
  const old = engine.enrichment();
  const NativeMap = Map;
  let copies = 0;
  // Count full copies instead of timing a shared CI runner.
  vi.stubGlobal("Map", class extends NativeMap<unknown, unknown> {
    constructor(source?: Map<unknown, unknown>) {
      super(source);
      if (source instanceof NativeMap && source.has(ip)) copies++;
    }
  });
  try {
    for (let i = 0; i < 128; i++) {
      push(entry("2001:db8:1::" + i.toString(16), "new"));
      engine.annotationsFor(ip);
    }
  } finally {
    vi.unstubAllGlobals();
  }
  expect(copies).toBeLessThanOrEqual(1);
  expect(old.has("2001:db8:1::0")).toBe(false);
  expect(engine.annotationsFor("2001:db8:1::7f")![0].value).toEqual({ Text: "new" });
});

const crowd = (prefix: string, count: number) => {
  for (let i = 0; i < count; i++) push(entry(prefix + i.toString(16), "crowd"));
};

it("keeps the newest addresses and those in the current tick, and leaves earlier snapshots alone", () => {
  push(entry("2001:db8:2::1", "gone quiet"));
  push(entry("2001:db8:2::2", "still connected"));
  const old = engine.enrichment();
  const size = old.size;
  mock.tick!({ payload: {
    at_ms: 1000, total_rate_sent: 0, total_rate_recv: 0, adapters: [], mode: "ask",
    apps: [{ app: "/sample", processes: [{ pid: 1, conns: [{ remote: { addr: "2001:db8:2::2" } }] }] }],
  } });
  crowd("2001:db8:3::", 10_000);
  const kept = engine.enrichment();
  expect(kept.size).toBeGreaterThanOrEqual(4096);
  expect(kept.size).toBeLessThan(5000);
  for (let i = 10_000 - 4095; i < 10_000; i++) expect(kept.has("2001:db8:3::" + i.toString(16))).toBe(true);
  expect(engine.annotationsFor("2001:db8:2::1")).toBeUndefined();
  expect(engine.annotationsFor("2001:db8:2::2")![0].value).toEqual({ Text: "still connected" });
  expect(old.size).toBe(size);
  expect(old.has("2001:db8:2::1")).toBe(true);
});

it("updates the open drawer on repeated pushes, deletion of annotations and refill", () => {
  const conn: Conn = {
    remote: { addr: ip, port: 443, protocol: "tcp" }, local_port: 1234, host: null,
    direction: "outbound", state: "active", rate_sent: 0, rate_recv: 0,
  };
  const host = document.createElement("div");
  const dispose = render(() => <ConnDetails app="sample" conn={conn} onClose={() => {}} />, host);
  try {
    push(entry(ip, "active annotation"));
    push(entry("2001:db8::2", "unrelated"));
    expect(host.textContent).toContain("active annotation");
    expect(host.textContent).not.toContain("unrelated");
    push({ target: { Endpoint: ip }, annotations: [] });
    expect(host.textContent).not.toContain("active annotation");
    push(entry(ip, "replacement"));
    expect(host.textContent).toContain("replacement");
    // the connection ended long ago, but its details are still on screen
    crowd("2001:db8:4::", 5000);
    expect(engine.annotationsFor(ip)).toBeUndefined();
    expect(host.textContent).toContain("replacement");
  } finally {
    dispose();
  }
});
