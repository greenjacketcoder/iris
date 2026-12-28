import { beforeEach, expect, it, vi } from "vitest";
import { forgetKnownApp, forgetKnownApps, knownApps, refreshKnownApps } from "./apps";
import { invoke } from "./host";
import { panelPlugins, refreshPlugins, type PluginInfo } from "./plugins";
import { proposals, refreshProposals, upsertProposal, type RuleProposal } from "./proposals";

vi.mock("./host", () => ({ invoke: vi.fn() }));

const app = (path: string) => ({ app: path, name: null, installed: true, last_seen: 100, first_seen: 1 });
const proposal = (id: number, reason: string): RuleProposal => ({
  id, source: "fixture", reason, at_ms: 10, state: "pending",
  rule: { app: "/sample", direction: "outbound", action: "block", label: null },
});

beforeEach(async () => {
  vi.mocked(invoke).mockReset().mockResolvedValue([]);
  await Promise.all([refreshKnownApps(), refreshProposals()]);
});

it("preserves successful forgets and unrelated new rows", async () => {
  const snapshot = Promise.withResolvers<unknown[]>();
  const saved = [app("/one"), app("/two"), app("/three")];
  vi.mocked(invoke).mockResolvedValueOnce(saved);
  await refreshKnownApps();
  vi.mocked(invoke).mockImplementation(async (name) => (name === "list_apps" ? snapshot.promise : 2));
  const read = refreshKnownApps();
  await Promise.all([forgetKnownApp("/one"), forgetKnownApps(["/two", "/three"])]);
  // the engine answered the read before it forgot them
  const reply = [...saved, app("/new")];
  snapshot.resolve(reply);
  await read;
  expect(knownApps()).toEqual([app("/new")]);

  // A later read can legitimately see the path again.
  vi.mocked(invoke).mockResolvedValueOnce(reply);
  await refreshKnownApps();
  expect(knownApps()).toEqual(reply);

  // and a group goes at once, with no read under way
  await forgetKnownApps(["/one", "/two"]);
  expect(knownApps()).toEqual([app("/three"), app("/new")]);
});

it("does not suppress a row when forgetting failed", async () => {
  const snapshot = Promise.withResolvers<unknown[]>();
  vi.mocked(invoke).mockReturnValueOnce(snapshot.promise).mockRejectedValueOnce(new Error("offline"));
  const read = refreshKnownApps();
  await expect(forgetKnownApp("/one")).rejects.toThrow("offline");
  snapshot.resolve([app("/one")]);
  await read;
  expect(knownApps()).toEqual([app("/one")]);
});

it("preserves live proposals in newest-first order", async () => {
  const snapshot = Promise.withResolvers<RuleProposal[]>();
  vi.mocked(invoke).mockReturnValueOnce(snapshot.promise);
  const read = refreshProposals();
  upsertProposal(proposal(7, "first"));
  upsertProposal(proposal(8, "second"));
  upsertProposal(proposal(7, "updated"));
  snapshot.resolve([proposal(7, "older"), proposal(6, "unrelated")]);
  await read;
  expect(proposals()).toEqual([proposal(7, "updated"), proposal(8, "second"), proposal(6, "unrelated")]);

  vi.mocked(invoke).mockResolvedValueOnce([]);
  await refreshProposals();
  expect(proposals()).toEqual([]);
});

it("finishing an obsolete read does not detach the newer read's changes", async () => {
  const old = Promise.withResolvers<unknown[]>();
  const apps = Promise.withResolvers<unknown[]>();
  const pending = Promise.withResolvers<unknown[]>();
  vi.mocked(invoke)
    .mockReturnValueOnce(old.promise).mockReturnValueOnce(old.promise)
    .mockReturnValueOnce(apps.promise).mockReturnValueOnce(pending.promise);
  const first = Promise.all([refreshKnownApps(), refreshProposals()]);
  const second = Promise.all([refreshKnownApps(), refreshProposals()]);
  old.resolve([]);
  await first;
  await forgetKnownApp("/old");
  upsertProposal(proposal(2, "pushed"));
  apps.resolve([app("/old"), app("/new")]);
  pending.resolve([proposal(1, "read")]);
  await second;
  expect(proposals()).toEqual([proposal(2, "pushed"), proposal(1, "read")]);
  expect(knownApps()).toEqual([app("/new")]);
});

it("only publishes a plugin tab when its panel is available", async () => {
  const plugin: PluginInfo = {
    id: "dev.iris.lab", name: "Lab Test Plugin", version: "0.1.0", description: "test fixture",
    capabilities: ["ui:panel"], egress: [], granted: true, enabled: true,
  };
  vi.mocked(invoke).mockResolvedValueOnce([plugin]).mockRejectedValueOnce(new Error("no panel"));
  await refreshPlugins();
  expect(panelPlugins()).toEqual([]);

  vi.mocked(invoke).mockResolvedValueOnce([plugin]).mockResolvedValueOnce({ title: "Lab", widgets: [] });
  await refreshPlugins();
  expect(panelPlugins()).toEqual([plugin]);
});
