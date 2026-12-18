import { beforeEach, expect, it, vi } from "vitest";
import { invoke } from "./host";
import { ackAll, alerts, refreshAlerts, type Alert } from "./alerts";

vi.mock("./host", () => ({ invoke: vi.fn(), listen: vi.fn() }));

const prompt = {
  id: 1,
  at_ms: 1,
  acknowledged: false,
  kind: {
    kind: "new_app",
    app: "c:\\apps\\browser.exe",
    remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" },
    direction: "outbound",
  },
} satisfies Alert;

async function withMode(mode: string) {
  vi.mocked(invoke).mockReset().mockImplementation(async (name) => {
    if (name === "list_alerts") return [prompt];
    if (name === "firewall_mode") return mode;
    return undefined;
  });
  await refreshAlerts();
  await ackAll();
}

beforeEach(() => vi.mocked(invoke).mockReset());

it("marks connection prompts read when nothing is held (notify mode)", async () => {
  await withMode("notify");
  expect(invoke).toHaveBeenCalledWith("ack_alert", { id: 1 });
  expect(alerts()[0].acknowledged).toBe(true);
});

it("leaves held connection prompts for an answer in ask mode", async () => {
  await withMode("ask");
  expect(invoke).not.toHaveBeenCalledWith("ack_alert", { id: 1 });
  expect(alerts()[0].acknowledged).toBe(false);
});
