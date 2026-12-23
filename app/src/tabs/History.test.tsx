// @vitest-environment jsdom
import { render } from "solid-js/web";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "../lib/host";
import { History } from "./History";

vi.mock("../lib/host", () => ({ invoke: vi.fn(), revealItemInDir: vi.fn() }));

const host = document.createElement("div");
let dispose = () => {};
afterEach(() => {
  dispose();
  host.remove();
});

it("lists connections and traffic, loads more, and exports the connections it shows", async () => {
  const app = "c:\\apps\\a.exe";
  const bytes = { sent: 1024, recv: 2048 };
  const traffic = { traffic: { app, host: "cdn.example.com", first_ms: 0, last_ms: 0, bytes } };
  const connection = {
    connection: {
      id: 1, app, remote: { addr: "203.0.113.7", port: 443, protocol: "tcp" }, host: "example.com", local_port: null,
      direction: "outbound", country: "Canada", first_ms: 0, last_ms: 0, count: 1, bytes,
    },
  };
  vi.mocked(invoke).mockImplementation(async (name: string, args?: unknown) => {
    if (name === "save_download") return "C:\\Downloads\\iris-connections.csv";
    if (name !== "search_history") return undefined;
    // the connection was used again, so it comes back on the second page too
    const again = { connection: { ...connection.connection, count: 2 } };
    const { offset, kind } = (args as { query: { offset: number; kind: string | null } }).query;
    if (kind) return { entries: [connection], more: false };
    return offset === 0 ? { entries: [connection], more: true } : { entries: [again, traffic], more: true };
  });
  document.body.append(host);
  dispose = render(History, host);
  const button = (text: string) => Array.from(host.querySelectorAll("button")).find((b) => b.textContent?.trim() === text)!;
  const texts = () => Array.from(host.querySelectorAll(".alert-text")).map((row) => row.textContent);

  await vi.waitFor(() => expect(texts()).toHaveLength(1));
  expect(texts()[0]).toContain("Connected to example.com (203.0.113.7), port 443, TCP, Canada.");
  button("Load more").click();
  await vi.waitFor(() => expect(texts()).toHaveLength(2));
  expect(texts()[1]).toContain("Sent 1.0 KiB to cdn.example.com and received 2.0 KiB");
  button("Load more").click();
  await vi.waitFor(() =>
    expect(vi.mocked(invoke)).toHaveBeenLastCalledWith("search_history", { query: expect.objectContaining({ offset: 3 }) }),
  );
  await vi.waitFor(() => expect(button("Load more")).toBeDefined());
  expect(texts()).toHaveLength(2);

  expect(button("Export alerts")).toBeDefined();
  button("Connections").click();
  await vi.waitFor(() => expect(texts()).toHaveLength(1));
  button("Export connections").click();
  await vi.waitFor(() => expect(host.querySelector(".tool-note")?.textContent).toContain("Saved 1 connection to"));
  expect(vi.mocked(invoke)).toHaveBeenCalledWith("save_download", expect.objectContaining({ name: "iris-connections.csv" }));
});
