import { createComputed, createEffect, createMemo, createSignal, For, lazy, onMount, Show, Suspense } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { bytes } from "../lib/format";
import { invoke } from "../lib/host";
import { persisted } from "../lib/persist";
import codes from "./countries.json";
import world from "./world.json";

const Globe = lazy(() => import("./Globe"));

export interface Destination {
  country?: string;
  scope?: string;
  app: string;
  path: string;
  host: string;
  /** what was measured over a period; an open connection counts as one instead */
  bytes?: { sent: number; recv: number };
}

const shapes = Object.entries(world);
const places = Object.keys(world).sort((a, b) => a.localeCompare(b));
const noLines = "none";
const unknown = "Unknown location";
const thisPc = "This PC";
const localNetwork = "Local network";
const localScopes: Record<string, string> = {
  Loopback: thisPc,
  "Private network": localNetwork,
  "Link-local": localNetwork,
  Multicast: localNetwork,
};
// places with no country, in the order the list shows them
const offMap: Record<string, string> = {
  [thisPc]: "Programs on this PC talking to each other",
  [localNetwork]: "Devices on your network or VPN",
  [unknown]: "Internet addresses with no known country",
};

const size = (item: Destination) => item.bytes ? item.bytes.sent + item.bytes.recv : 1;

export default function NetworkMap(props: {
  /** the open connections, or with `measured` the traffic of a period */
  connections: Destination[];
  measured?: boolean;
}) {
  const [shape, setShape] = persisted<"flat" | "globe">("activity.map", "flat");
  // where the lines on the globe start: "" is the country set in Windows
  const [start, setStart] = persisted("activity.map.start", "");
  const [windowsCountry, setWindowsCountry] = createSignal<string>();
  onMount(async () => {
    const code = await invoke<string>("windows_country").catch(() => "");
    setWindowsCountry((codes as Record<string, string>)[code] ?? "");
  });
  const [selected, select] = createSignal("");
  const [hover, setHover] = createSignal("");
  // the caller builds the list anew on every read
  const connections = createMemo(() => props.connections);
  const groups = createMemo(() => {
    const countries = new Map<string, { items: Destination[]; size: number }>();
    for (const item of connections()) {
      const known = item.country && item.country !== "Undefined" ? item.country : unknown;
      const name = localScopes[item.scope ?? ""] ?? known;
      const group = countries.get(name) ?? { items: [], size: 0 };
      group.items.push(item);
      group.size += size(item);
      countries.set(name, group);
    }
    return countries;
  });
  const count = (name: string) => groups().get(name)?.size ?? 0;
  const all = () => [...groups().values()].reduce((sum, group) => sum + group.size, 0);
  const amount = (total: number) => props.measured ? bytes(total) : String(total);
  const about = (total: number) => props.measured ? bytes(total) : `${total} active`;
  const countries = createMemo(() => [...groups().keys()].filter((name) => !(name in offMap))
    .sort((a, b) => count(b) - count(a) || a.localeCompare(b)));
  const others = createMemo(() => Object.keys(offMap).filter(count));
  const names = createMemo(() => [...countries(), ...others()]);
  const local = () => count(thisPc) + count(localNetwork);
  const peak = createMemo(() => count(countries().find((n) => Object.hasOwn(world, n)) ?? ""));
  const weight = (total: number) => Math.min(100, 45 + 55 * total / peak());
  const current = createMemo(() => count(selected()) ? selected() : "");
  createEffect(() => {
    if (selected() && !count(selected())) select("");
    if (hover() && !count(hover())) setHover("");
  });
  const focus = createMemo(() => current() || hover());
  const toggle = (name: string) => {
    setHover("");
    select(current() === name ? "" : name);
  };
  const details = createMemo(() => {
    const rows = new Map<string, Destination & { count: number }>();
    for (const item of groups().get(current())?.items ?? []) {
      const key = item.path + "\0" + item.host;
      const row = rows.get(key);
      if (row) row.count += size(item);
      else rows.set(key, { ...item, count: size(item) });
    }
    return [...rows.values()].sort((a, b) => b.count - a.count);
  });
  // Re-ranking moves the focused button and selecting replaces it, and both drop
  // keyboard focus. Note it before the list changes and put it back after.
  let list: HTMLDivElement | undefined;
  let held: Element | null = null;
  createComputed(() => {
    names();
    current();
    held = list?.contains(document.activeElement) ? document.activeElement : null;
  });
  createEffect<string>((last) => {
    const order = names();
    const country = current();
    if (held && document.activeElement !== held) {
      const buttons = list!.querySelectorAll("button");
      const target = held.isConnected ? held as HTMLElement : buttons[country ? 0 : order.indexOf(last)];
      (target ?? list!).focus({ preventScroll: true });
    }
    return country;
  }, "");
  const note = (name: string) => {
    if (!props.measured) return offMap[name];
    const total = (way: "sent" | "recv") => groups().get(name)!.items.reduce((sum, item) => sum + (item.bytes?.[way] ?? 0), 0);
    const about = name === unknown ? "No known country, or saved before Iris 0.7.2" : offMap[name];
    return [`↓ ${bytes(total("recv"))} ↑ ${bytes(total("sent"))}`, about].filter(Boolean).join(" · ");
  };
  const place = (name: string) => (
    <button onClick={() => toggle(name)} onMouseEnter={() => setHover(name)} onMouseLeave={() => setHover("")}>
      <span>{name}<Show when={count(name) && note(name)}>{(text) => <small>{text()}</small>}</Show></span><strong>{amount(count(name))}</strong>
    </button>
  );
  return (
    <div class="network-map">
      <div class="map-plot">
        <div class="map-head">
          <div class="map-caption">
            {focus() || "All locations"} · {about(focus() ? count(focus()) : all())}
            {!focus() && local() ? ` · ${amount(local())} local` : ""}
          </div>
          <div class="seg" role="group" aria-label="Map shape">
            <button classList={{ on: shape() === "globe" }} aria-pressed={shape() === "globe"} onClick={() => setShape("globe")}>Globe</button>
            <button classList={{ on: shape() !== "globe" }} aria-pressed={shape() !== "globe"} onClick={() => setShape("flat")}>Flat</button>
          </div>
        </div>
        <Show when={shape() !== "globe"} fallback={
          <Suspense fallback={<div class="globe">Loading globe…</div>}>
            <Globe busy={countries().map((name) => [name, weight(count(name))])}
              from={start() || windowsCountry()} focus={focus()} selected={current()}
              onHover={setHover} onPick={toggle} />
          </Suspense>
        }>
          <svg viewBox="0 0 2200 980" preserveAspectRatio="xMidYMid meet" aria-hidden="true" onMouseLeave={() => setHover("")}>
            <For each={shapes}>{([name, d]) => {
              const total = createMemo(() => count(name));
              return <path d={d} fill-rule="evenodd"
                classList={{ busy: !!total(), chosen: focus() === name }}
                style={{ "--weight": total() ? weight(total()) + "%" : "0%" }}
                onMouseEnter={() => total() && setHover(name)}
                onMouseLeave={() => setHover("")}
                onClick={() => total() && toggle(name)}>
                <title>{name} · {about(total())}</title>
              </path>;
            }}</For>
          </svg>
        </Show>
        <div class="map-key">
          {props.measured ? "Less" : "Fewer"} <i /> More {props.measured ? "traffic" : "connections"} · Approximate locations
          {props.measured ? " · Excludes traffic inside this PC" : " · Earlier days are in Usage"}
          <Show when={shape() === "globe"}>
            <label>Lines from
              <span class="decision-select map-start">
                <select value={start()} onChange={(event) => setStart(event.currentTarget.value)}>
                  <option value="">{windowsCountry() || "Not set"} (Windows)</option>
                  <option value={noLines}>No lines</option>
                  <For each={places}>{(name) => <option value={name}>{name}</option>}</For>
                </select>
              </span>
            </label>
          </Show>
        </div>
      </div>
      <div class="map-list" ref={list} tabIndex={-1}>
        <Show when={current()} fallback={
          <Show when={names().length} fallback={<div>{props.measured ? "No traffic saved" : "No active connections"}</div>}>
            <For each={countries()}>{place}</For>
            <Show when={others().length}><div class="map-section">Not on the map</div></Show>
            <For each={others()}>{place}</For>
          </Show>
        }>
          <button class="map-back" onClick={() => select("")}>← All locations</button>
          <Key each={details()} by={(row) => row.path + "\0" + row.host}>{(row) =>
            <div title={row().path}><span>{row().app}<small>{row().host}</small></span><strong>{amount(row().count)}</strong></div>
          }</Key>
        </Show>
      </div>
    </div>
  );
}
