import { createComputed, createEffect, createMemo, createSignal, For, lazy, onMount, Show, Suspense } from "solid-js";
import { Key } from "@solid-primitives/keyed";
import { invoke } from "../lib/host";
import { persisted } from "../lib/persist";
import codes from "./countries.json";
import world from "./world.json";

const Globe = lazy(() => import("./Globe"));

interface Destination {
  country?: string;
  scope?: string;
  app: string;
  path: string;
  host: string;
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

export default function NetworkMap(props: { connections: Destination[] }) {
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
    const countries = new Map<string, Destination[]>();
    for (const item of connections()) {
      const name = item.country && item.country !== "Undefined" ? item.country : localScopes[item.scope ?? ""] ?? unknown;
      const group = countries.get(name);
      if (group) group.push(item);
      else countries.set(name, [item]);
    }
    return countries;
  });
  const count = (name: string) => groups().get(name)?.length ?? 0;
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
    for (const item of groups().get(current()) ?? []) {
      const key = item.path + "\0" + item.host;
      const row = rows.get(key);
      if (row) row.count++;
      else rows.set(key, { ...item, count: 1 });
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
  const place = (name: string) => (
    <button onClick={() => toggle(name)} onMouseEnter={() => setHover(name)} onMouseLeave={() => setHover("")}>
      <span>{name}<Show when={offMap[name]}><small>{offMap[name]}</small></Show></span><strong>{count(name)}</strong>
    </button>
  );
  return (
    <div class="network-map">
      <div class="map-plot">
        <div class="map-head">
          <div class="map-caption">
            {focus() || "All locations"} · {focus() ? count(focus()) : connections().length} active
            {!focus() && local() ? ` · ${local()} local` : ""}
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
                <title>{name} · {total()} active</title>
              </path>;
            }}</For>
          </svg>
        </Show>
        <div class="map-key">
          Fewer <i /> More connections · Approximate locations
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
          <Show when={names().length} fallback={<div>No active connections</div>}>
            <For each={countries()}>{place}</For>
            <Show when={others().length}><div class="map-section">Not on the map</div></Show>
            <For each={others()}>{place}</For>
          </Show>
        }>
          <button class="map-back" onClick={() => select("")}>← All locations</button>
          <Key each={details()} by={(row) => row.path + "\0" + row.host}>{(row) =>
            <div title={row().path}><span>{row().app}<small>{row().host}</small></span><strong>{row().count}</strong></div>
          }</Key>
        </Show>
      </div>
    </div>
  );
}
