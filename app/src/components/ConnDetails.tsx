import { createEffect, createMemo, createResource, createSignal, For, onMount, Show } from "solid-js";
import { invoke, openUrl } from "../lib/host";
import { Icon } from "./Icon";
import { closeOnEscape } from "../lib/escape";
import { engine, fetchEnrichment, type Annotation, type Conn } from "../lib/engine";

// the connection detail drawer: properties and tools for one connection
export function ConnDetails(props: {
  app: string;
  conn: Conn;
  onClose: () => void;
  /** takes the focus on close when the row that opened this has gone */
  fallbackFocus?: () => HTMLElement | undefined;
}) {
  // the name Iris saw this address looked up as, from the engine's DNS log;
  // Iris never sends a lookup of its own. offline or unknown shows the address
  const [loggedName] = createResource(
    () => (props.conn.host ? undefined : props.conn.remote.addr),
    (ip) =>
      invoke<Array<string | null>>("host_names", { addrs: [ip] })
        .then((names) => names[0] ?? null)
        .catch(() => null),
  );
  // pull any cached engine annotations for this endpoint; live pushes keep the
  // store current while the drawer is open
  createEffect(() => {
    fetchEnrichment([props.conn.remote.addr]);
  });
  const opener = document.activeElement;
  let panel: HTMLElement | undefined;
  let closeButton!: HTMLButtonElement;
  onMount(() => closeButton.focus());
  const close = () => {
    // Kill disables itself, which drops the focus to the page
    const active = document.activeElement;
    const returnFocus = active === document.body || panel?.contains(active);
    props.onClose();
    if (returnFocus) (opener instanceof HTMLElement && opener.isConnected ? opener : props.fallbackFocus?.())?.focus();
  };
  closeOnEscape(() => panel, close);

  // once the connection ends the store may drop its address; keep what is on screen
  const annotations = createMemo<Annotation[]>((shown) => engine.annotationsFor(props.conn.remote.addr) ?? shown, []);
  const annText = (a: Annotation): string => {
    if ("Text" in a.value) return a.value.Text;
    if ("Badge" in a.value) return a.value.Badge;
    return a.value.Link.label;
  };
  // plugin-supplied links are only ever opened as http(s); a plugin cannot drive
  // the system handler to file:, custom-scheme, or javascript: targets
  const openExternal = (raw: string) => {
    try {
      const url = new URL(raw);
      if (url.protocol === "http:" || url.protocol === "https:") void openUrl(url.href);
    } catch {
      /* not a usable url */
    }
  };
  const annClick = (a: Annotation) => {
    if ("Link" in a.value) openExternal(a.value.Link.url);
  };

  const [killed, setKilled] = createSignal(false);
  const [killErr, setKillErr] = createSignal("");
  const remote = () => `${props.conn.remote.addr}:${props.conn.remote.port}`;
  const [copyMsg, setCopyMsg] = createSignal("");
  const copy = async () => {
    setCopyMsg("");
    try {
      await navigator.clipboard.writeText(remote());
      setCopyMsg("Address copied.");
    } catch {
      setCopyMsg("Could not copy the address. Select it above to copy it yourself.");
    }
  };
  const whois = () =>
    openUrl(`https://who.is/whois-ip/ip-address/${encodeURIComponent(props.conn.remote.addr)}`);
  const virustotal = () =>
    openUrl(
      props.conn.host
        ? `https://www.virustotal.com/gui/domain/${encodeURIComponent(props.conn.host)}`
        : `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(props.conn.remote.addr)}`,
    );
  const kill = async () => {
    setKillErr("");
    try {
      await invoke("kill_connection", {
        localPort: props.conn.local_port,
        remoteAddr: props.conn.remote.addr,
        remotePort: props.conn.remote.port,
      });
      setKilled(true);
    } catch (e) {
      setKillErr(String(e));
    }
  };

  const row = (k: string, v: unknown) => (
    <div class="prow">
      <span class="pk">{k}</span>
      <span class="pv">{v as string}</span>
    </div>
  );

  return (
    <aside class="details" ref={panel} aria-labelledby="conn-title">
      <div class="details-head">
        <span class="dir">{props.conn.direction === "outbound" ? "↗" : "↘"}</span>
        <div class="titles">
          <h3 id="conn-title">{props.conn.direction === "outbound" ? "Outgoing" : "Incoming"} connection</h3>
          <span class="sub">{props.app.split(/[\\/]/).pop()}</span>
        </div>
        <button ref={closeButton} class="iconbtn" onClick={close} aria-label="close">
          <Icon name="x" />
        </button>
      </div>

      <div class="props">
        <div class="plabel">Connection properties</div>
        {row("Protocol", props.conn.remote.protocol.toUpperCase())}
        {row("Host", props.conn.host ?? loggedName() ?? props.conn.remote.addr)}
        {row("Local port", `:${props.conn.local_port}`)}
        {row("Remote address", props.conn.remote.addr)}
        {row("Remote port", props.conn.remote.port)}
        <For each={annotations()}>
          {(a) => (
            <div class="prow" classList={{ warn: a.severity === "warn", danger: a.severity === "danger" }}>
              <span class="pk">{a.label}</span>
              <Show
                when={"Link" in a.value}
                fallback={<span class="pv">{annText(a)}</span>}
              >
                <button class="pv linklike" onClick={() => annClick(a)}>{annText(a)}</button>
              </Show>
            </div>
          )}
        </For>
        {row("State", props.conn.state)}
      </div>

      <div class="tools">
        <div class="plabel">Tools</div>
        <div class="tool-row">
          <button class="btn" onClick={copy}>Copy address</button>
          <button class="btn" onClick={whois}>Whois</button>
          <button class="btn" onClick={virustotal}>VirusTotal</button>
          <button class="btn" data-variant="danger" onClick={kill} disabled={killed()}>
            <Icon name="power" /> {killed() ? "Killed" : "Kill connection"}
          </button>
        </div>
        <div classList={{ "tool-note": !!copyMsg() }} role="status">{copyMsg()}</div>
        <Show when={killErr()}>
          <div class="tool-err">{killErr()}</div>
        </Show>
      </div>
    </aside>
  );
}
