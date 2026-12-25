import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { invoke } from "../lib/host";
import { logUnlessOffline } from "../lib/errors";
import { Icon } from "../components/Icon";
import { RestoreInternet } from "../components/RestoreInternet";
import { Backup } from "./Backup";
import { QuietLocalhost } from "./QuietLocalhost";
import { CardTiming } from "./CardTiming";
import { Diagnostics, HistorySettings } from "./HistorySettings";
import { restores } from "../lib/backup";
import { engine, engineTask, setEngineTask } from "../lib/engine";
import { checkNow } from "../lib/updater";
import { profileState, refreshProfiles, saveProfiles, withNetwork, type Profile } from "../lib/profiles";
import type { FirewallMode } from "../lib/rules";
import { GB, quota, setQuota } from "../lib/quota";
import {
  rateUnits,
  setRateUnits,
  setShowNotifications,
  showNotifications,
  infoCards,
  setInfoCard,
  setTrayGraph,
  trayGraph,
  saving,
  type InfoKind,
  type RateUnits,
} from "../lib/settings";

const CARD_KINDS: { id: InfoKind; name: string; desc: string }[] = [
  { id: "new_app", name: "First-seen apps", desc: "An app reaches the network for the first time." },
  { id: "suspicious", name: "Suspicious behaviour", desc: "A known-bad port, regular check-ins to one server, odd DNS lookups, or traffic far above an app's usual." },
  { id: "threat", name: "Threat-feed hits", desc: "An app reached an address or looked up a name a threat feed lists." },
  { id: "dns", name: "DNS server changes", desc: "The DNS servers set on a network adapter changed." },
  { id: "proxy", name: "Proxy changes", desc: "The system or your user proxy settings changed." },
  { id: "watch", name: "Other watcher alerts", desc: "An app changed on disk, a traffic spike, a new destination or a new gateway." },
  { id: "quota", name: "Data quotas", desc: "An app spent its quota and is blocked or slowed until the period resets." },
  { id: "caps", name: "Download limits paused", desc: "An anti-cheat started, so download limits stepped aside." },
  { id: "plugin", name: "Plugin alerts", desc: "Messages raised by installed plugins." },
];

const MODE_OPTS: { id: FirewallMode; label: string }[] = [
  { id: "ask", label: "Ask" },
  { id: "notify", label: "Allow and notify" },
  { id: "lockdown", label: "Lockdown" },
];

const MODE_DESC: Record<FirewallMode, string> = {
  ask: "A new app stays blocked until you allow it from its prompt.",
  notify: "A new app connects right away and Iris tells you afterwards. Allow and Block prompts appear only in Ask.",
  lockdown: "Every connection off this machine is blocked, whatever the rules say.",
};

const UNIT_OPTS: { id: RateUnits; label: string }[] = [
  { id: "bytes", label: "Bytes/s" },
  { id: "bits", label: "Bits/s" },
];

export function Settings() {
  const [atLogin, setAtLogin] = createSignal(false);
  const [planErr, setPlanErr] = createSignal("");
  const planResetDay = () => quota.plan()?.limit.reset_day ?? 1;
  const savePlan = async (capGb: number, resetDay: number) => {
    const reset_day = Math.min(28, Math.max(1, Math.round(resetDay)));
    const limit = capGb > 0 ? { period: "month" as const, bytes: Math.round(capGb * GB), reset_day } : null;
    try {
      await setQuota(null, limit);
      setPlanErr("");
    } catch (error) {
      setPlanErr(String(error));
    }
  };
  const [busy, setBusy] = createSignal("");
  const working = () => !!busy() || !!engineTask();
  const [update, setUpdate] = createSignal("");
  const [svcMsg, setSvcMsg] = createSignal("");
  const [granted, setGranted] = createSignal<boolean>();
  const [grantMsg, setGrantMsg] = createSignal("");
  const [mode, setMode] = createSignal<FirewallMode>();
  const [modeMsg, setModeMsg] = createSignal("");

  const readMode = async () => {
    try {
      setMode(await invoke<FirewallMode>("firewall_mode"));
    } catch (error) {
      logUnlessOffline("firewall_mode", error);
    }
  };
  // now, after a settings file is restored, and when the engine comes back: a
  // profile change saves the whole list, so an old copy would undo the file's
  createEffect(on([restores, engine.online], () => {
    void readMode();
    void refreshProfiles();
  }));

  createEffect(() => {
    const live = engine.tick()?.mode;
    if (live) setMode(live);
  });

  const [profileName, setProfileName] = createSignal("");
  const [profileMsg, setProfileMsg] = createSignal("");
  const changeProfiles = async (profiles: Profile[], manual: string | null) => {
    if (working()) return;
    setBusy("profiles");
    setProfileMsg("");
    try {
      await saveProfiles(profiles, manual);
    } catch (error) {
      setProfileMsg(String(error));
    }
    await readMode();
    setBusy("");
  };
  const profiles = () => profileState()?.profiles ?? [];
  const manual = () => profileState()?.manual ?? null;
  const addProfile = () => {
    const name = profileName().trim();
    const network = profileState()?.network;
    if (!name) return;
    if (profiles().some((profile) => profile.name === name)) {
      setProfileMsg(`There is already a profile named ${name}.`);
      return;
    }
    const added = [...profiles(), { name, networks: [] }];
    setProfileName("");
    void changeProfiles(network ? withNetwork(added, name, network) : added, manual());
  };
  const setProfileMode = (name: string, next: FirewallMode | undefined) =>
    changeProfiles(
      profiles().map((profile) => (profile.name === name ? { ...profile, mode: next } : profile)),
      manual(),
    );

  const chooseMode = async (next: FirewallMode) => {
    if (next === mode() || working()) return;
    setBusy("mode");
    setModeMsg("");
    try {
      await invoke("set_firewall_mode", { mode: next });
    } catch (error) {
      setModeMsg(String(error));
    }
    await readMode();
    setBusy("");
  };

  const readGrant = async () => {
    try {
      setGranted(await invoke<boolean>("rule_grant"));
    } catch (error) {
      logUnlessOffline("rule_grant", error);
    }
  };
  // now, and again whenever the engine comes back
  createEffect(on(engine.online, () => void readGrant()));

  onMount(async () => {
    try {
      setAtLogin(await invoke<boolean>("get_launch_at_login"));
    } catch {
      /* non-windows or unreadable */
    }
  });

  const toggleGrant = async () => {
    const next = !granted();
    setBusy("grant");
    setGrantMsg("");
    try {
      await invoke("set_rule_grant", { granted: next });
      // trust the engine's answer over the optimistic one: the grant names a
      // specific account, and only the engine can say whether it matched
      await readGrant();
    } catch (error) {
      setGrantMsg(String(error));
    }
    setBusy("");
  };

  // the last switch that could not be saved, and why
  const [unsaved, setUnsaved] = createSignal<{ name: string; why: string }>();
  const flip = async (name: string, save: () => Promise<void>) => {
    setUnsaved(undefined);
    try {
      await save();
    } catch (error) {
      setUnsaved({ name, why: String(error) });
    }
  };
  const unsavedNote = (name: string) => (
    <Show when={unsaved()?.name === name}>
      <span class="set-desc" role="alert">Could not save this: {unsaved()?.why}</span>
    </Show>
  );
  const saveLogin = async () => {
    const enabled = !atLogin();
    await invoke("set_launch_at_login", { enabled });
    setAtLogin(enabled);
  };

  const runService = async (cmd: "install_service" | "uninstall_service", task: "install" | "uninstall") => {
    setEngineTask(task);
    setSvcMsg("");
    try {
      await invoke(cmd);
      setSvcMsg(cmd === "install_service" ? "Engine installed." : "Engine removed.");
    } catch (e) {
      setSvcMsg(String(e));
    }
    setEngineTask("");
  };

  const check = async () => {
    setUpdate("Checking…");
    setUpdate(await checkNow());
  };

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Settings</h2>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Display</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Throughput units</span>
            <span class="set-desc">How rates are shown across the app. Totals stay in bytes.</span>
          </div>
          <div class="seg" role="group" aria-label="throughput units">
            <For each={UNIT_OPTS}>
              {(o) => (
                <button classList={{ on: rateUnits() === o.id }} aria-pressed={rateUnits() === o.id} onClick={() => setRateUnits(o.id)}>
                  {o.label}
                </button>
              )}
            </For>
          </div>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Notifications</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Info cards</span>
            <span class="set-desc">Raise a passing card for alerts that need no answer. Allow and Block prompts appear only in Ask mode, and always show there.</span>
            {unsavedNote("Info cards")}
          </div>
          <button
            class="rocker"
            role="switch"
            aria-checked={showNotifications()}
            aria-label="Info cards"
            aria-disabled={saving()}
            onClick={() => void flip("Info cards", () => setShowNotifications(!showNotifications()))}
          >
            <span class="knob" />
          </button>
        </div>
        <Show when={showNotifications()}>
          <For each={CARD_KINDS}>
            {(kind) => (
              <div class="set-row sub">
                <div class="set-meta">
                  <span class="set-name">{kind.name}</span>
                  <span class="set-desc">{kind.desc}</span>
                  {unsavedNote(kind.name)}
                </div>
                <button
                  class="rocker"
                  role="switch"
                  aria-checked={infoCards()[kind.id]}
                  aria-label={kind.name}
                  aria-disabled={saving()}
                  onClick={() => void flip(kind.name, () => setInfoCard(kind.id, !infoCards()[kind.id]))}
                >
                  <span class="knob" />
                </button>
              </div>
            )}
          </For>
        </Show>
        <CardTiming />
        <QuietLocalhost />
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Live graph in the tray</span>
            <span class="set-desc">Draw download and upload into the tray icon; hover it for the current rates.</span>
            {unsavedNote("Live graph in the tray")}
          </div>
          <button
            class="rocker"
            role="switch"
            aria-checked={trayGraph()}
            aria-label="Live graph in the tray"
            aria-disabled={saving()}
            onClick={() => void flip("Live graph in the tray", () => setTrayGraph(!trayGraph()))}
          >
            <span class="knob" />
          </button>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Firewall</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">New applications</span>
            <span class="set-desc">
              {MODE_DESC[mode() ?? "notify"]} The tray menu switches this too.
              <Show when={profiles().find((profile) => profile.name === profileState()?.active)?.mode}>
                {" "}The {profileState()?.active} profile sets this mode while it is active; lockdown still overrides it.
              </Show>
            </span>
            <Show when={modeMsg()}><span class="set-desc">{modeMsg()}</span></Show>
          </div>
          <div class="seg" role="group" aria-label="Firewall mode">
            <For each={MODE_OPTS}>
              {(option) => (
                <button
                  classList={{ on: mode() === option.id }}
                  aria-pressed={mode() === option.id}
                  disabled={busy() === "mode" || mode() === undefined}
                  onClick={() => void chooseMode(option.id)}
                >
                  {option.label}
                </button>
              )}
            </For>
          </div>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Network profiles</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">This network</span>
            <span class="set-desc">
              {profileState()?.network?.label ?? "No default route right now."}
              {profileState()?.active ? ` Profile in force: ${profileState()?.active}.` : " No profile matches it."}
            </span>
            <Show when={profileMsg()}><span class="set-desc">{profileMsg()}</span></Show>
          </div>
          <label class="field">
            <input
              aria-label="New profile name"
              placeholder="Profile for this network"
              value={profileName()}
              onInput={(event) => setProfileName(event.currentTarget.value)}
              onKeyDown={(event) => event.key === "Enter" && addProfile()}
            />
          </label>
          <button class="btn" disabled={busy() === "profiles" || !profileName().trim()} onClick={addProfile}>Add</button>
        </div>
        <For each={profiles()}>
          {(profile) => (
            <div class="set-row">
              <div class="set-meta">
                <span class="set-name">
                  {profile.name}
                  <Show when={profileState()?.active === profile.name}> · active</Show>
                </span>
                <span class="set-desc">
                  {profile.networks.length ? profile.networks.map((network) => network.label).join(", ") : "no networks yet"}
                </span>
              </div>
              <div class="seg" role="group" aria-label={`${profile.name} mode`}>
                <For each={[undefined, ...MODE_OPTS.map((option) => option.id)]}>
                  {(option) => (
                    <button
                      classList={{ on: (profile.mode ?? undefined) === option }}
                      aria-pressed={(profile.mode ?? undefined) === option}
                      disabled={busy() === "profiles"}
                      onClick={() => void setProfileMode(profile.name, option)}
                    >
                      {option ? MODE_OPTS.find((choice) => choice.id === option)?.label : "Global mode"}
                    </button>
                  )}
                </For>
              </div>
              <Show when={profileState()?.network && !profile.networks.some((network) => network.key === profileState()?.network?.key)}>
                <button
                  class="btn"
                  disabled={busy() === "profiles"}
                  onClick={() => void changeProfiles(withNetwork(profiles(), profile.name, profileState()!.network!), manual())}
                >
                  Use here
                </button>
              </Show>
              <button
                class="btn"
                classList={{ on: manual() === profile.name }}
                aria-pressed={manual() === profile.name}
                disabled={busy() === "profiles"}
                title="Keep this profile active on every network until unpinned"
                onClick={() => void changeProfiles(profiles(), manual() === profile.name ? null : profile.name)}
              >
                {manual() === profile.name ? "Unpin" : "Pin"}
              </button>
              <button
                class="iconbtn"
                aria-label={`Delete ${profile.name}`}
                disabled={busy() === "profiles"}
                onClick={() =>
                  void changeProfiles(
                    profiles().filter((other) => other.name !== profile.name),
                    manual() === profile.name ? null : manual(),
                  )
                }
              >
                <Icon name="x" />
              </button>
            </div>
          )}
        </For>
      </div>

      <div class="set-group">
        <div class="set-section">Rule changes</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Change rules without asking</span>
            <span class="set-desc">
              Authorize this account once so blocking or allowing an app stops prompting for
              elevation. Turning it back off asks once more, then restores the prompt every time.
            </span>
            <Show when={grantMsg()}><span class="set-desc">{grantMsg()}</span></Show>
          </div>
          {/* an unread setting must not look like one that is off */}
          <Show when={granted() !== undefined} fallback={<span class="set-status">Not available</span>}>
            <button
              class="rocker"
              role="switch"
              aria-checked={granted()}
              aria-label="Change rules without asking"
              disabled={busy() === "grant"}
              onClick={() => void toggleGrant()}
            >
              <span class="knob" />
            </button>
          </Show>
        </div>
      </div>

      <Backup />

      <div class="set-group">
        <div class="set-section">Data plan</div>
        <Show when={planErr()}>
          <div class="tool-err">{planErr()}</div>
        </Show>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Monthly cap</span>
            <span class="set-desc">Set a cap to track usage against and get warned near the limit. 0 turns it off.</span>
          </div>
          <label class="num-field">
            <input
              type="number"
              min="0"
              step="1"
              aria-label="Monthly data cap in gigabytes"
              value={(quota.plan()?.limit.bytes ?? 0) / GB}
              onChange={(e) => savePlan(Number(e.currentTarget.value) || 0, planResetDay())}
            />
            <span class="unit">GB</span>
          </label>
        </div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Resets on day</span>
            <span class="set-desc">Day of the month the billing period restarts (1 to 28).</span>
          </div>
          <label class="num-field">
            <input
              type="number"
              min="1"
              max="28"
              step="1"
              aria-label="Billing reset day"
              value={planResetDay()}
              disabled={!quota.plan()}
              onChange={(e) => savePlan((quota.plan()?.limit.bytes ?? 0) / GB, Number(e.currentTarget.value) || 1)}
            />
          </label>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Startup</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Launch at login</span>
            <span class="set-desc">Start Iris in the tray when you sign in.</span>
            {unsavedNote("Launch at login")}
          </div>
          <button
            class="rocker"
            role="switch"
            aria-checked={atLogin()}
            aria-label="Launch at login"
            onClick={() => void flip("Launch at login", saveLogin)}
          >
            <span class="knob" />
          </button>
        </div>
      </div>

      <HistorySettings />

      <div class="set-group">
        <div class="set-section">Engine</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Background service</span>
            <span class="set-desc">
              The privileged engine that monitors and enforces rules, even with this window closed.
            </span>
          </div>
          <div class="set-status">
            <span class="lamp" classList={{ live: engine.online(), off: !engine.online() }} />
            {engine.online() ? `online · v${engine.version() ?? "?"}` : "offline"}
          </div>
        </div>
        <div class="set-actions">
          <button class="btn" disabled={working()} onClick={() => runService("install_service", "install")}>
            {engineTask() === "install" ? "Installing…" : "Install / repair"}
          </button>
          <button
            class="btn"
            data-variant="danger"
            disabled={working()}
            onClick={() => runService("uninstall_service", "uninstall")}
          >
            {engineTask() === "uninstall" ? "Removing…" : "Uninstall"}
          </button>
          <RestoreInternet startLabel="Install / repair" />
          <Show when={svcMsg()}>
            <span class="set-msg">{svcMsg()}</span>
          </Show>
        </div>
      </div>

      <Diagnostics />

      <div class="set-group">
        <div class="set-section">About</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Iris</span>
            <span class="set-desc">
              Version {__APP_VERSION__}. Country data by DB-IP (CC-BY-4.0).
            </span>
          </div>
          <button class="btn" onClick={check}>
            <Icon name="download" /> Check for updates
          </button>
        </div>
        <Show when={update()}>
          <div class="set-actions">
            <span class="set-msg">{update()}</span>
          </div>
        </Show>
      </div>
    </section>
  );
}
