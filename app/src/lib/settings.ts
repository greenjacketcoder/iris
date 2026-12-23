import { invoke, listen } from "./host";
import { createSignal } from "solid-js";
import { persisted } from "./persist";

// user preferences that live only in the UI. anything the engine must enforce
// (retention, autostart) goes through a command instead.

export type RateUnits = "bytes" | "bits";

// throughput display: bytes/s (MiB/s) or bits/s (Mbit/s, the way link speeds are
// usually quoted). totals always stay in bytes.
const [rateUnits, setRateUnits] = persisted<RateUnits>("settings.rateUnits", "bytes");

// which kinds of passing card show; decision prompts always do
export type InfoKind = "new_app" | "suspicious" | "threat" | "dns" | "proxy" | "watch" | "quota" | "caps" | "plugin";
type InfoCards = Record<InfoKind, boolean>;
const ALL_CARDS: InfoCards = {
  new_app: true,
  suspicious: true,
  threat: true,
  dns: true,
  proxy: true,
  watch: true,
  quota: true,
  caps: true,
  plugin: true,
};

// the rust host acts on these and saves them so they hold from boot with this
// webview closed; it owns them, and this module shows and edits its copy
interface HostPrefs {
  notifications: boolean;
  tray_graph: boolean;
  info_cards: InfoCards;
  // unix ms; zero or past means none
  quiet_until_ms?: number;
  snooze_until_ms?: number;
}
const [showNotifications, setNotificationsSignal] = createSignal(true);
// when the quiet first day and the card snooze end, in unix ms (0: not active)
const [quietUntil, setQuietUntil] = createSignal(0);
const [snoozeUntil, setSnoozeUntil] = createSignal(0);
const [infoCards, setInfoCardsSignal] = createSignal<InfoCards>(ALL_CARDS);
const [trayGraph, setTrayGraphSignal] = createSignal(true);

const host = <T>(command: string, args?: Record<string, unknown>): Promise<T | undefined> => {
  try {
    return invoke<T>(command, args).catch(() => undefined);
  } catch {
    /* host command unavailable (tests, plain browser) */
    return Promise.resolve(undefined);
  }
};

// a switch moves only once the host has saved it, and rejects when it has not.
// one save at a time: the card switches are all written together
const [saving, setSaving] = createSignal(false);
const save = async (command: string, args: Record<string, unknown>, apply: () => void) => {
  if (saving()) return;
  setSaving(true);
  try {
    await invoke(command, args);
    apply();
  } finally {
    setSaving(false);
  }
};
const setShowNotifications = (enabled: boolean) =>
  save("set_notifications_enabled", { enabled }, () => setNotificationsSignal(enabled));
const setInfoCard = (kind: InfoKind, enabled: boolean) => {
  const cards = { ...infoCards(), [kind]: enabled };
  return save("set_info_cards", { cards }, () => setInfoCardsSignal(cards));
};
const setTrayGraph = (enabled: boolean) => save("set_tray_graph", { enabled }, () => setTrayGraphSignal(enabled));

export type SnoozeSpan = "snooze-1h" | "snooze-8h" | "snooze-tomorrow" | "snooze-off";
const snoozeCards = async (span: SnoozeSpan) => {
  const until = await host<number>("snooze_cards", { span });
  if (until !== undefined) setSnoozeUntil(until);
};
const endQuietDay = () => {
  setQuietUntil(0);
  void host("end_quiet_day");
};
// the tray can snooze too, and a snooze ends on its own
try {
  void listen<number>("snooze-changed", ({ payload }) => setSnoozeUntil(payload)).catch(() => undefined);
} catch {
  /* host events unavailable (tests, plain browser) */
}

// webview-only keys from upstream 0.1.x, carried over once so an upgrade keeps them
const LEGACY_KEYS = ["settings.notifications", "settings.trayGraph", "settings.infoCards"];
const legacy = (key: string): unknown => {
  try {
    const raw = localStorage.getItem(key);
    return raw == null ? undefined : JSON.parse(raw);
  } catch {
    return undefined;
  }
};

void host<HostPrefs | null>("host_prefs").then((prefs) => {
  if (prefs === undefined) return;
  if (prefs) {
    setNotificationsSignal(prefs.notifications);
    setInfoCardsSignal({ ...ALL_CARDS, ...prefs.info_cards });
    setTrayGraphSignal(prefs.tray_graph);
    setQuietUntil(prefs.quiet_until_ms ?? 0);
    setSnoozeUntil(prefs.snooze_until_ms ?? 0);
  } else {
    // the host has saved nothing yet: carry over what 0.1.x kept here
    const notifications = legacy("settings.notifications");
    if (typeof notifications === "boolean") {
      setNotificationsSignal(notifications);
      void host("set_notifications_enabled", { enabled: notifications });
    }
    const cards = legacy("settings.infoCards");
    if (cards && typeof cards === "object") {
      const merged = { ...ALL_CARDS, ...(cards as Partial<InfoCards>) };
      setInfoCardsSignal(merged);
      void host("set_info_cards", { cards: merged });
    }
    const graph = legacy("settings.trayGraph");
    if (typeof graph === "boolean") {
      setTrayGraphSignal(graph);
      void host("set_tray_graph", { enabled: graph });
    }
  }
  try {
    for (const key of LEGACY_KEYS) localStorage.removeItem(key);
  } catch {
    /* storage unavailable */
  }
});


export {
  saving,
  rateUnits,
  setRateUnits,
  showNotifications,
  setShowNotifications,
  infoCards,
  setInfoCard,
  trayGraph,
  setTrayGraph,
  quietUntil,
  endQuietDay,
  snoozeUntil,
  snoozeCards,
};
