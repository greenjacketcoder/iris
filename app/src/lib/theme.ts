import { createSignal, createEffect, onCleanup, type Accessor } from "solid-js";
import { invoke, listen } from "./host";

export type ThemePref = "system" | "dark" | "light";
const KEY = "iris-theme";
const ORDER: ThemePref[] = ["system", "dark", "light"];

const isPref = (value: unknown): value is ThemePref => value === "dark" || value === "light" || value === "system";

function resolve(pref: ThemePref): "dark" | "light" {
  if (pref === "system") {
    return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  return pref;
}

function savedPref(): ThemePref {
  try {
    const value = localStorage.getItem(KEY);
    if (isPref(value)) return value;
  } catch {
    /* ignore */
  }
  return "system";
}

// paint the document in `pref`, following the OS while it is "system"
function followTheme(pref: Accessor<ThemePref>) {
  createEffect(() => {
    const p = pref();
    const mql = window.matchMedia("(prefers-color-scheme: light)");
    const apply = () => {
      document.documentElement.dataset.theme = resolve(p);
    };
    apply();
    if (p === "system") {
      mql.addEventListener("change", apply);
      onCleanup(() => mql.removeEventListener("change", apply));
    }
  });
}

// theme preference + resolved value, persisted so the index.html pre-paint
// script picks the right background on next cold start (no flash). the cards
// window is told of each change, since it lives apart from this page.
export function createTheme() {
  const [pref, setPref] = createSignal<ThemePref>(savedPref());
  createEffect(() => {
    const p = pref();
    try {
      localStorage.setItem(KEY, p);
    } catch {
      /* ignore */
    }
    void invoke("theme_changed", { pref: p }).catch(() => undefined);
  });
  followTheme(pref);
  const cycle = () => setPref((p) => ORDER[(ORDER.indexOf(p) + 1) % ORDER.length]);
  return { pref, cycle } as const;
}

// the cards window: the saved theme, then whatever the main window switches to
export function useCardTheme() {
  const [pref, setPref] = createSignal<ThemePref>(savedPref());
  followTheme(pref);
  const pending = listen<string>("theme-changed", ({ payload }) => {
    if (isPref(payload)) setPref(payload);
  }).catch(() => () => undefined);
  onCleanup(() => void pending.then((unlisten) => unlisten()));
  return pref;
}
