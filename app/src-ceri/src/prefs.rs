//! the few UI preferences the host itself acts on, saved beside the app config
//! so they hold from boot, before (or without) the main window ever opening

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostPrefs {
    pub notifications: bool,
    pub tray_graph: bool,
    pub info_cards: InfoCards,
    /// the newest alert a card already covered; the launch backlog skips
    /// everything up to it, so unread alerts are announced once
    pub announced_through: i64,
    /// new-app cards stay quiet until then (unix ms): a fresh install's first
    /// day, when every app is new. zero for an install that predates it
    pub quiet_until_ms: u64,
    /// the one card explaining the quiet day has shown
    pub quiet_note_shown: bool,
    /// cards are snoozed until then (unix ms)
    pub snooze_until_ms: u64,
}

impl Default for HostPrefs {
    fn default() -> Self {
        HostPrefs {
            notifications: true,
            tray_graph: true,
            info_cards: InfoCards::default(),
            announced_through: 0,
            quiet_until_ms: 0,
            quiet_note_shown: false,
            snooze_until_ms: 0,
        }
    }
}

/// which kinds of alert raise a passing card; decisions always get theirs
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InfoCards {
    pub new_app: bool,
    pub watch: bool,
    pub quota: bool,
    pub caps: bool,
    pub plugin: bool,
    pub suspicious: bool,
    pub threat: bool,
    pub dns: bool,
    pub proxy: bool,
}

impl Default for InfoCards {
    fn default() -> Self {
        InfoCards {
            new_app: true,
            watch: true,
            quota: true,
            caps: true,
            plugin: true,
            suspicious: true,
            threat: true,
            dns: true,
            proxy: true,
        }
    }
}

#[derive(Default)]
pub struct PrefsState(Mutex<HostPrefs>);

static STATE: LazyLock<PrefsState> = LazyLock::new(PrefsState::default);

fn path() -> Option<PathBuf> {
    Some(ceri::dirs::config()?.join(crate::IDENTIFIER).join("host-prefs.json"))
}

/// the saved prefs, or the defaults when none are saved or the file is
/// unreadable. a first run, with nothing saved, starts the quiet first day
pub fn load() -> HostPrefs {
    let saved = path().and_then(|path| std::fs::read(path).ok());
    let first_run = saved.is_none() && path().is_some_and(|path| !path.exists());
    let prefs = saved.and_then(|json| serde_json::from_slice(&json).ok()).unwrap_or_default();
    *STATE.0.lock().unwrap_or_else(|error| error.into_inner()) = prefs;
    if first_run {
        update(|prefs| prefs.quiet_until_ms = crate::clock::now_ms() + crate::clock::DAY_MS);
    }
    current()
}

pub fn current() -> HostPrefs {
    *STATE.0.lock().unwrap_or_else(|error| error.into_inner())
}

/// the saved prefs for the settings page, or none before the host first saved any
pub fn host_prefs() -> Option<HostPrefs> {
    path().is_some_and(|path| path.exists()).then(current)
}

/// change and save the prefs; a failed write only costs the change at next boot
pub fn update(change: impl FnOnce(&mut HostPrefs)) {
    let mut prefs = STATE.0.lock().unwrap_or_else(|error| error.into_inner());
    let before = *prefs;
    change(&mut prefs);
    if *prefs == before {
        return;
    }
    let Some(path) = path() else {
        return;
    };
    let saved = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&path, serde_json::to_vec(&*prefs).unwrap_or_default()));
    if let Err(error) = saved {
        tracing::warn!("could not save host preferences: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::{HostPrefs, InfoCards};

    #[test]
    fn missing_fields_keep_their_defaults() {
        let prefs: HostPrefs =
            serde_json::from_str(r#"{"tray_graph":false,"info_cards":{"new_app":false}}"#).unwrap();
        let info_cards = InfoCards { new_app: false, ..InfoCards::default() };
        assert_eq!(prefs, HostPrefs { tray_graph: false, info_cards, ..HostPrefs::default() });
    }
}
