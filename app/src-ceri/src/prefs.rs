//! the few UI preferences the host itself acts on, saved beside the app config
//! so they hold from boot, before (or without) the main window ever opening

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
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
    if let Err(error) = write(&path, &prefs) {
        tracing::warn!("could not save host preferences: {error}");
    }
}

/// change a setting only if it can be saved; the error is for the settings page
pub fn save(change: impl FnOnce(&mut HostPrefs)) -> Result<(), String> {
    let path = path().ok_or("no settings folder was found")?;
    save_to(&path, &mut STATE.0.lock().unwrap_or_else(|error| error.into_inner()), change)
}

fn save_to(path: &Path, prefs: &mut HostPrefs, change: impl FnOnce(&mut HostPrefs)) -> Result<(), String> {
    let mut next = *prefs;
    change(&mut next);
    write(path, &next).map_err(|error| error.to_string())?;
    *prefs = next;
    Ok(())
}

fn write(path: &Path, prefs: &HostPrefs) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    std::fs::write(path, serde_json::to_vec(prefs)?)
}

#[cfg(test)]
mod tests {
    use super::{save_to, HostPrefs, InfoCards};

    #[test]
    fn missing_fields_keep_their_defaults() {
        let prefs: HostPrefs =
            serde_json::from_str(r#"{"tray_graph":false,"info_cards":{"new_app":false}}"#).unwrap();
        let info_cards = InfoCards { new_app: false, ..InfoCards::default() };
        assert_eq!(prefs, HostPrefs { tray_graph: false, info_cards, ..HostPrefs::default() });
    }

    #[test]
    fn a_setting_changes_only_once_it_is_saved() {
        let folder = std::env::temp_dir().join(format!("iris-prefs-{}", std::process::id()));
        let path = folder.join("host-prefs.json");
        let mut prefs = HostPrefs::default();
        // a file where the folder should be, so the save fails
        std::fs::write(&folder, "").unwrap();
        assert!(save_to(&path, &mut prefs, |prefs| prefs.tray_graph = false).is_err());
        assert!(prefs.tray_graph);

        std::fs::remove_file(&folder).unwrap();
        save_to(&path, &mut prefs, |prefs| prefs.tray_graph = false).unwrap();
        assert!(!prefs.tray_graph);
        assert_eq!(serde_json::from_slice::<HostPrefs>(&std::fs::read(&path).unwrap()).unwrap(), prefs);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
