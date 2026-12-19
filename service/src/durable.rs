//! crash-safe saving and loading of the engine's state files. a save is
//! flushed to disk before it replaces the old file, config files keep the
//! previous good copy as `.bak`, and a file that no longer parses is set aside
//! as `.corrupt` and replaced by its backup instead of silently reset.

use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// what a load found
#[derive(Debug, PartialEq)]
pub(crate) enum Loaded<T> {
    /// no file and no backup: a fresh install
    Missing,
    Ok(T),
    /// unreadable with no usable backup; the bad file was set aside
    Corrupt,
}

/// recoveries since the last [`take_notes`], for the engine to raise as alerts.
/// each reads as a sentence after "Iris"
static NOTES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// the recoveries noted since the last call
pub(crate) fn take_notes() -> Vec<String> {
    std::mem::take(&mut *NOTES.lock().unwrap_or_else(|error| error.into_inner()))
}

fn note(message: String) {
    tracing::error!("Iris {message}");
    NOTES.lock().unwrap_or_else(|error| error.into_inner()).push(message);
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn backup_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

fn parse<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read_to_string(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
        Ok(text) if text.trim().is_empty() => Err("the file is empty".into()),
        Ok(text) => serde_json::from_str(&text).map(Some).map_err(|error| error.to_string()),
    }
}

/// load a json state file, falling back to its last good backup when the file
/// is missing, empty, or no longer parses. `what` names it in the log and alert
pub(crate) fn load<T: DeserializeOwned>(path: &Path, what: &str) -> Loaded<T> {
    let error = match parse(path) {
        Ok(Some(value)) => return Loaded::Ok(value),
        Ok(None) => None,
        Err(error) => Some(error),
    };
    if let Some(error) = &error {
        tracing::error!("{what} ({}) is unreadable: {error}", path.display());
        let aside = with_suffix(path, ".corrupt");
        if let Err(error) = std::fs::rename(path, &aside) {
            tracing::error!("could not set aside the unreadable {what}: {error}");
        }
    }
    match parse(&backup_path(path)) {
        Ok(Some(value)) => {
            note(format!("found the {what} file damaged or missing and restored the last good copy."));
            Loaded::Ok(value)
        }
        _ if error.is_some() => {
            note(format!(
                "found the {what} file damaged with no good backup, and set it aside as {}.",
                with_suffix(path, ".corrupt").display()
            ));
            Loaded::Corrupt
        }
        _ => Loaded::Missing,
    }
}

/// [`load`], with the default for a fresh install or a lost file
pub(crate) fn load_or_default<T: DeserializeOwned + Default>(path: &Path, what: &str) -> T {
    match load(path, what) {
        Loaded::Ok(value) => value,
        Loaded::Missing | Loaded::Corrupt => T::default(),
    }
}

/// write a file through a flushed temp file and a write-through rename, so a
/// crash or power cut leaves either the old file or the new one, never a
/// truncated one
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = with_suffix(path, ".tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    replace(&tmp, path)
}

/// [`write_atomic`], keeping the file it replaces as the `.bak` that [`load`]
/// falls back to
pub(crate) fn write_with_backup(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    // only a file that parses is a good copy; a damaged one must not
    // overwrite the backup that would rescue it
    if matches!(parse::<serde_json::Value>(path), Ok(Some(_))) {
        std::fs::copy(path, backup_path(path))?;
    }
    write_atomic(path, bytes)
}

#[cfg(windows)]
fn replace(from: &Path, to: &Path) -> anyhow::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let wide = |path: &Path| -> Vec<u16> { path.as_os_str().encode_wide().chain([0]).collect() };
    let (from, to) = (wide(from), wide(to));
    unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }?;
    Ok(())
}

#[cfg(not(windows))]
fn replace(from: &Path, to: &Path) -> anyhow::Result<()> {
    std::fs::rename(from, to)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-durable-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_second_save_keeps_the_first_as_the_backup() {
        let dir = scratch("backup");
        let path = dir.join("state.json");
        write_with_backup(&path, b"[1]").unwrap();
        write_with_backup(&path, b"[2]").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"[2]");
        assert_eq!(std::fs::read(backup_path(&path)).unwrap(), b"[1]");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_empty_or_damaged_file_loads_its_backup_and_is_set_aside() {
        let dir = scratch("recover");
        let path = dir.join("state.json");
        for bad in [&b""[..], b"{not json"] {
            std::fs::write(backup_path(&path), b"[7]").unwrap();
            std::fs::write(&path, bad).unwrap();
            assert_eq!(load::<Vec<u32>>(&path, "test"), Loaded::Ok(vec![7]));
            assert_eq!(std::fs::read(with_suffix(&path, ".corrupt")).unwrap(), bad);
            assert!(!path.exists());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_file_with_no_backup_is_corrupt_and_a_missing_one_is_missing() {
        let dir = scratch("corrupt");
        let path = dir.join("state.json");
        assert_eq!(load::<Vec<u32>>(&path, "test"), Loaded::Missing);
        std::fs::write(&path, b"nope").unwrap();
        assert_eq!(load::<Vec<u32>>(&path, "test"), Loaded::Corrupt);
        assert!(with_suffix(&path, ".corrupt").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_file_does_not_replace_the_good_backup_on_save() {
        let dir = scratch("no-clobber");
        let path = dir.join("state.json");
        std::fs::write(backup_path(&path), b"[1]").unwrap();
        std::fs::write(&path, b"garbage").unwrap();
        write_with_backup(&path, b"[3]").unwrap();
        assert_eq!(std::fs::read(backup_path(&path)).unwrap(), b"[1]");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
