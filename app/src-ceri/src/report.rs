//! writes a generated text file (a CSV usage export, a JSON rule backup, a blocked
//! ranges list) into the user's Downloads folder and returns the path, so the UI can
//! then reveal it in the file manager. the UI builds the contents; this only decides
//! where it lands.

pub fn save_download(name: String, contents: String) -> Result<String, String> {
    let dir = ceri::dirs::downloads().ok_or_else(|| "could not locate the Downloads folder".to_string())?;
    let path = dir.join(safe_name(&name));
    std::fs::write(&path, contents).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

/// the filename to save under. the caller controls `name`; keep the write inside
/// Downloads and reject anything that could escape it, target an NTFS alternate data
/// stream, or drop a hidden control file. only the export formats the UI produces are
/// let through, so a stray or hostile name falls back to a fixed safe filename.
fn safe_name(name: &str) -> &str {
    let base = name.rsplit(['\\', '/']).next().unwrap_or_default();
    let ext_ok = std::path::Path::new(base)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ["csv", "json", "txt"].iter().any(|ok| ext.eq_ignore_ascii_case(ok)));
    let clean = !base.is_empty()
        && base != "."
        && !base.contains("..")
        && !base.contains(':')
        && !base.chars().any(char::is_control);
    if clean && ext_ok { base } else { "iris-export.csv" }
}

#[cfg(test)]
mod tests {
    use super::safe_name;

    #[test]
    fn the_names_the_ui_uses_are_kept() {
        for name in ["iris-blocked-ranges.txt", "iris-alerts.csv", "iris-usage-week.csv", "iris-rules.json"] {
            assert_eq!(safe_name(name), name);
        }
    }

    #[test]
    fn a_hostile_name_cannot_leave_downloads_or_change_type() {
        // only the last part of a path is used
        assert_eq!(safe_name(r"C:\Windows\System32\evil.txt"), "evil.txt");
        assert_eq!(safe_name("../../evil.txt"), "evil.txt");
        for name in [
            "",
            ".",
            "..",
            r"..\..",
            "folder/",
            "a..txt",
            "C:evil.txt",
            "evil.exe:stream.txt",
            "evil\n.txt",
            "evil\0.txt",
            "evil.exe",
            "evil.txt.exe",
            ".txt",
            "evil",
        ] {
            assert_eq!(safe_name(name), "iris-export.csv", "{name:?}");
        }
    }
}
