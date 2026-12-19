//! what the Settings diagnostics show and a bug report carries: the end of the
//! engine log, with the account names, profile paths, host names and SIDs a
//! log can hold removed before it leaves the engine.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// most of the log read back, and most lines kept from it
const TAIL_BYTES: u64 = 64 * 1024;
const TAIL_LINES: usize = 200;

/// file types a dotted word in the log may name, which are kept rather than
/// read as a host name
const FILE_TYPES: &[&str] = &[
    "exe", "dll", "sys", "log", "db", "json", "txt", "toml", "msi", "js", "cjs", "ps1", "ini", "dat", "tmp", "csv", "mmdb", "wal", "shm",
    "corrupt", "rs", "cfg", "bin",
];

/// the last lines of the engine log, redacted
pub fn log_tail(path: &Path) -> String {
    let read = || -> std::io::Result<(String, bool)> {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(TAIL_BYTES)))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok((String::from_utf8_lossy(&bytes).into_owned(), len > TAIL_BYTES))
    };
    match read() {
        Ok((text, cut)) => {
            // a read that starts mid-file starts mid-line too
            let lines: Vec<&str> = text.lines().skip(usize::from(cut)).collect();
            redact(&lines[lines.len().saturating_sub(TAIL_LINES)..].join("\n"), &secret_names())
        }
        Err(error) => format!("The engine log could not be read: {error}"),
    }
}

/// this PC's name and the account names that have a profile here
fn secret_names() -> Vec<String> {
    let mut names: Vec<String> = std::env::var("COMPUTERNAME").into_iter().collect();
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    if let Ok(entries) = std::fs::read_dir(format!("{drive}\\Users")) {
        names.extend(
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| !["Public", "Default", "Default User", "All Users"].contains(&name.as_str())),
        );
    }
    names.retain(|name| name.len() >= 2);
    names
}

/// `text` with profile paths cut to their file name, and the given names, SIDs
/// and host names replaced by placeholders
pub fn redact(text: &str, names: &[String]) -> String {
    redact_words(&redact_profile_paths(text), names)
}

/// `X:\Users\<name>\...\file` becomes `<profile>\...\file`
fn redact_profile_paths(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut rest = 0;
    let mut from = 0;
    while let Some(found) = lower[from..].find("users").map(|at| from + at) {
        from = found + 5;
        let bytes = lower.as_bytes();
        let separated = |at: usize| bytes.get(at).is_some_and(|b| *b == b'\\' || *b == b'/');
        // a drive letter, a colon, a separator, then "users" and a separator
        if found < 3 || !separated(found - 1) || bytes[found - 2] != b':' || !bytes[found - 3].is_ascii_alphabetic() || !separated(found + 5) {
            continue;
        }
        let start = found - 3;
        let end = text[found..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')).map_or(text.len(), |at| found + at);
        let file = text[start..end].rsplit(['\\', '/']).next().unwrap_or_default();
        out.push_str(&text[rest..start]);
        out.push_str("<profile>\\...\\");
        out.push_str(file);
        rest = end;
        from = end;
    }
    out.push_str(&text[rest..]);
    out
}

fn redact_words(text: &str, names: &[String]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        match replacement(word, names) {
            Some(placeholder) => out.push_str(&placeholder),
            None => out.push_str(word),
        }
        word.clear();
    };
    for c in text.chars() {
        if c.is_alphanumeric() || matches!(c, '.' | '-' | '_') {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

fn replacement(word: &str, names: &[String]) -> Option<String> {
    if names.iter().any(|name| name.eq_ignore_ascii_case(word)) {
        return Some("<name>".into());
    }
    if word.len() > 4 && word[..4].eq_ignore_ascii_case("S-1-") {
        return Some("<sid>".into());
    }
    let trimmed = word.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    let last = labels.last().copied().unwrap_or_default();
    let is_host = labels.len() >= 2
        && labels.iter().all(|label| !label.is_empty())
        && last.len() >= 2
        && last.chars().all(|c| c.is_ascii_alphabetic())
        && !FILE_TYPES.iter().any(|kind| kind.eq_ignore_ascii_case(last));
    is_host.then(|| format!("<host>{}", &word[trimmed.len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_removes_names_profile_paths_hosts_and_sids() {
        let names = vec!["DESKTOP-42".to_string(), "alex".to_string()];
        let line = "INFO new app C:\\Users\\Alex\\AppData\\Local\\app.exe on DESKTOP-42 for alex (S-1-5-21-1-2-3-1001) \
                    reached api.example.com. and cdn.example.org:443 from c:/users/alex/x.exe";
        let out = redact(line, &names);
        assert_eq!(
            out,
            "INFO new app <profile>\\...\\app.exe on <name> for <name> (<sid>) \
             reached <host>. and <host>:443 from <profile>\\...\\x.exe"
        );
    }

    #[test]
    fn redaction_keeps_file_names_versions_and_other_paths() {
        let line = "opened C:\\ProgramData\\Iris\\iris.db and rules.json, engine 0.3.0 at 192.0.2.1 in iris_store::history";
        assert_eq!(redact(line, &[]), line);
    }

    #[test]
    fn the_tail_keeps_the_last_whole_lines() {
        let dir = std::env::temp_dir().join(format!("iris-diag-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engine.log");
        let text: String = (0..5000).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&path, text).unwrap();
        let tail = log_tail(&path);
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), TAIL_LINES);
        assert_eq!(lines.last(), Some(&"line 4999"));
        assert!(log_tail(&dir.join("missing.log")).starts_with("The engine log could not be read"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
