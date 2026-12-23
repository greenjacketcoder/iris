//! the delegated rule-management grant.
//!
//! rule mutations are privileged, so by default they are only accepted on the
//! admin channel, which costs an elevation prompt every time. that is correct
//! but unusable when blocking an app is a routine action. instead the user
//! elevates once to authorize a specific desktop account; the engine records
//! that authorization in its own state directory, which only SYSTEM and
//! administrators can write. afterwards the telemetry channel accepts rule
//! mutations, but only from a peer that is already proven to be that account in
//! the active console session, and only while the grant file says so.
//!
//! the grant is therefore a deliberate, revocable widening of the boundary, not
//! a hole: establishing or revoking it still requires elevation, and the file
//! backing it sits under the same protected ACL as the rules themselves.

use std::path::PathBuf;

fn grant_file() -> PathBuf {
    crate::paths::data_dir().join("rule-grant")
}

/// the account the grant names, in a form the platform can compare a live peer
/// against: the user's SID.
pub type Account = String;

/// whether `account` may change rules without elevating
pub fn allows(account: &Account) -> bool {
    match read() {
        Some(granted) => &granted == account,
        None => false,
    }
}

/// whether any grant is recorded at all, for the settings toggle
pub fn is_granted() -> bool {
    read().is_some()
}

fn read() -> Option<Account> {
    let raw = std::fs::read_to_string(grant_file()).ok()?;
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    Some(raw.to_string())
}

/// the on-disk form of an account, the inverse of what `read` parses
fn encode(account: &Account) -> String {
    account.clone()
}

/// record or clear the grant for `account`. only ever called from the elevated
/// admin channel.
pub fn set(account: &Account, granted: bool) -> std::io::Result<()> {
    let path = grant_file();
    if !granted {
        return match std::fs::remove_file(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        };
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // the state root's ACL already excludes non-administrators
    std::fs::write(&path, encode(account))
}

/// the user signed in to `session`. a grant names the session its request came
/// from, since that is the identity the telemetry peer will present later.
///
/// this deliberately does not use the caller's own identity. when the user is
/// not a local administrator, UAC elevates over the shoulder as a *different*
/// account, so the elevated one-shot's SID belongs to whoever approved the
/// prompt rather than whoever is using the machine, and the grant would name an
/// account that never connects. resolving the session inside the
/// service, which runs as SYSTEM, also means the account cannot be chosen by the
/// unprivileged caller through argv.
#[cfg(windows)]
pub fn account_of_session(session: u32) -> std::io::Result<Account> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
    use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;

    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        WTSQueryUserToken(session, &mut token).map_err(std::io::Error::other)?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let mut buffer = vec![0u8; needed as usize];
        let result = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut _),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        result.map_err(std::io::Error::other)?;
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        sid_to_string(user.User.Sid)
    }
}

/// the user at the desktop, if there is one to name
#[cfg(windows)]
pub fn desktop_account() -> Option<Account> {
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;

    let session = pick_session(unsafe { WTSGetActiveConsoleSessionId() }, &active_sessions().ok()?)?;
    account_of_session(session).ok()
}

/// the session whose user is at the desktop: the PC's own screen when it is in
/// use, else the only Remote Desktop session. with several and nobody at the
/// screen there is no telling them apart, so none is picked
fn pick_session(console: u32, active: &[u32]) -> Option<u32> {
    match active {
        _ if active.contains(&console) => Some(console),
        [only] => Some(*only),
        _ => None,
    }
}

/// the sessions with a user connected and signed in. over Remote Desktop the
/// console waits at its own sign-in screen, connected but not active
#[cfg(windows)]
fn active_sessions() -> std::io::Result<Vec<u32>> {
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW,
    };

    let mut sessions: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    unsafe {
        WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut sessions, &mut count)
            .map_err(std::io::Error::other)?;
        let active = std::slice::from_raw_parts(sessions, count as usize)
            .iter()
            .filter(|session| session.State == WTSActive)
            .map(|session| session.SessionId)
            .collect();
        WTSFreeMemory(sessions.cast());
        Ok(active)
    }
}

/// the SID of the user owning `pid`, for identifying a pipe peer. the engine
/// runs as SYSTEM, so it can open any client's token.
#[cfg(windows)]
pub fn sid_of_process(pid: u32) -> std::io::Result<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .map_err(std::io::Error::other)?;
        let mut token = windows::Win32::Foundation::HANDLE::default();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let _ = CloseHandle(process);
        opened.map_err(std::io::Error::other)?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let mut buffer = vec![0u8; needed as usize];
        let result = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut _),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        result.map_err(std::io::Error::other)?;
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        sid_to_string(user.User.Sid)
    }
}

#[cfg(windows)]
pub fn sid_to_string(sid: windows::Win32::Security::PSID) -> std::io::Result<String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

    unsafe {
        let mut text = windows::core::PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text).map_err(std::io::Error::other)?;
        let value = text.to_string().map_err(std::io::Error::other)?;
        let _ = LocalFree(Some(HLOCAL(text.0 as *mut _)));
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{active_sessions, encode, pick_session, Account};

    fn sample() -> Account {
        "S-1-5-21-1-2-3-1001".to_string()
    }

    fn other() -> Account {
        "S-1-5-21-1-2-3-1002".to_string()
    }

    /// the same parse `read` performs, over an explicit string, so the test does
    /// not depend on the engine's real state directory
    fn decode(raw: &str) -> Option<Account> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        Some(raw.to_string())
    }

    #[test]
    fn an_account_survives_the_round_trip_to_disk() {
        assert_eq!(decode(&encode(&sample())), Some(sample()));
    }

    #[test]
    fn a_grant_names_one_account_and_does_not_cover_another() {
        let granted = decode(&encode(&sample())).unwrap();
        assert_ne!(granted, other());
    }

    #[test]
    fn the_desktop_user_is_found_at_the_screen_or_over_remote_desktop() {
        assert_eq!(pick_session(1, &[1]), Some(1), "at the PC's own screen");
        assert_eq!(pick_session(1, &[1, 3]), Some(1), "the screen comes before a remote session");
        assert_eq!(pick_session(2, &[1]), Some(1), "remote, with the screen at the sign-in page");
        assert_eq!(pick_session(2, &[1, 3]), None, "two remote users cannot be told apart");
        assert_eq!(pick_session(u32::MAX, &[]), None, "nobody signed in");
    }

    #[test]
    fn the_services_session_is_never_a_desktop() {
        assert!(!active_sessions().unwrap().contains(&0));
    }

    #[test]
    fn an_empty_or_blank_grant_file_authorizes_nobody() {
        assert!(decode("").is_none());
        assert!(decode("   \n").is_none());
    }
}
