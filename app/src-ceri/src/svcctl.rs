//! install / uninstall the engine service from the UI. the service binary ships
//! alongside the app as a bundled resource; these commands run it elevated (a UAC
//! prompt) with `--install` / `--uninstall`,
//! so a freshly-installed app can bring its own background engine up with one
//! click.

pub async fn install_service() -> Result<(), String> {
    crate::elevate::run_engine(vec!["--install".into()]).await?;
    // once the engine is on boot, bring the app up at login too (quietly, into the
    // tray) so connection prompts and alerts can always surface even when the
    // window was never opened this session. best-effort: a failure here must not
    // fail the install, since the service itself is already up.
    if let Err(err) = crate::startup::set_launch_at_login(true) {
        tracing::warn!("enabled service but could not set launch at login: {err}");
    }
    Ok(())
}

/// hand outbound decisions back to iris on the windows firewall profiles that
/// block by default and are not held by group policy
pub async fn reset_outbound() -> Result<(), String> {
    crate::elevate::run_engine(vec!["--reset-outbound".into()]).await
}

/// stop the engine and lift every iris block and cap; the service, rules and
/// mode stay, so its next start enforces them again. never touches the engine
/// connection, which is down when this is needed
pub async fn restore_internet() -> Result<(), String> {
    crate::elevate::run_engine(vec!["--clear-firewall".into()]).await.map_err(restore_failure)
}

/// the user may be offline and stuck, so say what state they are left in
fn restore_failure(error: String) -> String {
    if error == crate::elevate::DECLINED {
        return format!("{error}, so nothing was changed.");
    }
    format!("Iris could not finish lifting its blocks, so some may still apply. Try again. Details: {error}.")
}

pub async fn uninstall_service() -> Result<(), String> {
    crate::elevate::run_engine(vec!["--uninstall".into()]).await
}

#[cfg(test)]
mod tests {
    use super::restore_failure;

    #[test]
    fn a_declined_restore_says_nothing_changed() {
        assert_eq!(
            restore_failure(crate::elevate::DECLINED.into()),
            "Windows approval was declined, so nothing was changed."
        );
    }

    #[test]
    fn a_failed_restore_says_blocks_may_remain_and_why() {
        let message = restore_failure("the engine reported failure (exit code 1)".into());
        assert!(message.contains("some may still apply"), "{message}");
        assert!(message.contains("exit code 1"), "{message}");
    }
}
