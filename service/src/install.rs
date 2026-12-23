//! self-install of the engine as an auto-start Windows service, so it runs in
//! the background with no console window and comes up on boot. invoked by the
//! installer (and available as `iris-engine --install` / `--uninstall`).

use std::ffi::c_void;
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_MARKED_FOR_DELETE};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W, QueryServiceStatus,
    StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_STATUS,
    SERVICE_START_REASON_RESTART_ON_FAILURE, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
};

pub const SERVICE_NAME: &str = "IrisEngine";
const DISPLAY_NAME: &str = "Iris Engine";

use iris_core::wide;

pub fn install() -> anyhow::Result<()> {
    let exe = secure_service_exe()?;
    let bin_path = wide(&format!("\"{}\"", exe.display()));
    let name = wide(SERVICE_NAME);
    let dependencies = wide("BFE\0");
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
        // reuse an existing registration (a reinstall or upgrade) by repointing
        // it at this binary; only create it fresh when it is not there yet, so
        // installing over a prior version does not fail with SERVICE_EXISTS
        let svc = match OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(existing) => {
                ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_path.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR(dependencies.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(wide(DISPLAY_NAME).as_ptr()),
                )?;
                existing
            }
            Err(_) => CreateServiceW(
                scm,
                PCWSTR(name.as_ptr()),
                PCWSTR(wide(DISPLAY_NAME).as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(bin_path.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR(dependencies.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
            )?,
        };
        configure_recovery(svc);
        if let Err(error) = StartServiceW(svc, None) {
            if error.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() {
                let _ = CloseServiceHandle(svc);
                let _ = CloseServiceHandle(scm);
                return Err(error.into());
            }
        }
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    tracing::info!("service '{SERVICE_NAME}' installed and started");
    Ok(())
}

fn secure_service_exe() -> anyhow::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let roots: Vec<std::path::PathBuf> = ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter_map(|root| std::path::PathBuf::from(root).canonicalize().ok())
        .collect();
    if roots.iter().any(|root| exe.starts_with(root)) {
        return Ok(exe);
    }
    anyhow::bail!(
        "refusing to register a SYSTEM service from a user-writable path; install Iris per-machine first"
    )
}

/// tell the SCM to restart the engine on failure (5s, 10s, then 30s backoff,
/// counter reset after a day of health) and to treat our non-zero error exit as
/// a failure, not only a hard process crash. best effort: a monitor that will
/// not auto-restart is worse than one whose recovery config did not take, so a
/// failure here never blocks the install.
unsafe fn configure_recovery(svc: SC_HANDLE) {
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 10_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
    ];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    if let Err(error) = ChangeServiceConfig2W(
        svc,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        Some(&failure_actions as *const _ as *const c_void),
    ) {
        tracing::error!("the engine will not restart by itself after a crash: {error}");
    }
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: BOOL(1),
    };
    let _ = ChangeServiceConfig2W(
        svc,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        Some(&flag as *const _ as *const c_void),
    );
}

/// take the restart actions away. the array is empty but its pointer is not
/// null, which is what makes the SCM delete the old ones
unsafe fn drop_recovery(svc: SC_HANDLE) -> windows::core::Result<()> {
    let mut none = SC_ACTION::default();
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        lpsaActions: &mut none,
        ..Default::default()
    };
    ChangeServiceConfig2W(
        svc,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        Some(&failure_actions as *const _ as *const c_void),
    )
}

/// how many failure actions are configured
unsafe fn recovery_actions(svc: SC_HANDLE) -> windows::core::Result<u32> {
    // the documented most this query returns
    let mut buffer = [0u8; 8192];
    let mut needed = 0;
    QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, Some(&mut buffer), &mut needed)?;
    Ok(std::ptr::read_unaligned(buffer.as_ptr().cast::<SERVICE_FAILURE_ACTIONSW>()).cActions)
}

#[derive(Debug, PartialEq)]
enum Start {
    Normal,
    /// clear_firewall ran, and someone or a boot is starting the engine again
    Rearm,
    /// clear_firewall ran, and this is a restart the SCM had queued before it
    Refuse,
}

/// anything unknown starts normally: protection is the safe side
fn judge_start(reason: Option<u32>, actions: Option<u32>) -> Start {
    match (actions, reason) {
        (Some(0), Some(SERVICE_START_REASON_RESTART_ON_FAILURE)) => Start::Refuse,
        (Some(0), _) => Start::Rearm,
        _ => Start::Normal,
    }
}

/// asked by the service before it touches the firewall: may this start go
/// ahead? the SCM cannot cancel a restart it has queued, so one left over from
/// a crash would undo clear_firewall seconds later. missing failure actions
/// mark that clear_firewall ran; every other start puts them back
pub fn admit_start(reason: Option<u32>) -> bool {
    unsafe {
        let opened = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS).and_then(|scm| {
            let svc = OpenServiceW(scm, PCWSTR(wide(SERVICE_NAME).as_ptr()), SERVICE_ALL_ACCESS);
            let _ = CloseServiceHandle(scm);
            svc
        });
        let svc = match opened {
            Ok(svc) => svc,
            Err(error) => {
                tracing::error!("could not check the engine's restart settings: {error}");
                return true;
            }
        };
        let start = judge_start(reason, recovery_actions(svc).ok());
        if start == Start::Rearm {
            configure_recovery(svc);
        }
        let _ = CloseServiceHandle(svc);
        start != Start::Refuse
    }
}

pub fn uninstall() -> anyhow::Result<()> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
        let svc = OpenServiceW(scm, PCWSTR(wide(SERVICE_NAME).as_ptr()), SERVICE_ALL_ACCESS)?;
        stop_and_wait(svc);
        DeleteService(svc)?;
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    tracing::info!("service '{SERVICE_NAME}' removed");
    // the engine's filters are persistent so a crash fails closed; with the
    // engine gone for good they would block the machine forever
    clear_firewall_state()
}

/// recovery for a machine the firewall has locked out: stop the engine if it is
/// installed, then remove every iris filter and upload cap. the service stays
/// registered, so the next start or boot enforces the saved rules again. without
/// failure actions, a restart queued by an earlier crash is refused (see admit_start)
pub fn clear_firewall() -> anyhow::Result<()> {
    let mut down = true;
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)?;
        if let Ok(svc) = OpenServiceW(scm, PCWSTR(wide(SERVICE_NAME).as_ptr()), SERVICE_ALL_ACCESS) {
            // a service on its way out cannot start again either
            let held = drop_recovery(svc)
                .or_else(|error| if error.code() == ERROR_SERVICE_MARKED_FOR_DELETE.to_hresult() { Ok(()) } else { Err(error) })
                .is_ok();
            let stopped = stop_and_wait(svc);
            if !stopped {
                // still protecting, so a later crash must still recover
                configure_recovery(svc);
            }
            down = held && stopped;
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
    }
    clear_firewall_state()?;
    // the caller reports success to a user who is cut off
    anyhow::ensure!(down, "the engine did not stop for good and may block again");
    Ok(())
}

fn clear_firewall_state() -> anyhow::Result<()> {
    crate::platform::Wfp::open()?.remove_everything()?;
    crate::caps::clear_all()?;
    crate::platform::divert::stop_driver();
    tracing::info!("iris filters and caps removed");
    Ok(())
}

/// set windows firewall's default outbound action back to allow on each
/// profile that blocks, so iris's rules decide outbound traffic. a block that
/// group policy sets would come back at the next policy refresh, so it is
/// left alone and reported
pub fn reset_outbound() -> anyhow::Result<()> {
    let (local, policy) = outbound_targets(&crate::platform::outbound_blocks());
    if !local.is_empty() {
        crate::caps::powershell(
            "$ErrorActionPreference = 'Stop'; \
             Set-NetFirewallProfile -Name ($env:IRIS_PROFILES -split ',') -DefaultOutboundAction Allow -PolicyStore PersistentStore",
            &[("IRIS_PROFILES", local.join(","))],
        )?;
        tracing::info!("windows firewall now allows outbound by default on {}", local.join(", "));
    }
    anyhow::ensure!(
        policy.is_empty(),
        "group policy blocks outbound connections on the {} profile, so only whoever manages that policy can change it",
        policy.join(" and ")
    );
    Ok(())
}

/// the profiles a local change can lift, by their powershell names, and the
/// ones group policy holds
fn outbound_targets(blocks: &[crate::platform::OutboundBlock]) -> (Vec<&'static str>, Vec<&'static str>) {
    let (policy, local): (Vec<_>, Vec<_>) = blocks.iter().partition(|block| block.by_policy);
    let name = |block: &crate::platform::OutboundBlock| match block.profile {
        "domain" => "Domain",
        "private" => "Private",
        _ => "Public",
    };
    (local.into_iter().map(name).collect(), policy.into_iter().map(|block| block.profile).collect())
}

/// ask the engine to stop and give it a bounded time to exit, so its own
/// shutdown cannot race the cleanup that follows. false when it is still running after that
unsafe fn stop_and_wait(svc: SC_HANDLE) -> bool {
    let mut status = SERVICE_STATUS::default();
    let mut asked = false;
    for _ in 0..100 {
        // an engine that is still starting refuses the stop, so ask until it takes it
        asked = asked || ControlService(svc, SERVICE_CONTROL_STOP, &mut status).is_ok();
        if QueryServiceStatus(svc, &mut status).is_err() || status.dwCurrentState == SERVICE_STOPPED {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    tracing::warn!("service '{SERVICE_NAME}' did not stop within 10s");
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfe_dependency_is_a_double_null_terminated_multistring() {
        let dependencies = wide("BFE\0");
        assert_eq!(&dependencies[..3], &[b'B' as u16, b'F' as u16, b'E' as u16]);
        assert_eq!(&dependencies[3..], &[0, 0]);
    }

    #[test]
    fn a_queued_restart_is_refused_only_after_a_clear() {
        use windows::Win32::System::Services::{SERVICE_START_REASON_AUTO, SERVICE_START_REASON_DEMAND};
        let crash = Some(SERVICE_START_REASON_RESTART_ON_FAILURE);
        assert_eq!(judge_start(crash, Some(0)), Start::Refuse);
        // a boot or a manual start brings protection and crash recovery back
        assert_eq!(judge_start(Some(SERVICE_START_REASON_AUTO), Some(0)), Start::Rearm);
        assert_eq!(judge_start(Some(SERVICE_START_REASON_DEMAND), Some(0)), Start::Rearm);
        // an ordinary crash still recovers
        assert_eq!(judge_start(crash, Some(3)), Start::Normal);
        // not knowing must never leave the machine unprotected
        assert_eq!(judge_start(None, Some(0)), Start::Rearm);
        assert_eq!(judge_start(crash, None), Start::Normal);
    }

    #[test]
    fn only_profiles_without_a_policy_block_are_reset() {
        use crate::platform::OutboundBlock;
        let blocks = [
            OutboundBlock { profile: "domain", by_policy: true },
            OutboundBlock { profile: "private", by_policy: false },
            OutboundBlock { profile: "public", by_policy: false },
        ];
        assert_eq!(outbound_targets(&blocks), (vec!["Private", "Public"], vec!["domain"]));
        assert_eq!(outbound_targets(&[]), (vec![], vec![]));
    }
}
