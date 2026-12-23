use crate::engine::Engine;
use crate::server;
use std::ffi::OsString;
use std::os::windows::io::AsRawHandle;
use std::sync::mpsc;
use std::time::Duration;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::System::Services::{
    QueryServiceDynamicInformation, SERVICE_DYNAMIC_INFORMATION_LEVEL_START_REASON, SERVICE_START_REASON,
    SERVICE_STATUS_HANDLE,
};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    SessionChangeReason,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "IrisEngine";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

/// enter the SCM dispatch loop. only succeeds when launched by the service
/// control manager; run with `--console` for development instead.
pub fn run() -> anyhow::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!("service exited with error: {e}");
    }
}

fn status(
    state: ServiceState,
    accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
) -> ServiceStatus {
    let starting = state == ServiceState::StartPending;
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: accepted,
        exit_code,
        checkpoint: u32::from(starting),
        // start-pending covers store integrity checks and a full rules
        // re-apply (over a thousand filters on a loaded install), which can
        // outlast 15s on cold boot; SCM kills the process if the hint lapses
        wait_hint: if starting {
            Duration::from_secs(60)
        } else {
            Duration::default()
        },
        process_id: None,
    }
}

fn run_service() -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = mpsc::channel::<()>();

    let handler = move |control| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            // a user's hive cannot unload while the proxy watch holds a key in
            // it. if someone else signed out, their hive unloading resumes it
            ServiceControl::SessionChange(change)
                if change.reason == SessionChangeReason::SessionLogoff =>
            {
                crate::platform::release_user_hive();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate | ServiceControl::SessionChange(_) => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, handler)?;

    status_handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
    ))?;

    if !crate::install::admit_start(start_reason(status_handle)) {
        tracing::info!("the firewall was cleared after a crash, so this automatic restart is skipped");
        // a clean exit, so the SCM does not queue another
        status_handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
        ))?;
        return Ok(());
    }

    let initialized = (|| -> anyhow::Result<_> {
        crate::paths::ensure_data_dir()?;
        std::fs::create_dir_all(crate::paths::plugins_dir())?;
        crate::paths::secure_state()?;
        let rt = crate::engine_runtime()?;
        // the history store has to exist before the rules do: seeding the apps
        // the user already accepted reads from it, and that has to happen before
        // ask-before-connect starts denying anything
        let store = std::sync::Arc::new(std::sync::Mutex::new(crate::open_store()));
        let rules = crate::open_rules(&store)?;
        Ok((rt, store, rules))
    })();
    let (rt, store, rules) = match initialized {
        Ok(initialized) => initialized,
        Err(error) => {
            tracing::error!("service initialization failed: {error}");
            status_handle.set_service_status(status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
            ))?;
            return Ok(());
        }
    };

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::SESSION_CHANGE,
        ServiceExitCode::Win32(0),
    ))?;

    let history = store.clone();
    let failed = rt.block_on(async {
        let engine = Engine::new();
        let (enrich, panels, supervisor) = crate::plugins::build(store.clone(), engine.clone());
        crate::monitor::spawn(engine.clone(), rules.clone(), store.clone(), enrich.clone());
        crate::netwatch::spawn(engine.clone(), store.clone());
        tokio::select! {
            r = supervisor.serve() => {
                tracing::error!("plugin host ended: {r:?}");
                true
            }
            r = server::serve(engine.clone(), rules.clone(), store.clone(), enrich, panels) => {
                match r {
                    Err(e) => {
                        tracing::error!("serve loop failed: {e}");
                        true
                    }
                    // serve only returns Ok on a graceful shutdown path; a bare
                    // return here means the listener ended unexpectedly
                    Ok(()) => {
                        tracing::error!("serve loop ended unexpectedly");
                        true
                    }
                }
            }
            r = server::serve_admin(rules.clone(), store.clone()) => {
                tracing::error!("admin serve loop ended: {r:?}");
                true
            }
            r = crate::watch_rules(rules.clone(), store, engine) => {
                tracing::error!("firewall watcher ended: {r:?}");
                true
            }
            _ = wait_for_stop(stop_rx) => {
                tracing::info!("stop requested");
                false
            }
        }
    });

    history
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .close();

    // a loaded packet driver must not outlive the engine; saved caps come back
    // at the next start
    rules
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .release_download_caps();

    // report a service-specific error on failure so the SCM recovery policy
    // (restart with backoff, configured at install) actually engages; a clean
    // stop reports success so a user-requested stop stays stopped
    let exit_code = if failed {
        ServiceExitCode::ServiceSpecific(1)
    } else {
        ServiceExitCode::Win32(0)
    };
    status_handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
    ))?;
    Ok(())
}

/// why the SCM started this run, or none if it will not say
fn start_reason(handle: ServiceStatusHandle) -> Option<u32> {
    let mut info = std::ptr::null_mut();
    unsafe {
        QueryServiceDynamicInformation(
            SERVICE_STATUS_HANDLE(handle.as_raw_handle()),
            SERVICE_DYNAMIC_INFORMATION_LEVEL_START_REASON,
            &mut info,
        )
        .ok()?;
        let reason = info.cast::<SERVICE_START_REASON>().as_ref().map(|start| start.dwReason);
        let _ = LocalFree(Some(HLOCAL(info)));
        reason
    }
}

// bridge the SCM's synchronous stop signal onto the async runtime
async fn wait_for_stop(rx: mpsc::Receiver<()>) {
    let _ = tokio::task::spawn_blocking(move || {
        let _ = rx.recv();
    })
    .await;
}
