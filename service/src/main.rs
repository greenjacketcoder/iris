//! the iris engine host. runs as a Windows service in production and in the
//! foreground with `--console` for development. it owns the OS integration
//! (ETW monitor, WFP rules) and serves the UI over the named-pipe IPC.

mod adminclient;
mod baseline;
mod caps;
mod diagnostics;
mod durable;
mod engine;
mod feeds;
mod grant;
#[cfg(windows)]
mod install;
mod monitor;
mod netwatch;
mod paths;
#[cfg(has_platform)]
mod platform;
mod plugins;
mod quota;
mod respond;
mod rules;
mod server;
#[cfg(windows)]
mod shaper;
mod suspect;
#[cfg(windows)]
mod svc;
mod tracker;
mod watch;

use engine::Engine;
use iris_store::Store;
use rules::RuleStore;
use std::sync::{Arc, Mutex};
use tracing_subscriber::{filter::Targets, fmt, prelude::*};

fn open_store() -> Store {
    let dir = paths::data_dir();
    let _ = std::fs::create_dir_all(&dir);
    Store::open(&paths::store_file()).unwrap_or_else(|e| {
        tracing::error!("history store unavailable, using in-memory: {e}");
        Store::open_in_memory().expect("in-memory store")
    })
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    // the SCM discards stdout, so the service path logs to a file; console and
    // one-shot runs keep the terminal
    init_logging(!has("--console") && args.len() == 1);

    // elevated one-shot rule mutations (launched by the UI with an elevation
    // prompt: a UAC dialog). looked for before the flags below, since a rule's
    // note is free text and may read "--uninstall"
    if let Some(idx) = args.iter().position(|a| adminclient::FLAGS.contains(&a.as_str())) {
        return adminclient::run(&args[idx..]);
    }

    #[cfg(windows)]
    {
        if has("--install") {
            return install::install();
        }
        if has("--uninstall") {
            return install::uninstall();
        }
        if has("--clear-firewall") {
            return install::clear_firewall();
        }
        if has("--reset-outbound") {
            return install::reset_outbound();
        }
    }

    if has("--console") {
        return run_console();
    }

    #[cfg(windows)]
    {
        svc::run()
    }
}

/// how large the engine log may grow before it rolls to engine.log.1
const LOG_ROTATE_BYTES: u64 = 10 * 1024 * 1024;

/// an append-only log that rolls to `.1` once it passes the size limit, so a
/// service running for weeks never eats the disk
struct RollingLog {
    path: std::path::PathBuf,
    file: std::fs::File,
    len: u64,
}

impl RollingLog {
    fn open(path: std::path::PathBuf) -> std::io::Result<RollingLog> {
        // a locked .1 only means this file keeps growing until the next roll
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_ROTATE_BYTES) {
            let _ = std::fs::rename(&path, path.with_extension("log.1"));
        }
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
        let len = file.metadata()?.len();
        Ok(RollingLog { path, file, len })
    }
}

impl std::io::Write for RollingLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.len > LOG_ROTATE_BYTES {
            // keep writing to the old file if the roll fails rather than lose lines
            if let Ok(rolled) = RollingLog::open(self.path.clone()) {
                *self = rolled;
            }
        }
        let written = self.file.write(buf)?;
        self.len += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

fn init_logging(to_file: bool) {
    let targets = iris_core::log_filter(Targets::new().with_default(tracing::Level::INFO));
    if to_file && paths::ensure_data_dir().is_ok() {
        let dir = paths::log_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(log) = RollingLog::open(dir.join("engine.log")) {
            let file = fmt::layer()
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(log));
            tracing_subscriber::registry()
                .with(targets)
                .with(file)
                .init();
            return;
        }
    }
    tracing_subscriber::registry()
        .with(targets)
        .with(fmt::layer())
        .init();
}

fn run_console() -> anyhow::Result<()> {
    tracing::info!("iris-engine starting (console mode)");
    let rt = engine_runtime()?;
    rt.block_on(run_engine(std::future::pending()))
}

pub(crate) fn engine_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        // the rule loop runs blocking work every 10 s; at tokio's default
        // 10 s keep-alive its thread was torn down and rebuilt each time
        .thread_keep_alive(std::time::Duration::from_secs(60))
        .max_blocking_threads(8)
        .enable_all()
        .build()
}

/// load the rules and bring enforcement up to its intended state.
///
/// every host has to go through here, not just `RuleStore::new`: the apps the
/// user already accepted must be carried forward before ask-before-connect is
/// switched on, or the catch-all deny would cut off a machine's worth of
/// software that was working a moment ago.
pub(crate) fn open_rules(store: &Arc<Mutex<Store>>) -> anyhow::Result<Arc<Mutex<RuleStore>>> {
    // the apps already accepted are permitted in the same start-up step that
    // puts ask mode back
    let trusted = store.lock().unwrap_or_else(|error| error.into_inner()).trusted_apps();
    #[allow(unused_mut)]
    let mut rules = RuleStore::new(&trusted)?;
    // a state file restored from its backup, or set aside, is worth a look
    raise_notes(store);
    drop_stale_counts(&rules, store);

    // the saved firewall mode, notify (allow, then report) unless the user chose
    // otherwise. a failure here must not take the engine down, or a WFP problem
    // would leave the machine with no monitoring at all.
    #[cfg(has_platform)]
    if let Err(error) = rules.restore_mode() {
        tracing::error!(mode = rules.mode().as_str(), "firewall mode unavailable: {error}");
    }

    Ok(Arc::new(Mutex::new(rules)))
}

/// forget the block counts of rules that are gone. run before any rule can be
/// added: after a restart a new rule can get a removed one's id, and would
/// otherwise start with its count
fn drop_stale_counts(rules: &RuleStore, store: &Mutex<Store>) {
    let ids: Vec<i64> = rules.list().iter().map(|stored| stored.id).collect();
    store.lock().unwrap_or_else(|error| error.into_inner()).keep_rule_blocks(&ids);
}

/// record what the engine noted since the last call as alerts from Iris
fn raise_notes(store: &Mutex<Store>) -> Vec<iris_core::Alert> {
    durable::take_notes()
        .into_iter()
        .map(|message| {
            let kind = iris_core::AlertKind::Plugin { source: "Iris".into(), message };
            store.lock().unwrap_or_else(|error| error.into_inner()).insert_alert(&kind, iris_core::now_ms())
        })
        .collect()
}

/// the engine's async main: monitor, plugin host, and both IPC servers, run to
/// the first one that ends or until `stop` resolves. shared by the console path;
/// the SCM host runs the same pieces in `svc.rs`.
pub(crate) async fn run_engine(stop: impl std::future::Future<Output = ()>) -> anyhow::Result<()> {
    paths::ensure_data_dir()?;
    std::fs::create_dir_all(paths::plugins_dir())?;
    paths::secure_state()?;
    let engine = Engine::new();
    let store = Arc::new(Mutex::new(open_store()));
    let (enrich, panels, supervisor) = plugins::build(store.clone(), engine.clone());
    let rules = open_rules(&store)?;
    monitor::spawn(engine.clone(), rules.clone(), store.clone(), enrich.clone());
    netwatch::spawn(engine.clone(), store.clone());
    let history = store.clone();
    let ended = tokio::select! {
        r = server::serve(engine.clone(), rules.clone(), store.clone(), enrich, panels) => r,
        r = server::serve_admin(rules.clone(), store.clone()) => r,
        r = supervisor.serve() => r,
        r = watch_rules(rules, store, engine) => r,
        () = stop => Ok(()),
    };
    history.lock().unwrap_or_else(|error| error.into_inner()).close();
    ended
}

#[cfg(windows)]
pub(crate) async fn watch_rules(
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
    engine: Engine,
) -> anyhow::Result<()> {
    let refreshing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        let now = iris_core::now_ms();
        // read outside the lock and off the reactor: resolving the gateway's
        // hardware address can wait on an arp reply
        let network = tokio::task::spawn_blocking(crate::platform::current_network)
            .await
            .unwrap_or(None);
        // the rule lock can be held across a powershell round-trip by a cap
        // change, so wait for it on a blocking thread too
        let rules = rules.clone();
        let store = store.clone();
        let engine = engine.clone();
        let refreshing = refreshing.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let due = {
                let mut locked = rules.lock().unwrap_or_else(|error| error.into_inner());
                locked.tend(network, now);
                locked.feeds_due(now)
            };
            for alert in raise_notes(&store) {
                engine.publish(iris_ipc::ServerMessage::Alert(alert));
            }
            if !due.is_empty() && !refreshing.swap(true, std::sync::atomic::Ordering::AcqRel) {
                refresh_feeds(rules, due, now, refreshing);
            }
        })
        .await;
    }
}

/// the opt-in daily feed refresh, on a thread of its own: up to 17 downloads
/// of 30 s each must not hold up rule expiry, quotas or profile switches, and
/// a detached thread does not hold up a service stop either
#[cfg(windows)]
fn refresh_feeds(rules: Arc<Mutex<RuleStore>>, due: Vec<feeds::Source>, now: u64, refreshing: Arc<std::sync::atomic::AtomicBool>) {
    /// clears the in-progress flag however the batch ends, a panic included
    struct Done(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::Release);
        }
    }
    let done = Done(refreshing);
    let spawned = std::thread::Builder::new().name("feed-refresh".into()).spawn(move || {
        let _done = done;
        let downloads: Vec<_> = due.into_iter().map(|feed| {
            let downloaded = feeds::download(&feed);
            (feed, downloaded)
        }).collect();
        if let Err(error) = rules.lock().unwrap_or_else(|error| error.into_inner()).feeds_refreshed(downloads, now) {
            tracing::warn!("could not apply the refreshed threat feeds: {error}");
        }
    });
    // a thread that never started dropped its closure, and the flag with it
    if let Err(error) = spawned {
        tracing::warn!("could not start the threat feed refresh: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::{RollingLog, LOG_ROTATE_BYTES};
    use std::io::Write;

    #[test]
    fn the_log_rolls_once_it_passes_the_limit() {
        let dir = std::env::temp_dir().join(format!("iris-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engine.log");
        let mut log = RollingLog::open(path.clone()).unwrap();
        let chunk = vec![b'x'; 1024 * 1024];
        while log.len <= LOG_ROTATE_BYTES {
            log.write_all(&chunk).unwrap();
        }
        log.write_all(b"after the roll\n").unwrap();
        assert!(std::fs::metadata(path.with_extension("log.1")).unwrap().len() > LOG_ROTATE_BYTES);
        assert_eq!(std::fs::read(&path).unwrap(), b"after the roll\n");
        drop(log);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
