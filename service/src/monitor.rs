//! ties the platform data sources to the engine: the ETW byte monitor fills a
//! shared aggregator, the [`Tracker`] merges that with live connections and the
//! online/offline lifecycle, and a one-second timer publishes the resulting
//! sample tick to every subscribed UI. it also records usage to the store and
//! raises a first-seen alert the first time an app reaches the network.

use crate::engine::Engine;
use crate::plugins::registry::EnrichmentRegistry;
use crate::rules::RuleStore;
use crate::tracker::Tracker;
use iris_core::enrich::ip_scope;
use iris_core::{Aggregator, Alert, AlertKind, AppId, AppSample, EnrichTarget, FirewallMode, HostUsage, Severity, StatsTick};
use iris_ipc::ServerMessage;
use iris_store::Store;
use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iris_core::{is_loopback, now_ms};

fn target_name(target: &EnrichTarget) -> String {
    match target {
        EnrichTarget::Endpoint(ip) => ip.to_string(),
        EnrichTarget::App(app) => app.file_name().to_string(),
    }
}

#[cfg(has_platform)]
use std::collections::HashMap;

#[cfg(has_platform)]
pub(crate) fn publish_pending(
    pending: Vec<crate::platform::PendingConnection>,
    store: &Arc<Mutex<Store>>,
    engine: &Engine,
    last_notified: &mut HashMap<(iris_core::AppId, iris_core::Direction), u64>,
) {
    if pending.is_empty() {
        return;
    }

    let now = now_ms();
    let mut unthrottled = Vec::with_capacity(pending.len());
    for conn in pending {
        let key = (conn.app.clone(), conn.direction);
        let last = last_notified.get(&key).copied().unwrap_or(0);
        if now.saturating_sub(last) >= 1000 || last == 0 {
            unthrottled.push(conn);
        }
    }

    if unthrottled.is_empty() {
        return;
    }

    let mut to_publish = Vec::new();
    let store = store.lock().unwrap_or_else(|error| error.into_inner());
    let prompt_alerts = store.list_prompt_alerts();
    let mut seen: HashMap<(iris_core::AppId, iris_core::Direction), iris_core::Alert> =
        prompt_alerts
            .into_iter()
            .filter_map(|alert| match &alert.kind {
                AlertKind::NewApp {
                    app,
                    direction: Some(direction),
                    ..
                } => Some(((app.clone(), *direction), alert)),
                _ => None,
            })
            .collect();

    for connection in unthrottled {
        store.ensure_app(connection.app.as_str(), None, now);
        let key = (connection.app.clone(), connection.direction);
        if let Some(existing) = seen.get(&key) {
            let last = last_notified.get(&key).copied().unwrap_or(0);
            if now.saturating_sub(last) >= 1000 || last == 0 {
                last_notified.insert(key, now);
                to_publish.push(existing.clone());
            }
        } else {
            let alert = store.insert_alert(
                &AlertKind::NewApp {
                    app: connection.app.clone(),
                    remote: Some(connection.remote),
                    direction: Some(connection.direction),
                },
                now,
            );
            seen.insert(key.clone(), alert.clone());
            last_notified.insert(key, now);
            to_publish.push(alert);
        }
    }
    drop(store);

    if last_notified.len() > 1024 {
        last_notified.retain(|_, &mut time| now.saturating_sub(time) <= 60_000);
    }

    for alert in to_publish {
        tracing::debug!(alert_id = alert.id, "published pending connection alert");
        engine.publish(ServerMessage::Alert(alert));
    }
}

/// call `run` on a new thread named `name`, calling it again a second after
/// each panic, until a run returns normally. the panic is caught on the same
/// thread, so each worker costs one thread rather than a worker and a
/// supervisor parked in join
fn respawn<F>(name: &str, mut run: F) -> io::Result<()>
where
    F: FnMut() + Send + 'static,
{
    let name = name.to_string();
    std::thread::Builder::new()
        .name(name.clone())
        .spawn(move || {
            while std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut run)).is_err() {
                tracing::error!("{name} panicked; restarting in 1s");
                std::thread::sleep(Duration::from_secs(1));
            }
        })
        .map(drop)
}

#[cfg(has_platform)]
fn start_pending_publisher(
    pending: std::sync::mpsc::Receiver<crate::platform::PendingConnection>,
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
    engine: Engine,
) -> io::Result<()> {
    respawn("iris-pending-publisher", move || {
        let mut last_notified = HashMap::new();
        let mut met = HashSet::new();
        // drain whatever queued behind the first so a retry storm costs one
        // store lock per batch, not one per denied packet
        while let Ok(first) = pending.recv() {
            let mut batch: Vec<_> = std::iter::once(first).chain(pending.try_iter()).collect();
            tracing::debug!(count = batch.len(), "received pending connections");
            let unmet: Vec<AppId> = batch.iter().filter(|conn| met.insert(conn.app.clone())).map(|conn| conn.app.clone()).collect();
            for app in unmet.iter().filter(|app| app.versioned().is_some()) {
                if let Some(alert) = follow_update(&rules, &store, app, now_ms()) {
                    engine.publish(ServerMessage::Alert(alert));
                }
            }
            if batch.iter().any(|conn| conn.app.versioned().is_some()) {
                // a block that came along answers what it covers, also what was
                // held just before it took. the rest still asks
                let rules = rules.lock().unwrap_or_else(|error| error.into_inner());
                batch.retain(|conn| !rules.blocks(&conn.app, conn.direction, &conn.remote));
            }
            publish_pending(batch, &store, &engine, &mut last_notified);
        }
    })
}

#[cfg(windows)]
type BlockedKey = (iris_core::AppId, iris_core::Endpoint, iris_core::Direction);

/// count one drop into the row for its app, remote, and direction, and into
/// its filter's tally
#[cfg(windows)]
fn fold_blocked(
    rows: &mut HashMap<BlockedKey, iris_core::BlockedConnection>,
    tally: &mut HashMap<u64, iris_core::BlockCount>,
    drop: crate::platform::PendingConnection,
    at_ms: u64,
) {
    let blocks = tally.entry(drop.filter_id).or_insert(iris_core::BlockCount { count: 0, last_ms: at_ms });
    blocks.count += 1;
    blocks.last_ms = at_ms;
    rows.entry((drop.app.clone(), drop.remote.clone(), drop.direction))
        .and_modify(|row| {
            row.last_ms = at_ms;
            row.count += 1;
        })
        .or_insert(iris_core::BlockedConnection {
            app: drop.app,
            remote: drop.remote,
            direction: drop.direction,
            first_ms: at_ms,
            last_ms: at_ms,
            count: 1,
        });
}

/// how long drops gather in memory before one upsert writes them, so a retry
/// storm costs a transaction a second rather than one per dropped packet
#[cfg(windows)]
const BLOCKED_FLUSH: Duration = Duration::from_secs(1);

/// a threat-feed alert for each remote in `rows` that `listed` names and that
/// has not been flagged before in this engine run, so a retrying client raises
/// one alert, not one a second
#[cfg(windows)]
fn feed_alerts(
    rows: &[iris_core::BlockedConnection],
    listed: &impl Fn(&IpAddr) -> bool,
    flagged: &mut HashSet<IpAddr>,
) -> Vec<AlertKind> {
    rows.iter()
        .filter(|row| !flagged.contains(&row.remote.addr) && listed(&row.remote.addr) && flagged.insert(row.remote.addr))
        .map(|row| {
            let (app, ip) = (row.app.file_name(), row.remote.addr);
            AlertKind::Watch {
                reason: iris_core::WatchReason::ThreatFeed,
                app: Some(row.app.clone()),
                detail: Some(iris_core::Flagged { addr: Some(ip), remote_port: Some(row.remote.port), ..Default::default() }),
                message: match row.direction {
                    iris_core::Direction::Outbound => {
                        format!("Blocked {app} from reaching {ip}, an address on a threat feed")
                    }
                    iris_core::Direction::Inbound => {
                        format!("Blocked {ip}, an address on a threat feed, from reaching {app}")
                    }
                },
            }
        })
        .collect()
}

/// hosts remembered as already flagged, and lookups held while the rule store
/// is busy; past this they are dropped rather than growing
const DOMAIN_CHECK_CAP: usize = 4096;

/// a threat-feed alert for each looked-up host that `listed` names (itself or
/// through a parent domain) and that has not been flagged before in this
/// engine run. domain lists only warn: their hosts often share addresses with
/// unrelated sites, so blocking those addresses would cut off innocent ones
fn domain_alerts(
    lookups: &[(String, String)],
    listed: impl Fn(&str) -> Option<(String, String)>,
    flagged: &mut HashSet<String>,
) -> Vec<AlertKind> {
    if flagged.len() > DOMAIN_CHECK_CAP {
        flagged.clear();
    }
    let mut alerts = Vec::new();
    for (path, host) in lookups {
        if flagged.contains(host) {
            continue;
        }
        let Some((entry, feed)) = listed(host) else { continue };
        flagged.insert(host.clone());
        let app = iris_core::AppId::from_path(path);
        let via = if entry == *host { String::new() } else { format!(" (listed as {entry})") };
        alerts.push(AlertKind::Watch {
            reason: iris_core::WatchReason::ThreatFeedDomain,
            message: format!("{} looked up {host}, which is on {feed}{via}", app.file_name()),
            detail: Some(iris_core::Flagged { host: Some(host.clone()), ..Default::default() }),
            app: Some(app),
        });
    }
    alerts
}

/// check the lookups gathered since the last tick against the domain feeds,
/// and answer what they flag. a busy rule store keeps them for the next tick
/// instead of stalling this one
fn check_domain_feeds(
    rules: &Mutex<RuleStore>,
    pending: &mut Vec<(String, String)>,
    flagged: &mut HashSet<String>,
    now: u64,
) -> Vec<AlertKind> {
    pending.truncate(DOMAIN_CHECK_CAP);
    let mut rules = match rules.try_lock() {
        Ok(rules) => rules,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Vec::new(),
    };
    let alerts = domain_alerts(pending, |host| rules.feed_domain_hit(host), flagged);
    pending.clear();
    alerts.into_iter().filter_map(|kind| crate::respond::respond(&mut rules, kind, now)).collect()
}

/// log iris's drops, credit each rule with its own through `by_rule`, and alert
/// the first time one is a threat-feed address, passing each alert through
/// `answer`, the user's standing answers
#[cfg(windows)]
fn start_blocked_logger(
    blocked: std::sync::mpsc::Receiver<crate::platform::PendingConnection>,
    store: Arc<Mutex<Store>>,
    engine: Engine,
    listed: impl Fn(&IpAddr) -> bool + Send + 'static,
    by_rule: impl Fn(&HashMap<u64, iris_core::BlockCount>) -> Vec<(i64, iris_core::BlockCount)> + Send + 'static,
    answer: impl Fn(Vec<AlertKind>) -> Vec<AlertKind> + Send + 'static,
) -> io::Result<()> {
    respawn("iris-blocked-logger", move || {
        let mut flagged = HashSet::new();
        while let Ok(first) = blocked.recv() {
            let mut rows = HashMap::new();
            let mut tally = HashMap::new();
            fold_blocked(&mut rows, &mut tally, first, now_ms());
            let flush_at = Instant::now() + BLOCKED_FLUSH;
            while let Ok(drop) =
                blocked.recv_timeout(flush_at.saturating_duration_since(Instant::now()))
            {
                fold_blocked(&mut rows, &mut tally, drop, now_ms());
            }
            let rows: Vec<_> = rows.into_values().collect();
            // before `answer`: isolating an app can replace the rule that blocked it
            let rule_blocks = by_rule(&tally);
            let alerts = answer(feed_alerts(&rows, &listed, &mut flagged));
            let mut log = store.lock().unwrap_or_else(|error| error.into_inner());
            log.record_blocked(&rows, &rule_blocks);
            for kind in alerts {
                engine.publish(ServerMessage::Alert(log.insert_alert(&kind, now_ms())));
            }
        }
    })
}

#[cfg(all(test, has_platform))]
mod tests {
    use super::*;
    use iris_core::{Direction, Endpoint, Protocol};
    use std::net::IpAddr;

    #[test]
    fn pending_connection_publishes_without_waiting_for_a_telemetry_tick() {
        let engine = Engine::new();
        let mut events = engine.subscribe();
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let app = AppId::from_path("/usr/bin/example");
        let mut last_notified = HashMap::new();

        publish_pending(
            vec![crate::platform::PendingConnection {
                app: app.clone(),
                remote: Endpoint {
                    addr: "203.0.113.7".parse::<IpAddr>().unwrap(),
                    port: 443,
                    protocol: Protocol::Tcp,
                },
                direction: Direction::Outbound,
                filter_id: 0,
            }],
            &store,
            &engine,
            &mut last_notified,
        );

        let ServerMessage::Alert(alert) = Arc::unwrap_or_clone(events.try_recv().unwrap()) else {
            panic!("expected alert");
        };
        assert!(matches!(
            alert.kind,
            AlertKind::NewApp {
                app: alerted_app,
                direction: Some(Direction::Outbound),
                ..
            } if alerted_app == app
        ));
    }

    #[test]
    fn pending_receiver_publishes_without_an_async_wakeup() {
        let engine = Engine::new();
        let mut events = engine.subscribe();
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let (send, pending) = std::sync::mpsc::channel();
        let dir = crate::rules::tests::scratch("pending-receiver");
        let mut rules = crate::rules::tests::open(&dir);
        rules.add(iris_core::Rule::block_outbound(AppId::from_path(r"C:\chat\1.0\chat.exe"))).unwrap();
        let rules = Arc::new(Mutex::new(rules));
        start_pending_publisher(pending, rules.clone(), store.clone(), engine).unwrap();
        send.send(crate::platform::PendingConnection {
            app: AppId::from_path("/usr/bin/receiver-example"),
            remote: Endpoint {
                addr: "203.0.113.7".parse::<IpAddr>().unwrap(),
                port: 443,
                protocol: Protocol::Tcp,
            },
            direction: Direction::Outbound,
            filter_id: 0,
        })
        .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let alert = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), events.recv())
                .await
                .unwrap()
                .unwrap()
        });
        assert!(matches!(alert.as_ref(), ServerMessage::Alert(_)));

        // an update of an app blocked outbound is asked about only for the rest
        let updated = AppId::from_path(r"C:\chat\1.1\chat.exe");
        let hold = |version: &str, direction| {
            let app = AppId::from_path(&format!(r"C:\chat\{version}\chat.exe"));
            let remote = Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: Protocol::Tcp };
            send.send(crate::platform::PendingConnection { app, remote, direction, filter_id: 0 }).unwrap();
        };
        let mut next = || match runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap() }).as_ref() {
            ServerMessage::Alert(alert) => alert.kind.clone(),
            other => panic!("unexpected {other:?}"),
        };
        hold("1.1", Direction::Outbound);
        assert!(matches!(next(), AlertKind::Plugin { .. }));
        hold("1.1", Direction::Outbound); // held before the block took, read after it
        hold("1.2", Direction::Inbound);
        assert!(matches!(next(), AlertKind::Plugin { .. }));
        assert!(matches!(next(), AlertKind::NewApp { direction: Some(Direction::Inbound), .. }));
        assert!(rules.lock().unwrap().list().iter().any(|stored| stored.rule.app == updated));
        assert_eq!(store.lock().unwrap().list_prompt_alerts().len(), 2, "the first app's and the inbound one");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pending_alert_stays_visible_until_decided() {
        let engine = Engine::new();
        let _events = engine.subscribe();
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let app = AppId::from_path("/usr/bin/rotated-app");
        let mut last_notified = HashMap::new();
        let now = now_ms();
        {
            let store = store.lock().unwrap();
            store.insert_alert(
                &AlertKind::NewApp {
                    app: app.clone(),
                    remote: Some(Endpoint {
                        addr: "203.0.113.7".parse::<IpAddr>().unwrap(),
                        port: 443,
                        protocol: Protocol::Tcp,
                    }),
                    direction: Some(iris_core::Direction::Outbound),
                },
                now,
            );
        }
        assert_eq!(store.lock().unwrap().list_prompt_alerts().len(), 1);

        publish_pending(
            vec![crate::platform::PendingConnection {
                app: app.clone(),
                remote: Endpoint {
                    addr: "203.0.113.8".parse::<IpAddr>().unwrap(),
                    port: 443,
                    protocol: Protocol::Tcp,
                },
                direction: Direction::Outbound,
                filter_id: 0,
            }],
            &store,
            &engine,
            &mut last_notified,
        );

        assert_eq!(store.lock().unwrap().list_prompt_alerts().len(), 1);
    }

    #[test]
    fn pending_connection_republishes_on_retry() {
        let engine = Engine::new();
        let mut events = engine.subscribe();
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let app = AppId::from_path("/usr/bin/retry-example");
        let mut last_notified = HashMap::new();

        let conn = crate::platform::PendingConnection {
            app: app.clone(),
            remote: Endpoint {
                addr: "203.0.113.7".parse::<IpAddr>().unwrap(),
                port: 443,
                protocol: Protocol::Tcp,
            },
            direction: Direction::Outbound,
            filter_id: 0,
        };

        publish_pending(vec![conn.clone()], &store, &engine, &mut last_notified);
        let ServerMessage::Alert(alert1) = Arc::unwrap_or_clone(events.try_recv().unwrap()) else {
            panic!("expected first alert");
        };

        // the per-app throttle has lapsed
        last_notified.insert((app.clone(), Direction::Outbound), 0);
        publish_pending(vec![conn], &store, &engine, &mut last_notified);
        let ServerMessage::Alert(alert2) = Arc::unwrap_or_clone(events.try_recv().unwrap()) else {
            panic!("expected second alert on retry");
        };

        assert_eq!(alert1.id, alert2.id);
        assert_eq!(store.lock().unwrap().list_prompt_alerts().len(), 1);
    }
    #[test]
    fn a_retry_burst_in_one_batch_raises_one_alert() {
        let engine = Engine::new();
        let mut events = engine.subscribe();
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let denied = |port| crate::platform::PendingConnection {
            app: AppId::from_path("/usr/bin/retrying-app"),
            remote: Endpoint {
                addr: "203.0.113.9".parse::<IpAddr>().unwrap(),
                port,
                protocol: Protocol::Tcp,
            },
            direction: Direction::Outbound,
            filter_id: 0,
        };
        let burst = (0..50).map(|n| denied(443 + n)).collect();
        publish_pending(burst, &store, &engine, &mut HashMap::new());

        assert!(matches!(events.try_recv().as_deref(), Ok(ServerMessage::Alert(_))));
        assert!(events.try_recv().is_err());
        assert_eq!(store.lock().unwrap().list_prompt_alerts().len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn a_drop_storm_lands_as_one_counted_row_per_remote() {
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let (send, blocked) = std::sync::mpsc::sync_channel(64);
        let engine = Engine::new();
        let mut events = engine.subscribe();
        // filter 7 stands for a rule's, filter 0 for lockdown's or a feed's
        let by_rule = |tally: &HashMap<u64, iris_core::BlockCount>| tally.get(&7).map(|blocks| (1, *blocks)).into_iter().collect();
        start_blocked_logger(blocked, store.clone(), engine, |ip: &IpAddr| ip.to_string() == "203.0.113.9", by_rule, |alerts| alerts).unwrap();
        let drop = |port| crate::platform::PendingConnection {
            app: AppId::from_path(r"C:\Apps\retrying.exe"),
            remote: Endpoint {
                addr: "203.0.113.9".parse::<IpAddr>().unwrap(),
                port,
                protocol: Protocol::Tcp,
            },
            direction: Direction::Outbound,
            filter_id: 0,
        };
        for _ in 0..40 {
            send.send(drop(443)).unwrap();
        }
        for _ in 0..2 {
            send.send(crate::platform::PendingConnection { filter_id: 7, ..drop(80) }).unwrap();
        }

        let started = Instant::now();
        let rows = loop {
            let rows = store.lock().unwrap().list_blocked(10);
            if rows.len() == 2 || started.elapsed() > Duration::from_secs(5) {
                break rows;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let count = |port| rows.iter().find(|row| row.remote.port == port).map(|row| row.count);
        assert_eq!(count(443), Some(40));
        assert_eq!(count(80), Some(2));
        let by_rule = store.lock().unwrap().rule_blocks();
        assert_eq!(by_rule.keys().collect::<Vec<_>>(), [&1]);
        assert_eq!(by_rule[&1].count, 2, "only the drops by the rule's own filter");
        assert!(rows.iter().all(|row| row.first_ms <= row.last_ms));
        // the listed address alerts once however many times it was dropped
        assert!(matches!(events.try_recv().as_deref(), Ok(ServerMessage::Alert(_))));
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn a_listed_domain_alerts_once_per_host_and_names_the_listed_parent() {
        let listed = |host: &str| {
            iris_core::domainfeed::domain_and_parents(host)
                .find(|name| *name == "evil.example.com")
                .map(|name| (name.to_string(), "Botvrij.eu domains".to_string()))
        };
        let lookup = |host: &str| (r"C:\Apps\bot.exe".to_string(), host.to_string());
        let mut flagged = HashSet::new();
        let lookups = [lookup("evil.example.com"), lookup("cdn.evil.example.com"), lookup("example.com"), lookup("evil.example.com")];
        let messages: Vec<String> = domain_alerts(&lookups, listed, &mut flagged)
            .into_iter()
            .map(|kind| match kind {
                AlertKind::Watch { reason: iris_core::WatchReason::ThreatFeedDomain, message, detail: Some(detail), .. } => {
                    format!("{}: {message}", detail.host.unwrap_or_default())
                }
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(
            messages,
            [
                "evil.example.com: bot.exe looked up evil.example.com, which is on Botvrij.eu domains",
                "cdn.evil.example.com: bot.exe looked up cdn.evil.example.com, which is on Botvrij.eu domains (listed as evil.example.com)",
            ]
        );
        assert!(domain_alerts(&lookups, listed, &mut flagged).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn only_threat_feed_addresses_alert_and_each_only_once() {
        let row = |addr: &str, direction| iris_core::BlockedConnection {
            app: AppId::from_path(r"C:\Apps\bot.exe"),
            remote: Endpoint { addr: addr.parse().unwrap(), port: 443, protocol: Protocol::Tcp },
            direction,
            first_ms: 0,
            last_ms: 0,
            count: 1,
        };
        let listed = |ip: &IpAddr| ip.to_string().starts_with("198.51.100.");
        let mut flagged = HashSet::new();
        let rows = [
            row("198.51.100.7", Direction::Outbound),
            row("203.0.113.1", Direction::Outbound),
            row("198.51.100.8", Direction::Inbound),
        ];
        let alerts = feed_alerts(&rows, &listed, &mut flagged);
        let messages: Vec<_> = alerts
            .iter()
            .map(|kind| match kind {
                AlertKind::Watch { reason: iris_core::WatchReason::ThreatFeed, message, detail: Some(detail), .. } => {
                    assert_eq!(detail.remote_port, Some(443));
                    message.as_str()
                }
                _ => panic!("not a threat-feed alert"),
            })
            .collect();
        assert_eq!(
            messages,
            [
                "Blocked bot.exe from reaching 198.51.100.7, an address on a threat feed",
                "Blocked 198.51.100.8, an address on a threat feed, from reaching bot.exe",
            ]
        );
        assert!(feed_alerts(&rows, &listed, &mut flagged).is_empty());
    }

    #[test]
    fn respawn_returns_at_once_and_restarts_after_a_panic() {
        let (runs, ran) = std::sync::mpsc::channel();
        let mut attempt = 0;
        let started = std::time::Instant::now();
        respawn("iris-respawn-test", move || {
            attempt += 1;
            runs.send(attempt).unwrap();
            assert!(attempt > 1, "first run panics");
        })
        .unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        let wait = Duration::from_secs(5);
        assert_eq!(ran.recv_timeout(wait).unwrap(), 1);
        assert_eq!(ran.recv_timeout(wait).unwrap(), 2);
        assert!(ran.recv_timeout(Duration::from_millis(1500)).is_err());
    }
}

/// start monitoring and the flush loop on their own threads and return.
pub fn spawn(
    engine: Engine,
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
    enrich: Arc<EnrichmentRegistry>,
) {
    let agg = Arc::new(Mutex::new(Aggregator::new(Instant::now())));

    #[cfg(has_platform)]
    let dns = engine.dns.clone();

    #[cfg(has_platform)]
    let byte_monitor = match crate::platform::Monitor::start(agg.clone(), dns.clone()) {
        Ok(m) => Some(m),
        Err(e) => {
            tracing::error!("byte monitor unavailable (connections still shown): {e}");
            None
        }
    };

    #[cfg(has_platform)]
    // the first monitor handle moves into the first spawned sampler; later
    // respawns start with no capture and their capture restart path brings it
    // back within 30 ticks, the same self-heal a degraded boot gets
    let mut first_monitor = Some(byte_monitor);

    if let Some(pending) = rules
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take_pending_receiver()
    {
        if let Err(error) = start_pending_publisher(pending, rules.clone(), store.clone(), engine.clone()) {
            tracing::error!("cannot start the pending publisher: {error}");
        }
    }
    #[cfg(windows)]
    if let Some(blocked) = rules
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take_blocked_receiver()
    {
        let feeds = rules.clone();
        let listed = move |ip: &IpAddr| feeds.lock().unwrap_or_else(|error| error.into_inner()).feed_hit(ip);
        let owners = rules.clone();
        let by_rule = move |tally: &HashMap<u64, iris_core::BlockCount>| {
            owners.lock().unwrap_or_else(|error| error.into_inner()).blocks_by_rule(tally)
        };
        let answers = rules.clone();
        let answer = move |alerts| crate::respond::respond_all(&answers, alerts, now_ms());
        if let Err(error) = start_blocked_logger(blocked, store.clone(), engine.clone(), listed, by_rule, answer) {
            tracing::error!("cannot start the blocked logger: {error}");
        }
    }

    let registry = enrich.clone();
    let queue = match start_enrich_worker(enrich, store.clone(), engine.clone()) {
        Ok(queue) => queue,
        Err(error) => {
            tracing::error!("cannot start the enrich worker: {error}");
            std::sync::mpsc::sync_channel(0).0
        }
    };
    let enrich = Enrich { registry, queue };

    // the sample loop runs on a dedicated thread, not the async reactor: every
    // tick takes the store lock for its SQLite write, so a stalled reactor or
    // one slow write must never delay samples for every connected UI. the
    // loop's only engine work is a broadcast send that never blocks.
    // a panic inside a tick must not end monitoring for the life of the process,
    // and the SCM only restarts the engine when the service reports failure, so
    // the sampling thread is respawned instead of dying with the panic
    let started = respawn("iris-sample-loop", move || {
        #[cfg(has_platform)]
        let byte_monitor = first_monitor.take().unwrap_or_else(|| {
            tracing::warn!("respawned sample loop will retry byte capture");
            None
        });
        sample_forever(
            engine.clone(),
            rules.clone(),
            store.clone(),
            enrich.clone(),
            agg.clone(),
            dns.clone(),
            byte_monitor,
        )
    });
    if let Err(error) = started {
        tracing::error!("cannot start the sample loop: {error}");
    }
}

/// resolve and push enrichment off the tick path so a slow enricher never
/// delays the next sample. this is a plain thread, not an async worker: a
/// built-in enricher may touch disk (the watchlist file) and an out-of-process
/// plugin proxy blocks on a pipe round-trip. one long-lived worker drains a
/// bounded queue, so a stalled plugin backs the queue up instead of piling up
/// a thread per tick
fn start_enrich_worker(
    enrich: Arc<EnrichmentRegistry>,
    store: Arc<Mutex<Store>>,
    engine: Engine,
) -> io::Result<SyncSender<Vec<EnrichTarget>>> {
    let (queue, targets) = std::sync::mpsc::sync_channel(64);
    respawn("iris-enrich", move || {
        for target in targets.iter().flatten() {
            enrich_one(&enrich, &store, &engine, target);
        }
    })?;
    Ok(queue)
}

fn enrich_one(
    enrich: &EnrichmentRegistry,
    store: &Mutex<Store>,
    engine: &Engine,
    target: EnrichTarget,
) {
    let annotations = enrich.resolve(&target);
    if annotations.is_empty() {
        return;
    }
    // a danger-severity annotation is alert-worthy: the first sighting persists
    // and toasts, not just a drawer badge
    for a in annotations
        .iter()
        .filter(|a| a.severity == Severity::Danger)
    {
        let kind = AlertKind::Plugin {
            source: a.label.clone(),
            message: format!("{} flagged {}", a.label, target_name(&target)),
        };
        let alert = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert_alert(&kind, now_ms());
        engine.publish(ServerMessage::Alert(alert));
    }
    engine.publish(ServerMessage::Enrichment {
        target,
        annotations,
    });
}

#[derive(Clone)]
struct Enrich {
    registry: Arc<EnrichmentRegistry>,
    queue: SyncSender<Vec<EnrichTarget>>,
}

/// run the per-second sampler until it unwinds. [`respawn`] restarts this
/// whole function after a panic so one bad tick never ends
/// monitoring.
fn sample_forever(
    engine: Engine,
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
    enrich: Enrich,
    #[cfg(has_platform)] agg: Arc<Mutex<Aggregator>>,
    #[cfg(has_platform)] dns: crate::platform::DnsMap,

    #[cfg(has_platform)] byte_monitor: Option<crate::platform::Monitor>,
) {
    #[cfg(has_platform)]
    let mut tracker = Tracker::new(agg.clone(), dns.clone());
    let mut watcher = crate::watch::Watcher::default();
    let told = {
        let store = store.lock().unwrap_or_else(|e| e.into_inner());
        [store.name_alerts(), store.check_in_alerts()].concat()
    };
    let mut suspects = crate::suspect::Suspects::remembering(&told);
    let mut baselines = crate::baseline::Baselines::default();
    let mut heuristics = rules.lock().unwrap_or_else(|e| e.into_inner()).heuristics();

    #[cfg(has_platform)]
    let mut byte_monitor = byte_monitor;

    let mut ticks: u64 = 0;
    // register everything already connected silently on the first tick so a
    // fresh start does not toast every already-running app at once
    let mut baseline_done = false;
    // whether the UI has been told byte capture is down; only transitions
    // publish, so a long outage does not spam every client
    #[cfg(all(has_platform, target_os = "windows"))]
    let mut degraded_published = false;
    // lookups waiting for the domain-feed check, and the hosts already flagged
    let mut lookups: Vec<(String, String)> = Vec::new();
    let mut flagged_hosts: HashSet<String> = HashSet::new();

    let mut mode = rules.lock().unwrap_or_else(|e| e.into_inner()).mode();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let now = now_ms();
        let mut tick = tracker.tick(now);

        // record usage + first-seen alerts under one store lock. recover a
        // poisoned guard so one panicking tick never silently ends all
        // history and alerting
        let any_online = tick.apps.iter().any(|app| app.online);
        let checks_gateway = baseline_done && watcher.checks_gateway();
        let mut network = None;
        // a busy rule store keeps last tick's switches, and skips this gateway check
        if let Ok(rules) = rules.try_lock() {
            heuristics = rules.heuristics();
            network = checks_gateway.then(|| rules.network()).flatten();
        }
        // like first-seen apps, connections already open at start are taken in silently
        let alerting = baseline_done;
        let suspicious = suspects.observe_tick(&tick, &heuristics);
        // answered before the store lock, which is never held while taking the rules
        let suspicious = if alerting { crate::respond::respond_all(&rules, suspicious, now) } else { Vec::new() };
        let quiet = heuristics.quiet_localhost;
        for app in unmet_versions(&store, &tick, quiet) {
            if let Some(alert) = follow_update(&rules, &store, &app, now) {
                engine.publish(ServerMessage::Alert(alert));
            }
        }
        {
            let mut store = store.lock().unwrap_or_else(|e| e.into_inner());
            let fresh_apps = store.record_tick_with(&tick, |app| quiet && loopback_only(app));
            let host_usage = tracker.take_host_usage();
            if baseline_done {
                for kind in watcher.observe(&tick, &host_usage, network, &store) {
                    let alert = store.insert_alert(&kind, tick.at_ms);
                    engine.publish(ServerMessage::Alert(alert));
                }
            }
            for kind in suspicious {
                engine.publish(ServerMessage::Alert(store.insert_alert(&kind, tick.at_ms)));
            }
            store.record_host_usage_with(tick.at_ms, &host_usage, |row| place_of(&tick, row, |addr| enrich.registry.country(addr)));
            store.record_connections(&tick, |addr| enrich.registry.country(addr));
            baseline_done = true;
            for app in &tick.apps {
                if alerting && app.online && fresh_apps.contains(&app.app) {
                    let mut conns = app.processes.iter().flat_map(|process| &process.conns);
                    // with localhost apps quiet, name the outside address that made this one count
                    let connection = if quiet {
                        conns.clone().find(|conn| !is_loopback(conn.remote.addr)).or_else(|| conns.next())
                    } else {
                        conns.next()
                    };
                    let alert = store.insert_alert(
                        &AlertKind::NewApp {
                            app: app.app.clone(),
                            remote: connection.map(|conn| conn.remote.clone()),
                            direction: connection.map(|conn| conn.direction),
                        },
                        now,
                    );
                    engine.publish(ServerMessage::Alert(alert));
                }
            }
        }

        // after the tick is recorded, which saves the hour that just ended
        if alerting {
            for kind in baselines.check(now, &store, &heuristics) {
                let alert = store.lock().unwrap_or_else(|e| e.into_inner()).insert_alert(&kind, now);
                engine.publish(ServerMessage::Alert(alert));
            }
        }

        // gather remote endpoints not enriched yet, before the tick is moved
        let conns = tick.apps.iter().flat_map(|app| &app.processes).flat_map(|proc| &proc.conns);
        let new_targets = enrich.registry.unseen(conns.map(|conn| conn.remote.addr));

        if let Some(current) = follow_caps(&engine, &rules, &store, &tick.apps, now) {
            mode = current;
        }
        tick.mode = mode;
        engine.publish(ServerMessage::Tick(tick));

        // a full queue means the enrichers are behind; forget these so a
        // later tick offers them again instead of losing them for the session
        if !new_targets.is_empty() {
            if let Err(TrySendError::Full(skipped)) = enrich.queue.try_send(new_targets) {
                enrich.registry.forget(&skipped);
            }
        }

        ticks += 1;
        if ticks.is_multiple_of(30) {
            tracker.clear_cache();
            #[cfg(has_platform)]
            if let Some(m) = byte_monitor.as_ref() {
                m.clear_cache();
                m.refresh_adapters();
            }
        }
        // a dead ETW session is invisible from inside: the trace object
        // still exists, events just stop. the one observable symptom is
        // an old last-event stamp while the connection view keeps
        // finding active sockets, so restart the capture when both hold.
        // quiet traffic with an old stamp stays alone.
        #[cfg(all(has_platform, target_os = "windows"))]
        if ticks.is_multiple_of(30) {
            const ETW_STALE_MS: u64 = 20_000;
            let capture_dead = byte_monitor
                .as_ref()
                .is_some_and(|m| m.ms_since_last_event() > ETW_STALE_MS);
            let capture_missing = byte_monitor.is_none();
            if (capture_dead && any_online) || capture_missing {
                tracing::warn!("byte capture stalled, restarting the ETW session");
                if capture_dead {
                    if let Some(dead) = byte_monitor.take() {
                        drop(dead);
                    }
                }
                crate::platform::Monitor::stop_leaked_sessions();
                let restarted = crate::platform::Monitor::start(agg.clone(), dns.clone());
                match restarted {
                    Ok(monitor) => {
                        byte_monitor = Some(monitor);
                        if degraded_published {
                            engine.publish(ServerMessage::CaptureDegraded { degraded: false });
                            degraded_published = false;
                        }
                    }
                    Err(e) => {
                        tracing::error!("byte monitor restart failed: {e}");
                        if !degraded_published {
                            engine.publish(ServerMessage::CaptureDegraded { degraded: true });
                            degraded_published = true;
                        }
                    }
                }
            }
        }
        #[cfg(has_platform)]
        {
            let fresh = agg.lock().unwrap_or_else(|e| e.into_inner()).take_fresh_lookups();
            let alerts = suspects.observe_lookups(&fresh, now, &heuristics);
            let alerts = if alerting { crate::respond::respond_all(&rules, alerts, now) } else { Vec::new() };
            if !alerts.is_empty() {
                let store = store.lock().unwrap_or_else(|e| e.into_inner());
                for kind in alerts {
                    engine.publish(ServerMessage::Alert(store.insert_alert(&kind, now)));
                }
            }
            lookups.extend(fresh);
        }
        if !lookups.is_empty() {
            let alerts = check_domain_feeds(&rules, &mut lookups, &mut flagged_hosts, now);
            if !alerts.is_empty() {
                let store = store.lock().unwrap_or_else(|e| e.into_inner());
                for kind in alerts {
                    engine.publish(ServerMessage::Alert(store.insert_alert(&kind, now)));
                }
            }
        }
        // fold the lookups seen this minute into the DNS log: one write a minute
        #[cfg(has_platform)]
        if ticks.is_multiple_of(60) {
            let rows = agg.lock().unwrap_or_else(|e| e.into_inner()).take_lookups();
            store.lock().unwrap_or_else(|e| e.into_inner()).record_dns(&rows, now);
        }
        if ticks.is_multiple_of(10) {
            check_quotas(&engine, &rules, &store, now);
        }
        if ticks == 1 || ticks.is_multiple_of(3600) {
            settle_stale_prompts(&store.lock().unwrap_or_else(|e| e.into_inner()), now);
        }
        // hourly: usage older than 45 days, then history past its retention
        // time or over the size cap
        if ticks.is_multiple_of(3600) {
            store.lock().unwrap_or_else(|e| e.into_inner()).prune_usage(now.saturating_sub(45 * 86_400_000));
            prune_history(&store, now);
        }
    }
}

/// prune history a batch at a time, taking the store's lock per batch so the
/// engine's own writes get in between. the round limit bounds one hour's work
fn prune_history(store: &Mutex<Store>, now: u64) {
    const ROUNDS: usize = 200;
    for _ in 0..ROUNDS {
        if !store.lock().unwrap_or_else(|e| e.into_inner()).prune_history_step(now) {
            break;
        }
    }
}

/// online apps not seen before whose folder names a version, so that each may
/// be an update. with localhost apps quiet, one counts once it reaches outside
fn unmet_versions(store: &Mutex<Store>, tick: &StatsTick, quiet: bool) -> Vec<AppId> {
    let store = store.lock().unwrap_or_else(|e| e.into_inner());
    let counts = |app: &&AppSample| app.online && !(quiet && loopback_only(app));
    let unmet = tick.apps.iter().filter(counts).map(|app| &app.app).filter(|app| !store.knows_app(app.as_str()));
    unmet.filter(|app| app.versioned().is_some()).cloned().collect()
}

/// the first time `app` is seen, let the blocks of the version before it follow
/// ([`RuleStore::follow_update`]) and return the alert that says so. an update
/// with nothing blocked is noted without an alert when only an administrator can
/// have put it there. any other app is left out of `store`, to be announced as new
fn follow_update(rules: &Mutex<RuleStore>, store: &Mutex<Store>, app: &AppId, now: u64) -> Option<Alert> {
    // both locks, rules first, so no one else announces the app in between
    let mut rules = rules.lock().unwrap_or_else(|e| e.into_inner());
    let store = store.lock().unwrap_or_else(|e| e.into_inner());
    if store.knows_app(app.as_str()) {
        return None;
    }
    let copied = rules.follow_update(app, &store.app_ids())?;
    if copied || in_program_files(app) {
        store.ensure_app(app.as_str(), None, now);
    }
    let message = format!("{} was updated into a new folder, so Iris copied its block rules there", app.file_name());
    copied.then(|| store.insert_alert(&AlertKind::Plugin { source: "Iris".into(), message }, now))
}

fn in_program_files(app: &AppId) -> bool {
    let mut roots = ["ProgramFiles", "ProgramFiles(x86)"].into_iter().filter_map(|name| std::env::var(name).ok());
    roots.any(|root| app.as_str().starts_with(&format!("{}\\", root.to_lowercase())))
}

/// an app file that no longer exists, as after an update that moved it
pub(crate) fn app_is_gone(path: &str) -> bool {
    let path = std::path::Path::new(path);
    path.is_absolute() && !path.exists()
}

/// settle pending prompts nobody can act on: the app is gone, or the prompt is
/// over a day old. an app still being denied raises a fresh one on its next try
fn settle_stale_prompts(store: &Store, now: u64) {
    for alert in store.list_prompt_alerts() {
        if let AlertKind::NewApp { app, .. } = &alert.kind {
            if now.saturating_sub(alert.at_ms) > 86_400_000 || app_is_gone(app.as_str()) {
                store.ack_alert(alert.id);
            }
        }
    }
}

fn follow_caps(engine: &Engine, rules: &Mutex<RuleStore>, store: &Mutex<Store>, apps: &[AppSample], now: u64) -> Option<FirewallMode> {
    // a held rule store means a change is under way; the next tick catches up
    let mut rules = match rules.try_lock() {
        Ok(rules) => rules,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    let notice = rules.follow_flows(apps);
    let mode = rules.mode();
    drop(rules);
    if let Some(kind) = notice {
        let alert = store.lock().unwrap_or_else(|e| e.into_inner()).insert_alert(&kind, now);
        engine.publish(ServerMessage::Alert(alert));
    }
    Some(mode)
}

fn check_quotas(engine: &Engine, rules: &Mutex<RuleStore>, store: &Mutex<Store>, now: u64) {
    // a held rule store means a change is under way; the next check catches up
    let mut rules = match rules.try_lock() {
        Ok(rules) => rules,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    let reached = rules.check_quotas(now, |app, from, to| {
        store.lock().unwrap_or_else(|e| e.into_inner()).usage_bytes(app, from, to)
    });
    drop(rules);
    if reached.is_empty() {
        return;
    }
    let store = store.lock().unwrap_or_else(|e| e.into_inner());
    for kind in reached {
        let alert = store.insert_alert(&kind, now);
        engine.publish(ServerMessage::Alert(alert));
    }
}

/// an app whose every connection goes out to loopback. an inbound one counts
/// as reachable from outside: a connection row carries no bind address, so a
/// listener on 0.0.0.0 cannot be told from one on 127.0.0.1
fn loopback_only(app: &AppSample) -> bool {
    let mut conns = app.processes.iter().flat_map(|process| &process.conns).peekable();
    conns.peek().is_some()
        && conns.all(|conn| conn.direction == iris_core::Direction::Outbound && is_loopback(conn.remote.addr))
}

/// where this tick's traffic of an app with a host went: the country of the
/// host's address, or the network scope of a local one. a host only goes by a
/// name while a connection with that name is open. one name can be open at
/// addresses in several countries, so the app's own busiest connection decides
fn place_of(tick: &StatsTick, row: &HostUsage, country: impl Fn(IpAddr) -> Option<String>) -> Option<String> {
    let named = || {
        let conns = tick.apps.iter().flat_map(|app| {
            app.processes.iter().flat_map(|process| &process.conns).map(move |conn| (app.app == row.app, conn))
        });
        conns
            .filter(|(_, conn)| conn.host.as_ref() == Some(&row.host))
            .max_by_key(|(own, conn)| (*own, conn.rate_sent + conn.rate_recv))
            .map(|(_, conn)| conn.remote.addr)
    };
    let addr = row.host.parse().ok().or_else(named)?;
    match ip_scope(&addr) {
        "Public internet" | "Unspecified" => country(addr),
        scope => Some(scope.into()),
    }
}

#[cfg(test)]
mod localhost_tests {
    use super::{follow_update, is_loopback, loopback_only, place_of, unmet_versions};
    use iris_core::{AlertKind, AppId, AppSample, ByteCounts, Conn, ConnState, Direction, Endpoint, HostUsage, ProcSample, Protocol, Rule, StatsTick};
    use iris_store::Store;
    use std::sync::Mutex;

    fn app(conns: &[(&str, Direction)]) -> AppSample {
        AppSample {
            app: AppId::from_path("c:/tools/relay.exe"),
            name: None,
            rate_sent: 0,
            rate_recv: 0,
            total: ByteCounts::default(),
            connections: conns.len() as u32,
            online: true,
            hosts: Vec::new(),
            processes: vec![ProcSample {
                pid: 1,
                service: None,
                rate_sent: 0,
                rate_recv: 0,
                total: ByteCounts::default(),
                online: true,
                conns: conns
                    .iter()
                    .map(|&(addr, direction)| Conn {
                        remote: Endpoint { addr: addr.parse().unwrap(), port: 8080, protocol: Protocol::Tcp },
                        host: None,
                        local_port: 50000,
                        direction,
                        state: ConnState::Active,
                        rate_sent: 0,
                        rate_recv: 0,
                    })
                    .collect(),
            }],
        }
    }

    fn tick(at_ms: u64, app: AppSample) -> StatsTick {
        StatsTick { at_ms, total_rate_sent: 0, total_rate_recv: 0, apps: vec![app], adapters: Vec::new(), mode: Default::default() }
    }

    /// what the monitor counts as fresh with the switch at `quiet`
    fn fresh(store: &mut Store, tick: &StatsTick, quiet: bool) -> usize {
        store.record_tick_with(tick, |app| quiet && loopback_only(app)).len()
    }

    #[test]
    fn treats_every_loopback_form_as_this_pc_and_nothing_else() {
        for addr in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback(addr.parse().unwrap()), "{addr}");
        }
        for addr in ["192.168.1.10", "169.254.1.1", "224.0.0.251", "fe80::1", "ff02::fb", "8.8.8.8", "::ffff:8.8.8.8"] {
            assert!(!is_loopback(addr.parse().unwrap()), "{addr}");
        }
    }

    #[test]
    fn a_host_is_placed_by_its_own_address_or_that_of_its_connection() {
        let mut app = app(&[("192.168.1.10", Direction::Outbound), ("203.0.113.7", Direction::Outbound)]);
        let conns = &mut app.processes[0].conns;
        conns[0].host = Some("nas.example".into());
        conns[1].host = Some("site.example".into());
        let tick = tick(1_000, app);
        let place = |host: &str| {
            let row = HostUsage { app: tick.apps[0].app.clone(), host: host.into(), bytes: ByteCounts::default() };
            place_of(&tick, &row, |addr| (addr.to_string() == "203.0.113.7").then(|| "Canada".into()))
        };
        for (host, expected) in [
            ("site.example", Some("Canada")),
            ("203.0.113.7", Some("Canada")),
            ("198.51.100.4", None),
            ("nas.example", Some("Private network")),
            ("fe80::1", Some("Link-local")),
            ("0.0.0.0", None),
            ("closed.example", None),
        ] {
            assert_eq!(place(host).as_deref(), expected, "{host}");
        }
    }

    #[test]
    fn a_name_open_at_several_addresses_is_placed_by_the_apps_own_busiest_one() {
        let named = |path: &str, addrs: &[(&str, u64)]| {
            let mut sample = app(&addrs.iter().map(|&(addr, _)| (addr, Direction::Outbound)).collect::<Vec<_>>());
            sample.app = AppId::from_path(path);
            for (conn, &(_, rate)) in sample.processes[0].conns.iter_mut().zip(addrs) {
                (conn.host, conn.rate_recv) = (Some("cdn.example".into()), rate);
            }
            sample
        };
        let mut tick = tick(1_000, named("c:/a.exe", &[("203.0.113.1", 900)]));
        tick.apps.push(named("c:/b.exe", &[("203.0.113.2", 0), ("203.0.113.3", 50), ("203.0.113.4", 0)]));
        for (path, expected) in [("c:/a.exe", "203.0.113.1"), ("c:/b.exe", "203.0.113.3"), ("c:/gone.exe", "203.0.113.1")] {
            let row = HostUsage { app: AppId::from_path(path), host: "cdn.example".into(), bytes: ByteCounts::default() };
            assert_eq!(place_of(&tick, &row, |addr| Some(addr.to_string())).as_deref(), Some(expected), "{path}");
        }
    }

    #[test]
    fn an_updated_app_keeps_its_block_and_is_new_only_outside_program_files() {
        let dir = crate::rules::tests::scratch("first-seen-update");
        let rules = Mutex::new(crate::rules::tests::open(&dir));
        let store = Mutex::new(Store::open_in_memory().unwrap());
        // the alert a first sighting raises, and whether the app is left to be announced as new
        let meet = |path: &str| {
            let sample = AppSample { app: AppId::from_path(path), ..app(&[("203.0.113.7", Direction::Outbound)]) };
            let tick = tick(1_000, sample);
            let unmet = unmet_versions(&store, &tick, true);
            assert_eq!(unmet.len(), 1);
            let alert = follow_update(&rules, &store, &unmet[0], 1_000);
            let is_new = fresh(&mut store.lock().unwrap(), &tick, true) == 1;
            assert!(unmet_versions(&store, &tick, true).is_empty(), "met once");
            (alert.map(|alert| alert.kind), is_new)
        };
        let installed = |version: &str| format!(r"{}\chat\{version}\chat.exe", std::env::var("ProgramFiles").unwrap());
        assert!(matches!(meet(&installed("1.0")), (None, true)));
        assert!(matches!(meet(&installed("1.1")), (None, false)));
        // anyone can make a folder elsewhere
        assert!(matches!(meet(r"C:\Users\me\chat\1.0\chat.exe"), (None, true)));
        assert!(matches!(meet(r"C:\Users\me\chat\1.1\chat.exe"), (None, true)));

        rules.lock().unwrap().add(Rule::block_outbound(AppId::from_path(r"C:\Users\me\chat\1.1\chat.exe"))).unwrap();
        let (Some(AlertKind::Plugin { message, .. }), false) = meet(r"C:\Users\me\chat\1.2\chat.exe") else { panic!("the block should follow") };
        assert_eq!(message, "chat.exe was updated into a new folder, so Iris copied its block rules there");
        assert_eq!(rules.lock().unwrap().list().len(), 2);

        // a block left on another version is never passed over in silence
        rules.lock().unwrap().add(Rule::block_outbound(AppId::from_path(&installed("1.0")))).unwrap();
        assert!(matches!(meet(&installed("1.2")), (None, true)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_localhost_only_app_is_quiet_only_with_the_switch_on() {
        let local = tick(1_000, app(&[("127.0.0.1", Direction::Outbound), ("::1", Direction::Outbound)]));
        assert_eq!(fresh(&mut Store::open_in_memory().unwrap(), &local, false), 1);
        assert_eq!(fresh(&mut Store::open_in_memory().unwrap(), &local, true), 0);
    }

    #[test]
    fn a_quiet_app_still_alerts_when_it_first_reaches_outside() {
        let mut store = Store::open_in_memory().unwrap();
        let local = tick(1_000, app(&[("127.0.0.1", Direction::Outbound)]));
        assert_eq!(fresh(&mut store, &local, true), 0);
        assert!(store.list_apps().is_empty(), "not counted as seen");
        let outside = tick(2_000, app(&[("127.0.0.1", Direction::Outbound), ("203.0.113.7", Direction::Outbound)]));
        assert_eq!(fresh(&mut store, &outside, true), 1);
        assert_eq!(fresh(&mut store, &outside, true), 0, "and only once");
    }

    #[test]
    fn a_listener_reached_from_loopback_still_alerts() {
        // the peer is local, but the bind may be 0.0.0.0, reachable from the LAN
        let inbound = tick(1_000, app(&[("127.0.0.1", Direction::Inbound)]));
        assert_eq!(fresh(&mut Store::open_in_memory().unwrap(), &inbound, true), 1);
        let lan = tick(1_000, app(&[("192.168.1.20", Direction::Outbound)]));
        assert_eq!(fresh(&mut Store::open_in_memory().unwrap(), &lan, true), 1);
    }
}
