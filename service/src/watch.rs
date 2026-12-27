//! iris's own watchers, run on the monitor thread once per tick: an app moving
//! far more data than usual, an established app reaching a new domain, a
//! decided app replaced on disk, and a gateway answering from a new hardware
//! address. each one is rate limited, since an alert nobody reads is noise.

use iris_core::{amount, AlertKind, AppId, Granularity, HostUsage, NetworkIdentity, StatsTick, WatchReason};
use iris_store::{Fingerprint, Store};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};

/// a minute has to move at least this much before it can count as a spike
const SPIKE_FLOOR_BYTES: u64 = 250 * 1024 * 1024;
/// and this many times the app's usual busy minute
const SPIKE_FACTOR: u64 = 10;
/// busy minutes remembered per app to judge what usual is
const SPIKE_HISTORY: usize = 30;
const SPIKE_MIN_HISTORY: usize = 10;
const SPIKE_COOLDOWN_MS: u64 = 3_600_000;

/// an app has to be this old before a new domain is worth mentioning; before
/// that it is still showing what it normally talks to
const NEW_HOST_LEARNING_MS: u64 = 7 * 86_400_000;
const NEW_HOST_PER_APP_PER_DAY: u32 = 3;
/// an app that already uses this many domains, such as a browser, reaches new
/// ones all the time, so another says nothing
const NEW_HOST_BUSY_APP: usize = 10;
/// known domains held in memory across all apps before the cache is dropped
const KNOWN_DOMAINS_CAP: usize = 20_000;

const FINGERPRINT_EVERY_TICKS: u64 = 60;
/// an app file is hashed at most this often, however often its timestamp
/// moves, so an app that keeps touching its own file costs one hash an hour
const REHASH_AFTER_MS: u64 = 3_600_000;
const DECISIONS_EVERY_TICKS: u64 = 300;
const GATEWAY_EVERY_TICKS: u64 = 30;

#[derive(Default)]
struct Spike {
    minute: u64,
    bytes: u64,
    history: VecDeque<u64>,
    last_alert_ms: Option<u64>,
}

#[derive(Default)]
pub struct Watcher {
    ticks: u64,
    spikes: HashMap<String, Spike>,
    domains: HashMap<String, HashSet<String>>,
    new_host_budget: HashMap<String, (u64, u32)>,
    decided: HashSet<String>,
    hashes: HashQueue,
}

/// a file to fingerprint off the tick, and the fingerprint it had
struct HashJob {
    app: AppId,
    size: u64,
    modified_ms: u64,
    previous: Option<Fingerprint>,
}

/// a finished fingerprint and whether it shows the binary changed
struct Hashed {
    app: AppId,
    current: Fingerprint,
    changed: bool,
}

/// app files are hashed on a thread of their own, so a 64 MiB read never
/// holds up the tick or the store lock. one job per file at a time, and a file
/// is hashed at most once per [`REHASH_AFTER_MS`]
#[derive(Default)]
struct HashQueue {
    worker: Option<(std::sync::mpsc::Sender<HashJob>, std::sync::mpsc::Receiver<Hashed>)>,
    pending: HashSet<String>,
    last_hashed: HashMap<String, u64>,
}

impl HashQueue {
    /// whether `path` may be hashed now; claims it until [`Self::finish`]
    fn claim(&mut self, path: &str, now: u64) -> bool {
        if self.pending.contains(path) || self.last_hashed.get(path).is_some_and(|at| now.saturating_sub(*at) < REHASH_AFTER_MS) {
            return false;
        }
        self.pending.insert(path.to_owned());
        self.last_hashed.insert(path.to_owned(), now);
        true
    }

    fn finish(&mut self, path: &str) {
        self.pending.remove(path);
    }

    /// hand a claimed job to the worker, starting it the first time
    fn send(&mut self, job: HashJob) {
        if self.worker.is_none() {
            self.worker = spawn_hasher();
        }
        let path = job.app.0.clone();
        if self.worker.as_ref().is_none_or(|(jobs, _)| jobs.send(job).is_err()) {
            // no worker: the claim lapses and the file is tried again later
            self.worker = None;
            self.finish(&path);
        }
    }

    /// the fingerprints finished since the last call
    fn take(&mut self) -> Vec<Hashed> {
        let done: Vec<Hashed> = self.worker.as_ref().map(|(_, done)| done.try_iter().collect()).unwrap_or_default();
        for hashed in &done {
            self.finish(hashed.app.as_str());
        }
        done
    }

    fn trim(&mut self, now: u64) {
        self.last_hashed.retain(|_, at| now.saturating_sub(*at) < REHASH_AFTER_MS);
    }
}

fn spawn_hasher() -> Option<(std::sync::mpsc::Sender<HashJob>, std::sync::mpsc::Receiver<Hashed>)> {
    let (jobs, inbox) = std::sync::mpsc::channel::<HashJob>();
    let (outbox, done) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().name("app-hash".into()).stack_size(256 * 1024).spawn(move || {
        for job in inbox {
            let (current, changed) = judge_binary(job.previous.as_ref(), job.size, job.modified_ms, || {
                sha256_file(job.app.as_str(), job.size)
            });
            if outbox.send(Hashed { app: job.app, current, changed }).is_err() {
                break;
            }
        }
    });
    match spawned {
        Ok(_) => Some((jobs, done)),
        Err(error) => {
            tracing::warn!("could not start the app hasher: {error}");
            None
        }
    }
}

impl Watcher {
    /// whether this tick's observation checks the gateway. the network comes
    /// from the rule loop's own probe, so the gateway is not resolved twice
    pub fn checks_gateway(&self) -> bool {
        self.ticks.is_multiple_of(GATEWAY_EVERY_TICKS)
    }

    /// look over one tick and its per-host split, before the split is stored.
    /// `network` is the current network on a tick that [`Self::checks_gateway`]
    pub fn observe(
        &mut self,
        tick: &StatsTick,
        hosts: &[HostUsage],
        network: Option<NetworkIdentity>,
        store: &Store,
    ) -> Vec<AlertKind> {
        let mut alerts = Vec::new();
        if self.ticks.is_multiple_of(DECISIONS_EVERY_TICKS) {
            self.decided = store.trusted_apps().into_iter().collect();
            self.trim(tick.at_ms);
        }
        self.spikes(tick, hosts, &mut alerts);
        self.new_hosts(tick.at_ms, hosts, store, &mut alerts);
        self.hashed(store, &mut alerts);
        if self.ticks.is_multiple_of(FINGERPRINT_EVERY_TICKS) {
            self.fingerprints(tick, store);
        }
        if let Some(network) = network {
            gateway(&network, store, &mut alerts);
        }
        self.ticks = self.ticks.wrapping_add(1);
        alerts
    }

    /// keep a months-long session flat: the domain sets are a cache of the
    /// store and reload per app on demand, and past days' budgets are spent
    fn trim(&mut self, now: u64) {
        if self.domains.values().map(HashSet::len).sum::<usize>() > KNOWN_DOMAINS_CAP {
            self.domains.clear();
        }
        let today = now / 86_400_000;
        self.new_host_budget.retain(|_, (day, _)| *day == today);
        self.hashes.trim(now);
    }

    /// counts from `hosts`, which leaves out traffic inside this PC. an app's
    /// own rates include it
    fn spikes(&mut self, tick: &StatsTick, hosts: &[HostUsage], alerts: &mut Vec<AlertKind>) {
        let minute = Granularity::Minute.bucket_start(tick.at_ms);
        let mut moved: HashMap<&str, u64> = HashMap::new();
        for row in hosts {
            let bytes = moved.entry(row.app.as_str()).or_default();
            *bytes = bytes.saturating_add(row.bytes.total());
        }
        for app in &tick.apps {
            // taken once: an app can have two rows when its path has two spellings
            let bytes = moved.remove(app.app.as_str()).unwrap_or_default();
            let state = match self.spikes.get_mut(app.app.as_str()) {
                Some(state) => state,
                None => self.spikes.entry(app.app.0.clone()).or_default(),
            };
            if state.minute != minute {
                if let Some(message) = judge_minute(state, tick.at_ms, &app.app) {
                    alerts.push(AlertKind::Watch {
                        detail: None,
                        reason: WatchReason::TrafficSpike,
                        app: Some(app.app.clone()),
                        message,
                    });
                }
                state.minute = minute;
                state.bytes = 0;
            }
            state.bytes = state.bytes.saturating_add(bytes);
        }
    }

    fn new_hosts(&mut self, now: u64, hosts: &[HostUsage], store: &Store, alerts: &mut Vec<AlertKind>) {
        for row in hosts {
            let Some(domain) = registrable(&row.host) else {
                continue;
            };
            let known = match self.domains.get_mut(row.app.as_str()) {
                Some(known) => known,
                None => self.domains.entry(row.app.0.clone()).or_insert_with(|| {
                    store.fold_hosts(&row.app, |domains: &mut HashSet<String>, host| {
                        let Some(domain) = registrable(host) else {
                            return;
                        };
                        if !domains.contains(domain.as_ref()) {
                            domains.insert(domain.into_owned());
                        }
                    })
                }),
            };
            if known.contains(domain.as_ref()) {
                continue;
            }
            let busy = known.len() >= NEW_HOST_BUSY_APP;
            known.insert(domain.as_ref().to_owned());
            let established = store
                .first_seen(row.app.as_str())
                .is_some_and(|first| now.saturating_sub(first) >= NEW_HOST_LEARNING_MS);
            if busy || !established {
                continue;
            }
            let day = now / 86_400_000;
            let budget = self.new_host_budget.entry(row.app.0.clone()).or_insert((day, 0));
            if budget.0 != day {
                *budget = (day, 0);
            }
            if budget.1 >= NEW_HOST_PER_APP_PER_DAY {
                continue;
            }
            budget.1 += 1;
            alerts.push(AlertKind::Watch {
                detail: None,
                reason: WatchReason::NewHost,
                app: Some(row.app.clone()),
                message: format!("{} reached {domain} for the first time", row.app.file_name()),
            });
        }
    }

    /// queue a hash for each decided app whose file moved since its last
    /// fingerprint. the stat is cheap; the hash runs off the tick
    fn fingerprints(&mut self, tick: &StatsTick, store: &Store) {
        for app in tick.apps.iter().filter(|app| app.online) {
            if !self.decided.contains(app.app.as_str()) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(app.app.as_str()) else {
                continue;
            };
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |since| since.as_millis() as u64);
            let previous = store.fingerprint(app.app.as_str());
            if previous.as_ref().is_some_and(|p| (p.size, p.modified_ms) == (meta.len(), modified_ms)) {
                continue;
            }
            if self.hashes.claim(app.app.as_str(), tick.at_ms) {
                self.hashes.send(HashJob { app: app.app.clone(), size: meta.len(), modified_ms, previous });
            }
        }
    }

    /// store the fingerprints the hasher finished, and alert on a change
    fn hashed(&mut self, store: &Store, alerts: &mut Vec<AlertKind>) {
        for Hashed { app, current, changed } in self.hashes.take() {
            if store.fingerprint(app.as_str()).as_ref() != Some(&current) {
                store.set_fingerprint(app.as_str(), &current);
            }
            if changed {
                alerts.push(AlertKind::Watch {
                    detail: None,
                    reason: WatchReason::BinaryChanged,
                    message: format!(
                        "{} changed on disk since you decided about it; an update does this, so does tampering",
                        app.file_name()
                    ),
                    app: Some(app),
                });
            }
        }
    }
}

/// files above this are not hashed, so one hash stays short; they fall back
/// to the size and timestamp alone
const HASH_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// decide whether an app file changed and what to remember of it. the hash is
/// only taken when there is no fingerprint yet or the size or timestamp moved,
/// and a moved timestamp over identical bytes (a touch) is not a change. with
/// no hash on one side the old size-and-timestamp verdict stands
fn judge_binary(
    previous: Option<&Fingerprint>,
    size: u64,
    modified_ms: u64,
    hash: impl FnOnce() -> Option<String>,
) -> (Fingerprint, bool) {
    if let Some(previous) = previous.filter(|p| (p.size, p.modified_ms) == (size, modified_ms)) {
        return (previous.clone(), false);
    }
    let sha256 = hash();
    let same_bytes = previous.is_some_and(|p| p.sha256.is_some() && p.sha256 == sha256);
    let changed = previous.is_some() && !same_bytes;
    (Fingerprint { size, modified_ms, sha256 }, changed)
}

fn sha256_file(path: &str, size: u64) -> Option<String> {
    if size > HASH_MAX_BYTES {
        return None;
    }
    sha256_hex(std::fs::File::open(path).ok()?)
}

fn sha256_hex(mut input: impl std::io::Read) -> Option<String> {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => context.update(&buffer[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(context.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// at a minute boundary, decide whether the minute that just ended was a spike
fn judge_minute(state: &mut Spike, now: u64, app: &AppId) -> Option<String> {
    if state.bytes == 0 {
        return None;
    }
    let finished = state.bytes;
    let mut sorted: Vec<u64> = state.history.iter().copied().collect();
    if state.history.len() == SPIKE_HISTORY {
        state.history.pop_front();
    }
    state.history.push_back(finished);
    if sorted.len() < SPIKE_MIN_HISTORY {
        return None;
    }
    sorted.sort_unstable();
    let usual = sorted[sorted.len() / 2];
    let spiked = finished >= SPIKE_FLOOR_BYTES && finished >= usual.saturating_mul(SPIKE_FACTOR);
    if !spiked || state.last_alert_ms.is_some_and(|last| now.saturating_sub(last) < SPIKE_COOLDOWN_MS) {
        return None;
    }
    state.last_alert_ms = Some(now);
    let usual = if usual < 1_000_000 { "under 1 MB".to_string() } else { amount(usual) };
    Some(format!("{} moved {} in one minute. It usually moves {usual} in a busy minute", app.file_name(), amount(finished)))
}

/// the part of a hostname an owner registers, roughly: `cdn.example.com` is
/// `example.com`, `a.b.co.uk` is `b.co.uk`. addresses have none
pub(crate) fn registrable(host: &str) -> Option<Cow<'_, str>> {
    let host = host.trim_end_matches('.');
    let mut labels = host.rsplit('.');
    let last = labels.next()?;
    let second = labels.next()?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    // Only the last two or three labels matter. A slice preserves separators
    // and lets already-lowercase names hit the cache without allocating.
    let mut len = last.len() + 1 + second.len();
    if last.len() == 2 && second.len() <= 3 {
        if let Some(third) = labels.next() {
            len += third.len() + 1;
        }
    }
    let domain = &host[host.len() - len..];
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(domain.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(domain))
    }
}

fn gateway(network: &NetworkIdentity, store: &Store, alerts: &mut Vec<AlertKind>) {
    let Some(mac) = network.key.strip_prefix("mac:") else {
        return;
    };
    if let Some(previous) = store.replace_gateway_mac(&network.label, mac) {
        alerts.push(AlertKind::Watch {
            detail: None,
            reason: WatchReason::GatewayChanged,
            app: None,
            message: format!(
                "{} now answers from {mac} instead of {previous}; a new router explains this, otherwise something on the network may be intercepting traffic",
                network.label
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AppSample, ByteCounts};

    fn tick(at_ms: u64, bytes_per_sec: u64) -> StatsTick {
        StatsTick {
            at_ms,
            total_rate_sent: 0,
            total_rate_recv: bytes_per_sec,
            apps: vec![AppSample {
                app: AppId::from_path("c:/apps/sync.exe"),
                name: None,
                rate_sent: 0,
                rate_recv: bytes_per_sec,
                total: ByteCounts::default(),
                connections: 1,
                online: true,
                hosts: Vec::new(),
                processes: Vec::new(),
            }],
            adapters: Vec::new(),
            mode: iris_core::FirewallMode::default(),
        }
    }

    /// steady minutes, one of 600 MB, then a quiet one. each is the app's
    /// traffic, and what part of it left this PC
    fn spikes(left: impl Fn(u64) -> u64) -> Vec<String> {
        const MB: u64 = 1024 * 1024;
        let store = Store::open_in_memory().unwrap();
        let mut watcher = Watcher::default();
        let mut raised = Vec::new();
        for (n, bytes) in std::iter::repeat_n(MB, 12).chain([600 * MB, 0]).enumerate() {
            let bytes_out = left(bytes);
            let host = HostUsage { app: AppId::from_path("c:/apps/sync.exe"), host: "a.example".into(), bytes: ByteCounts { sent: 0, recv: bytes_out } };
            let hosts = if bytes_out > 0 { vec![host] } else { Vec::new() };
            // one exe started under two spellings of its path: two rows, one id
            let mut now = tick((n as u64 + 1) * 60_000, bytes);
            now.apps.push(now.apps[0].clone());
            raised.extend(watcher.observe(&now, &hosts, None, &store));
        }
        raised
            .into_iter()
            .filter_map(|kind| match kind {
                AlertKind::Watch { reason: WatchReason::TrafficSpike, message, .. } => Some(message),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_minute_far_above_the_usual_raises_one_spike_when_it_ends() {
        assert_eq!(spikes(|bytes| bytes), ["sync.exe moved 629 MB in one minute. It usually moves 1 MB in a busy minute"]);
    }

    #[test]
    fn traffic_inside_this_pc_is_not_a_spike() {
        assert!(spikes(|_| 0).is_empty());
        assert!(spikes(|bytes| bytes.min(2 * 1024 * 1024)).is_empty(), "little of it left the PC");
    }

    #[test]
    fn new_domains_alert_only_for_established_apps_and_only_once() {
        let store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("c:/apps/old.exe");
        store.ensure_app(app.as_str(), None, 0);
        let row = |host: &str| HostUsage { app: app.clone(), host: host.into(), bytes: ByteCounts { sent: 1, recv: 1 } };
        let mut watcher = Watcher::default();
        let later = NEW_HOST_LEARNING_MS + 1;
        let first = watcher.observe(&tick(later, 0), &[row("api.example.com"), row("203.0.113.9")], None, &store);
        assert_eq!(first.len(), 1);
        let again = watcher.observe(&tick(later + 1000, 0), &[row("cdn.example.com")], None, &store);
        assert!(again.is_empty(), "same registrable domain");

        let young = AppId::from_path("c:/apps/new.exe");
        store.ensure_app(young.as_str(), None, later);
        let quiet = watcher.observe(
            &tick(later + 2000, 0),
            &[HostUsage { app: young, host: "other.example.org".into(), bytes: ByteCounts::default() }],
            None,
            &store,
        );
        assert!(quiet.is_empty(), "still learning");
    }

    #[test]
    fn an_app_that_uses_many_sites_raises_no_new_site_alerts() {
        let now = NEW_HOST_LEARNING_MS + 1;
        let alerts = |sites: usize| {
            let mut store = Store::open_in_memory().unwrap();
            let app = AppId::from_path("c:/apps/browser.exe");
            store.ensure_app(app.as_str(), None, 0);
            let row = |host: String| HostUsage { app: app.clone(), host, bytes: ByteCounts { sent: 1, recv: 1 } };
            let known: Vec<_> = (0..sites).map(|n| row(format!("www.site{n}.com"))).collect();
            store.record_host_usage(now - 1, &known);
            Watcher::default().observe(&tick(now, 0), &[row("new.example".into())], None, &store).len()
        };
        assert_eq!((alerts(9), alerts(10)), (1, 0));
    }

    #[test]
    fn trim_drops_an_oversized_domain_cache_and_past_budgets() {
        let mut watcher = Watcher::default();
        let today = 20 * 86_400_000;
        watcher.domains.insert("a".into(), (0..KNOWN_DOMAINS_CAP + 1).map(|n| format!("d{n}.com")).collect());
        watcher.new_host_budget.insert("old".into(), (19, 3));
        watcher.new_host_budget.insert("now".into(), (20, 1));
        watcher.trim(today);
        assert!(watcher.domains.is_empty());
        assert_eq!(watcher.new_host_budget.keys().collect::<Vec<_>>(), ["now"]);
    }

    #[test]
    fn known_domains_survive_case_and_cache_reload_without_spending_the_budget() {
        let mut store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("c:/apps/fixture.exe");
        store.ensure_app(app.as_str(), None, 0);
        let row = |host: &str| HostUsage {
            app: app.clone(),
            host: host.into(),
            bytes: ByteCounts { sent: 1, recv: 1 },
        };
        let now = NEW_HOST_LEARNING_MS + 1;
        store.record_host_usage(
            now - 1,
            &[row("cdn.Existing.Co.UK."), row("media.existing.co.uk"), row("api.service.test"), row("192.0.2.1")],
        );
        let mut watcher = Watcher::default();
        for n in 0..2 {
            watcher.domains.clear();
            let at = now + n * 1000;
            let known = [row("api.existing.co.uk"), row("assets.service.test"), row("::FFFF:192.0.2.1")];
            assert!(watcher
                .observe(&tick(at, 0), &known, None, &store)
                .is_empty());
            assert_eq!(watcher.domains[app.as_str()].len(), 2);
        }
        let fresh = [
            row("one.example"),
            row("CDN.ONE.EXAMPLE."),
            row("two.example"),
            row("three.example"),
        ];
        assert_eq!(
            watcher
                .observe(&tick(now + 2_000, 0), &fresh, None, &store)
                .len(),
            3
        );
        assert!(watcher
            .observe(&tick(now + 3_000, 0), &fresh, None, &store)
            .is_empty());
    }

    #[test]
    fn registrable_domains() {
        assert!(matches!(
            registrable("CDN.example.com."),
            Some(Cow::Borrowed("example.com"))
        ));
        assert_eq!(registrable("a.Σ.CO.UK...").as_deref(), Some("Σ.co.uk"));
        assert_eq!(registrable("1.2.3.4..."), None);
        assert_eq!(registrable("cdn.Example.com.").as_deref(), Some("example.com"));
        assert_eq!(registrable("a.b.co.uk").as_deref(), Some("b.co.uk"));
        assert_eq!(registrable("example.com").as_deref(), Some("example.com"));
        assert_eq!(registrable("192.168.1.1"), None);
        assert_eq!(registrable("localhost"), None);
    }

    fn print(size: u64, modified_ms: u64, sha: Option<&str>) -> Fingerprint {
        Fingerprint { size, modified_ms, sha256: sha.map(String::from) }
    }

    #[test]
    fn a_touched_file_with_the_same_bytes_is_not_a_changed_binary() {
        let old = print(10, 100, Some("aa"));
        let (now, changed) = judge_binary(Some(&old), 10, 200, || Some("aa".into()));
        assert!(!changed);
        assert_eq!(now, print(10, 200, Some("aa")));
    }

    #[test]
    fn different_bytes_alert_and_unchanged_stamps_never_hash() {
        let old = print(10, 100, Some("aa"));
        let (now, changed) = judge_binary(Some(&old), 11, 200, || Some("bb".into()));
        assert!(changed);
        assert_eq!(now.sha256.as_deref(), Some("bb"));
        let (same, changed) = judge_binary(Some(&old), 10, 100, || panic!("hashed an unchanged file"));
        assert!(!changed);
        assert_eq!(same, old);
    }

    #[test]
    fn a_missing_hash_keeps_the_size_and_timestamp_verdict() {
        // first sight: baseline only, hashed once
        let (first, changed) = judge_binary(None, 10, 100, || Some("aa".into()));
        assert!(!changed);
        assert_eq!(first, print(10, 100, Some("aa")));
        // an old row without a hash cannot confirm a touch, so it alerts and learns the hash
        let (learned, changed) = judge_binary(Some(&print(10, 100, None)), 10, 200, || Some("aa".into()));
        assert!(changed);
        assert_eq!(learned.sha256.as_deref(), Some("aa"));
        // a file that cannot be hashed now alerts too
        assert!(judge_binary(Some(&print(10, 100, Some("aa"))), 10, 200, || None).1);
    }

    #[test]
    fn a_file_is_hashed_once_per_change_and_at_most_hourly() {
        let mut queue = HashQueue::default();
        assert!(queue.claim("c:/a.exe", 0));
        assert!(!queue.claim("c:/a.exe", 0), "already queued");
        queue.finish("c:/a.exe");
        assert!(!queue.claim("c:/a.exe", 60_000), "an app touching its own file waits out the hour");
        assert!(queue.claim("c:/b.exe", 60_000), "other files are not held up");
        assert!(queue.claim("c:/a.exe", REHASH_AFTER_MS));
        queue.trim(2 * REHASH_AFTER_MS);
        assert!(queue.last_hashed.is_empty());
    }

    #[test]
    fn a_moved_file_is_fingerprinted_off_the_tick() {
        let dir = std::env::temp_dir().join(format!("iris-hash-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.exe");
        std::fs::write(&path, b"abc").unwrap();
        let app = AppId(path.to_string_lossy().into_owned());
        let store = Store::open_in_memory().unwrap();
        store.set_fingerprint(app.as_str(), &print(1, 1, Some("old")));
        let mut watcher = Watcher::default();
        watcher.decided.insert(app.0.clone());
        let mut sample = tick(0, 0);
        sample.apps[0].app = app.clone();
        watcher.fingerprints(&sample, &store);
        let mut alerts = Vec::new();
        for _ in 0..500 {
            watcher.hashed(&store, &mut alerts);
            if !alerts.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(matches!(alerts[..], [AlertKind::Watch { reason: WatchReason::BinaryChanged, .. }]));
        let stored = store.fingerprint(app.as_str()).unwrap();
        assert_eq!(stored.sha256.as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert!(watcher.hashes.pending.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sha256_matches_the_known_digest() {
        assert_eq!(
            sha256_hex(std::io::Cursor::new(b"abc")).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(sha256_file("c:/definitely/not/here.exe", 1), None);
        assert_eq!(sha256_file("c:/any.exe", HASH_MAX_BYTES + 1), None);
    }
}
