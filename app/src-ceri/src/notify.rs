//! alerts surfaced from the host process as iris cards. the host is always
//! alive as long as Iris runs, so it raises a card the moment an alert arrives
//! over the pipe, and announces the backlog that accumulated while it was not
//! running. decisions get their own cards from the prompt module.

use iris_core::{Alert, AlertKind, FirewallMode};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// how long new-app cards gather before one is raised
const BATCH_WINDOW: Duration = Duration::from_secs(3);
/// the least time between two fresh new-app cards; a live one updates instead
const NEW_APP_GAP: Duration = Duration::from_secs(60);

/// host-side notification preferences and per-session dedupe
pub struct NotifyState {
    /// mirrors the "Desktop notifications" settings toggle; the frontend syncs
    /// it at startup and on change. defaults on, matching the UI default.
    enabled: AtomicBool,
    /// alert ids already toasted this session, so a replayed or restored alert
    /// never toasts twice
    toasted: Mutex<HashSet<i64>>,
    /// the engine's firewall mode, from its ticks; none until the first lands
    mode: Mutex<Option<FirewallMode>>,
    new_apps: Mutex<NewApps>,
}

impl Default for NotifyState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            toasted: Mutex::new(HashSet::new()),
            mode: Mutex::new(None),
            new_apps: Mutex::new(NewApps::default()),
        }
    }
}

static STATE: LazyLock<NotifyState> = LazyLock::new(NotifyState::default);

pub fn set_notifications_enabled(enabled: bool) -> Result<(), String> {
    crate::prefs::save(|prefs| prefs.notifications = enabled)?;
    apply_enabled(enabled);
    Ok(())
}

pub fn set_info_cards(cards: crate::prefs::InfoCards) -> Result<(), String> {
    crate::prefs::save(|prefs| prefs.info_cards = cards)
}

pub fn apply_enabled(enabled: bool) {
    STATE.enabled.store(enabled, Ordering::Release);
}

/// cache the engine's mode; a change re-reads the cards on screen
pub fn set_mode(app: &ceri::AppHandle, mode: FirewallMode) {
    let previous = STATE.mode.lock().unwrap_or_else(|e| e.into_inner()).replace(mode);
    if previous.is_some_and(|previous| previous != mode) {
        crate::prompt::mode_changed(app);
    }
}

pub fn mode() -> Option<FirewallMode> {
    *STATE.mode.lock().unwrap_or_else(|e| e.into_inner())
}

/// a first connection with an endpoint and a direction: what Ask holds for an answer
pub fn is_prompt(alert: &Alert) -> bool {
    !alert.acknowledged
        && matches!(
            alert.kind,
            AlertKind::NewApp {
                remote: Some(_),
                direction: Some(_),
                ..
            }
        )
}

/// only Ask holds a connection, so only Ask asks; mirrors `needsDecision`
pub fn decides_in(mode: Option<FirewallMode>, alert: &Alert) -> bool {
    mode == Some(FirewallMode::Ask) && is_prompt(alert)
}

/// whether this alert gets the actionable decision card
pub fn needs_decision(alert: &Alert) -> bool {
    decides_in(mode(), alert)
}

/// whether this alert gets a passing card; a prompt waits for a known mode
/// that holds nothing, so Ask never sees one as an info card
fn informs_in(mode: Option<FirewallMode>, alert: &Alert) -> bool {
    !is_prompt(alert) || matches!(mode, Some(FirewallMode::Notify | FirewallMode::Lockdown))
}

fn is_suspicious(reason: iris_core::WatchReason) -> bool {
    use iris_core::WatchReason::*;
    matches!(reason, SuspiciousPort | Beaconing | DnsLongName | DnsRandomName | DnsFlood | UploadSpike | DestinationBurst)
}

fn is_threat_reason(reason: iris_core::WatchReason) -> bool {
    use iris_core::WatchReason::*;
    matches!(reason, ThreatFeed | ThreatFeedDomain)
}

/// threat-feed hits stored before v23 arrive as alerts from the built-in feed source
fn is_threat(source: &str) -> bool {
    source.starts_with("Threat feed")
}

/// whether the user wants a passing card for this kind of alert
fn wanted(cards: &crate::prefs::InfoCards, alert: &Alert) -> bool {
    use iris_core::WatchReason;
    match &alert.kind {
        AlertKind::NewApp { .. } => cards.new_app,
        AlertKind::Blocked { .. } => true,
        AlertKind::Plugin { source, .. } if is_threat(source) => cards.threat,
        AlertKind::Plugin { .. } => cards.plugin,
        AlertKind::Watch { reason: WatchReason::Quota, .. } => cards.quota,
        AlertKind::Watch { reason: WatchReason::CapsPaused, .. } => cards.caps,
        AlertKind::Watch { reason: WatchReason::DnsChanged, .. } => cards.dns,
        AlertKind::Watch { reason: WatchReason::ProxyChanged, .. } => cards.proxy,
        AlertKind::Watch { reason, .. } if is_threat_reason(*reason) => cards.threat,
        AlertKind::Watch { reason, .. } if is_suspicious(*reason) => cards.suspicious,
        AlertKind::Watch { .. } => cards.watch,
    }
}

/// a fresh install's first day, while every app is new
fn quiet_day(prefs: &crate::prefs::HostPrefs, now: u64) -> bool {
    now < prefs.quiet_until_ms
}

pub fn snoozed_at(prefs: &crate::prefs::HostPrefs, now: u64) -> bool {
    now < prefs.snooze_until_ms
}

/// no passing card shows while snoozed or while windows is set to do not
/// disturb; `dnd` is asked only when the snooze has not already decided
pub fn held(prefs: &crate::prefs::HostPrefs, now: u64, dnd: impl FnOnce() -> bool) -> bool {
    snoozed_at(prefs, now) || dnd()
}

/// whether a passing card pops for this alert now. a held card is not lost:
/// every alert is recorded in the Alerts tab either way
fn pops(
    alert: &Alert,
    mode: Option<FirewallMode>,
    prefs: &crate::prefs::HostPrefs,
    now: u64,
    dnd: impl FnOnce() -> bool,
) -> bool {
    let new_app = matches!(alert.kind, AlertKind::NewApp { .. });
    informs_in(mode, alert)
        && wanted(&prefs.info_cards, alert)
        && !(new_app && quiet_day(prefs, now))
        && !held(prefs, now, dnd)
}

/// the first new-app card the quiet day holds back is replaced, once, by a
/// card that says why
fn quiet_note(app: &ceri::AppHandle, alert: &Alert, prefs: &crate::prefs::HostPrefs, now: u64) {
    let held_back = matches!(alert.kind, AlertKind::NewApp { .. })
        && quiet_day(prefs, now)
        && !prefs.quiet_note_shown
        && informs_in(mode(), alert)
        && prefs.info_cards.new_app;
    if !held_back {
        return;
    }
    let body = "For Iris's first day, new apps go to Alerts without a card. You can turn the cards on sooner in Settings.";
    if crate::prompt::push_info(app, "Quiet first day".into(), body.into(), Rank::Normal, None).is_some() {
        crate::prefs::update(|prefs| prefs.quiet_note_shown = true);
    }
}

/// end the quiet first day now
pub fn end_quiet_day() {
    crate::prefs::update(|prefs| prefs.quiet_until_ms = 0);
}

fn enabled() -> bool {
    STATE.enabled.load(Ordering::Acquire)
}

/// record the id; returns false when this alert was already toasted
fn first_sighting(id: i64) -> bool {
    let mut toasted = STATE.toasted.lock().unwrap_or_else(|e| e.into_inner());
    // bound the set over a very long session; ids are monotonic so a clear can
    // only re-admit old ids, and a duplicate toast is harmless next to the leak
    if toasted.len() > 4096 {
        toasted.clear();
    }
    toasted.insert(id)
}

/// how far up the stack a card belongs: suspicious and threat-feed cards
/// first, first-seen apps last
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rank {
    NewApp,
    Normal,
    Urgent,
}

fn rank_of(alert: &Alert) -> Rank {
    match &alert.kind {
        AlertKind::NewApp { .. } => Rank::NewApp,
        AlertKind::Watch { reason, .. } if is_suspicious(*reason) || is_threat_reason(*reason) => Rank::Urgent,
        AlertKind::Plugin { source, .. } if is_threat(source) => Rank::Urgent,
        _ => Rank::Normal,
    }
}

/// the name people know an app by: its file name without ".exe"
fn friendly(app: &iris_core::AppId) -> String {
    let file = app.file_name();
    match file.len().checked_sub(4) {
        Some(stem) if file.is_char_boundary(stem) && file[stem..].eq_ignore_ascii_case(".exe") => file[..stem].to_string(),
        _ => file.to_string(),
    }
}

/// the host name iris saw the address looked up as, else the address
fn destination(remote: &iris_core::Endpoint, host: Option<&str>) -> String {
    match host {
        Some(host) => format!("{host}:{}", remote.port),
        None => std::net::SocketAddr::new(remote.addr, remote.port).to_string(),
    }
}

/// a new app's one-line story. only a mode that holds nothing reaches here
/// with an endpoint, so the connection has already happened
fn new_app_line(
    name: &str,
    remote: Option<&iris_core::Endpoint>,
    direction: Option<iris_core::Direction>,
    host: Option<&str>,
) -> String {
    match (remote, direction) {
        (Some(remote), Some(iris_core::Direction::Inbound)) => {
            format!("{name} already accepted a connection from {}", destination(remote, host))
        }
        (Some(remote), _) => format!("{name} is already connected to {}", destination(remote, host)),
        (None, _) => format!("{name} connected for the first time"),
    }
}

/// the address a card names, if any
fn remote_of(alert: &Alert) -> Option<(Option<iris_core::AppId>, std::net::IpAddr)> {
    match &alert.kind {
        AlertKind::NewApp { app, remote: Some(remote), .. } | AlertKind::Blocked { app, remote } => Some((Some(app.clone()), remote.addr)),
        _ => None,
    }
}

/// toast a live alert as it arrives from the engine.
pub fn alert_toast(app: &ceri::AppHandle, alert: &Alert) {
    if !enabled() {
        return;
    }
    let prefs = crate::prefs::current();
    let now = crate::clock::now_ms();
    if !pops(alert, mode(), &prefs, now, crate::prompt::do_not_disturb) {
        quiet_note(app, alert, &prefs, now);
        return;
    }
    if !first_sighting(alert.id) {
        return;
    }
    mark_announced(alert.id);
    let Some(asked) = remote_of(alert) else {
        return present(app, alert, None);
    };
    // the name comes from the engine's own DNS log; nothing goes out
    let (app, alert) = (app.clone(), alert.clone());
    crate::runtime().spawn(async move {
        let host = crate::ipc::host_names(vec![asked]).await.ok().and_then(|names| names.into_iter().next().flatten());
        present(&app, &alert, host);
    });
}

/// raise the card for an alert that passed the checks
fn present(app: &ceri::AppHandle, alert: &Alert, host: Option<String>) {
    let host = host.as_deref();
    let (title, body) = match &alert.kind {
        AlertKind::Plugin { source, message } => (source.clone(), message.clone()),
        AlertKind::Watch { reason, message, .. } => (
            match reason {
                iris_core::WatchReason::BinaryChanged => "App changed on disk",
                iris_core::WatchReason::TrafficSpike => "Traffic spike",
                iris_core::WatchReason::NewHost => "New destination",
                iris_core::WatchReason::GatewayChanged => "Gateway changed",
                iris_core::WatchReason::Quota => "Data quota",
                iris_core::WatchReason::CapsPaused => "Download caps",
                iris_core::WatchReason::SuspiciousPort => "Suspicious: known-bad port",
                iris_core::WatchReason::Beaconing => "Suspicious: regular check-ins",
                iris_core::WatchReason::DnsLongName => "Suspicious: very long DNS name",
                iris_core::WatchReason::DnsRandomName => "Suspicious: random-looking name",
                iris_core::WatchReason::DnsFlood => "Suspicious: DNS flood",
                iris_core::WatchReason::ThreatFeed => "Threat feed",
                iris_core::WatchReason::ThreatFeedDomain => "Threat feed (domain)",
                iris_core::WatchReason::DnsChanged => "DNS servers changed",
                iris_core::WatchReason::ProxyChanged => "Proxy settings changed",
                iris_core::WatchReason::UploadSpike => "Suspicious: unusual upload",
                iris_core::WatchReason::DestinationBurst => "Suspicious: unusually many destinations",
            }
            .to_string(),
            message.clone(),
        ),
        AlertKind::NewApp {
            app: path,
            remote,
            direction,
        } => {
            let name = friendly(path);
            let line = new_app_line(&name, remote.as_ref(), *direction, host);
            let first = STATE
                .new_apps
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .add(NewApp { name, line });
            if first {
                flush_later(app, BATCH_WINDOW);
            }
            return;
        }
        AlertKind::Blocked { app, remote } => (
            "Connection blocked".to_string(),
            format!("Iris blocked {} from reaching {}", friendly(app), destination(remote, host)),
        ),
    };
    // a suspicious or threat-feed card carries its alert for the response actions
    let carried = matches!(rank_of(alert), Rank::Urgent).then(|| alert.clone());
    crate::prompt::push_info(app, title, body, rank_of(alert), carried);
}

/// remember the newest alert a card covered, so the next launch's backlog
/// leaves it out
fn mark_announced(id: i64) {
    crate::prefs::update(|prefs| prefs.announced_through = prefs.announced_through.max(id));
}

#[derive(Clone, Debug, PartialEq)]
struct NewApp {
    name: String,
    /// the card's body when this app is the only one on it
    line: String,
}

/// first-seen apps gathered into one card
#[derive(Default)]
struct NewApps {
    waiting: Vec<NewApp>,
    /// the apps on the live card, so an update keeps them
    shown: Vec<NewApp>,
    card: Option<u64>,
    raised_at: Option<Instant>,
    /// a flush is scheduled
    flushing: bool,
}

#[derive(Debug, PartialEq)]
enum Flush {
    Wait(Duration),
    Update(u64, String, String),
    Push(String, String),
}

fn add_app(apps: &mut Vec<NewApp>, app: NewApp) {
    if !apps.iter().any(|known| known.name == app.name) {
        apps.push(app);
    }
}

impl NewApps {
    /// gather an app; true when the caller must schedule the flush
    fn add(&mut self, app: NewApp) -> bool {
        add_app(&mut self.waiting, app);
        !std::mem::replace(&mut self.flushing, true)
    }

    /// what to do with the gathered apps at `now`, given whether the last card
    /// is still queued or on screen
    fn flush(&mut self, card_live: bool, now: Instant) -> Option<Flush> {
        if self.waiting.is_empty() {
            self.flushing = false;
            return None;
        }
        if let Some(id) = self.card.filter(|_| card_live) {
            for app in std::mem::take(&mut self.waiting) {
                add_app(&mut self.shown, app);
            }
            self.flushing = false;
            let (title, body) = summary(&self.shown);
            return Some(Flush::Update(id, title, body));
        }
        let wait = self
            .raised_at
            .map(|at| NEW_APP_GAP.saturating_sub(now.saturating_duration_since(at)))
            .filter(|wait| !wait.is_zero());
        if let Some(wait) = wait {
            return Some(Flush::Wait(wait));
        }
        self.shown = std::mem::take(&mut self.waiting);
        self.card = None;
        self.raised_at = Some(now);
        self.flushing = false;
        let (title, body) = summary(&self.shown);
        Some(Flush::Push(title, body))
    }
}

/// one app keeps its own line; more become a count and the first few names
fn summary(apps: &[NewApp]) -> (String, String) {
    const NAMED: usize = 3;
    if let [app] = apps {
        return ("New app on the network".to_string(), app.line.clone());
    }
    let names: Vec<&str> = apps.iter().take(NAMED).map(|app| app.name.as_str()).collect();
    let mut body = names.join(", ");
    if apps.len() > NAMED {
        body.push_str(&format!(" +{}", apps.len() - NAMED));
    }
    (format!("{} apps connected for the first time", apps.len()), body)
}

fn flush_later(app: &ceri::AppHandle, delay: Duration) {
    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        flush_new_apps(&handle);
    });
}

fn flush_new_apps(app: &ceri::AppHandle) {
    let mut apps = STATE.new_apps.lock().unwrap_or_else(|e| e.into_inner());
    let live = apps.card.is_some_and(crate::prompt::has_info);
    let flush = apps.flush(live, Instant::now());
    drop(apps);
    match flush {
        None => {}
        Some(Flush::Wait(delay)) => flush_later(app, delay),
        Some(Flush::Update(id, title, body)) => crate::prompt::update_info(app, id, title, body),
        Some(Flush::Push(title, body)) => {
            let card = crate::prompt::push_info(app, title, body, Rank::NewApp, None);
            STATE.new_apps.lock().unwrap_or_else(|e| e.into_inner()).card = card;
        }
    }
}

/// the backlog alerts worth a card: unread, wanted, and newer than the last
/// alert a card already covered
fn fresh_backlog<'a>(
    alerts: &'a [Alert],
    mode: Option<FirewallMode>,
    prefs: &'a crate::prefs::HostPrefs,
    now: u64,
) -> impl Iterator<Item = &'a Alert> + 'a {
    // snooze and do not disturb hold the summary card itself, not its count
    alerts.iter().filter(move |alert| {
        alert.id > prefs.announced_through && !alert.acknowledged && pops(alert, mode, prefs, now, || false)
    })
}

/// summarize unacknowledged alerts missed during startup or an engine
/// reconnect. ids already surfaced live, or covered by an earlier backlog
/// card, stay suppressed, so the same unread alerts never re-announce
pub fn announce_backlog(app: &ceri::AppHandle, alerts: &[Alert]) {
    if !enabled() {
        return;
    }
    let prefs = crate::prefs::current();
    let mut toasted = STATE
        .toasted
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let count = fresh_backlog(alerts, mode(), &prefs, crate::clock::now_ms())
        .filter(|alert| toasted.insert(alert.id))
        .count();
    drop(toasted);
    if let Some(newest) = alerts.iter().map(|alert| alert.id).max() {
        mark_announced(newest);
    }
    if count == 0 {
        return;
    }
    let body = if count == 1 {
        "1 network alert needs attention".to_string()
    } else {
        format!("{count} network alerts need attention")
    };
    crate::prompt::push_info(app, "Iris".into(), body, Rank::Normal, None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AlertTriage, AppId, Direction, Endpoint, Protocol, WatchReason};

    fn new_app(id: i64, remote: bool) -> Alert {
        Alert {
            id,
            at_ms: 0,
            kind: AlertKind::NewApp {
                app: AppId(r"C:\Program Files\Edge\msedge.exe".into()),
                remote: remote.then(|| Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: Protocol::Tcp }),
                direction: remote.then_some(Direction::Outbound),
            },
            acknowledged: false,
            triage: AlertTriage::New,
        }
    }

    fn watch(id: i64, reason: WatchReason) -> Alert {
        Alert {
            id,
            at_ms: 0,
            kind: AlertKind::Watch { detail: None, reason, app: None, message: "m".into() },
            acknowledged: false,
            triage: AlertTriage::New,
        }
    }

    fn app(name: &str) -> NewApp {
        NewApp { name: name.into(), line: format!("{name} connected for the first time") }
    }

    #[test]
    fn only_ask_mode_turns_a_first_connection_into_a_decision() {
        let prompt = new_app(1, true);
        assert!(decides_in(Some(FirewallMode::Ask), &prompt));
        assert!(!decides_in(Some(FirewallMode::Notify), &prompt));
        assert!(!decides_in(Some(FirewallMode::Lockdown), &prompt));
        assert!(!decides_in(None, &prompt));
        assert!(!decides_in(Some(FirewallMode::Ask), &Alert { acknowledged: true, ..prompt.clone() }));
        assert!(!decides_in(Some(FirewallMode::Ask), &new_app(2, false)));
    }

    #[test]
    fn a_first_connection_is_an_info_card_only_when_nothing_is_held() {
        let prompt = new_app(1, true);
        assert!(!informs_in(Some(FirewallMode::Ask), &prompt));
        assert!(!informs_in(None, &prompt));
        assert!(informs_in(Some(FirewallMode::Notify), &prompt));
        assert!(informs_in(Some(FirewallMode::Lockdown), &prompt));
        assert!(informs_in(Some(FirewallMode::Ask), &new_app(2, false)));
    }

    #[test]
    fn suspicious_and_threat_cards_outrank_new_apps() {
        assert_eq!(rank_of(&watch(1, WatchReason::Beaconing)), Rank::Urgent);
        assert_eq!(rank_of(&watch(1, WatchReason::TrafficSpike)), Rank::Normal);
        assert_eq!(rank_of(&new_app(1, true)), Rank::NewApp);
        let feed = Alert {
            kind: AlertKind::Plugin { source: "Threat feed: abuse.ch".into(), message: "m".into() },
            ..watch(1, WatchReason::NewHost)
        };
        assert_eq!(rank_of(&feed), Rank::Urgent, "threat-feed alerts stored before v23");
        assert_eq!(rank_of(&watch(1, WatchReason::ThreatFeed)), Rank::Urgent);
        assert_eq!(rank_of(&watch(1, WatchReason::ThreatFeedDomain)), Rank::Urgent);
        assert!(Rank::Urgent > Rank::Normal && Rank::Normal > Rank::NewApp);
    }

    #[test]
    fn says_what_already_happened_by_app_name() {
        assert_eq!(friendly(&AppId(r"C:\x\MsEdge.EXE".into())), "MsEdge");
        assert_eq!(friendly(&AppId("System".into())), "System");
        let remote = Endpoint { addr: "2001:db8::1".parse().unwrap(), port: 443, protocol: Protocol::Tcp };
        assert_eq!(
            new_app_line("Edge", Some(&remote), Some(Direction::Outbound), None),
            "Edge is already connected to [2001:db8::1]:443"
        );
        assert_eq!(
            new_app_line("Edge", Some(&remote), Some(Direction::Inbound), None),
            "Edge already accepted a connection from [2001:db8::1]:443"
        );
        assert_eq!(new_app_line("Edge", None, None, None), "Edge connected for the first time");
    }

    #[test]
    fn names_the_host_iris_saw_looked_up_and_falls_back_to_the_address() {
        let remote = Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: Protocol::Tcp };
        assert_eq!(destination(&remote, Some("updates.example")), "updates.example:443");
        assert_eq!(destination(&remote, None), "203.0.113.7:443");
        assert_eq!(
            new_app_line("Edge", Some(&remote), Some(Direction::Outbound), Some("updates.example")),
            "Edge is already connected to updates.example:443"
        );
        assert_eq!(remote_of(&new_app(1, true)).map(|(_, addr)| addr), Some(remote.addr));
        assert_eq!(remote_of(&new_app(1, false)), None);
        assert_eq!(remote_of(&watch(1, WatchReason::DnsChanged)), None);
    }

    const NOW: u64 = 1_000_000;

    fn prefs() -> crate::prefs::HostPrefs {
        crate::prefs::HostPrefs::default()
    }

    #[test]
    fn the_quiet_first_day_holds_only_new_app_cards() {
        let quiet = crate::prefs::HostPrefs { quiet_until_ms: NOW + 1, ..prefs() };
        let notify = Some(FirewallMode::Notify);
        assert!(!pops(&new_app(1, true), notify, &quiet, NOW, || false));
        assert!(!pops(&new_app(1, false), notify, &quiet, NOW, || false));
        assert!(pops(&watch(2, WatchReason::Beaconing), notify, &quiet, NOW, || false));
        assert!(pops(&new_app(1, true), notify, &quiet, NOW + 1, || false), "the day is over");
        assert!(pops(&new_app(1, true), notify, &prefs(), NOW, || false), "older installs have no quiet day");
    }

    #[test]
    fn a_snooze_holds_every_card_until_it_ends() {
        let snoozed = crate::prefs::HostPrefs { snooze_until_ms: NOW + 60_000, ..prefs() };
        assert!(snoozed_at(&snoozed, NOW));
        assert!(!snoozed_at(&snoozed, NOW + 60_000));
        assert!(!pops(&watch(1, WatchReason::Beaconing), Some(FirewallMode::Notify), &snoozed, NOW, || false));
        assert!(pops(&watch(1, WatchReason::Beaconing), Some(FirewallMode::Notify), &snoozed, NOW + 60_000, || false));
    }

    #[test]
    fn do_not_disturb_holds_cards_and_is_only_asked_when_it_matters() {
        let notify = Some(FirewallMode::Notify);
        assert!(!pops(&watch(1, WatchReason::DnsChanged), notify, &prefs(), NOW, || true));
        assert!(pops(&watch(1, WatchReason::DnsChanged), notify, &prefs(), NOW, || false));
        let snoozed = crate::prefs::HostPrefs { snooze_until_ms: NOW + 1, ..prefs() };
        assert!(held(&snoozed, NOW, || panic!("a snooze already holds the card")));
        let off = crate::prefs::HostPrefs {
            info_cards: crate::prefs::InfoCards { dns: false, ..Default::default() },
            ..prefs()
        };
        assert!(!pops(&watch(1, WatchReason::DnsChanged), notify, &off, NOW, || panic!("switched off first")));
    }

    #[test]
    fn the_mode_still_decides_what_is_a_card() {
        assert!(!pops(&new_app(1, true), Some(FirewallMode::Ask), &prefs(), NOW, || false), "Ask asks instead");
        assert!(!pops(&new_app(1, true), None, &prefs(), NOW, || false));
        assert!(pops(&new_app(1, true), Some(FirewallMode::Lockdown), &prefs(), NOW, || false));
    }

    #[test]
    fn each_kind_has_its_own_switch() {
        use crate::prefs::InfoCards;
        let feed = Alert {
            kind: AlertKind::Plugin { source: "Threat feed: abuse.ch".into(), message: "m".into() },
            ..watch(1, WatchReason::NewHost)
        };
        let plugin = Alert { kind: AlertKind::Plugin { source: "Some plugin".into(), message: "m".into() }, ..feed.clone() };
        type SwitchOff = fn(&mut InfoCards);
        let cases: [(&Alert, SwitchOff); 11] = [
            (&watch(1, WatchReason::ThreatFeed), |cards| cards.threat = false),
            (&watch(1, WatchReason::ThreatFeedDomain), |cards| cards.threat = false),
            (&new_app(1, true), |cards| cards.new_app = false),
            (&watch(1, WatchReason::Beaconing), |cards| cards.suspicious = false),
            (&watch(1, WatchReason::DnsFlood), |cards| cards.suspicious = false),
            (&watch(1, WatchReason::UploadSpike), |cards| cards.suspicious = false),
            (&watch(1, WatchReason::DestinationBurst), |cards| cards.suspicious = false),
            (&feed, |cards| cards.threat = false),
            (&watch(1, WatchReason::DnsChanged), |cards| cards.dns = false),
            (&watch(1, WatchReason::ProxyChanged), |cards| cards.proxy = false),
            (&plugin, |cards| cards.plugin = false),
        ];
        for (alert, switch_off) in cases {
            let mut cards = InfoCards::default();
            assert!(wanted(&cards, alert), "{:?} is on by default", alert.kind);
            switch_off(&mut cards);
            assert!(!wanted(&cards, alert), "{:?} follows its own switch", alert.kind);
        }
        let threat_off = InfoCards { threat: false, ..InfoCards::default() };
        assert!(wanted(&threat_off, &plugin), "a threat-feed switch leaves other plugins alone");
        let suspicious_off = InfoCards { suspicious: false, ..InfoCards::default() };
        assert!(wanted(&suspicious_off, &watch(1, WatchReason::TrafficSpike)));
    }

    #[test]
    fn gathers_new_apps_into_one_card() {
        let now = Instant::now();
        let mut apps = NewApps::default();
        assert!(apps.add(app("Edge")));
        for name in ["Defender", "Edge", "svchost", "Teams", "Steam"] {
            assert!(!apps.add(app(name)), "only the first app schedules a flush");
        }
        assert_eq!(
            apps.flush(false, now),
            Some(Flush::Push("5 apps connected for the first time".into(), "Edge, Defender, svchost +2".into())),
        );
        assert_eq!(apps.flush(false, now), None, "nothing left to show");
    }

    #[test]
    fn a_lone_new_app_keeps_its_own_line() {
        let mut apps = NewApps::default();
        apps.add(app("Edge"));
        assert_eq!(
            apps.flush(false, Instant::now()),
            Some(Flush::Push("New app on the network".into(), "Edge connected for the first time".into())),
        );
    }

    #[test]
    fn a_live_card_updates_in_place() {
        let now = Instant::now();
        let mut apps = NewApps::default();
        apps.add(app("Edge"));
        apps.flush(false, now);
        apps.card = Some(7);
        assert!(apps.add(app("Teams")));
        assert_eq!(
            apps.flush(true, now + Duration::from_secs(5)),
            Some(Flush::Update(7, "2 apps connected for the first time".into(), "Edge, Teams".into())),
        );
    }

    #[test]
    fn a_gone_card_waits_out_the_minute_before_another() {
        let now = Instant::now();
        let mut apps = NewApps::default();
        apps.add(app("Edge"));
        apps.flush(false, now);
        apps.card = Some(7);
        apps.add(app("Teams"));
        assert_eq!(apps.flush(false, now + Duration::from_secs(20)), Some(Flush::Wait(Duration::from_secs(40))));
        assert_eq!(
            apps.flush(false, now + NEW_APP_GAP),
            Some(Flush::Push("New app on the network".into(), "Teams connected for the first time".into())),
        );
        assert!(apps.add(app("Steam")), "a pushed batch lets the next app schedule again");
    }

    #[test]
    fn the_backlog_leaves_out_what_was_already_announced() {
        let alerts = vec![new_app(1, true), watch(2, WatchReason::TrafficSpike), new_app(3, false), watch(4, WatchReason::Quota)];
        let ids = |mode, through| -> Vec<i64> {
            let prefs = crate::prefs::HostPrefs { announced_through: through, ..Default::default() };
            fresh_backlog(&alerts, mode, &prefs, NOW).map(|alert| alert.id).collect()
        };
        assert_eq!(ids(Some(FirewallMode::Notify), 0), vec![1, 2, 3, 4]);
        // Ask leaves its prompts to the decision cards
        assert_eq!(ids(Some(FirewallMode::Ask), 0), vec![2, 3, 4]);
        assert_eq!(ids(Some(FirewallMode::Notify), 3), vec![4]);
        assert!(ids(Some(FirewallMode::Notify), 4).is_empty());
    }
}
