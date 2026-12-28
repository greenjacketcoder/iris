//! the UI's client to the engine's telemetry pipe. a background task keeps a
//! connection open, negotiates the protocol, subscribes to the live stream, and
//! forwards pushes to the pages as ceri events. it also carries the
//! unprivileged request/response commands (reads, kills, enrichment) correlated
//! by id. privileged rule mutations do not go here; they run elevated over the
//! admin pipe (see `rulectl`). it reconnects on its own.

use iris_core::{
    AdapterKind, Alert, Annotation, BlockedConnection, ByteCounts, DnsLookup, EnrichTarget, Granularity, HostHistory, KnownApp, Panel,
    RuleAction, RuleProposal, StatsTick, StoredRule, UsageBucket, UsageQuery,
};
use iris_ipc::message::{ClientMessage, PluginInfo, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;
use ceri::AppHandle;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Status {
    pub online: bool,
    pub version: Option<String>,
    /// the engine answered on another protocol version, so it needs updating
    pub mismatch: bool,
}

/// forwarded to the webview when the engine resolves annotations for a target
#[derive(Serialize, Clone)]
pub struct EnrichmentEvent {
    pub target: EnrichTarget,
    pub annotations: Vec<Annotation>,
}

#[derive(Default)]
pub struct StatusState(pub Mutex<Status>);

static STATUS: LazyLock<StatusState> = LazyLock::new(StatusState::default);

pub struct TickDetailState {
    detailed: AtomicBool,
    cadence_ms: AtomicU64,
}

impl Default for TickDetailState {
    fn default() -> Self {
        Self {
            detailed: AtomicBool::new(false),
            cadence_ms: AtomicU64::new(4_000),
        }
    }
}

static TICK_DETAILS: LazyLock<TickDetailState> = LazyLock::new(TickDetailState::default);
static LAST_TICK: LazyLock<Mutex<Option<StatsTick>>> = LazyLock::new(|| Mutex::new(None));

/// The compact desktop event is a borrowed projection, not the service
/// protocol. Only Protect consumes the host rollup: it displays and searches
/// the first two names and a count. Keep the full tick for Activity replay.
#[derive(Serialize)]
struct CompactTick<'a> {
    at_ms: u64,
    total_rate_sent: u64,
    total_rate_recv: u64,
    #[serde(serialize_with = "compact_apps")]
    apps: &'a [iris_core::AppSample],
    adapters: &'a [iris_core::AdapterSample],
    mode: iris_core::FirewallMode,
}

fn compact_apps<S: serde::Serializer>(apps: &[iris_core::AppSample], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Summary<'a> {
        app: &'a iris_core::AppId,
        name: &'a Option<String>,
        rate_sent: u64,
        rate_recv: u64,
        total: ByteCounts,
        connections: u32,
        online: bool,
        hosts: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        hidden_hosts: Option<usize>,
        processes: &'a [iris_core::ProcSample],
    }

    serializer.collect_seq(apps.iter().map(|sample| {
        let iris_core::AppSample {
            app, name, rate_sent, rate_recv, total, connections, online, hosts, processes: _,
        } = sample;
        let shown = hosts.len().min(2);
        Summary {
            app,
            name,
            rate_sent: *rate_sent,
            rate_recv: *rate_recv,
            total: *total,
            connections: *connections,
            online: *online,
            hosts: &hosts[..shown],
            hidden_hosts: (hosts.len() > shown).then_some(hosts.len() - shown),
            processes: &[],
        }
    }))
}

/// Ceri serializes synchronously. Hold the replay slot until the summary
/// is queued so an expansion can't overtake it. The callback must not re-enter.
fn emit_compact(tick: StatsTick, emit: impl FnOnce(CompactTick<'_>)) {
    let slot = LAST_TICK.lock();
    let StatsTick { at_ms, total_rate_sent, total_rate_recv, apps, adapters, mode } = &tick;
    emit(CompactTick {
        at_ms: *at_ms,
        total_rate_sent: *total_rate_sent,
        total_rate_recv: *total_rate_recv,
        apps,
        adapters,
        mode: *mode,
    });
    if let Ok(mut slot) = slot {
        *slot = Some(tick);
    }
}

fn take_last_tick() -> Option<StatsTick> {
    LAST_TICK.lock().ok().and_then(|mut slot| slot.take())
}

fn clear_last_tick() {
    if let Ok(mut slot) = LAST_TICK.lock() {
        *slot = None;
    }
}

/// what the UI asks the engine to do; the session task assigns the wire id
pub enum EngineCmd {
    ListRules,
    ListApps,
    ForgetApp(String),
    ForgetApps(Vec<String>),
    AddRule(iris_core::Rule),
    RemoveRule(i64),
    SetRuleEnabled(i64, bool),
    SetRuleNote(i64, Option<String>),
    GetRuleGrant,
    GetFirewallMode,
    GetProfiles,
    ListCaps,
    ListQuotas,
    GetHealth,
    SetCap(String, Option<u64>, Option<u64>),
    SetQuota(Option<String>, Option<iris_core::QuotaLimit>),
    SetProfiles(Vec<iris_core::Profile>, Option<String>),
    SetFirewallMode(iris_core::FirewallMode),
    GetUsage(UsageQuery),
    GetAdapterUsage(u64, u64),
    GetHostUsage(Option<String>, u64, u64),
    HostAddresses(String),
    ListAlerts(bool),
    ListBlocked(u32),
    ListDns(u32),
    ListPromptAlerts,
    AckAlert(i64),
    DecideAlert(i64, RuleAction, iris_core::RuleScope, iris_core::RuleLifetime),
    KillConnection(u16, String, u16),
    GetEnrichment(Vec<EnrichTarget>),
    ListPlugins,
    GrantPlugin(String, Vec<String>, Vec<String>),
    SetPluginEnabled(String, bool),
    ListProposals,
    // rejecting is unprivileged; accepting enforces a rule, so it needs the
    // delegated grant or an elevated run (see rulectl)
    RejectProposal(i64),
    ResolveProposal(i64, bool),
    GetPluginPanel(String),
    ListFeeds,
    ImportFeed(String, String),
    SetFeedEnabled(String, bool),
    SetFeedRefresh(bool),
    /// add (true) or remove a feed exception
    FeedException(bool, String),
    GetHeuristics,
    SetHeuristics(iris_core::Heuristics),
    LookupFeeds(String),
    FeedRanges,
    SetAlertTriage(i64, iris_core::AlertTriage),
    LookupFeedsBatch(Vec<String>),
    AddCustomFeed(String, iris_core::FeedKind),
    RemoveCustomFeed(String),
    /// block (true) or unblock an address for every app
    AddressBlock(bool, String),
    SearchHistory(iris_core::HistoryQuery),
    GetBackup,
    PreviewBackup(String),
    RestoreBackup(u64),
    ListGroups,
    SetGroups(Vec<iris_core::AppGroup>),
    PreviewGroup(String, Option<iris_core::RuleAction>),
    GetRetention,
    SetRetention(iris_core::Retention),
    ClearConnectionLog,
    GetDiagnostics,
    ListAlertsBetween(u64, u64),
    GetHostHistory(String),
    GetPlaceUsage(u64, u64),
    HostNames(Vec<(Option<iris_core::AppId>, std::net::IpAddr)>),
}
pub struct Command {
    cmd: EngineCmd,
    resp: oneshot::Sender<Reply>,
}

/// the handle the commands use to reach the session task
pub struct Commander(pub mpsc::Sender<Command>);

pub(crate) static COMMANDER: OnceLock<Commander> = OnceLock::new();

pub fn engine_status() -> Status {
    STATUS
        .0
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

pub fn set_tick_details(app: AppHandle, enabled: bool, cadence_ms: u64) {
    let state = &*TICK_DETAILS;
    let was_detailed = state.detailed.swap(enabled, Ordering::AcqRel);
    state
        .cadence_ms
        .store(cadence_ms.max(1_000), Ordering::Release);
    if enabled && !was_detailed {
        if let Some(tick) = take_last_tick() {
            app.emit_to("main", "engine-tick", tick);
        }
    }
}

/// the engine sends at least one tick a second, so this long without a frame
/// means the connection is dead
const SILENCE: Duration = Duration::from_secs(15);
/// longer than any restore takes, with its approval prompt
const RESTORE_MAX: Duration = Duration::from_secs(600);
/// until when silence means nothing: a restore holds up the engine's ticks
static BUSY_UNTIL: Mutex<Option<Instant>> = Mutex::new(None);

/// run a restore without taking the engine's silence for a dead connection. one
/// that really ends still shows at once, as its pipe closes
pub async fn while_restoring<T>(work: impl Future<Output = T>) -> T {
    let busy_for = |time| *BUSY_UNTIL.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + time);
    busy_for(RESTORE_MAX);
    let result = work.await;
    // the frames held up meanwhile get the usual time to arrive
    busy_for(SILENCE);
    result
}

/// when a connection that last sent something at `last_inbound` counts as dead
fn dead_at(last_inbound: Instant) -> Instant {
    let busy = *BUSY_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    (last_inbound + SILENCE).max(busy.unwrap_or(last_inbound))
}

async fn dispatch(cmd: EngineCmd) -> Result<Reply, String> {
    // fail fast when the engine is known to be offline, so a UI action during an
    // outage returns at once instead of buffering on a queue nobody is draining
    if !STATUS.0.lock().map(|s| s.online).unwrap_or(false) {
        return Err("engine offline".into());
    }
    let tx = COMMANDER.get().ok_or("ipc not ready")?.0.clone();
    let (resp, rx) = oneshot::channel();
    // a restore changes many settings in one go
    let wait = Duration::from_secs(if matches!(cmd, EngineCmd::RestoreBackup(_)) { 300 } else { 10 });
    tx.send(Command { cmd, resp })
        .await
        .map_err(|_| "engine offline".to_string())?;
    // backstop the wait: if the engine drops mid-request the reconnect can take a
    // moment, but the UI promise must never hang forever
    match tokio::time::timeout(wait, rx).await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(_)) => Err("engine offline".into()),
        Err(_) => Err("engine timed out".into()),
    }
}

pub async fn list_rules() -> Result<Vec<StoredRule>, String> {
    match dispatch(EngineCmd::ListRules).await? {
        Reply::Rules(r) => Ok(r),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_apps() -> Result<Vec<KnownApp>, String> {
    match dispatch(EngineCmd::ListApps).await? {
        Reply::Apps(apps) => Ok(apps),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn forget_app(path: String) -> Result<(), String> {
    match dispatch(EngineCmd::ForgetApp(path)).await? {
        Reply::Ok => Ok(()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn forget_apps(paths: Vec<String>) -> Result<usize, String> {
    match dispatch(EngineCmd::ForgetApps(paths)).await? {
        Reply::Forgotten(count) => Ok(count),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// whether this account may change rules without an elevation prompt
pub async fn rule_grant() -> Result<bool, String> {
    match dispatch(EngineCmd::GetRuleGrant).await? {
        Reply::RuleGrant(granted) => Ok(granted),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_caps() -> Result<Vec<iris_core::RateCap>, String> {
    match dispatch(EngineCmd::ListCaps).await? {
        Reply::Caps(caps) => Ok(caps),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_quotas() -> Result<Vec<iris_core::Quota>, String> {
    match dispatch(EngineCmd::ListQuotas).await? {
        Reply::Quotas(quotas) => Ok(quotas),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_feeds() -> Result<iris_core::FeedState, String> {
    match dispatch(EngineCmd::ListFeeds).await? {
        Reply::Feeds(state) => Ok(state),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn heuristics() -> Result<iris_core::Heuristics, String> {
    match dispatch(EngineCmd::GetHeuristics).await? {
        Reply::Heuristics(heuristics) => Ok(heuristics),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn search_history(query: iris_core::HistoryQuery) -> Result<iris_core::HistoryPage, String> {
    match dispatch(EngineCmd::SearchHistory(query)).await? {
        Reply::History(page) => Ok(page),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// the text of a backup file with every setting
pub async fn settings_backup() -> Result<String, String> {
    match dispatch(EngineCmd::GetBackup).await? {
        Reply::Text(json) => Ok(json),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// what restoring a backup file's text would change
pub(crate) async fn preview_backup(json: String) -> Result<iris_core::BackupPreview, String> {
    preview(EngineCmd::PreviewBackup(json)).await
}

/// what allowing or blocking a group's apps, or opening them, would change
pub async fn group_preview(name: String, action: Option<iris_core::RuleAction>) -> Result<iris_core::BackupPreview, String> {
    preview(EngineCmd::PreviewGroup(name, action)).await
}

async fn preview(cmd: EngineCmd) -> Result<iris_core::BackupPreview, String> {
    match dispatch(cmd).await? {
        Reply::BackupPreview(preview) => Ok(preview),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_groups() -> Result<Vec<iris_core::AppGroup>, String> {
    match dispatch(EngineCmd::ListGroups).await? {
        Reply::Groups(groups) => Ok(groups),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn save_groups(groups: Vec<iris_core::AppGroup>) -> Result<(), String> {
    match dispatch(EngineCmd::SetGroups(groups)).await? {
        Reply::Ok => Ok(()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn retention() -> Result<iris_core::Retention, String> {
    match dispatch(EngineCmd::GetRetention).await? {
        Reply::Retention(retention) => Ok(retention),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn diagnostics() -> Result<iris_ipc::message::Diagnostics, String> {
    match dispatch(EngineCmd::GetDiagnostics).await? {
        Reply::Diagnostics(diagnostics) => Ok(diagnostics),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn feed_lookup(query: String) -> Result<iris_core::FeedLookup, String> {
    match dispatch(EngineCmd::LookupFeeds(query)).await? {
        Reply::FeedLookup(found) => Ok(found),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn feed_lookup_many(queries: Vec<String>) -> Result<Vec<Result<iris_core::FeedLookup, String>>, String> {
    match dispatch(EngineCmd::LookupFeedsBatch(queries)).await? {
        Reply::FeedLookups(found) => Ok(found),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn feed_ranges() -> Result<String, String> {
    match dispatch(EngineCmd::FeedRanges).await? {
        Reply::Text(text) => Ok(text),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn set_alert_triage(id: i64, triage: iris_core::AlertTriage) -> Result<(), String> {
    match dispatch(EngineCmd::SetAlertTriage(id, triage)).await? {
        Reply::Ok => Ok(()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn engine_health() -> Result<iris_ipc::message::Health, String> {
    match dispatch(EngineCmd::GetHealth).await? {
        Reply::Health(health) => Ok(health),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_profiles() -> Result<iris_core::ProfileState, String> {
    match dispatch(EngineCmd::GetProfiles).await? {
        Reply::Profiles(state) => Ok(state),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub(crate) async fn firewall_mode() -> Result<iris_core::FirewallMode, String> {
    match dispatch(EngineCmd::GetFirewallMode).await? {
        Reply::FirewallMode(mode) => Ok(mode),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// try a rule mutation over the telemetry channel, which the engine accepts only
/// when the one-time grant is in force. `Ok(false)` means the engine wants
/// elevation, so the caller falls back to the elevated one-shot.
pub(crate) async fn try_unelevated(cmd: EngineCmd) -> Result<bool, String> {
    match dispatch(cmd).await {
        Ok(Reply::Ok) | Ok(Reply::RuleAdded(_)) | Ok(Reply::Profiles(_)) | Ok(Reply::Retention(_)) => Ok(true),
        Ok(Reply::Error(error)) if error == NEEDS_ELEVATION => Ok(false),
        Ok(Reply::Error(error)) => Err(error),
        Ok(_) => Err("unexpected reply".into()),
        // the engine being unreachable is not a reason to raise a UAC prompt
        Err(error) => Err(error),
    }
}

/// mirrors the engine's own wording for a rule change that needs elevation
const NEEDS_ELEVATION: &str = "rule changes require elevation";

pub async fn get_host_usage(
    path: Option<String>,
    from_ms: u64,
    to_ms: u64,
) -> Result<Vec<iris_core::HostUsage>, String> {
    match dispatch(EngineCmd::GetHostUsage(path, from_ms, to_ms)).await? {
        Reply::HostUsage(rows) => Ok(rows),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// The Usage drill-down only shows the first twelve hosts of one app.
#[derive(Serialize)]
pub struct HostSummary {
    rows: Vec<HostRow>,
    hidden: usize,
    peak: f64,
}

#[derive(Serialize)]
struct HostRow {
    host: String,
    bytes: ByteCounts,
}

fn host_summary(rows: Vec<iris_core::HostUsage>) -> HostSummary {
    const SHOWN: usize = 12;
    // the meter scale includes the hidden rows
    let peak = rows
        .iter()
        .map(|r| r.bytes.sent as f64 + r.bytes.recv as f64)
        .fold(1.0, f64::max);
    let hidden = rows.len().saturating_sub(SHOWN);
    // Collecting in place can keep the full input allocation for twelve rows.
    let mut visible = Vec::with_capacity(rows.len().min(SHOWN));
    for r in rows.into_iter().take(SHOWN) {
        visible.push(HostRow { host: r.host, bytes: r.bytes });
    }
    HostSummary { rows: visible, hidden, peak }
}

pub async fn get_host_summary(path: String, from_ms: u64, to_ms: u64) -> Result<HostSummary, String> {
    get_host_usage(Some(path), from_ms, to_ms).await.map(host_summary)
}

pub async fn host_addresses(host: String) -> Result<Vec<String>, String> {
    match dispatch(EngineCmd::HostAddresses(host)).await? {
        Reply::HostAddresses(addresses) => Ok(addresses.iter().map(ToString::to_string).collect()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// the name iris saw each address looked up as, by the app given if it asked
/// itself, from the engine's DNS log
pub async fn host_names(asked: Vec<(Option<iris_core::AppId>, std::net::IpAddr)>) -> Result<Vec<Option<String>>, String> {
    match dispatch(EngineCmd::HostNames(asked)).await? {
        Reply::HostNames(names) => Ok(names),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_alerts(unacked_only: bool) -> Result<Vec<Alert>, String> {
    match dispatch(EngineCmd::ListAlerts(unacked_only)).await? {
        Reply::Alerts(a) => Ok(a),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_blocked(limit: u32) -> Result<Vec<BlockedConnection>, String> {
    match dispatch(EngineCmd::ListBlocked(limit)).await? {
        Reply::Blocked(rows) => Ok(rows),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_dns(limit: u32) -> Result<Vec<DnsLookup>, String> {
    match dispatch(EngineCmd::ListDns(limit)).await? {
        Reply::Dns(rows) => Ok(rows),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_prompt_alerts() -> Result<Vec<Alert>, String> {
    match dispatch(EngineCmd::ListPromptAlerts).await? {
        Reply::Alerts(alerts) => Ok(alerts),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn ack_alert(app: AppHandle, id: i64) -> Result<(), String> {
    match dispatch(EngineCmd::AckAlert(id)).await? {
        Reply::Ok => {
            app.emit("connection-prompts-refresh", ());
            Ok(())
        }
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

/// the error `decide_alert` gives when the engine says the decision was
/// already settled; the UI compares against it exactly (alerts.ts)
const DECISION_NOT_PENDING: &str = "decision-not-pending";

pub async fn decide_alert(
    app: AppHandle,
    id: i64,
    action: String,
    options: Option<crate::rulectl::RuleOptions>,
) -> Result<(), String> {
    let action = if action == "allow" {
        RuleAction::Allow
    } else {
        RuleAction::Block
    };
    let options = options.unwrap_or_default();
    let cmd = EngineCmd::DecideAlert(id, action, options.scope()?, options.lifetime());
    match dispatch(cmd).await? {
        Reply::Ok => {
            app.emit("connection-prompts-refresh", ());
            Ok(())
        }
        Reply::NotPending => Err(DECISION_NOT_PENDING.into()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn kill_connection(
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
) -> Result<(), String> {
    match dispatch(
        EngineCmd::KillConnection(local_port, remote_addr, remote_port),
    )
    .await?
    {
        Reply::Ok => Ok(()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_usage(
    from_ms: f64,
    to_ms: f64,
    granularity: String,
) -> Result<Vec<UsageBucket>, String> {
    let query = UsageQuery {
        app: None,
        from_ms: from_ms as u64,
        to_ms: to_ms as u64,
        granularity: match granularity.as_str() {
            "hour" => Granularity::Hour,
            "day" => Granularity::Day,
            _ => Granularity::Minute,
        },
    };
    match dispatch(EngineCmd::GetUsage(query)).await? {
        Reply::Usage(u) => Ok(u),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

/// The graph needs only [start, sent, received] for each occupied bucket,
/// oldest first. Keep app paths and per-app rows out of its webview response.
fn graph_buckets(rows: Vec<UsageBucket>) -> Vec<[f64; 3]> {
    let mut buckets = BTreeMap::<u64, [f64; 2]>::new();
    for row in rows {
        // the webview reads keys as f64; the second cast gives an Ord key
        let key = row.bucket_start_ms as f64 as u64;
        let [sent, recv] = buckets.entry(key).or_default();
        *sent += row.bytes.sent as f64;
        *recv += row.bytes.recv as f64;
    }
    buckets.into_iter().map(|(start, [sent, recv])| [start as f64, sent, recv]).collect()
}

pub async fn get_graph_usage(
    from_ms: f64,
    to_ms: f64,
    granularity: String,
) -> Result<Vec<[f64; 3]>, String> {
    get_usage(from_ms, to_ms, granularity).await.map(graph_buckets)
}

/// most rows of each kind the graph's moment panel shows
const MOMENT_ROWS: usize = 30;

/// the first rows of a list, and how many more there were
#[derive(Serialize)]
pub struct Part<T> {
    rows: Vec<T>,
    hidden: usize,
}

fn part<T>(mut rows: Vec<T>) -> Part<T> {
    let hidden = rows.len().saturating_sub(MOMENT_ROWS);
    rows.truncate(MOMENT_ROWS);
    Part { rows, hidden }
}

/// one moment of the graph: the apps that moved data in it, the hosts they
/// talked to, and the alerts raised
#[derive(Serialize)]
pub struct Moment {
    apps: Part<AppUsageTotal>,
    hosts: Part<iris_core::HostUsage>,
    alerts: Part<Alert>,
}

fn moment(usage: Vec<UsageBucket>, hosts: Vec<iris_core::HostUsage>, alerts: Vec<Alert>) -> Moment {
    let mut apps = usage_totals(usage);
    apps.sort_by(|a, b| (b.sent + b.recv).total_cmp(&(a.sent + a.recv)));
    Moment { apps: part(apps), hosts: part(hosts), alerts: part(alerts) }
}

pub async fn get_moment(from_ms: f64, to_ms: f64, granularity: String) -> Result<Moment, String> {
    let (usage, hosts, alerts) = tokio::join!(
        get_usage(from_ms, to_ms, granularity),
        get_host_usage(None, from_ms as u64, to_ms as u64),
        list_alerts_between(from_ms as u64, to_ms as u64),
    );
    Ok(moment(usage?, hosts?, alerts?))
}

async fn list_alerts_between(from_ms: u64, to_ms: u64) -> Result<Vec<Alert>, String> {
    match dispatch(EngineCmd::ListAlertsBetween(from_ms, to_ms)).await? {
        Reply::Alerts(alerts) => Ok(alerts),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_place_usage(from_ms: u64, to_ms: u64) -> Result<Vec<iris_core::PlaceUsage>, String> {
    match dispatch(EngineCmd::GetPlaceUsage(from_ms, to_ms)).await? {
        Reply::PlaceUsage(rows) => Ok(rows),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_host_history(path: String) -> Result<Vec<HostHistory>, String> {
    match dispatch(EngineCmd::GetHostHistory(path)).await? {
        Reply::HostHistory(rows) => Ok(rows),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// One row per app for the Usage view and its CSV export.
#[derive(Default, Serialize)]
pub struct AppUsageTotal {
    app: String,
    sent: f64,
    recv: f64,
}

fn usage_totals(rows: Vec<UsageBucket>) -> Vec<AppUsageTotal> {
    // A single UTC day normally arrives in strict path order. If so,
    // every app is unique and no index or extra copy of the paths is needed.
    if rows.windows(2).all(|pair| pair[0].app.as_str() < pair[1].app.as_str()) {
        return rows
            .into_iter()
            .map(|row| AppUsageTotal {
                app: row.app.0,
                sent: row.bytes.sent as f64,
                recv: row.bytes.recv as f64,
            })
            .collect();
    }
    // Keep first-seen order for ties in the view's stable sort. Move each
    // distinct path into its slot after summing instead of cloning it.
    let mut slots = HashMap::new();
    let mut totals = Vec::new();
    for row in rows {
        let slot = *slots.entry(row.app).or_insert_with(|| {
            totals.push(AppUsageTotal::default());
            totals.len() - 1
        });
        totals[slot].sent += row.bytes.sent as f64;
        totals[slot].recv += row.bytes.recv as f64;
    }
    for (app, slot) in slots {
        totals[slot].app = app.0;
    }
    totals
}

pub async fn get_usage_totals(from_ms: f64, to_ms: f64) -> Result<Vec<AppUsageTotal>, String> {
    get_usage(from_ms, to_ms, "day".into()).await.map(usage_totals)
}

/// one row of the per-adapter breakdown handed to the webview
#[derive(Serialize, Clone)]
pub struct AdapterUsageRow {
    pub kind: AdapterKind,
    pub bytes: ByteCounts,
}

pub async fn get_adapter_usage(
    from_ms: f64,
    to_ms: f64,
) -> Result<Vec<AdapterUsageRow>, String> {
    match dispatch(
        EngineCmd::GetAdapterUsage(from_ms as u64, to_ms as u64),
    )
    .await?
    {
        Reply::AdapterUsage(rows) => Ok(rows
            .into_iter()
            .map(|(kind, bytes)| AdapterUsageRow { kind, bytes })
            .collect()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_plugins() -> Result<Vec<PluginInfo>, String> {
    match dispatch(EngineCmd::ListPlugins).await? {
        Reply::Plugins(p) => Ok(p),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn grant_plugin(
    id: String,
    caps: Vec<String>,
    egress: Vec<String>,
) -> Result<(), String> {
    let args = vec!["--plugin-grant".into(), id.clone(), caps.join(","), egress.join(",")];
    crate::rulectl::mutate(EngineCmd::GrantPlugin(id, caps, egress), args).await
}

pub async fn set_plugin_enabled(id: String, enabled: bool) -> Result<(), String> {
    let args = vec!["--plugin-enable".into(), id.clone(), enabled.to_string()];
    crate::rulectl::mutate(EngineCmd::SetPluginEnabled(id, enabled), args).await
}

pub async fn list_proposals() -> Result<Vec<RuleProposal>, String> {
    match dispatch(EngineCmd::ListProposals).await? {
        Reply::Proposals(p) => Ok(p),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn reject_proposal(id: i64) -> Result<(), String> {
    match dispatch(EngineCmd::RejectProposal(id)).await? {
        Reply::Ok => Ok(()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_plugin_panel(id: String) -> Result<Panel, String> {
    match dispatch(EngineCmd::GetPluginPanel(id)).await? {
        Reply::Panel(p) => Ok(p),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_enrichment(
    ips: Vec<String>,
) -> Result<Vec<EnrichmentEvent>, String> {
    let targets: Vec<EnrichTarget> = ips
        .iter()
        .filter_map(|s| {
            s.parse::<std::net::IpAddr>()
                .ok()
                .map(EnrichTarget::Endpoint)
        })
        .collect();
    match dispatch(EngineCmd::GetEnrichment(targets)).await? {
        Reply::Enrichment(list) => Ok(list
            .into_iter()
            .map(|(target, annotations)| EnrichmentEvent {
                target,
                annotations,
            })
            .collect()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

/// start the reconnecting client loop. `rx` carries UI commands across the loop's
/// lifetime; each connection drains it.
pub fn spawn(app: AppHandle, mut rx: mpsc::Receiver<Command>) {
    crate::runtime().spawn(async move {
        loop {
            let mismatch = match session(&app, &mut rx).await {
                Ok(()) => false,
                Err(e) => {
                    tracing::debug!("engine session ended: {e}");
                    e.is::<ProtocolMismatch>()
                }
            };
            set_status(&app, false, None, mismatch);
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
    });
}

/// the engine answered on another protocol version
#[derive(Debug)]
struct ProtocolMismatch(u32);

impl std::fmt::Display for ProtocolMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "protocol mismatch: engine {}, ui {PROTOCOL_VERSION}", self.0)
    }
}

impl std::error::Error for ProtocolMismatch {}

// Timestamps use wall time. If it steps backwards after sleep, let the
// first corrected sample through and measure the next interval from it.
fn accept_tick(last: &mut u64, at_ms: u64, cadence_ms: u64) -> bool {
    if at_ms.checked_sub(*last).is_some_and(|elapsed| elapsed < cadence_ms) {
        return false;
    }
    *last = at_ms;
    true
}

async fn session(app: &AppHandle, rx: &mut mpsc::Receiver<Command>) -> anyhow::Result<()> {
    let stream = transport::connect().await?;
    let (mut recv, mut send) = transport::split(stream);

    transport::write_frame(
        &mut send,
        &ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await?;
    match transport::read_frame::<_, ServerMessage>(&mut recv).await? {
        Some(ServerMessage::Welcome {
            protocol,
            engine_version,
        }) => {
            if protocol != PROTOCOL_VERSION {
                return Err(ProtocolMismatch(protocol).into());
            }
            reconcile_alerts(app, &mut recv, &mut send).await?;
            set_status(app, true, Some(engine_version), false);
        }
        other => anyhow::bail!("expected Welcome, got {other:?}"),
    }

    let mut next_id: u64 = 1;
    let mut last_tick_emit = 0;
    let mut tray_mode = None;
    let mut full_feed = true;
    // a hung transport would otherwise read as online forever
    let mut last_inbound = Instant::now();
    let mut pending: HashMap<u64, oneshot::Sender<Reply>> = HashMap::new();
    let mut incoming_rx = transport::incoming::<_, ServerMessage>(recv);

    loop {
        tokio::select! {
            incoming = incoming_rx.recv() => {
                let Some(incoming) = incoming else { break };
                last_inbound = Instant::now();
                let msg = incoming?;
                if let ServerMessage::Tick(StatsTick { total_rate_recv, total_rate_sent, mode, .. })
                | ServerMessage::Totals { total_rate_recv, total_rate_sent, mode, .. } = &msg
                {
                    crate::traygraph::push(app, *total_rate_recv, *total_rate_sent);
                    crate::notify::set_mode(app, *mode);
                    if tray_mode != Some(*mode) {
                        crate::refresh_mode_menu(app, *mode);
                        tray_mode = Some(*mode);
                    }
                    // full ticks only while the main window exists to draw them; the
                    // switch lands within a frame or two of the window opening or closing
                    let want_full = crate::main_open(app);
                    if want_full != full_feed {
                        full_feed = want_full;
                        if !want_full {
                            clear_last_tick();
                        }
                        let level = if want_full { ClientMessage::Subscribe } else { ClientMessage::SubscribeTotals };
                        transport::write_frame(&mut send, &level).await?;
                    }
                }
                match msg {
                    ServerMessage::Tick(tick) => {
                        // only the main window draws ticks; skip the json and the
                        // page round trip while it is closed
                        if !crate::main_open(app) {
                            clear_last_tick();
                            continue;
                        }
                        let state = &*TICK_DETAILS;
                        let cadence_ms = state.cadence_ms.load(Ordering::Acquire);
                        if !accept_tick(&mut last_tick_emit, tick.at_ms, cadence_ms) {
                            continue;
                        }
                        let detailed = state.detailed.load(Ordering::Acquire);
                        if detailed {
                            clear_last_tick();
                            app.emit_to("main", "engine-tick", tick);
                        } else {
                            emit_compact(tick, |summary| app.emit_to("main", "engine-tick", summary));
                        }
                    }
                    ServerMessage::Alert(alert) => {
                        crate::prompt::show(app, &alert);
                        crate::notify::alert_toast(app, &alert);
                        app.emit("engine-alert", alert);
                    }
                    ServerMessage::Enrichment { target, annotations } => {
                        app.emit_to("main", "engine-enrichment", EnrichmentEvent { target, annotations });
                    }
                    ServerMessage::Proposal(proposal) => {
                        app.emit_to("main", "engine-proposal", proposal);
                    }
                    ServerMessage::CaptureDegraded { degraded } => {
                        app.emit_to("main", "engine-capture-degraded", degraded);
                    }
                    ServerMessage::Reply { req, result } => {
                        if let Some(resp) = pending.remove(&req) {
                            let _ = resp.send(result);
                        }
                    }
                    ServerMessage::Totals { .. } => {}
                    ServerMessage::Welcome { .. } => {}
                }
            }
            command = rx.recv() => {
                let Some(command) = command else { break };
                let req = next_id;
                next_id += 1;
                let msg = match command.cmd {
                    EngineCmd::ListRules => ClientMessage::ListRules { req },
                    EngineCmd::ListApps => ClientMessage::ListApps { req },
                    EngineCmd::ForgetApp(path) => ClientMessage::ForgetApp { req, path },
                    EngineCmd::ForgetApps(paths) => ClientMessage::ForgetApps { req, paths },
                    EngineCmd::AddRule(rule) => ClientMessage::AddRule { req, rule },
                    EngineCmd::RemoveRule(id) => ClientMessage::RemoveRule { req, id },
                    EngineCmd::SetRuleEnabled(id, enabled) =>
                        ClientMessage::SetRuleEnabled { req, id, enabled },
                    EngineCmd::SetRuleNote(id, note) => ClientMessage::SetRuleNote { req, id, note },
                    EngineCmd::GetRuleGrant => ClientMessage::GetRuleGrant { req },
                    EngineCmd::GetFirewallMode => ClientMessage::GetFirewallMode { req },
                    EngineCmd::GetProfiles => ClientMessage::GetProfiles { req },
                    EngineCmd::ListCaps => ClientMessage::ListCaps { req },
                    EngineCmd::ListQuotas => ClientMessage::ListQuotas { req },
                    EngineCmd::SetQuota(path, limit) => ClientMessage::SetQuota {
                        req,
                        app: path.as_deref().map(iris_core::AppId::from_path),
                        limit,
                    },
                    EngineCmd::GetHealth => ClientMessage::GetHealth { req },
                    EngineCmd::SetCap(path, up_bytes_per_sec, down_bytes_per_sec) => ClientMessage::SetCap {
                        req,
                        app: iris_core::AppId::from_path(&path),
                        up_bytes_per_sec,
                        down_bytes_per_sec,
                    },
                    EngineCmd::SetProfiles(profiles, manual) =>
                        ClientMessage::SetProfiles { req, profiles, manual },
                    EngineCmd::SetFirewallMode(mode) => ClientMessage::SetFirewallMode { req, mode },
                    EngineCmd::GetUsage(query) => ClientMessage::GetUsage { req, query },
                    EngineCmd::GetHostUsage(app, from_ms, to_ms) => ClientMessage::GetHostUsage {
                        req,
                        app: app.map(|path| iris_core::AppId::from_path(&path)),
                        from_ms,
                        to_ms,
                    },
                    EngineCmd::HostAddresses(host) => ClientMessage::HostAddresses { req, host },
                    EngineCmd::GetAdapterUsage(from_ms, to_ms) =>
                        ClientMessage::GetAdapterUsage { req, from_ms, to_ms },
                    EngineCmd::ListAlerts(unacked_only) => ClientMessage::ListAlerts { req, unacked_only },
                    EngineCmd::ListBlocked(limit) => ClientMessage::ListBlocked { req, limit },
                    EngineCmd::ListDns(limit) => ClientMessage::ListDns { req, limit },
                    EngineCmd::ListPromptAlerts => ClientMessage::ListPromptAlerts { req },
                    EngineCmd::AckAlert(id) => ClientMessage::AckAlert { req, id },
                    EngineCmd::DecideAlert(id, action, scope, lifetime) =>
                        ClientMessage::DecideAlert { req, id, action, scope, lifetime },
                    EngineCmd::KillConnection(local_port, remote_addr, remote_port) =>
                        ClientMessage::KillConnection { req, local_port, remote_addr, remote_port },
                    EngineCmd::GetEnrichment(targets) => ClientMessage::GetEnrichment { req, targets },
                    EngineCmd::ListPlugins => ClientMessage::ListPlugins { req },
                    EngineCmd::GrantPlugin(id, caps, egress) =>
                        ClientMessage::GrantPlugin { req, id, caps, egress },
                    EngineCmd::SetPluginEnabled(id, enabled) =>
                        ClientMessage::SetPluginEnabled { req, id, enabled },
                    EngineCmd::ListProposals => ClientMessage::ListProposals { req },
                    EngineCmd::RejectProposal(id) =>
                        ClientMessage::ResolveProposal { req, id, accept: false },
                    EngineCmd::ResolveProposal(id, accept) =>
                        ClientMessage::ResolveProposal { req, id, accept },
                    EngineCmd::GetPluginPanel(id) => ClientMessage::GetPluginPanel { req, id },
                    EngineCmd::ListFeeds => ClientMessage::ListFeeds { req },
                    EngineCmd::ImportFeed(id, text) => ClientMessage::ImportFeed { req, id, text },
                    EngineCmd::SetFeedEnabled(id, enabled) => ClientMessage::SetFeedEnabled { req, id, enabled },
                    EngineCmd::SetFeedRefresh(enabled) => ClientMessage::SetFeedRefresh { req, enabled },
                    EngineCmd::FeedException(true, entry) => ClientMessage::AddFeedException { req, entry },
                    EngineCmd::FeedException(false, entry) => ClientMessage::RemoveFeedException { req, entry },
                    EngineCmd::GetHeuristics => ClientMessage::GetHeuristics { req },
                    EngineCmd::SetHeuristics(heuristics) => ClientMessage::SetHeuristics { req, heuristics },
                    EngineCmd::LookupFeeds(query) => ClientMessage::LookupFeeds { req, query },
                    EngineCmd::FeedRanges => ClientMessage::FeedRanges { req },
                    EngineCmd::SetAlertTriage(id, triage) => ClientMessage::SetAlertTriage { req, id, triage },
                    EngineCmd::LookupFeedsBatch(queries) => ClientMessage::LookupFeedsBatch { req, queries },
                    EngineCmd::AddCustomFeed(url, kind) => ClientMessage::AddCustomFeed { req, url, kind },
                    EngineCmd::RemoveCustomFeed(id) => ClientMessage::RemoveCustomFeed { req, id },
                    EngineCmd::AddressBlock(blocked, entry) => ClientMessage::SetAddressBlock { req, entry, blocked },
                    EngineCmd::SearchHistory(query) => ClientMessage::SearchHistory { req, query },
                    EngineCmd::GetBackup => ClientMessage::GetBackup { req },
                    EngineCmd::PreviewBackup(json) => ClientMessage::PreviewBackup { req, json },
                    EngineCmd::RestoreBackup(id) => ClientMessage::RestoreBackup { req, id },
                    EngineCmd::ListGroups => ClientMessage::ListGroups { req },
                    EngineCmd::SetGroups(groups) => ClientMessage::SetGroups { req, groups },
                    EngineCmd::PreviewGroup(name, action) => ClientMessage::PreviewGroup { req, name, action },
                    EngineCmd::GetRetention => ClientMessage::GetRetention { req },
                    EngineCmd::SetRetention(retention) => ClientMessage::SetRetention { req, retention },
                    EngineCmd::ClearConnectionLog => ClientMessage::ClearConnectionLog { req },
                    EngineCmd::GetDiagnostics => ClientMessage::GetDiagnostics { req },
                    EngineCmd::ListAlertsBetween(from_ms, to_ms) =>
                        ClientMessage::ListAlertsBetween { req, from_ms, to_ms },
                    EngineCmd::GetPlaceUsage(from_ms, to_ms) => ClientMessage::GetPlaceUsage { req, from_ms, to_ms },
                    EngineCmd::GetHostHistory(path) =>
                        ClientMessage::GetHostHistory { req, app: iris_core::AppId::from_path(&path) },
                    EngineCmd::HostNames(asked) => ClientMessage::HostNames { req, asked },
                };
                pending.insert(req, command.resp);
                if let Err(e) = transport::write_frame(&mut send, &msg).await {
                    // drop the connection; the pending oneshot resolves as offline
                    return Err(e.into());
                }
            }
            _ = tokio::time::sleep_until(dead_at(last_inbound)) => {
                // a restore may have begun during the wait
                if Instant::now() >= dead_at(last_inbound) {
                    anyhow::bail!("engine went quiet (no frames for {}s)", SILENCE.as_secs());
                }
            }
        }
    }
    Ok(())
}

async fn reconcile_alerts(
    app: &AppHandle,
    recv: &mut transport::RecvHalf,
    send: &mut transport::SendHalf,
) -> anyhow::Result<()> {
    const BACKLOG_REQ: u64 = 0;
    const PROMPT_REQ: u64 = 1;
    const MODE_REQ: u64 = 2;
    transport::write_frame(send, &ClientMessage::Subscribe).await?;
    transport::write_frame(
        send,
        &ClientMessage::ListAlerts {
            req: BACKLOG_REQ,
            unacked_only: true,
        },
    )
    .await?;
    transport::write_frame(send, &ClientMessage::ListPromptAlerts { req: PROMPT_REQ }).await?;
    // which cards the backlog raises depends on the mode, and the first tick
    // may not have landed yet
    transport::write_frame(send, &ClientMessage::GetFirewallMode { req: MODE_REQ }).await?;

    let mut backlog: Option<Vec<Alert>> = None;
    let mut prompts: Option<Vec<Alert>> = None;
    let mut mode_known = false;

    loop {
        let frame = tokio::time::timeout(
            Duration::from_secs(10),
            transport::read_frame::<_, ServerMessage>(recv),
        )
        .await
        .map_err(|_| anyhow::anyhow!("engine timed out during alert restore"))??;
        match frame {
            Some(ServerMessage::Reply {
                req: BACKLOG_REQ,
                result: Reply::Alerts(alerts),
            }) => backlog = Some(alerts),
            Some(ServerMessage::Reply {
                req: PROMPT_REQ,
                result: Reply::Alerts(alerts),
            }) => prompts = Some(alerts),
            // an engine that cannot say leaves the mode unknown, which asks nothing
            Some(ServerMessage::Reply { req: MODE_REQ, result }) => {
                if let Reply::FirewallMode(mode) = result {
                    crate::notify::set_mode(app, mode);
                }
                mode_known = true;
            }
            Some(ServerMessage::Alert(alert)) => {
                crate::prompt::show(app, &alert);
                crate::notify::alert_toast(app, &alert);
                app.emit("engine-alert", alert);
            }
            Some(ServerMessage::Enrichment {
                target,
                annotations,
            }) => {
                app.emit(
                    "engine-enrichment",
                    EnrichmentEvent {
                        target,
                        annotations,
                    },
                );
            }
            Some(ServerMessage::Proposal(proposal)) => {
                app.emit("engine-proposal", proposal);
            }
            Some(ServerMessage::CaptureDegraded { .. }) => {}
            Some(ServerMessage::Tick(StatsTick { mode, .. }) | ServerMessage::Totals { mode, .. }) => {
                crate::notify::set_mode(app, mode);
            }
            Some(ServerMessage::Welcome { .. }) => {}
            Some(ServerMessage::Reply { req, .. }) => {
                anyhow::bail!("unexpected reply (req {req}) during alert restore")
            }
            None => anyhow::bail!("engine disconnected during alert restore"),
        }
        if let (Some(backlog), Some(prompts), true) = (&backlog, &prompts, mode_known) {
            finish_alert_reconcile(app, backlog, prompts);
            return Ok(());
        }
    }
}

fn finish_alert_reconcile(app: &AppHandle, backlog: &[Alert], prompts: &[Alert]) {
    crate::notify::announce_backlog(app, backlog);
    crate::prompt::restore(app, prompts);
}

fn set_status(app: &AppHandle, online: bool, version: Option<String>, mismatch: bool) {
    let status = Status { online, version, mismatch };
    if let Ok(mut s) = STATUS.0.lock() {
        *s = status.clone();
    }
    if !online {
        clear_last_tick();
        crate::traygraph::disconnected(app);
    }
    app.emit_to("main", "engine-status", status);
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn silence_during_a_restore_is_not_a_dead_connection() {
        let quiet = super::Instant::now();
        assert_eq!(super::dead_at(quiet), quiet + super::SILENCE);
        super::while_restoring(async {
            assert!(super::dead_at(quiet) > quiet + super::Duration::from_secs(330), "outlasts the elevated run");
        })
        .await;
        // and the usual limit from there on
        let after = super::dead_at(quiet);
        assert!(after >= quiet + super::SILENCE && after <= super::Instant::now() + super::SILENCE);
    }

    use super::{clear_last_tick, emit_compact, graph_buckets, host_summary, moment, take_last_tick, usage_totals};
    use iris_core::{AppId, AppSample, ByteCounts, FirewallMode, ProcSample, StatsTick};

    #[test]
    fn a_clock_correction_restarts_the_desktop_refresh_interval() {
        let start = 1_800_000_000_000u64;
        let corrected = start - 300_000;
        for cadence in [1_000, 4_000] {
            let mut last = start;
            assert!(!super::accept_tick(&mut last, start + cadence - 1, cadence));
            assert!(super::accept_tick(&mut last, corrected, cadence));
            assert!(!super::accept_tick(&mut last, corrected, cadence));
            assert!(!super::accept_tick(&mut last, corrected + cadence - 1, cadence));
            assert!(super::accept_tick(&mut last, corrected + cadence, cadence));
        }
    }

    #[test]
    fn graph_sums_only_occupied_buckets_in_time_order_with_js_precision() {
        let row = |app: &str, bucket_start_ms, sent, recv| iris_core::UsageBucket {
            app: AppId(app.into()),
            bucket_start_ms,
            bytes: ByteCounts { sent, recv },
        };
        let large = 1u64 << 53;
        assert!(graph_buckets(Vec::new()).is_empty());
        let points = graph_buckets(vec![
            row("a", 180_000, 17, 7),
            row("a", 0, large, 0),
            row("b", 0, 1, 0),
            row("b", 180_000, 2, 11),
            row("c", 0, 1, 3),
            row("a", large, 0, u64::MAX),
            row("b", large + 1, 9, u64::MAX),
        ]);
        assert_eq!(
            points,
            [[0.0, large as f64, 3.0], [180_000.0, 19.0, 18.0], [large as f64, 9.0, 2.0 * u64::MAX as f64]]
        );
    }

    #[test]
    fn a_moment_ranks_apps_by_total_and_caps_each_list() {
        let usage = (0..40u64)
            .map(|i| iris_core::UsageBucket {
                app: AppId(format!("c:/app-{i}.exe")),
                bucket_start_ms: 60_000,
                bytes: ByteCounts { sent: i, recv: 1 },
            })
            .collect();
        let hosts = (0..3)
            .map(|i| iris_core::HostUsage {
                app: AppId("c:/app.exe".into()),
                host: format!("host-{i}.test"),
                bytes: ByteCounts { sent: 1, recv: 1 },
            })
            .collect();
        let m = moment(usage, hosts, Vec::new());
        assert_eq!((m.apps.rows.len(), m.apps.hidden), (super::MOMENT_ROWS, 10));
        assert_eq!(m.apps.rows[0].app, "c:/app-39.exe");
        assert_eq!((m.hosts.rows.len(), m.hosts.hidden), (3, 0));
        assert!(m.alerts.rows.is_empty());
    }

    #[test]
    fn host_summary_keeps_service_order_but_scales_by_all_rows() {
        let row = |index: usize, sent, recv| iris_core::HostUsage {
            app: AppId("c:/app.exe".into()),
            host: format!("host-{index}.test"),
            bytes: ByteCounts { sent, recv },
        };
        let empty = host_summary(Vec::new());
        assert!(empty.rows.is_empty());
        assert_eq!((empty.hidden, empty.peak), (0, 1.0));

        let mut rows: Vec<_> = (0..12).rev().map(|i| row(i, 2, 4)).collect();
        let exact = host_summary(rows.clone());
        assert_eq!((exact.hidden, exact.peak), (0, 6.0));
        let large = 1u64 << 53;
        rows.push(row(12, large + 1, 1));
        let summary = host_summary(rows);
        assert_eq!((summary.hidden, summary.peak), (1, large as f64));
        assert_eq!(summary.rows.len(), 12);
        for (i, visible) in summary.rows.iter().enumerate() {
            assert_eq!(visible.host, format!("host-{}.test", 11 - i));
            assert_eq!(visible.bytes, ByteCounts { sent: 2, recv: 4 });
        }
    }

    #[test]
    fn usage_totals_preserve_exact_paths_first_seen_order_and_number_rounding() {
        let row = |app: &str, bucket_start_ms, sent, recv| iris_core::UsageBucket {
            app: AppId(app.into()),
            bucket_start_ms,
            bytes: ByteCounts { sent, recv },
        };
        let large = 1u64 << 53;
        assert!(usage_totals(Vec::new()).is_empty());
        let day = usage_totals(vec![row("a", 0, 8, 2), row("b", 0, 4, 17)]);
        assert_eq!((day.len(), day[1].app.as_str(), day[1].sent, day[1].recv), (2, "b", 4.0, 17.0));
        let totals = usage_totals(vec![
            row("z", 0, 3, 5),
            row("a", 0, 8, 2),
            row("A", 0, large, u64::MAX),
            row("z", 86_400_000, 2, 0),
            row("A", 86_400_000, 1, u64::MAX),
            row("A", 172_800_000, 1, 0),
        ]);
        let rows: Vec<_> = totals.iter().map(|t| (t.app.as_str(), t.sent, t.recv)).collect();
        assert_eq!(
            rows,
            [("z", 5.0, 5.0), ("a", 8.0, 2.0), ("A", large as f64, 2.0 * u64::MAX as f64)]
        );
    }

    #[test]
    fn cached_tick_keeps_processes_without_copying_them_into_the_summary() {
        clear_last_tick();
        let mut tick = StatsTick {
            at_ms: 42,
            total_rate_sent: 10,
            total_rate_recv: 20,
            apps: vec![AppSample {
                app: AppId::from_path("example.exe"),
                name: Some("example".into()),
                rate_sent: 10,
                rate_recv: 20,
                total: ByteCounts { sent: 30, recv: 40 },
                connections: 0,
                online: true,
                hosts: vec!["example.test".into()],
                processes: vec![ProcSample {
                    pid: 7,
                    service: Some("example".into()),
                    rate_sent: 10,
                    rate_recv: 20,
                    total: ByteCounts { sent: 30, recv: 40 },
                    online: true,
                    conns: Vec::new(),
                }],
            }],
            adapters: Vec::new(),
            mode: FirewallMode::Ask,
        };
        let mut other = tick.apps[0].clone();
        other.app = AppId::from_path("other.exe");
        other.processes[0].pid = 8;
        other.hosts = ["A.test", "b.test", "c.test", "d.test"].map(String::from).to_vec();
        tick.apps.push(other);
        let expected = tick.clone();
        let mut summary = tick.clone();
        for app in &mut summary.apps {
            app.processes.clear();
        }
        let mut summary = serde_json::to_value(&summary).unwrap();
        summary["apps"][1]["hosts"] = serde_json::json!(["A.test", "b.test"]);
        summary["apps"][1]["hidden_hosts"] = serde_json::json!(2);
        let processes = tick.apps[0].processes.as_ptr();
        let hosts = tick.apps[0].hosts.as_ptr();
        let mut emitted = false;
        emit_compact(tick, |compact| {
            assert_eq!(compact.apps[0].hosts.as_ptr(), hosts);
            assert_eq!(compact.apps[0].processes.as_ptr(), processes);
            assert_eq!(serde_json::to_value(compact).unwrap(), summary);
            emitted = true;
        });
        assert!(emitted);
        let full = take_last_tick().unwrap();
        assert_eq!(full, expected);
        assert_eq!(full.apps[0].processes.as_ptr(), processes);
        assert_eq!(full.apps[0].hosts.as_ptr(), hosts);
        assert!(take_last_tick().is_none());
        emit_compact(full, |_| {});
        clear_last_tick();
        assert!(take_last_tick().is_none());
    }
}
