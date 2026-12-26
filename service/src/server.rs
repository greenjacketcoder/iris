use crate::engine::Engine;
use crate::plugins::registry::EnrichmentRegistry;
use crate::plugins::PanelHub;
use crate::rules::RuleStore;
use iris_core::{Alert, AlertKind, Direction, Endpoint, Rule, RuleAction, RuleLifetime, RuleScope, StoredRule};
use iris_ipc::message::{ClientMessage, Diagnostics, Health, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport;
use iris_store::Store;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::select;
use tokio::sync::broadcast::error::RecvError;

/// what the UI is told when a rule change arrives without the delegated grant.
/// the app matches on it to decide whether to retry the change elevated.
pub const NEEDS_ELEVATION: &str = "rule changes require elevation";

/// accept a pending proposal: enforce its rule first, and settle the proposal
/// only once the rule is in force, so a rule that fails to apply leaves the
/// proposal pending for another try. its note is the source and reason the user
/// read, not a label the plugin sent, which the review never shows
fn accept_proposal(store: &Mutex<Store>, rules: &Mutex<RuleStore>, id: i64) -> Reply {
    let pending = store.lock().unwrap_or_else(|e| e.into_inner()).pending_proposal(id);
    let Some(proposal) = pending else {
        return Reply::Error("no pending proposal with that id".into());
    };
    let rule = Rule { label: Some(format!("{}: {}", proposal.source, proposal.reason)), ..proposal.rule };
    match rules.lock().unwrap_or_else(|e| e.into_inner()).add(rule) {
        Ok(stored) => {
            store.lock().unwrap_or_else(|e| e.into_inner()).resolve_proposal(id, true);
            Reply::RuleAdded(stored)
        }
        Err(error) => Reply::Error(error.to_string()),
    }
}

/// accept clients on the iris pipe until the runtime is cancelled. each
/// connection is served on its own task.
pub async fn serve(
    engine: Engine,
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
    enrich: Arc<EnrichmentRegistry>,
    panels: Arc<PanelHub>,
) -> anyhow::Result<()> {
    let listener = transport::listen()?;
    tracing::info!(pipe = iris_ipc::PIPE_NAME, "engine listening");
    // cap concurrent clients so a local process cannot exhaust the engine by
    // opening connections in a loop; a real deployment has one UI plus headroom
    const MAX_CONNECTIONS: usize = 32;
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let mut last_refusal = None;
    loop {
        // a transient accept error (a client aborting the pipe handshake, a
        // momentary resource shortage) must never take the listener down, or one
        // bad connection attempt kills IPC for every UI. log and keep serving.
        let conn = match transport::accept(&listener).await {
            Ok(conn) => conn,
            Err(e) => {
                tracing::warn!("accept failed: {e}");
                // back off so a persistent accept error cannot spin the CPU
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let peer = match authorize_peer(&conn) {
            Ok(peer) => peer,
            Err(e) => {
                if is_new_refusal(&mut last_refusal, e.to_string()) {
                    tracing::warn!("refusing client, authorization check failed: {e}");
                }
                continue;
            }
        };
        let permit = match Arc::clone(&slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!("connection limit reached, refusing client");
                drop(conn);
                continue;
            }
        };
        last_refusal = None;
        let engine = engine.clone();
        let rules = rules.clone();
        let store = store.clone();
        let enrich = enrich.clone();
        let panels = panels.clone();
        tokio::spawn(async move {
            let _permit = permit; // held for the session, released on disconnect
            if let Err(e) = handle(conn, peer, engine, rules, store, enrich, panels).await {
                tracing::debug!("client disconnected: {e}");
            }
        });
    }
}

/// whether a refusal is worth a log line: the first one since a client was
/// accepted, or one for another reason. the app retries every second while its
/// desktop session is disconnected, which would push everything else out of the log
fn is_new_refusal(last: &mut Option<String>, reason: String) -> bool {
    let is_new = last.as_ref() != Some(&reason);
    *last = Some(reason);
    is_new
}

/// who is on the other end of a telemetry connection: the desktop scope the
/// session-liveness check uses, plus the account identity the delegated
/// rule-management grant is compared against
#[derive(Clone)]
pub struct Peer {
    scope: u32,
    account: crate::grant::Account,
    /// the peer runs the installed desktop app, the only client trusted to
    /// answer prompts and settle alerts
    installed_app: bool,
}

/// what a peer that is not the installed app is told when it tries to answer
/// a prompt or settle an alert
const NOT_THE_APP: &str = "only the installed Iris app can answer prompts, open a backup, and change alerts and groups";

impl Peer {
    /// whether this peer may answer prompts, acknowledge, triage or forget:
    /// state changes that need no grant, but must not be open to the very
    /// process a prompt is holding back
    fn is_installed_app(&self) -> bool {
        self.installed_app
    }

    /// whether this peer may mutate rules without elevating, which requires both
    /// a recorded grant naming exactly this account and a still-active session
    fn may_manage_rules(&self) -> bool {
        peer_scope_is_active(self.scope) && crate::grant::allows(&self.account)
    }
}

/// the Windows session a peer process runs in
#[cfg(windows)]
fn session_of_process(pid: u32) -> io::Result<u32> {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;

    let mut session = u32::MAX;
    unsafe { ProcessIdToSessionId(pid, &mut session) }.map_err(io::Error::other)?;
    Ok(session)
}

#[cfg(windows)]
fn authorize_peer(stream: &transport::Stream) -> io::Result<Peer> {
    let pid = transport::peer_pid(stream)?;
    let session = session_of_process(pid)?;
    if !peer_scope_is_active(session) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "client is outside an active desktop session",
        ));
    }
    let image = crate::platform::query_image_path(pid);
    let roots: Vec<String> = ["ProgramFiles", "ProgramW6432"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .collect();
    let installed_app = image
        .as_deref()
        .is_some_and(|image| is_installed_app(image, &roots, cfg!(debug_assertions)));
    if !installed_app {
        tracing::debug!(pid, image = image.as_deref().unwrap_or("?"), "client is not the installed app");
    }
    Ok(Peer {
        scope: session,
        account: crate::grant::sid_of_process(pid)?,
        installed_app,
    })
}

/// whether `image` is the installed desktop app, `<Program Files>\Iris\iris.exe`,
/// compared case-insensitively. Program Files is writable by administrators
/// only, so a user process cannot put its own iris.exe there. `dev` (debug
/// builds only) also accepts an iris.exe anywhere, for a dev build of the app
fn is_installed_app(image: &str, program_files: &[String], dev: bool) -> bool {
    let image = image.replace('/', "\\");
    if dev && image.rsplit('\\').next().is_some_and(|name| name.eq_ignore_ascii_case("iris.exe")) {
        return true;
    }
    program_files.iter().any(|root| {
        let expected = format!("{}\\Iris\\iris.exe", root.trim_end_matches(['\\', '/']));
        image.eq_ignore_ascii_case(&expected)
    })
}

/// whether a desktop session is connected and in use: the physical console or a
/// Remote Desktop session. Session 0 (services) and disconnected sessions are not.
/// Upstream accepted only the console session, which locked out RDP users.
#[cfg(windows)]
fn peer_scope_is_active(scope: u32) -> bool {
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW,
        WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE,
    };
    if scope == 0 || scope == u32::MAX {
        return false;
    }
    let mut buf = windows::core::PWSTR::null();
    let mut len = 0u32;
    unsafe {
        if WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            scope,
            WTSConnectState,
            &mut buf,
            &mut len,
        )
        .is_err()
            || buf.is_null()
        {
            return false;
        }
        let ok = len as usize >= std::mem::size_of::<WTS_CONNECTSTATE_CLASS>()
            && *(buf.0 as *const WTS_CONNECTSTATE_CLASS) == WTSActive;
        WTSFreeMemory(buf.0.cast());
        ok
    }
}

/// one client session: negotiate, then multiplex inbound commands against the
/// outbound tick/alert stream on a single duplex connection.
async fn handle(
    stream: transport::Stream,
    peer: Peer,
    engine: Engine,
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
    enrich: Arc<EnrichmentRegistry>,
    panels: Arc<PanelHub>,
) -> io::Result<()> {
    let (mut recv, mut send) = transport::split(stream);

    if !negotiate(&mut recv, &mut send).await? {
        return Ok(());
    }

    let mut feed = Feed::Off;
    let mut events = engine.subscribe();
    let mut incoming_rx = transport::incoming::<_, ClientMessage>(recv);

    loop {
        select! {
            incoming = incoming_rx.recv() => {
                let Some(incoming) = incoming else { break };
                if !peer_scope_is_active(peer.scope) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "desktop session is no longer active",
                    ));
                }
                let msg = incoming?;
                match msg {
                    ClientMessage::Hello { .. } => {}
                    ClientMessage::Subscribe => feed = Feed::Full,
                    ClientMessage::SubscribeTotals => feed = Feed::Totals,
                    ClientMessage::Unsubscribe => feed = Feed::Off,
                    ClientMessage::Ping { req } => {
                        reply(&mut send, req, Reply::Pong).await?;
                    }
                    ClientMessage::ListRules { req } => {
                        let (rules, store) = (rules.clone(), store.clone());
                        let list = tokio::task::spawn_blocking(move || listed_rules(&rules, &store))
                            .await
                            .unwrap_or_default();
                        reply(&mut send, req, Reply::Rules(list)).await?;
                    }
                    ClientMessage::ListApps { req } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).list_apps()
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Apps(list)).await?;
                    }
                    // answering a prompt, acknowledging, triaging, forgetting
                    // an app and cutting a connection need no grant, so only
                    // the installed app may send them: otherwise the process a
                    // prompt holds back could answer its own prompt. a preview
                    // replaces the one the user is looking at, and an app must
                    // not join a group the user is about to allow
                    ClientMessage::DecideAlert { req, .. }
                    | ClientMessage::AckAlert { req, .. }
                    | ClientMessage::SetAlertTriage { req, .. }
                    | ClientMessage::ForgetApp { req, .. }
                    | ClientMessage::ForgetApps { req, .. }
                    | ClientMessage::KillConnection { req, .. }
                    | ClientMessage::PreviewBackup { req, .. }
                    | ClientMessage::PreviewGroup { req, .. }
                    | ClientMessage::SetGroups { req, .. }
                        if !peer.is_installed_app() =>
                    {
                        reply(&mut send, req, Reply::Error(NOT_THE_APP.into())).await?;
                    }
                    ClientMessage::ForgetApp { req, path } => {
                        let store = store.clone();
                        let removed = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .forget_app(&path)
                        })
                        .await
                        .unwrap_or(false);
                        reply(
                            &mut send,
                            req,
                            if removed { Reply::Ok } else { Reply::Error("application not found".into()) },
                        )
                        .await?;
                    }
                    // rule mutations run WFP changes as LocalSystem, so they are
                    // privileged. they are accepted here only when the user has
                    // already elevated once to authorize exactly this account
                    // (see `grant`), and the peer is still in the active console
                    // session. without that grant the admin pipe remains the only
                    // way in, so an unprivileged client cannot touch the firewall.
                    ClientMessage::AddRule { req, rule } => {
                        if !peer.may_manage_rules() {
                            reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                        } else {
                            let rules = rules.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                rules
                                    .lock()
                                    .unwrap_or_else(|error| error.into_inner())
                                    .add(rule)
                                    .map(Reply::RuleAdded)
                                    .unwrap_or_else(|error| Reply::Error(error.to_string()))
                            })
                            .await
                            .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                            reply(&mut send, req, result).await?;
                        }
                    }
                    ClientMessage::RemoveRule { req, id } => {
                        if !peer.may_manage_rules() {
                            reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                        } else {
                            let rules = rules.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                match rules
                                    .lock()
                                    .unwrap_or_else(|error| error.into_inner())
                                    .remove(id)
                                {
                                    Ok(true) => Reply::Ok,
                                    Ok(false) => Reply::Error("no rule with that id".into()),
                                    Err(error) => Reply::Error(error.to_string()),
                                }
                            })
                            .await
                            .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                            reply(&mut send, req, result).await?;
                        }
                    }
                    ClientMessage::SetRuleEnabled { req, id, enabled } => {
                        if !peer.may_manage_rules() {
                            reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                        } else {
                            let rules = rules.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                match rules
                                    .lock()
                                    .unwrap_or_else(|error| error.into_inner())
                                    .set_enabled(id, enabled)
                                {
                                    Ok(Some(_)) => Reply::Ok,
                                    Ok(None) => Reply::Error("no rule with that id".into()),
                                    Err(error) => Reply::Error(error.to_string()),
                                }
                            })
                            .await
                            .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                            reply(&mut send, req, result).await?;
                        }
                    }
                    ClientMessage::SetRuleNote { req, id, note } => {
                        let result = if peer.may_manage_rules() {
                            change_feeds(&rules, move |rules| rules.set_note(id, note)).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetRuleGrant { req } => {
                        reply(&mut send, req, Reply::RuleGrant(peer.may_manage_rules())).await?;
                    }
                    ClientMessage::GetFirewallMode { req } => {
                        let result = read_rules(&rules, RuleStore::mode)
                            .await
                            .map_or_else(rules_unavailable, Reply::FirewallMode);
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetFirewallMode { req, mode } => {
                        let result = if peer.may_manage_rules() {
                            set_mode(&rules, mode).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ListFeeds { req } => {
                        let result = read_rules(&rules, RuleStore::feeds)
                            .await
                            .map_or_else(rules_unavailable, Reply::Feeds);
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ImportFeed { req, .. }
                    | ClientMessage::SetFeedEnabled { req, .. }
                    | ClientMessage::SetFeedRefresh { req, .. }
                    | ClientMessage::AddFeedException { req, .. }
                    | ClientMessage::RemoveFeedException { req, .. }
                    | ClientMessage::AddCustomFeed { req, .. }
                    | ClientMessage::RemoveCustomFeed { req, .. }
                    | ClientMessage::SetAddressBlock { req, .. }
                        if !peer.may_manage_rules() =>
                    {
                        reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                    }
                    ClientMessage::ImportFeed { req, id, text } => {
                        let result = change_feeds(&rules, move |rules| rules.import_feed(&id, &text, now_ms())).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetFeedEnabled { req, id, enabled } => {
                        let result = change_feeds(&rules, move |rules| rules.set_feed_enabled(&id, enabled)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetFeedRefresh { req, enabled } => {
                        let result = change_feeds(&rules, move |rules| rules.set_feed_refresh(enabled)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::AddFeedException { req, entry } => {
                        let result = change_feeds(&rules, move |rules| rules.add_feed_exception(&entry)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::RemoveFeedException { req, entry } => {
                        let result = change_feeds(&rules, move |rules| rules.remove_feed_exception(&entry)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::AddCustomFeed { req, url, kind } => {
                        let result = change_feeds(&rules, move |rules| rules.add_custom_feed(&url, kind)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::RemoveCustomFeed { req, id } => {
                        let result = change_feeds(&rules, move |rules| rules.remove_custom_feed(&id)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetAddressBlock { req, entry, blocked } => {
                        let result = change_feeds(&rules, move |rules| rules.set_address_block(&entry, blocked)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::LookupFeedsBatch { req, queries } => {
                        let rules = rules.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            rules.lock().unwrap_or_else(|error| error.into_inner()).feed_lookup_many(&queries)
                        })
                        .await
                        .map_or_else(|_| rules_unavailable(), |found| found.map_or_else(|error| Reply::Error(error.to_string()), Reply::FeedLookups));
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::LookupFeeds { req, query } => {
                        let rules = rules.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            rules.lock().unwrap_or_else(|error| error.into_inner()).feed_lookup(&query)
                        })
                        .await
                        .map_or_else(|_| rules_unavailable(), |found| found.map_or_else(|error| Reply::Error(error.to_string()), Reply::FeedLookup));
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::FeedRanges { req } => {
                        let result = read_rules(&rules, RuleStore::feed_ranges_text)
                            .await
                            .map_or_else(rules_unavailable, |text| {
                                // stay well inside one frame
                                if text.len() > iris_ipc::codec::MAX_FRAME_LEN as usize / 2 {
                                    Reply::Error("too many blocked ranges to export at once".into())
                                } else {
                                    Reply::Text(text)
                                }
                            });
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetHeuristics { req } => {
                        let result = read_rules(&rules, RuleStore::heuristics)
                            .await
                            .map_or_else(rules_unavailable, Reply::Heuristics);
                        reply(&mut send, req, result).await?;
                    }
                    // turning a check on is harmless; turning one off or calling
                    // an app fine could hide malware, and auto-isolation adds
                    // rules, so those need the same authority as a feed change
                    ClientMessage::SetHeuristics { req, heuristics } => {
                        let may_disable = peer.may_manage_rules();
                        let result = change_feeds(&rules, move |rules| {
                            if !may_disable && needs_authority(&rules.heuristics(), &heuristics) {
                                anyhow::bail!(NEEDS_ELEVATION);
                            }
                            rules.set_heuristics(heuristics)
                        })
                        .await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ListCaps { req } => {
                        let result = read_rules(&rules, RuleStore::caps)
                            .await
                            .map_or_else(rules_unavailable, Reply::Caps);
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetCap { req, app, up_bytes_per_sec, down_bytes_per_sec } => {
                        let result = if peer.may_manage_rules() {
                            set_cap(&rules, app, up_bytes_per_sec, down_bytes_per_sec).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ListQuotas { req } => {
                        let result = read_rules(&rules, |rules| rules.quotas(now_ms()))
                            .await
                            .map_or_else(rules_unavailable, Reply::Quotas);
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetQuota { req, app, limit } => {
                        let result = if app.is_none() || peer.may_manage_rules() {
                            set_quota(&rules, app, limit).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetProfiles { req } => {
                        let result = read_rules(&rules, RuleStore::profile_state)
                            .await
                            .map_or_else(rules_unavailable, Reply::Profiles);
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetProfiles { req, profiles, manual } => {
                        let result = if peer.may_manage_rules() {
                            set_profiles(&rules, profiles, manual).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    // establishing or revoking the grant is itself privileged, so
                    // it only happens on the admin channel
                    ClientMessage::SetRuleGrant { req, .. } => {
                        reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                    }
                    ClientMessage::ForgetApps { req, paths } => {
                        let store = store.clone();
                        let removed = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .forget_apps(&paths)
                        })
                        .await
                        .unwrap_or(0);
                        reply(&mut send, req, Reply::Forgotten(removed)).await?;
                    }
                    ClientMessage::GetUsage { req, mut query } => {
                        // bound the window so a caller cannot force a scan of the
                        // entire history (a from=0,to=MAX dump / DoS)
                        const MAX_WINDOW_MS: u64 = 400 * 86_400_000;
                        if query.to_ms.saturating_sub(query.from_ms) > MAX_WINDOW_MS {
                            query.from_ms = query.to_ms.saturating_sub(MAX_WINDOW_MS);
                        }
                        // a wide history query can touch many rows; run it on the
                        // blocking pool so it never stalls the reactor or the tick
                        let store = store.clone();
                        let rows = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).query_usage(&query)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Usage(rows)).await?;
                    }
                    ClientMessage::GetHostUsage { req, app, from_ms, to_ms } => {
                        let store = store.clone();
                        let rows = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .host_usage(app.as_ref(), from_ms, to_ms)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::HostUsage(rows)).await?;
                    }
                    ClientMessage::HostAddresses { req, host } => {
                        #[cfg(has_platform)]
                        let addresses = crate::platform::addresses_of(&engine.dns, &host);
                        reply(&mut send, req, Reply::HostAddresses(addresses)).await?;
                    }
                    ClientMessage::HostNames { req, addrs } => {
                        #[cfg(has_platform)]
                        let names = crate::platform::names_of(&engine.dns, &addrs);
                        reply(&mut send, req, Reply::HostNames(names)).await?;
                    }
                    ClientMessage::ListAlerts { req, unacked_only } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .list_alerts(unacked_only)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Alerts(list)).await?;
                    }
                    ClientMessage::ListAlertsBetween { req, from_ms, to_ms } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .alerts_between(from_ms, to_ms)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Alerts(list)).await?;
                    }
                    ClientMessage::GetPlaceUsage { req, from_ms, to_ms } => {
                        let store = store.clone();
                        let rows = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).place_usage(from_ms, to_ms)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::PlaceUsage(rows)).await?;
                    }
                    ClientMessage::GetHostHistory { req, app } => {
                        let store = store.clone();
                        let rows = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).host_history(&app)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::HostHistory(rows)).await?;
                    }
                    ClientMessage::ListBlocked { req, limit } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .list_blocked(limit)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Blocked(list)).await?;
                    }
                    ClientMessage::ListDns { req, limit } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .list_dns(limit)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Dns(list)).await?;
                    }
                    ClientMessage::SearchHistory { req, query } => {
                        let store = store.clone();
                        // the store lock is let go between the reads, so the
                        // tick and alert writers can run in the gaps
                        let page = tokio::task::spawn_blocking(move || {
                            let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
                            let mut search = iris_store::HistorySearch::new(&query);
                            search.resolve_names(&lock());
                            for kind in search.kinds() {
                                // a lock is not handed on in turn, so without a
                                // pause this loop would mostly take it back
                                while search.read(&lock(), kind) {
                                    std::thread::sleep(std::time::Duration::from_millis(1));
                                }
                            }
                            search.finish()
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::History(page)).await?;
                    }
                    ClientMessage::GetBackup { req } => {
                        let result = match read_rules(&rules, RuleStore::backup_json).await {
                            Some(Ok(json)) => Reply::Text(json),
                            Some(Err(error)) => Reply::Error(format!("could not make the backup: {error}")),
                            None => rules_unavailable(),
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::PreviewBackup { req, json } => {
                        let result = preview(&rules, move |rules| rules.preview_restore(&json, now_ms())).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::PreviewGroup { req, name, action } => {
                        let result = preview(&rules, move |rules| rules.preview_group(&name, action, now_ms())).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ListGroups { req } => {
                        let result = read_rules(&rules, RuleStore::groups).await.map_or_else(rules_unavailable, Reply::Groups);
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::SetGroups { req, groups } => {
                        let result = change_feeds(&rules, move |rules| rules.set_groups(&groups)).await;
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::RestoreBackup { req, id } => {
                        let result = if peer.may_manage_rules() {
                            restore_backup(&rules, id).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetRetention { req } => {
                        let result = read_store(&store, Store::retention).await.map_or_else(store_unavailable, Reply::Retention);
                        reply(&mut send, req, result).await?;
                    }
                    // a shorter time deletes history, so this needs the same
                    // authority as a rule change
                    ClientMessage::SetRetention { req, retention } => {
                        let result = if peer.may_manage_rules() {
                            set_retention(&store, retention).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ClearConnectionLog { req } => {
                        let result = if peer.may_manage_rules() {
                            clear_connections(&store).await
                        } else {
                            Reply::Error(NEEDS_ELEVATION.into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetDiagnostics { req } => {
                        let store = store.clone();
                        let diagnostics = tokio::task::spawn_blocking(move || {
                            let (db_bytes, rows) = store.lock().unwrap_or_else(|e| e.into_inner()).stats();
                            let log_tail = crate::diagnostics::log_tail(&crate::paths::log_dir().join("engine.log"));
                            Diagnostics { db_bytes, rows, log_tail }
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Diagnostics(diagnostics)).await?;
                    }
                    ClientMessage::GetHealth { req } => {
                        let store = store.clone();
                        let health = tokio::task::spawn_blocking(move || {
                            let mut health = Health {
                                history_in_memory: store.lock().unwrap_or_else(|e| e.into_inner()).in_memory(),
                                ..Health::default()
                            };
                            #[cfg(windows)]
                            for block in crate::platform::outbound_blocks() {
                                if block.by_policy {
                                    health.outbound_policy.push(block.profile.to_string());
                                }
                                health.outbound_blocked.push(block.profile.to_string());
                            }
                            health
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Health(health)).await?;
                    }
                    ClientMessage::ListPromptAlerts { req } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .list_prompt_alerts()
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Alerts(list)).await?;
                    }
                    ClientMessage::AckAlert { req, id } => {
                        let store = store.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).ack_alert(id);
                        })
                        .await;
                        reply(&mut send, req, Reply::Ok).await?;
                    }
                    ClientMessage::SetAlertTriage { req, id, triage } => {
                        let store = store.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let store = store.lock().unwrap_or_else(|e| e.into_inner());
                            if store.list_prompt_alerts().iter().any(|alert| alert.id == id) {
                                Reply::Error("answer this connection decision with Allow or Block".into())
                            } else if store.set_alert_triage(id, triage) {
                                Reply::Ok
                            } else {
                                Reply::Error("no alert with that id".into())
                            }
                        })
                        .await
                        .unwrap_or_else(|_| Reply::Error("the alert change failed".into()));
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::DecideAlert { req, id, action, scope, lifetime } => {
                        let store = store.clone();
                        let rules = rules.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let pending = store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .list_prompt_alerts();
                            let alert = pending.iter().find(|alert| alert.id == id);
                            if let Some(AlertKind::NewApp { remote, .. }) = alert.map(|alert| &alert.kind) {
                                if let Some(error) =
                                    answer_error(&scope, lifetime, remote.as_ref(), now_ms())
                                {
                                    return Reply::Error(error.into());
                                }
                            }
                            match alert.map(|alert| alert.kind.clone()) {
                                Some(AlertKind::NewApp { app, direction, .. }) => {
                                    let path = app.0.clone();
                                    // this command is bounded to one pending alert and
                                    // the active desktop session. manual rule changes
                                    // still use the admin endpoint.
                                    //
                                    // under ask-before-connect an Allow has to become
                                    // a real permit rule: the catch-all deny is still
                                    // in force, so recording the decision alone would
                                    // leave the app blocked forever.
                                    let asking = {
                                        #[cfg(has_platform)]
                                        {
                                            rules
                                                .lock()
                                                .unwrap_or_else(|error| error.into_inner())
                                                .ask_mode()
                                        }
                                    };
                                    // an app gone since it asked has nothing left to
                                    // allow or block; answering just settles the prompt
                                    let needs_rule = !crate::monitor::app_is_gone(&path)
                                        && (asking || matches!(action, RuleAction::Block));
                                    let rule = Rule {
                                        scope,
                                        lifetime,
                                        ..Rule::new(app, direction.unwrap_or(Direction::Outbound), action)
                                    };
                                    let applied = if needs_rule {
                                        rules
                                            .lock()
                                            .unwrap_or_else(|error| error.into_inner())
                                            .add(rule.clone())
                                            .map(|_| ())
                                    } else {
                                        Ok(())
                                    };
                                    match applied {
                                        Ok(()) => {
                                            let store =
                                                store.lock().unwrap_or_else(|e| e.into_inner());
                                            settle_answer(&store, &pending, id, &rule);
                                            Reply::Ok
                                        }
                                        Err(error) => Reply::Error(format!(
                                            "could not apply decision: {error}"
                                        )),
                                    }
                                }
                                _ => Reply::NotPending,
                            }
                        })
                        .await
                        .unwrap_or_else(|_| {
                            Reply::Error("the engine could not apply the decision".into())
                        });
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::KillConnection { req, local_port, remote_addr, remote_port } => {
                        let killed = kill_conn(local_port, &remote_addr, remote_port, peer.scope);
                        let result = if killed {
                            Reply::Ok
                        } else {
                            Reply::Error("connection not found or not killable".into())
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetEnrichment { req, targets } => {
                        // off the reactor: targets is client-sized and a miss runs the enrichers
                        let enrich = enrich.clone();
                        let anns = tokio::task::spawn_blocking(move || enrich.answer(&targets))
                            .await
                            .unwrap_or_default();
                        reply(&mut send, req, Reply::Enrichment(anns)).await?;
                    }
                    ClientMessage::ListPlugins { req } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            crate::plugins::supervisor::catalog(&store)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Plugins(list)).await?;
                    }
                    // a plugin runs as a child of the engine with its own egress, so
                    // consenting to one or switching it on needs the same authority as
                    // AddRule. switching one off only takes power away, so any client may
                    ClientMessage::GrantPlugin { req, id, caps, egress } => {
                        if !peer.may_manage_rules() {
                            reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                        } else {
                            let store = store.clone();
                            let ok = tokio::task::spawn_blocking(move || {
                                crate::plugins::supervisor::grant(&store, &id, &caps, &egress, now_ms())
                            })
                            .await
                            .unwrap_or(false);
                            let result = if ok {
                                Reply::Ok
                            } else {
                                Reply::Error("no such plugin installed".into())
                            };
                            reply(&mut send, req, result).await?;
                        }
                    }
                    ClientMessage::SetPluginEnabled { req, id, enabled } => {
                        if enabled && !peer.may_manage_rules() {
                            reply(&mut send, req, Reply::Error(NEEDS_ELEVATION.into())).await?;
                        } else {
                            let store = store.clone();
                            let ok = tokio::task::spawn_blocking(move || {
                                crate::plugins::supervisor::set_enabled(&store, &id, enabled)
                            })
                            .await
                            .unwrap_or(false);
                            let result = if ok {
                                Reply::Ok
                            } else {
                                Reply::Error("plugin has no consent grant yet".into())
                            };
                            reply(&mut send, req, result).await?;
                        }
                    }
                    ClientMessage::GetPluginPanel { req, id } => {
                        // a plugin round-trip; keep it off the reactor
                        let panels = panels.clone();
                        let result = tokio::task::spawn_blocking(move || panels.panel(&id))
                            .await
                            .unwrap_or_else(|_| Err("panel fetch failed".into()));
                        let result = match result {
                            Ok(panel) => Reply::Panel(panel),
                            Err(e) => Reply::Error(e),
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::ListProposals { req } => {
                        let store = store.clone();
                        let list = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).list_proposals()
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::Proposals(list)).await?;
                    }
                    // rejecting a proposal enforces nothing, so any client may;
                    // accepting turns it into a firewall rule and needs the same
                    // authority as AddRule
                    ClientMessage::ResolveProposal { req, id, accept } => {
                        let result = if accept && !peer.may_manage_rules() {
                            Reply::Error(NEEDS_ELEVATION.into())
                        } else if accept {
                            let store = store.clone();
                            let rules = rules.clone();
                            tokio::task::spawn_blocking(move || accept_proposal(&store, &rules, id))
                            .await
                            .unwrap_or_else(|_| Reply::Error("the rule change failed".into()))
                        } else {
                            let store = store.clone();
                            let resolved = tokio::task::spawn_blocking(move || {
                                store
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .resolve_proposal(id, false)
                                    .is_some()
                            })
                            .await
                            .unwrap_or(false);
                            if resolved {
                                Reply::Ok
                            } else {
                                Reply::Error("no pending proposal with that id".into())
                            }
                        };
                        reply(&mut send, req, result).await?;
                    }
                    ClientMessage::GetAdapterUsage { req, from_ms, to_ms } => {
                        // same window bound as GetUsage, for the same reason
                        const MAX_WINDOW_MS: u64 = 400 * 86_400_000;
                        let from = from_ms.max(to_ms.saturating_sub(MAX_WINDOW_MS));
                        let store = store.clone();
                        let rows = tokio::task::spawn_blocking(move || {
                            store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .adapter_usage_totals(from, to_ms)
                        })
                        .await
                        .unwrap_or_default();
                        reply(&mut send, req, Reply::AdapterUsage(rows)).await?;
                    }
                }
            }
            outbound = events.recv() => {
                if !peer_scope_is_active(peer.scope) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "desktop session is no longer active",
                    ));
                }
                match outbound {
                    // ticks only go to subscribers; alerts always go out
                    Ok(msg) => {
                        if let Some(frame) = outbound_frame(feed, msg) {
                            transport::write_frame(&mut send, frame.as_ref()).await?;
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        tracing::debug!(dropped = n, "client fell behind; resending pending decisions");
                        // a decision alert lost in the gap would leave ask mode
                        // denying with no card; clients drop repeats by id
                        let store = store.clone();
                        let pending = tokio::task::spawn_blocking(move || {
                            store.lock().unwrap_or_else(|e| e.into_inner()).list_prompt_alerts()
                        })
                        .await
                        .unwrap_or_default();
                        for alert in pending {
                            transport::write_frame(&mut send, &ServerMessage::Alert(alert)).await?;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

/// accept elevated clients on the admin pipe and run their rule mutations. only
/// an elevated process can open this pipe (its DACL grants SYSTEM + admins only),
/// so a message arriving here is authorized to change the firewall.
pub async fn serve_admin(
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
) -> anyhow::Result<()> {
    let listener = transport::listen_admin()?;
    tracing::info!(pipe = iris_ipc::ADMIN_PIPE_NAME, "admin channel listening");
    let slots = Arc::new(tokio::sync::Semaphore::new(8));
    loop {
        let conn = match transport::accept(&listener).await {
            Ok(conn) => conn,
            Err(e) => {
                tracing::warn!("admin accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let permit = match Arc::clone(&slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                drop(conn);
                continue;
            }
        };
        let rules = rules.clone();
        let store = store.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_admin(conn, rules, store).await {
                tracing::debug!("admin client disconnected: {e}");
            }
        });
    }
}

async fn handle_admin(
    stream: transport::Stream,
    rules: Arc<Mutex<RuleStore>>,
    store: Arc<Mutex<Store>>,
) -> io::Result<()> {
    let session = transport::peer_pid(&stream).and_then(session_of_process)?;
    let (mut recv, mut send) = transport::split(stream);
    if !negotiate(&mut recv, &mut send).await? {
        return Ok(());
    }
    while let Some(msg) = transport::read_frame::<_, ClientMessage>(&mut recv).await? {
        match msg {
            ClientMessage::AddRule { req, rule } => {
                let rules = rules.clone();
                let result = tokio::task::spawn_blocking(move || match rules.lock() {
                    Ok(mut rules) => match rules.add(rule) {
                        Ok(stored) => Reply::RuleAdded(stored),
                        Err(e) => Reply::Error(e.to_string()),
                    },
                    Err(_) => Reply::Error("rule store unavailable".into()),
                })
                .await
                .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                reply(&mut send, req, result).await?;
            }
            ClientMessage::RemoveRule { req, id } => {
                let rules = rules.clone();
                let result = tokio::task::spawn_blocking(move || match rules.lock() {
                    Ok(mut rules) => match rules.remove(id) {
                        Ok(true) => Reply::Ok,
                        Ok(false) => Reply::Error("no rule with that id".into()),
                        Err(e) => Reply::Error(e.to_string()),
                    },
                    Err(_) => Reply::Error("rule store unavailable".into()),
                })
                .await
                .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetRuleEnabled { req, id, enabled } => {
                let rules = rules.clone();
                let result = tokio::task::spawn_blocking(move || match rules.lock() {
                    Ok(mut rules) => match rules.set_enabled(id, enabled) {
                        Ok(Some(_)) => Reply::Ok,
                        Ok(None) => Reply::Error("no rule with that id".into()),
                        Err(e) => Reply::Error(e.to_string()),
                    },
                    Err(_) => Reply::Error("rule store unavailable".into()),
                })
                .await
                .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetRuleNote { req, id, note } => {
                let result = change_feeds(&rules, move |rules| rules.set_note(id, note)).await;
                reply(&mut send, req, result).await?;
            }
            // the elevated half of proposal review: settle it, and on accept
            // enforce the proposed rule through the one path that touches WFP
            ClientMessage::ResolveProposal { req, id, accept } => {
                let rules = rules.clone();
                let store = store.clone();
                let result = tokio::task::spawn_blocking(move || {
                    if accept {
                        return accept_proposal(&store, &rules, id);
                    }
                    match store.lock().unwrap_or_else(|e| e.into_inner()).resolve_proposal(id, false) {
                        Some(_) => Reply::Ok,
                        None => Reply::Error("no pending proposal with that id".into()),
                    }
                })
                .await
                .unwrap_or_else(|_| Reply::Error("the rule change failed".into()));
                reply(&mut send, req, result).await?;
            }
            // the one elevated step that buys the user out of every later
            // prompt: authorize this account to manage rules, or take it back
            ClientMessage::SetRuleGrant { req, granted } => {
                let result = match crate::grant::account_of_session(session)
                    .and_then(|account| crate::grant::set(&account, granted))
                {
                    Ok(()) => {
                        tracing::info!(granted, "delegated rule management grant updated");
                        Reply::Ok
                    }
                    Err(error) => Reply::Error(format!("could not record the grant: {error}")),
                };
                reply(&mut send, req, result).await?;
            }
            ClientMessage::GetRuleGrant { req } => {
                reply(&mut send, req, Reply::RuleGrant(crate::grant::is_granted())).await?;
            }
            ClientMessage::SetFirewallMode { req, mode } => {
                let result = set_mode(&rules, mode).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::ImportFeed { req, id, text } => {
                let result = change_feeds(&rules, move |rules| rules.import_feed(&id, &text, now_ms())).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetFeedEnabled { req, id, enabled } => {
                let result = change_feeds(&rules, move |rules| rules.set_feed_enabled(&id, enabled)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetFeedRefresh { req, enabled } => {
                let result = change_feeds(&rules, move |rules| rules.set_feed_refresh(enabled)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::AddFeedException { req, entry } => {
                let result = change_feeds(&rules, move |rules| rules.add_feed_exception(&entry)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::RemoveFeedException { req, entry } => {
                let result = change_feeds(&rules, move |rules| rules.remove_feed_exception(&entry)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::AddCustomFeed { req, url, kind } => {
                let result = change_feeds(&rules, move |rules| rules.add_custom_feed(&url, kind)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::RemoveCustomFeed { req, id } => {
                let result = change_feeds(&rules, move |rules| rules.remove_custom_feed(&id)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetAddressBlock { req, entry, blocked } => {
                let result = change_feeds(&rules, move |rules| rules.set_address_block(&entry, blocked)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetHeuristics { req, heuristics } => {
                let result = change_feeds(&rules, move |rules| rules.set_heuristics(heuristics)).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::RestoreBackup { req, id } => {
                let result = restore_backup(&rules, id).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetRetention { req, retention } => {
                let result = set_retention(&store, retention).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::ClearConnectionLog { req } => {
                let result = clear_connections(&store).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetCap { req, app, up_bytes_per_sec, down_bytes_per_sec } => {
                let result = set_cap(&rules, app, up_bytes_per_sec, down_bytes_per_sec).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetProfiles { req, profiles, manual } => {
                let result = set_profiles(&rules, profiles, manual).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetQuota { req, app, limit } => {
                let result = set_quota(&rules, app, limit).await;
                reply(&mut send, req, result).await?;
            }
            ClientMessage::GrantPlugin { req, id, caps, egress } => {
                let store = store.clone();
                let ok = tokio::task::spawn_blocking(move || {
                    crate::plugins::supervisor::grant(&store, &id, &caps, &egress, now_ms())
                })
                .await
                .unwrap_or(false);
                let result =
                    if ok { Reply::Ok } else { Reply::Error("no such plugin installed".into()) };
                reply(&mut send, req, result).await?;
            }
            ClientMessage::SetPluginEnabled { req, id, enabled } => {
                let store = store.clone();
                let ok = tokio::task::spawn_blocking(move || {
                    crate::plugins::supervisor::set_enabled(&store, &id, enabled)
                })
                .await
                .unwrap_or(false);
                let result = if ok {
                    Reply::Ok
                } else {
                    Reply::Error("plugin has no consent grant yet".into())
                };
                reply(&mut send, req, result).await?;
            }
            ClientMessage::Ping { req } => reply(&mut send, req, Reply::Pong).await?,
            other => {
                if let Some(req) = req_of(&other) {
                    reply(
                        &mut send,
                        req,
                        Reply::Error("the admin channel accepts only rule changes".into()),
                    )
                    .await?;
                }
            }
        }
    }
    Ok(())
}

/// the shared Hello/Welcome handshake; returns false when the client should be
/// dropped (a protocol mismatch or a non-Hello first frame).
async fn negotiate(
    recv: &mut transport::RecvHalf,
    send: &mut transport::SendHalf,
) -> io::Result<bool> {
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        transport::read_frame::<_, ClientMessage>(recv),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client handshake timed out"))??;
    match first {
        Some(ClientMessage::Hello { protocol }) => {
            transport::write_frame(
                send,
                &ServerMessage::Welcome {
                    protocol: PROTOCOL_VERSION,
                    engine_version: env!("CARGO_PKG_VERSION").to_string(),
                },
            )
            .await?;
            if protocol != PROTOCOL_VERSION {
                tracing::warn!(
                    client = protocol,
                    ours = PROTOCOL_VERSION,
                    "protocol mismatch"
                );
            }
            Ok(protocol == PROTOCOL_VERSION)
        }
        _ => Ok(false),
    }
}

async fn set_mode(rules: &Arc<Mutex<RuleStore>>, mode: iris_core::FirewallMode) -> Reply {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        match rules
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .set_mode(mode)
        {
            Ok(()) => {
                tracing::info!(mode = mode.as_str(), "firewall mode changed");
                Reply::Ok
            }
            Err(error) => Reply::Error(format!("could not switch firewall mode: {error}")),
        }
    })
    .await
    .unwrap_or_else(|_| Reply::Error("the mode change failed".into()))
}

async fn set_cap(
    rules: &Arc<Mutex<RuleStore>>,
    app: iris_core::AppId,
    up_bytes_per_sec: Option<u64>,
    down_bytes_per_sec: Option<u64>,
) -> Reply {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        match rules
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .set_cap(app, up_bytes_per_sec, down_bytes_per_sec)
        {
            Ok(()) => Reply::Ok,
            Err(error) => Reply::Error(format!("could not set the cap: {error}")),
        }
    })
    .await
    .unwrap_or_else(|_| Reply::Error("the cap change failed".into()))
}

async fn set_quota(
    rules: &Arc<Mutex<RuleStore>>,
    app: Option<iris_core::AppId>,
    limit: Option<iris_core::QuotaLimit>,
) -> Reply {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        match rules.lock().unwrap_or_else(|error| error.into_inner()).set_quota(app, limit) {
            Ok(()) => Reply::Ok,
            Err(error) => Reply::Error(format!("could not set the quota: {error}")),
        }
    })
    .await
    .unwrap_or_else(|_| Reply::Error("the quota change failed".into()))
}

async fn set_profiles(
    rules: &Arc<Mutex<RuleStore>>,
    profiles: Vec<iris_core::Profile>,
    manual: Option<String>,
) -> Reply {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        let mut rules = rules.lock().unwrap_or_else(|error| error.into_inner());
        match rules.set_profiles(profiles, manual) {
            Ok(()) => Reply::Profiles(rules.profile_state()),
            Err(error) => Reply::Error(format!("could not save profiles: {error}")),
        }
    })
    .await
    .unwrap_or_else(|_| Reply::Error("the profile change failed".into()))
}

/// change the threat feeds off the reactor: an import rebuilds the feed filters
/// whether going from `current` to `next` needs the authority of a rule
/// change: anything that hides alerts (a check switched off, localhost-only
/// apps switched quiet, an app newly called fine), or any change to
/// auto-isolation, which adds rules
fn needs_authority(current: &iris_core::Heuristics, next: &iris_core::Heuristics) -> bool {
    let on = |h: &iris_core::Heuristics| [h.bad_port, h.beaconing, h.dns_long_label, h.dns_random, h.dns_flood, h.upload_spike, h.destination_burst];
    on(current).into_iter().zip(on(next)).any(|(was, now)| was && !now)
        || (!current.quiet_localhost && next.quiet_localhost)
        || next.fine.iter().any(|fine| !current.fine.contains(fine))
        || (current.isolate_bad_port, current.isolate_threat_feed) != (next.isolate_bad_port, next.isolate_threat_feed)
}

async fn change_feeds(
    rules: &Arc<Mutex<RuleStore>>,
    change: impl FnOnce(&mut RuleStore) -> anyhow::Result<()> + Send + 'static,
) -> Reply {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        match change(&mut rules.lock().unwrap_or_else(|error| error.into_inner())) {
            Ok(()) => Reply::Ok,
            Err(error) => Reply::Error(error.to_string()),
        }
    })
    .await
    .unwrap_or_else(|_| Reply::Error("the change failed".into()))
}

async fn preview(
    rules: &Arc<Mutex<RuleStore>>,
    look: impl FnOnce(&mut RuleStore) -> anyhow::Result<iris_core::BackupPreview> + Send + 'static,
) -> Reply {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || {
        match look(&mut rules.lock().unwrap_or_else(|error| error.into_inner())) {
            Ok(preview) => Reply::BackupPreview(preview),
            Err(error) => Reply::Error(error.to_string()),
        }
    })
    .await
    .unwrap_or_else(|_| rules_unavailable())
}

async fn restore_backup(rules: &Arc<Mutex<RuleStore>>, id: u64) -> Reply {
    let result = change_feeds(rules, move |rules| rules.restore(id, now_ms())).await;
    match &result {
        // an elevated run can only hand the app an exit code, and the user may
        // have left the page, so the reason goes out as an alert
        Reply::Error(error) => {
            crate::durable::note(format!("did not make the previewed changes, and your settings are as they were. {error}"));
        }
        _ => tracing::info!("the previewed changes are in force"),
    }
    result
}

/// read the rule store off the reactor: a cap or mode change can hold its
/// lock for a powershell round-trip, which must not stall an async worker
async fn read_rules<T: Send + 'static>(rules: &Arc<Mutex<RuleStore>>, read: fn(&RuleStore) -> T) -> Option<T> {
    let rules = rules.clone();
    tokio::task::spawn_blocking(move || read(&rules.lock().unwrap_or_else(|error| error.into_inner())))
        .await
        .ok()
}

/// every rule, with what each has blocked so far. the rule store's lock is let
/// go before the history's is taken, so the two are never held together
fn listed_rules(rules: &Mutex<RuleStore>, store: &Mutex<Store>) -> Vec<StoredRule> {
    let list = rules.lock().unwrap_or_else(|error| error.into_inner()).list();
    let blocks = store.lock().unwrap_or_else(|error| error.into_inner()).rule_blocks();
    list.into_iter().map(|stored| StoredRule { blocked: blocks.get(&stored.id).copied(), ..stored }).collect()
}

async fn read_store<T: Send + 'static>(store: &Arc<Mutex<Store>>, read: fn(&Store) -> T) -> Option<T> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || read(&store.lock().unwrap_or_else(|error| error.into_inner())))
        .await
        .ok()
}

async fn set_retention(store: &Arc<Mutex<Store>>, retention: iris_core::Retention) -> Reply {
    let store = store.clone();
    tokio::task::spawn_blocking(move || match store.lock().unwrap_or_else(|error| error.into_inner()).set_retention(retention) {
        Ok(saved) => {
            tracing::info!(days = saved.days, max_db_mb = saved.max_db_mb, log_connections = saved.log_connections, "history settings changed");
            Reply::Retention(saved)
        }
        Err(error) => Reply::Error(format!("could not save the history settings: {error}")),
    })
    .await
    .unwrap_or_else(|_| store_unavailable())
}

async fn clear_connections(store: &Arc<Mutex<Store>>) -> Reply {
    match read_store(store, Store::clear_connections).await {
        Some(Ok(())) => {
            tracing::info!("connection log cleared");
            Reply::Ok
        }
        Some(Err(error)) => Reply::Error(format!("could not clear the connection log: {error}")),
        None => store_unavailable(),
    }
}

fn store_unavailable() -> Reply {
    Reply::Error("history store unavailable".into())
}

fn rules_unavailable() -> Reply {
    Reply::Error("rule store unavailable".into())
}

async fn reply(send: &mut transport::SendHalf, req: u64, result: Reply) -> io::Result<()> {
    transport::write_frame(send, &ServerMessage::Reply { req, result }).await
}

fn req_of(m: &ClientMessage) -> Option<u64> {
    match m {
        ClientMessage::ListRules { req }
        | ClientMessage::ListApps { req }
        | ClientMessage::ForgetApp { req, .. }
        | ClientMessage::ForgetApps { req, .. }
        | ClientMessage::GetRuleGrant { req }
        | ClientMessage::SetRuleGrant { req, .. }
        | ClientMessage::AddRule { req, .. }
        | ClientMessage::GetFirewallMode { req }
        | ClientMessage::GetProfiles { req }
        | ClientMessage::ListCaps { req }
        | ClientMessage::GetHealth { req }
        | ClientMessage::SetCap { req, .. }
        | ClientMessage::ListQuotas { req }
        | ClientMessage::SetQuota { req, .. }
        | ClientMessage::SetProfiles { req, .. }
        | ClientMessage::SetFirewallMode { req, .. }
        | ClientMessage::RemoveRule { req, .. }
        | ClientMessage::SetRuleEnabled { req, .. }
        | ClientMessage::SetRuleNote { req, .. }
        | ClientMessage::GetUsage { req, .. }
        | ClientMessage::ListAlerts { req, .. }
        | ClientMessage::ListAlertsBetween { req, .. }
        | ClientMessage::GetHostHistory { req, .. }
        | ClientMessage::ListBlocked { req, .. }
        | ClientMessage::ListDns { req, .. }
        | ClientMessage::ListPromptAlerts { req }
        | ClientMessage::AckAlert { req, .. }
        | ClientMessage::DecideAlert { req, .. }
        | ClientMessage::KillConnection { req, .. }
        | ClientMessage::GetEnrichment { req, .. }
        | ClientMessage::GetAdapterUsage { req, .. }
        | ClientMessage::GetHostUsage { req, .. }
        | ClientMessage::GetPlaceUsage { req, .. }
        | ClientMessage::HostAddresses { req, .. }
        | ClientMessage::HostNames { req, .. }
        | ClientMessage::ListPlugins { req }
        | ClientMessage::GrantPlugin { req, .. }
        | ClientMessage::SetPluginEnabled { req, .. }
        | ClientMessage::ListProposals { req }
        | ClientMessage::ResolveProposal { req, .. }
        | ClientMessage::GetPluginPanel { req, .. }
        | ClientMessage::ListFeeds { req }
        | ClientMessage::ImportFeed { req, .. }
        | ClientMessage::SetFeedEnabled { req, .. }
        | ClientMessage::SetFeedRefresh { req, .. }
        | ClientMessage::AddFeedException { req, .. }
        | ClientMessage::RemoveFeedException { req, .. }
        | ClientMessage::GetHeuristics { req }
        | ClientMessage::LookupFeeds { req, .. }
        | ClientMessage::FeedRanges { req }
        | ClientMessage::LookupFeedsBatch { req, .. }
        | ClientMessage::AddCustomFeed { req, .. }
        | ClientMessage::RemoveCustomFeed { req, .. }
        | ClientMessage::SetAddressBlock { req, .. }
        | ClientMessage::SetAlertTriage { req, .. }
        | ClientMessage::SetHeuristics { req, .. }
        | ClientMessage::SearchHistory { req, .. }
        | ClientMessage::GetBackup { req }
        | ClientMessage::PreviewBackup { req, .. }
        | ClientMessage::RestoreBackup { req, .. }
        | ClientMessage::ListGroups { req }
        | ClientMessage::SetGroups { req, .. }
        | ClientMessage::PreviewGroup { req, .. }
        | ClientMessage::GetRetention { req }
        | ClientMessage::SetRetention { req, .. }
        | ClientMessage::GetDiagnostics { req }
        | ClientMessage::ClearConnectionLog { req }
        | ClientMessage::Ping { req } => Some(*req),
        ClientMessage::Hello { .. }
        | ClientMessage::Subscribe
        | ClientMessage::SubscribeTotals
        | ClientMessage::Unsubscribe => None,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Feed {
    Off,
    Totals,
    Full,
}

/// the frame a client on `feed` gets for a broadcast message, if any.
/// alerts always go out so a decision is never lost
fn outbound_frame(feed: Feed, mut msg: Arc<ServerMessage>) -> Option<Arc<ServerMessage>> {
    match (feed, msg.as_ref()) {
        (_, ServerMessage::Alert(_)) => Some(msg),
        (Feed::Off, _) => None,
        // A slow tray write must not pin the entire tick in memory.
        (Feed::Totals, ServerMessage::Tick(tick)) => {
            let totals = ServerMessage::Totals {
                at_ms: tick.at_ms,
                total_rate_sent: tick.total_rate_sent,
                total_rate_recv: tick.total_rate_recv,
                mode: tick.mode,
            };
            // Reuse the envelope for a lone tray; other readers keep the full tick.
            if let Some(slot) = Arc::get_mut(&mut msg) {
                *slot = totals;
                Some(msg)
            } else {
                Some(Arc::new(totals))
            }
        }
        _ => Some(msg),
    }
}

use iris_core::now_ms;

/// why a prompt answer cannot stand: it may only narrow to the host the
/// prompt is about, and a lifetime already over would add a rule that is
/// dropped before it ever applies
fn answer_error(
    scope: &RuleScope,
    lifetime: RuleLifetime,
    remote: Option<&Endpoint>,
    now_ms: u64,
) -> Option<&'static str> {
    let own_host = |cidr: iris_core::Cidr| {
        remote.is_some_and(|remote| {
            !remote.addr.is_unspecified()
                && cidr.addr == remote.addr
                && cidr.prefix == if remote.addr.is_ipv4() { 32 } else { 128 }
        })
    };
    if scope.ports.is_some() || scope.protocol.is_some() || !scope.remote.is_none_or(own_host) {
        Some("a prompt answer can only be limited to the connection's own host")
    } else if lifetime.expired(now_ms) {
        Some("that answer has already expired")
    } else {
        None
    }
}

/// settle a prompt once its rule is in force. only a permanent answer for the
/// whole app becomes the app's standing decision, and only the prompts the rule
/// covers are acknowledged, so another host or a later connection asks again
fn settle_answer(store: &Store, pending: &[Alert], id: i64, rule: &Rule) {
    if rule.scope.is_whole_app() && rule.lifetime.is_permanent() {
        store.set_app_decision(&rule.app.0, rule.action);
    }
    for alert in pending {
        let covered = alert.id == id
            || matches!(&alert.kind, AlertKind::NewApp { app, remote: Some(remote), direction: Some(d) }
                if *app == rule.app && *d == rule.direction && rule.scope.matches(remote));
        if covered {
            store.ack_alert(alert.id);
        }
    }
}

fn kill_conn(local_port: u16, remote_addr: &str, remote_port: u16, peer_scope: u32) -> bool {
    #[cfg(has_platform)]
    {
        match remote_addr.parse() {
            Ok(ip) => crate::platform::kill_connection(local_port, ip, remote_port, peer_scope),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod feed_tests {
    use super::{outbound_frame, Feed};
    use iris_core::{Alert, AlertKind, AppId, Direction, Endpoint, FirewallMode, Protocol, StatsTick};
    use iris_ipc::message::ServerMessage;
    use std::sync::Arc;

    fn tick() -> ServerMessage {
        ServerMessage::Tick(StatsTick {
            at_ms: 5,
            total_rate_sent: 10,
            total_rate_recv: 20,
            apps: Vec::new(),
            adapters: Vec::new(),
            mode: FirewallMode::Notify,
        })
    }

    #[test]
    fn feed_off_drops_ticks_but_keeps_alerts() {
        let alert = ServerMessage::Alert(Alert {
            id: 9,
            at_ms: 42,
            kind: AlertKind::NewApp {
                app: AppId::from_path("/usr/bin/browser"),
                remote: Some(Endpoint {
                    addr: "203.0.113.7".parse().unwrap(),
                    port: 443,
                    protocol: Protocol::Tcp,
                }),
                direction: Some(Direction::Outbound),
            },
            acknowledged: false,
            triage: iris_core::AlertTriage::New,
        });
        assert_eq!(outbound_frame(Feed::Off, Arc::new(tick())), None);
        let alert = Arc::new(alert);
        assert!(Arc::ptr_eq(&outbound_frame(Feed::Off, alert.clone()).unwrap(), &alert));
    }

    #[test]
    fn feed_totals_reduces_a_tick_to_its_rates() {
        assert_eq!(
            outbound_frame(Feed::Totals, Arc::new(tick())).as_deref(),
            Some(&ServerMessage::Totals {
                at_ms: 5,
                total_rate_sent: 10,
                total_rate_recv: 20,
                mode: FirewallMode::Notify,
            })
        );
    }

    #[test]
    fn projecting_totals_preserves_other_readers_full_ticks() {
        let full = Arc::new(tick());
        let tray = outbound_frame(Feed::Totals, full.clone()).unwrap();
        assert_eq!(*full, tick());
        assert!(matches!(tray.as_ref(), ServerMessage::Totals { at_ms: 5, .. }));
        let address = Arc::as_ptr(&full);
        let only = outbound_frame(Feed::Totals, full).unwrap();
        assert_eq!(Arc::as_ptr(&only), address);
        assert_eq!(tray, only);
    }

    #[test]
    fn feed_totals_keeps_other_pushes() {
        let degraded = Arc::new(ServerMessage::CaptureDegraded { degraded: true });
        assert_eq!(outbound_frame(Feed::Totals, degraded.clone()), Some(degraded));
    }

    #[test]
    fn feed_full_passes_the_tick_unchanged() {
        let message = Arc::new(tick());
        let frame = outbound_frame(Feed::Full, message.clone()).unwrap();
        assert!(Arc::ptr_eq(&frame, &message));
    }
}

#[cfg(test)]
mod answer_tests {
    use super::{answer_error, settle_answer};
    use iris_core::{
        AlertKind, AppId, Cidr, Direction, Endpoint, PortRange, Protocol, Rule, RuleAction,
        RuleLifetime, RuleScope,
    };
    use iris_store::Store;

    fn endpoint(addr: &str) -> Endpoint {
        Endpoint {
            addr: addr.parse().unwrap(),
            port: 443,
            protocol: Protocol::Tcp,
        }
    }

    fn host(cidr: &str) -> RuleScope {
        RuleScope {
            remote: Cidr::parse(cidr),
            ..RuleScope::default()
        }
    }

    #[test]
    fn an_answer_may_narrow_to_the_prompts_own_host() {
        let remote = endpoint("203.0.113.7");
        let v6 = endpoint("2001:db8::7");
        let forever = RuleLifetime::Permanent;
        assert_eq!(answer_error(&RuleScope::default(), forever, Some(&remote), 0), None);
        assert_eq!(answer_error(&host("203.0.113.7"), forever, Some(&remote), 0), None);
        assert_eq!(answer_error(&host("2001:db8::7/128"), forever, Some(&v6), 0), None);
    }

    #[test]
    fn an_answer_may_not_reach_past_the_prompts_host() {
        let remote = endpoint("203.0.113.7");
        let forever = RuleLifetime::Permanent;
        let ports = RuleScope {
            ports: PortRange::parse("443"),
            ..RuleScope::default()
        };
        assert!(answer_error(&host("203.0.113.8"), forever, Some(&remote), 0).is_some());
        assert!(answer_error(&host("203.0.113.0/24"), forever, Some(&remote), 0).is_some());
        assert!(answer_error(&host("203.0.113.7"), forever, None, 0).is_some());
        assert!(answer_error(&ports, forever, Some(&remote), 0).is_some());
        let unspecified = endpoint("0.0.0.0");
        assert!(answer_error(&host("0.0.0.0"), forever, Some(&unspecified), 0).is_some());
    }

    #[test]
    fn an_answer_that_already_ran_out_is_refused() {
        let remote = endpoint("203.0.113.7");
        let scope = RuleScope::default();
        assert!(answer_error(&scope, RuleLifetime::Until { at_ms: 1_000 }, Some(&remote), 1_000).is_some());
        assert_eq!(answer_error(&scope, RuleLifetime::Until { at_ms: 2_000 }, Some(&remote), 1_000), None);
        assert_eq!(answer_error(&scope, RuleLifetime::UntilRestart, Some(&remote), 1_000), None);
    }

    fn prompt(store: &Store, app: &AppId, addr: &str) -> i64 {
        store
            .insert_alert(
                &AlertKind::NewApp {
                    app: app.clone(),
                    remote: Some(endpoint(addr)),
                    direction: Some(Direction::Outbound),
                },
                1,
            )
            .id
    }

    #[test]
    fn a_host_answer_leaves_other_hosts_asking_and_the_app_undecided() {
        let store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("/usr/bin/browser");
        store.ensure_app(&app.0, None, 1);
        let other = prompt(&store, &app, "198.51.100.2");
        let answered = prompt(&store, &app, "203.0.113.7");
        let rule = Rule {
            scope: host("203.0.113.7"),
            ..Rule::new(app.clone(), Direction::Outbound, RuleAction::Allow)
        };
        settle_answer(&store, &store.list_prompt_alerts(), answered, &rule);
        let still: Vec<i64> = store.list_prompt_alerts().iter().map(|alert| alert.id).collect();
        assert_eq!(still, vec![other]);
        assert!(store.trusted_apps().is_empty());
    }

    #[test]
    fn a_timed_answer_does_not_become_the_apps_decision() {
        let store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("/usr/bin/browser");
        store.ensure_app(&app.0, None, 1);
        let first = prompt(&store, &app, "203.0.113.7");
        prompt(&store, &app, "198.51.100.2");
        let rule = Rule {
            lifetime: RuleLifetime::UntilRestart,
            ..Rule::new(app.clone(), Direction::Outbound, RuleAction::Allow)
        };
        settle_answer(&store, &store.list_prompt_alerts(), first, &rule);
        assert!(store.list_prompt_alerts().is_empty());
        assert!(store.trusted_apps().is_empty());
    }

    #[test]
    fn a_permanent_whole_app_answer_is_remembered() {
        let store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("/usr/bin/browser");
        store.ensure_app(&app.0, None, 1);
        let id = prompt(&store, &app, "203.0.113.7");
        let rule = Rule::new(app.clone(), Direction::Outbound, RuleAction::Allow);
        settle_answer(&store, &store.list_prompt_alerts(), id, &rule);
        assert!(store.list_prompt_alerts().is_empty());
        assert_eq!(store.trusted_apps(), vec![app.0]);
    }

    /// the alert a denial to `next` raises once `first` was answered with `rule`
    #[cfg(has_platform)]
    fn prompt_after(rule: &Rule, first: &str, next: &str) -> Option<(i64, iris_core::Alert)> {
        use iris_ipc::message::ServerMessage;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        let engine = crate::engine::Engine::new();
        let mut events = engine.subscribe();
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let mut last_notified = HashMap::new();
        let deny = |addr: &str| crate::platform::PendingConnection {
            app: rule.app.clone(),
            remote: endpoint(addr),
            direction: rule.direction,
            filter_id: 0,
        };
        crate::monitor::publish_pending(vec![deny(first)], &store, &engine, &mut last_notified);
        let Ok(ServerMessage::Alert(answered)) = events.try_recv().map(Arc::unwrap_or_clone) else {
            panic!("expected the first prompt");
        };
        {
            let store = store.lock().unwrap();
            settle_answer(&store, &store.list_prompt_alerts(), answered.id, rule);
        }
        // a person answers well past the one-second per-app throttle
        last_notified.clear();
        crate::monitor::publish_pending(vec![deny(next)], &store, &engine, &mut last_notified);
        match events.try_recv().map(Arc::unwrap_or_clone) {
            Ok(ServerMessage::Alert(alert)) => Some((answered.id, alert)),
            _ => None,
        }
    }

    #[cfg(has_platform)]
    #[test]
    fn a_denial_to_another_host_after_a_host_answer_prompts_again() {
        let rule = Rule {
            scope: host("203.0.113.7"),
            ..Rule::new(AppId::from_path("/usr/bin/browser"), Direction::Outbound, RuleAction::Allow)
        };
        let (answered, alert) = prompt_after(&rule, "203.0.113.7", "198.51.100.2").unwrap();
        assert_ne!(alert.id, answered);
        assert!(matches!(
            alert.kind,
            AlertKind::NewApp { remote: Some(remote), .. } if remote == endpoint("198.51.100.2")
        ));
    }

    #[cfg(has_platform)]
    #[test]
    fn a_denial_once_a_timed_answer_ran_out_prompts_again() {
        let rule = Rule {
            lifetime: RuleLifetime::Until { at_ms: 1 },
            ..Rule::new(AppId::from_path("/usr/bin/browser"), Direction::Outbound, RuleAction::Allow)
        };
        let (answered, alert) = prompt_after(&rule, "203.0.113.7", "203.0.113.7").unwrap();
        assert_ne!(alert.id, answered);
    }
}

#[cfg(test)]
mod tests {
    use iris_core::Heuristics;

    #[test]
    fn only_iris_exe_under_program_files_is_the_installed_app() {
        let roots = [r"C:\Program Files".to_string(), r"C:\Program Files\".to_string()];
        let check = |image: &str| super::is_installed_app(image, &roots, false);
        assert!(check(r"C:\Program Files\Iris\iris.exe"));
        assert!(check(r"c:\program files\IRIS\Iris.EXE"));
        assert!(!check(r"C:\Users\me\AppData\Local\Iris\iris.exe"));
        assert!(!check(r"C:\Program Files\Iris\iris-engine.exe"));
        assert!(!check(r"C:\Program Files\Evil\Iris\iris.exe"));
        assert!(!check(r"C:\Program Files\Iris\iris.exe.bak"));
        assert!(!super::is_installed_app(r"C:\Program Files\Iris\iris.exe", &[], false));
        // a debug build also takes a dev build of the app, and nothing else
        assert!(super::is_installed_app(r"D:\src\iris\target\debug\iris.exe", &roots, true));
        assert!(!super::is_installed_app(r"D:\src\evil.exe", &roots, true));
    }

    #[test]
    fn a_repeated_refusal_is_logged_once_until_the_reason_changes_or_a_client_gets_in() {
        let mut last = None;
        let mut is_new = |reason: &str| super::is_new_refusal(&mut last, reason.to_string());
        assert!(is_new("disconnected"));
        assert!(!is_new("disconnected"));
        assert!(is_new("no such process"));
        assert!(!is_new("no such process"));
        assert!(is_new("disconnected"));
        // serve() clears the reason when it accepts a client
        last = None;
        assert!(super::is_new_refusal(&mut last, "disconnected".to_string()));
    }

    #[cfg(has_platform)]
    #[test]
    fn a_proposal_stays_pending_until_its_rule_applies() {
        use iris_core::{AppId, Direction, Rule, RuleAction};
        use iris_ipc::message::Reply;
        use std::sync::Mutex;

        let dir = crate::rules::tests::scratch("proposal-accept");
        let rules = Mutex::new(crate::rules::tests::open(&dir));
        let store = Mutex::new(iris_store::Store::open_in_memory().unwrap());
        // the test firewall always refuses an app whose path says "broken"
        let rule = |path: &str| Rule::new(AppId::from_path(path), Direction::Outbound, RuleAction::Block);
        let broken = store.lock().unwrap().insert_proposal("p", &rule(r"C:\broken.exe"), "r", 1).unwrap();
        assert!(matches!(super::accept_proposal(&store, &rules, broken.id), Reply::Error(_)));
        assert!(store.lock().unwrap().pending_proposal(broken.id).is_some());

        // the review shows the source and reason, never a label the plugin sent
        let labelled = Rule { label: Some("Data quota".into()), ..rule(r"C:\good.exe") };
        let good = store.lock().unwrap().insert_proposal("p", &labelled, "known bad", 1).unwrap();
        let Reply::RuleAdded(added) = super::accept_proposal(&store, &rules, good.id) else {
            panic!("the rule should apply");
        };
        assert_eq!(added.rule.label.as_deref(), Some("p: known bad"));
        assert!(store.lock().unwrap().pending_proposal(good.id).is_none());
        assert!(matches!(super::accept_proposal(&store, &rules, good.id), Reply::Error(_)));
        drop(rules);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(has_platform)]
    #[test]
    fn a_listing_carries_each_rules_block_count_and_the_rule_that_beats_it() {
        use iris_core::{AppId, BlockCount, BlockedConnection, Direction, Endpoint, PortRange, Protocol, Rule, RuleAction, RuleScope};
        use std::sync::Mutex;

        let dir = crate::rules::tests::scratch("listed-counts");
        let mut rules = crate::rules::tests::open(&dir);
        let block = |path: &str| Rule::new(AppId::from_path(path), Direction::Outbound, RuleAction::Block);
        // an allow for every port goes before the app's whole-app block
        let every_port = RuleScope { ports: PortRange::parse("0-65535"), ..RuleScope::default() };
        let allow = Rule { action: RuleAction::Allow, scope: every_port, ..block(r"C:\busy.exe") };
        let allow = rules.add(allow).unwrap().id;
        let busy = rules.add(block(r"C:\busy.exe")).unwrap().id;
        let store = Mutex::new(iris_store::Store::open_in_memory().unwrap());
        let drop = BlockedConnection {
            app: AppId::from_path(r"C:\busy.exe"),
            remote: Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: Protocol::Tcp },
            direction: Direction::Outbound,
            first_ms: 5,
            last_ms: 9,
            count: 4,
        };
        let blocks = BlockCount { count: 4, last_ms: 9 };
        store.lock().unwrap().record_blocked(&[drop], &[(busy, blocks)]);

        let rules = Mutex::new(rules);
        let listed = || {
            let list = super::listed_rules(&rules, &store);
            list.iter().map(|rule| (rule.id, rule.blocked, rule.overridden.map(|over| over.by))).collect::<Vec<_>>()
        };
        assert_eq!(listed(), [(allow, None, None), (busy, Some(blocks), Some(allow))]);
        rules.lock().unwrap().set_enabled(busy, false).unwrap();
        assert_eq!(listed(), [(allow, None, None), (busy, Some(blocks), None)], "a paused rule keeps its count");

        // the newest rule's id is handed out again after a restart
        rules.lock().unwrap().remove(busy).unwrap();
        let rules = Mutex::new(crate::rules::tests::open(&dir));
        crate::drop_stale_counts(&rules.lock().unwrap(), &store);
        assert_eq!(rules.lock().unwrap().add(block(r"C:\new.exe")).unwrap().id, busy);
        assert!(super::listed_rules(&rules, &store).iter().all(|rule| rule.blocked.is_none()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_switching_a_check_off_counts_as_turning_one_off() {
        let all = Heuristics::default();
        let no_beacons = Heuristics { beaconing: false, ..Heuristics::default() };
        assert!(super::needs_authority(&all, &no_beacons));
        assert!(super::needs_authority(&all, &Heuristics { upload_spike: false, ..Heuristics::default() }));
        assert!(super::needs_authority(&all, &Heuristics { destination_burst: false, ..Heuristics::default() }));
        assert!(!super::needs_authority(&no_beacons, &all));
        assert!(!super::needs_authority(&all, &all));
    }

    #[test]
    fn quieting_localhost_apps_needs_the_same_authority_as_a_check_off() {
        let all = Heuristics::default();
        let quiet = Heuristics { quiet_localhost: true, ..Heuristics::default() };
        assert!(super::needs_authority(&all, &quiet));
        assert!(!super::needs_authority(&quiet, &all));
    }

    #[test]
    fn calling_an_app_fine_and_any_auto_isolation_change_need_authority() {
        let none = Heuristics::default();
        let fine = Heuristics {
            fine: vec![iris_core::Fine { app: iris_core::AppId::from_path("C:/a.exe"), check: iris_core::WatchReason::Beaconing }],
            ..Heuristics::default()
        };
        assert!(super::needs_authority(&none, &fine), "a new fine answer hides alerts");
        assert!(!super::needs_authority(&fine, &none), "taking one back only brings alerts back");
        let isolating = Heuristics { isolate_threat_feed: true, ..Heuristics::default() };
        assert!(super::needs_authority(&none, &isolating), "switching it on adds rules");
        assert!(super::needs_authority(&isolating, &none), "switching it off lowers enforcement");
    }
}
