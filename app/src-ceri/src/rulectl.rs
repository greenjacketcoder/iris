//! firewall-rule mutations from the unprivileged UI.
//!
//! a rule change is privileged, so it needs authority the UI does not have. two
//! routes lead there. the direct one is the telemetry channel, which the engine
//! accepts once the user has elevated a single time to authorize this account
//! (see the engine's `grant` module); that is the common case and costs no
//! prompt. when no grant is on file the engine refuses, and the change is
//! relayed through the bundled engine run elevated (a UAC prompt) over the admin-only endpoint. arguments are passed as
//! argv, so a path never needs shell quoting.

use crate::ipc::{try_unelevated, EngineCmd};
use iris_core::{AppId, Cidr, Direction, FirewallMode, PortRange, Protocol, Rule, RuleAction, RuleLifetime, RuleScope};

/// run `cmd` over the telemetry channel, falling back to one elevated run of
/// the engine with `args` if the grant is not in force
pub(crate) async fn mutate(cmd: EngineCmd, args: Vec<String>) -> Result<(), String> {
    if try_unelevated(cmd).await? {
        return Ok(());
    }
    crate::elevate::run_engine(args).await
}

/// the optional narrowing and lifetime the Protect tab's rule editor sends
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleOptions {
    remote: Option<String>,
    ports: Option<String>,
    protocol: Option<String>,
    /// minutes until the rule lapses, or 0 for until the engine restarts
    minutes: Option<u64>,
    /// the network profile the rule belongs to
    profile: Option<String>,
}

impl RuleOptions {
    pub(crate) fn scope(&self) -> Result<RuleScope, String> {
        fn text(value: &Option<String>) -> Option<&str> {
            value.as_deref().map(str::trim).filter(|v| !v.is_empty())
        }
        Ok(RuleScope {
            remote: text(&self.remote)
                .map(|remote| Cidr::parse(remote).ok_or(format!("{remote} is not an IP address or network")))
                .transpose()?,
            ports: text(&self.ports)
                .map(|ports| PortRange::parse(ports).ok_or(format!("{ports} is not a port or port range")))
                .transpose()?,
            protocol: match text(&self.protocol) {
                None => None,
                Some("tcp") => Some(Protocol::Tcp),
                Some("udp") => Some(Protocol::Udp),
                Some(other) => return Err(format!("{other} is not tcp or udp")),
            },
        })
    }

    pub(crate) fn lifetime(&self) -> RuleLifetime {
        match self.minutes {
            None => RuleLifetime::Permanent,
            Some(0) => RuleLifetime::UntilRestart,
            Some(minutes) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_millis() as u64)
                    .unwrap_or(0);
                RuleLifetime::Until { at_ms: now.saturating_add(minutes.saturating_mul(60_000)) }
            }
        }
    }
}

pub async fn rule_add(
    path: String,
    direction: String,
    action: String,
    options: Option<RuleOptions>,
) -> Result<(), String> {
    // map to a fixed vocabulary so only known tokens reach the elevated run
    let (dir, direction) = if direction == "inbound" {
        ("inbound", Direction::Inbound)
    } else {
        ("outbound", Direction::Outbound)
    };
    let (act, action) = if action == "allow" {
        ("allow", RuleAction::Allow)
    } else {
        ("block", RuleAction::Block)
    };
    let options = options.unwrap_or_default();
    let rule = Rule {
        scope: options.scope()?,
        lifetime: options.lifetime(),
        profile: options.profile.filter(|profile| !profile.trim().is_empty()),
        ..Rule::new(AppId::from_path(&path), direction, action)
    };
    let args = if rule.scope.is_whole_app() && rule.lifetime.is_permanent() && rule.profile.is_none() {
        vec!["--rule-add".into(), path, dir.into(), act.into()]
    } else {
        let json = serde_json::to_string(&rule).map_err(|error| error.to_string())?;
        vec!["--rule-add-json".into(), json]
    };
    mutate(EngineCmd::AddRule(rule), args).await
}

pub async fn set_cap(
    path: String,
    up_bytes_per_sec: Option<u64>,
    down_bytes_per_sec: Option<u64>,
) -> Result<(), String> {
    let rate = |rate: Option<u64>| rate.map_or_else(|| "off".to_string(), |rate| rate.to_string());
    let args = vec!["--cap".into(), path.clone(), rate(up_bytes_per_sec), rate(down_bytes_per_sec)];
    mutate(EngineCmd::SetCap(path, up_bytes_per_sec, down_bytes_per_sec), args).await
}

pub async fn set_quota(
    path: Option<String>,
    limit: Option<iris_core::QuotaLimit>,
) -> Result<(), String> {
    let cmd = EngineCmd::SetQuota(path.clone(), limit);
    // the machine-wide quota only warns, so the engine takes it without elevation
    let Some(path) = path else {
        return try_unelevated(cmd).await.map(drop);
    };
    let limit = match limit {
        Some(limit) => serde_json::to_string(&limit).map_err(|error| error.to_string())?,
        None => "off".into(),
    };
    mutate(cmd, vec!["--quota".into(), path, limit]).await
}

pub async fn set_profiles(
    app: ceri::AppHandle,
    profiles: Vec<iris_core::Profile>,
    manual: Option<String>,
) -> Result<(), String> {
    let json = serde_json::json!({ "profiles": profiles, "manual": manual }).to_string();
    let args = vec!["--profiles-json".into(), json];
    mutate(EngineCmd::SetProfiles(profiles, manual), args).await?;
    if let Ok(mode) = crate::ipc::firewall_mode().await {
        crate::refresh_mode_menu(&app, mode);
    }
    Ok(())
}

pub async fn firewall_mode() -> Result<FirewallMode, String> {
    crate::ipc::firewall_mode().await
}

pub async fn set_firewall_mode(app: ceri::AppHandle, mode: String) -> Result<(), String> {
    let mode = FirewallMode::parse(&mode).ok_or("unknown firewall mode")?;
    let args = vec!["--firewall-mode".into(), mode.as_str().into()];
    mutate(EngineCmd::SetFirewallMode(mode), args).await?;
    crate::refresh_mode_menu(&app, mode);
    Ok(())
}

pub async fn rule_remove(id: i64) -> Result<(), String> {
    let args = vec!["--rule-remove".into(), id.to_string()];
    mutate(EngineCmd::RemoveRule(id), args).await
}

pub async fn rule_set_enabled(id: i64, enabled: bool) -> Result<(), String> {
    let args = vec!["--rule-enable".into(), id.to_string(), enabled.to_string()];
    mutate(EngineCmd::SetRuleEnabled(id, enabled), args).await
}

/// save the note on a rule, or clear it. cleaned here too, since the elevated
/// run takes it on a command line, which has a length limit and refuses a nul
pub async fn rule_set_note(id: i64, note: Option<String>) -> Result<(), String> {
    let note = note.as_deref().and_then(iris_core::clean_note);
    let args = vec!["--rule-note".into(), id.to_string(), note.clone().unwrap_or_default()];
    mutate(EngineCmd::SetRuleNote(id, note), args).await
}

/// the one elevated step that buys the user out of every later prompt, and the
/// same call in reverse to hand the authority back
pub async fn set_rule_grant(granted: bool) -> Result<(), String> {
    let args = vec!["--grant-rules".into(), granted.to_string()];
    crate::elevate::run_engine(args).await
}

/// accept a plugin's rule proposal: the enforcement half runs elevated over the
/// admin endpoint, exactly like adding the rule by hand
pub async fn proposal_accept(id: i64) -> Result<(), String> {
    let args = vec!["--proposal-accept".into(), id.to_string()];
    mutate(EngineCmd::ResolveProposal(id, true), args).await
}

/// pick a downloaded threat-feed file and load it into feed `id`. the text is
/// checked here first so a wrong file fails before any elevation prompt.
/// returns the entry count, or None if the picker was cancelled
pub async fn feed_import(id: String, kind: iris_core::FeedKind) -> Result<Option<usize>, String> {
    let picked = crate::runtime()
        .spawn_blocking(|| {
            ceri::FileDialog {
                filters: vec![ceri::FileFilter { name: "threat feed".into(), extensions: vec!["txt".into()] }],
                default_path: ceri::dirs::downloads(),
                ..ceri::FileDialog::default()
            }
            .open_files()
        })
        .await
        .map_err(|e| format!("file picker failed: {e}"))??;

    let Some(path) = picked.and_then(|files| files.into_iter().next()) else { return Ok(None) };
    let meta = std::fs::metadata(&path).map_err(|e| format!("cannot read the file: {e}"))?;
    if meta.len() > iris_core::feed::FEED_MAX_BYTES as u64 {
        return Err("that file is too large to be a threat feed".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read the file: {e}"))?;
    let count = iris_core::feed::parse_list(kind, &text)?.0.len();

    let args = vec!["--feed-import".into(), id.clone(), path.to_string_lossy().into_owned()];
    mutate(EngineCmd::ImportFeed(id, text), args).await?;
    Ok(Some(count))
}

pub async fn feed_set_enabled(id: String, enabled: bool) -> Result<(), String> {
    let args = vec!["--feed-enable".into(), id.clone(), enabled.to_string()];
    mutate(EngineCmd::SetFeedEnabled(id, enabled), args).await
}

pub async fn feed_set_refresh(enabled: bool) -> Result<(), String> {
    let args = vec!["--feed-refresh".into(), enabled.to_string()];
    mutate(EngineCmd::SetFeedRefresh(enabled), args).await
}

/// add an address or domain list by its https URL. checked here so a typo
/// fails before any elevation prompt
pub async fn feed_add_custom(url: String, kind: iris_core::FeedKind) -> Result<(), String> {
    let url = iris_core::feed::parse_feed_url(&url)?;
    let kind_arg = serde_json::to_value(kind).ok().and_then(|value| value.as_str().map(str::to_string)).unwrap_or_default();
    let args = vec!["--feed-custom".into(), "add".into(), kind_arg, url.clone()];
    mutate(EngineCmd::AddCustomFeed(url, kind), args).await
}

pub async fn feed_remove_custom(id: String) -> Result<(), String> {
    let args = vec!["--feed-custom".into(), "remove".into(), id.clone()];
    mutate(EngineCmd::RemoveCustomFeed(id), args).await
}

/// allow an address, network, or domain past every threat feed, or take that back.
/// checked here so a typo fails before any elevation prompt
pub async fn feed_exception(add: bool, entry: String) -> Result<(), String> {
    let entry = match iris_core::feed::parse_exception(&entry) {
        Ok(cidr) => cidr.to_string(),
        Err(error) if add => return Err(error),
        Err(_) => entry.trim().to_string(),
    };
    let verb = if add { "add" } else { "remove" };
    let args = vec!["--feed-exception".into(), verb.into(), entry.clone()];
    mutate(EngineCmd::FeedException(add, entry), args).await
}

/// block a public address or network for every app, or lift that block.
/// checked here so a typo fails before any elevation prompt
pub async fn address_block(blocked: bool, entry: String) -> Result<(), String> {
    let entry = match iris_core::parse_feed(&entry)?.as_slice() {
        [cidr] => cidr.to_string(),
        _ => return Err(format!("{} is not one address or network", entry.trim())),
    };
    let verb = if blocked { "add" } else { "remove" };
    let args = vec!["--address-block".into(), verb.into(), entry.clone()];
    mutate(EngineCmd::AddressBlock(blocked, entry), args).await
}

/// switch the suspicious-behaviour checks, the "this is fine" answers and
/// auto-isolation. the engine takes a switch turned on as is and asks for
/// elevation for anything that hides alerts or changes auto-isolation
pub async fn set_heuristics(heuristics: iris_core::Heuristics) -> Result<(), String> {
    let json = serde_json::to_string(&heuristics).map_err(|e| e.to_string())?;
    mutate(EngineCmd::SetHeuristics(heuristics), vec!["--heuristics-json".into(), json]).await
}

/// how long history is kept, how large it may grow and whether connections
/// are logged. a shorter time deletes history, so it takes the grant or one
/// elevated run like a rule change
pub async fn set_retention(retention: iris_core::Retention) -> Result<(), String> {
    let args = vec![
        "--retention".into(),
        retention.days.to_string(),
        retention.max_db_mb.to_string(),
        retention.log_connections.to_string(),
    ];
    mutate(EngineCmd::SetRetention(retention), args).await
}

pub async fn clear_connection_log() -> Result<(), String> {
    mutate(EngineCmd::ClearConnectionLog, vec!["--clear-connection-log".into()]).await
}

/// pick a backup file, of all settings or an older one of only rules, and ask
/// the engine what restoring it would change. None if the picker was cancelled
pub async fn backup_open() -> Result<Option<iris_core::BackupPreview>, String> {
    let picked = crate::runtime()
        .spawn_blocking(|| {
            ceri::FileDialog {
                filters: vec![ceri::FileFilter { name: "Iris backup".into(), extensions: vec!["json".into()] }],
                // the backup lands in Downloads, so start the picker there
                default_path: ceri::dirs::downloads(),
                ..ceri::FileDialog::default()
            }
            .open_files()
        })
        .await
        .map_err(|e| format!("file picker failed: {e}"))??;

    let Some(path) = picked.and_then(|files| files.into_iter().next()) else { return Ok(None) };
    let meta = std::fs::metadata(&path).map_err(|e| format!("cannot read the file: {e}"))?;
    if meta.len() > iris_core::BACKUP_MAX_BYTES {
        return Err("that file is too large to be an Iris backup".into());
    }
    let json = std::fs::read_to_string(&path).map_err(|e| format!("cannot read the file: {e}"))?;
    crate::ipc::preview_backup(json).await.map(Some)
}

/// put the previewed backup `id` in force: all of it, or none if any part fails
pub async fn backup_restore(id: u64) -> Result<(), String> {
    crate::ipc::while_restoring(async {
        if try_unelevated(EngineCmd::RestoreBackup(id)).await? {
            return Ok(());
        }
        crate::elevate::run_engine(vec!["--restore-backup".into(), id.to_string()]).await.map_err(|error| {
            if error == crate::elevate::DECLINED {
                return format!("{error}, so nothing was changed");
            }
            // the elevated run hands back only an exit code, also when it
            // stopped waiting for an engine that is still at it
            "Iris could not confirm the restore. If the engine refused it, nothing was changed and the Alerts tab says \
             why. If not, choose the file again to see what is still different."
                .into()
        })
    })
    .await
}
