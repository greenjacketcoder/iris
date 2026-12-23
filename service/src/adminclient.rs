//! the elevated one-shot that performs rule mutations over the admin pipe, then
//! exits with 0 on success or non-zero on failure. the UI launches it with a
//! UAC prompt; the admin pipe's DACL means only an elevated process can reach
//! the engine here, so changing a firewall rule requires elevation.

use anyhow::{bail, Context};
use iris_core::{AppId, BackupRule, Direction, FirewallMode, Rule, RuleAction, BACKUP_MAX_BYTES};
use iris_ipc::message::{ClientMessage, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport;
use std::path::Path;

/// what one elevated run performs: a single mutation, or a whole backup file
enum Op {
    Single(ClientMessage),
    Import(Vec<BackupRule>),
}

/// `args` begins with the rule flag (e.g. `--rule-add`) and its operands.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    let op = build_op(args)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(exec(op))
}

/// every flag `build_op` understands, so `main` routes all of them here
pub const FLAGS: &[&str] = &[
    "--rule-add",
    "--rule-add-json",
    "--cap",
    "--quota",
    "--profiles-json",
    "--firewall-mode",
    "--rule-remove",
    "--rule-enable",
    "--rule-note",
    "--rule-import",
    "--grant-rules",
    "--proposal-accept",
    "--plugin-grant",
    "--plugin-enable",
    "--feed-import",
    "--feed-enable",
    "--feed-refresh",
    "--feed-exception",
    "--feed-custom",
    "--heuristics-json",
    "--retention",
    "--clear-connection-log",
    "--address-block",
];

fn build_op(args: &[String]) -> anyhow::Result<Op> {
    match args.first().map(String::as_str) {
        Some("--rule-add") => {
            let path = args.get(1).context("rule-add: missing app path")?;
            let direction = parse_direction(args.get(2).map(String::as_str))?;
            let action = parse_action(args.get(3).map(String::as_str))?;
            Ok(Op::Single(ClientMessage::AddRule {
                req: 1,
                rule: Rule::new(AppId::from_path(path), direction, action),
            }))
        }
        // a rule limited to hosts, ports, or a protocol, or one that expires,
        // travels whole as json
        Some("--rule-add-json") => {
            let json = args.get(1).context("rule-add-json: missing rule")?;
            let rule: Rule = serde_json::from_str(json).context("rule-add-json: not a rule")?;
            if rule.app.0.trim().is_empty() {
                bail!("rule-add-json: empty application path");
            }
            Ok(Op::Single(ClientMessage::AddRule { req: 1, rule }))
        }
        Some("--cap") => {
            let path = args.get(1).context("cap: missing app path")?;
            let rate = |arg: Option<&String>| match arg.map(String::as_str) {
                Some("off") | None => Ok(None),
                Some(rate) => rate.parse().map(Some).context("cap: rate must be bytes per second"),
            };
            if args.get(2).is_none() {
                bail!("cap: missing rate");
            }
            Ok(Op::Single(ClientMessage::SetCap {
                req: 1,
                app: AppId::from_path(path),
                up_bytes_per_sec: rate(args.get(2))?,
                down_bytes_per_sec: rate(args.get(3))?,
            }))
        }
        Some("--quota") => {
            let path = args.get(1).context("quota: missing app path")?;
            let limit = match args.get(2).map(String::as_str) {
                Some("off") => None,
                Some(json) => Some(serde_json::from_str(json).context("quota: not a quota limit")?),
                None => bail!("quota: missing limit"),
            };
            Ok(Op::Single(ClientMessage::SetQuota { req: 1, app: Some(AppId::from_path(path)), limit }))
        }
        Some("--profiles-json") => {
            #[derive(serde::Deserialize)]
            struct Profiles {
                profiles: Vec<iris_core::Profile>,
                manual: Option<String>,
            }
            let json = args.get(1).context("profiles-json: missing profiles")?;
            let Profiles { profiles, manual } =
                serde_json::from_str(json).context("profiles-json: not a profile list")?;
            Ok(Op::Single(ClientMessage::SetProfiles { req: 1, profiles, manual }))
        }
        Some("--firewall-mode") => {
            let mode = args
                .get(1)
                .and_then(|mode| FirewallMode::parse(mode))
                .context("firewall mode must be ask, notify, or lockdown")?;
            Ok(Op::Single(ClientMessage::SetFirewallMode { req: 1, mode }))
        }
        Some("--rule-remove") => {
            let id = parse_id(args.get(1))?;
            Ok(Op::Single(ClientMessage::RemoveRule { req: 1, id }))
        }
        Some("--rule-enable") => {
            let id = parse_id(args.get(1))?;
            let enabled = matches!(args.get(2).map(String::as_str), Some("true") | Some("1"));
            Ok(Op::Single(ClientMessage::SetRuleEnabled {
                req: 1,
                id,
                enabled,
            }))
        }
        Some("--rule-note") => {
            let id = parse_id(args.get(1))?;
            Ok(Op::Single(ClientMessage::SetRuleNote { req: 1, id, note: args.get(2).cloned() }))
        }
        Some("--rule-import") => {
            let path = args.get(1).context("rule-import: missing file path")?;
            Ok(Op::Import(read_backup(Path::new(path))?))
        }
        // the one-time authorization that lets this desktop account change rules
        // afterwards without another prompt
        Some("--grant-rules") => {
            let granted = !matches!(args.get(1).map(String::as_str), Some("false") | Some("0"));
            Ok(Op::Single(ClientMessage::SetRuleGrant { req: 1, granted }))
        }
        Some("--proposal-accept") => {
            let id = parse_id(args.get(1))?;
            Ok(Op::Single(ClientMessage::ResolveProposal {
                req: 1,
                id,
                accept: true,
            }))
        }
        // consent for an installed plugin; caps and egress are comma lists, and
        // the engine clamps both to what the manifest declares
        Some("--plugin-grant") => {
            let id = args.get(1).context("plugin-grant: missing plugin id")?;
            let list = |arg: Option<&String>| -> Vec<String> {
                arg.map(|raw| raw.split(',').filter(|s| !s.is_empty()).map(String::from).collect())
                    .unwrap_or_default()
            };
            Ok(Op::Single(ClientMessage::GrantPlugin {
                req: 1,
                id: id.clone(),
                caps: list(args.get(2)),
                egress: list(args.get(3)),
            }))
        }
        Some("--plugin-enable") => {
            let id = args.get(1).context("plugin-enable: missing plugin id")?;
            let enabled = matches!(args.get(2).map(String::as_str), Some("true") | Some("1"));
            Ok(Op::Single(ClientMessage::SetPluginEnabled { req: 1, id: id.clone(), enabled }))
        }
        // the file is read here, by the elevated user, never by the engine
        Some("--feed-import") => {
            let id = args.get(1).context("feed-import: missing feed id")?;
            let path = Path::new(args.get(2).context("feed-import: missing file path")?);
            let text = read_feed(path)?;
            Ok(Op::Single(ClientMessage::ImportFeed { req: 1, id: id.clone(), text }))
        }
        Some("--feed-enable") => {
            let id = args.get(1).context("feed-enable: missing feed id")?;
            let enabled = matches!(args.get(2).map(String::as_str), Some("true") | Some("1"));
            Ok(Op::Single(ClientMessage::SetFeedEnabled { req: 1, id: id.clone(), enabled }))
        }
        Some("--feed-refresh") => {
            let enabled = matches!(args.get(1).map(String::as_str), Some("true") | Some("1"));
            Ok(Op::Single(ClientMessage::SetFeedRefresh { req: 1, enabled }))
        }
        Some("--feed-exception") => {
            let entry = args.get(2).context("feed-exception: missing address")?.clone();
            match args.get(1).map(String::as_str) {
                Some("add") => Ok(Op::Single(ClientMessage::AddFeedException { req: 1, entry })),
                Some("remove") => Ok(Op::Single(ClientMessage::RemoveFeedException { req: 1, entry })),
                _ => bail!("feed-exception: expected add or remove"),
            }
        }
        Some("--address-block") => {
            let entry = args.get(2).context("address-block: missing address")?.clone();
            let blocked = match args.get(1).map(String::as_str) {
                Some("add") => true,
                Some("remove") => false,
                _ => bail!("address-block: expected add or remove"),
            };
            Ok(Op::Single(ClientMessage::SetAddressBlock { req: 1, entry, blocked }))
        }
        Some("--feed-custom") => match (args.get(1).map(String::as_str), args.get(2)) {
            (Some("add"), Some(kind)) => {
                let kind = serde_json::from_value(serde_json::Value::String(kind.clone())).context("feed-custom: kind must be ip or domain")?;
                let url = args.get(3).context("feed-custom: missing list address")?.clone();
                Ok(Op::Single(ClientMessage::AddCustomFeed { req: 1, url, kind }))
            }
            (Some("remove"), Some(id)) => Ok(Op::Single(ClientMessage::RemoveCustomFeed { req: 1, id: id.clone() })),
            _ => bail!("feed-custom: expected add <kind> <url> or remove <id>"),
        },
        Some("--heuristics-json") => {
            let json = args.get(1).context("heuristics-json: missing switches")?;
            let heuristics = serde_json::from_str(json).context("heuristics-json: not a set of switches")?;
            Ok(Op::Single(ClientMessage::SetHeuristics { req: 1, heuristics }))
        }
        Some("--retention") => {
            let number = |at: usize| args.get(at).and_then(|n| n.parse().ok()).context("retention: expected days and a size in MB");
            let log_connections = args.get(3).and_then(|on| on.parse().ok()).context("retention: expected true or false for the connection log")?;
            let retention = iris_core::Retention { days: number(1)?, max_db_mb: number(2)?, log_connections };
            Ok(Op::Single(ClientMessage::SetRetention { req: 1, retention }))
        }
        Some("--clear-connection-log") => Ok(Op::Single(ClientMessage::ClearConnectionLog { req: 1 })),
        _ => bail!("unknown rule command"),
    }
}

fn read_backup(path: &Path) -> anyhow::Result<Vec<BackupRule>> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if meta.len() > BACKUP_MAX_BYTES {
        bail!("{} is too large to be a rules backup", path.display());
    }
    let json =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    iris_core::parse_backup(&json).map_err(anyhow::Error::msg)
}

/// a downloaded feed file, refused before it crosses the pipe if oversized
fn read_feed(path: &Path) -> anyhow::Result<String> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if meta.len() > iris_core::feed::FEED_MAX_BYTES as u64 {
        bail!("{} is too large to be a threat feed", path.display());
    }
    std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

fn parse_id(s: Option<&String>) -> anyhow::Result<i64> {
    s.and_then(|s| s.parse().ok())
        .context("expected a numeric rule id")
}

fn parse_direction(s: Option<&str>) -> anyhow::Result<Direction> {
    match s {
        Some("inbound") => Ok(Direction::Inbound),
        Some("outbound") => Ok(Direction::Outbound),
        _ => bail!("direction must be inbound or outbound"),
    }
}

fn parse_action(s: Option<&str>) -> anyhow::Result<RuleAction> {
    match s {
        Some("allow") => Ok(RuleAction::Allow),
        Some("block") => Ok(RuleAction::Block),
        _ => bail!("action must be allow or block"),
    }
}

async fn exec(op: Op) -> anyhow::Result<()> {
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        transport::connect_admin(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("the engine did not answer the admin channel in time"))?
    .context("could not open the admin channel (is the engine running?)")?;
    let (mut recv, mut send) = transport::split(stream);

    transport::write_frame(
        &mut send,
        &ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await?;
    match transport::read_frame::<_, ServerMessage>(&mut recv).await? {
        Some(ServerMessage::Welcome { protocol, .. }) if protocol == PROTOCOL_VERSION => {}
        _ => bail!("engine protocol mismatch"),
    }

    match op {
        Op::Single(command) => match request(&mut recv, &mut send, command).await? {
            Reply::Error(e) => bail!("{e}"),
            _ => Ok(()),
        },
        Op::Import(entries) => {
            // the store replaces an existing rule for the same app + direction,
            // so re-importing a backup converges instead of piling up duplicates
            for entry in entries {
                let rule = entry.to_rule();
                let added = request(
                    &mut recv,
                    &mut send,
                    ClientMessage::AddRule { req: 1, rule },
                )
                .await?;
                let stored = match added {
                    Reply::RuleAdded(stored) => stored,
                    Reply::Error(e) => bail!("{}: {e}", entry.app),
                    _ => bail!("{}: unexpected engine reply", entry.app),
                };
                if !entry.enabled {
                    let paused = ClientMessage::SetRuleEnabled {
                        req: 1,
                        id: stored.id,
                        enabled: false,
                    };
                    if let Reply::Error(e) = request(&mut recv, &mut send, paused).await? {
                        bail!("{}: {e}", entry.app);
                    }
                }
            }
            Ok(())
        }
    }
}

async fn request(
    recv: &mut transport::RecvHalf,
    send: &mut transport::SendHalf,
    command: ClientMessage,
) -> anyhow::Result<Reply> {
    let work = async {
        transport::write_frame(send, &command).await?;
        loop {
            match transport::read_frame::<_, ServerMessage>(recv).await? {
                Some(ServerMessage::Reply { result, .. }) => return Ok(result),
                Some(_) => continue,
                None => bail!("the engine closed the connection"),
            }
        }
    };
    // the elevated run outlives a UAC prompt the user is watching, but it must
    // never hang forever on an engine that stopped answering
    match tokio::time::timeout(std::time::Duration::from_secs(30), work).await {
        Ok(result) => result,
        Err(_) => bail!("the engine did not answer in time"),
    }
}

#[cfg(test)]
mod tests {
    use super::{build_op, FLAGS};

    #[test]
    fn every_routed_flag_is_one_build_op_knows() {
        for flag in FLAGS {
            if let Err(error) = build_op(&[flag.to_string()]) {
                assert_ne!(error.to_string(), "unknown rule command", "{flag}");
            }
        }
    }

    #[test]
    fn an_unlisted_flag_is_refused() {
        assert!(!FLAGS.contains(&"--console"));
        let error = build_op(&["--nope".to_string()]).err().unwrap();
        assert_eq!(error.to_string(), "unknown rule command");
    }

    #[test]
    fn a_json_quota_reaches_the_parser() {
        let args = ["--quota", "C:\\a b\\app.exe", r#"{"period":"day","bytes":1,"reset_day":1}"#]
            .map(String::from);
        assert!(build_op(&args).is_ok());
        let slow = r#"{"period":"day","bytes":1,"reset_day":1,"action":{"throttle":{"bytes_per_sec":2048}}}"#;
        match build_op(&["--quota", "C:\\app.exe", slow].map(String::from)) {
            Ok(super::Op::Single(iris_ipc::message::ClientMessage::SetQuota { limit: Some(limit), .. })) => {
                assert_eq!(limit.action, iris_core::QuotaAction::Throttle { bytes_per_sec: 2048 });
            }
            _ => panic!("expected a throttle quota"),
        }
    }

    #[test]
    fn a_plugin_grant_splits_its_lists() {
        let args = ["--plugin-grant", "geo", "enrich:endpoint,ui:panel", ""].map(String::from);
        match build_op(&args) {
            Ok(super::Op::Single(iris_ipc::message::ClientMessage::GrantPlugin { id, caps, egress, .. })) => {
                assert_eq!(id, "geo");
                assert_eq!(caps, ["enrich:endpoint", "ui:panel"]);
                assert!(egress.is_empty());
            }
            _ => panic!("expected a plugin grant"),
        }
    }

    #[test]
    fn an_address_block_travels_with_its_verb() {
        let args = ["--address-block", "add", "198.51.100.7"].map(String::from);
        assert!(matches!(
            build_op(&args),
            Ok(super::Op::Single(iris_ipc::message::ClientMessage::SetAddressBlock { blocked: true, ref entry, .. })) if entry == "198.51.100.7"
        ));
        assert!(build_op(&["--address-block", "drop", "198.51.100.7"].map(String::from)).is_err());
        assert!(build_op(&["--address-block", "add"].map(String::from)).is_err());
    }

    #[test]
    fn heuristics_travel_as_json() {
        let args = ["--heuristics-json", r#"{"beaconing":false}"#].map(String::from);
        match build_op(&args) {
            Ok(super::Op::Single(iris_ipc::message::ClientMessage::SetHeuristics { heuristics, .. })) => {
                assert!(!heuristics.beaconing && heuristics.bad_port);
            }
            _ => panic!("expected heuristics"),
        }
        assert!(build_op(&["--heuristics-json", "off"].map(String::from)).is_err());
    }

    #[test]
    fn a_custom_feed_flag_carries_its_kind_and_url_or_id() {
        use iris_ipc::message::ClientMessage;
        let add = ["--feed-custom", "add", "domain", "https://lists.example.com/x.txt"].map(String::from);
        match build_op(&add) {
            Ok(super::Op::Single(ClientMessage::AddCustomFeed { url, kind, .. })) => {
                assert_eq!((url.as_str(), kind), ("https://lists.example.com/x.txt", iris_core::FeedKind::Domain));
            }
            _ => panic!("expected a custom feed"),
        }
        assert!(matches!(
            build_op(&["--feed-custom", "remove", "custom-1"].map(String::from)),
            Ok(super::Op::Single(ClientMessage::RemoveCustomFeed { .. }))
        ));
        assert!(build_op(&["--feed-custom", "add", "files", "https://a.example.com/x"].map(String::from)).is_err());
        assert!(build_op(&["--feed-custom", "add", "ip"].map(String::from)).is_err());
        assert!(build_op(&["--feed-custom".to_string()]).is_err());
        assert!(super::FLAGS.contains(&"--feed-custom"));
    }

    #[test]
    fn a_rule_note_flag_carries_the_text_or_clears_it() {
        use iris_ipc::message::ClientMessage;
        let note_of = |args: &[&str]| match build_op(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>()) {
            Ok(super::Op::Single(ClientMessage::SetRuleNote { id: 7, note, .. })) => note,
            _ => panic!("expected a rule note"),
        };
        assert_eq!(note_of(&["--rule-note", "7", "--uninstall it later"]).as_deref(), Some("--uninstall it later"));
        assert_eq!(note_of(&["--rule-note", "7"]), None);
        // the store reads an empty note as none
        assert_eq!(note_of(&["--rule-note", "7", ""]).as_deref(), Some(""));
        assert!(build_op(&["--rule-note".to_string()]).is_err());
        assert!(FLAGS.contains(&"--rule-note"));
    }

    #[test]
    fn a_plugin_flag_needs_an_id() {
        assert!(build_op(&["--plugin-grant".to_string()]).is_err());
        assert!(build_op(&["--plugin-enable".to_string()]).is_err());
    }

    #[test]
    fn retention_takes_days_a_size_and_the_connection_log_switch() {
        use iris_ipc::message::ClientMessage;
        let args = ["--retention", "30", "200", "false"].map(String::from);
        assert!(matches!(
            build_op(&args),
            Ok(super::Op::Single(ClientMessage::SetRetention { retention: iris_core::Retention { days: 30, max_db_mb: 200, log_connections: false }, .. }))
        ));
        for bad in [&["--retention", "30"][..], &["--retention", "30", "200"], &["--retention", "-1", "200", "true"]] {
            assert!(build_op(&bad.iter().map(|arg| arg.to_string()).collect::<Vec<_>>()).is_err());
        }
        assert!(super::FLAGS.contains(&"--retention"));
    }

    #[test]
    fn clearing_the_connection_log_reaches_the_engine() {
        use iris_ipc::message::ClientMessage;
        let clear = ["--clear-connection-log".to_string()];
        assert!(matches!(build_op(&clear), Ok(super::Op::Single(ClientMessage::ClearConnectionLog { .. }))));
        assert!(super::FLAGS.contains(&"--clear-connection-log"));
    }
}
