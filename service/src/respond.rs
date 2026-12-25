//! the user's standing answers to suspicious and threat-feed alerts: a check
//! the user called fine for an app stays quiet about that app, and the
//! known-bad-port check and the threat feeds can isolate the app they flag
//! for an hour, when the user switched that on

use crate::rules::RuleStore;
use iris_core::rule::ISOLATION_NOTE;
use iris_core::{AlertKind, AppId, Direction, Flagged, Rule, RuleAction, RuleLifetime};
use std::sync::Mutex;

/// how long an automatic isolation lasts
pub const ISOLATE_MS: u64 = 3_600_000;

/// answer each fresh alert in `alerts`, dropping the ones the user called fine
pub fn respond_all(rules: &Mutex<RuleStore>, alerts: Vec<AlertKind>, now_ms: u64) -> Vec<AlertKind> {
    if alerts.is_empty() {
        return alerts;
    }
    let mut rules = rules.lock().unwrap_or_else(|error| error.into_inner());
    alerts.into_iter().filter_map(|kind| respond(&mut rules, kind, now_ms)).collect()
}

/// none when the user said the alert's check is fine for its app; otherwise
/// the alert, after isolating the app when the user asked for that
pub fn respond(rules: &mut RuleStore, kind: AlertKind, now_ms: u64) -> Option<AlertKind> {
    let AlertKind::Watch { reason, app: Some(app), message, detail: Some(mut detail) } = kind else {
        return Some(kind);
    };
    let heuristics = rules.heuristics();
    if heuristics.is_fine(&app, reason) {
        return None;
    }
    if heuristics.isolates(reason) {
        isolate_or_say_why(rules, &app, &mut detail, now_ms);
    }
    Some(AlertKind::Watch { reason, app: Some(app), message, detail: Some(detail) })
}

fn isolate_or_say_why(rules: &mut RuleStore, app: &AppId, detail: &mut Flagged, now_ms: u64) {
    if let Some(why) = off_limits(app) {
        detail.not_isolated = Some(why.to_string());
        return;
    }
    if already_blocked(rules, app) {
        detail.not_isolated = Some("it is already blocked".to_string());
        return;
    }
    match isolate(rules, app, now_ms) {
        Ok(until) => detail.isolated_until = Some(until),
        Err(error) => {
            tracing::warn!(app = %app.0, "could not isolate a flagged app: {error}");
            detail.not_isolated = Some(format!("the firewall refused the rule: {error}"));
        }
    }
}

/// a block in force for all of the app's traffic. a timed block would take
/// its slot and lapse with it, lifting the user's own block
fn already_blocked(rules: &RuleStore, app: &AppId) -> bool {
    rules.list().iter().any(|stored| {
        stored.enabled && stored.rule.app == *app && stored.rule.action == RuleAction::Block && stored.rule.scope.is_whole_app() && stored.rule.profile.is_none()
    })
}

/// block all of the app's traffic both ways for an hour, as two timed rules
/// that show in Protect. returns when they lapse
pub fn isolate(rules: &mut RuleStore, app: &AppId, now_ms: u64) -> anyhow::Result<u64> {
    let until = now_ms.saturating_add(ISOLATE_MS);
    for direction in [Direction::Outbound, Direction::Inbound] {
        let rule = Rule {
            label: Some(ISOLATION_NOTE.into()),
            lifetime: RuleLifetime::Until { at_ms: until },
            ..Rule::new(app.clone(), direction, RuleAction::Block)
        };
        rules.add(rule)?;
    }
    Ok(until)
}

/// [`never_isolate`] for this PC
pub fn off_limits(app: &AppId) -> Option<&'static str> {
    never_isolate(app, &engine_dir(), &system_root())
}

fn engine_dir() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// why iris never isolates `app` on its own, or none when it may. cutting
/// off Windows, its service host, or iris itself could take down the
/// network or the firewall, so those only ever alert
pub fn never_isolate(app: &AppId, engine_dir: &str, system_root: &str) -> Option<&'static str> {
    let norm = |path: &str| path.trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase();
    let path = norm(app.as_str());
    let (dir, _) = path.rsplit_once('\\').unwrap_or(("", &path));
    let system32 = format!("{}\\system32", norm(system_root));
    if dir.is_empty() || path == format!("{system32}\\ntoskrnl.exe") {
        return Some("it is Windows itself (System)");
    }
    if path == format!("{system32}\\svchost.exe") {
        return Some("it hosts core Windows services, and cutting it off can take the whole network down");
    }
    if !engine_dir.is_empty() && dir == norm(engine_dir) {
        return Some("it is part of Iris");
    }
    None
}

#[cfg(all(test, has_platform))]
mod tests {
    use super::*;
    use iris_core::{Fine, Heuristics, WatchReason};

    const ENGINE: &str = r"C:\Program Files\Iris";
    const ROOT: &str = r"C:\Windows";

    #[test]
    fn windows_its_service_host_and_iris_are_never_isolated() {
        let never = |path: &str| never_isolate(&AppId::from_path(path), ENGINE, ROOT);
        assert!(never("System").is_some());
        assert!(never(r"C:\Windows\System32\ntoskrnl.exe").is_some());
        assert!(never(r"C:\WINDOWS\system32\svchost.exe").unwrap().contains("core Windows services"));
        assert_eq!(never(r"C:\Program Files\Iris\iris.exe"), Some("it is part of Iris"));
        assert_eq!(never(r"C:\Program Files\Iris\iris-engine.exe"), Some("it is part of Iris"));
        assert_eq!(never(r"C:\Program Files\Iris\plugins\x\bad.exe"), None, "only Iris's own folder");
        assert_eq!(never(r"C:\Windows\System32\curl.exe"), None);
        assert_eq!(never(r"C:\Users\me\Downloads\bot.exe"), None);
    }

    fn store(name: &str, heuristics: Heuristics) -> RuleStore {
        use crate::rules::tests::{open, scratch};
        let mut store = open(&scratch(name));
        store.set_heuristics(heuristics).unwrap();
        store
    }

    fn flagged(reason: WatchReason, path: &str) -> AlertKind {
        AlertKind::Watch {
            reason,
            app: Some(AppId::from_path(path)),
            message: "m".into(),
            detail: Some(Flagged::default()),
        }
    }

    fn detail(kind: &AlertKind) -> &Flagged {
        match kind {
            AlertKind::Watch { detail: Some(detail), .. } => detail,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn this_is_fine_quiets_only_that_app_and_check() {
        let bot = AppId::from_path(r"C:\Apps\sync.exe");
        let mut rules = store("respond-fine", Heuristics { fine: vec![Fine { app: bot.clone(), check: WatchReason::Beaconing }], ..Heuristics::default() });
        assert!(respond(&mut rules, flagged(WatchReason::Beaconing, r"C:\Apps\sync.exe"), 0).is_none());
        assert!(respond(&mut rules, flagged(WatchReason::DnsFlood, r"C:\Apps\sync.exe"), 0).is_some(), "another check still flags it");
        assert!(respond(&mut rules, flagged(WatchReason::Beaconing, r"C:\Apps\other.exe"), 0).is_some(), "another app still alerts");
        assert!(rules.list().is_empty(), "nothing isolates with auto-isolation off");
    }

    #[test]
    fn auto_isolation_adds_two_timed_blocks_only_for_the_allowed_checks() {
        let on = Heuristics { isolate_bad_port: true, isolate_threat_feed: true, ..Heuristics::default() };
        let mut rules = store("respond-isolate", on);
        for guess in [WatchReason::Beaconing, WatchReason::DnsLongName, WatchReason::DnsRandomName, WatchReason::DnsFlood] {
            let kind = respond(&mut rules, flagged(guess, r"C:\Apps\guess.exe"), 1_000).unwrap();
            assert_eq!(detail(&kind).isolated_until, None, "{guess:?} is a guess and only alerts");
        }
        assert!(rules.list().is_empty());

        let kind = respond(&mut rules, flagged(WatchReason::SuspiciousPort, r"C:\Apps\bot.exe"), 1_000).unwrap();
        assert_eq!(detail(&kind).isolated_until, Some(1_000 + ISOLATE_MS));
        let made = rules.list();
        assert_eq!(made.len(), 2);
        for stored in &made {
            assert_eq!(stored.rule.action, RuleAction::Block);
            assert!(stored.rule.scope.is_whole_app());
            assert_eq!(stored.rule.lifetime, RuleLifetime::Until { at_ms: 1_000 + ISOLATE_MS });
        }
        assert_ne!(made[0].rule.direction, made[1].rule.direction, "both directions");

        let kind = respond(&mut rules, flagged(WatchReason::ThreatFeedDomain, r"C:\Apps\feed.exe"), 2_000).unwrap();
        assert_eq!(detail(&kind).isolated_until, Some(2_000 + ISOLATE_MS));
    }

    #[test]
    fn an_isolation_has_its_own_note_and_hands_it_to_no_rule_of_the_users() {
        let mut rules = store("respond-note", Heuristics::default());
        let app = AppId::from_path(r"C:\Apps\sync.exe");
        let trusted = Some("needed for backups".to_string());
        rules.add(Rule { label: trusted, ..Rule::new(app.clone(), Direction::Outbound, RuleAction::Allow) }).unwrap();
        isolate(&mut rules, &app, 0).unwrap();
        let made = rules.list();
        assert!(made.iter().all(|stored| stored.rule.label.as_deref() == Some("Isolated by Iris")), "{made:?}");
        let block = rules.add(Rule::block_outbound(app)).unwrap();
        assert_eq!(block.rule.label, None);
        assert!(made.iter().all(|stored| stored.id != block.id));
    }

    #[test]
    fn auto_isolation_alerts_only_for_excluded_or_already_blocked_apps_and_says_why() {
        let mut rules = store("respond-exclude", Heuristics { isolate_bad_port: true, ..Heuristics::default() });
        let kind = respond(&mut rules, flagged(WatchReason::SuspiciousPort, r"C:\Windows\System32\svchost.exe"), 0).unwrap();
        assert!(detail(&kind).not_isolated.as_deref().unwrap().contains("core Windows services"));
        assert!(rules.list().is_empty());

        rules.add(Rule::block_outbound(AppId::from_path(r"C:\Apps\held.exe"))).unwrap();
        let kind = respond(&mut rules, flagged(WatchReason::SuspiciousPort, r"C:\Apps\held.exe"), 0).unwrap();
        assert_eq!(detail(&kind).not_isolated.as_deref(), Some("it is already blocked"));
        assert!(rules.list().iter().all(|stored| stored.rule.lifetime.is_permanent()), "the user's block is kept");
    }

    #[test]
    fn other_alerts_pass_through_untouched() {
        let mut rules = store("respond-other", Heuristics { isolate_bad_port: true, ..Heuristics::default() });
        let quota = AlertKind::Watch { reason: WatchReason::Quota, app: Some(AppId::from_path("C:/a.exe")), message: "m".into(), detail: None };
        assert_eq!(respond(&mut rules, quota.clone(), 0), Some(quota));
    }
}
