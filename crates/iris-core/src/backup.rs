//! the settings backup: one json file holding the rules and the other choices
//! the engine keeps. [`restored`] works out the settings a file leads to and
//! [`changes`] lists how they differ from the current ones, so the preview and
//! the restore can never disagree.

use crate::feed::feed_source;
use crate::rule::QUOTA_NOTE;
use crate::util::amount;
use crate::{
    parse_backup, AppGroup, AppId, BackupRule, Direction, FeedKind, FirewallMode, Heuristics, Profile, QuotaAction, QuotaLimit,
    QuotaPeriod, RateCap, RuleAction, RuleLifetime, RuleScope, WatchReason,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// the format number a backup file carries. a file with a higher one is refused
pub const SETTINGS_FORMAT: u32 = 1;

/// every choice the engine keeps, as a backup file stores it. a section
/// missing from a file is an error, never read as "none of these"
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsBackup {
    /// the format number, which also marks the file as one of ours
    pub iris_settings: u32,
    pub mode: FirewallMode,
    pub profiles: Vec<Profile>,
    /// the profile kept active on every network
    #[serde(default)]
    pub pinned_profile: Option<String>,
    pub rules: Vec<BackupRule>,
    pub groups: Vec<AppGroup>,
    pub speed_limits: Vec<RateCap>,
    pub quotas: Vec<BackupQuota>,
    pub feeds: FeedChoices,
    pub suspicious: Heuristics,
}

/// a quota without its count: the data already used stays with the PC
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupQuota {
    /// none for the whole PC's data plan
    pub app: Option<AppId>,
    pub limit: QuotaLimit,
}

/// the threat-feed switches, without the downloaded lists
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedChoices {
    pub daily_download: bool,
    /// the built-in lists by id, and whether each is on
    pub lists: BTreeMap<String, bool>,
    /// the lists added by URL
    pub added: Vec<AddedFeed>,
    pub exceptions: Vec<String>,
    /// addresses and networks blocked for every app
    pub blocked: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedFeed {
    pub url: String,
    pub kind: FeedKind,
    pub enabled: bool,
}

/// what a backup file holds: the older kind lists only rules
#[derive(Debug, Clone, PartialEq)]
pub enum BackupFile {
    Rules(Vec<BackupRule>),
    Settings(Box<SettingsBackup>),
}

/// one line of a restore preview. no `before` means added, no `after` removed
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupChange {
    pub what: String,
    /// the app's full path, when the line is about an app
    pub path: Option<String>,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSection {
    pub title: String,
    pub changes: Vec<BackupChange>,
}

/// what restoring a file would change
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPreview {
    /// names the previewed file, so only what was shown can be restored
    pub id: u64,
    /// empty when the file matches the current settings
    pub sections: Vec<BackupSection>,
    /// sentences to read before restoring
    pub notes: Vec<String>,
}

/// read a backup file of either kind
pub fn parse_backup_file(json: &str) -> Result<BackupFile, String> {
    #[derive(Deserialize)]
    struct Format {
        iris_settings: u32,
    }
    // Notepad may put a byte order mark in front
    let json = json.trim_start_matches('\u{feff}');
    if json.trim_start().starts_with('[') {
        return parse_backup(json).map(|rules| BackupFile::Rules(normalized(rules)));
    }
    let format: Format = serde_json::from_str(json).map_err(|_| "that file is not an Iris backup".to_string())?;
    if format.iris_settings > SETTINGS_FORMAT {
        return Err("a newer version of Iris made this backup. Update Iris, then restore it".into());
    }
    let settings: SettingsBackup = serde_json::from_str(json).map_err(|error| format!("the backup is damaged: {error}"))?;
    if settings.rules.iter().any(|rule| rule.app.trim().is_empty()) {
        return Err("the backup is damaged: a rule has an empty application path".into());
    }
    let app = |app: &AppId| AppId::from_path(app.as_str());
    Ok(BackupFile::Settings(Box::new(SettingsBackup {
        rules: normalized(settings.rules),
        speed_limits: settings
            .speed_limits
            .into_iter()
            .filter(|cap| cap.up_bytes_per_sec.is_some() || cap.down_bytes_per_sec.is_some())
            .map(|cap| RateCap { app: app(&cap.app), ..cap })
            .collect(),
        quotas: settings
            .quotas
            .into_iter()
            .map(|quota| BackupQuota { app: quota.app.as_ref().map(app), ..quota })
            .collect(),
        ..settings
    })))
}

/// a hand-edited file may spell an app's path or a note differently
fn normalized(rules: Vec<BackupRule>) -> Vec<BackupRule> {
    rules
        .into_iter()
        .map(|rule| BackupRule {
            app: AppId::from_path(&rule.app).0,
            label: rule.label.as_deref().and_then(crate::clean_note),
            ..rule
        })
        .collect()
}

/// what two rules that replace each other share; see `Rule::same_slot`
type Slot = (String, Direction, RuleScope, Option<String>);

fn slot(rule: &BackupRule) -> Slot {
    (rule.app.clone(), rule.direction, rule.scope, rule.profile.clone())
}

/// the settings `file` leads to from `current`, with what the user should know
/// about it.
///
/// a settings file replaces everything but the rules with an end, which keep
/// running unless the file has a rule in the same slot, or changes the quota
/// that put them there. a rules file adds its rules and removes none
pub fn restored(current: &SettingsBackup, file: &BackupFile, now_ms: u64) -> (SettingsBackup, Vec<String>) {
    let (rules, whole) = match file {
        BackupFile::Rules(rules) => (rules, None),
        BackupFile::Settings(settings) => (&settings.rules, Some(settings)),
    };
    let live: Vec<&BackupRule> = rules.iter().filter(|rule| !rule.lifetime.expired(now_ms)).collect();
    let ended = rules.len() - live.len();
    let taken: HashSet<Slot> = live.iter().map(|rule| slot(rule)).collect();
    let quota_goes = |rule: &BackupRule, next: &SettingsBackup| {
        let rule = rule.to_rule();
        rule.made_by_iris()
            && rule.label.as_deref() == Some(QUOTA_NOTE)
            && !current.quotas.iter().any(|quota| quota.app.as_ref() == Some(&rule.app) && next.quotas.contains(quota))
    };
    let stays = |rule: &BackupRule, next: &SettingsBackup| {
        !rule.lifetime.is_permanent() && !taken.contains(&slot(rule)) && !quota_goes(rule, next)
    };
    let mut merged: Vec<BackupRule> = current
        .rules
        .iter()
        .filter(|rule| whole.is_none_or(|next| stays(rule, next)))
        .cloned()
        .collect();
    let staying = if whole.is_some() { merged.len() } else { 0 };
    let mut at: HashMap<Slot, usize> = merged.iter().enumerate().map(|(index, rule)| (slot(rule), index)).collect();
    for rule in live {
        let index = *at.entry(slot(rule)).or_insert(merged.len());
        let Some(old) = merged.get(index) else {
            merged.push(rule.clone());
            continue;
        };
        // a rules file without a note does not wipe the one written since
        let kept = old.label.clone().filter(|_| whole.is_none() && !old.to_rule().made_by_iris());
        merged[index] = BackupRule { label: rule.label.clone().or(kept), ..rule.clone() };
    }

    let mut notes = Vec::new();
    match ended {
        0 => {}
        1 => notes.push("1 timed rule in the file already ended, so it is left out.".into()),
        _ => notes.push(format!("{ended} timed rules in the file already ended, so they are left out.")),
    }
    match staying {
        0 => {}
        1 => notes.push("1 temporary rule running now stays until it ends.".into()),
        _ => notes.push(format!("{staying} temporary rules running now stay until they end.")),
    }
    let Some(settings) = whole else {
        return (SettingsBackup { rules: merged, ..current.clone() }, notes);
    };
    let known = &current.feeds.lists;
    if settings.feeds.lists.keys().any(|id| !known.contains_key(id)) {
        notes.push("The file names a threat list this version of Iris does not have. It is left out.".into());
    }
    if settings.feeds.daily_download && !current.feeds.daily_download {
        notes.push("This turns on the daily download: Iris will fetch the threat lists that are on once a day.".into());
    }
    let lists = known.iter().map(|(id, on)| (id.clone(), *settings.feeds.lists.get(id).unwrap_or(on))).collect();
    let next = SettingsBackup {
        rules: merged,
        feeds: FeedChoices { lists, ..settings.feeds.clone() },
        ..settings.as_ref().clone()
    };
    (next, notes)
}

/// the settings after one choice for all of `apps`, the choice Protect's
/// internet switch makes for a single app: its outbound rule allows or blocks,
/// or with no action goes. one with a note is paused instead, to keep the note
pub fn decided(current: &SettingsBackup, apps: &[AppId], action: Option<RuleAction>, now_ms: u64) -> SettingsBackup {
    if let Some(action) = action {
        let rules = apps.iter().map(|app| BackupRule {
            app: app.0.clone(),
            direction: Direction::Outbound,
            action,
            enabled: true,
            scope: RuleScope::default(),
            label: None,
            lifetime: RuleLifetime::Permanent,
            profile: None,
        });
        return restored(current, &BackupFile::Rules(rules.collect()), now_ms).0;
    }
    let apps: HashSet<&str> = apps.iter().map(AppId::as_str).collect();
    let goes = |rule: &BackupRule| {
        apps.contains(rule.app.as_str())
            && rule.direction == Direction::Outbound
            && rule.scope.is_whole_app()
            && rule.lifetime.is_permanent()
            && rule.profile.is_none()
    };
    let rules = current.rules.iter().filter(|rule| !goes(rule) || rule.label.is_some());
    let rules = rules.map(|rule| BackupRule { enabled: rule.enabled && !goes(rule), ..rule.clone() }).collect();
    SettingsBackup { rules, ..current.clone() }
}

/// one setting under comparison: its name, the app's path if it is about one,
/// and its value
type Item<T> = (String, Option<String>, T);

/// the lines that differ between two lists of settings, or none
fn compare<T: PartialEq>(title: &str, before: Vec<Item<T>>, after: Vec<Item<T>>, text: impl Fn(&T) -> String) -> Option<BackupSection> {
    let keyed = |items: Vec<Item<T>>| -> BTreeMap<(String, Option<String>), T> {
        items.into_iter().map(|(what, path, value)| ((what, path), value)).collect()
    };
    let (before, mut after) = (keyed(before), keyed(after));
    let mut changes = Vec::new();
    for (key, old) in before {
        let new = after.remove(&key);
        if new.as_ref() == Some(&old) {
            continue;
        }
        let was = text(&old);
        // two values can differ in a detail their text leaves out
        let now = new.as_ref().map(&text).map(|now| if now == was { format!("{now}, with different details") } else { now });
        changes.push(BackupChange { what: key.0, path: key.1, before: Some(was), after: now });
    }
    changes.extend(after.into_iter().map(|((what, path), new)| BackupChange { what, path, before: None, after: Some(text(&new)) }));
    changes.sort_by(|a, b| (&a.what, &a.path).cmp(&(&b.what, &b.path)));
    (!changes.is_empty()).then(|| BackupSection { title: title.into(), changes })
}

/// how `next` differs from `current`, section by section
pub fn changes(current: &SettingsBackup, next: &SettingsBackup, now_ms: u64) -> Vec<BackupSection> {
    let same = |text: &String| text.clone();
    let mode = |settings: &SettingsBackup| {
        let pinned = settings.pinned_profile.clone().unwrap_or_else(|| "none".into());
        vec![("Mode".into(), None, mode_name(settings.mode).to_string()), ("Pinned profile".into(), None, pinned)]
    };
    let rules = |settings: &SettingsBackup| settings.rules.iter().map(|rule| (rule_name(rule), Some(rule.app.clone()), rule.clone())).collect();
    let groups = |settings: &SettingsBackup| settings.groups.iter().map(|group| (group.name.clone(), None, group.apps.clone())).collect();
    let profiles = |settings: &SettingsBackup| settings.profiles.iter().map(|profile| (profile.name.clone(), None, profile.clone())).collect();
    let limits = |settings: &SettingsBackup| {
        settings.speed_limits.iter().map(|cap| (cap.app.file_name().to_string(), Some(cap.app.0.clone()), cap.clone())).collect()
    };
    let quotas = |settings: &SettingsBackup| {
        let name = |app: &Option<AppId>| app.as_ref().map_or("Whole PC".to_string(), |app| app.file_name().to_string());
        settings.quotas.iter().map(|quota| (name(&quota.app), quota.app.as_ref().map(|app| app.0.clone()), quota.clone())).collect()
    };
    [
        compare("Firewall mode", mode(current), mode(next), same),
        compare("Rules", rules(current), rules(next), |rule: &BackupRule| rule_state(rule, now_ms)),
        compare("App groups", groups(current), groups(next), apps_text),
        compare("Network profiles", profiles(current), profiles(next), profile_text),
        compare("Speed limits", limits(current), limits(next), limit_text),
        compare("Data plan and quotas", quotas(current), quotas(next), quota_text),
        compare("Threat feeds", feed_items(&current.feeds), feed_items(&next.feeds), same),
        compare("Threat feed exceptions", entries(&current.feeds.exceptions), entries(&next.feeds.exceptions), |()| "allowed".into()),
        compare("Blocked addresses", entries(&current.feeds.blocked), entries(&next.feeds.blocked), |()| "blocked".into()),
        compare("Suspicious behaviour", switches(&current.suspicious), switches(&next.suspicious), |on| on_off(*on)),
        compare("Marked \"This is fine\"", fine(&current.suspicious), fine(&next.suspicious), |()| "not flagged".into()),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn on_off(on: bool) -> String {
    if on { "on" } else { "off" }.to_string()
}

fn mode_name(mode: FirewallMode) -> &'static str {
    match mode {
        FirewallMode::Ask => "Ask",
        FirewallMode::Notify => "Allow and notify",
        FirewallMode::Lockdown => "Lockdown",
    }
}

/// an app and what part of its traffic a rule covers
fn rule_name(rule: &BackupRule) -> String {
    let app = AppId(rule.app.clone());
    let way = match rule.direction {
        Direction::Inbound => "incoming",
        Direction::Outbound => "outgoing",
    };
    let scope = [
        rule.scope.protocol.map(|protocol| format!("{protocol:?}").to_uppercase()),
        rule.scope.ports.map(|ports| {
            if ports.start == ports.end { format!("port {}", ports.start) } else { format!("ports {}-{}", ports.start, ports.end) }
        }),
        rule.scope.remote.map(|remote| remote.to_string()),
        rule.profile.as_ref().map(|profile| format!("in profile {profile}")),
    ];
    std::iter::once(format!("{} {way}", app.file_name())).chain(scope.into_iter().flatten()).collect::<Vec<_>>().join(", ")
}

fn rule_state(rule: &BackupRule, now_ms: u64) -> String {
    let action = match rule.action {
        RuleAction::Allow => "Allow",
        RuleAction::Block => "Block",
    };
    let end = match rule.lifetime {
        RuleLifetime::Permanent => None,
        RuleLifetime::UntilRestart => Some("until the engine restarts".to_string()),
        RuleLifetime::Until { at_ms } => Some(format!("ends in {}", span(at_ms.saturating_sub(now_ms)))),
    };
    let paused = (!rule.enabled).then(|| "switched off".to_string());
    let note = rule.label.as_ref().map(|note| format!("note: {note}"));
    std::iter::once(action.to_string()).chain([end, paused, note].into_iter().flatten()).collect::<Vec<_>>().join(", ")
}

fn span(ms: u64) -> String {
    let minutes = ms.div_ceil(60_000);
    match minutes {
        0..=119 => format!("{minutes} min"),
        120..=2_879 => format!("{} hours", minutes / 60),
        _ => format!("{} days", minutes / 1_440),
    }
}

fn apps_text(apps: &Vec<AppId>) -> String {
    match apps.as_slice() {
        [] => "no apps".into(),
        apps => apps.iter().map(AppId::file_name).collect::<Vec<_>>().join(", "),
    }
}

fn profile_text(profile: &Profile) -> String {
    let networks = match profile.networks.as_slice() {
        [] => "no networks".to_string(),
        networks => networks.iter().map(|network| network.label.as_str()).collect::<Vec<_>>().join(", "),
    };
    match profile.mode {
        Some(mode) => format!("{networks}; {}", mode_name(mode)),
        None => networks,
    }
}

/// the ui enters speeds in binary kilobytes
fn speed(bytes_per_sec: u64) -> String {
    format!("{:.0} KB/s", bytes_per_sec as f64 / 1024.0)
}

fn limit_text(cap: &RateCap) -> String {
    let ways = [cap.down_bytes_per_sec.map(|rate| format!("{} down", speed(rate))), cap.up_bytes_per_sec.map(|rate| format!("{} up", speed(rate)))];
    ways.into_iter().flatten().collect::<Vec<_>>().join(", ")
}

fn quota_text(quota: &BackupQuota) -> String {
    let period = match quota.limit.period {
        QuotaPeriod::Day => "a day".to_string(),
        QuotaPeriod::Week => "a week".to_string(),
        QuotaPeriod::Month => format!("a month from day {}", quota.limit.reset_day),
    };
    let then = match (&quota.app, quota.limit.action) {
        (None, _) => "then warn".to_string(),
        (Some(_), QuotaAction::Block) => "then block".to_string(),
        (Some(_), QuotaAction::Throttle { bytes_per_sec }) => format!("then slow to {}", speed(bytes_per_sec)),
    };
    format!("{} {period}, {then}", amount(quota.limit.bytes))
}

fn feed_items(feeds: &FeedChoices) -> Vec<Item<String>> {
    let lists = feeds.lists.iter().map(|(id, on)| (feed_source(id).map_or(id.clone(), |feed| feed.name.into()), None, on_off(*on)));
    let added = feeds.added.iter().map(|feed| {
        let kind = if feed.kind == FeedKind::Domain { "domains" } else { "addresses" };
        (feed.url.clone(), None, format!("list of {kind}, {}", on_off(feed.enabled)))
    });
    std::iter::once(("Daily download".to_string(), None, on_off(feeds.daily_download))).chain(lists).chain(added).collect()
}

fn entries(list: &[String]) -> Vec<Item<()>> {
    list.iter().map(|entry| (entry.clone(), None, ())).collect()
}

fn switches(checks: &Heuristics) -> Vec<Item<bool>> {
    [
        ("Known-bad ports", checks.bad_port),
        ("Regular check-ins", checks.beaconing),
        ("Very long DNS names", checks.dns_long_label),
        ("Random-looking names", checks.dns_random),
        ("DNS floods", checks.dns_flood),
        ("Unusual uploads", checks.upload_spike),
        ("Unusually many destinations", checks.destination_burst),
        ("Skip new-app alerts for apps that only talk to this PC", checks.quiet_localhost),
        ("Isolate an app that uses a known-bad port", checks.isolate_bad_port),
        ("Isolate an app that reaches a threat-feed entry", checks.isolate_threat_feed),
    ]
    .map(|(name, on)| (name.to_string(), None, on))
    .into()
}

fn fine(checks: &Heuristics) -> Vec<Item<()>> {
    let name = |check: WatchReason| match check {
        WatchReason::SuspiciousPort => "Known-bad ports".to_string(),
        WatchReason::Beaconing => "Regular check-ins".to_string(),
        WatchReason::DnsLongName => "Very long DNS names".to_string(),
        WatchReason::DnsRandomName => "Random-looking names".to_string(),
        WatchReason::DnsFlood => "DNS floods".to_string(),
        WatchReason::UploadSpike => "Unusual uploads".to_string(),
        WatchReason::DestinationBurst => "Unusually many destinations".to_string(),
        WatchReason::ThreatFeed => "Threat feed addresses".to_string(),
        WatchReason::ThreatFeedDomain => "Threat feed domains".to_string(),
        other => format!("{other:?}"),
    };
    checks.fine.iter().map(|fine| (format!("{}, {}", fine.app.file_name(), name(fine.check)), Some(fine.app.0.clone()), ())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Fine, NetworkIdentity, PortRange};

    const NOW: u64 = 1_000_000_000;

    fn rule(app: &str, action: RuleAction) -> BackupRule {
        BackupRule {
            app: app.into(),
            direction: Direction::Outbound,
            action,
            enabled: true,
            scope: RuleScope::default(),
            label: None,
            lifetime: RuleLifetime::Permanent,
            profile: None,
        }
    }

    fn until(rule: BackupRule, at_ms: u64) -> BackupRule {
        BackupRule { lifetime: RuleLifetime::Until { at_ms }, ..rule }
    }

    fn settings(rules: Vec<BackupRule>) -> SettingsBackup {
        SettingsBackup {
            iris_settings: SETTINGS_FORMAT,
            mode: FirewallMode::Notify,
            profiles: Vec::new(),
            pinned_profile: None,
            rules,
            groups: Vec::new(),
            speed_limits: Vec::new(),
            quotas: Vec::new(),
            feeds: FeedChoices { lists: BTreeMap::from([("urlhaus".into(), true)]), ..FeedChoices::default() },
            suspicious: Heuristics::default(),
        }
    }

    fn file(settings: SettingsBackup) -> BackupFile {
        BackupFile::Settings(Box::new(settings))
    }

    #[test]
    fn a_full_backup_survives_the_file_unchanged() {
        let app = AppId::from_path(r"C:\Apps\Game.exe");
        let full = SettingsBackup {
            mode: FirewallMode::Ask,
            profiles: vec![Profile {
                name: "Home".into(),
                networks: vec![NetworkIdentity { key: "k1".into(), label: "Home network".into() }],
                mode: Some(FirewallMode::Notify),
            }],
            pinned_profile: Some("Home".into()),
            groups: vec![AppGroup { name: "Games".into(), apps: vec![app.clone()] }],
            speed_limits: vec![RateCap { app: app.clone(), up_bytes_per_sec: Some(1024), down_bytes_per_sec: None }],
            quotas: vec![BackupQuota {
                app: Some(app.clone()),
                limit: QuotaLimit { period: QuotaPeriod::Month, bytes: 5_000_000_000, reset_day: 3, action: QuotaAction::Throttle { bytes_per_sec: 2048 } },
            }],
            feeds: FeedChoices {
                daily_download: true,
                lists: BTreeMap::from([("urlhaus".into(), false)]),
                added: vec![AddedFeed { url: "https://lists.example/ips.txt".into(), kind: FeedKind::Ip, enabled: true }],
                exceptions: vec!["203.0.113.7/32".into(), "example.com".into()],
                blocked: vec!["198.51.100.0/24".into()],
            },
            suspicious: Heuristics { beaconing: false, fine: vec![Fine { app, check: WatchReason::Beaconing }], ..Heuristics::default() },
            ..settings(vec![BackupRule {
                label: Some("why".into()),
                profile: Some("Home".into()),
                enabled: false,
                scope: RuleScope { ports: Some(PortRange { start: 80, end: 443 }), ..RuleScope::default() },
                ..until(rule(r"c:\apps\a.exe", RuleAction::Block), NOW + 60_000)
            }])
        };
        let json = serde_json::to_string_pretty(&full).unwrap();
        assert_eq!(parse_backup_file(&json).unwrap(), file(full.clone()));
        assert_eq!(parse_backup_file(&format!("\u{feff}{json}")).unwrap(), file(full.clone()));
        let (next, notes) = restored(&full, &file(full.clone()), NOW);
        assert_eq!(changes(&full, &next, NOW), []);
        assert_eq!(notes, Vec::<String>::new());
    }

    #[test]
    fn a_file_missing_a_section_or_from_a_newer_iris_is_refused() {
        let mut json = serde_json::to_value(settings(Vec::new())).unwrap();
        json["iris_settings"] = 2.into();
        assert!(parse_backup_file(&json.to_string()).unwrap_err().contains("newer version"));
        for section in ["mode", "profiles", "rules", "groups", "speed_limits", "quotas", "feeds", "suspicious"] {
            let mut json = serde_json::to_value(settings(Vec::new())).unwrap();
            json.as_object_mut().unwrap().remove(section);
            assert!(parse_backup_file(&json.to_string()).unwrap_err().contains(section), "{section}");
        }
        for junk in ["", "{}", "hello", r#"{"mode":"ask"}"#, "[]"] {
            assert!(parse_backup_file(junk).is_err(), "{junk}");
        }
    }

    #[test]
    fn a_rules_file_adds_its_rules_and_removes_nothing() {
        let noted = BackupRule { label: Some("mine".into()), ..rule(r"c:\apps\a.exe", RuleAction::Allow) };
        let iris = BackupRule { label: Some(crate::rule::ISOLATION_NOTE.into()), ..until(rule(r"c:\apps\c.exe", RuleAction::Block), NOW + 1) };
        let current = SettingsBackup { mode: FirewallMode::Ask, ..settings(vec![noted, rule(r"c:\apps\b.exe", RuleAction::Block), iris]) };
        let json = r#"[
            {"app":"C:\\Apps\\A.exe","direction":"outbound","action":"block"},
            {"app":"c:\\apps\\c.exe","direction":"outbound","action":"allow","enabled":true},
            {"app":"c:\\apps\\d.exe","direction":"inbound","action":"allow"}
        ]"#;
        let (next, notes) = restored(&current, &parse_backup_file(json).unwrap(), NOW);
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(next.mode, FirewallMode::Ask);
        assert_eq!(next.rules.len(), 4);
        assert_eq!((next.rules[0].action, next.rules[0].label.as_deref()), (RuleAction::Block, Some("mine")));
        assert_eq!(next.rules[2].label, None, "a note iris wrote does not pass to the user's rule");
        let sections = changes(&current, &next, NOW);
        assert_eq!(sections.len(), 1);
        let lines: Vec<(&str, Option<&str>, Option<&str>)> =
            sections[0].changes.iter().map(|line| (line.what.as_str(), line.before.as_deref(), line.after.as_deref())).collect();
        assert_eq!(lines, [
            ("a.exe outgoing", Some("Allow, note: mine"), Some("Block, note: mine")),
            ("c.exe outgoing", Some("Block, ends in 1 min, note: Isolated by Iris"), Some("Allow")),
            ("d.exe incoming", None, Some("Allow")),
        ]);
    }

    #[test]
    fn a_settings_file_replaces_the_rules_but_not_the_ones_still_running_out() {
        let timed = until(rule(r"c:\apps\timed.exe", RuleAction::Block), NOW + 3_600_000);
        let current = settings(vec![rule(r"c:\apps\gone.exe", RuleAction::Block), timed.clone()]);
        let saved = settings(vec![
            until(rule(r"c:\apps\ended.exe", RuleAction::Block), NOW - 1),
            until(rule(r"c:\apps\later.exe", RuleAction::Block), NOW + 7_200_000),
        ]);
        let (next, notes) = restored(&current, &file(saved.clone()), NOW);
        assert_eq!(next.rules, [timed.clone(), saved.rules[1].clone()]);
        assert_eq!(notes, [
            "1 timed rule in the file already ended, so it is left out.",
            "1 temporary rule running now stays until it ends.",
        ]);
        // a quota's block goes with its quota, and stays with an unchanged one
        let quota = |bytes| BackupQuota {
            app: Some(AppId::from_path(r"c:\apps\game.exe")),
            limit: QuotaLimit { period: QuotaPeriod::Month, bytes, reset_day: 1, action: QuotaAction::Block },
        };
        let spent = BackupRule { label: Some(QUOTA_NOTE.into()), ..until(rule(r"c:\apps\game.exe", RuleAction::Block), NOW + 1) };
        let current = SettingsBackup { quotas: vec![quota(5)], ..settings(vec![spent.clone(), timed.clone()]) };
        for (quotas, stay) in [(vec![quota(5)], 2), (vec![quota(6)], 1), (Vec::new(), 1)] {
            let (next, _) = restored(&current, &file(SettingsBackup { quotas, ..settings(Vec::new()) }), NOW);
            assert_eq!(next.rules, [spent.clone(), timed.clone()][2 - stay..]);
        }
        // a file rule in the same slot takes the running one's place
        let current = settings(vec![timed]);
        let (next, notes) = restored(&current, &file(settings(vec![rule(r"c:\apps\timed.exe", RuleAction::Allow)])), NOW);
        assert_eq!(next.rules, [rule(r"c:\apps\timed.exe", RuleAction::Allow)]);
        assert_eq!(notes, Vec::<String>::new());
    }

    #[test]
    fn one_choice_for_several_apps_touches_only_their_internet_rules() {
        let app = |name: &str| format!(r"c:\apps\{name}.exe");
        let noted = BackupRule { label: Some("why".into()), ..rule(&app("a"), RuleAction::Allow) };
        let others = [
            BackupRule { direction: Direction::Inbound, ..rule(&app("a"), RuleAction::Allow) },
            BackupRule { scope: RuleScope { ports: Some(PortRange { start: 80, end: 80 }), ..RuleScope::default() }, ..rule(&app("a"), RuleAction::Allow) },
            BackupRule { profile: Some("Home".into()), ..rule(&app("a"), RuleAction::Allow) },
            rule(&app("outside"), RuleAction::Allow),
        ];
        let current = settings([vec![noted.clone(), rule(&app("b"), RuleAction::Allow)], others.to_vec()].concat());
        let apps = ["a", "b", "c"].map(|name| AppId(app(name)));

        let blocked = decided(&current, &apps, Some(RuleAction::Block), NOW);
        let blocks = |rule: &BackupRule| BackupRule { action: RuleAction::Block, ..rule.clone() };
        assert_eq!(blocked.rules[..2], [blocks(&noted), rule(&app("b"), RuleAction::Block)]);
        assert_eq!(blocked.rules[2..6], others);
        assert_eq!(blocked.rules[6..], [rule(&app("c"), RuleAction::Block)]);
        assert_eq!(decided(&blocked, &apps, Some(RuleAction::Block), NOW), blocked, "twice is once");

        let open = decided(&blocked, &apps, None, NOW);
        assert_eq!(open.rules[0], BackupRule { enabled: false, ..blocks(&noted) }, "a note is kept, paused");
        assert_eq!(open.rules[1..], others);
        assert_eq!(decided(&open, &apps, None, NOW), open);
        // back again with its note
        assert_eq!(decided(&open, &apps, Some(RuleAction::Block), NOW).rules[0], blocks(&noted));
    }

    #[test]
    fn a_later_entry_for_the_same_traffic_wins() {
        let twice = vec![rule(r"c:\apps\a.exe", RuleAction::Allow), rule(r"c:\apps\a.exe", RuleAction::Block)];
        let (next, _) = restored(&settings(Vec::new()), &file(settings(twice)), NOW);
        assert_eq!(next.rules, [rule(r"c:\apps\a.exe", RuleAction::Block)]);
    }

    #[test]
    fn a_feed_this_version_lacks_is_left_out_and_a_new_one_keeps_its_switch() {
        let current = settings(Vec::new());
        let mut saved = settings(Vec::new());
        saved.feeds = FeedChoices { daily_download: true, lists: BTreeMap::from([("retired".into(), true)]), ..FeedChoices::default() };
        let (next, notes) = restored(&current, &file(saved), NOW);
        assert_eq!(next.feeds.lists, current.feeds.lists);
        assert_eq!(notes.len(), 2);
        assert!(notes[1].contains("daily download"));
    }

    #[test]
    fn a_change_the_text_cannot_show_is_still_listed() {
        let home = |key: &str| Profile { name: "Home".into(), networks: vec![NetworkIdentity { key: key.into(), label: "Router".into() }], mode: None };
        let current = SettingsBackup { profiles: vec![home("k1")], ..settings(Vec::new()) };
        let next = SettingsBackup { profiles: vec![home("k2")], ..settings(Vec::new()) };
        let sections = changes(&current, &next, NOW);
        assert_eq!(sections[0].title, "Network profiles");
        assert_eq!(sections[0].changes[0].after.as_deref(), Some("Router, with different details"));
    }

    #[test]
    fn every_section_shows_what_a_restore_would_change() {
        let app = AppId::from_path(r"c:\apps\game.exe");
        let current = settings(Vec::new());
        let limit = QuotaLimit { period: QuotaPeriod::Month, bytes: 10_000_000_000, reset_day: 1, action: QuotaAction::Block };
        let next = SettingsBackup {
            mode: FirewallMode::Lockdown,
            speed_limits: vec![RateCap { app: app.clone(), up_bytes_per_sec: Some(102_400), down_bytes_per_sec: Some(204_800) }],
            quotas: vec![BackupQuota { app: None, limit }, BackupQuota { app: Some(app.clone()), limit }],
            feeds: FeedChoices {
                daily_download: true,
                lists: BTreeMap::from([("urlhaus".into(), false)]),
                added: vec![AddedFeed { url: "https://lists.example/hosts.txt".into(), kind: FeedKind::Domain, enabled: true }],
                exceptions: vec!["example.com".into()],
                blocked: vec!["198.51.100.0/24".into()],
            },
            suspicious: Heuristics { dns_flood: false, fine: vec![Fine { app, check: WatchReason::DnsFlood }], ..Heuristics::default() },
            ..settings(Vec::new())
        };
        let text = |side: &Option<String>| side.clone().unwrap_or_else(|| "-".into());
        let shown: Vec<String> = changes(&current, &next, NOW)
            .iter()
            .flat_map(|section| section.changes.iter().map(|line| format!("{} / {}: {} > {}", section.title, line.what, text(&line.before), text(&line.after))))
            .collect();
        assert_eq!(shown, [
            "Firewall mode / Mode: Allow and notify > Lockdown",
            "Speed limits / game.exe: - > 200 KB/s down, 100 KB/s up",
            "Data plan and quotas / Whole PC: - > 10.0 GB a month from day 1, then warn",
            "Data plan and quotas / game.exe: - > 10.0 GB a month from day 1, then block",
            "Threat feeds / Daily download: off > on",
            "Threat feeds / abuse.ch URLhaus hosts: on > off",
            "Threat feeds / https://lists.example/hosts.txt: - > list of domains, on",
            "Threat feed exceptions / example.com: - > allowed",
            "Blocked addresses / 198.51.100.0/24: - > blocked",
            "Suspicious behaviour / DNS floods: on > off",
            "Marked \"This is fine\" / game.exe, DNS floods: - > not flagged",
        ]);
    }
}
