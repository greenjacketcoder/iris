//! backing up every setting, and changing many at once from a backup or for a
//! group of apps: all of it, or nothing when any part fails.

use super::*;
use iris_core::{backup, parse_backup_file, BackupFile, BackupPreview, BackupRule, SettingsBackup, BACKUP_MAX_BYTES, SETTINGS_FORMAT};

/// a change the user was shown the effect of, waiting for their answer
pub(super) struct Staged {
    id: u64,
    change: Change,
    /// the settings the preview compared it with
    current: SettingsBackup,
}

enum Change {
    File(BackupFile),
    Group { apps: Vec<AppId>, action: Option<RuleAction> },
}

impl Change {
    /// the settings this leads to, with what the user should know about it
    fn made_to(&self, current: &SettingsBackup, now_ms: u64) -> (SettingsBackup, Vec<String>) {
        match self {
            Change::File(file) => backup::restored(current, file, now_ms),
            Change::Group { apps, action } => (backup::decided(current, apps, *action, now_ms), Vec::new()),
        }
    }
}

/// the settings to put in force, checked and worked out, nothing changed yet
struct Plan {
    /// each with the filters it keeps from now
    rules: Vec<StoredRule>,
    /// the indices of the rules that need filters
    apply: Vec<usize>,
    /// the filters no rule needs any more
    drop: Vec<u64>,
    next_id: i64,
    mode: FirewallMode,
    /// the mode in force under the profile that will be active
    enforced: FirewallMode,
    profiles: SavedProfiles,
    active: Option<String>,
    caps: Vec<iris_core::RateCap>,
    quotas: crate::quota::QuotaBook,
    feeds: crate::feeds::FeedBook,
    heuristics: iris_core::Heuristics,
    groups: Vec<iris_core::AppGroup>,
}

/// what the user should know about the mode a restore ends in
fn mode_note(mode: FirewallMode) -> &'static str {
    match mode {
        FirewallMode::Ask => "This turns on Ask mode. An app without a rule is held until you answer its prompt.",
        FirewallMode::Notify => "This switches to Allow and notify. A new app connects right away and Iris tells you afterwards.",
        FirewallMode::Lockdown => "This turns on Lockdown. No app can connect until you switch it off.",
    }
}

impl RuleStore {
    /// every setting as it stands, the blocks iris made itself included
    fn settings(&self) -> SettingsBackup {
        SettingsBackup {
            iris_settings: SETTINGS_FORMAT,
            mode: self.mode,
            profiles: self.profiles.profiles.clone(),
            pinned_profile: self.profiles.manual.clone(),
            rules: self.rules.iter().map(BackupRule::from).collect(),
            groups: self.groups.clone(),
            speed_limits: self.caps.list(),
            quotas: self.quotas.choices(),
            feeds: self.feeds.choices(),
            suspicious: self.heuristics.clone(),
        }
    }

    /// the text of a backup file. a rule that ends with this run of the engine
    /// and the blocks iris made itself mean nothing later, so they stay out
    pub fn backup_json(&self) -> anyhow::Result<String> {
        let lasting = |stored: &&StoredRule| stored.rule.lifetime != RuleLifetime::UntilRestart && !stored.rule.made_by_iris();
        let rules = self.rules.iter().filter(lasting).map(BackupRule::from).collect();
        Ok(serde_json::to_string_pretty(&SettingsBackup { rules, ..self.settings() })?)
    }

    /// what restoring the backup file `json` would change. nothing changes
    /// until [`Self::restore`] gets the id this returns
    pub fn preview_restore(&mut self, json: &str, now_ms: u64) -> anyhow::Result<BackupPreview> {
        anyhow::ensure!(json.len() as u64 <= BACKUP_MAX_BYTES, "that file is too large to be an Iris backup");
        let file = parse_backup_file(json).map_err(anyhow::Error::msg)?;
        self.stage(Change::File(file), now_ms)
    }

    /// what allowing or blocking the apps of the group `name` would change, or
    /// with no action opening them. like [`Self::preview_restore`]
    pub fn preview_group(&mut self, name: &str, action: Option<RuleAction>, now_ms: u64) -> anyhow::Result<BackupPreview> {
        let Some(group) = self.groups.iter().find(|group| group.name == name) else {
            anyhow::bail!("there is no group named {name}");
        };
        self.stage(Change::Group { apps: group.apps.clone(), action }, now_ms)
    }

    fn stage(&mut self, change: Change, now_ms: u64) -> anyhow::Result<BackupPreview> {
        let current = self.settings();
        let (next, mut notes) = change.made_to(&current, now_ms);
        // a change the engine would refuse is refused here, before the prompt
        let plan = self.plan(&next)?;
        if plan.enforced != self.mode() {
            notes.insert(0, mode_note(plan.enforced).into());
        }
        if matches!(change, Change::File(_)) && !self.leftover.is_empty() {
            notes.push("Iris could not read its rules when it started, so the old ones are still in force. This replaces them.".into());
        }
        // the feed entries as they will be kept: a network typed as an address
        // inside it shows as the whole network
        let next = SettingsBackup { feeds: plan.feeds.choices(), groups: plan.groups, ..next };
        let sections = backup::changes(&current, &next, now_ms);
        // unique across engine restarts too, so an old preview never matches
        let id = now_ms.max(self.staged.as_ref().map_or(0, |staged| staged.id + 1));
        self.staged = Some(Staged { id, change, current });
        Ok(BackupPreview { id, sections, notes })
    }

    /// put the previewed change `id` in force. when any part fails, every
    /// setting stays as it was and the change can be tried again
    pub fn restore(&mut self, id: u64, now_ms: u64) -> anyhow::Result<()> {
        let Some(staged) = self.staged.as_ref().filter(|staged| staged.id == id) else {
            anyhow::bail!("that preview is no longer open. Close it and start again");
        };
        // the user agreed to the changes they were shown, not to others
        anyhow::ensure!(self.settings() == staged.current, "your settings changed since the preview. Close it and start again");
        let (next, _) = staged.change.made_to(&staged.current, now_ms);
        let mut plan = self.plan(&next)?;
        if matches!(staged.change, Change::File(_)) {
            plan.drop.extend(&self.leftover);
        }
        let caps = self.caps.list();
        self.caps.set_all(&plan.caps)?;
        self.adopt(plan).inspect_err(|_| {
            if let Err(error) = self.caps.set_all(&caps) {
                crate::durable::note(format!("could not put the speed limits back after a failed restore: {error}"));
            }
        })?;
        self.sync_throttles(now_ms);
        self.staged = None;
        Ok(())
    }

    /// check `next` and work out what putting it in force takes
    fn plan(&self, next: &SettingsBackup) -> anyhow::Result<Plan> {
        check_profiles(&next.profiles)?;
        check_heuristics(&next.suspicious)?;
        let groups = iris_core::checked_groups(&next.groups).map_err(anyhow::Error::msg)?;
        for cap in &next.speed_limits {
            crate::caps::check(cap.up_bytes_per_sec, cap.down_bytes_per_sec)?;
        }
        let feeds = self.feeds.with(&next.feeds)?;
        let quotas = self.quotas.with(&next.quotas)?;
        let profiles = SavedProfiles { profiles: next.profiles.clone(), manual: next.pinned_profile.clone() };
        let profile = active_profile(&profiles.profiles, profiles.manual.as_deref(), self.network.as_ref());
        let enforced = effective_mode(next.mode, profile);
        let active = profile.map(|profile| profile.name.clone());

        let slot = |rule: &Rule| (rule.app.clone(), rule.direction, rule.scope, rule.profile.clone());
        let mut old: HashMap<_, &StoredRule> = self.rules.iter().map(|stored| (slot(&stored.rule), stored)).collect();
        let (mut rules, mut apply, mut drop) = (Vec::with_capacity(next.rules.len()), Vec::new(), Vec::new());
        let mut next_id = self.next_id;
        for entry in &next.rules {
            let rule = entry.to_rule();
            let before = old.remove(&slot(&rule));
            // the user's rule in the slot of a block iris made is a new one: the
            // quota book later lifts its own blocks by id
            let same = before
                .filter(|before| before.rule.action == rule.action && before.rule.made_by_iris() == rule.made_by_iris());
            let wanted = entry.enabled && rule.applies_in(active.as_deref());
            let was_wanted = same.is_some_and(|same| same.enabled && same.rule.applies_in(self.active.as_deref()));
            let keep = wanted && was_wanted;
            if !keep {
                drop.extend(before.iter().flat_map(|before| before.filter_ids.iter().copied()));
                if wanted {
                    apply.push(rules.len());
                }
            }
            // the same id keeps the rule's block count
            let id = same.map_or(next_id, |same| same.id);
            next_id = next_id.max(id + 1);
            rules.push(StoredRule {
                id,
                rule,
                // a rule still waiting for its app keeps waiting
                filter_ids: same.filter(|_| keep).map(|same| same.filter_ids.clone()).unwrap_or_default(),
                enabled: entry.enabled,
                blocked: None,
                overridden: None,
            });
        }
        drop.extend(old.values().flat_map(|gone| gone.filter_ids.iter().copied()));
        Ok(Plan {
            rules,
            apply,
            drop,
            next_id,
            mode: next.mode,
            enforced,
            profiles,
            active,
            caps: next.speed_limits.clone(),
            quotas,
            feeds,
            heuristics: next.suspicious.clone(),
            groups,
        })
    }

    /// everything in `plan` but the speed limits. the firewall changes and the
    /// files are committed together
    fn adopt(&mut self, mut plan: Plan) -> anyhow::Result<()> {
        let mode_moved = self.unsettled || plan.enforced != self.mode();
        let feeds_moved = plan.feeds.enforced() != self.feeds.enforced();
        let path = &self.path;
        let Some(wfp) = self.wfp.as_mut() else {
            anyhow::bail!("firewall enforcement is unavailable");
        };
        wfp.begin()?;
        let done = (|| {
            wfp.remove(&plan.drop)?;
            for &index in &plan.apply {
                let stored = &mut plan.rules[index];
                stored.filter_ids = match apply(Some(&mut *wfp), &stored.rule) {
                    Ok(ids) => ids,
                    // the app is not on this PC; the periodic retry picks it up
                    Err(EngineError::NotFound(_)) => Vec::new(),
                    Err(error) => anyhow::bail!("the rule for {}: {error}", stored.rule.app.file_name()),
                };
            }
            if feeds_moved {
                wfp.set_feed_blocks(plan.feeds.enforced())?;
            }
            if mode_moved {
                enforce(wfp, plan.enforced)?;
            }
            let files: Vec<(PathBuf, Vec<u8>)> = [
                (path.clone(), persisted(&plan.rules)?),
                (mode_path(path), serde_json::to_vec(&plan.mode)?),
                (profiles_path(path), serde_json::to_vec_pretty(&plan.profiles)?),
                (heuristics_path(path), serde_json::to_vec(&plan.heuristics)?),
                (groups_path(path), serde_json::to_vec_pretty(&plan.groups)?),
                plan.feeds.file()?,
            ]
            .into_iter()
            .chain(plan.quotas.file()?)
            .collect();
            crate::durable::write_all(&files, || Ok(wfp.commit()?))
        })();
        if let Err(error) = done {
            wfp.abort();
            return Err(error);
        }
        plan.feeds.forget_lists_of(&self.feeds);
        self.rules = plan.rules;
        self.next_id = plan.next_id;
        self.mode = plan.mode;
        self.profiles = plan.profiles;
        self.active = plan.active;
        self.quotas = plan.quotas;
        self.feeds = plan.feeds;
        self.heuristics = plan.heuristics;
        self.groups = plan.groups;
        self.unsettled = false;
        self.leftover.retain(|id| !plan.drop.contains(id));
        self.network_held &= plan.enforced == FirewallMode::Ask;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{open, scratch};
    use super::*;
    use iris_core::rule::ISOLATION_NOTE;
    use iris_core::{AddedFeed, AppGroup, BackupQuota, FeedKind, Fine, QuotaPeriod};
    use std::collections::BTreeMap;

    const NOW: u64 = 1_900_000_000_000;

    fn app(name: &str) -> AppId {
        AppId::from_path(&format!(r"c:\apps\{name}.exe"))
    }

    fn block(name: &str) -> Rule {
        Rule::block_outbound(app(name))
    }

    fn allow(name: &str) -> Rule {
        Rule::new(app(name), Direction::Outbound, RuleAction::Allow)
    }

    fn quota(bytes: u64) -> QuotaLimit {
        QuotaLimit { period: QuotaPeriod::Month, bytes, reset_day: 1, action: QuotaAction::Block }
    }

    fn group(name: &str, apps: &[&str]) -> AppGroup {
        AppGroup { name: name.into(), apps: apps.iter().map(|name| app(name)).collect() }
    }

    /// a store with something set in every section
    fn full(dir: &Path) -> RuleStore {
        let mut store = open(dir);
        store.add(Rule { label: Some("mine".into()), ..block("kept") }).unwrap();
        store.add(allow("flipped")).unwrap();
        let off = store.add(block("off")).unwrap().id;
        store.set_enabled(off, false).unwrap();
        store.add(Rule { profile: Some("Home".into()), ..block("home") }).unwrap();
        store.add(Rule { profile: Some("Away".into()), ..block("away") }).unwrap();
        store.add(Rule { lifetime: RuleLifetime::Until { at_ms: NOW + 3_600_000 }, ..block("timed") }).unwrap();
        let home = Profile { name: "Home".into(), networks: Vec::new(), mode: Some(FirewallMode::Ask) };
        store.set_profiles(vec![home, Profile { name: "Away".into(), networks: Vec::new(), mode: None }], Some("Home".into())).unwrap();
        store.set_cap(app("kept"), Some(1024), None).unwrap();
        store.set_cap(app("same"), Some(2048), None).unwrap();
        store.set_groups(&[group("Games", &["kept", "flipped", "new"])]).unwrap();
        store.set_quota(None, Some(quota(9_000_000_000))).unwrap();
        store.set_quota(Some(app("kept")), Some(quota(5_000_000_000))).unwrap();
        store.import_feed("et-compromised", "198.51.100.1\n203.0.113.7\n", 0).unwrap();
        store.add_custom_feed("https://lists.example/ips.txt", FeedKind::Ip).unwrap();
        store.import_feed("custom-1", "192.0.2.55\n", 0).unwrap();
        store.add_feed_exception("203.0.113.7").unwrap();
        store.set_address_block("198.51.100.77", true).unwrap();
        store
            .set_heuristics(iris_core::Heuristics { dns_flood: false, fine: vec![Fine { app: app("kept"), check: WatchReason::Beaconing }], ..Default::default() })
            .unwrap();
        store
    }

    /// settings with something different in every section
    fn other() -> SettingsBackup {
        let rule = |rule: Rule| BackupRule::from(&StoredRule { id: 0, rule, filter_ids: Vec::new(), enabled: true, blocked: None, overridden: None });
        SettingsBackup {
            iris_settings: SETTINGS_FORMAT,
            mode: FirewallMode::Lockdown,
            profiles: vec![Profile { name: "Office".into(), networks: Vec::new(), mode: None }],
            pinned_profile: Some("Office".into()),
            rules: vec![
                rule(block("kept")),
                rule(block("flipped")),
                rule(block("off")),
                rule(Rule { profile: Some("Office".into()), ..allow("office") }),
                rule(Rule { lifetime: RuleLifetime::Until { at_ms: NOW + 60_000 }, ..allow("soon") }),
                rule(block("missing")),
            ],
            groups: vec![group("Work", &["office"])],
            speed_limits: vec![
                iris_core::RateCap { app: app("new"), up_bytes_per_sec: None, down_bytes_per_sec: Some(4096) },
                iris_core::RateCap { app: app("same"), up_bytes_per_sec: Some(2048), down_bytes_per_sec: None },
            ],
            quotas: vec![BackupQuota { app: Some(app("new")), limit: quota(1_000_000) }],
            feeds: iris_core::FeedChoices {
                daily_download: true,
                lists: BTreeMap::from([("et-compromised".into(), false)]),
                added: vec![AddedFeed { url: "https://lists.example/names.txt".into(), kind: FeedKind::Domain, enabled: true }],
                exceptions: vec!["198.51.100.0/24".into(), "example.com".into()],
                blocked: vec!["192.0.2.0/24".into()],
            },
            suspicious: iris_core::Heuristics { beaconing: false, ..Default::default() },
        }
    }

    fn stage(store: &mut RuleStore, settings: &SettingsBackup) -> BackupPreview {
        store.preview_restore(&serde_json::to_string(settings).unwrap(), NOW).unwrap()
    }

    /// everything a failed restore must leave alone: the settings with their
    /// ids and filters, the live filters, and every file
    fn state(store: &RuleStore, dir: &Path) -> (String, Vec<StoredRule>, String, BTreeMap<PathBuf, Vec<u8>>) {
        let mut files = BTreeMap::new();
        for folder in [dir.to_path_buf(), dir.join("feeds")] {
            for file in std::fs::read_dir(folder).unwrap().flatten().map(|file| file.path()) {
                let copy = file.extension().is_some_and(|ext| ext == "bak" || ext == "tmp");
                if file.is_file() && !copy {
                    files.insert(file.clone(), std::fs::read(&file).unwrap());
                }
            }
        }
        let wfp = store.wfp.as_ref().unwrap();
        let firewall = format!("{:?} {} {:?} {:?}", wfp.live, wfp.feed_ranges, wfp.ask_mode_active(), store.mode());
        (serde_json::to_string(&store.settings()).unwrap(), store.rules.clone(), firewall, files)
    }

    #[test]
    fn a_backup_puts_back_every_setting_and_survives_a_restart() {
        let dir = scratch("restore-round-trip");
        let mut store = full(&dir);
        let before = store.settings();
        let ids: Vec<i64> = store.rules.iter().map(|stored| stored.id).collect();
        let saved = store.backup_json().unwrap();
        // the backup of what is in force changes nothing
        let same = store.preview_restore(&saved, NOW).unwrap();
        assert_eq!(same.sections, []);

        let preview = stage(&mut store, &other());
        assert_eq!(preview.notes[0], mode_note(FirewallMode::Lockdown));
        store.restore(preview.id, NOW).unwrap();
        let now = store.settings();
        // the timed rule runs on; the rest is the file's
        assert_eq!(now.rules.len(), other().rules.len() + 1);
        assert_eq!((now.mode, now.pinned_profile, now.speed_limits, now.quotas), (FirewallMode::Lockdown, Some("Office".into()), other().speed_limits, other().quotas));
        assert_eq!(store.mode(), FirewallMode::Lockdown);
        assert_eq!((now.feeds.added, now.feeds.exceptions, now.feeds.blocked), (other().feeds.added, other().feeds.exceptions, other().feeds.blocked));
        assert!(!now.suspicious.beaconing);
        assert_eq!(now.groups, other().groups);
        // kept, flipped, off, office, soon and the running timed rule; the
        // missing app's rule waits
        assert_eq!(store.wfp.as_ref().unwrap().live.len(), 6);
        assert!(store.rules.iter().find(|stored| stored.rule.app == app("missing")).unwrap().filter_ids.is_empty());
        assert_eq!(store.wfp.as_ref().unwrap().feed_ranges, 1, "only the blocked network is left");
        assert!(!dir.join("feeds").join("custom-1.txt").exists(), "a dropped list goes from disk");

        let back = store.preview_restore(&saved, NOW).unwrap();
        store.restore(back.id, NOW).unwrap();
        let after = store.settings();
        let sorted = |settings: &SettingsBackup| {
            let mut rules: Vec<String> = settings.rules.iter().map(|rule| format!("{rule:?}")).collect();
            rules.sort();
            rules
        };
        let mut expected = before.clone();
        // this one was running when the first backup came back, so it stays
        expected.rules.push(other().rules[4].clone());
        assert_eq!(sorted(&after), sorted(&expected));
        assert_eq!(SettingsBackup { rules: Vec::new(), ..after.clone() }, SettingsBackup { rules: Vec::new(), ..before });
        assert_eq!(store.rules.iter().find(|stored| stored.rule.app == app("kept")).unwrap().id, ids[0], "the same block keeps its id and count");
        drop(store);
        let reopened = open(&dir);
        assert_eq!(sorted(&reopened.settings()), sorted(&after));
        assert_eq!(reopened.mode(), FirewallMode::Ask, "the pinned profile's mode");
        assert_eq!((reopened.feeds.choices(), reopened.heuristics(), reopened.groups()), (after.feeds, after.suspicious, after.groups));
        drop(reopened);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_restore_that_fails_anywhere_changes_nothing_and_can_be_tried_again() {
        type Break = fn(&mut RuleStore, &Path);
        let failures: [(&str, Break); 8] = [
            ("removing a filter", |store, _| store.wfp.as_mut().unwrap().fail_remove = true),
            ("adding a filter", |store, _| store.wfp.as_mut().unwrap().fail_next_apply = true),
            ("the feed blocks", |store, _| store.wfp.as_mut().unwrap().fail_next_feed_blocks = true),
            ("the mode", |store, _| store.wfp.as_mut().unwrap().fail_mode = true),
            ("the commit", |store, _| store.wfp.as_mut().unwrap().fail_commit = true),
            ("a new speed limit", |store, _| store.caps.refuse = Some(app("new"))),
            ("lifting a speed limit", |store, _| store.caps.refuse = Some(app("kept"))),
            // a folder where the temporary file goes makes that write fail
            ("the last file", |_, dir| std::fs::create_dir(dir.join("feeds").join("feeds.json.tmp")).unwrap()),
        ];
        for (index, (what, fail)) in failures.into_iter().enumerate() {
            let dir = scratch(&format!("restore-fails-{index}"));
            let mut store = full(&dir);
            let preview = stage(&mut store, &other());
            let before = state(&store, &dir);
            fail(&mut store, &dir);
            assert!(store.restore(preview.id, NOW).is_err(), "{what} should fail");
            assert_eq!(state(&store, &dir), before, "{what} left a change behind");

            let wfp = store.wfp.as_mut().unwrap();
            (wfp.fail_remove, wfp.fail_mode, wfp.fail_commit) = (false, false, false);
            let _ = std::fs::remove_dir(dir.join("feeds").join("feeds.json.tmp"));
            store.restore(preview.id, NOW).unwrap_or_else(|error| panic!("retry after {what}: {error}"));
            assert_eq!(store.mode(), FirewallMode::Lockdown);
            assert!(store.restore(preview.id, NOW).is_err(), "a restore runs once");
            drop(store);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_rule_the_firewall_refuses_stops_the_whole_restore() {
        let dir = scratch("restore-broken-rule");
        let mut store = full(&dir);
        let before = state(&store, &dir);
        let json = r#"[
            {"app":"c:\\apps\\first.exe","direction":"outbound","action":"block"},
            {"app":"c:\\apps\\broken.exe","direction":"outbound","action":"block"}
        ]"#;
        let preview = store.preview_restore(json, NOW).unwrap();
        assert_eq!(preview.sections[0].changes.len(), 2);
        assert!(store.restore(preview.id, NOW).unwrap_err().to_string().contains("broken.exe"));
        assert_eq!(state(&store, &dir), before);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_backup_the_engine_cannot_use_is_refused_before_the_preview() {
        let dir = scratch("restore-refused");
        let mut store = full(&dir);
        let two = |name: &str| Profile { name: name.into(), networks: Vec::new(), mode: None };
        let fine = Fine { app: app("a"), check: WatchReason::Beaconing };
        let bad = [
            SettingsBackup { profiles: vec![two("Home"), two("Home")], ..other() },
            SettingsBackup { profiles: vec![two(" ")], ..other() },
            SettingsBackup { groups: vec![group("Work", &[]), group("work", &[])], ..other() },
            SettingsBackup { quotas: vec![BackupQuota { app: None, limit: quota(0) }], ..other() },
            SettingsBackup { speed_limits: vec![iris_core::RateCap { app: app("a"), up_bytes_per_sec: Some(0), down_bytes_per_sec: None }], ..other() },
            SettingsBackup { suspicious: iris_core::Heuristics { fine: vec![fine; iris_core::FINE_MAX + 1], ..Default::default() }, ..other() },
            SettingsBackup { feeds: iris_core::FeedChoices { blocked: vec!["0.0.0.0/0".into()], ..other().feeds }, ..other() },
            SettingsBackup { feeds: iris_core::FeedChoices { exceptions: vec!["not an address".into()], ..other().feeds }, ..other() },
            SettingsBackup { feeds: iris_core::FeedChoices { exceptions: vec!["example.com".into(); 100_000], ..other().feeds }, ..other() },
            SettingsBackup {
                feeds: iris_core::FeedChoices { added: vec![AddedFeed { url: "http://192.168.0.1/x".into(), kind: FeedKind::Ip, enabled: true }], ..other().feeds },
                ..other()
            },
        ];
        for settings in bad {
            assert!(store.preview_restore(&serde_json::to_string(&settings).unwrap(), NOW).is_err(), "{settings:?}");
        }
        assert!(store.staged.is_none());
        assert!(store.restore(NOW, NOW).is_err(), "nothing was previewed");
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_newest_preview_can_be_restored() {
        let dir = scratch("restore-newest");
        let mut store = full(&dir);
        let first = stage(&mut store, &other());
        let second = stage(&mut store, &other());
        assert_ne!(first.id, second.id);
        assert!(store.restore(first.id, NOW).is_err());
        // nor one the settings have moved on from
        let added = store.add(block("late")).unwrap().id;
        assert!(store.restore(second.id, NOW).unwrap_err().to_string().contains("changed since the preview"));
        store.remove(added).unwrap();
        store.restore(second.id, NOW).unwrap();
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_quota_block_stays_while_its_quota_does_and_iris_blocks_stay_out_of_the_file() {
        let dir = scratch("restore-quota-block");
        let mut store = full(&dir);
        store.check_quotas(NOW, |_, _, _| 6_000_000_000);
        crate::respond::isolate(&mut store, &app("bad"), NOW).unwrap();
        store.add(Rule { lifetime: RuleLifetime::UntilRestart, ..block("session") }).unwrap();
        let blocked = |store: &RuleStore, note: &str| store.rules.iter().filter(|stored| stored.rule.label.as_deref() == Some(note)).count();
        assert_eq!((blocked(&store, QUOTA_NOTE), blocked(&store, ISOLATION_NOTE)), (2, 2));
        let saved = store.backup_json().unwrap();
        for left_out in [QUOTA_NOTE, ISOLATION_NOTE, "session.exe"] {
            assert!(!saved.contains(left_out), "{left_out}");
        }
        // restoring the same settings leaves every one of them running
        let preview = store.preview_restore(&saved, NOW).unwrap();
        assert_eq!(preview.sections, []);
        store.restore(preview.id, NOW).unwrap();
        assert_eq!((blocked(&store, QUOTA_NOTE), blocked(&store, ISOLATION_NOTE), blocked(&store, "mine")), (2, 2, 1));
        assert!(store.rules.iter().any(|stored| stored.rule.app == app("session")));
        // a backup without that quota lifts its blocks, not the isolation, and
        // the preview says so
        let preview = stage(&mut store, &other());
        assert!(preview.notes.contains(&"4 temporary rules running now stay until they end.".into()), "{:?}", preview.notes);
        let rules = &preview.sections.iter().find(|section| section.title == "Rules").unwrap().changes;
        let lifted = rules.iter().filter(|rule| rule.after.is_none() && rule.before.as_ref().unwrap().contains(QUOTA_NOTE)).count();
        assert_eq!(lifted, 2);
        store.restore(preview.id, NOW).unwrap();
        assert_eq!((blocked(&store, QUOTA_NOTE), blocked(&store, ISOLATION_NOTE)), (0, 2));
        let owned: std::collections::BTreeSet<u64> = store.rules.iter().flat_map(|stored| stored.filter_ids.clone()).collect();
        assert_eq!(store.wfp.as_ref().unwrap().live, owned, "no filter is left without a rule");
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rule_from_the_file_in_a_quota_blocks_place_is_kept_as_the_users() {
        let every_port = RuleScope { ports: Some(iris_core::PortRange { start: 0, end: u16::MAX }), ..RuleScope::default() };
        let mine = Rule { scope: every_port, ..block("kept") };
        for quota_stays in [true, false] {
            let dir = scratch(&format!("restore-quota-slot-{quota_stays}"));
            let mut store = full(&dir);
            store.check_quotas(NOW, |_, _, _| 6_000_000_000);
            let held = store.rules.iter().find(|stored| stored.rule.same_slot(&mine)).expect("the block's slot");
            assert!(held.rule.made_by_iris());
            let from_file = BackupRule::from(&StoredRule { rule: mine.clone(), ..held.clone() });
            let quotas = if quota_stays { store.settings().quotas } else { Vec::new() };
            let preview = stage(&mut store, &SettingsBackup { rules: vec![from_file], quotas, ..other() });
            store.restore(preview.id, NOW).unwrap();
            // the quota going later must not take the user's rule with it
            store.set_quota(Some(app("kept")), None).unwrap();
            let stored = store.rules.iter().find(|stored| stored.rule == mine).expect("the user's rule");
            assert!(!stored.filter_ids.is_empty(), "it is in force");
            drop(store);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_restore_replaces_the_filters_of_rules_that_could_not_be_read() {
        let dir = scratch("restore-leftover");
        let mut store = open(&dir);
        store.wfp.as_mut().unwrap().live.insert(900);
        store.leftover = vec![900];
        let preview = stage(&mut store, &other());
        assert!(preview.notes.iter().any(|note| note.contains("could not read its rules")));
        store.wfp.as_mut().unwrap().fail_commit = true;
        assert!(store.restore(preview.id, NOW).is_err());
        assert!(store.wfp.as_ref().unwrap().live.contains(&900), "still in force after a failed restore");
        store.wfp.as_mut().unwrap().fail_commit = false;
        store.restore(preview.id, NOW).unwrap();
        assert!(!store.wfp.as_ref().unwrap().live.contains(&900));
        assert!(stage(&mut store, &other()).notes.iter().all(|note| !note.contains("could not read its rules")));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_preview_shows_a_feed_exception_as_it_will_be_kept() {
        let dir = scratch("restore-wide-exception");
        let mut store = full(&dir);
        let feeds = iris_core::FeedChoices { exceptions: vec!["198.51.100.7/0".into()], ..other().feeds };
        let preview = stage(&mut store, &SettingsBackup { feeds, ..other() });
        let lines: Vec<&str> = preview.sections.iter().flat_map(|section| &section.changes).map(|line| line.what.as_str()).collect();
        assert!(lines.iter().any(|line| line.starts_with("0.0.0.0/0")), "{lines:?}");
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_group_is_blocked_and_opened_together_or_not_at_all() {
        let dir = scratch("group");
        let mut store = full(&dir);
        assert!(store.preview_group("Gone", None, NOW).is_err());
        let internet = |store: &RuleStore, name: &str| {
            let rule = store.rules.iter().find(|stored| stored.rule.same_slot(&block(name)));
            rule.map(|stored| (stored.rule.action, stored.enabled, !stored.filter_ids.is_empty()))
        };
        let before = state(&store, &dir);
        let kept_id = store.rules.iter().find(|stored| stored.rule.app == app("kept")).unwrap().id;

        let preview = store.preview_group("Games", Some(RuleAction::Block), NOW).unwrap();
        assert_eq!(preview.notes, Vec::<String>::new());
        let [rules] = preview.sections.as_slice() else { panic!("only rules change: {:?}", preview.sections) };
        let lines: Vec<&str> = rules.changes.iter().map(|line| line.what.as_str()).collect();
        assert_eq!(lines, ["flipped.exe outgoing", "new.exe outgoing"], "kept.exe is blocked already");
        assert_eq!(state(&store, &dir), before, "a preview changes nothing");
        store.wfp.as_mut().unwrap().fail_commit = true;
        assert!(store.restore(preview.id, NOW).is_err());
        assert_eq!(state(&store, &dir), before);
        store.wfp.as_mut().unwrap().fail_commit = false;
        store.restore(preview.id, NOW).unwrap();
        for name in ["kept", "flipped", "new"] {
            assert_eq!(internet(&store, name), Some((RuleAction::Block, true, true)), "{name}");
        }
        assert_eq!(store.rules.iter().find(|stored| stored.rule.app == app("kept")).unwrap().id, kept_id);
        assert_eq!(store.preview_group("Games", Some(RuleAction::Block), NOW).unwrap().sections, []);

        let preview = store.preview_group("Games", None, NOW).unwrap();
        store.restore(preview.id, NOW).unwrap();
        // its note keeps this one, out of force
        assert_eq!(internet(&store, "kept"), Some((RuleAction::Block, false, false)));
        assert_eq!((internet(&store, "flipped"), internet(&store, "new")), (None, None));
        drop(store);
        let reopened = open(&dir);
        assert_eq!(reopened.groups(), [AppGroup { apps: vec![app("flipped"), app("kept"), app("new")], ..group("Games", &[]) }]);
        assert_eq!(internet(&reopened, "kept"), Some((RuleAction::Block, false, false)));
        drop(reopened);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
