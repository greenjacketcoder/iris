//! the firewall rule store. holds iris's rules, persists them as JSON under
//! %ProgramData%\Iris, and drives the platform WFP controller to enforce them.
//! on startup it wipes any leftover iris filters and re-applies the enabled
//! rules, so the JSON file is the single source of truth.

use iris_core::{
    active_profile, clean_note, effective_mode, AlertKind, AppId, BlockCount, Direction, EngineError, FirewallMode,
    NetworkIdentity, PortRange, Profile, ProfileState, Quota, QuotaAction, QuotaLimit, Rule, RuleAction,
    RuleLifetime, RuleScope, StoredRule, WatchReason,
};
use crate::durable::{load, load_or_default, write_with_backup, Loaded};
use iris_core::rule::QUOTA_NOTE;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

mod restore;

#[cfg(all(has_platform, not(test)))]
use crate::platform::Wfp;
#[cfg(all(has_platform, test))]
use fake::Wfp;

#[derive(Serialize, Deserialize)]
struct Persisted {
    /// stable rule id, persisted so a UI-cached id still targets the right rule
    /// after the service restarts. legacy files without it default to 0 and get
    /// a fresh id assigned on load.
    #[serde(default)]
    id: i64,
    rule: Rule,
    enabled: bool,
}

pub struct RuleStore {
    #[cfg(has_platform)]
    wfp: Option<Wfp>,
    rules: Vec<StoredRule>,
    next_id: i64,
    path: PathBuf,
    mode: FirewallMode,
    profiles: SavedProfiles,
    network: Option<NetworkIdentity>,
    /// the profile in force, which decides which profile-tagged rules apply
    active: Option<String>,
    /// the last profile switch or mode change did not fully take, so the next
    /// network check runs it again even if nothing moved
    unsettled: bool,
    /// the user has been told that ask mode is holding Windows' DNS and DHCP
    network_held: bool,
    caps: crate::caps::CapStore,
    quotas: crate::quota::QuotaBook,
    feeds: crate::feeds::FeedBook,
    heuristics: iris_core::Heuristics,
    groups: Vec<iris_core::AppGroup>,
    /// the change last previewed, until it is made
    staged: Option<restore::Staged>,
    /// the filters of rules that could not be read at start-up. they stay in
    /// force until a restore replaces the rules
    leftover: Vec<u64>,
}

fn mode_path(rules: &Path) -> PathBuf {
    rules.with_file_name("mode.json")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SavedProfiles {
    #[serde(default)]
    profiles: Vec<Profile>,
    #[serde(default)]
    manual: Option<String>,
}

fn profiles_path(rules: &Path) -> PathBuf {
    rules.with_file_name("profiles.json")
}

fn load_profiles(rules: &Path) -> SavedProfiles {
    load_or_default(&profiles_path(rules), "network profiles")
}

#[cfg(all(has_platform, not(test)))]
fn current_network() -> Option<NetworkIdentity> {
    crate::platform::current_network()
}

#[cfg(any(not(has_platform), test))]
fn current_network() -> Option<NetworkIdentity> {
    None
}

/// whether a feed exception is an address or network. only those change the
/// firewall's feed filters; a domain exception only quiets domain-feed alerts
fn is_range_exception(entry: &str) -> bool {
    matches!(iris_core::feed::parse_exception(entry), Ok(iris_core::feed::Exception::Range(_)))
}

fn heuristics_path(rules: &Path) -> PathBuf {
    rules.with_file_name("heuristics.json")
}

fn groups_path(rules: &Path) -> PathBuf {
    rules.with_file_name("groups.json")
}

/// the saved suspicious-behaviour switches, or all on
fn load_heuristics(rules: &Path) -> iris_core::Heuristics {
    load_or_default(&heuristics_path(rules), "suspicious behaviour settings")
}

/// the saved mode, or the notify default on a fresh install. a damaged file
/// with no good backup falls back to ask: guessing notify could silently
/// downgrade a machine the user had set to ask or lockdown
fn load_mode(rules: &Path) -> FirewallMode {
    match load(&mode_path(rules), "firewall mode") {
        Loaded::Ok(mode) => mode,
        Loaded::Missing => FirewallMode::default(),
        Loaded::Corrupt => FirewallMode::Ask,
    }
}

impl RuleStore {
    /// load the rules and put them in force. `trusted` are the apps the user
    /// already accepted, permitted underneath the rules so ask mode does not
    /// cut off a machine's worth of software
    pub fn new(trusted: &[String]) -> anyhow::Result<Self> {
        Self::open_at(store_path(), trusted, crate::caps::CapStore::open, crate::quota::QuotaBook::open)
    }

    /// load the rules file at `path`, with its mode and profile files beside
    /// it. caps and quotas come from the given openers, called after the rules
    /// are in force, so tests can pass ones that touch nothing on the machine
    fn open_at(
        path: PathBuf,
        trusted: &[String],
        open_caps: fn() -> crate::caps::CapStore,
        open_quotas: fn() -> crate::quota::QuotaBook,
    ) -> anyhow::Result<Self> {
        let loaded = load::<Vec<Persisted>>(&path, "firewall rules");

        #[cfg(has_platform)]
        let mut wfp = Some(Wfp::open()?);
        // the wipe, the re-apply, the mode and the feed blocks are one
        // transaction (see `finish_start`), so a boot never has a moment with
        // the old filters gone and the new ones not yet in
        #[cfg(has_platform)]
        if let Some(w) = wfp.as_mut() {
            w.begin()?;
        }

        // a corrupt file is the one case we must not reset on: we cannot know the
        // intended rules, so leaving the last-good filters enforcing and starting
        // with an empty in-memory set is the fail-safe. otherwise wipe stale
        // filters and re-apply from the file (the single source of truth).
        let mut leftover = Vec::new();
        let persisted: Vec<Persisted> = match loaded {
            Loaded::Ok(v) => {
                #[cfg(has_platform)]
                if let Some(w) = wfp.as_mut() {
                    w.reset()?;
                }
                v
            }
            Loaded::Missing => {
                #[cfg(has_platform)]
                if let Some(w) = wfp.as_mut() {
                    w.reset()?;
                }
                Vec::new()
            }
            Loaded::Corrupt => {
                #[cfg(has_platform)]
                if let Some(w) = wfp.as_mut() {
                    leftover = w.adopt_catch_alls();
                }
                Vec::new()
            }
        };

        // honor ids already in the file so they stay stable across restarts, and
        // assign fresh ones only to legacy (id 0) entries
        let mut next_id = 1i64;
        for p in &persisted {
            next_id = next_id.max(p.id + 1);
        }
        let profiles = load_profiles(&path);
        let network = current_network();
        let active = active_profile(&profiles.profiles, profiles.manual.as_deref(), network.as_ref())
            .map(|profile| profile.name.clone());
        let mut rules = Vec::new();
        let now = now_ms();
        let mut dropped = false;
        for p in persisted {
            // a session rule ends with the engine run that made it, and a timed
            // rule that ran out while the engine was down is simply gone
            if p.rule.lifetime == RuleLifetime::UntilRestart || p.rule.lifetime.expired(now) {
                dropped = true;
                continue;
            }
            let id = if p.id > 0 {
                p.id
            } else {
                let x = next_id;
                next_id += 1;
                x
            };
            let filter_ids = if p.enabled && p.rule.applies_in(active.as_deref()) {
                #[cfg(has_platform)]
                {
                    match apply(wfp.as_mut(), &p.rule) {
                        Ok(ids) => ids,
                        Err(EngineError::NotFound(error)) => {
                            tracing::warn!(
                                app = %p.rule.app.0,
                                "rule deferred until the application returns: {error}"
                            );
                            Vec::new()
                        }
                        // the reset above already lifted every filter, so one
                        // refused rule must not stop the engine enforcing the rest
                        Err(error) => {
                            tracing::warn!(
                                app = %p.rule.app.0,
                                "rule deferred after it failed to apply: {error}"
                            );
                            Vec::new()
                        }
                    }
                }
            } else {
                Vec::new()
            };
            rules.push(StoredRule {
                id,
                rule: p.rule,
                filter_ids,
                enabled: p.enabled,
                blocked: None,
                overridden: None,
            });
        }

        let mode = load_mode(&path);
        let feeds = crate::feeds::FeedBook::open(path.with_file_name("feeds"));
        let heuristics = load_heuristics(&path);
        let groups = load_or_default(&groups_path(&path), "app groups");
        #[cfg(windows)]
        let unsettled = match wfp.as_mut() {
            Some(w) => {
                let profile = profiles.profiles.iter().find(|profile| Some(&profile.name) == active.as_ref());
                finish_start(w, trusted, effective_mode(mode, profile), feeds.enforced())?
            }
            None => false,
        };
        let mut store = RuleStore {
            #[cfg(has_platform)]
            wfp,
            rules,
            next_id,
            path,
            mode,
            profiles,
            network,
            active,
            unsettled,
            network_held: false,
            caps: open_caps(),
            quotas: open_quotas(),
            feeds,
            heuristics,
            groups,
            staged: None,
            leftover,
        };
        store.sync_throttles(now);
        // persist the drops above so a session rule cannot return on a crash.
        // only then: rewriting after a corrupt file would replace the fail-safe
        // with an empty rule set
        if dropped {
            store.save()?;
        }
        Ok(store)
    }

    /// the mode in force: the global choice, unless the active profile sets
    /// its own and the global choice is not lockdown
    pub fn mode(&self) -> FirewallMode {
        effective_mode(self.mode, self.active_profile())
    }

    fn active_profile(&self) -> Option<&Profile> {
        let name = self.active.as_deref()?;
        self.profiles.profiles.iter().find(|profile| profile.name == name)
    }

    /// switch how undecided apps are treated, or lock everything down, and
    /// remember it across restarts
    pub fn set_mode(&mut self, mode: FirewallMode) -> anyhow::Result<()> {
        self.enforce_mode(effective_mode(mode, self.active_profile()))?;
        self.mode = mode;
        write_with_backup(&mode_path(&self.path), &serde_json::to_vec(&mode)?)
    }

    /// bring the platform in line with the saved mode; run once at startup.
    /// a failure is retried on the next network check
    pub fn restore_mode(&mut self) -> anyhow::Result<()> {
        let result = self.enforce_mode(self.mode());
        self.unsettled = result.is_err();
        result
    }

    /// the network the last rule-loop probe saw
    pub fn network(&self) -> Option<NetworkIdentity> {
        self.network.clone()
    }

    pub fn heuristics(&self) -> iris_core::Heuristics {
        self.heuristics.clone()
    }

    /// switch suspicious-behaviour checks on or off, and keep the user's
    /// "this is fine" answers and auto-isolation choices. the server decides
    /// which changes need elevation
    pub fn set_heuristics(&mut self, heuristics: iris_core::Heuristics) -> anyhow::Result<()> {
        check_heuristics(&heuristics)?;
        write_with_backup(&heuristics_path(&self.path), &serde_json::to_vec(&heuristics)?)?;
        self.heuristics = heuristics;
        Ok(())
    }

    pub fn groups(&self) -> Vec<iris_core::AppGroup> {
        self.groups.clone()
    }

    pub fn set_groups(&mut self, groups: &[iris_core::AppGroup]) -> anyhow::Result<()> {
        let groups = iris_core::checked_groups(groups).map_err(anyhow::Error::msg)?;
        write_with_backup(&groups_path(&self.path), &serde_json::to_vec_pretty(&groups)?)?;
        self.groups = groups;
        Ok(())
    }

    pub fn feeds(&self) -> iris_core::FeedState {
        self.feeds.state()
    }

    /// the listed name and feed when an enabled domain feed lists `host` or a
    /// parent of it
    pub fn feed_domain_hit(&self, host: &str) -> Option<(String, String)> {
        self.feeds.domain_hit(host)
    }

    pub fn feed_lookup(&self, query: &str) -> anyhow::Result<iris_core::FeedLookup> {
        self.feeds.lookup(query)
    }

    pub fn feed_lookup_many(&self, queries: &[String]) -> anyhow::Result<Vec<Result<iris_core::FeedLookup, String>>> {
        self.feeds.lookup_many(queries)
    }

    /// add a list by URL. nothing is downloaded until the user imports it or
    /// the opt-in refresh runs, so there is nothing to apply yet
    pub fn add_custom_feed(&mut self, url: &str, kind: iris_core::FeedKind) -> anyhow::Result<()> {
        self.feeds.add_custom(url, kind).map(drop)
    }

    // shortcut: like import_feed, a removal the firewall then refuses stays
    // removed and its blocks lift at the next start; the caller shows the error
    pub fn remove_custom_feed(&mut self, id: &str) -> anyhow::Result<()> {
        self.feeds.remove_custom(id)?;
        self.apply_feeds()
    }

    /// the merged threat-feed blocks in force, as CIDR lines
    pub fn feed_ranges_text(&self) -> String {
        self.feeds.ranges().to_cidr_lines()
    }

    /// whether an enabled threat feed lists `ip`
    pub fn feed_hit(&self, ip: &std::net::IpAddr) -> bool {
        self.feeds.contains(ip)
    }

    // shortcut: a list the firewall refuses stays saved and applies at the next
    // start; the caller shows the error
    pub fn import_feed(&mut self, id: &str, text: &str, now_ms: u64) -> anyhow::Result<()> {
        self.feeds.import(id, text, now_ms)?;
        self.apply_feeds()
    }

    /// a switch the firewall could not apply is put back, so Settings never
    /// shows a feed off while its filters still block
    pub fn set_feed_enabled(&mut self, id: &str, enabled: bool) -> anyhow::Result<()> {
        self.feeds.set_enabled(id, enabled)?;
        self.apply_feeds().inspect_err(|_| {
            let _ = self.feeds.set_enabled(id, !enabled);
        })
    }

    /// stop blocking an address, network or domain whatever the feeds say.
    /// undone if the firewall refuses the rebuilt filters, unless it was
    /// already an exception
    pub fn add_feed_exception(&mut self, entry: &str) -> anyhow::Result<()> {
        if !self.feeds.add_exception(entry)? || !is_range_exception(entry) {
            return Ok(());
        }
        self.apply_feeds().inspect_err(|_| {
            let _ = self.feeds.remove_exception(entry);
        })
    }

    pub fn remove_feed_exception(&mut self, entry: &str) -> anyhow::Result<()> {
        if !self.feeds.remove_exception(entry)? {
            anyhow::bail!("{} is not an exception", entry.trim());
        }
        if !is_range_exception(entry) {
            return Ok(());
        }
        self.apply_feeds().inspect_err(|_| {
            let _ = self.feeds.add_exception(entry);
        })
    }

    /// block an address or network for every app, or lift that block. put
    /// back if the firewall refuses the rebuilt filters
    pub fn set_address_block(&mut self, entry: &str, blocked: bool) -> anyhow::Result<()> {
        if !self.feeds.set_blocked(entry, blocked)? {
            return Ok(());
        }
        self.apply_feeds().inspect_err(|_| {
            let _ = self.feeds.set_blocked(entry, !blocked);
        })
    }

    pub fn set_feed_refresh(&mut self, enabled: bool) -> anyhow::Result<()> {
        self.feeds.set_auto_refresh(enabled)
    }

    pub fn feeds_due(&self, now_ms: u64) -> Vec<crate::feeds::Source> {
        self.feeds.due(now_ms)
    }

    /// take in the downloads the caller made outside the lock, then rebuild
    /// the feed filters once for the whole batch. a download whose feed was
    /// removed or re-pointed meanwhile (a custom id can be reused) is dropped
    pub fn feeds_refreshed(&mut self, downloads: Vec<(crate::feeds::Source, Result<String, String>)>, now_ms: u64) -> anyhow::Result<()> {
        let mut imported = false;
        for (feed, downloaded) in downloads {
            if self.feeds.source(&feed.id).ok().map(|current| current.url) != Some(feed.url) {
                continue;
            }
            match self.feeds.refreshed(&feed.id, downloaded, now_ms) {
                Ok(()) => {
                    imported = true;
                    tracing::info!(feed = %feed.id, "threat feed refreshed");
                }
                Err(error) => tracing::warn!(feed = %feed.id, "threat feed refresh failed, keeping the last list: {error}"),
            }
        }
        if imported {
            self.apply_feeds()?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn apply_feeds(&mut self) -> anyhow::Result<()> {
        let Some(wfp) = self.wfp.as_mut() else {
            anyhow::bail!("firewall enforcement is unavailable");
        };
        wfp.set_feed_blocks(self.feeds.enforced())?;
        Ok(())
    }

    pub fn caps(&self) -> Vec<iris_core::RateCap> {
        self.caps.list()
    }

    pub fn set_cap(
        &mut self,
        app: iris_core::AppId,
        up_bytes_per_sec: Option<u64>,
        down_bytes_per_sec: Option<u64>,
    ) -> anyhow::Result<()> {
        self.caps.set(app, up_bytes_per_sec, down_bytes_per_sec)
    }

    pub fn quotas(&self, now_ms: u64) -> Vec<Quota> {
        self.quotas.list(now_ms)
    }

    /// set or clear an app's quota, or the machine's with no app, lifting any
    /// block or throttle the old quota put in force
    pub fn set_quota(&mut self, app: Option<AppId>, limit: Option<QuotaLimit>) -> anyhow::Result<()> {
        let lifted = self.quotas.set(app, limit)?;
        self.sync_throttles(now_ms());
        for id in lifted {
            self.remove(id)?;
        }
        Ok(())
    }

    /// count quota use, block or slow the apps that spent theirs, lift the
    /// throttles whose period ended, and return the alerts to raise. `usage`
    /// sums bytes over `[from, to)`
    pub fn check_quotas(&mut self, now_ms: u64, usage: impl Fn(Option<&AppId>, u64, u64) -> u64) -> Vec<AlertKind> {
        let reached = self.quotas.check(now_ms, crate::quota::utc_offset_ms, usage);
        let alerts = reached
            .into_iter()
            .map(|reached| {
                let blocks = reached.percent >= 100 && reached.limit.action == QuotaAction::Block;
                if let Some(app) = reached.app.as_ref().filter(|_| blocks) {
                    self.block_for_quota(app, reached.until_ms);
                }
                AlertKind::Watch { detail: None, reason: WatchReason::Quota, app: reached.app.clone(), message: reached.message() }
            })
            .collect();
        self.sync_throttles(now_ms);
        alerts
    }

    /// lay the throttle of every spent throttle quota over the app's own caps,
    /// and lift the ones whose quota changed or whose period ended
    fn sync_throttles(&mut self, now_ms: u64) {
        let wanted = self.quotas.throttles(now_ms, crate::quota::utc_offset_ms);
        self.caps.throttle(wanted);
    }

    /// block an app both ways until its quota period ends. the full port range
    /// gives the block its own slot, so it neither replaces the user's own rule
    /// for the app nor loses to it
    fn block_for_quota(&mut self, app: &AppId, until_ms: u64) {
        let mut ids = Vec::new();
        for direction in [Direction::Outbound, Direction::Inbound] {
            let rule = Rule {
                app: app.clone(),
                direction,
                action: RuleAction::Block,
                label: Some(QUOTA_NOTE.into()),
                scope: RuleScope { ports: Some(PortRange { start: 0, end: u16::MAX }), ..RuleScope::default() },
                lifetime: RuleLifetime::Until { at_ms: until_ms },
                profile: None,
            };
            match self.add(rule) {
                Ok(stored) => ids.push(stored.id),
                Err(error) => tracing::warn!(app = %app.0, "could not block an app over its quota: {error}"),
            }
        }
        self.quotas.record_blocks(app, ids);
    }

    /// keep upload caps on the interface the default route uses
    pub fn follow_route(&mut self) {
        self.caps.follow_route();
    }

    /// point download caps at the capped apps' live connections, returning an
    /// alert when they pause for an anti-cheat, resume after it or can't be set
    pub fn follow_flows(&mut self, apps: &[iris_core::AppSample]) -> Option<AlertKind> {
        self.caps.follow_flows(apps)
    }

    /// unload the download driver before the engine exits
    #[cfg(windows)]
    pub fn release_download_caps(&mut self) {
        self.caps.release_downloads();
    }

    pub fn profile_state(&self) -> ProfileState {
        ProfileState {
            profiles: self.profiles.profiles.clone(),
            manual: self.profiles.manual.clone(),
            active: self.active.clone(),
            network: self.network.clone(),
            mode: self.mode(),
        }
    }

    /// replace the profile list and the manual choice, then re-evaluate
    pub fn set_profiles(&mut self, profiles: Vec<Profile>, manual: Option<String>) -> anyhow::Result<()> {
        check_profiles(&profiles)?;
        let saved = SavedProfiles { profiles, manual };
        write_with_backup(&profiles_path(&self.path), &serde_json::to_vec_pretty(&saved)?)?;
        self.profiles = saved;
        self.settle_profile()
    }

    /// note the network now in use; switches profile when it changed which one
    /// applies, and finishes a switch that did not fully take
    pub fn observe_network(&mut self, network: Option<NetworkIdentity>) -> anyhow::Result<()> {
        if network != self.network {
            tracing::info!(
                network = network.as_ref().map_or("none", |network| network.label.as_str()),
                "network changed"
            );
            self.network = network;
        } else if !self.unsettled {
            return Ok(());
        }
        self.settle_profile()
    }

    /// recompute the active profile and, when it moved, enforce exactly the
    /// rules that belong to it and its mode
    fn settle_profile(&mut self) -> anyhow::Result<()> {
        let active = active_profile(
            &self.profiles.profiles,
            self.profiles.manual.as_deref(),
            self.network.as_ref(),
        )
        .map(|profile| profile.name.clone());
        let mode_before = self.mode();
        let switched = active != self.active;
        if switched {
            tracing::info!(profile = active.as_deref().unwrap_or("none"), "network profile active");
            self.active = active;
        }
        let mode = self.mode();
        if switched || self.unsettled || mode != mode_before {
            // enforce the mode even when a rule failed, so a stricter profile
            // still takes hold
            let synced = self.sync_profile_rules();
            let enforced = self.enforce_mode(mode);
            self.unsettled = synced.is_err() || enforced.is_err();
            synced?;
            enforced?;
        }
        Ok(())
    }

    fn sync_profile_rules(&mut self) -> anyhow::Result<()> {
        let mut failure = None;
        for index in 0..self.rules.len() {
            let stored = &self.rules[index];
            let wanted = stored.enabled && stored.rule.applies_in(self.active.as_deref());
            let applied = !stored.filter_ids.is_empty();
            if wanted && !applied {
                let rule = stored.rule.clone();
                match self.apply_rule(&rule) {
                    Ok(ids) => self.rules[index].filter_ids = ids,
                    // the app is gone; the deferred retry picks it up later
                    Err(error) if is_not_found(&error) => {}
                    // the deferred retry keeps trying it too
                    Err(error) => {
                        tracing::warn!(app = %rule.app.0, "rule deferred after it failed to apply: {error}");
                    }
                }
            } else if !wanted && applied {
                let ids = self.rules[index].filter_ids.clone();
                match self.unapply(&ids) {
                    Ok(()) => self.rules[index].filter_ids.clear(),
                    // keep going so one stuck filter does not hold back the rest
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    #[cfg(windows)]
    fn enforce_mode(&mut self, mode: FirewallMode) -> anyhow::Result<()> {
        if mode != FirewallMode::Ask {
            // held again after a later switch to ask is news again
            self.network_held = false;
        }
        let Some(wfp) = self.wfp.as_mut() else {
            anyhow::bail!("firewall enforcement is unavailable");
        };
        enforce(wfp, mode)
    }

    /// drop timed rules whose time is up; returns how many went
    pub fn expire(&mut self, now_ms: u64) -> anyhow::Result<usize> {
        let expired: Vec<i64> = self
            .rules
            .iter()
            .filter(|stored| stored.rule.lifetime.expired(now_ms))
            .map(|stored| stored.id)
            .collect();
        for id in &expired {
            self.remove(*id)?;
        }
        Ok(expired.len())
    }

    /// the rules as shown to the user, each with the rule that overrides it
    /// under the active profile
    pub fn list(&self) -> Vec<StoredRule> {
        self.rules
            .iter()
            .map(|stored| StoredRule {
                overridden: iris_core::overridden(stored, &self.rules, self.active.as_deref()),
                ..stored.clone()
            })
            .collect()
    }

    /// the drops in `by_filter`, added up per rule. lockdown, ask mode and the
    /// threat feeds drop through filters no rule owns, so theirs fall away
    pub fn blocks_by_rule(&self, by_filter: &HashMap<u64, BlockCount>) -> Vec<(i64, BlockCount)> {
        self.rules
            .iter()
            .filter_map(|stored| {
                let blocks = stored.filter_ids.iter().filter_map(|id| by_filter.get(id)).copied();
                let total = blocks.reduce(|a, b| BlockCount { count: a.count + b.count, last_ms: a.last_ms.max(b.last_ms) })?;
                Some((stored.id, total))
            })
            .collect()
    }

    /// apply enabled rules that have no filters yet; returns how many took, or
    /// the first error after trying them all
    #[cfg(has_platform)]
    pub fn retry_deferred(&mut self) -> anyhow::Result<usize> {
        let pending: Vec<(usize, Rule)> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, stored)| {
                stored.enabled
                    && stored.filter_ids.is_empty()
                    && stored.rule.applies_in(self.active.as_deref())
            })
            .map(|(index, stored)| (index, stored.rule.clone()))
            .collect();
        let mut restored = 0;
        let mut failure = None;
        for (index, rule) in pending {
            match apply(self.wfp.as_mut(), &rule) {
                Ok(ids) => {
                    self.rules[index].filter_ids = ids;
                    restored += 1;
                }
                Err(EngineError::NotFound(_)) => {}
                // keep going so one rule that cannot apply does not hold back the rest
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        match failure {
            Some(error) => Err(error.into()),
            None => Ok(restored),
        }
    }

    /// try again to permit Windows' DNS and DHCP when ask mode went on without
    /// them. nothing else would: a held DHCP means no network change to react
    /// to. the first failure returns a message for the user, later ones are quiet
    #[cfg(has_platform)]
    fn retry_network_permits(&mut self) -> Option<String> {
        // lockdown keeps ask mode underneath, but holds DNS and DHCP on purpose
        if self.mode() != FirewallMode::Ask {
            return None;
        }
        let Some(wfp) = self.wfp.as_mut().filter(|wfp| wfp.network_permits_missing()) else {
            self.network_held = false;
            return None;
        };
        match wfp.permit_network() {
            Ok(()) => {
                tracing::info!("ask mode now permits Windows DNS and DHCP");
                self.network_held = false;
                None
            }
            Err(_) if self.network_held => None,
            Err(error) => {
                self.network_held = true;
                Some(format!(
                    "could not let Windows look up names (DNS) and renew this PC's address (DHCP) in Ask mode, so both \
                     are held. It keeps trying. If the internet stops working, switch the firewall mode, or the \
                     active profile's, to Allow and notify. ({error})"
                ))
            }
        }
    }

    /// the periodic upkeep: follow the network and the default route, drop
    /// timed rules whose time is up and retry the deferred ones
    #[cfg(has_platform)]
    pub fn tend(&mut self, network: Option<NetworkIdentity>, now_ms: u64) {
        if let Err(error) = self.observe_network(network) {
            tracing::warn!("could not switch network profile: {error}");
        }
        if let Some(wfp) = self.wfp.as_mut() {
            wfp.retry_prompts();
        }
        if let Some(message) = self.retry_network_permits() {
            crate::durable::note(message);
        }
        self.follow_route();
        match self.expire(now_ms) {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "removed expired firewall rules"),
            Err(error) => tracing::warn!("could not remove expired firewall rules: {error}"),
        }
        match self.retry_deferred() {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "restored deferred firewall rules"),
            Err(error) => tracing::warn!("could not retry deferred firewall rules: {error}"),
        }
    }

    /// the stream of connections held or denied pending a user decision: the
    /// classify-drop subscription behind ask mode. the service turns each one
    /// into a prompt.
    #[cfg(has_platform)]
    pub fn take_pending_receiver(
        &mut self,
    ) -> Option<std::sync::mpsc::Receiver<crate::platform::PendingConnection>> {
        self.wfp
            .as_mut()
            .and_then(Wfp::take_denied_receiver)
    }

    /// every connection an iris filter dropped, for the blocked log
    #[cfg(windows)]
    pub fn take_blocked_receiver(
        &mut self,
    ) -> Option<std::sync::mpsc::Receiver<crate::platform::PendingConnection>> {
        self.wfp.as_mut().and_then(Wfp::take_blocked_receiver)
    }

    /// whether an application with no decision yet is denied until the user
    /// answers, rather than allowed and reported afterwards
    #[cfg(has_platform)]
    pub fn ask_mode(&self) -> bool {
        self.wfp
            .as_ref()
            .is_some_and(Wfp::ask_mode_active)
    }

    /// add (or replace) a rule for an app, direction, and scope and enforce it
    /// now. a replaced rule's note carries over unless the new one has its own,
    /// and so does its id when the action is the same, which keeps its count
    pub fn add(&mut self, rule: Rule) -> anyhow::Result<StoredRule> {
        if rule.scope.remote.is_some_and(|cidr| !cidr.is_valid()) {
            anyhow::bail!("the address range's prefix is wider than the address");
        }
        // take each rule in the slot out of force before dropping it, so a
        // failure leaves the store matching what the firewall enforces
        let mut replaced = Vec::new();
        while let Some(pos) = self.rules.iter().position(|r| r.rule.same_slot(&rule)) {
            let ids = self.rules[pos].filter_ids.clone();
            if let Err(error) = self.unapply(&ids) {
                self.put_back(replaced);
                return Err(error);
            }
            replaced.push(self.rules.remove(pos));
        }
        // a user's rule can land in the slot of a block iris made: it must not
        // pass for one, nor go when the quota book lifts its blocks by id
        let users = || replaced.iter().filter(|old| !old.rule.made_by_iris());
        let label = rule.label.as_deref().and_then(clean_note).or_else(|| users().find_map(|old| old.rule.label.clone()));
        let kept = users().find(|old| old.rule.action == rule.action).map(|old| old.id);
        let rule = Rule { label, ..rule };

        let id = kept.unwrap_or(self.next_id);
        self.next_id = self.next_id.max(id + 1);
        let filter_ids = if rule.applies_in(self.active.as_deref()) {
            match self.apply_rule(&rule) {
                Ok(ids) => ids,
                Err(error) => {
                    self.put_back(replaced);
                    return Err(error);
                }
            }
        } else {
            Vec::new()
        };
        let stored = StoredRule {
            id,
            rule,
            filter_ids,
            enabled: true,
            blocked: None,
            overridden: None,
        };
        self.rules.push(stored.clone());
        self.save()?;
        Ok(stored)
    }

    /// carry the user's blocks and app groups over to `app`, seen for the first
    /// time, when it is a newer version of an app in `known` or with a rule.
    /// allows stay behind: a folder's name does not prove who made the program
    /// in it. true when a block was copied, false when no version has one, and
    /// none when this is no update or a block stayed with another version
    pub fn follow_update(&mut self, app: &AppId, known: &[AppId]) -> Option<bool> {
        let (shape, version) = app.versioned()?;
        let version_of = |other: &AppId| other.versioned().filter(|(other, _)| *other == shape).map(|(_, version)| version);
        let ruled = || self.rules.iter().map(|stored| &stored.rule.app);
        // the user ruled on it already. a timed block iris made is no such ruling
        if self.rules.iter().any(|stored| stored.rule.app == *app && !stored.rule.made_by_iris()) {
            return None;
        }
        let versions = known.iter().chain(ruled()).filter_map(|other| Some((version_of(other)?, other)));
        let last = versions.filter(|(other, _)| *other < version).max()?.1.clone();

        let blocks = self.rules.iter().filter(|stored| stored.rule.action == RuleAction::Block);
        let any_blocked = blocks.clone().any(|stored| version_of(&stored.rule.app).is_some());
        let copies: Vec<Rule> = blocks
            .filter(|stored| stored.enabled && stored.rule.app == last && !stored.rule.made_by_iris())
            .map(|stored| Rule { app: app.clone(), ..stored.rule.clone() })
            .collect();
        let copied = !copies.is_empty();
        for rule in copies {
            let filter_ids = if let Some(timed) = self.rules.iter().position(|stored| stored.rule.same_slot(&rule)) {
                // iris isolated it before it got here: the same filters now stay for good
                self.rules.remove(timed).filter_ids
            } else if rule.applies_in(self.active.as_deref()) {
                self.apply_rule(&rule).unwrap_or_else(|error| {
                    // the deferred retry keeps trying it
                    tracing::warn!(app = %app.0, "a block copied to an updated app is deferred: {error}");
                    Vec::new()
                })
            } else {
                Vec::new()
            };
            self.rules.push(StoredRule { id: self.next_id, rule, filter_ids, enabled: true, blocked: None, overridden: None });
            self.next_id += 1;
        }
        if copied {
            if let Err(error) = self.save() {
                crate::durable::note(format!("blocks the new version of {}, but could not save that: {error}", app.file_name()));
            }
        }
        if self.groups.iter().any(|group| group.apps.contains(&last)) {
            let mut groups = self.groups.clone();
            groups.iter_mut().filter(|group| group.apps.contains(&last)).for_each(|group| group.apps.push(app.clone()));
            if let Err(error) = self.set_groups(&groups) {
                crate::durable::note(format!("could not add the new version of {} to its app groups: {error}", app.file_name()));
            }
        }
        (copied || !any_blocked).then_some(copied)
    }

    /// whether a block rule in force covers this connection
    pub fn blocks(&self, app: &AppId, direction: Direction, remote: &iris_core::Endpoint) -> bool {
        self.rules.iter().any(|stored| {
            let rule = &stored.rule;
            !stored.filter_ids.is_empty()
                && rule.action == RuleAction::Block
                && rule.app == *app
                && rule.direction == direction
                && rule.scope.matches(remote)
        })
    }

    /// re-enforce the rules a failed replace already took out, so the failure
    /// leaves the rule set as it was
    fn put_back(&mut self, replaced: Vec<StoredRule>) {
        for mut stored in replaced {
            if !stored.filter_ids.is_empty() {
                let rule = stored.rule.clone();
                stored.filter_ids = match self.apply_rule(&rule) {
                    Ok(ids) => ids,
                    Err(error) => {
                        tracing::warn!(app = %rule.app.0, "rule deferred after a failed replace: {error}");
                        Vec::new()
                    }
                };
            }
            self.rules.push(stored);
        }
    }

    /// remove a rule; returns whether a rule with that id existed, so the caller
    /// can tell the UI the truth instead of a blanket success
    pub fn remove(&mut self, id: i64) -> anyhow::Result<bool> {
        let Some(pos) = self.rules.iter().position(|r| r.id == id) else {
            return Ok(false);
        };
        let ids = self.rules[pos].filter_ids.clone();
        self.unapply(&ids)?;
        self.rules.remove(pos);
        self.save()?;
        Ok(true)
    }

    pub fn set_enabled(&mut self, id: i64, enabled: bool) -> anyhow::Result<Option<StoredRule>> {
        let Some(pos) = self.rules.iter().position(|r| r.id == id) else {
            return Ok(None);
        };
        if enabled && !self.rules[pos].enabled {
            let rule = self.rules[pos].rule.clone();
            if rule.applies_in(self.active.as_deref()) {
                self.rules[pos].filter_ids = self.apply_rule(&rule)?;
            }
            self.rules[pos].enabled = true;
        } else if !enabled && self.rules[pos].enabled {
            let ids = self.rules[pos].filter_ids.clone();
            self.unapply(&ids)?;
            self.rules[pos].filter_ids.clear();
            self.rules[pos].enabled = false;
        }
        self.save()?;
        Ok(Some(self.rules[pos].clone()))
    }

    /// save a rule's note, or clear it with none, leaving the firewall alone.
    /// the old note is put back if the save fails
    pub fn set_note(&mut self, id: i64, note: Option<String>) -> anyhow::Result<()> {
        let Some(pos) = self.rules.iter().position(|r| r.id == id) else {
            anyhow::bail!("no rule with that id");
        };
        let note = note.as_deref().and_then(clean_note);
        let old = std::mem::replace(&mut self.rules[pos].rule.label, note);
        self.save().inspect_err(|_| self.rules[pos].rule.label = old)
    }

    fn apply_rule(&mut self, rule: &Rule) -> anyhow::Result<Vec<u64>> {
        #[cfg(has_platform)]
        {
            Ok(apply(self.wfp.as_mut(), rule)?)
        }
    }

    fn unapply(&mut self, ids: &[u64]) -> anyhow::Result<()> {
        #[cfg(has_platform)]
        {
            if let Some(w) = self.wfp.as_mut() {
                w.remove(ids)?;
            }
        }
        Ok(())
    }

    fn save(&self) -> anyhow::Result<()> {
        write_with_backup(&self.path, &persisted(&self.rules)?)
    }
}

/// the rules file's text
fn persisted(rules: &[StoredRule]) -> anyhow::Result<Vec<u8>> {
    let rules: Vec<Persisted> =
        rules.iter().map(|stored| Persisted { id: stored.id, rule: stored.rule.clone(), enabled: stored.enabled }).collect();
    Ok(serde_json::to_vec_pretty(&rules)?)
}

fn check_heuristics(heuristics: &iris_core::Heuristics) -> anyhow::Result<()> {
    anyhow::ensure!(heuristics.fine.len() <= iris_core::FINE_MAX, "at most {} apps can be marked fine", iris_core::FINE_MAX);
    Ok(())
}

fn check_profiles(profiles: &[Profile]) -> anyhow::Result<()> {
    let mut names = std::collections::HashSet::new();
    for profile in profiles {
        anyhow::ensure!(!profile.name.trim().is_empty(), "a profile needs a name");
        anyhow::ensure!(names.insert(profile.name.as_str()), "two profiles are named {}", profile.name);
    }
    Ok(())
}

#[cfg(windows)]
fn enforce(wfp: &mut Wfp, mode: FirewallMode) -> anyhow::Result<()> {
    // lockdown leaves ask in place underneath, so leaving it lands back on
    // the safer of the two
    wfp.set_ask_mode(mode != FirewallMode::Notify)?;
    wfp.set_lockdown(mode == FirewallMode::Lockdown)?;
    Ok(())
}

/// the rest of start-up's firewall work, inside the transaction the reset
/// began: permit the apps already accepted, put the saved mode and the feed
/// blocks back, then commit, so the old filters give way to the new in one
/// step. a failed commit leaves the old filters in force and fails the start,
/// for the service manager to retry. true when the mode did not take, for
/// the next network check to retry
#[cfg(windows)]
fn finish_start(wfp: &mut Wfp, trusted: &[String], mode: FirewallMode, feeds: &iris_core::ThreatRanges) -> anyhow::Result<bool> {
    wfp.trust_apps(trusted);
    let unsettled = match enforce(wfp, mode) {
        Ok(()) => false,
        Err(error) => {
            tracing::error!(mode = mode.as_str(), "firewall mode unavailable: {error}");
            true
        }
    };
    if let Err(error) = wfp.set_feed_blocks(feeds) {
        tracing::error!("threat feeds are not enforced: {error}");
    }
    wfp.commit()?;
    Ok(unsettled)
}

#[cfg(has_platform)]
fn apply(wfp: Option<&mut Wfp>, rule: &Rule) -> iris_core::EngineResult<Vec<u64>> {
    match wfp {
        Some(w) => w.apply(rule.app.as_str(), rule.direction, rule.action, &rule.scope),
        None => Err(iris_core::EngineError::NotInitialized),
    }
}

fn is_not_found(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref::<EngineError>(), Some(EngineError::NotFound(_)))
}

use iris_core::now_ms;

fn store_path() -> PathBuf {
    crate::paths::rules_file()
}

#[cfg(all(test, has_platform))]
mod fake {
    use iris_core::{Direction, EngineError, EngineResult, RuleAction, RuleScope};
    use std::collections::BTreeSet;

    /// the platform firewall as the rule store sees it, kept in memory: it
    /// hands out filter ids, tracks which are live, treats an app path
    /// containing "missing" as gone from disk, and always refuses one
    /// containing "broken"
    #[derive(Default)]
    pub struct Wfp {
        next: u64,
        pub live: BTreeSet<u64>,
        /// make every remove fail without touching the live set
        pub fail_remove: bool,
        /// make the next apply fail, then work again
        pub fail_next_apply: bool,
        /// make set_ask_mode and set_lockdown fail before changing anything
        #[cfg(windows)]
        pub fail_mode: bool,
        #[cfg(windows)]
        ask: bool,
        /// make the DNS and DHCP permits fail, while ask mode still goes on
        pub fail_permits: bool,
        permits: bool,
        /// how many merged ranges the threat-feed filters carry
        #[cfg(windows)]
        pub feed_ranges: usize,
        /// make the next set_feed_blocks fail, then work again
        #[cfg(windows)]
        pub fail_next_feed_blocks: bool,
        /// make every commit fail, undoing the transaction
        pub fail_commit: bool,
        /// the filters and switches as they stood when a transaction began
        before: Option<(BTreeSet<u64>, bool, bool, usize)>,
    }

    impl Wfp {
        pub fn open() -> EngineResult<Wfp> {
            Ok(Wfp::default())
        }

        pub fn reset(&mut self) -> EngineResult<()> {
            self.live.clear();
            Ok(())
        }

        pub fn begin(&mut self) -> EngineResult<()> {
            self.before = Some((self.live.clone(), self.ask, self.permits, self.feed_ranges));
            Ok(())
        }

        pub fn commit(&mut self) -> EngineResult<()> {
            if self.fail_commit {
                self.abort();
                return Err(EngineError::Os("commit refused".into()));
            }
            self.before = None;
            Ok(())
        }

        pub fn abort(&mut self) {
            if let Some(before) = self.before.take() {
                (self.live, self.ask, self.permits, self.feed_ranges) = before;
            }
        }

        pub fn adopt_catch_alls(&mut self) -> Vec<u64> {
            Vec::new()
        }

        pub fn retry_prompts(&mut self) {}

        pub fn apply(
            &mut self,
            path: &str,
            _direction: Direction,
            _action: RuleAction,
            _scope: &RuleScope,
        ) -> EngineResult<Vec<u64>> {
            if std::mem::take(&mut self.fail_next_apply) {
                return Err(EngineError::Os("apply refused".into()));
            }
            if path.contains("missing") {
                return Err(EngineError::NotFound(path.to_string()));
            }
            if path.contains("broken") {
                return Err(EngineError::Os(format!("refused {path}")));
            }
            self.next += 1;
            self.live.insert(self.next);
            Ok(vec![self.next])
        }

        pub fn remove(&mut self, filter_ids: &[u64]) -> EngineResult<()> {
            if self.fail_remove {
                return Err(EngineError::Os("remove refused".into()));
            }
            for id in filter_ids {
                self.live.remove(id);
            }
            Ok(())
        }

        #[cfg(windows)]
        pub fn set_ask_mode(&mut self, enabled: bool) -> EngineResult<()> {
            if self.fail_mode {
                return Err(EngineError::Os("mode refused".into()));
            }
            self.ask = enabled;
            self.permits = enabled && !self.fail_permits;
            Ok(())
        }

        pub fn network_permits_missing(&self) -> bool {
            self.ask && !self.permits
        }

        pub fn permit_network(&mut self) -> EngineResult<()> {
            if self.fail_permits {
                return Err(EngineError::Os("permits refused".into()));
            }
            self.permits = true;
            Ok(())
        }

        #[cfg(windows)]
        pub fn set_lockdown(&mut self, _enabled: bool) -> EngineResult<()> {
            if self.fail_mode {
                return Err(EngineError::Os("mode refused".into()));
            }
            Ok(())
        }

        #[cfg(windows)]
        pub fn ask_mode_active(&self) -> bool {
            self.ask
        }

        #[cfg(windows)]
        pub fn set_feed_blocks(&mut self, ranges: &iris_core::ThreatRanges) -> EngineResult<()> {
            if std::mem::take(&mut self.fail_next_feed_blocks) {
                return Err(EngineError::Os("feed blocks refused".into()));
            }
            self.feed_ranges = ranges.len();
            Ok(())
        }

        #[cfg(windows)]
        pub fn take_denied_receiver(
            &mut self,
        ) -> Option<std::sync::mpsc::Receiver<crate::platform::PendingConnection>> {
            None
        }

        #[cfg(windows)]
        pub fn take_blocked_receiver(
            &mut self,
        ) -> Option<std::sync::mpsc::Receiver<crate::platform::PendingConnection>> {
            None
        }

        #[cfg(windows)]
        pub fn trust_apps(&mut self, _paths: &[String]) {}

    }
}

#[cfg(all(test, has_platform))]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-rules-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(crate) fn open(dir: &Path) -> RuleStore {
        RuleStore::open_at(dir.join("rules.json"), &[], crate::caps::CapStore::empty, crate::quota::QuotaBook::default)
            .unwrap()
    }

    fn rule(path: &str) -> Rule {
        Rule {
            app: AppId::from_path(path),
            direction: Direction::Outbound,
            action: RuleAction::Allow,
            label: None,
            scope: RuleScope::default(),
            lifetime: RuleLifetime::Permanent,
            profile: None,
        }
    }

    fn profile(name: &str) -> Profile {
        Profile { name: name.into(), networks: Vec::new(), mode: None }
    }

    fn write_rules(dir: &Path, rules: &[(i64, Rule)]) {
        let persisted: Vec<Persisted> = rules
            .iter()
            .map(|(id, rule)| Persisted { id: *id, rule: rule.clone(), enabled: true })
            .collect();
        std::fs::write(dir.join("rules.json"), serde_json::to_vec(&persisted).unwrap()).unwrap();
    }

    fn live(store: &RuleStore) -> Vec<u64> {
        store.wfp.as_ref().unwrap().live.iter().copied().collect()
    }

    fn firewall(store: &mut RuleStore) -> &mut Wfp {
        store.wfp.as_mut().unwrap()
    }

    #[test]
    fn the_newest_versions_blocks_and_groups_follow_an_update_but_not_its_allows() {
        let dir = scratch("follow-update");
        let mut store = open(&dir);
        let version = |n: &str| AppId::from_path(&format!(r"C:\Users\me\chat\app-{n}\chat.exe"));
        let block = |n: &str| Rule { action: RuleAction::Block, label: Some("no chat".into()), app: version(n), ..rule("") };
        store.add(block("1.9.0")).unwrap();
        store.add(Rule { direction: Direction::Inbound, action: RuleAction::Allow, ..block("1.9.0") }).unwrap();
        store.set_groups(&[iris_core::AppGroup { name: "Work".into(), apps: vec![version("1.9.0")] }]).unwrap();
        let ruled = |store: &RuleStore, n: &str| -> Vec<Rule> {
            store.list().into_iter().map(|stored| stored.rule).filter(|rule| rule.app == version(n)).collect()
        };

        // 1.9.0 is known from its rules alone, as a blocked app may never have been online
        assert_eq!(store.follow_update(&version("1.10.0"), &[]), Some(true));
        assert_eq!(ruled(&store, "1.10.0"), [block("1.10.0")]);
        assert_eq!(store.groups()[0].apps.len(), 2);
        assert_eq!(live(&store).len(), 3, "in force now");

        // the user opens 1.10.0, so 1.11.0 starts open. 1.9.0 is still blocked, so that is not kept quiet
        let copied = store.list().into_iter().find(|stored| stored.rule.app == version("1.10.0")).unwrap();
        store.remove(copied.id).unwrap();
        assert_eq!(store.follow_update(&version("1.11.0"), &[version("1.10.0")]), None);
        assert!(ruled(&store, "1.11.0").is_empty());

        // the version right before it decides, not a newer one kept beside it
        assert_eq!(store.follow_update(&version("1.9.1"), &[version("1.10.0")]), Some(true));
        // an older version, another app and one with rules of its own are no update
        let other = AppId::from_path(r"C:\Users\me\chat\app-2.0.0\other.exe");
        for app in [version("1.8.0"), other, version("1.9.0")] {
            assert_eq!(store.follow_update(&app, &[version("1.10.0")]), None, "{app:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paused_blocks_and_those_iris_made_stay_with_the_old_version() {
        let dir = scratch("follow-update-paused");
        let mut store = open(&dir);
        let [old, new] = ["1.0", "1.1"].map(|n| AppId::from_path(&format!(r"C:\apps\{n}\sync.exe")));
        let paused = store.add(Rule { action: RuleAction::Block, app: old.clone(), ..rule("") }).unwrap();
        store.set_enabled(paused.id, false).unwrap();
        store.block_for_quota(&old, u64::MAX);
        assert_eq!(store.follow_update(&new, &[]), None);
        assert!(store.list().iter().all(|stored| stored.rule.app == old));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_followed_block_outlasts_an_isolation_that_came_first() {
        let dir = scratch("follow-update-isolated");
        let mut store = open(&dir);
        let [old, new] = ["1.0", "1.1"].map(|n| AppId::from_path(&format!(r"C:\apps\{n}\sync.exe")));
        store.add(Rule::block_outbound(old)).unwrap();
        crate::respond::isolate(&mut store, &new, 1_000).unwrap();
        assert_eq!(store.follow_update(&new, &[]), Some(true));
        assert_eq!(live(&store).len(), 3, "the outbound copy took over the isolation's filter");
        store.expire(u64::MAX).unwrap();
        let left: Vec<Rule> = store.list().into_iter().map(|stored| stored.rule).filter(|rule| rule.app == new).collect();
        assert_eq!(left, [Rule::block_outbound(new)]);
        assert_eq!(live(&store).len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_followed_block_that_fails_to_apply_is_kept_and_retried() {
        let dir = scratch("follow-update-refused");
        let mut store = open(&dir);
        let [old, new] = ["1.0", "1.1"].map(|n| AppId::from_path(&format!(r"C:\apps\{n}\sync.exe")));
        store.add(Rule::block_outbound(old.clone())).unwrap();
        store.add(Rule::new(old, Direction::Inbound, RuleAction::Block)).unwrap();
        firewall(&mut store).fail_next_apply = true;
        assert_eq!(store.follow_update(&new, &[]), Some(true));
        assert_eq!(live(&store).len(), 3, "one of the two copies was refused");
        let remote = iris_core::Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: iris_core::Protocol::Tcp };
        assert!(!store.blocks(&new, Direction::Outbound, &remote));
        assert_eq!(store.retry_deferred().unwrap(), 1);
        assert!(store.blocks(&new, Direction::Outbound, &remote));
        drop(store);
        assert_eq!(open(&dir).list().iter().filter(|stored| stored.rule.app == new).count(), 2, "both were saved");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_store_keeps_added_rules_across_a_reopen() {
        let dir = scratch("reopen");
        let mut store = open(&dir);
        assert!(store.list().is_empty());
        let stored = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        assert!(!stored.filter_ids.is_empty());
        assert!(stored.enabled);
        assert_eq!(live(&store), stored.filter_ids);
        drop(store);
        let store = open(&dir);
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, stored.id);
        assert!(rules[0].enabled);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rules_blocks_add_up_over_its_filters_and_other_filters_count_for_none() {
        let dir = scratch("blocks-by-rule");
        let mut store = open(&dir);
        let block = |path: &str| Rule { action: RuleAction::Block, ..rule(path) };
        store.add(block(r"C:\apps\quiet.exe")).unwrap();
        let both = store.add(block(r"C:\apps\both.exe")).unwrap().id;
        // the real firewall gives a rule one filter per ip family
        store.rules[1].filter_ids = vec![20, 21];
        let blocks = |count, last_ms| BlockCount { count, last_ms };
        let by_filter = HashMap::from([(20, blocks(3, 50)), (21, blocks(2, 40)), (99, blocks(7, 60))]);
        assert_eq!(store.blocks_by_rule(&by_filter), [(both, blocks(5, 50))]);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn threat_feeds_are_enforced_and_re_applied_after_a_restart() {
        let dir = scratch("feeds");
        let mut store = open(&dir);
        assert_eq!(firewall(&mut store).feed_ranges, 0);
        store.import_feed("et-compromised", "198.51.100.1\n198.51.100.2\n203.0.113.7\n", 0).unwrap();
        assert_eq!(firewall(&mut store).feed_ranges, 2);
        assert!(store.feed_hit(&"203.0.113.7".parse().unwrap()));
        assert!(!store.feeds().auto_refresh);
        drop(store);
        let mut store = open(&dir);
        assert_eq!(firewall(&mut store).feed_ranges, 2);
        store.add_feed_exception("203.0.113.7").unwrap();
        assert_eq!(firewall(&mut store).feed_ranges, 1);
        assert!(!store.feed_hit(&"203.0.113.7".parse().unwrap()));
        assert!(store.remove_feed_exception("198.51.100.1").is_err());
        store.remove_feed_exception("203.0.113.7").unwrap();
        assert_eq!(firewall(&mut store).feed_ranges, 2);
        store.set_feed_enabled("et-compromised", false).unwrap();
        assert_eq!(firewall(&mut store).feed_ranges, 0);
        assert!(!store.feed_hit(&"203.0.113.7".parse().unwrap()));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn an_existing_feed_exception_survives_a_failed_re_add() {
        let dir = scratch("feed-exception-rollback");
        let mut store = open(&dir);
        store.import_feed("et-compromised", "198.51.100.1\n203.0.113.7\n", 0).unwrap();
        store.add_feed_exception("203.0.113.7").unwrap();
        firewall(&mut store).fail_next_feed_blocks = true;
        store.add_feed_exception("203.0.113.7").unwrap();
        assert!(!store.feed_hit(&"203.0.113.7".parse().unwrap()));
        // a new exception the firewall refuses is taken back
        firewall(&mut store).fail_next_feed_blocks = true;
        assert!(store.add_feed_exception("198.51.100.1").is_err());
        assert!(store.feed_hit(&"198.51.100.1".parse().unwrap()));
        // a domain never touches the firewall filters
        firewall(&mut store).fail_next_feed_blocks = true;
        store.add_feed_exception("example.com").unwrap();
        assert!(firewall(&mut store).fail_next_feed_blocks);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn suspicious_behaviour_switches_start_on_and_are_saved() {
        let dir = scratch("heuristics");
        let mut store = open(&dir);
        assert_eq!(store.heuristics(), iris_core::Heuristics::default());
        let fine = iris_core::Fine { app: AppId::from_path("C:/a.exe"), check: WatchReason::Beaconing };
        let off = iris_core::Heuristics { beaconing: false, fine: vec![fine.clone()], isolate_bad_port: true, ..iris_core::Heuristics::default() };
        store.set_heuristics(off.clone()).unwrap();
        let too_many = iris_core::Heuristics { fine: vec![fine; iris_core::FINE_MAX + 1], ..iris_core::Heuristics::default() };
        assert!(store.set_heuristics(too_many).is_err());
        drop(store);
        assert_eq!(open(&dir).heuristics(), off);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn an_address_block_reaches_the_firewall_and_is_taken_back_if_refused() {
        let dir = scratch("address-block");
        let mut store = open(&dir);
        store.set_address_block("198.51.100.9", true).unwrap();
        assert_eq!(firewall(&mut store).feed_ranges, 1);
        assert!(!store.feed_hit(&"198.51.100.9".parse().unwrap()), "not a threat-feed listing");
        firewall(&mut store).fail_next_feed_blocks = true;
        assert!(store.set_address_block("203.0.113.9", true).is_err());
        assert_eq!(store.feeds().blocked, ["198.51.100.9/32"], "the refused block is taken back");
        store.set_address_block("198.51.100.9", false).unwrap();
        assert_eq!(firewall(&mut store).feed_ranges, 0);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_mode_and_profiles_are_saved_beside_the_rules_file() {
        let dir = scratch("side-files");
        let mut store = open(&dir);
        assert!(store.set_mode(FirewallMode::Notify).is_ok());
        assert!(dir.join("mode.json").exists());
        assert!(store.set_profiles(vec![profile("home")], None).is_ok());
        assert!(dir.join("profiles.json").exists());
        drop(store);
        let store = open(&dir);
        assert_eq!(store.mode(), FirewallMode::Notify);
        assert_eq!(store.profile_state().profiles.len(), 1);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_corrupt_rules_file_is_set_aside_and_not_rewritten() {
        let dir = scratch("corrupt");
        std::fs::write(dir.join("rules.json"), b"not json").unwrap();
        let store = open(&dir);
        assert!(store.list().is_empty());
        assert!(dir.join("rules.json.corrupt").exists());
        assert!(!dir.join("rules.json").exists());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rule_with_a_prefix_wider_than_its_address_is_refused() {
        let dir = scratch("wide-prefix");
        let mut store = open(&dir);
        let remote = iris_core::Cidr { addr: "1.2.3.4".parse().unwrap(), prefix: 200 };
        let wide = Rule { scope: RuleScope { remote: Some(remote), ..RuleScope::default() }, ..rule(r"C:\apps\a.exe") };
        assert!(store.add(wide).is_err());
        assert!(store.list().is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_empty_rules_file_loads_the_last_good_backup() {
        let dir = scratch("rules-bak");
        let mut store = open(&dir);
        store.add(rule(r"C:\apps\editor.exe")).unwrap();
        // the second save keeps the first as rules.json.bak
        store.add(rule(r"C:\apps\mail.exe")).unwrap();
        drop(store);
        // a power cut that left the live file empty
        std::fs::write(dir.join("rules.json"), b"").unwrap();
        let store = open(&dir);
        let apps: Vec<_> = store.list().into_iter().map(|stored| stored.rule.app).collect();
        assert_eq!(apps, vec![AppId::from_path(r"C:\apps\editor.exe")]);
        assert!(dir.join("rules.json.corrupt").exists());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_mode_file_with_no_backup_keeps_asking() {
        let dir = scratch("mode-corrupt");
        open(&dir).set_mode(FirewallMode::Ask).unwrap();
        std::fs::write(dir.join("mode.json"), b"\"as").unwrap();
        assert_eq!(open(&dir).mode(), FirewallMode::Ask);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn session_and_lapsed_rules_are_dropped_and_the_drop_is_saved() {
        let dir = scratch("dropped");
        let session = Rule { lifetime: RuleLifetime::UntilRestart, ..rule(r"C:\apps\chat.exe") };
        let lapsed = Rule { lifetime: RuleLifetime::Until { at_ms: 1 }, ..rule(r"C:\apps\game.exe") };
        write_rules(&dir, &[(1, rule(r"C:\apps\editor.exe")), (2, session), (3, lapsed)]);
        let store = open(&dir);
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, 1);
        let saved: Vec<Persisted> =
            serde_json::from_str(&std::fs::read_to_string(dir.join("rules.json")).unwrap()).unwrap();
        assert_eq!(saved.len(), 1);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rule_for_a_missing_app_waits_without_filters() {
        let dir = scratch("missing-app");
        write_rules(&dir, &[(1, rule(r"C:\apps\missing.exe"))]);
        let store = open(&dir);
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].enabled);
        assert!(rules[0].filter_ids.is_empty());
        assert!(live(&store).is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rule_that_fails_to_apply_at_startup_is_deferred() {
        let dir = scratch("startup-broken");
        write_rules(&dir, &[(1, rule(r"C:\apps\broken.exe")), (2, rule(r"C:\apps\editor.exe"))]);
        let store = open(&dir);
        let rules = store.list();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].enabled);
        assert!(rules[0].filter_ids.is_empty());
        assert!(!rules[1].filter_ids.is_empty());
        assert_eq!(live(&store), rules[1].filter_ids);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn retrying_deferred_rules_goes_past_one_that_keeps_failing() {
        let dir = scratch("retry-broken");
        write_rules(&dir, &[(1, rule(r"C:\apps\broken.exe")), (2, rule(r"C:\apps\editor.exe"))]);
        let mut store = open(&dir);
        // as if the editor's filters had never gone in
        store.rules[1].filter_ids.clear();
        assert!(store.retry_deferred().is_err());
        let rules = store.list();
        assert!(rules[0].filter_ids.is_empty());
        assert!(!rules[1].filter_ids.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn adding_in_the_same_slot_replaces_the_old_rule_and_its_filters() {
        let dir = scratch("same-slot");
        let mut store = open(&dir);
        let allow = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        let block = store.add(Rule { action: RuleAction::Block, ..rule(r"C:\apps\editor.exe") }).unwrap();
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].rule.action, RuleAction::Block);
        assert_eq!(rules[0].id, block.id);
        assert_ne!(rules[0].id, allow.id);
        assert_eq!(live(&store), block.filter_ids);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn adding_a_rule_again_keeps_its_id_and_so_its_block_count() {
        let dir = scratch("same-rule");
        let mut store = open(&dir);
        let block = || Rule { action: RuleAction::Block, ..rule(r"C:\apps\editor.exe") };
        let first = store.add(block()).unwrap();
        store.set_enabled(first.id, false).unwrap();
        let again = store.add(block()).unwrap();
        assert_eq!((again.id, again.enabled), (first.id, true));
        assert_eq!(store.list(), [again]);
        // a new rule never gets an id in use
        assert_ne!(store.add(rule(r"C:\apps\chat.exe")).unwrap().id, first.id);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_note_is_saved_without_touching_the_rule() {
        let dir = scratch("note");
        let mut store = open(&dir);
        let timed = Rule { lifetime: RuleLifetime::Until { at_ms: u64::MAX }, ..rule(r"C:\apps\editor.exe") };
        let on = store.add(timed).unwrap();
        let paused = store.add(rule(r"C:\apps\chat.exe")).unwrap();
        store.set_enabled(paused.id, false).unwrap();
        let before = store.list();
        // any firewall change would now fail
        firewall(&mut store).fail_remove = true;
        firewall(&mut store).fail_next_apply = true;
        store.set_note(on.id, Some(" updates\nonly ".into())).unwrap();
        store.set_note(paused.id, Some("asked for the camera".into())).unwrap();
        let mut noted = store.list();
        assert_eq!(noted[0].rule.label.take().as_deref(), Some("updates only"));
        assert_eq!(noted[1].rule.label.take().as_deref(), Some("asked for the camera"));
        assert_eq!(noted, before);
        assert!(store.set_note(99, Some("nobody".into())).is_err());
        drop(store);

        let mut store = open(&dir);
        let rules = store.list();
        assert_eq!((rules[0].id, rules[0].enabled), (on.id, true));
        assert_eq!((rules[1].id, rules[1].enabled), (paused.id, false));
        assert_eq!(rules[0].rule.label.as_deref(), Some("updates only"));
        assert_eq!(rules[0].rule.lifetime, on.rule.lifetime);
        assert_eq!(rules[1].rule.label.as_deref(), Some("asked for the camera"));
        store.set_note(on.id, None).unwrap();
        store.set_note(paused.id, Some("  ".into())).unwrap();
        drop(store);
        let store = open(&dir);
        assert!(store.list().iter().all(|stored| stored.rule.label.is_none()));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_note_that_cannot_be_saved_leaves_the_old_one() {
        let dir = scratch("note-unsaved");
        let mut store = open(&dir);
        let stored = store.add(Rule { label: Some("first".into()), ..rule(r"C:\apps\editor.exe") }).unwrap();
        // a path below a file cannot be written
        let file = store.path.clone();
        store.path = file.join("rules.json");
        assert!(store.set_note(stored.id, Some("second".into())).is_err());
        assert_eq!(store.list(), [stored]);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_replaced_rule_hands_its_note_to_one_without() {
        let dir = scratch("note-replace");
        let mut store = open(&dir);
        let noted = |note: &str| Some(note.to_string());
        let editor = || rule(r"C:\apps\editor.exe");
        store.add(Rule { label: noted(" work\tlaptop "), ..editor() }).unwrap();
        let block = store.add(Rule { action: RuleAction::Block, ..editor() }).unwrap();
        assert_eq!(block.rule.label, noted("work laptop"));
        let own = store.add(Rule { label: noted("new reason"), ..editor() }).unwrap();
        assert_eq!(own.rule.label, noted("new reason"));
        // a rule in another slot starts without one
        let inbound = store.add(Rule { direction: Direction::Inbound, ..editor() }).unwrap();
        assert_eq!(inbound.rule.label, None);
        // a refused replace leaves the old rule's own note
        firewall(&mut store).fail_next_apply = true;
        assert!(store.add(Rule { label: noted("never"), ..editor() }).is_err());
        assert!(store.list().iter().any(|stored| stored.id == own.id && stored.rule.label == noted("new reason")));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_users_rule_never_takes_over_the_quota_label() {
        let dir = scratch("note-quota");
        let mut store = open(&dir);
        let app = AppId::from_path(r"C:\apps\editor.exe");
        store.block_for_quota(&app, u64::MAX);
        let quota = store.list()[0].clone();
        assert_eq!(quota.rule.label.as_deref(), Some("Data quota"));
        // the usual rule has a slot of its own
        let plain = store.add(rule(app.as_str())).unwrap();
        assert_eq!(plain.rule.label, None);
        assert!(store.list().contains(&quota));
        // typing every port lands in the quota's slot. the quota is lifted by
        // its rule's id, so that must not become the user's rule's
        let every_port = store.add(Rule { label: None, lifetime: RuleLifetime::Permanent, ..quota.rule.clone() }).unwrap();
        assert!(!store.list().contains(&quota));
        assert_eq!(every_port.rule.label, None);
        assert_ne!(every_port.id, quota.id);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_imported_rule_waits_for_its_network_profile() {
        let dir = scratch("import-profile");
        let mut store = open(&dir);
        let json = r#"[{"app":"C:\\apps\\editor.exe","direction":"outbound","action":"block","label":"metered","profile":"Phone","enabled":true}]"#;
        let imported = iris_core::parse_backup(json).unwrap()[0].to_rule();
        let stored = store.add(imported).unwrap();
        assert_eq!(stored.rule.label.as_deref(), Some("metered"));
        assert!(stored.enabled && stored.filter_ids.is_empty());
        assert!(live(&store).is_empty());
        store.set_profiles(vec![profile("Phone")], Some("Phone".into())).unwrap();
        assert_eq!(live(&store), store.list()[0].filter_ids);
        assert!(!live(&store).is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn disabling_and_removing_take_the_filters_out() {
        let dir = scratch("disable-remove");
        let mut store = open(&dir);
        let stored = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        let disabled = store.set_enabled(stored.id, false).unwrap().unwrap();
        assert!(disabled.filter_ids.is_empty());
        assert!(!disabled.enabled);
        assert!(live(&store).is_empty());
        let enabled = store.set_enabled(stored.id, true).unwrap().unwrap();
        assert!(!enabled.filter_ids.is_empty());
        assert_eq!(live(&store), enabled.filter_ids);
        assert!(store.remove(stored.id).unwrap());
        assert!(store.list().is_empty());
        assert!(live(&store).is_empty());
        assert!(!store.remove(stored.id).unwrap());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn profile_rules_follow_the_active_profile() {
        let dir = scratch("profile-rules");
        let mut store = open(&dir);
        let stored = store.add(Rule { profile: Some("home".into()), ..rule(r"C:\apps\editor.exe") }).unwrap();
        assert!(stored.filter_ids.is_empty());
        store.set_profiles(vec![profile("home")], Some("home".into())).unwrap();
        assert!(!store.list()[0].filter_ids.is_empty());
        store.set_profiles(vec![profile("home")], None).unwrap();
        assert!(store.list()[0].filter_ids.is_empty());
        assert!(live(&store).is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_remove_keeps_the_rule_and_its_filters() {
        let dir = scratch("failed-remove");
        let mut store = open(&dir);
        let stored = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        firewall(&mut store).fail_remove = true;
        assert!(store.remove(stored.id).is_err());
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].filter_ids, stored.filter_ids);
        assert_eq!(live(&store), stored.filter_ids);
        firewall(&mut store).fail_remove = false;
        assert!(store.remove(stored.id).unwrap());
        drop(store);
        let store = open(&dir);
        assert!(store.list().is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_disable_keeps_the_filters_in_force() {
        let dir = scratch("failed-disable");
        let mut store = open(&dir);
        let stored = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        firewall(&mut store).fail_remove = true;
        assert!(store.set_enabled(stored.id, false).is_err());
        let rules = store.list();
        assert!(rules[0].enabled);
        assert_eq!(rules[0].filter_ids, stored.filter_ids);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_replace_that_cannot_remove_the_old_rule_keeps_it() {
        let dir = scratch("replace-remove");
        let mut store = open(&dir);
        let allow = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        firewall(&mut store).fail_remove = true;
        assert!(store.add(Rule { action: RuleAction::Block, ..rule(r"C:\apps\editor.exe") }).is_err());
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, allow.id);
        assert_eq!(rules[0].rule.action, RuleAction::Allow);
        assert_eq!(rules[0].filter_ids, allow.filter_ids);
        assert_eq!(live(&store), allow.filter_ids);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_replace_that_cannot_apply_the_new_rule_puts_the_old_one_back() {
        let dir = scratch("replace-apply");
        let mut store = open(&dir);
        let allow = store.add(rule(r"C:\apps\editor.exe")).unwrap();
        firewall(&mut store).fail_next_apply = true;
        assert!(store.add(Rule { action: RuleAction::Block, ..rule(r"C:\apps\editor.exe") }).is_err());
        let rules = store.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, allow.id);
        assert_eq!(rules[0].rule.action, RuleAction::Allow);
        assert!(!rules[0].filter_ids.is_empty());
        assert_eq!(live(&store), rules[0].filter_ids);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_listing_names_the_rule_that_overrides_another_under_the_active_profile() {
        let dir = scratch("overridden");
        let mut store = open(&dir);
        let block = store.add(Rule { action: RuleAction::Block, ..rule(r"C:\apps\editor.exe") }).unwrap();
        store.add(Rule { profile: Some("home".into()), ..rule(r"C:\apps\editor.exe") }).unwrap();
        store.add(rule(r"C:\apps\sync.exe")).unwrap();
        let verdicts = |store: &RuleStore| {
            store.list().iter().map(|stored| stored.overridden.map(|found| (found.by, found.fully))).collect::<Vec<_>>()
        };
        assert_eq!(verdicts(&store), [None, None, None]);
        store.set_profiles(vec![profile("home")], Some("home".into())).unwrap();
        assert_eq!(verdicts(&store), [None, Some((block.id, true)), None]);
        store.set_profiles(vec![profile("home")], None).unwrap();
        assert_eq!(verdicts(&store), [None, None, None]);

        // a spent data quota blocks over the user's own allow
        store.block_for_quota(&AppId::from_path(r"C:\apps\sync.exe"), u64::MAX);
        let quota = store.list()[3].id;
        assert_eq!(verdicts(&store)[2], Some((quota, true)));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_profile_switch_keeps_the_filters_it_could_not_remove() {
        let dir = scratch("failed-switch");
        let mut store = open(&dir);
        store.add(Rule { profile: Some("home".into()), ..rule(r"C:\apps\editor.exe") }).unwrap();
        store.set_profiles(vec![profile("home")], Some("home".into())).unwrap();
        assert!(!store.list()[0].filter_ids.is_empty());
        firewall(&mut store).fail_remove = true;
        assert!(store.set_profiles(vec![profile("home")], None).is_err());
        let rules = store.list();
        assert!(!rules[0].filter_ids.is_empty());
        assert_eq!(rules[0].filter_ids, live(&store));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_profile_switch_that_failed_partway_finishes_on_the_next_check() {
        let dir = scratch("switch-retry");
        let mut store = open(&dir);
        store.add(Rule { profile: Some("home".into()), ..rule(r"C:\apps\editor.exe") }).unwrap();
        assert!(store.set_profiles(vec![profile("home")], Some("home".into())).is_ok());
        assert!(!store.list()[0].filter_ids.is_empty());
        firewall(&mut store).fail_remove = true;
        assert!(store.set_profiles(vec![profile("home")], None).is_err());
        firewall(&mut store).fail_remove = false;
        assert!(store.observe_network(None).is_ok());
        assert!(store.list()[0].filter_ids.is_empty());
        assert!(live(&store).is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rule_that_fails_during_a_switch_is_left_for_the_retry() {
        let dir = scratch("switch-broken");
        let mut store = open(&dir);
        store.add(Rule { profile: Some("home".into()), ..rule(r"C:\apps\broken.exe") }).unwrap();
        store.add(Rule { profile: Some("home".into()), ..rule(r"C:\apps\editor.exe") }).unwrap();
        assert!(store.set_profiles(vec![profile("home")], Some("home".into())).is_ok());
        let rules = store.list();
        assert!(rules[0].filter_ids.is_empty());
        assert!(!rules[1].filter_ids.is_empty());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_profile_mode_that_failed_to_enforce_is_retried() {
        let dir = scratch("profile-mode-retry");
        let mut store = open(&dir);
        store.set_mode(FirewallMode::Ask).unwrap();
        store.restore_mode().unwrap();
        assert!(store.ask_mode());
        firewall(&mut store).fail_mode = true;
        let work = Profile { name: "work".into(), networks: Vec::new(), mode: Some(FirewallMode::Notify) };
        assert!(store.set_profiles(vec![work], Some("work".into())).is_err());
        assert!(store.ask_mode());
        firewall(&mut store).fail_mode = false;
        assert!(store.observe_network(None).is_ok());
        assert!(!store.ask_mode());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_fresh_install_starts_in_notify_so_nothing_is_held() {
        let dir = scratch("fresh-mode");
        assert_eq!(open(&dir).mode(), FirewallMode::Notify);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_dns_and_dhcp_permits_are_retried_and_reported_once() {
        let dir = scratch("permit-retry");
        let mut store = open(&dir);
        assert_eq!(store.retry_network_permits(), None, "nothing is missing outside ask mode");
        firewall(&mut store).fail_permits = true;
        store.set_mode(FirewallMode::Ask).unwrap();
        assert!(store.ask_mode(), "the block stays in place without the permits");
        assert!(store.retry_network_permits().is_some());
        assert_eq!(store.retry_network_permits(), None, "said once, not at every retry");
        firewall(&mut store).fail_permits = false;
        assert_eq!(store.retry_network_permits(), None);
        assert!(!firewall(&mut store).network_permits_missing());
        // a new failure is news again, however quick the switch
        firewall(&mut store).fail_permits = true;
        for _ in 0..2 {
            store.set_mode(FirewallMode::Notify).unwrap();
            store.set_mode(FirewallMode::Ask).unwrap();
            assert!(store.retry_network_permits().is_some());
        }
        store.set_mode(FirewallMode::Lockdown).unwrap();
        assert_eq!(store.retry_network_permits(), None, "lockdown holds them on purpose");
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_mode_that_failed_at_startup_is_retried() {
        let dir = scratch("startup-mode-retry");
        // a saved ask mode is put back by the start-up transaction
        open(&dir).set_mode(FirewallMode::Ask).unwrap();
        let mut store = open(&dir);
        assert!(store.ask_mode());
        // then lost, and refused when put back
        firewall(&mut store).set_ask_mode(false).unwrap();
        firewall(&mut store).fail_mode = true;
        assert!(store.restore_mode().is_err());
        assert!(!store.ask_mode());
        firewall(&mut store).fail_mode = false;
        assert!(store.observe_network(None).is_ok());
        assert!(store.ask_mode());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
