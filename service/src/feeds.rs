//! the threat-feed lists in force. each feed's last good list is saved as
//! plain text under `feeds\` beside the rules, with a small json of switches
//! and timestamps; only the merged ranges of the enabled feeds stay in memory.
//! a list is replaced only by one that parsed cleanly, so a failed import or
//! download always leaves the previous list enforcing.

use iris_core::feed::{parse_exception, Exception, EXCEPTIONS_MAX};
use iris_core::{feed_source, parse_domain, parse_domain_feed, parse_feed, DomainSet, FeedInfo, FeedLookup, FeedKind, FeedSource, FeedState, ThreatRanges, FEEDS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

/// how long a refreshed feed waits before the next download
const REFRESH_EVERY_MS: u64 = 86_400_000;
/// how long a failed download waits before trying again
const RETRY_AFTER_MS: u64 = 3_600_000;

#[derive(Clone, Serialize, Deserialize)]
struct Meta {
    #[serde(default = "on")]
    enabled: bool,
    #[serde(default)]
    entries: u32,
    #[serde(default)]
    updated_ms: Option<u64>,
    /// the last download attempt, successful or not
    #[serde(default)]
    tried_ms: Option<u64>,
    #[serde(default)]
    error: Option<String>,
}

fn on() -> bool {
    true
}

impl Default for Meta {
    fn default() -> Self {
        Meta { enabled: true, entries: 0, updated_ms: None, tried_ms: None, error: None }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    /// the daily download. it contacts the network, so it is off until the
    /// user switches it on
    #[serde(default)]
    auto_refresh: bool,
    #[serde(default)]
    feeds: BTreeMap<String, Meta>,
    /// addresses, networks, and domains the user allowed past every feed,
    /// normalized
    #[serde(default)]
    exceptions: Vec<String>,
}

pub struct FeedBook {
    dir: PathBuf,
    saved: Saved,
    ranges: ThreatRanges,
    /// the enabled domain feeds' hosts, less the domain exceptions
    domains: DomainSet,
    allowed_domains: DomainSet,
}

impl FeedBook {
    pub fn open(dir: PathBuf) -> FeedBook {
        let saved = std::fs::read_to_string(dir.join("feeds.json"))
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        let mut book = FeedBook {
            dir,
            saved,
            ranges: ThreatRanges::default(),
            domains: DomainSet::default(),
            allowed_domains: DomainSet::default(),
        };
        book.merge();
        book
    }

    fn meta(&self, id: &str) -> Meta {
        self.saved.feeds.get(id).cloned().unwrap_or_default()
    }

    fn list_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.txt"))
    }

    /// rebuild the enabled feeds' saved lists, merged, less the exceptions. a
    /// saved list that no longer parses (edited by hand) is skipped and logged
    /// rather than half-used
    fn merge(&mut self) {
        let mut cidrs = Vec::new();
        let mut domains = DomainSet::default();
        for feed in FEEDS.iter().filter(|feed| self.meta(feed.id).enabled) {
            let Ok(text) = std::fs::read_to_string(self.list_path(feed.id)) else { continue };
            let read = match feed.kind {
                FeedKind::Ip => parse_feed(&text).map(|list| cidrs.extend(list)),
                FeedKind::Domain => parse_domain_feed(&text).map(|list| list.into_iter().for_each(|host| domains.insert(host, feed.name))),
            };
            if let Err(error) = read {
                tracing::warn!(feed = feed.id, "saved threat feed unreadable: {error}");
            }
        }
        let mut holes = Vec::new();
        let mut allowed = DomainSet::default();
        for exception in self.saved.exceptions.iter().filter_map(|entry| parse_exception(entry).ok()) {
            match exception {
                Exception::Range(cidr) => holes.push(cidr),
                Exception::Domain(host) => allowed.insert(host, "exception"),
            }
        }
        self.ranges = ThreatRanges::from_cidrs(&cidrs).subtract(&ThreatRanges::from_cidrs(&holes));
        self.domains = domains;
        self.allowed_domains = allowed;
    }

    /// the listed name an enabled domain feed holds for `host` or a parent of
    /// it, with the feed's name, unless an exception covers it
    pub fn domain_hit(&self, host: &str) -> Option<(String, &'static str)> {
        if self.allowed_domains.covers(host) {
            return None;
        }
        self.domains.find(host).map(|(listed, feed)| (listed.to_string(), feed))
    }

    /// which saved lists name `query` (an address or a domain, a domain also
    /// through a parent) and which exception lets it through. lists are read
    /// from disk, since only the merged ranges stay in memory; this runs when
    /// the user asks, not per packet
    pub fn lookup(&self, query: &str) -> anyhow::Result<FeedLookup> {
        let query = query.trim();
        let ip = query.parse::<IpAddr>().ok();
        let host = if ip.is_some() { None } else { parse_domain(query) };
        if ip.is_none() && host.is_none() {
            anyhow::bail!("{query} is not an IP address or domain");
        }
        let mut found = FeedLookup::default();
        for feed in FEEDS {
            let Ok(text) = std::fs::read_to_string(self.list_path(feed.id)) else { continue };
            let listed = match (feed.kind, ip, &host) {
                (FeedKind::Ip, Some(ip), _) => parse_feed(&text).is_ok_and(|list| list.iter().any(|cidr| cidr.contains(ip))),
                (FeedKind::Domain, _, Some(host)) => parse_domain_feed(&text).is_ok_and(|list| {
                    let names: std::collections::HashSet<&str> = list.iter().map(String::as_str).collect();
                    iris_core::domainfeed::domain_and_parents(host).any(|name| names.contains(name))
                }),
                _ => false,
            };
            if listed {
                found.feeds.push(feed.id.to_string());
            }
        }
        found.exception = self.saved.exceptions.iter().find(|entry| match (parse_exception(entry), ip, &host) {
            (Ok(Exception::Range(cidr)), Some(ip), _) => cidr.contains(ip),
            (Ok(Exception::Domain(allowed)), _, Some(host)) => iris_core::domainfeed::domain_and_parents(host).any(|name| name == allowed),
            _ => false,
        }).cloned();
        Ok(found)
    }

    pub fn ranges(&self) -> &ThreatRanges {
        &self.ranges
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.ranges.contains(ip)
    }

    pub fn state(&self) -> FeedState {
        FeedState {
            feeds: FEEDS
                .iter()
                .map(|feed| {
                    let meta = self.meta(feed.id);
                    FeedInfo {
                        id: feed.id.to_string(),
                        name: feed.name.to_string(),
                        kind: feed.kind,
                        url: feed.url.map(str::to_string),
                        enabled: meta.enabled,
                        entries: meta.entries,
                        updated_ms: meta.updated_ms,
                        error: meta.error,
                    }
                })
                .collect(),
            auto_refresh: self.saved.auto_refresh,
            exceptions: self.saved.exceptions.clone(),
        }
    }

    /// never block or alert on `entry` (an address, network or domain) again.
    /// false if it already was an exception
    pub fn add_exception(&mut self, entry: &str) -> anyhow::Result<bool> {
        let entry = parse_exception(entry).map_err(anyhow::Error::msg)?.to_string();
        if self.saved.exceptions.contains(&entry) {
            return Ok(false);
        }
        if self.saved.exceptions.len() >= EXCEPTIONS_MAX {
            anyhow::bail!("there are already {EXCEPTIONS_MAX} exceptions");
        }
        self.saved.exceptions.push(entry);
        self.save()?;
        self.merge();
        Ok(true)
    }

    /// let the feeds block `entry` again. true if it was an exception
    pub fn remove_exception(&mut self, entry: &str) -> anyhow::Result<bool> {
        let entry = parse_exception(entry).map(|cidr| cidr.to_string()).unwrap_or_else(|_| entry.trim().to_string());
        let before = self.saved.exceptions.len();
        self.saved.exceptions.retain(|kept| *kept != entry);
        if self.saved.exceptions.len() == before {
            return Ok(false);
        }
        self.save()?;
        self.merge();
        Ok(true)
    }

    fn save(&self) -> anyhow::Result<()> {
        crate::rules::write_atomic(&self.dir.join("feeds.json"), &serde_json::to_vec(&self.saved)?)
    }

    fn source(id: &str) -> anyhow::Result<&'static FeedSource> {
        feed_source(id).ok_or_else(|| anyhow::anyhow!("no threat feed named {id}"))
    }

    /// replace a feed's list with `text`, which must parse cleanly
    pub fn import(&mut self, id: &str, text: &str, now_ms: u64) -> anyhow::Result<()> {
        let feed = Self::source(id)?;
        let list: Vec<String> = match feed.kind {
            FeedKind::Ip => parse_feed(text).map(|list| list.iter().map(ToString::to_string).collect()),
            FeedKind::Domain => parse_domain_feed(text),
        }
        .map_err(anyhow::Error::msg)?;
        let normalized: String = list.iter().map(|entry| format!("{entry}\n")).collect();
        crate::rules::write_atomic(&self.list_path(feed.id), normalized.as_bytes())?;
        let meta = self.saved.feeds.entry(feed.id.to_string()).or_default();
        meta.entries = list.len() as u32;
        meta.updated_ms = Some(now_ms);
        meta.error = None;
        self.save()?;
        self.merge();
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> anyhow::Result<()> {
        let feed = Self::source(id)?;
        self.saved.feeds.entry(feed.id.to_string()).or_default().enabled = enabled;
        self.save()?;
        self.merge();
        Ok(())
    }

    pub fn set_auto_refresh(&mut self, enabled: bool) -> anyhow::Result<()> {
        self.saved.auto_refresh = enabled;
        self.save()
    }

    /// the enabled feeds whose download is due. none while refresh is off
    pub fn due(&self, now_ms: u64) -> Vec<&'static FeedSource> {
        if !self.saved.auto_refresh {
            return Vec::new();
        }
        FEEDS
            .iter()
            .filter(|feed| {
                let meta = self.meta(feed.id);
                let wait = if meta.error.is_some() { RETRY_AFTER_MS } else { REFRESH_EVERY_MS };
                feed.url.is_some() && meta.enabled && meta.tried_ms.is_none_or(|tried| now_ms.saturating_sub(tried) >= wait)
            })
            .collect()
    }

    /// record a download: a clean list replaces the old one, anything else is
    /// kept as the feed's error while the last good list stays in force
    pub fn refreshed(&mut self, id: &str, downloaded: Result<String, String>, now_ms: u64) -> anyhow::Result<()> {
        let result = downloaded.map_err(anyhow::Error::msg).and_then(|text| self.import(id, &text, now_ms));
        let meta = self.saved.feeds.entry(Self::source(id)?.id.to_string()).or_default();
        meta.tried_ms = Some(now_ms);
        if let Err(error) = &result {
            meta.error = Some(error.to_string());
        }
        self.save()?;
        result
    }
}

/// fetch one feed from its fixed URL: a plain GET, no redirects, a size cap,
/// and a timeout. nothing is sent but the request line and default headers
#[cfg(windows)]
pub fn download(feed: &FeedSource) -> Result<String, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .max_redirects(0)
        .build()
        .into();
    let url = feed.url.ok_or("this list can only be imported from a file")?;
    let mut response = agent.get(url).call().map_err(|error| format!("download failed: {error}"))?;
    // with redirects off ureq hands back a 3xx as success, and its empty body
    // would parse as an empty list and silently unblock the feed
    if response.status() != 200 {
        return Err(format!("download failed: the server answered {}", response.status()));
    }
    response
        .body_mut()
        .with_config()
        .limit(iris_core::feed::FEED_MAX_BYTES as u64)
        .read_to_string()
        .map_err(|error| format!("download failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-feeds-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    const HOUR: u64 = 3_600_000;

    #[test]
    fn refresh_is_off_by_default_so_nothing_is_ever_due() {
        let book = FeedBook::open(temp_dir("default"));
        let state = book.state();
        assert!(!state.auto_refresh);
        assert_eq!(state.feeds.len(), FEEDS.len());
        assert!(state.feeds.iter().all(|feed| feed.enabled && feed.entries == 0 && feed.updated_ms.is_none()));
        assert!(book.due(u64::MAX).is_empty());
    }

    #[test]
    fn an_imported_list_survives_a_restart_and_a_bad_one_changes_nothing() {
        let dir = temp_dir("import");
        let mut book = FeedBook::open(dir.clone());
        book.import("feodo", "# header\n198.51.100.7\n198.51.100.8\n", 1_000).unwrap();
        assert!(book.contains(&"198.51.100.8".parse().unwrap()));
        assert!(book.import("feodo", "198.51.100.9\n<html>\n", 2_000).is_err());
        assert!(book.import("nope", "198.51.100.9\n", 2_000).is_err());

        let book = FeedBook::open(dir.clone());
        let feodo = book.state().feeds.into_iter().find(|feed| feed.id == "feodo").unwrap();
        assert_eq!((feodo.entries, feodo.updated_ms, feodo.error), (2, Some(1_000), None));
        assert!(book.contains(&"198.51.100.7".parse().unwrap()));
        assert!(!book.contains(&"198.51.100.9".parse().unwrap()));
        assert_eq!(book.ranges().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn switching_a_feed_off_lifts_only_its_addresses() {
        let dir = temp_dir("toggle");
        let mut book = FeedBook::open(dir.clone());
        book.import("feodo", "198.51.100.7\n", 0).unwrap();
        book.import("et-compromised", "203.0.113.7\n", 0).unwrap();
        book.set_enabled("feodo", false).unwrap();
        assert!(!book.contains(&"198.51.100.7".parse().unwrap()));
        assert!(book.contains(&"203.0.113.7".parse().unwrap()));
        assert!(!FeedBook::open(dir.clone()).contains(&"198.51.100.7".parse().unwrap()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_exception_lifts_its_addresses_from_every_feed_and_survives_a_restart() {
        let dir = temp_dir("exceptions");
        let mut book = FeedBook::open(dir.clone());
        book.import("feodo", "198.51.100.7\n198.51.100.8\n", 0).unwrap();
        book.import("cins", "198.51.100.7\n203.0.113.7\n", 0).unwrap();
        assert!(book.add_exception("198.51.100.7").unwrap());
        assert!(!book.add_exception("198.51.100.7/32").unwrap());
        assert!(book.add_exception("not an address").is_err());
        assert!(!book.contains(&"198.51.100.7".parse().unwrap()));
        assert!(book.contains(&"198.51.100.8".parse().unwrap()));
        assert_eq!(book.state().exceptions, ["198.51.100.7/32"]);

        let mut book = FeedBook::open(dir.clone());
        assert!(!book.contains(&"198.51.100.7".parse().unwrap()));
        assert!(book.remove_exception("198.51.100.7").unwrap());
        assert!(!book.remove_exception("198.51.100.7").unwrap());
        assert!(book.contains(&"198.51.100.7".parse().unwrap()));
        assert!(book.state().exceptions.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_domain_feed_flags_its_hosts_and_subdomains_until_excepted() {
        let dir = temp_dir("domains");
        let mut book = FeedBook::open(dir.clone());
        book.import("openphish", "https://login.phish.example.com/a\nhttp://203.0.113.9/x\n", 5).unwrap();
        book.import("botvrij-domain", "evil.example.net\n", 5).unwrap();
        assert!(book.import("botvrij-domain", "*.example.net\n", 6).is_err());
        let state = book.state();
        let openphish = state.feeds.iter().find(|feed| feed.id == "openphish").unwrap();
        assert_eq!((openphish.kind, openphish.entries), (FeedKind::Domain, 1));
        assert!(state.feeds.iter().find(|feed| feed.id == "urlhaus").unwrap().url.is_none());
        assert_eq!(book.domain_hit("a.login.phish.example.com"), Some(("login.phish.example.com".into(), "OpenPhish community feed")));
        assert_eq!(book.domain_hit("phish.example.com"), None);
        assert!(!book.contains(&"203.0.113.9".parse().unwrap()));

        book.add_exception("example.net").unwrap();
        assert_eq!(book.domain_hit("evil.example.net"), None);
        let mut book = FeedBook::open(dir.clone());
        assert_eq!(book.domain_hit("evil.example.net"), None);
        book.set_enabled("openphish", false).unwrap();
        assert_eq!(book.domain_hit("login.phish.example.com"), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_lookup_names_every_list_holding_the_query_and_its_exception() {
        let dir = temp_dir("lookup");
        let mut book = FeedBook::open(dir.clone());
        book.import("feodo", "198.51.100.0/24\n", 0).unwrap();
        book.import("cins", "198.51.100.7\n", 0).unwrap();
        book.import("botvrij-domain", "evil.example.com\n", 0).unwrap();
        book.set_enabled("cins", false).unwrap();
        let hit = book.lookup(" 198.51.100.7 ").unwrap();
        assert_eq!((hit.feeds, hit.exception), (vec!["feodo".to_string(), "cins".to_string()], None));
        assert!(book.lookup("203.0.113.1").unwrap().feeds.is_empty());
        book.add_exception("198.51.100.0/28").unwrap();
        book.add_exception("example.com").unwrap();
        assert_eq!(book.lookup("198.51.100.7").unwrap().exception.as_deref(), Some("198.51.100.0/28"));
        let host = book.lookup("CDN.Evil.Example.com").unwrap();
        assert_eq!((host.feeds, host.exception.as_deref()), (vec!["botvrij-domain".to_string()], Some("example.com")));
        assert!(book.lookup("not a thing").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refresh_runs_daily_retries_hourly_and_keeps_the_last_good_list() {
        let dir = temp_dir("refresh");
        let mut book = FeedBook::open(dir.clone());
        book.set_auto_refresh(true).unwrap();
        book.set_enabled("sslbl", false).unwrap();
        let due: Vec<_> = book.due(0).iter().map(|feed| feed.id).collect();
        assert_eq!(due, ["feodo", "et-compromised", "cins", "botvrij-ip", "openphish", "botvrij-domain"]);

        book.refreshed("feodo", Ok("198.51.100.7\n".into()), 0).unwrap();
        assert!(!book.due(23 * HOUR).iter().any(|feed| feed.id == "feodo"));
        assert!(book.due(24 * HOUR).iter().any(|feed| feed.id == "feodo"));

        assert!(book.refreshed("feodo", Err("download failed: 503".into()), 24 * HOUR).is_err());
        assert!(book.refreshed("feodo", Ok("not a list\n".into()), 24 * HOUR).is_err());
        assert!(book.contains(&"198.51.100.7".parse().unwrap()));
        let feodo = book.state().feeds.into_iter().find(|feed| feed.id == "feodo").unwrap();
        assert!(feodo.error.unwrap().starts_with("line 1"));
        assert_eq!(feodo.updated_ms, Some(0));
        assert!(!book.due(24 * HOUR + HOUR / 2).iter().any(|feed| feed.id == "feodo"));
        assert!(book.due(25 * HOUR).iter().any(|feed| feed.id == "feodo"));

        book.set_auto_refresh(false).unwrap();
        assert!(book.due(u64::MAX).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
