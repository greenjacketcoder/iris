//! the threat-feed lists in force. each feed's last good list is saved as
//! plain text under `feeds\` beside the rules, with a small json of switches
//! and timestamps; only the merged ranges of the enabled feeds stay in memory.
//! a list is replaced only by one that parsed cleanly, so a failed import or
//! download always leaves the previous list enforcing.

use iris_core::feed::{parse_exception, EXCEPTIONS_MAX};
use iris_core::{feed_source, parse_feed, FeedInfo, FeedSource, FeedState, ThreatRanges, FEEDS};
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
    /// addresses and networks the user allowed past every feed, normalized
    #[serde(default)]
    exceptions: Vec<String>,
}

pub struct FeedBook {
    dir: PathBuf,
    saved: Saved,
    ranges: ThreatRanges,
}

impl FeedBook {
    pub fn open(dir: PathBuf) -> FeedBook {
        let saved = std::fs::read_to_string(dir.join("feeds.json"))
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        let mut book = FeedBook { dir, saved, ranges: ThreatRanges::default() };
        book.ranges = book.merge();
        book
    }

    fn meta(&self, id: &str) -> Meta {
        self.saved.feeds.get(id).cloned().unwrap_or_default()
    }

    fn list_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.txt"))
    }

    /// the enabled feeds' saved lists, merged, less the exceptions. a saved
    /// list that no longer parses (edited by hand) is skipped and logged
    /// rather than half-used
    fn merge(&self) -> ThreatRanges {
        let mut cidrs = Vec::new();
        for feed in FEEDS.iter().filter(|feed| self.meta(feed.id).enabled) {
            let Ok(text) = std::fs::read_to_string(self.list_path(feed.id)) else { continue };
            match parse_feed(&text) {
                Ok(list) => cidrs.extend(list),
                Err(error) => tracing::warn!(feed = feed.id, "saved threat feed unreadable: {error}"),
            }
        }
        let holes: Vec<_> = self.saved.exceptions.iter().filter_map(|entry| parse_exception(entry).ok()).collect();
        ThreatRanges::from_cidrs(&cidrs).subtract(&ThreatRanges::from_cidrs(&holes))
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
                        url: feed.url.to_string(),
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

    /// never block or alert on `entry` (an address or network) again
    pub fn add_exception(&mut self, entry: &str) -> anyhow::Result<()> {
        let entry = parse_exception(entry).map_err(anyhow::Error::msg)?.to_string();
        if self.saved.exceptions.contains(&entry) {
            return Ok(());
        }
        if self.saved.exceptions.len() >= EXCEPTIONS_MAX {
            anyhow::bail!("there are already {EXCEPTIONS_MAX} exceptions");
        }
        self.saved.exceptions.push(entry);
        self.save()?;
        self.ranges = self.merge();
        Ok(())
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
        self.ranges = self.merge();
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
        let list = parse_feed(text).map_err(anyhow::Error::msg)?;
        let normalized: String = list.iter().map(|cidr| format!("{cidr}\n")).collect();
        crate::rules::write_atomic(&self.list_path(feed.id), normalized.as_bytes())?;
        let meta = self.saved.feeds.entry(feed.id.to_string()).or_default();
        meta.entries = list.len() as u32;
        meta.updated_ms = Some(now_ms);
        meta.error = None;
        self.save()?;
        self.ranges = self.merge();
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> anyhow::Result<()> {
        let feed = Self::source(id)?;
        self.saved.feeds.entry(feed.id.to_string()).or_default().enabled = enabled;
        self.save()?;
        self.ranges = self.merge();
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
                meta.enabled && meta.tried_ms.is_none_or(|tried| now_ms.saturating_sub(tried) >= wait)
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
    let mut response = agent.get(feed.url).call().map_err(|error| format!("download failed: {error}"))?;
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
        book.add_exception("198.51.100.7").unwrap();
        book.add_exception("198.51.100.7/32").unwrap();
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
    fn refresh_runs_daily_retries_hourly_and_keeps_the_last_good_list() {
        let dir = temp_dir("refresh");
        let mut book = FeedBook::open(dir.clone());
        book.set_auto_refresh(true).unwrap();
        book.set_enabled("sslbl", false).unwrap();
        let due: Vec<_> = book.due(0).iter().map(|feed| feed.id).collect();
        assert_eq!(due, ["feodo", "et-compromised", "cins", "botvrij-ip"]);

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
