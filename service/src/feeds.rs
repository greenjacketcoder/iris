//! the threat-feed lists in force. each feed's last good list is saved as
//! plain text under `feeds\` beside the rules, with a small json of switches
//! and timestamps; only the merged ranges of the enabled feeds stay in memory.
//! a list is replaced only by one that parsed cleanly, so a failed import or
//! download always leaves the previous list enforcing.

use iris_core::feed::{parse_exception, parse_feed_url, parse_hash, parse_list, Exception, CUSTOM_FEEDS_MAX, EXCEPTIONS_MAX};
use iris_core::rule::Cidr;
use iris_core::{parse_domain, parse_feed, AddedFeed, DomainSet, FeedChoices, FeedInfo, FeedLookup, FeedKind, FeedState, ThreatRanges, FEEDS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// the most entries one batch lookup may carry
pub const LOOKUP_BATCH_MAX: usize = 500;
/// the longest single lookup entry; anything longer is no address, domain,
/// URL or hash worth checking
const QUERY_MAX_LEN: usize = 2_048;

/// a feed the book loads: a built-in one, or a list the user added by URL
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub kind: FeedKind,
    /// the only address the optional refresh contacts for this feed
    pub url: Option<String>,
    #[serde(default)]
    pub custom: bool,
}

/// the address of a list added by URL, checked and normalized
fn custom_url(url: &str, kind: FeedKind) -> anyhow::Result<String> {
    if kind == FeedKind::Hash {
        anyhow::bail!("a list added by URL must hold addresses or domains");
    }
    parse_feed_url(url).map_err(anyhow::Error::msg)
}

fn custom_source(id: String, url: String, kind: FeedKind) -> Source {
    let name = url.trim_start_matches("https://").chars().take(80).collect();
    Source { id, name, kind, url: Some(url), custom: true }
}

/// an address or network to block for every app, checked and normalized
fn blocked_entry(entry: &str) -> anyhow::Result<String> {
    let entry = entry.trim();
    iris_core::feed::parse_feed_entry(entry).map(|cidr| cidr.to_string()).map_err(|why| anyhow::anyhow!("{entry}: {why}"))
}

/// what one lookup entry asks about
enum Query {
    Ip(IpAddr),
    Net(Cidr),
    Host(String),
    Hash(String),
}

/// read a lookup entry: an address, a network, a domain, a URL (its host is
/// checked) or a file hash
fn parse_query(text: &str) -> Result<Query, String> {
    let text = text.trim();
    let shown = || text.chars().take(80).collect::<String>();
    if text.len() > QUERY_MAX_LEN {
        return Err(format!("{}... is too long to look up", shown()));
    }
    let text = iris_core::domainfeed::url_host(text).unwrap_or(text);
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(Query::Ip(ip));
    }
    if let Some(cidr) = Cidr::parse(text) {
        return Ok(Query::Net(cidr));
    }
    if let Some(hash) = parse_hash(text) {
        return Ok(Query::Hash(hash));
    }
    parse_domain(text).map(Query::Host).ok_or_else(|| format!("{} is not an IP address, network, domain or file hash", shown()))
}

/// whether two networks share an address. prefixes nest or are disjoint, so
/// one holds the other's base address exactly when they overlap
fn overlaps(a: &Cidr, b: &Cidr) -> bool {
    a.contains(b.addr) || b.contains(a.addr)
}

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
    /// unusable lines the list in force skipped
    #[serde(default)]
    skipped: u32,
}

fn on() -> bool {
    true
}

impl Default for Meta {
    fn default() -> Self {
        Meta { enabled: true, entries: 0, updated_ms: None, tried_ms: None, error: None, skipped: 0 }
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
    /// lists the user added by URL
    #[serde(default)]
    custom: Vec<Source>,
    /// addresses and networks the user blocked for every app, normalized
    #[serde(default)]
    blocked: Vec<String>,
}

pub struct FeedBook {
    dir: PathBuf,
    saved: Saved,
    ranges: ThreatRanges,
    /// the feed ranges plus the user's own blocks: what the firewall enforces
    enforced: ThreatRanges,
    /// the enabled domain feeds' hosts, less the domain exceptions
    domains: DomainSet,
    allowed_domains: DomainSet,
}

impl FeedBook {
    pub fn open(dir: PathBuf) -> FeedBook {
        let saved = crate::durable::load_or_default(&dir.join("feeds.json"), "threat feed settings");
        let mut book = FeedBook {
            dir,
            saved,
            ranges: ThreatRanges::default(),
            enforced: ThreatRanges::default(),
            domains: DomainSet::default(),
            allowed_domains: DomainSet::default(),
        };
        book.merge();
        book
    }

    /// the built-in feeds, then the user's
    fn sources(&self) -> Vec<Source> {
        let builtin = FEEDS.iter().map(|feed| Source {
            id: feed.id.to_string(),
            name: feed.name.to_string(),
            kind: feed.kind,
            url: feed.url.map(str::to_string),
            custom: false,
        });
        builtin.chain(self.saved.custom.iter().cloned()).collect()
    }

    pub(crate) fn source(&self, id: &str) -> anyhow::Result<Source> {
        self.sources().into_iter().find(|feed| feed.id == id).ok_or_else(|| anyhow::anyhow!("no threat feed named {id}"))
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
        for feed in self.sources().into_iter().filter(|feed| feed.kind != FeedKind::Hash && self.meta(&feed.id).enabled) {
            let Ok(text) = std::fs::read_to_string(self.list_path(&feed.id)) else { continue };
            let name: Arc<str> = feed.name.into();
            let read = match feed.kind {
                FeedKind::Ip => parse_feed(&text).map(|list| cidrs.extend(list)),
                _ => parse_list(feed.kind, &text).map(|(list, _)| list.into_iter().for_each(|host| domains.insert(host, name.clone()))),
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
                Exception::Domain(host) => allowed.insert(host, "exception".into()),
            }
        }
        self.ranges = ThreatRanges::from_cidrs(&cidrs).subtract(&ThreatRanges::from_cidrs(&holes));
        // the user's own blocks are not a feed's, so its exceptions do not cut them
        let blocked: Vec<Cidr> = self.saved.blocked.iter().filter_map(|entry| Cidr::parse(entry)).collect();
        self.enforced = self.ranges.union(&ThreatRanges::from_cidrs(&blocked));
        self.domains = domains;
        self.allowed_domains = allowed;
    }

    /// the listed name an enabled domain feed holds for `host` or a parent of
    /// it, with the feed's name, unless an exception covers it
    pub fn domain_hit(&self, host: &str) -> Option<(String, String)> {
        if self.allowed_domains.covers(host) {
            return None;
        }
        self.domains.find(host).map(|(listed, feed)| (listed.to_string(), feed.to_string()))
    }

    /// which saved lists name `query` (an address, network, domain, URL or
    /// file hash) and which exception lets it through
    pub fn lookup(&self, query: &str) -> anyhow::Result<FeedLookup> {
        self.lookup_many(&[query.to_string()])?.pop().expect("one answer per query").map_err(anyhow::Error::msg)
    }

    /// look up each of `queries`, answering in order. each saved list is read
    /// from disk and parsed once for the whole batch, since only the merged
    /// ranges stay in memory; this runs when the user asks, not per packet
    pub fn lookup_many(&self, queries: &[String]) -> anyhow::Result<Vec<Result<FeedLookup, String>>> {
        if queries.len() > LOOKUP_BATCH_MAX {
            anyhow::bail!("at most {LOOKUP_BATCH_MAX} entries can be looked up at once");
        }
        let parsed: Vec<Result<Query, String>> = queries.iter().map(|query| parse_query(query)).collect();
        let mut found: Vec<FeedLookup> = vec![FeedLookup::default(); queries.len()];
        let mut hash_lists = 0;
        for feed in self.sources() {
            let Ok(text) = std::fs::read_to_string(self.list_path(&feed.id)) else { continue };
            let listed: Box<dyn Fn(&Query) -> bool> = match feed.kind {
                FeedKind::Ip => {
                    let Ok(list) = parse_feed(&text) else { continue };
                    let ranges = ThreatRanges::from_cidrs(&list);
                    Box::new(move |query| match query {
                        Query::Ip(ip) => ranges.contains(ip),
                        Query::Net(net) => list.iter().any(|cidr| overlaps(cidr, net)),
                        _ => false,
                    })
                }
                FeedKind::Domain => {
                    let Ok((list, _)) = parse_list(feed.kind, &text) else { continue };
                    let names: HashSet<String> = list.into_iter().collect();
                    Box::new(move |query| match query {
                        Query::Host(host) => iris_core::domainfeed::domain_and_parents(host).any(|name| names.contains(name)),
                        _ => false,
                    })
                }
                FeedKind::Hash => {
                    let Ok((list, _)) = parse_list(feed.kind, &text) else { continue };
                    hash_lists += 1;
                    let hashes: HashSet<String> = list.into_iter().collect();
                    Box::new(move |query| matches!(query, Query::Hash(hash) if hashes.contains(hash)))
                }
            };
            for (query, hit) in parsed.iter().zip(found.iter_mut()) {
                if query.as_ref().is_ok_and(&listed) {
                    hit.feeds.push(feed.id.clone());
                }
            }
        }
        let exceptions: Vec<Exception> = self.saved.exceptions.iter().filter_map(|entry| parse_exception(entry).ok()).collect();
        Ok(parsed
            .into_iter()
            .zip(found)
            .zip(queries)
            .map(|((query, mut hit), text)| {
                let query = query?;
                if matches!(query, Query::Hash(_)) && hash_lists == 0 {
                    return Err(format!(
                        "{} is a file hash, and no hash list is loaded, so it cannot be checked. Import one under Threat feeds.",
                        text.trim()
                    ));
                }
                hit.exception = exceptions
                    .iter()
                    .find(|exception| match (exception, &query) {
                        (Exception::Range(cidr), Query::Ip(ip)) => cidr.contains(*ip),
                        (Exception::Range(cidr), Query::Net(net)) => overlaps(cidr, net),
                        (Exception::Domain(allowed), Query::Host(host)) => {
                            iris_core::domainfeed::domain_and_parents(host).any(|name| name == allowed)
                        }
                        _ => false,
                    })
                    .map(ToString::to_string);
                Ok(hit)
            })
            .collect())
    }

    pub fn ranges(&self) -> &ThreatRanges {
        &self.ranges
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.ranges.contains(ip)
    }

    /// what the firewall blocks for every app: the feeds and the user's blocks
    pub fn enforced(&self) -> &ThreatRanges {
        &self.enforced
    }

    /// block `entry`, a public address or network, for every app, or lift
    /// that block. false when nothing changed
    pub fn set_blocked(&mut self, entry: &str, blocked: bool) -> anyhow::Result<bool> {
        let entry = blocked_entry(entry)?;
        let had = self.saved.blocked.contains(&entry);
        if had == blocked {
            return Ok(false);
        }
        if blocked {
            if self.saved.blocked.len() >= EXCEPTIONS_MAX {
                anyhow::bail!("there are already {EXCEPTIONS_MAX} blocked addresses");
            }
            self.saved.blocked.push(entry);
        } else {
            self.saved.blocked.retain(|kept| *kept != entry);
        }
        self.save()?;
        self.merge();
        Ok(true)
    }

    pub fn state(&self) -> FeedState {
        FeedState {
            feeds: self
                .sources()
                .into_iter()
                .map(|feed| {
                    let meta = self.meta(&feed.id);
                    FeedInfo {
                        id: feed.id,
                        name: feed.name,
                        kind: feed.kind,
                        url: feed.url,
                        enabled: meta.enabled,
                        entries: meta.entries,
                        updated_ms: meta.updated_ms,
                        error: meta.error,
                        custom: feed.custom,
                        skipped: meta.skipped,
                    }
                })
                .collect(),
            auto_refresh: self.saved.auto_refresh,
            exceptions: self.saved.exceptions.clone(),
            blocked: self.saved.blocked.clone(),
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
        let (path, bytes) = self.file()?;
        crate::durable::write_with_backup(&path, &bytes)
    }

    /// the file the switches are saved in and what belongs there
    pub fn file(&self) -> anyhow::Result<(PathBuf, Vec<u8>)> {
        Ok((self.dir.join("feeds.json"), serde_json::to_vec(&self.saved)?))
    }

    /// the switches, added lists, exceptions and blocks as a backup keeps them
    pub fn choices(&self) -> FeedChoices {
        FeedChoices {
            daily_download: self.saved.auto_refresh,
            lists: FEEDS.iter().map(|feed| (feed.id.to_string(), self.meta(feed.id).enabled)).collect(),
            added: self
                .saved
                .custom
                .iter()
                .filter_map(|feed| Some(AddedFeed { url: feed.url.clone()?, kind: feed.kind, enabled: self.meta(&feed.id).enabled }))
                .collect(),
            exceptions: self.saved.exceptions.clone(),
            blocked: self.saved.blocked.clone(),
        }
    }

    /// a book with exactly these choices, nothing saved yet. the lists already
    /// on disk stay in use, and one added by URL starts empty
    pub fn with(&self, choices: &FeedChoices) -> anyhow::Result<FeedBook> {
        let mut saved = Saved { auto_refresh: choices.daily_download, feeds: self.saved.feeds.clone(), ..Saved::default() };
        for (id, enabled) in &choices.lists {
            anyhow::ensure!(FEEDS.iter().any(|feed| feed.id == id), "no threat feed named {id}");
            saved.feeds.entry(id.clone()).or_default().enabled = *enabled;
        }
        // before the loops, which compare each entry with all before it
        anyhow::ensure!(choices.added.len() <= CUSTOM_FEEDS_MAX, "at most {CUSTOM_FEEDS_MAX} lists can be added by URL");
        anyhow::ensure!(choices.exceptions.len() <= EXCEPTIONS_MAX, "at most {EXCEPTIONS_MAX} exceptions can be kept");
        anyhow::ensure!(choices.blocked.len() <= EXCEPTIONS_MAX, "at most {EXCEPTIONS_MAX} addresses can be blocked");
        for feed in &choices.added {
            let url = custom_url(&feed.url, feed.kind)?;
            anyhow::ensure!(saved.custom.iter().all(|other| other.url.as_deref() != Some(&url)), "{url} is listed twice");
            let source = match self.saved.custom.iter().find(|old| old.url.as_deref() == Some(&url) && old.kind == feed.kind) {
                Some(old) => old.clone(),
                None => {
                    // an id the old book used still has its list on disk
                    let free = |id: &String| self.source(id).is_err() && saved.custom.iter().all(|other| other.id != *id);
                    let id = (1..).map(|n| format!("custom-{n}")).find(free).expect("a free id");
                    saved.feeds.remove(&id);
                    custom_source(id, url, feed.kind)
                }
            };
            saved.feeds.entry(source.id.clone()).or_default().enabled = feed.enabled;
            saved.custom.push(source);
        }
        for gone in self.saved.custom.iter().filter(|old| saved.custom.iter().all(|feed| feed.id != old.id)) {
            saved.feeds.remove(&gone.id);
        }
        for entry in &choices.exceptions {
            let entry = parse_exception(entry).map_err(anyhow::Error::msg)?.to_string();
            if !saved.exceptions.contains(&entry) {
                saved.exceptions.push(entry);
            }
        }
        for entry in &choices.blocked {
            let entry = blocked_entry(entry)?;
            if !saved.blocked.contains(&entry) {
                saved.blocked.push(entry);
            }
        }
        let mut book = FeedBook {
            dir: self.dir.clone(),
            saved,
            ranges: ThreatRanges::default(),
            enforced: ThreatRanges::default(),
            domains: DomainSet::default(),
            allowed_domains: DomainSet::default(),
        };
        book.merge();
        Ok(book)
    }

    /// delete the saved lists of `old`'s added feeds that this book dropped
    pub fn forget_lists_of(&self, old: &FeedBook) {
        for feed in old.saved.custom.iter().filter(|old| self.source(&old.id).is_err()) {
            self.delete_list(&feed.id);
        }
    }

    fn delete_list(&self, id: &str) {
        match std::fs::remove_file(self.list_path(id)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => tracing::warn!(feed = id, "could not delete a removed list: {error}"),
            _ => {}
        }
    }

    /// add a list the user names by URL, of `kind` addresses or domains. it
    /// stays empty until imported, or downloaded by the opt-in daily refresh.
    /// returns its id
    pub fn add_custom(&mut self, url: &str, kind: FeedKind) -> anyhow::Result<String> {
        let url = custom_url(url, kind)?;
        if self.saved.custom.iter().any(|feed| feed.url.as_deref() == Some(url.as_str())) {
            anyhow::bail!("that list is already added");
        }
        if self.saved.custom.len() >= CUSTOM_FEEDS_MAX {
            anyhow::bail!("there are already {CUSTOM_FEEDS_MAX} lists added by URL");
        }
        let id = (1..).map(|n| format!("custom-{n}")).find(|id| self.source(id).is_err()).expect("a free id");
        self.saved.custom.push(custom_source(id.clone(), url, kind));
        self.saved.feeds.remove(&id);
        self.save()?;
        Ok(id)
    }

    /// drop a list the user added, its saved copy, and its blocks
    pub fn remove_custom(&mut self, id: &str) -> anyhow::Result<()> {
        let before = self.saved.custom.len();
        self.saved.custom.retain(|feed| feed.id != id);
        if self.saved.custom.len() == before {
            anyhow::bail!("no list added by URL is named {id}");
        }
        self.saved.feeds.remove(id);
        self.save()?;
        self.delete_list(id);
        self.merge();
        Ok(())
    }

    /// replace a feed's list with `text`; unusable lines are skipped and
    /// counted, but a list that is mostly unusable is refused
    pub fn import(&mut self, id: &str, text: &str, now_ms: u64) -> anyhow::Result<()> {
        self.import_list(id, text, now_ms, false)
    }

    /// [`Self::import`]. with `keep_nonempty`, a list that comes back empty
    /// while the one in force has entries is refused: a retired feed or a CDN
    /// glitch must not silently lift every block the feed made
    fn import_list(&mut self, id: &str, text: &str, now_ms: u64, keep_nonempty: bool) -> anyhow::Result<()> {
        let feed = self.source(id)?;
        let (list, skipped) = parse_list(feed.kind, text).map_err(anyhow::Error::msg)?;
        if keep_nonempty && list.is_empty() && self.meta(&feed.id).entries > 0 {
            anyhow::bail!("the list came back empty, so the last list stays in force");
        }
        if skipped > 0 {
            tracing::warn!(feed = feed.id, skipped, "skipped unusable lines in a threat feed");
        }
        let normalized: String = list.iter().map(|entry| format!("{entry}\n")).collect();
        crate::durable::write_atomic(&self.list_path(&feed.id), normalized.as_bytes())?;
        let meta = self.saved.feeds.entry(feed.id).or_default();
        meta.entries = list.len() as u32;
        meta.updated_ms = Some(now_ms);
        meta.error = None;
        meta.skipped = u32::try_from(skipped).unwrap_or(u32::MAX);
        self.save()?;
        self.merge();
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> anyhow::Result<()> {
        let feed = self.source(id)?;
        self.saved.feeds.entry(feed.id).or_default().enabled = enabled;
        self.save()?;
        self.merge();
        Ok(())
    }

    pub fn set_auto_refresh(&mut self, enabled: bool) -> anyhow::Result<()> {
        self.saved.auto_refresh = enabled;
        self.save()
    }

    /// the enabled feeds whose download is due. none while refresh is off
    pub fn due(&self, now_ms: u64) -> Vec<Source> {
        if !self.saved.auto_refresh {
            return Vec::new();
        }
        self.sources()
            .into_iter()
            .filter(|feed| {
                let meta = self.meta(&feed.id);
                let wait = if meta.error.is_some() { RETRY_AFTER_MS } else { REFRESH_EVERY_MS };
                feed.url.is_some() && meta.enabled && meta.tried_ms.is_none_or(|tried| now_ms.saturating_sub(tried) >= wait)
            })
            .collect()
    }

    /// record a download: a clean list replaces the old one, anything else is
    /// kept as the feed's error while the last good list stays in force
    pub fn refreshed(&mut self, id: &str, downloaded: Result<String, String>, now_ms: u64) -> anyhow::Result<()> {
        let result = downloaded.map_err(anyhow::Error::msg).and_then(|text| self.import_list(id, &text, now_ms, true));
        let meta = self.saved.feeds.entry(self.source(id)?.id).or_default();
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
pub fn download(feed: &Source) -> Result<String, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .max_redirects(0)
        .build();
    let agent = ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::default(), PublicOnly::default());
    let url = feed.url.as_deref().ok_or("this list can only be imported from a file")?;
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

/// resolves a list's host as usual, then refuses it when any address it
/// resolved to is not public, so a list URL cannot reach a service on the
/// machine or the LAN as SYSTEM. ureq connects only to the addresses this
/// returns, so the check pins the connection with no second lookup
#[cfg(windows)]
#[derive(Debug, Default)]
struct PublicOnly(ureq::unversioned::resolver::DefaultResolver);

#[cfg(windows)]
impl ureq::unversioned::resolver::Resolver for PublicOnly {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.0.resolve(uri, config, timeout)?;
        if addrs.iter().any(|addr| !iris_core::feed::is_public_addr(addr.ip())) {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the list's host resolves to a local or private address",
            )));
        }
        Ok(addrs)
    }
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
        assert!(book.import("feodo", "198.51.100.9\n<html>\n</html>\n", 2_000).is_err());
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
    fn an_address_blocked_by_the_user_is_enforced_but_not_called_a_feed_hit() {
        let dir = temp_dir("user-blocks");
        let mut book = FeedBook::open(dir.clone());
        let ip = "198.51.100.7".parse().unwrap();
        assert!(book.set_blocked("198.51.100.7", true).unwrap());
        assert!(!book.set_blocked("198.51.100.7/32", true).unwrap(), "already blocked");
        assert!(book.set_blocked("192.168.1.1", true).is_err(), "never the LAN");
        assert!(book.set_blocked("evil.example.com", true).is_err());
        assert!(book.enforced().contains(&ip));
        assert!(!book.contains(&ip), "the user's block is not a threat-feed listing");
        assert_eq!(book.state().blocked, ["198.51.100.7/32"]);
        // an exception lifts feed listings, not the user's own block
        book.add_exception("198.51.100.7").unwrap();
        assert!(book.enforced().contains(&ip));

        let mut book = FeedBook::open(dir.clone());
        assert!(book.enforced().contains(&ip), "survives a restart");
        assert!(book.set_blocked("198.51.100.7", false).unwrap());
        assert!(!book.set_blocked("198.51.100.7", false).unwrap());
        assert!(!book.enforced().contains(&ip));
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
        assert_eq!(book.domain_hit("a.login.phish.example.com"), Some(("login.phish.example.com".into(), "OpenPhish community feed".into())));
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
    fn a_batch_lookup_answers_in_order_for_addresses_networks_urls_and_hashes() {
        let dir = temp_dir("batch");
        let mut book = FeedBook::open(dir.clone());
        book.import("feodo", "198.51.100.0/24\n", 0).unwrap();
        book.import("botvrij-domain", "evil.example.com\n", 0).unwrap();
        book.add_exception("198.51.100.128/25").unwrap();
        let sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let queries: Vec<String> = [
            "198.51.100.7",
            "198.51.0.0/16",
            "203.0.113.0/24",
            "https://a.evil.example.com:8443/x?y",
            "http://[2001:db8::1]/x",
            "not a thing",
            sha256,
            "198.51.100.200",
        ]
        .map(String::from)
        .to_vec();
        let found = book.lookup_many(&queries).unwrap();
        let feeds = |index: usize| found[index].as_ref().unwrap().feeds.clone();
        assert_eq!(feeds(0), ["feodo"]);
        assert_eq!(feeds(1), ["feodo"]);
        assert!(feeds(2).is_empty());
        assert_eq!(feeds(3), ["botvrij-domain"]);
        assert!(feeds(4).is_empty());
        assert!(found[5].as_ref().unwrap_err().contains("not an IP address"));
        assert!(found[6].as_ref().unwrap_err().contains("no hash list is loaded"));
        assert_eq!(found[7].as_ref().unwrap().exception.as_deref(), Some("198.51.100.128/25"));

        book.import("malwarebazaar", &format!("# hashes\n{}\n", sha256.to_uppercase()), 0).unwrap();
        let hashes = book.lookup_many(&[sha256.to_string(), "d41d8cd98f00b204e9800998ecf8427e".into()]).unwrap();
        assert_eq!(hashes[0].as_ref().unwrap().feeds, ["malwarebazaar"]);
        assert!(hashes[1].as_ref().unwrap().feeds.is_empty());
        // a hash list never blocks anything
        assert_eq!(book.ranges().len(), 1);

        assert!(book.lookup_many(&vec!["198.51.100.7".to_string(); LOOKUP_BATCH_MAX + 1]).is_err());
        assert!(book.lookup(&"a".repeat(QUERY_MAX_LEN + 1)).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_list_added_by_url_is_validated_refreshed_like_the_rest_and_removable() {
        let dir = temp_dir("custom");
        let mut book = FeedBook::open(dir.clone());
        assert!(book.add_custom("http://lists.example.com/a.txt", FeedKind::Ip).is_err());
        assert!(book.add_custom("https://lists.example.com/h.txt", FeedKind::Hash).is_err());
        let id = book.add_custom("https://lists.example.com/a.txt", FeedKind::Ip).unwrap();
        assert_eq!(id, "custom-1");
        assert!(book.add_custom("https://lists.example.com/a.txt", FeedKind::Ip).is_err());
        let custom = book.state().feeds.into_iter().find(|feed| feed.id == id).unwrap();
        assert!(custom.custom && custom.enabled && custom.updated_ms.is_none());
        assert_eq!(custom.url.as_deref(), Some("https://lists.example.com/a.txt"));

        assert!(book.due(0).is_empty());
        book.set_auto_refresh(true).unwrap();
        assert!(book.due(0).iter().any(|feed| feed.id == id));
        book.refreshed(&id, Ok("203.0.113.7\n".into()), 0).unwrap();
        assert!(book.contains(&"203.0.113.7".parse().unwrap()));
        assert!(book.refreshed(&id, Ok("10.0.0.1\n".into()), HOUR).is_err());

        let mut book = FeedBook::open(dir.clone());
        assert!(book.contains(&"203.0.113.7".parse().unwrap()));
        for n in 2..=CUSTOM_FEEDS_MAX {
            book.add_custom(&format!("https://lists.example.com/{n}.txt"), FeedKind::Domain).unwrap();
        }
        assert!(book.add_custom("https://lists.example.com/full.txt", FeedKind::Domain).is_err());
        book.remove_custom(&id).unwrap();
        assert!(book.remove_custom(&id).is_err());
        assert!(book.remove_custom("feodo").is_err());
        assert!(!book.contains(&"203.0.113.7".parse().unwrap()));
        assert!(!book.list_path(&id).exists());
        assert_eq!(book.add_custom("https://lists.example.com/again.txt", FeedKind::Ip).unwrap(), "custom-1");
        assert!(book.state().feeds.iter().find(|feed| feed.id == "custom-1").unwrap().updated_ms.is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refresh_runs_daily_retries_hourly_and_keeps_the_last_good_list() {
        let dir = temp_dir("refresh");
        let mut book = FeedBook::open(dir.clone());
        book.set_auto_refresh(true).unwrap();
        book.set_enabled("spamhaus-drop", false).unwrap();
        let due: Vec<_> = book.due(0).into_iter().map(|feed| feed.id).collect();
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

    #[test]
    fn an_empty_refresh_keeps_the_last_list_and_a_stray_line_is_counted() {
        let dir = temp_dir("empty-refresh");
        let mut book = FeedBook::open(dir.clone());
        book.refreshed("feodo", Ok("198.51.100.7\n10.0.0.1\n198.51.100.8\n".into()), 0).unwrap();
        let feodo = |book: &FeedBook| book.state().feeds.into_iter().find(|feed| feed.id == "feodo").unwrap();
        assert_eq!((feodo(&book).entries, feodo(&book).skipped), (2, 1));

        // a retired feed's header-only page, or a CDN's empty 200
        assert!(book.refreshed("feodo", Ok("# deprecated\n".into()), HOUR).is_err());
        assert!(book.contains(&"198.51.100.7".parse().unwrap()));
        let after = feodo(&book);
        assert_eq!((after.entries, after.updated_ms), (2, Some(0)));
        assert!(after.error.unwrap().contains("came back empty"));

        // a hand import of an empty list is the user's own choice
        book.import("feodo", "", 2 * HOUR).unwrap();
        assert_eq!(feodo(&book).entries, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
