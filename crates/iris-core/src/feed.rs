//! threat-intel blocklists. an address feed is a plain text list of addresses
//! and CIDR prefixes, one per line with `#` comments, the format abuse.ch and
//! Emerging Threats publish; a domain feed lists host names (see
//! [`crate::domainfeed`]). the user imports a downloaded copy, or opts into
//! a daily refresh from the fixed URLs below; either way the text is parsed
//! strictly here before anything is enforced, so a changed format or an error
//! page is refused instead of half-read.

use crate::rule::Cidr;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// what a feed lists
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// addresses and networks, blocked by the firewall
    Ip,
    /// host names, warned about when an app looks one up
    Domain,
    /// file hashes (MD5, SHA-1, SHA-256), only ever looked up by hand
    Hash,
}

/// a feed iris knows how to load
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedSource {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: FeedKind,
    /// the only address the optional refresh ever contacts for this feed.
    /// None for a list that can only be imported from a file
    pub url: Option<&'static str>,
}

pub const FEEDS: &[FeedSource] = &[
    FeedSource {
        id: "feodo",
        name: "abuse.ch Feodo Tracker",
        kind: FeedKind::Ip,
        url: Some("https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    },
    FeedSource {
        id: "spamhaus-drop",
        name: "Spamhaus DROP",
        kind: FeedKind::Ip,
        // hijacked and criminal-run networks; replaces abuse.ch SSLBL, retired
        // in January 2025
        url: Some("https://www.spamhaus.org/drop/drop.txt"),
    },
    FeedSource {
        id: "et-compromised",
        name: "Emerging Threats compromised IPs",
        kind: FeedKind::Ip,
        url: Some("https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
    },
    FeedSource {
        id: "cins",
        name: "CINS Score bad guys",
        kind: FeedKind::Ip,
        url: Some("https://cinsscore.com/list/ci-badguys.txt"),
    },
    FeedSource {
        id: "botvrij-ip",
        name: "Botvrij.eu IP addresses",
        kind: FeedKind::Ip,
        url: Some("https://www.botvrij.eu/data/ioclist.ip-dst.raw"),
    },
    FeedSource {
        id: "urlhaus",
        name: "abuse.ch URLhaus hosts",
        kind: FeedKind::Domain,
        // abuse.ch exports need a personal Auth-Key since October 2026, so
        // this list is imported from a file the user downloads with their key
        url: None,
    },
    FeedSource {
        id: "openphish",
        name: "OpenPhish community feed",
        kind: FeedKind::Domain,
        // openphish.com/feed.txt redirects here, and downloads never follow
        // redirects
        url: Some("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"),
    },
    FeedSource {
        id: "botvrij-domain",
        name: "Botvrij.eu domains",
        kind: FeedKind::Domain,
        url: Some("https://www.botvrij.eu/data/ioclist.domain.raw"),
    },
    FeedSource {
        id: "malwarebazaar",
        name: "abuse.ch MalwareBazaar file hashes",
        kind: FeedKind::Hash,
        // like URLhaus, its exports need a personal Auth-Key since October
        // 2026, and no keyless hash list exists, so this is import-only
        url: None,
    },
];

pub fn feed_source(id: &str) -> Option<&'static FeedSource> {
    FEEDS.iter().find(|feed| feed.id == id)
}

/// the largest feed accepted. the real ones are tens of kilobytes
pub const FEED_MAX_BYTES: usize = 2 * 1024 * 1024;
/// the most entries one feed may carry. CINS is the largest at 15k (it caps
/// its own list there); Emerging Threats is about 2k
pub const FEED_MAX_ENTRIES: usize = 50_000;
/// the most exceptions kept; each is one range subtracted on every rebuild
pub const EXCEPTIONS_MAX: usize = 1_000;
/// the most lists the user may add by URL
pub const CUSTOM_FEEDS_MAX: usize = 10;
/// the longest list URL accepted
const URL_MAX_LEN: usize = 2_048;
/// the widest prefix a feed may block. anything wider is a broken or hostile
/// list that would cut off a large part of the internet
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 32;

/// what the Settings page shows for one feed
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedInfo {
    pub id: String,
    pub name: String,
    pub kind: FeedKind,
    /// None for an import-only list
    pub url: Option<String>,
    pub enabled: bool,
    pub entries: u32,
    /// when the list in force was imported or downloaded
    pub updated_ms: Option<u64>,
    /// why the last import or refresh was refused; the previous list stays
    pub error: Option<String>,
    /// added by the user by URL, so it can be removed
    #[serde(default)]
    pub custom: bool,
    /// unusable lines the list in force skipped
    #[serde(default)]
    pub skipped: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedState {
    pub feeds: Vec<FeedInfo>,
    /// the daily download from the fixed URLs. off unless the user turns it on
    pub auto_refresh: bool,
    /// addresses, networks, and domains never blocked or alerted on,
    /// whatever a feed says
    pub exceptions: Vec<String>,
    /// addresses and networks the user blocked for every app
    #[serde(default)]
    pub blocked: Vec<String>,
}

/// what the feeds say about one address or domain
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedLookup {
    /// the ids of the feeds whose saved list names it, enabled or not
    pub feeds: Vec<String>,
    /// the exception that keeps those feeds from acting on it, if any
    pub exception: Option<String>,
}

/// one exception: an address or network the address feeds may not block, or a
/// domain (and its subdomains) the domain feeds may not flag
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exception {
    Range(Cidr),
    Domain(String),
}

impl std::fmt::Display for Exception {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exception::Range(cidr) => cidr.fmt(f),
            Exception::Domain(host) => f.write_str(host),
        }
    }
}

/// an exception entry as typed or taken from an alert, normalized. a wide
/// network only unblocks more, so it has no width limit
pub fn parse_exception(text: &str) -> Result<Exception, String> {
    Cidr::parse(text)
        .map(Exception::Range)
        .or_else(|| crate::domainfeed::parse_domain(text).map(Exception::Domain))
        .ok_or_else(|| format!("{} is not an IP address, network, or domain", text.trim()))
}

/// parse a list with the parser its kind needs, as normalized entries and
/// how many lines were skipped as unusable
pub fn parse_list(kind: FeedKind, text: &str) -> Result<(Vec<String>, usize), String> {
    match kind {
        FeedKind::Ip => feed_lines(text).map(|(list, skipped)| (list.iter().map(ToString::to_string).collect(), skipped)),
        FeedKind::Domain => crate::domainfeed::domain_lines(text),
        FeedKind::Hash => hash_lines(text),
    }
}

/// read a list line by line. text after a `comments` character and blank
/// lines are ignored; `read` turns a line into an entry, ignores it (None), or
/// says why it is unusable. an unusable line is skipped and counted, so one
/// stray entry does not cost the whole list, but more unusable lines than
/// entries means the format is not what was expected (an error page, a
/// changed layout), and blocking from a partial read would silently block
/// less, so the list is refused. errors never quote the text, which can come
/// from any server
pub(crate) fn parse_lines<T>(
    text: &str,
    comments: &[char],
    mut read: impl FnMut(&str) -> Result<Option<T>, &'static str>,
) -> Result<(Vec<T>, usize), String> {
    if text.len() > FEED_MAX_BYTES {
        return Err(format!("the list is larger than {} MB", FEED_MAX_BYTES / (1024 * 1024)));
    }
    let mut entries = Vec::new();
    let mut skipped = 0;
    let mut first_bad = None;
    for (index, line) in text.lines().enumerate() {
        let entry = line.split(comments).next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        match read(entry) {
            Ok(Some(item)) => entries.push(item),
            Ok(None) => {}
            Err(why) => {
                skipped += 1;
                first_bad.get_or_insert((index + 1, why));
            }
        }
    }
    match first_bad {
        Some((line, why)) if skipped > entries.len() => {
            Err(format!("line {line}: {why} ({skipped} of {} lines unusable)", skipped + entries.len()))
        }
        _ => Ok((entries, skipped)),
    }
}

fn too_many<T>(entries: &[T]) -> Result<(), String> {
    if entries.len() > FEED_MAX_ENTRIES {
        return Err(format!("the list has more than {FEED_MAX_ENTRIES} entries"));
    }
    Ok(())
}

/// an MD5, SHA-1 or SHA-256 as lowercase hex. None for anything else
pub fn parse_hash(text: &str) -> Option<String> {
    let hash = text.trim();
    (matches!(hash.len(), 32 | 40 | 64) && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hash.to_ascii_lowercase())
}

/// parse a hash list: one hash per non-comment line, unusable lines
/// skipped (see [`parse_lines`]). duplicates collapse
pub fn parse_hash_feed(text: &str) -> Result<Vec<String>, String> {
    hash_lines(text).map(|(hashes, _)| hashes)
}

fn hash_lines(text: &str) -> Result<(Vec<String>, usize), String> {
    let (mut hashes, skipped) =
        parse_lines(text, &['#'], |entry| parse_hash(entry).map(Some).ok_or("not an MD5, SHA-1 or SHA-256 hash"))?;
    hashes.sort();
    hashes.dedup();
    too_many(&hashes)?;
    Ok((hashes, skipped))
}

/// a list URL the user adds: https only, a named host (no address, no
/// login), no spaces, and not absurdly long. the refresh only ever GETs it
pub fn parse_feed_url(text: &str) -> Result<String, String> {
    let url = text.trim();
    let refuse = |why: &str| Err(format!("{why}: {}", url.chars().take(80).collect::<String>()));
    if url.len() > URL_MAX_LEN || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return refuse("not a usable list address");
    }
    let Some(rest) = url.get(..8).filter(|scheme| scheme.eq_ignore_ascii_case("https://")).map(|_| &url[8..]) else {
        return refuse("a list address must start with https://");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return refuse("a list address may not carry a login");
    }
    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
    if !port.is_empty() && port.parse::<u16>().is_err() {
        return refuse("not a valid port");
    }
    let Some(host) = crate::domainfeed::parse_domain(host) else {
        return refuse("a list address needs a host name, not an IP address");
    };
    if is_local_name(&host) {
        return refuse("a list address must be on the public internet");
    }
    Ok(format!("https://{rest}"))
}

/// names that only ever resolve inside the machine or the LAN. checked
/// without a lookup, so adding a list sends nothing; the refresh checks the
/// addresses the name actually resolves to
fn is_local_name(host: &str) -> bool {
    const LOCAL: [&str; 8] = ["localhost", "local", "lan", "internal", "intranet", "home", "corp", "home.arpa"];
    LOCAL.iter().any(|suffix| host == *suffix || host.strip_suffix(suffix).is_some_and(|rest| rest.ends_with('.')))
}

/// whether a list may be downloaded from `addr`: refused for loopback,
/// private, link-local, carrier-grade NAT, multicast and unspecified
/// addresses, so a list URL cannot reach into the machine or the LAN
pub fn is_public_addr(addr: IpAddr) -> bool {
    let width = if addr.is_ipv4() { 32 } else { 128 };
    !touches_reserved(&Cidr { addr, prefix: width })
}

/// parse an address feed: every non-comment line a public address or prefix
/// no wider than /8 (v4) or /32 (v6). unusable lines are skipped (see
/// [`parse_lines`])
pub fn parse_feed(text: &str) -> Result<Vec<Cidr>, String> {
    feed_lines(text).map(|(entries, _)| entries)
}

fn feed_lines(text: &str) -> Result<(Vec<Cidr>, usize), String> {
    // abuse.ch comments with '#', Spamhaus with ';'
    let (entries, skipped) = parse_lines(text, &['#', ';'], |entry| parse_feed_entry(entry).map(Some))?;
    too_many(&entries)?;
    Ok((entries, skipped))
}

/// one address feed entry, or why it cannot be blocked
pub fn parse_feed_entry(entry: &str) -> Result<Cidr, &'static str> {
    let cidr = Cidr::parse(entry).ok_or("not an IP address or network")?;
    let min = if cidr.addr.is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
    if cidr.prefix < min {
        return Err("network too wide to block");
    }
    if touches_reserved(&cidr) {
        return Err("not a public address");
    }
    Ok(cidr)
}

/// non-public v4 blocks a feed entry must not overlap: this host, private,
/// carrier-grade NAT (Tailscale), loopback, link-local, multicast, reserved
const RESERVED_V4: [(u32, u8); 9] = [
    (0x0000_0000, 8),
    (0x0a00_0000, 8),
    (0x6440_0000, 10),
    (0x7f00_0000, 8),
    (0xa9fe_0000, 16),
    (0xac10_0000, 12),
    (0xc0a8_0000, 16),
    (0xe000_0000, 4),
    (0xf000_0000, 4),
];
/// v6 equivalents: unspecified/loopback, v4-mapped, NAT64, unique local,
/// link-local, multicast
const RESERVED_V6: [(u128, u8); 6] = [
    (0, 127),
    (0xffff_0000_0000, 96),
    (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),
];

/// whether any address in the entry is non-public. checks the whole range, not
/// just its first address, so 192.0.0.0/8 cannot take 192.168/16 with it
fn touches_reserved(cidr: &Cidr) -> bool {
    fn span<T: Copy + std::ops::BitAnd<Output = T> + std::ops::BitOr<Output = T> + std::ops::Not<Output = T>>(
        addr: T,
        host: T,
    ) -> (T, T) {
        (addr & !host, addr | host)
    }
    match cidr.addr {
        IpAddr::V4(addr) => {
            let (low, high) = span(u32::from(addr), u32::MAX.checked_shr(u32::from(cidr.prefix)).unwrap_or(0));
            RESERVED_V4.iter().any(|&(base, prefix)| {
                let (r_low, r_high) = span(base, u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0));
                low <= r_high && r_low <= high
            })
        }
        IpAddr::V6(addr) => {
            let (low, high) = span(u128::from(addr), u128::MAX.checked_shr(u32::from(cidr.prefix)).unwrap_or(0));
            RESERVED_V6.iter().any(|&(base, prefix)| {
                let (r_low, r_high) = span(base, u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0));
                low <= r_high && r_low <= high
            })
        }
    }
}

/// every blocked address as sorted, merged, inclusive ranges: overlapping and
/// adjacent entries from any feed collapse into one, which is what keeps the
/// firewall filters few. about 16 bytes per v4 range
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreatRanges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl ThreatRanges {
    pub fn from_cidrs<'a>(cidrs: impl IntoIterator<Item = &'a Cidr>) -> ThreatRanges {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for cidr in cidrs {
            match cidr.addr {
                IpAddr::V4(addr) => {
                    let low = u32::from(addr);
                    let host = u32::MAX.checked_shr(u32::from(cidr.prefix)).unwrap_or(0);
                    v4.push((low, low | host));
                }
                IpAddr::V6(addr) => {
                    let low = u128::from(addr);
                    let host = u128::MAX.checked_shr(u32::from(cidr.prefix)).unwrap_or(0);
                    v6.push((low, low | host));
                }
            }
        }
        ThreatRanges { v4: merge(v4), v6: merge(v6) }
    }

    pub fn v4(&self) -> &[(u32, u32)] {
        &self.v4
    }

    pub fn v6(&self) -> &[(u128, u128)] {
        &self.v6
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// these ranges with every address in `holes` taken out
    pub fn subtract(&self, holes: &ThreatRanges) -> ThreatRanges {
        ThreatRanges { v4: cut(&self.v4, &holes.v4), v6: cut(&self.v6, &holes.v6) }
    }

    /// every address in either
    pub fn union(&self, other: &ThreatRanges) -> ThreatRanges {
        ThreatRanges { v4: merge([&self.v4[..], &other.v4[..]].concat()), v6: merge([&self.v6[..], &other.v6[..]].concat()) }
    }

    /// every range as the fewest CIDR prefixes that cover it exactly, one
    /// per line, v4 first
    pub fn to_cidr_lines(&self) -> String {
        let mut out = String::new();
        for &(low, high) in &self.v4 {
            for (start, prefix) in split_cidrs(u128::from(low), u128::from(high), 32) {
                out.push_str(&format!("{}/{prefix}\n", std::net::Ipv4Addr::from(start as u32)));
            }
        }
        for &(low, high) in &self.v6 {
            for (start, prefix) in split_cidrs(low, high, 128) {
                out.push_str(&format!("{}/{prefix}\n", std::net::Ipv6Addr::from(start)));
            }
        }
        out
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        fn hit<T: Ord + Copy>(ranges: &[(T, T)], x: T) -> bool {
            let after = ranges.partition_point(|(low, _)| *low <= x);
            after > 0 && x <= ranges[after - 1].1
        }
        match ip {
            IpAddr::V4(v4) => hit(&self.v4, u32::from(*v4)),
            IpAddr::V6(v6) => hit(&self.v6, u128::from(*v6)),
        }
    }
}

trait Next: Copy + Ord {
    fn next(self) -> Option<Self>;
    fn prev(self) -> Option<Self>;
}

impl Next for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
    fn prev(self) -> Option<Self> {
        self.checked_sub(1)
    }
}

impl Next for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
    fn prev(self) -> Option<Self> {
        self.checked_sub(1)
    }
}

/// the inclusive range `low..=high` of a `bits`-wide address space as aligned
/// prefixes, largest first
fn split_cidrs(low: u128, high: u128, bits: u32) -> Vec<(u128, u32)> {
    // the last offset in a block of 2^size addresses
    let span = |size: u32| u128::MAX.checked_shr(128 - size).unwrap_or(0);
    let mut out = Vec::new();
    let mut start = low;
    loop {
        // the widest block that starts at `start` (alignment) and stays in range
        let mut size = start.trailing_zeros().min(bits);
        while size > 0 && start.checked_add(span(size)).is_none_or(|end| end > high) {
            size -= 1;
        }
        out.push((start, bits - size));
        let end = start + span(size);
        if end >= high {
            break;
        }
        start = end + 1;
    }
    out
}

/// sorted, merged `ranges` minus sorted, merged `holes`
fn cut<T: Next>(ranges: &[(T, T)], holes: &[(T, T)]) -> Vec<(T, T)> {
    let mut out = Vec::with_capacity(ranges.len());
    for &(low, high) in ranges {
        let mut start = Some(low);
        for &(h_low, h_high) in holes.iter().skip_while(|hole| hole.1 < low).take_while(|hole| hole.0 <= high) {
            let Some(from) = start else { break };
            if h_low > from {
                // h_low > from >= 0, so there is an address before it
                out.push((from, h_low.prev().unwrap_or(from)));
            }
            start = if h_high >= high { None } else { h_high.next() };
        }
        if let Some(from) = start {
            out.push((from, high));
        }
    }
    out.shrink_to_fit();
    out
}

fn merge<T: Next>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (low, high) in ranges {
        match merged.last_mut() {
            // overlapping, or starting right after the previous range ends
            Some(last) if last.1.next().is_none_or(|after| low <= after) => {
                last.1 = last.1.max(high);
            }
            _ => merged.push((low, high)),
        }
    }
    merged.shrink_to_fit();
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_the_abuse_ch_layout_with_comments_and_blank_lines() {
        let text = "################\n# abuse.ch Feodo Tracker\r\n#\n# DstIP\n162.243.103.246\r\n\n  178.62.3.223  \n203.0.113.0/24 # range\n# END 3 entries\n";
        let entries = parse_feed(text).unwrap();
        assert_eq!(
            entries.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["162.243.103.246/32", "178.62.3.223/32", "203.0.113.0/24"]
        );
        assert!(parse_feed("# deprecated, nothing listed\n").unwrap().is_empty());
        assert!(parse_feed("").unwrap().is_empty());
    }

    #[test]
    fn parses_the_spamhaus_drop_layout_with_semicolon_comments() {
        let text = "; Spamhaus DROP List 2026/12/18\r\n; Expires: Fri, 19 Dec 2026\n1.10.16.0/20 ; SBL256894\n1.19.0.0/16 ; SBL434604\n";
        let entries = parse_feed(text).unwrap();
        assert_eq!(entries.iter().map(ToString::to_string).collect::<Vec<_>>(), ["1.10.16.0/20", "1.19.0.0/16"]);
    }

    #[test]
    fn a_stray_line_is_skipped_and_counted_but_a_mostly_bad_list_is_refused() {
        let (entries, skipped) = parse_list(FeedKind::Ip, "1.2.3.4\n10.0.0.1\n5.6.7.8\n").unwrap();
        assert_eq!((entries, skipped), (vec!["1.2.3.4/32".to_string(), "5.6.7.8/32".to_string()], 1));
        let error = parse_feed("1.2.3.4\n<html><body>\nrate limited secret-token\n</body></html>\n").unwrap_err();
        assert!(error.starts_with("line 2:"), "{error}");
        assert!(!error.contains("secret-token") && !error.contains("html"), "a parse error must not quote the response: {error}");
        assert_eq!(parse_list(FeedKind::Hash, &format!("{}\nnope\n", "a".repeat(64))).unwrap().1, 1);
        assert!(parse_feed("1.2.3.4,443\n").is_err());
        assert!(parse_feed("1.2.3.4/33\n").is_err());
        assert!(parse_feed("999.1.1.1\n").is_err());
    }

    #[test]
    fn refuses_entries_that_would_cut_off_the_lan_or_the_internet() {
        for entry in ["0.0.0.0/0", "8.0.0.0/7", "2000::/16", "10.1.2.3", "192.168.0.0/16", "127.0.0.1", "fe80::1", "0.0.0.0", "192.0.0.0/8", "172.0.0.0/8", "100.0.0.0/8", "100.64.0.0/10", "fc00::/6", "::ffff:8.8.8.8"] {
            assert!(parse_feed(entry).is_err(), "{entry} should be refused");
        }
        assert!(parse_feed("8.0.0.0/8\n2001:db8::/32\n172.15.255.255\n192.169.0.0/16\n").is_ok());
    }

    #[test]
    fn a_list_url_must_name_a_public_host() {
        assert!(parse_feed_url("https://lists.example.org/drop.txt").is_ok());
        for bad in ["https://localhost/x", "https://nas.local/x", "https://router.lan/x", "https://svc.internal/x", "https://a.home.arpa/x", "https://10.0.0.1/x"] {
            assert!(parse_feed_url(bad).is_err(), "{bad} should be refused");
        }
        for (addr, public) in [("8.8.8.8", true), ("127.0.0.1", false), ("192.168.1.1", false), ("169.254.1.1", false), ("100.64.0.1", false), ("0.0.0.0", false), ("::1", false), ("fe80::1", false), ("2606:4700::1111", true)] {
            assert_eq!(is_public_addr(ip(addr)), public, "{addr}");
        }
    }

    #[test]
    fn refuses_oversize_input_and_too_many_entries() {
        let huge = "#".repeat(FEED_MAX_BYTES + 1);
        assert!(parse_feed(&huge).unwrap_err().contains("larger than"));
        let many: String = (0..=FEED_MAX_ENTRIES as u32)
            .map(|n| format!("{}\n", std::net::Ipv4Addr::from(0x0B00_0000 + n)))
            .collect();
        assert!(many.len() <= FEED_MAX_BYTES);
        assert!(parse_feed(&many).unwrap_err().contains("more than"));
    }

    #[test]
    fn merges_duplicates_overlaps_and_neighbours_into_ranges() {
        let lists = [
            parse_feed("198.51.100.1\n198.51.100.2\n198.51.100.3\n198.51.100.9\n").unwrap(),
            parse_feed("198.51.100.2\n198.51.100.0/30\n203.0.113.7\n2001:db8::1\n2001:db8::2\n").unwrap(),
        ];
        let ranges = ThreatRanges::from_cidrs(lists.iter().flatten());
        assert_eq!(
            ranges.v4(),
            [
                (u32::from(std::net::Ipv4Addr::new(198, 51, 100, 0)), u32::from(std::net::Ipv4Addr::new(198, 51, 100, 3))),
                (u32::from(std::net::Ipv4Addr::new(198, 51, 100, 9)), u32::from(std::net::Ipv4Addr::new(198, 51, 100, 9))),
                (u32::from(std::net::Ipv4Addr::new(203, 0, 113, 7)), u32::from(std::net::Ipv4Addr::new(203, 0, 113, 7))),
            ]
        );
        assert_eq!(ranges.v6().len(), 1);
        assert_eq!(ranges.len(), 4);
        assert!(ranges.contains(&ip("198.51.100.2")));
        assert!(!ranges.contains(&ip("198.51.100.4")));
        assert!(ranges.contains(&ip("203.0.113.7")));
        assert!(!ranges.contains(&ip("203.0.113.8")));
        assert!(ranges.contains(&ip("2001:db8::2")));
        assert!(!ranges.contains(&ip("2001:db8::3")));
        assert!(!ranges.contains(&ip("1.1.1.1")));
        assert!(ThreatRanges::from_cidrs(&[]).is_empty());
    }

    #[test]
    fn a_range_ending_at_the_top_of_the_space_does_not_overflow() {
        let merged = merge(vec![(u32::MAX - 1, u32::MAX), (u32::MAX, u32::MAX), (5, 6)]);
        assert_eq!(merged, [(5, 6), (u32::MAX - 1, u32::MAX)]);
    }

    #[test]
    fn exceptions_cut_holes_out_of_the_blocked_ranges() {
        let blocked = ThreatRanges::from_cidrs(&parse_feed("198.51.100.0/24\n203.0.113.7\n2001:db8::/32\n").unwrap());
        let range = |text: &str| match parse_exception(text).unwrap() {
            Exception::Range(cidr) => cidr,
            Exception::Domain(host) => panic!("{host} is not a range"),
        };
        let holes = ThreatRanges::from_cidrs(&[
            range("198.51.100.10"),
            range("198.51.100.128/25"),
            range("203.0.113.7"),
            range("2001:db8::1"),
            range("9.9.9.9"),
        ]);
        let left = blocked.subtract(&holes);
        assert!(left.contains(&ip("198.51.100.9")));
        assert!(!left.contains(&ip("198.51.100.10")));
        assert!(left.contains(&ip("198.51.100.11")));
        assert!(left.contains(&ip("198.51.100.127")));
        assert!(!left.contains(&ip("198.51.100.200")));
        assert!(!left.contains(&ip("203.0.113.7")));
        assert!(!left.contains(&ip("2001:db8::1")));
        assert!(left.contains(&ip("2001:db8::2")));
        assert!(left.contains(&ip("2001:db8::")));
        assert_eq!(left.v4().len(), 2);
        assert_eq!(blocked.subtract(&ThreatRanges::default()), blocked);
        assert!(blocked.subtract(&ThreatRanges::from_cidrs(&[range("0.0.0.0/0"), range("::/0")])).is_empty());
        assert_eq!(parse_exception("Phish.Example.com.").unwrap(), Exception::Domain("phish.example.com".into()));
        assert!(parse_exception("not an address").is_err());
        assert_eq!(parse_exception(" 10.1.2.3/8 ").unwrap().to_string(), "10.0.0.0/8");
    }

    #[test]
    fn ranges_export_as_exact_cidr_prefixes() {
        let ranges = ThreatRanges::from_cidrs(&parse_feed("198.51.100.0/25\n198.51.100.128/26\n203.0.113.7\n2001:db8::/32\n").unwrap());
        assert_eq!(ranges.to_cidr_lines(), "198.51.100.0/25\n198.51.100.128/26\n203.0.113.7/32\n2001:db8::/32\n");
        // 10.0.0.1 to 10.0.0.6 is not one prefix
        assert_eq!(split_cidrs(0x0a00_0001, 0x0a00_0006, 32), [(0x0a00_0001, 32), (0x0a00_0002, 31), (0x0a00_0004, 31), (0x0a00_0006, 32)]);
        assert_eq!(split_cidrs(0, u128::from(u32::MAX), 32), [(0, 0)]);
        assert_eq!(split_cidrs(0, u128::MAX, 128), [(0, 0)]);
        assert_eq!(split_cidrs(u128::MAX, u128::MAX, 128), [(u128::MAX, 128)]);
        assert_eq!(ThreatRanges::default().to_cidr_lines(), "");
    }

    #[test]
    fn cutting_at_the_edges_of_the_address_space_does_not_overflow() {
        assert_eq!(cut(&[(0u32, u32::MAX)], &[(0, 0), (u32::MAX, u32::MAX)]), [(1, u32::MAX - 1)]);
        assert_eq!(cut(&[(5u32, 9)], &[(5, 9)]), []);
        assert_eq!(cut(&[(5u32, 9), (20, 30)], &[(7, 25)]), [(5, 6), (26, 30)]);
    }

    #[test]
    fn real_cins_and_botvrij_layouts_parse() {
        // the first lines of each list as served on 2026-12-18
        assert_eq!(parse_feed("1.14.3.170\n1.145.6.181\n1.15.14.29\n").unwrap().len(), 3);
        assert_eq!(parse_feed("88.80.150.200\n185.82.73.164\n185.225.17.225\n").unwrap().len(), 3);
    }

    #[test]
    fn every_feed_has_a_fixed_https_url_and_a_unique_id() {
        for feed in FEEDS {
            if let Some(url) = feed.url {
                assert!(url.starts_with("https://"), "{url}");
            }
            assert_eq!(feed_source(feed.id), Some(feed));
        }
        assert_eq!(parse_list(FeedKind::Domain, "https://a.example.com/x\n").unwrap().0.len(), 1);
        assert!(parse_list(FeedKind::Domain, "198.51.100.7\n").is_ok());
        assert!(parse_list(FeedKind::Ip, "a.example.com\n").is_err());
        assert!(feed_source("nope").is_none());
    }

    #[test]
    fn hash_lists_take_md5_sha1_and_sha256_and_refuse_anything_else() {
        let md5 = "44D88612FEA8A8F36DE82E1278ABB02F";
        let sha1 = "3395856ce81f2b7382dee72602f798b642f14140";
        let sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        assert_eq!(parse_hash(md5).as_deref(), Some("44d88612fea8a8f36de82e1278abb02f"));
        assert!(parse_hash("44d88612fea8a8f36de82e1278abb02").is_none());
        assert!(parse_hash("zz5a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f").is_none());
        let list = parse_hash_feed(&format!("# MalwareBazaar\n{md5}\n{sha1}\n\n{sha256} # eicar\n{md5}\n")).unwrap();
        assert_eq!(list.len(), 3);
        assert!(parse_hash_feed("198.51.100.7\n").unwrap_err().starts_with("line 1"));
    }

    #[test]
    fn a_list_url_must_be_https_to_a_named_host() {
        assert_eq!(parse_feed_url(" HTTPS://lists.example.com/bad.txt ").unwrap(), "https://lists.example.com/bad.txt");
        assert!(parse_feed_url("https://lists.example.com:8443/x?y=1").is_ok());
        for bad in [
            "http://lists.example.com/x",
            "ftp://lists.example.com/x",
            "https://198.51.100.7/x",
            "https://[2001:db8::1]/x",
            "https://localhost/x",
            "https://user:pw@lists.example.com/x",
            "https://lists.example.com:99999/x",
            "https://lists.example.com/a b",
            "https://",
            "lists.example.com/x",
        ] {
            assert!(parse_feed_url(bad).is_err(), "{bad}");
        }
        assert!(parse_feed_url(&format!("https://a.example.com/{}", "x".repeat(URL_MAX_LEN))).is_err());
    }
}
