//! threat-intel domain lists: hosts that serve malware or phishing. a list is
//! read in any of the three layouts the publishers use (a bare host per line,
//! a hosts file with `0.0.0.0 host`, or full URLs), and parsed as strictly as
//! the address lists: one line that is none of those refuses the whole text.
//! iris only warns about a listed host; it never blocks one by address, since
//! these hosts often sit on shared hosting whose addresses serve many sites.

use crate::feed::{FEED_MAX_BYTES, FEED_MAX_ENTRIES};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// a host name as a domain list or an exception may carry it: lowercase ASCII
/// (an international name must already be punycode), at least two labels, no
/// wildcard, no trailing dot. None for anything else
pub fn parse_domain(text: &str) -> Option<String> {
    let host = text.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > MAX_HOST_LEN || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    // a top-level label of digits only would be an address, not a name
    let tld_ok = labels.last().is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    (labels.len() >= 2 && labels.iter().all(label_ok) && tld_ok).then_some(host)
}

/// what one line of a domain list names
enum Line {
    Host(String),
    /// an address where a host could stand (an IP URL, or `0.0.0.0 1.2.3.4`):
    /// not a domain, so it is passed over rather than refused
    Address,
}

/// the host part of a URL, an IPv6 address without its brackets. None if
/// `text` is not a URL
pub fn url_host(text: &str) -> Option<&str> {
    let (_, rest) = text.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    Some(match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    })
}

fn read_line(entry: &str) -> Option<Line> {
    let host = if let Some(host) = url_host(entry) {
        host
    } else {
        let mut words = entry.split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(host), None, None) => host,
            (Some("0.0.0.0" | "127.0.0.1" | "::" | "::1"), Some(host), None) => {
                // the hosts-file header lines
                if matches!(host, "localhost" | "localhost.localdomain" | "local" | "broadcasthost") {
                    return Some(Line::Address);
                }
                host
            }
            _ => return None,
        }
    };
    if host.parse::<IpAddr>().is_ok() {
        return Some(Line::Address);
    }
    parse_domain(host).map(Line::Host)
}

/// parse a domain list strictly. comments start with `#` (a URL's own `#`
/// fragment only ever follows its host). duplicates collapse
pub fn parse_domain_feed(text: &str) -> Result<Vec<String>, String> {
    if text.len() > FEED_MAX_BYTES {
        return Err(format!("the list is larger than {} MB", FEED_MAX_BYTES / (1024 * 1024)));
    }
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        let refuse = || {
            let shown: String = entry.chars().take(40).collect();
            format!("line {}: not a host name, hosts-file line, or URL: {shown}", index + 1)
        };
        match read_line(entry).ok_or_else(refuse)? {
            Line::Address => {}
            Line::Host(host) => {
                if seen.contains(&host) {
                    continue;
                }
                if hosts.len() == FEED_MAX_ENTRIES {
                    return Err(format!("the list has more than {FEED_MAX_ENTRIES} entries"));
                }
                seen.insert(host.clone());
                hosts.push(host);
            }
        }
    }
    Ok(hosts)
}

/// `host` and each parent domain of it, down to two labels:
/// `a.b.example.com`, `b.example.com`, `example.com`
pub fn domain_and_parents(host: &str) -> impl Iterator<Item = &str> {
    let dots = host.bytes().filter(|&b| b == b'.').count();
    std::iter::successors(Some(host), |rest| rest.split_once('.').map(|(_, parent)| parent)).take(dots.max(1))
}

/// the hosts of the enabled domain feeds, each with the feed that lists it
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DomainSet {
    hosts: HashMap<String, Arc<str>>,
}

impl DomainSet {
    pub fn insert(&mut self, host: String, feed: Arc<str>) {
        self.hosts.entry(host).or_insert(feed);
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// the listed name matching `host` itself or a parent of it, with its feed
    pub fn find(&self, host: &str) -> Option<(&str, &str)> {
        domain_and_parents(host).find_map(|name| self.hosts.get_key_value(name).map(|(name, feed)| (name.as_str(), &**feed)))
    }

    /// whether `host` or a parent of it is in the set
    pub fn covers(&self, host: &str) -> bool {
        self.find(host).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names_are_normalized_and_refused_when_unsafe() {
        assert_eq!(parse_domain(" Evil.Example.COM. ").as_deref(), Some("evil.example.com"));
        assert_eq!(parse_domain("xn--bcher-kva.example").as_deref(), Some("xn--bcher-kva.example"));
        assert_eq!(parse_domain("_dmarc.example.com").as_deref(), Some("_dmarc.example.com"));
        for bad in ["com", "*.example.com", "bücher.example", "-a.example.com", "a-.example.com", "a..b.com", "1.2.3.4", "1.2.3", "a b.com", "", "."] {
            assert_eq!(parse_domain(bad), None, "{bad} should be refused");
        }
        assert_eq!(parse_domain(&format!("{}.com", "a".repeat(64))), None);
        assert_eq!(parse_domain(&format!("{}com", "a.".repeat(127))), None);
    }

    #[test]
    fn reads_bare_hosts_hosts_files_and_url_lists() {
        // Botvrij's domain list, a URLhaus-style hosts file, and OpenPhish's URLs
        let botvrij = "snipp.codes-team.com\r\ncodes-team.com\nwww.mailgoogle.app\n";
        assert_eq!(parse_domain_feed(botvrij).unwrap(), ["snipp.codes-team.com", "codes-team.com", "www.mailgoogle.app"]);
        let hosts = "# URLhaus hostfile\n127.0.0.1\tlocalhost\n127.0.0.1\tbad.example.net\n0.0.0.0 Other.Example.org\n127.0.0.1\t198.51.100.7\n";
        assert_eq!(parse_domain_feed(hosts).unwrap(), ["bad.example.net", "other.example.org"]);
        let urls = "http://endearing-lebkuchen-4bb0b4.netlify.app/\nhttps://www.customhousebaptist.org.uk/sbb/\nhttps://www.customhousebaptist.org.uk/swiss-pass-sbb/\nhttp://user@login.example.com:8080/x?y=1#z\nhttp://203.0.113.9/payload.exe\nhttp://[2001:db8::1]/x\n";
        assert_eq!(
            parse_domain_feed(urls).unwrap(),
            ["endearing-lebkuchen-4bb0b4.netlify.app", "www.customhousebaptist.org.uk", "login.example.com"]
        );
        assert!(parse_domain_feed("# nothing\n\n").unwrap().is_empty());
    }

    #[test]
    fn one_bad_line_refuses_the_whole_list() {
        for bad in ["good.example.com\n<html><body>rate limited</body></html>\n", "*.example.com\n", "com\n", "1.2.3.4 a.example.com extra\n", "https:///nohost\n", "bücher.example\n"] {
            let error = parse_domain_feed(bad).unwrap_err();
            assert!(error.starts_with("line "), "{bad}: {error}");
        }
        let huge = "#".repeat(FEED_MAX_BYTES + 1);
        assert!(parse_domain_feed(&huge).unwrap_err().contains("larger than"));
    }

    #[test]
    fn a_listed_domain_matches_itself_and_every_subdomain_but_not_its_parent() {
        let mut set = DomainSet::default();
        set.insert("evil.example.com".into(), "botvrij-domain".into());
        set.insert("evil.example.com".into(), "openphish".into());
        assert_eq!(set.find("evil.example.com"), Some(("evil.example.com", "botvrij-domain")));
        assert_eq!(set.find("a.b.evil.example.com"), Some(("evil.example.com", "botvrij-domain")));
        assert_eq!(set.find("example.com"), None);
        assert_eq!(set.find("notevil.example.com"), None);
        assert_eq!(set.find("com"), None);
        assert_eq!(domain_and_parents("a.b.example.com").collect::<Vec<_>>(), ["a.b.example.com", "b.example.com", "example.com"]);
        assert_eq!(domain_and_parents("localhost").collect::<Vec<_>>(), ["localhost"]);
        assert_eq!(set.len(), 1);
    }
}
