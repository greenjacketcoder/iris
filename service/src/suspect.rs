//! suspicious-behaviour heuristics: an outbound connection to a port malware
//! is known for, an app checking in with one server like clockwork
//! (beaconing), and DNS names that look like data smuggled out or a made-up
//! controller address. these are guesses, so every alert says "may be", each
//! one is rate limited, and each can be switched off in the Threats tab.

use crate::watch::registrable;
use iris_core::{AlertKind, AppId, Direction, Flagged, Heuristics, Protocol, StatsTick, WatchReason};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

/// remote ports with a long record as malware defaults, each with why. kept
/// short on purpose: a longer list mostly catches games and dev tools
pub const BAD_PORTS: &[(u16, &str)] = &[
    (1337, "used by many backdoors"),
    (4444, "the default of the Metasploit attack toolkit"),
    (5555, "Android's debug bridge, abused by botnets"),
    (6667, "IRC, which old botnets use to take orders"),
    (12345, "the NetBus remote-control trojan's"),
    (31337, "the Back Orifice trojan's"),
];

/// a beacon needs this many contacts, so this many minus one intervals
const BEACON_CONTACTS: usize = 6;
const BEACON_MIN_INTERVAL_MS: u64 = 10_000;
const BEACON_MAX_INTERVAL_MS: u64 = 3_600_000;
/// how far an interval may stray from the mean, as a fraction of it. one tick
/// of slack is added on top, since contacts are seen once a second
const BEACON_JITTER: f64 = 0.10;
const TICK_SLACK_MS: f64 = 1_000.0;
/// app and remote pairs followed at once; the longest-quiet one goes first
const BEACON_PAIRS_CAP: usize = 2048;

/// a DNS label longer than this may carry data out
const LONG_LABEL: usize = 50;
/// a leftmost label is only judged for randomness from this length; shorter
/// ones are too short to tell a word from noise
const RANDOM_MIN_LEN: usize = 12;
/// bits per character a random-looking label reaches. a 12-character label
/// with no repeats scores 3.58, an English compound like "safebrowsing" 3.42
const RANDOM_MIN_ENTROPY: f64 = 3.0;
/// and the share of its letters that are vowels stays under this. words sit
/// around 0.35 to 0.45, random letters around 0.2
const RANDOM_MAX_VOWELS: f64 = 0.3;
/// distinct names under one domain from one app in a minute that count as a
/// flood. DNS tunnels make hundreds; busy pages a few dozen at most
const FLOOD_NAMES: usize = 60;
const FLOOD_WINDOW_MS: u64 = 60_000;
const FLOOD_TRACKED_CAP: usize = 1024;
/// alerts remembered as already raised this run, across all the checks
const RAISED_CAP: usize = 4096;

/// cloud, CDN and OS-vendor domains that name their hosts with random-looking
/// ids or poll on fixed timers. their lookups are not judged for randomness or
/// floods, and connections to them are not judged for beaconing
const CDN_DOMAINS: &[&str] = &[
    "akamai.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaized.net",
    "amazonaws.com",
    "apple.com",
    "azure.com",
    "azureedge.net",
    "azurefd.net",
    "cloudapp.net",
    "cloudflare.net",
    "cloudfront.net",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "gvt1.com",
    "icloud.com",
    "microsoft.com",
    "msedge.net",
    "office.com",
    "office.net",
    "trafficmanager.net",
    "windows.net",
    "windowsupdate.com",
];

/// local search suffixes. a single label under one of these is a browser's
/// random intranet probe (Chrome sends three at start), not a made-up name
const LOCAL_SUFFIXES: &[&str] = &["lan", "local", "home", "internal", "localdomain", "home.arpa"];

#[derive(Default)]
struct Beacon {
    contacts: VecDeque<u64>,
    alerted: bool,
}

#[derive(Default)]
pub struct Suspects {
    /// outbound connections seen last tick, to tell a new contact from one
    /// still open
    open: HashSet<(String, IpAddr, u16, u16)>,
    beacons: HashMap<(String, IpAddr), Beacon>,
    floods: HashMap<(String, String), (u64, HashSet<String>)>,
    raised: HashSet<(String, WatchReason, String)>,
}

/// whether `ip` is on the internet rather than this machine or the LAN. the
/// checks skip the LAN, where printers and NAS boxes poll on fixed timers
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80)
        }
    }
}

fn shannon_entropy(label: &str) -> f64 {
    let mut counts = [0u32; 256];
    for byte in label.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let len = label.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = f64::from(count) / len;
            -p * p.log2()
        })
        .sum()
}

/// whether a leftmost label looks generated rather than named: long, varied,
/// few vowels, and not a hex id (hashes and ids are hex, and common)
fn looks_random(label: &str) -> bool {
    if label.len() < RANDOM_MIN_LEN || label.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let letters = label.bytes().filter(u8::is_ascii_alphabetic).count();
    if letters == 0 {
        return false;
    }
    let vowels = label.bytes().filter(|b| b"aeiouy".contains(b)).count();
    shannon_entropy(label) >= RANDOM_MIN_ENTROPY && (vowels as f64) / (letters as f64) < RANDOM_MAX_VOWELS
}

fn is_cdn(domain: &str) -> bool {
    CDN_DOMAINS.contains(&domain)
}

/// whether `host` is one label under a local search suffix, like "xkqzjvbplmtr.lan"
fn is_intranet_probe(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    LOCAL_SUFFIXES
        .iter()
        .any(|suffix| host.strip_suffix(suffix).and_then(|rest| rest.strip_suffix('.')).is_some_and(|label| !label.is_empty() && !label.contains('.')))
}

fn watch(reason: WatchReason, app: &AppId, message: String, detail: Flagged) -> AlertKind {
    AlertKind::Watch { reason, app: Some(app.clone()), message, detail: Some(detail) }
}

/// a looked-up name, for the alert's response actions
fn named(host: &str) -> Flagged {
    Flagged { host: Some(host.to_string()), ..Flagged::default() }
}

impl Suspects {
    /// whether this is the first time `key` raises `reason`, remembering it
    fn first(&mut self, app: &str, reason: WatchReason, key: String) -> bool {
        if self.raised.len() >= RAISED_CAP {
            self.raised.clear();
        }
        self.raised.insert((app.to_string(), reason, key))
    }

    /// look over one tick's connections for bad ports and beacons
    pub fn observe_tick(&mut self, tick: &StatsTick, on: &Heuristics) -> Vec<AlertKind> {
        let mut alerts = Vec::new();
        let mut open = HashSet::new();
        let mut contacted = HashSet::new();
        for app in &tick.apps {
            let conns = app.processes.iter().flat_map(|process| &process.conns);
            for conn in conns.filter(|conn| conn.direction == Direction::Outbound && is_public(&conn.remote.addr)) {
                let (ip, port) = (conn.remote.addr, conn.remote.port);
                let key = (app.app.0.clone(), ip, conn.local_port, port);
                let to_cdn = conn.host.as_deref().and_then(registrable).is_some_and(|domain| is_cdn(&domain));
                if !self.open.contains(&key) && !to_cdn {
                    contacted.insert((app.app.clone(), ip));
                }
                open.insert(key);
                if !on.bad_port {
                    continue;
                }
                let Some((_, why)) = BAD_PORTS.iter().find(|(bad, _)| *bad == port) else { continue };
                if self.first(app.app.as_str(), WatchReason::SuspiciousPort, port.to_string()) {
                    alerts.push(watch(
                        WatchReason::SuspiciousPort,
                        &app.app,
                        format!(
                            "{} connected to {ip} on port {port}, {why}. This may be malware, or a program that really uses that port",
                            app.app.file_name()
                        ),
                        Flagged {
                            addr: Some(ip),
                            remote_port: Some(port),
                            local_port: (conn.remote.protocol == Protocol::Tcp).then_some(conn.local_port),
                            ..Flagged::default()
                        },
                    ));
                }
            }
        }
        self.open = open;
        if on.beaconing {
            for (app, ip) in contacted {
                if let Some(alert) = self.contact(&app, ip, tick.at_ms) {
                    alerts.push(alert);
                }
            }
        }
        alerts
    }

    /// count one new connection from `app` to `ip`, and judge the pair
    fn contact(&mut self, app: &AppId, ip: IpAddr, now: u64) -> Option<AlertKind> {
        let key = (app.0.clone(), ip);
        if !self.beacons.contains_key(&key) && self.beacons.len() >= BEACON_PAIRS_CAP {
            let oldest = self
                .beacons
                .iter()
                .min_by_key(|(_, beacon)| beacon.contacts.back().copied().unwrap_or(0))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.beacons.remove(&oldest);
            }
        }
        let beacon = self.beacons.entry(key).or_default();
        if beacon.contacts.len() == BEACON_CONTACTS {
            beacon.contacts.pop_front();
        }
        beacon.contacts.push_back(now);
        if beacon.alerted {
            return None;
        }
        let interval = steady_interval(&beacon.contacts)?;
        beacon.alerted = true;
        Some(watch(
            WatchReason::Beaconing,
            app,
            format!(
                "{} contacted {ip} every {} seconds, {BEACON_CONTACTS} times in a row. Malware checking in with its controller may do this; so do some update and sync tools",
                app.file_name(),
                (interval + 500) / 1000
            ),
            Flagged { addr: Some(ip), ..Flagged::default() },
        ))
    }

    /// look over lookups the DNS log just took in, as (app path, host)
    pub fn observe_lookups(&mut self, lookups: &[(String, String)], now: u64, on: &Heuristics) -> Vec<AlertKind> {
        let mut alerts = Vec::new();
        if self.floods.len() > FLOOD_TRACKED_CAP {
            self.floods.retain(|_, (start, _)| now.saturating_sub(*start) < FLOOD_WINDOW_MS);
            if self.floods.len() > FLOOD_TRACKED_CAP {
                self.floods.clear();
            }
        }
        for (path, host) in lookups {
            let Some(domain) = registrable(host).map(|domain| domain.into_owned()) else { continue };
            if is_cdn(&domain) {
                continue;
            }
            let app = AppId::from_path(path);
            let leftmost = host.split('.').next().unwrap_or("");
            if on.dns_long_label {
                if let Some(long) = host.split('.').map(str::len).filter(|&len| len > LONG_LABEL).max() {
                    if self.first(path, WatchReason::DnsLongName, domain.clone()) {
                        alerts.push(watch(
                            WatchReason::DnsLongName,
                            &app,
                            format!(
                                "{} looked up a name under {domain} with a {long}-character part. Very long names may be data being sent out hidden in DNS",
                                app.file_name()
                            ),
                            named(&domain),
                        ));
                    }
                }
            }
            if on.dns_random && looks_random(leftmost) && !is_intranet_probe(host) && self.first(path, WatchReason::DnsRandomName, domain.clone()) {
                alerts.push(watch(
                    WatchReason::DnsRandomName,
                    &app,
                    format!(
                        "{} looked up {host}, a name that looks randomly made up. Malware may invent names like this to find its controller",
                        app.file_name()
                    ),
                    named(host),
                ));
            }
            if on.dns_flood && host != &domain {
                let (start, names) = self.floods.entry((path.clone(), domain.clone())).or_insert_with(|| (now, HashSet::new()));
                if now.saturating_sub(*start) >= FLOOD_WINDOW_MS {
                    *start = now;
                    names.clear();
                }
                if names.len() < FLOOD_NAMES {
                    names.insert(host.clone());
                }
                if names.len() == FLOOD_NAMES && self.first(path, WatchReason::DnsFlood, domain.clone()) {
                    alerts.push(watch(
                        WatchReason::DnsFlood,
                        &app,
                        format!(
                            "{} looked up {FLOOD_NAMES} different names under {domain} within a minute. This may be data being tunneled through DNS",
                            app.file_name()
                        ),
                        named(&domain),
                    ));
                }
            }
        }
        alerts
    }
}

/// the mean interval of `contacts` when they are evenly spaced within the
/// beacon limits
fn steady_interval(contacts: &VecDeque<u64>) -> Option<u64> {
    if contacts.len() < BEACON_CONTACTS {
        return None;
    }
    let gaps: Vec<u64> = contacts.iter().zip(contacts.iter().skip(1)).map(|(a, b)| b.saturating_sub(*a)).collect();
    let mean = gaps.iter().sum::<u64>() / gaps.len() as u64;
    if !(BEACON_MIN_INTERVAL_MS..=BEACON_MAX_INTERVAL_MS).contains(&mean) {
        return None;
    }
    let allowed = mean as f64 * BEACON_JITTER + TICK_SLACK_MS;
    gaps.iter().all(|&gap| (gap as f64 - mean as f64).abs() <= allowed).then_some(mean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AppSample, ByteCounts, Conn, ConnState, Endpoint, ProcSample, Protocol};

    const ALL: Heuristics =
        Heuristics {
            bad_port: true,
            beaconing: true,
            dns_long_label: true,
            dns_random: true,
            dns_flood: true,
            quiet_localhost: false,
            fine: Vec::new(),
            isolate_bad_port: false,
            isolate_threat_feed: false,
        };

    fn tick(at_ms: u64, conns: &[(&str, u16, u16)]) -> StatsTick {
        let conns = conns
            .iter()
            .map(|&(addr, port, local_port)| Conn {
                remote: Endpoint { addr: addr.parse().unwrap(), port, protocol: Protocol::Tcp },
                host: None,
                local_port,
                direction: Direction::Outbound,
                state: ConnState::Active,
                rate_sent: 0,
                rate_recv: 0,
            })
            .collect();
        StatsTick {
            at_ms,
            apps: vec![AppSample {
                app: AppId::from_path(r"C:\Apps\agent.exe"),
                name: None,
                rate_sent: 0,
                rate_recv: 0,
                total: ByteCounts::default(),
                connections: 1,
                online: true,
                hosts: Vec::new(),
                processes: vec![ProcSample {
                    pid: 1,
                    service: None,
                    rate_sent: 0,
                    rate_recv: 0,
                    total: ByteCounts::default(),
                    online: true,
                    conns,
                }],
            }],
            total_rate_sent: 0,
            total_rate_recv: 0,
            adapters: Vec::new(),
            mode: iris_core::FirewallMode::Notify,
        }
    }

    fn reasons(alerts: &[AlertKind]) -> Vec<WatchReason> {
        alerts
            .iter()
            .map(|alert| match alert {
                AlertKind::Watch { reason, .. } => *reason,
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_known_bad_port_alerts_once_and_only_off_the_lan() {
        let mut suspects = Suspects::default();
        let alerts = suspects.observe_tick(&tick(0, &[("198.51.100.7", 4444, 50000), ("192.168.1.5", 4444, 50001), ("198.51.100.8", 443, 50002)]), &ALL);
        assert_eq!(reasons(&alerts), [WatchReason::SuspiciousPort]);
        let AlertKind::Watch { message, .. } = &alerts[0] else { unreachable!() };
        assert!(message.starts_with("agent.exe connected to 198.51.100.7 on port 4444"), "{message}");
        assert!(message.contains("may be"));
        let AlertKind::Watch { detail: Some(detail), .. } = &alerts[0] else { unreachable!() };
        assert_eq!((detail.addr, detail.remote_port, detail.local_port), (Some("198.51.100.7".parse().unwrap()), Some(4444), Some(50000)));
        assert!(suspects.observe_tick(&tick(1000, &[("198.51.100.9", 4444, 50003)]), &ALL).is_empty());
        let off = Heuristics { bad_port: false, ..ALL };
        assert!(Suspects::default().observe_tick(&tick(0, &[("198.51.100.7", 4444, 50000)]), &off).is_empty());
    }

    /// a fresh connection at each of `times`, gone again the tick after
    fn run(times: &[u64], on: &Heuristics) -> Vec<WatchReason> {
        let mut suspects = Suspects::default();
        let mut found = Vec::new();
        for (n, &at) in times.iter().enumerate() {
            found.extend(reasons(&suspects.observe_tick(&tick(at, &[("203.0.113.7", 443, 40000 + n as u16)]), on)));
            found.extend(reasons(&suspects.observe_tick(&tick(at + 1000, &[]), on)));
        }
        found
    }

    #[test]
    fn a_steady_check_in_is_beaconing_and_an_irregular_one_is_not() {
        let steady: Vec<u64> = (0..8).map(|n| n * 60_000).collect();
        assert_eq!(run(&steady, &ALL), [WatchReason::Beaconing]);
        // a second's jitter either way, as ticks see it
        assert_eq!(run(&[0, 31_000, 60_000, 91_000, 120_000, 150_000], &ALL), [WatchReason::Beaconing]);
        assert!(run(&[0, 60_000, 100_000, 190_000, 240_000, 330_000, 360_000], &ALL).is_empty());
        assert!(run(&steady[..5], &ALL).is_empty(), "five contacts are not enough");
        let fast: Vec<u64> = (0..8).map(|n| n * 5_000).collect();
        assert!(run(&fast, &ALL).is_empty(), "under ten seconds is a busy app, not a beacon");
        assert!(run(&steady, &Heuristics { beaconing: false, ..ALL }).is_empty());
    }

    #[test]
    fn a_steady_check_in_to_a_cdn_is_not_beaconing() {
        let mut suspects = Suspects::default();
        for n in 0..8u64 {
            let mut cdn = tick(n * 60_000, &[("203.0.113.7", 443, 40000 + n as u16)]);
            cdn.apps[0].processes[0].conns[0].host = Some("a1.dl.delivery.mp.microsoft.com".into());
            assert!(suspects.observe_tick(&cdn, &ALL).is_empty());
            assert!(suspects.observe_tick(&tick(n * 60_000 + 1000, &[]), &ALL).is_empty());
        }
    }

    #[test]
    fn a_connection_held_open_is_one_contact() {
        let mut suspects = Suspects::default();
        for n in 0..10 {
            assert!(suspects.observe_tick(&tick(n * 60_000, &[("203.0.113.7", 443, 40000)]), &ALL).is_empty());
        }
    }

    #[test]
    fn tracked_pairs_stay_capped() {
        let mut suspects = Suspects::default();
        let app = AppId::from_path(r"C:\Apps\agent.exe");
        for n in 0..(BEACON_PAIRS_CAP as u32 + 10) {
            suspects.contact(&app, IpAddr::V4((0x0B00_0000 + n).into()), u64::from(n));
        }
        assert_eq!(suspects.beacons.len(), BEACON_PAIRS_CAP);
        assert!(!suspects.beacons.contains_key(&(app.0.clone(), IpAddr::V4(0x0B00_0000.into()))));
    }

    fn lookups(hosts: &[&str]) -> Vec<(String, String)> {
        hosts.iter().map(|host| (r"C:\Apps\agent.exe".to_string(), host.to_string())).collect()
    }

    #[test]
    fn random_looking_names_are_flagged_but_words_and_cdn_ids_are_not() {
        for benign in [
            "a1b2c3.cloudfront.net",
            "d3ccsx3n0yhwsm.cloudfront.net",
            "safebrowsing.googleapis.com",
            "connectivitycheck.gstatic.com",
            "clientservices.googleapis.com",
            "settings-win.data.microsoft.com",
            "e2a1f9c4b7d3e8f0a1b2.example.com",
            "www.example.com",
            "outlook.office365.com",
            "login.microsoftonline.com",
        ] {
            assert!(Suspects::default().observe_lookups(&lookups(&[benign]), 0, &ALL).is_empty(), "{benign}");
        }
        for dga in ["xjwqkzpvbrtnmhgf.com", "qwhkzrtplmnbvcx.net", "kq3v9zjx7wp2rtnb.biz", "plmzdtrkqwvb.ru"] {
            let found = reasons(&Suspects::default().observe_lookups(&lookups(&[dga]), 0, &ALL));
            assert_eq!(found, [WatchReason::DnsRandomName], "{dga}");
        }
        assert!(Suspects::default().observe_lookups(&lookups(&["xjwqkzpvbrtnmhgf.com"]), 0, &Heuristics { dns_random: false, ..ALL }).is_empty());
    }

    #[test]
    fn chrome_intranet_probes_under_a_local_suffix_are_not_random_names() {
        for probe in ["xjwqkzpvbrtnmhgf.lan", "xjwqkzpvbrtnmhgf.local.", "xjwqkzpvbrtnmhgf.home.arpa", "xjwqkzpvbrtnmhgf.localdomain"] {
            assert!(Suspects::default().observe_lookups(&lookups(&[probe]), 0, &ALL).is_empty(), "{probe}");
        }
        let deeper = reasons(&Suspects::default().observe_lookups(&lookups(&["xjwqkzpvbrtnmhgf.corp.lan"]), 0, &ALL));
        assert_eq!(deeper, [WatchReason::DnsRandomName]);
    }

    #[test]
    fn a_long_label_is_flagged_once_per_domain() {
        let long = format!("{}.t.example.com", "a".repeat(51));
        let fine = format!("{}.t.example.com", "a".repeat(50));
        let mut suspects = Suspects::default();
        assert!(suspects.observe_lookups(&lookups(&[&fine]), 0, &ALL).is_empty());
        assert_eq!(reasons(&suspects.observe_lookups(&lookups(&[&long]), 0, &ALL)), [WatchReason::DnsLongName]);
        assert!(suspects.observe_lookups(&lookups(&[&format!("b{long}")]), 0, &ALL).is_empty());
    }

    #[test]
    fn many_names_under_one_domain_in_a_minute_is_a_flood() {
        let names: Vec<String> = (0..FLOOD_NAMES).map(|n| format!("q{n}.t.example.com")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut suspects = Suspects::default();
        assert!(suspects.observe_lookups(&lookups(&names[..FLOOD_NAMES - 1]), 0, &ALL).is_empty());
        assert_eq!(reasons(&suspects.observe_lookups(&lookups(&names[FLOOD_NAMES - 1..]), 30_000, &ALL)), [WatchReason::DnsFlood]);
        // spread over more than a minute, the same names are no flood
        let mut slow = Suspects::default();
        assert!(slow.observe_lookups(&lookups(&names[..FLOOD_NAMES / 2]), 0, &ALL).is_empty());
        assert!(slow.observe_lookups(&lookups(&names[FLOOD_NAMES / 2..]), 61_000, &ALL).is_empty());
        assert!(Suspects::default().observe_lookups(&lookups(&names), 0, &Heuristics { dns_flood: false, ..ALL }).is_empty());
    }

    #[test]
    fn entropy_of_simple_labels() {
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-9);
    }
}
