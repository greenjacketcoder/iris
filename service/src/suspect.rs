//! suspicious-behaviour heuristics: an outbound connection to a port malware
//! is known for, an app checking in with one server like clockwork
//! (beaconing), and DNS names that look like data smuggled out or a made-up
//! controller address. these are guesses, so every alert says "may be", each
//! one is rate limited, and each can be switched off in the Threats tab.

use crate::watch::registrable;
use iris_core::enrich::ip_scope;
use iris_core::{Alert, AlertKind, AppId, Conn, Direction, Flagged, Heuristics, Protocol, StatsTick, WatchReason};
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
/// and it has at least this many spots a readable name would not. one or two
/// turn up in compounds and in abbreviations like "mgmt"
const RANDOM_MIN_ODD_SPOTS: usize = 3;
/// consonants that often meet in words, in compounds and in the abbreviations
/// servers are named with; y counts as a vowel. about a third of all pairs
const COMMON_PAIRS: &str = "\
    bb bl br bs bt ch ck cl cr cs ct dd dg dl dn dr ds dw ff fl fr ft gg gh gl gn gr gs ht kb kn ks kt \
    lb ld lf lk ll lm lp ls lt lv mb mm mn mp ms nb nc nd nf ng nh nk nl nm nn np nr ns nt nv nw pb pc \
    pd ph pl pp pr ps pt rb rc rd rf rg rh rk rl rm rn rp rr rs rt rv rw sc sd sf sh sk sl sm sn sp sq \
    ss st sv sw tb tc tf th tl tm tn tp tr ts tt tw wb wh wl wn wr ws xc xp xt";
/// distinct names under one domain from one app in a minute that count as a
/// flood. DNS tunnels make hundreds; busy pages a few dozen at most
const FLOOD_NAMES: usize = 60;
const FLOOD_WINDOW_MS: u64 = 60_000;
const FLOOD_TRACKED_CAP: usize = 1024;
/// alerts remembered as already raised, across all the checks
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

/// domains that give anyone a name of their own, so every host under one is a
/// site by itself
const SHARED_DOMAINS: &[&str] = &[
    "appspot.com",
    "azurewebsites.net",
    "blogspot.com",
    "ddns.net",
    "duckdns.org",
    "dyndns.org",
    "dynu.net",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "hopto.org",
    "netlify.app",
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.app",
    "ngrok.dev",
    "ngrok.io",
    "no-ip.org",
    "onrender.com",
    "pages.dev",
    "sytes.net",
    "trycloudflare.com",
    "vercel.app",
    "web.app",
    "workers.dev",
    "zapto.org",
];

/// local search suffixes. a single label under one of these is a browser's
/// random intranet probe (Chrome sends three at start), not a made-up name
pub(crate) const LOCAL_SUFFIXES: &[&str] = &["lan", "local", "home", "internal", "localdomain", "home.arpa"];

/// a server an app was said to check in with
struct CheckIn {
    app: AppId,
    addr: IpAddr,
    site: Option<String>,
}

impl CheckIn {
    fn new(app: &AppId, addr: IpAddr, host: Option<&str>) -> CheckIn {
        let site = host.and_then(|host| {
            let domain = registrable(host)?;
            Some(if SHARED_DOMAINS.contains(&&*domain) { host.to_ascii_lowercase() } else { domain.into_owned() })
        });
        CheckIn { app: app.clone(), addr, site }
    }

    /// whether both are the same app and server. different sites may share an
    /// address, so that only decides when a name is missing
    fn is_same(&self, other: &CheckIn) -> bool {
        self.app == other.app
            && match (&self.site, &other.site) {
                (Some(site), Some(other)) => site == other,
                _ => self.addr == other.addr,
            }
    }
}

#[derive(Default)]
pub struct Suspects {
    /// outbound connections seen last tick, to tell a new contact from one
    /// still open
    open: HashSet<(String, IpAddr, u16, u16)>,
    /// when an app last contacted an address, up to [`BEACON_CONTACTS`] times
    beacons: HashMap<(String, IpAddr), VecDeque<u64>>,
    check_ins: Vec<CheckIn>,
    floods: HashMap<(String, String), (u64, HashSet<String>)>,
    raised: HashSet<(String, WatchReason, String)>,
}

/// whether `ip` is on the internet rather than this machine or the LAN. the
/// checks skip the LAN, where printers and NAS boxes poll on fixed timers
pub(crate) fn is_public(ip: &IpAddr) -> bool {
    ip_scope(ip) == "Public internet"
}

/// a program can listen on the port it dials out from, which makes the
/// connection read as inbound, so a bad port at the far end counts either way
fn dialed_out(conn: &Conn) -> bool {
    let bad = || BAD_PORTS.iter().any(|(port, _)| *port == conn.remote.port);
    conn.direction == Direction::Outbound || (conn.local_port > conn.remote.port && bad())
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

fn is_vowel(byte: u8) -> bool {
    b"aeiouy".contains(&byte)
}

/// places where `part` does not read like a name: two consonants that rarely
/// meet, or a digit between two letters
fn odd_spots(part: &str) -> usize {
    let consonant = |byte: u8| byte.is_ascii_alphabetic() && !is_vowel(byte);
    let pairs = part.as_bytes().windows(2).filter(|pair| {
        consonant(pair[0]) && consonant(pair[1]) && !COMMON_PAIRS.split(' ').any(|common| common.as_bytes() == *pair)
    });
    let digits = part.as_bytes().windows(3).filter(|three| {
        three[0].is_ascii_alphabetic() && three[1].is_ascii_digit() && three[2].is_ascii_alphabetic()
    });
    pairs.count() + digits.count()
}

/// whether a leftmost label looks generated rather than named. its readable
/// parts are set aside, so neither an ordinary word nor a hyphen hides the rest
fn looks_random(label: &str) -> bool {
    let unreadable: Vec<&str> = label.split('-').filter(|part| odd_spots(part) > 0).collect();
    unreadable.iter().map(|part| odd_spots(part)).sum::<usize>() >= RANDOM_MIN_ODD_SPOTS && is_noise(&unreadable.concat())
}

/// long, varied, few vowels, and not a hex id (hashes and ids are hex, and common)
fn is_noise(label: &str) -> bool {
    if label.len() < RANDOM_MIN_LEN || label.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let letters = label.bytes().filter(u8::is_ascii_alphabetic).count();
    if letters == 0 {
        return false;
    }
    let vowels = label.bytes().filter(|&byte| is_vowel(byte)).count();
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
    /// pick up after a restart: what the `saved` alerts already said is not
    /// raised again
    pub fn remembering(saved: &[Alert]) -> Suspects {
        let mut suspects = Suspects::default();
        for alert in saved {
            let AlertKind::Watch { reason, app: Some(app), detail: Some(detail), .. } = &alert.kind else { continue };
            let (addr, host) = (detail.addr, detail.host.as_deref());
            if *reason == WatchReason::Beaconing {
                suspects.check_ins.extend(addr.map(|addr| CheckIn::new(app, addr, host)));
            } else if let Some(domain) = host.and_then(registrable) {
                suspects.raised.insert((app.0.clone(), *reason, domain.into_owned()));
            }
        }
        suspects
    }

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
        let mut contacted: HashMap<(AppId, IpAddr), Option<String>> = HashMap::new();
        for app in &tick.apps {
            let conns = app.processes.iter().flat_map(|process| &process.conns);
            for conn in conns.filter(|conn| dialed_out(conn) && is_public(&conn.remote.addr)) {
                let (ip, port) = (conn.remote.addr, conn.remote.port);
                let key = (app.app.0.clone(), ip, conn.local_port, port);
                let to_cdn = conn.host.as_deref().and_then(registrable).is_some_and(|domain| is_cdn(&domain));
                if !self.open.contains(&key) && !to_cdn {
                    let host = contacted.entry((app.app.clone(), ip)).or_default();
                    *host = host.take().or_else(|| conn.host.clone());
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
            for ((app, ip), host) in contacted {
                if let Some(alert) = self.contact(&app, ip, host, tick.at_ms) {
                    alerts.push(alert);
                }
            }
        }
        alerts
    }

    /// count one new connection from `app` to `ip`, looked up as `host`, and
    /// judge the pair
    fn contact(&mut self, app: &AppId, ip: IpAddr, host: Option<String>, now: u64) -> Option<AlertKind> {
        let key = (app.0.clone(), ip);
        if !self.beacons.contains_key(&key) && self.beacons.len() >= BEACON_PAIRS_CAP {
            let oldest = self
                .beacons
                .iter()
                .min_by_key(|(_, contacts)| contacts.back().copied().unwrap_or(0))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.beacons.remove(&oldest);
            }
        }
        let contacts = self.beacons.entry(key).or_default();
        if contacts.len() == BEACON_CONTACTS {
            contacts.pop_front();
        }
        contacts.push_back(now);
        let interval = steady_interval(contacts)?;
        let check_in = CheckIn::new(app, ip, host.as_deref());
        if self.check_ins.iter().any(|told| told.is_same(&check_in)) {
            return None;
        }
        if self.check_ins.len() >= RAISED_CAP {
            self.check_ins.clear();
        }
        self.check_ins.push(check_in);
        let server = host.as_ref().map_or(ip.to_string(), |host| format!("{host} ({ip})"));
        Some(watch(
            WatchReason::Beaconing,
            app,
            format!(
                "{} contacted {server} every {}, {BEACON_CONTACTS} times in a row. Malware checking in with its controller may do this; so do some update and sync tools",
                app.file_name(),
                in_words(interval)
            ),
            Flagged { addr: Some(ip), host, ..Flagged::default() },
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
                    if self.first(app.as_str(), WatchReason::DnsLongName, domain.clone()) {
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
            if on.dns_random && looks_random(leftmost) && !is_intranet_probe(host) && self.first(app.as_str(), WatchReason::DnsRandomName, domain.clone()) {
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
                if names.len() == FLOOD_NAMES && self.first(app.as_str(), WatchReason::DnsFlood, domain.clone()) {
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

/// an interval as an alert says it, in minutes from two of them on
fn in_words(interval_ms: u64) -> String {
    match (interval_ms + 500) / 1000 {
        seconds @ 0..120 => format!("{seconds} seconds"),
        seconds => format!("{} minutes", (seconds + 30) / 60),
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
            upload_spike: true,
            destination_burst: true,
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

    /// `app` contacts `ip` every 20 minutes until it would be flagged
    fn check_ins(suspects: &mut Suspects, ip: &str, host: Option<&str>) -> Vec<AlertKind> {
        let mut found = Vec::new();
        for n in 0..BEACON_CONTACTS as u64 {
            let mut contact = tick(n * 1_205_000, &[(ip, 443, 40000 + n as u16)]);
            contact.apps[0].processes[0].conns[0].host = host.map(String::from);
            found.extend(suspects.observe_tick(&contact, &ALL));
            found.extend(suspects.observe_tick(&tick(n * 1_205_000 + 1000, &[]), &ALL));
        }
        found
    }

    #[test]
    fn a_check_in_alert_names_the_server() {
        let message = |host| match &check_ins(&mut Suspects::default(), "203.0.113.7", host)[..] {
            [AlertKind::Watch { message, detail: Some(detail), .. }] => {
                assert_eq!((detail.addr, detail.host.as_deref()), (Some("203.0.113.7".parse().unwrap()), host));
                message.clone()
            }
            other => panic!("unexpected {other:?}"),
        };
        let named = message(Some("push.example.com"));
        assert!(named.starts_with("agent.exe contacted push.example.com (203.0.113.7) every 20 minutes, 6 times in a row."), "{named}");
        let bare = message(None);
        assert!(bare.starts_with("agent.exe contacted 203.0.113.7 every 20 minutes"), "{bare}");
    }

    #[test]
    fn check_ins_alert_once_per_app_and_site_also_after_a_restart() {
        let store = iris_store::Store::open_in_memory().unwrap();
        let mut suspects = Suspects::default();
        let named = check_ins(&mut suspects, "203.0.113.7", Some("push.example.com"));
        let bare = check_ins(&mut suspects, "198.51.100.7", None);
        assert_eq!((named.len(), bare.len()), (1, 1));
        assert!(check_ins(&mut suspects, "203.0.113.8", Some("eu.example.com")).is_empty(), "the same site at another address");
        for kind in named.iter().chain(&bare) {
            store.insert_alert(kind, 0);
        }

        let mut restarted = Suspects::remembering(&store.check_in_alerts());
        assert!(check_ins(&mut restarted, "203.0.113.9", Some("push.example.com")).is_empty());
        assert!(check_ins(&mut restarted, "203.0.113.7", None).is_empty(), "an address whose name is not known yet");
        assert!(check_ins(&mut restarted, "198.51.100.7", Some("sync.example.net")).is_empty(), "or only now");
        assert_eq!(check_ins(&mut restarted, "203.0.113.20", Some("push.example.org")).len(), 1, "another site still alerts");
        assert_eq!(check_ins(&mut restarted, "192.0.2.7", None).len(), 1, "so does another address");
    }

    #[test]
    fn an_alert_about_one_server_does_not_hide_another() {
        let mut suspects = Suspects::default();
        for (ip, host) in [
            ("203.0.113.7", "push.example.com"),
            // another owner's site on the same address, and where it moves to
            ("203.0.113.7", "sync.example.net"),
            ("203.0.113.8", "sync.example.org"),
            // names anyone can take
            ("203.0.113.9", "nas.duckdns.org"),
            ("203.0.113.10", "bot.duckdns.org"),
        ] {
            assert_eq!(check_ins(&mut suspects, ip, Some(host)).len(), 1, "{host}");
            assert!(check_ins(&mut suspects, ip, Some(host)).is_empty(), "{host} again");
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
            suspects.contact(&app, IpAddr::V4((0x0B00_0000 + n).into()), None, u64::from(n));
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
        for ordinary in ORDINARY_LABELS.split_whitespace() {
            assert!(!looks_random(ordinary), "{ordinary}");
        }
        for dga in ["xjwqkzpvbrtnmhgf.com", "qwhkzrtplmnbvcx.net", "kq3v9zjx7wp2rtnb.biz", "plmzdtrkqwvb.ru"] {
            let found = reasons(&Suspects::default().observe_lookups(&lookups(&[dga]), 0, &ALL));
            assert_eq!(found, [WatchReason::DnsRandomName], "{dga}");
        }
        assert!(Suspects::default().observe_lookups(&lookups(&["xjwqkzpvbrtnmhgf.com"]), 0, &Heuristics { dns_random: false, ..ALL }).is_empty());
    }

    /// invented names of the kinds companies give their servers
    const ORDINARY_LABELS: &str = "
        backend-sync-prd download-cdn-first static-assets-prd licensing-frontend-prd prd-cdn-static-01
        dev-db-cluster-02 mgmt-gateway-prd smtp-relay-out k8s-ingress-prd-01 grpc-backend-svc img-resize-cdn-prd
        cfg-mgmt-prd-01 stg-orders-rw-01 dc1-prd-hst-vm04 mfg-plc-hist-srv fw-mgmt-ctrl-plane pkg-mirror-dl-cdn
        bckup-srvr-prd-01 ntwrk-mntr-prd-02 checkout-payments-prd search-index-shard-7 print-spooler-hq
        switch-mgmt-vlan20 ldap-srv-hq-01 vdi-brkr-prd-01 sftp-drop-prd-02 branch-vpn-krakow webrtc-turn-prd-04
        syslog-fwd-dmz-01 cctv-nvr-lobby-02 dc02-prd-krb-kdc desktop-7fk2lmp4 laptop-k3v9q2xz schnellstart-cdn
        backendsyncprd graphicsdrivers trackingpixels nachrichtendienst thirdpartyscripts downloadsprd";

    /// 16-letter labels as a generator would make them, the same on every run
    fn generated(count: usize) -> Vec<String> {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut letter = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            char::from(b'a' + (state >> 32) as u8 % 26)
        };
        (0..count).map(|_| (0..16).map(|_| letter()).collect()).collect()
    }

    #[test]
    fn a_hyphen_or_a_word_does_not_hide_a_generated_name() {
        let names = generated(1_000);
        let share = |disguise: &dyn Fn(&str) -> String| {
            names.iter().filter(|name| looks_random(&disguise(name))).count() as f64 / names.len() as f64
        };
        let plain = share(&|name| name.to_string());
        assert!(plain > 0.65, "{plain}");
        for (how, disguised) in [
            ("a hyphen", share(&|name| format!("{}-{}", &name[..8], &name[8..]))),
            ("a word", share(&|name| format!("update-{name}"))),
            ("words around it", share(&|name| format!("secure-audio-{name}-queue"))),
            ("a word and a hyphen", share(&|name| format!("media-{}-{}", &name[..6], &name[6..]))),
        ] {
            assert!(disguised > plain - 0.08, "{how}: {disguised} against {plain}");
        }
    }

    #[test]
    fn a_name_alert_saved_before_a_restart_is_not_raised_again() {
        let store = iris_store::Store::open_in_memory().unwrap();
        let long = format!("{}.t.example.net", "a".repeat(51));
        let flood: Vec<String> = (0..FLOOD_NAMES).map(|n| format!("q{n}.t.example.org")).collect();
        let mut hosts = vec!["xjwqkzpvbrtnmhgf.example.com", &long];
        hosts.extend(flood.iter().map(String::as_str));
        let raised = Suspects::default().observe_lookups(&lookups(&hosts), 0, &ALL);
        assert_eq!(reasons(&raised), [WatchReason::DnsRandomName, WatchReason::DnsLongName, WatchReason::DnsFlood]);
        for kind in &raised {
            store.insert_alert(kind, 0);
        }

        let mut restarted = Suspects::remembering(&store.name_alerts());
        assert!(restarted.observe_lookups(&lookups(&hosts), 0, &ALL).is_empty());
        let other = reasons(&restarted.observe_lookups(&lookups(&["xjwqkzpvbrtnmhgf.example.edu"]), 0, &ALL));
        assert_eq!(other, [WatchReason::DnsRandomName], "another domain still alerts");
        let elsewhere = [(r"C:\Apps\other.exe".to_string(), hosts[0].to_string())];
        assert_eq!(reasons(&restarted.observe_lookups(&elsewhere, 0, &ALL)), [WatchReason::DnsRandomName], "so does another app");
    }

    #[test]
    fn listening_on_the_local_port_does_not_hide_a_bad_port() {
        let inbound = |port, local_port| {
            let mut tick = tick(0, &[("198.51.100.7", port, local_port)]);
            tick.apps[0].processes[0].conns[0].direction = Direction::Inbound;
            reasons(&Suspects::default().observe_tick(&tick, &ALL))
        };
        assert_eq!(inbound(4444, 50000), [WatchReason::SuspiciousPort]);
        assert!(inbound(4444, 443).is_empty(), "a visitor to this PC's server");
        assert!(inbound(50123, 60000).is_empty());
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_judged_as_ipv4() {
        let lan = tick(0, &[("::ffff:192.168.1.5", 4444, 50000)]);
        assert!(Suspects::default().observe_tick(&lan, &ALL).is_empty());
        let internet = tick(0, &[("::ffff:198.51.100.7", 4444, 50000)]);
        assert_eq!(reasons(&Suspects::default().observe_tick(&internet, &ALL)), [WatchReason::SuspiciousPort]);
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
