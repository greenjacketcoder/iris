use crate::model::{AppId, Direction, Endpoint};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::net::IpAddr;

/// why an alert was raised
#[derive(Debug, Clone, PartialEq)]
pub enum AlertKind {
    /// an application connected to the network for the first time ever
    NewApp {
        app: AppId,
        remote: Option<Endpoint>,
        direction: Option<Direction>,
    },
    /// a rule blocked an application's connection attempt
    Blocked { app: AppId, remote: Endpoint },
    /// an enricher or plugin flagged activity it considers noteworthy; `source`
    /// is its human-readable name and `message` is the full sentence to show
    Plugin { source: String, message: String },
    /// iris's own watchers noticed a change worth a look
    Watch {
        reason: WatchReason,
        app: Option<AppId>,
        message: String,
        /// what a suspicious or threat-feed alert flagged, for its response
        /// actions; none for the other watchers
        detail: Option<Flagged>,
    },
}

/// what a suspicious or threat-feed alert flagged
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Flagged {
    /// the remote address flagged
    pub addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// the local port of the flagged TCP connection, which may still be open
    /// to cut; none when there is no connection to cut
    pub local_port: Option<u16>,
    /// the looked-up name, for the DNS checks and domain feeds
    pub host: Option<String>,
    /// when iris isolated the app on its own, the moment that lapses
    pub isolated_until: Option<u64>,
    /// why iris did not isolate the app on its own though asked to
    pub not_isolated: Option<String>,
}

/// which watcher raised a [`AlertKind::Watch`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchReason {
    /// an app with a decision on file was replaced on disk
    BinaryChanged,
    /// an app moved far more data in a minute than it usually does
    TrafficSpike,
    /// an established app reached a domain it never had before
    NewHost,
    /// the gateway answered from a different hardware address than before
    GatewayChanged,
    /// an app spent its data quota and is blocked, or the machine-wide one
    /// is running out
    Quota,
    /// download caps stepped aside while an anti-cheat ran, or came back
    CapsPaused,
    /// suspicious: an outbound connection to a port malware is known for
    SuspiciousPort,
    /// suspicious: an app contacted one server at a near-constant interval
    Beaconing,
    /// suspicious: a looked-up name with a very long label
    DnsLongName,
    /// suspicious: a looked-up name that looks randomly generated
    DnsRandomName,
    /// suspicious: many different names under one domain in a minute
    DnsFlood,
    /// an app's connection was dropped because a threat feed lists the address
    ThreatFeed,
    /// an app looked up a name a domain feed lists
    ThreatFeedDomain,
    /// the DNS servers configured on an adapter changed
    DnsChanged,
    /// the WinHTTP proxy or the desktop user's proxy settings changed
    ProxyChanged,
    /// suspicious: an app sent far more in a day than on any day before
    UploadSpike,
    /// suspicious: an app reached far more hosts in a day than on any day before
    DestinationBurst,
}

/// the most "this is fine" answers kept; each costs a path on the elevated
/// command line, which Windows caps at 32k characters
pub const FINE_MAX: usize = 100;

/// one "this is fine": `check` no longer flags `app`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fine {
    pub app: AppId,
    pub check: WatchReason,
}

/// which suspicious-behaviour checks run. each is a guess, so each can be
/// switched off; all are on by default, and a field missing from a saved file
/// takes its default
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Heuristics {
    pub bad_port: bool,
    pub beaconing: bool,
    pub dns_long_label: bool,
    pub dns_random: bool,
    pub dns_flood: bool,
    pub upload_spike: bool,
    pub destination_burst: bool,
    /// skip the first-seen alert for an app whose only connections go out to
    /// this PC's own loopback; it is not counted as seen, so its first
    /// connection anywhere else still alerts. off by default
    pub quiet_localhost: bool,
    /// apps the user said are fine for one check, which stops flagging them
    pub fine: Vec<Fine>,
    /// isolate an app for an hour when the known-bad-port check flags it.
    /// off by default
    pub isolate_bad_port: bool,
    /// isolate an app for an hour when a threat feed flags it. off by default
    pub isolate_threat_feed: bool,
}

impl Heuristics {
    /// whether the user said `check` flagging `app` is fine
    pub fn is_fine(&self, app: &AppId, check: WatchReason) -> bool {
        self.fine.iter().any(|fine| fine.check == check && fine.app == *app)
    }

    /// whether the user asked for `check` to isolate the app it flags. only
    /// the known-bad-port check and the threat feeds can: the other checks
    /// are guesses that normal software trips
    pub fn isolates(&self, check: WatchReason) -> bool {
        match check {
            WatchReason::SuspiciousPort => self.isolate_bad_port,
            WatchReason::ThreatFeed | WatchReason::ThreatFeedDomain => self.isolate_threat_feed,
            _ => false,
        }
    }
}

impl Default for Heuristics {
    fn default() -> Self {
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
        }
    }
}

// the json wire format for AlertKind, derived with serde's remote attribute
#[derive(Serialize, Deserialize)]
#[serde(remote = "AlertKind", tag = "kind", rename_all = "snake_case")]
enum HumanAlertKind {
    NewApp {
        app: AppId,
        #[serde(default)]
        remote: Option<Endpoint>,
        #[serde(default)]
        direction: Option<Direction>,
    },
    Blocked {
        app: AppId,
        remote: Endpoint,
    },
    Plugin {
        source: String,
        message: String,
    },
    Watch {
        reason: WatchReason,
        #[serde(default)]
        app: Option<AppId>,
        message: String,
        #[serde(default)]
        detail: Option<Flagged>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "AlertKind")]
enum BinaryAlertKind {
    NewApp {
        app: AppId,
        remote: Option<Endpoint>,
        direction: Option<Direction>,
    },
    Blocked {
        app: AppId,
        remote: Endpoint,
    },
    Plugin {
        source: String,
        message: String,
    },
    Watch {
        reason: WatchReason,
        #[serde(default)]
        app: Option<AppId>,
        message: String,
        #[serde(default)]
        detail: Option<Flagged>,
    },
}

impl Serialize for AlertKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            HumanAlertKind::serialize(self, serializer)
        } else {
            BinaryAlertKind::serialize(self, serializer)
        }
    }
}

impl<'de> Deserialize<'de> for AlertKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            HumanAlertKind::deserialize(deserializer)
        } else {
            BinaryAlertKind::deserialize(deserializer)
        }
    }
}

/// repeated drops of one app's connection by an iris filter, folded into a
/// single row so a retry storm costs one upsert rather than one alert per drop
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockedConnection {
    pub app: AppId,
    pub remote: Endpoint,
    pub direction: Direction,
    /// milliseconds since unix epoch
    pub first_ms: u64,
    pub last_ms: u64,
    pub count: u64,
}

/// one app's lookups of one hostname, folded across repeats
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsLookup {
    pub app: AppId,
    pub host: String,
    /// milliseconds since unix epoch
    pub first_ms: u64,
    pub last_ms: u64,
    pub count: u64,
}

/// a durable alert. persisted so it survives a UI that is closed when the event
/// fires, then surfaced (and toasted) on next UI launch if still unacknowledged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: i64,
    /// milliseconds since unix epoch
    pub at_ms: u64,
    pub kind: AlertKind,
    /// read: a resolved or ignored alert is always acknowledged, and acking an
    /// alert resolves it
    pub acknowledged: bool,
    #[serde(default)]
    pub triage: AlertTriage,
}

/// where the user is with an alert
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertTriage {
    /// not dealt with yet
    #[default]
    New,
    /// looked at and handled
    Resolved,
    /// looked at and judged not worth acting on
    Ignored,
}

impl AlertTriage {
    /// the value kept in the store's triage column
    pub fn code(self) -> i64 {
        match self {
            AlertTriage::New => 0,
            AlertTriage::Resolved => 1,
            AlertTriage::Ignored => 2,
        }
    }

    pub fn from_code(code: i64) -> AlertTriage {
        match code {
            1 => AlertTriage::Resolved,
            2 => AlertTriage::Ignored,
            _ => AlertTriage::New,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_bad_port_check_and_the_feeds_can_isolate() {
        let all = Heuristics { isolate_bad_port: true, isolate_threat_feed: true, ..Heuristics::default() };
        for check in [WatchReason::SuspiciousPort, WatchReason::ThreatFeed, WatchReason::ThreatFeedDomain] {
            assert!(all.isolates(check));
            assert!(!Heuristics::default().isolates(check), "off by default");
        }
        for check in [WatchReason::Beaconing, WatchReason::DnsLongName, WatchReason::DnsRandomName, WatchReason::DnsFlood, WatchReason::UploadSpike, WatchReason::DestinationBurst] {
            assert!(!all.isolates(check));
        }
    }

    #[test]
    fn fine_covers_only_its_app_and_check() {
        let app = AppId::from_path("C:/a.exe");
        let h = Heuristics { fine: vec![Fine { app: app.clone(), check: WatchReason::Beaconing }], ..Heuristics::default() };
        assert!(h.is_fine(&app, WatchReason::Beaconing));
        assert!(!h.is_fine(&app, WatchReason::DnsFlood));
        assert!(!h.is_fine(&AppId::from_path("C:/b.exe"), WatchReason::Beaconing));
        // a file saved before these fields reads with them off and empty
        let old: Heuristics = serde_json::from_str(r#"{"beaconing":false}"#).unwrap();
        assert!(old.fine.is_empty() && !old.isolate_bad_port && !old.isolate_threat_feed && old.bad_port);
        assert!(old.upload_spike && old.destination_burst);
    }

    #[test]
    fn stored_alerts_keep_their_kind_prefix_and_legacy_defaults() {
        // Retention and prompt selection match the leading kind field in SQL.
        for (legacy, expected) in [
            (
                r#"{"kind":"new_app","app":"sample"}"#,
                r#"{"kind":"new_app","app":"sample","remote":null,"direction":null}"#,
            ),
            (
                r#"{"kind":"watch","reason":"quota","message":"limit"}"#,
                r#"{"kind":"watch","reason":"quota","app":null,"message":"limit","detail":null}"#,
            ),
            (
                r#"{"source":"fixture","message":"🔔\n","kind":"plugin"}"#,
                r#"{"kind":"plugin","source":"fixture","message":"🔔\n"}"#,
            ),
        ] {
            let alert: AlertKind = serde_json::from_str(legacy).unwrap();
            assert_eq!(serde_json::to_string(&alert).unwrap(), expected);
            assert_eq!(serde_json::from_str::<AlertKind>(expected).unwrap(), alert);
        }
    }

    #[test]
    fn the_settings_watchers_store_as_plain_watch_rows() {
        let stored = r#"{"kind":"watch","reason":"proxy_changed","app":null,"message":"Proxy changed from off to on."}"#;
        let kind: AlertKind = serde_json::from_str(stored).unwrap();
        assert!(matches!(kind, AlertKind::Watch { reason: WatchReason::ProxyChanged, .. }));
        assert_eq!(serde_json::to_string(&kind).unwrap(), stored.replace('}', r#","detail":null}"#));
        assert_eq!(serde_json::to_string(&WatchReason::DnsChanged).unwrap(), r#""dns_changed""#);
        // the engine finds its own earlier alerts by these names
        assert_eq!(serde_json::to_string(&WatchReason::UploadSpike).unwrap(), r#""upload_spike""#);
        assert_eq!(serde_json::to_string(&WatchReason::DestinationBurst).unwrap(), r#""destination_burst""#);
    }
}
