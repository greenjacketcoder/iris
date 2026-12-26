//! platform-neutral domain models and engine traits for iris.
//!
//! this crate holds the vocabulary the rest of the app is built on: the data
//! shapes that cross the IPC boundary ([`model`]), the firewall [`rule`] and
//! [`alert`] types, the platform [`engine`] traits (`NetworkMonitor`,
//! `FirewallController`) that a per-OS backend implements, and the [`aggregate`]
//! logic that turns raw network events into sample ticks. nothing here touches
//! the OS, so it compiles and tests on any target.

pub mod aggregate;
pub mod alert;
pub mod backup;
pub mod conflict;
pub mod domainfeed;
pub mod engine;
pub mod enrich;
pub mod error;
pub mod feed;
pub mod group;
pub mod history;
pub mod model;
pub mod panel;
pub mod rule;
pub mod usage;
pub mod util;

pub use aggregate::{Aggregator, Flushed, PidSample, RemoteBytes};
pub use alert::{Alert, AlertKind, AlertTriage, BlockedConnection, DnsLookup, Fine, Flagged, Heuristics, WatchReason, FINE_MAX};
pub use backup::{
    parse_backup_file, AddedFeed, BackupChange, BackupFile, BackupPreview, BackupQuota, BackupSection, FeedChoices, SettingsBackup,
    SETTINGS_FORMAT,
};
pub use conflict::overridden;
pub use engine::{FirewallController, MonitorSink, NetworkMonitor};
pub use enrich::{
    Annotation, AnnotationValue, EnrichTarget, Enricher, IpSet, Observer, Severity, TargetKind,
};
pub use error::{EngineError, EngineResult};
pub use domainfeed::{parse_domain, parse_domain_feed, DomainSet};
pub use history::{HistoryEntry, HistoryKind, HistoryPage, HistoryQuery, HostTraffic, LoggedConnection, Retention};
pub use feed::{feed_source, parse_feed, FeedInfo, FeedKind, FeedLookup, FeedSource, FeedState, ThreatRanges, FEEDS};
pub use group::{checked_groups, AppGroup};
pub use model::{
    AdapterKind, AdapterSample, AppId, AppSample, ByteCounts, Conn, ConnState, Direction, Endpoint,
    KnownApp, LiveConnection, ProcSample, Protocol, StatsTick,
};
pub use panel::{Panel, Widget};
pub use rule::{
    active_profile, clean_note, effective_mode, parse_backup, BackupRule, BlockCount, Cidr, FirewallMode, NetworkIdentity, Overridden,
    PortRange, Profile, ProfileState, ProposalState, Quota, QuotaAction, QuotaLimit, QuotaPeriod, RateCap, Rule, RuleAction, RuleLifetime, RuleProposal,
    RuleScope, StoredRule,
    BACKUP_MAX_BYTES,
};
pub use util::{amount, is_loopback, log_filter, now_ms, wide};
pub use usage::{Granularity, HostHistory, HostUsage, PlaceUsage, UsageBucket, UsageQuery};
