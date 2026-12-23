//! the searchable history: one query across the alert, blocked, DNS and
//! connection logs and the saved traffic per host, and how long the logs are kept.

use crate::alert::{Alert, BlockedConnection, DnsLookup};
use crate::model::{AppId, ByteCounts, Direction, Endpoint};
use serde::{Deserialize, Serialize};

/// most entries one history page returns
pub const HISTORY_PAGE_MAX: u32 = 200;
/// deepest a page may start, so a client cannot make every table sort its whole length
pub const HISTORY_OFFSET_MAX: u32 = 100_000;
/// longest search text accepted
pub const HISTORY_TEXT_MAX: usize = 200;

/// which log a history entry comes from
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryKind {
    Alert,
    Blocked,
    Dns,
    Connection,
    Traffic,
}

/// connections one app had with one remote address and port, folded together
/// while less than about ten minutes passed between them
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoggedConnection {
    pub id: i64,
    pub app: AppId,
    /// the far end; the port is the first connection's when several came in.
    /// none for a row that counts connections past the app's hourly limit
    pub remote: Option<Endpoint>,
    /// the name the app had looked the address up as, from iris's own DNS log
    pub host: Option<String>,
    /// the port on this PC an inbound connection came in on
    pub local_port: Option<u16>,
    pub direction: Direction,
    pub country: Option<String>,
    pub first_ms: u64,
    /// when one was last seen open
    pub last_ms: u64,
    pub count: u64,
    pub bytes: ByteCounts,
}

/// an app's saved traffic with one host, summed over the searched days. the
/// times are the starts of the first and last hour with traffic
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostTraffic {
    pub app: AppId,
    pub host: String,
    pub first_ms: u64,
    pub last_ms: u64,
    pub bytes: ByteCounts,
}

/// one page of a history search, newest first
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HistoryQuery {
    /// matched, case-insensitively, against the app path or name, host, address
    /// and alert text. empty matches everything
    pub text: String,
    /// one log, or all of them
    pub kind: Option<HistoryKind>,
    /// entries at or after this time
    pub from_ms: Option<u64>,
    /// entries before this time
    pub to_ms: Option<u64>,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryEntry {
    Alert(Alert),
    Blocked(BlockedConnection),
    Dns(DnsLookup),
    Connection(LoggedConnection),
    Traffic(HostTraffic),
}

impl HistoryEntry {
    /// when the entry last happened, which orders the page
    pub fn at_ms(&self) -> u64 {
        match self {
            HistoryEntry::Alert(alert) => alert.at_ms,
            HistoryEntry::Blocked(row) => row.last_ms,
            HistoryEntry::Dns(row) => row.last_ms,
            HistoryEntry::Connection(row) => row.last_ms,
            HistoryEntry::Traffic(row) => row.last_ms,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HistoryPage {
    pub entries: Vec<HistoryEntry>,
    /// whether a later page has more
    pub more: bool,
}

/// how long the alert, blocked, DNS and connection logs are kept, how large the
/// history database may grow before the oldest rows go, and whether
/// connections are logged at all
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    pub days: u32,
    pub max_db_mb: u32,
    pub log_connections: bool,
}

impl Retention {
    pub const DAYS: std::ops::RangeInclusive<u32> = 7..=365;
    pub const MAX_DB_MB: std::ops::RangeInclusive<u32> = 50..=10_240;

    /// the same settings held inside the allowed ranges
    pub fn clamped(self) -> Retention {
        Retention {
            days: self.days.clamp(*Self::DAYS.start(), *Self::DAYS.end()),
            max_db_mb: self.max_db_mb.clamp(*Self::MAX_DB_MB.start(), *Self::MAX_DB_MB.end()),
            ..self
        }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Retention { days: 90, max_db_mb: 500, log_connections: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_is_held_inside_its_ranges() {
        assert_eq!(Retention { days: 0, max_db_mb: 1, log_connections: false }.clamped(), Retention { days: 7, max_db_mb: 50, log_connections: false });
        assert_eq!(Retention { days: 9999, max_db_mb: u32::MAX, log_connections: true }.clamped(), Retention { days: 365, max_db_mb: 10_240, log_connections: true });
        assert_eq!(Retention::default().clamped(), Retention::default());
    }
}
