//! the searchable history: one query across the alert log, the blocked log and
//! the DNS log, and how long those logs are kept.

use crate::alert::{Alert, BlockedConnection, DnsLookup};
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
}

/// one page of a history search, newest first
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HistoryQuery {
    /// matched, case-insensitively, against the app path or name, host, address
    /// and alert text. empty matches everything
    pub text: String,
    /// one log, or all three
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
}

impl HistoryEntry {
    /// when the entry last happened, which orders the page
    pub fn at_ms(&self) -> u64 {
        match self {
            HistoryEntry::Alert(alert) => alert.at_ms,
            HistoryEntry::Blocked(row) => row.last_ms,
            HistoryEntry::Dns(row) => row.last_ms,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HistoryPage {
    pub entries: Vec<HistoryEntry>,
    /// whether a later page has more
    pub more: bool,
}

/// how long alerts, blocked connections and DNS lookups are kept, and how
/// large the history database may grow before the oldest rows go
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    pub days: u32,
    pub max_db_mb: u32,
}

impl Retention {
    pub const DAYS: std::ops::RangeInclusive<u32> = 7..=365;
    pub const MAX_DB_MB: std::ops::RangeInclusive<u32> = 50..=10_240;

    /// the same settings held inside the allowed ranges
    pub fn clamped(self) -> Retention {
        Retention {
            days: self.days.clamp(*Self::DAYS.start(), *Self::DAYS.end()),
            max_db_mb: self.max_db_mb.clamp(*Self::MAX_DB_MB.start(), *Self::MAX_DB_MB.end()),
        }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Retention { days: 90, max_db_mb: 500 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_is_held_inside_its_ranges() {
        assert_eq!(Retention { days: 0, max_db_mb: 1 }.clamped(), Retention { days: 7, max_db_mb: 50 });
        assert_eq!(Retention { days: 9999, max_db_mb: u32::MAX }.clamped(), Retention { days: 365, max_db_mb: 10_240 });
        assert_eq!(Retention::default().clamped(), Retention::default());
    }
}
