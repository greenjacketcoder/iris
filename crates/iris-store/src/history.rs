//! the history search across the alert, blocked, DNS and connection logs and
//! the saved traffic per host, and the logs' pruning by age and by database size.

use super::connections::connection_row;
use super::{alert_row, blocked_row, dns_row, Store};
use iris_core::history::{HISTORY_OFFSET_MAX, HISTORY_PAGE_MAX, HISTORY_TEXT_MAX};
use iris_core::{AppId, ByteCounts, Granularity, HistoryEntry, HistoryKind, HistoryPage, HistoryQuery, HostTraffic, Retention};
use rusqlite::{params, OptionalExtension};

const DAY_MS: u64 = 86_400_000;

/// most rows one pruning step deletes from a table, so no write holds the
/// database (or the store's lock) for long
const PRUNE_BATCH: i64 = 2_000;

/// a log that is pruned in batches: rows older than a cutoff by `time`, never
/// the ones `keep` matches
struct Prunable {
    table: &'static str,
    time: &'static str,
    keep: &'static str,
}

/// the logs the retention setting applies to. a connection decision still
/// waiting for an answer is never pruned; the engine settles those within a day
const AGED: [Prunable; 4] = [
    Prunable {
        table: "alerts",
        time: "at_ms",
        keep: "acknowledged = 0 AND kind LIKE '{\"kind\":\"new_app\",%' \
               AND kind NOT LIKE '%\"remote\":null%' AND kind NOT LIKE '%\"direction\":null%'",
    },
    Prunable { table: "blocked", time: "last_ms", keep: "0" },
    Prunable { table: "dns_lookups", time: "last_ms", keep: "0" },
    CONNECTIONS,
];

const CONNECTIONS: Prunable = Prunable { table: "connections", time: "last_ms", keep: "0" };

/// what one connection row takes in the database, measured with its index
const CONNECTION_BYTES: u64 = 180;

/// the connection log may fill at most this fraction of the size cap, so a
/// flood of connections cannot push the other logs out
const CONNECTION_SHARE: u64 = 4;

/// usage rollups keep their own fixed window, but give way too when the
/// database is over its size cap
const ROLLUPS: [Prunable; 3] = [
    Prunable { table: "usage", time: "bucket", keep: "0" },
    Prunable { table: "host_usage", time: "bucket", keep: "0" },
    Prunable { table: "adapter_usage", time: "bucket", keep: "0" },
];

/// the tables the diagnostics count
const COUNTED: [&str; 8] = ["alerts", "blocked", "dns_lookups", "connections", "apps", "usage", "host_usage", "adapter_usage"];

/// `%text%` for LIKE ... ESCAPE '\', with the text's own wildcards taken literally
fn like_pattern(text: &str) -> String {
    let mut pattern = String::with_capacity(text.len() + 2);
    pattern.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern.push('%');
    pattern
}

/// the text as it appears inside the alert log's JSON, so a path's backslashes
/// still match
fn json_text(text: &str) -> String {
    let quoted = serde_json::to_string(text).unwrap_or_default();
    quoted.get(1..quoted.len().saturating_sub(1)).unwrap_or_default().to_string()
}

/// an app's saved traffic with a host read as `path, host, first, last, sent, recv`
fn traffic_row(r: &rusqlite::Row) -> rusqlite::Result<HostTraffic> {
    let number = |at: usize| r.get::<_, i64>(at).map(|n| n as u64);
    Ok(HostTraffic {
        app: AppId(r.get(0)?),
        host: r.get(1)?,
        first_ms: number(2)?,
        last_ms: number(3)?,
        bytes: ByteCounts { sent: number(4)?, recv: number(5)? },
    })
}

/// one history search, run a step at a time: the app names first, then each
/// log. a caller that keeps the store behind a lock can let go of it between
/// steps, so a slow search never holds up the engine's writers for its whole
/// length
pub struct HistorySearch {
    kind: Option<HistoryKind>,
    offset: usize,
    limit: usize,
    from: i64,
    to: i64,
    wanted: i64,
    plain: String,
    json: String,
    /// the paths of the apps whose display name matches, as a JSON array
    named: String,
    /// the same paths as they appear inside the alert log's JSON
    named_json: String,
    entries: Vec<HistoryEntry>,
}

impl HistorySearch {
    /// every value is bound, never spliced into the SQL, and the page size
    /// and depth are capped
    pub fn new(query: &HistoryQuery) -> HistorySearch {
        let limit = query.limit.clamp(1, HISTORY_PAGE_MAX) as usize;
        let offset = query.offset.min(HISTORY_OFFSET_MAX) as usize;
        let text: String = query.text.trim().chars().take(HISTORY_TEXT_MAX).collect();
        let (plain, json) = if text.is_empty() {
            (String::new(), String::new())
        } else {
            (like_pattern(&text), like_pattern(&json_text(&text)))
        };
        HistorySearch {
            kind: query.kind,
            offset,
            limit,
            from: query.from_ms.unwrap_or(0).min(i64::MAX as u64) as i64,
            to: query.to_ms.unwrap_or(i64::MAX as u64).min(i64::MAX as u64) as i64,
            // each log gives its newest `wanted` matches; merged, the page is
            // a slice of those
            wanted: (offset + limit + 1) as i64,
            plain,
            json,
            named: "[]".into(),
            named_json: "[]".into(),
            entries: Vec::new(),
        }
    }

    /// the logs this search reads, in the order ties are kept
    pub fn kinds(&self) -> impl Iterator<Item = HistoryKind> + use<> {
        let kind = self.kind;
        [HistoryKind::Alert, HistoryKind::Blocked, HistoryKind::Dns, HistoryKind::Connection, HistoryKind::Traffic]
            .into_iter()
            .filter(move |k| kind.is_none_or(|wanted| wanted == *k))
    }

    /// resolve the app names the text matches to their paths, once, instead
    /// of matching every app's name against every log row
    pub fn resolve_names(&mut self, store: &Store) {
        if self.plain.is_empty() {
            return;
        }
        let paths = store
            .conn
            .prepare_cached("SELECT path FROM apps WHERE name LIKE ?1 ESCAPE '\\'")
            .and_then(|mut statement| statement.query_map([&self.plain], |row| row.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>());
        match paths {
            Ok(paths) => {
                let escaped: Vec<String> = paths.iter().map(|path| json_text(path)).collect();
                self.named = serde_json::to_string(&paths).unwrap_or_else(|_| "[]".into());
                self.named_json = serde_json::to_string(&escaped).unwrap_or_else(|_| "[]".into());
            }
            Err(error) => tracing::warn!("could not search app names: {error}"),
        }
    }

    /// add one log's newest matches
    pub fn read(&mut self, store: &Store, kind: HistoryKind) {
        type Map = fn(&rusqlite::Row) -> Option<HistoryEntry>;
        let (sql, text, named, map): (&str, &str, &str, Map) = match kind {
            // an app's display name lives in the inventory; match it by the
            // app's JSON-escaped path inside the alert
            HistoryKind::Alert => (
                "SELECT id, at_ms, kind, acknowledged, triage FROM alerts
                 WHERE at_ms >= ?1 AND at_ms < ?2
                 AND (?3 = '' OR kind LIKE ?3 ESCAPE '\\'
                      OR EXISTS (SELECT 1 FROM json_each(?4) WHERE instr(alerts.kind, json_each.value) > 0))
                 ORDER BY at_ms DESC, id DESC LIMIT ?5",
                &self.json,
                &self.named_json,
                |row| alert_row(row).map(HistoryEntry::Alert),
            ),
            HistoryKind::Blocked => (
                "SELECT path, addr, port, protocol, direction, first_ms, last_ms, count FROM blocked
                 WHERE last_ms >= ?1 AND last_ms < ?2
                 AND (?3 = '' OR path LIKE ?3 ESCAPE '\\' OR addr LIKE ?3 ESCAPE '\\'
                      OR path IN (SELECT value FROM json_each(?4)))
                 ORDER BY last_ms DESC LIMIT ?5",
                &self.plain,
                &self.named,
                |row| blocked_row(row).ok().map(HistoryEntry::Blocked),
            ),
            HistoryKind::Dns => (
                "SELECT path, host, first_ms, last_ms, count FROM dns_lookups
                 WHERE last_ms >= ?1 AND last_ms < ?2
                 AND (?3 = '' OR path LIKE ?3 ESCAPE '\\' OR host LIKE ?3 ESCAPE '\\'
                      OR path IN (SELECT value FROM json_each(?4)))
                 ORDER BY last_ms DESC LIMIT ?5",
                &self.plain,
                &self.named,
                |row| dns_row(row).ok().map(HistoryEntry::Dns),
            ),
            // a connection belongs to every day it was open on
            HistoryKind::Connection => (
                "SELECT id, path, host, addr, port, local_port, protocol, direction, country,
                        first_ms, last_ms, count, sent, recv FROM connections
                 WHERE last_ms >= ?1 AND first_ms < ?2
                 AND (?3 = '' OR path LIKE ?3 ESCAPE '\\' OR host LIKE ?3 ESCAPE '\\' OR addr LIKE ?3 ESCAPE '\\'
                      OR path IN (SELECT value FROM json_each(?4)))
                 ORDER BY last_ms DESC, id DESC LIMIT ?5",
                &self.plain,
                &self.named,
                |row| connection_row(row).ok().map(HistoryEntry::Connection),
            ),
            // one row per app and host, at its last hour. walking the hours back
            // stops once the page is full; grouping would read every hour first
            HistoryKind::Traffic => (
                "SELECT path, host,
                        (SELECT MIN(bucket) FROM host_usage WHERE path = last.path AND host = last.host AND bucket >= ?1),
                        bucket,
                        (SELECT SUM(sent) FROM host_usage WHERE path = last.path AND host = last.host AND bucket >= ?1 AND bucket < ?2),
                        (SELECT SUM(recv) FROM host_usage WHERE path = last.path AND host = last.host AND bucket >= ?1 AND bucket < ?2)
                 FROM host_usage AS last
                 WHERE bucket >= ?1 AND bucket < ?2
                 AND (?3 = '' OR path LIKE ?3 ESCAPE '\\' OR host LIKE ?3 ESCAPE '\\'
                      OR path IN (SELECT value FROM json_each(?4)))
                 AND NOT EXISTS (SELECT 1 FROM host_usage
                                 WHERE path = last.path AND host = last.host AND bucket > last.bucket AND bucket < ?2)
                 ORDER BY bucket DESC, rowid DESC LIMIT ?5",
                &self.plain,
                &self.named,
                |row| traffic_row(row).ok().map(HistoryEntry::Traffic),
            ),
        };
        // what is held in memory is part of the history too
        let mut from = self.from;
        match kind {
            HistoryKind::Connection => store.write_connections(),
            HistoryKind::Traffic => {
                store.write_unwritten();
                // a window that starts mid-hour still counts that hour's bucket
                from = Granularity::Hour.bucket_start(from as u64) as i64;
            }
            _ => {}
        }
        let rows = store.conn.prepare_cached(sql).and_then(|mut statement| {
            let mut rows = statement.query(params![from, self.to, text, named, self.wanted])?;
            let mut found = Vec::new();
            while let Some(row) = rows.next()? {
                found.extend(map(row));
            }
            Ok(found)
        });
        match rows {
            Ok(rows) => self.entries.extend(rows),
            Err(error) => tracing::warn!("could not search history: {error}"),
        }
    }

    /// the page: the logs merged newest first
    pub fn finish(mut self) -> HistoryPage {
        // stable, so equal times keep alerts, then blocks, then lookups
        self.entries.sort_by_key(|entry| std::cmp::Reverse(entry.at_ms()));
        let more = self.entries.len() > self.offset + self.limit;
        HistoryPage { entries: self.entries.into_iter().skip(self.offset).take(self.limit).collect(), more }
    }
}

impl Store {
    /// one page of the logs, newest first, read in one go
    pub fn search_history(&self, query: &HistoryQuery) -> HistoryPage {
        let mut search = HistorySearch::new(query);
        search.resolve_names(self);
        for kind in search.kinds() {
            search.read(self, kind);
        }
        search.finish()
    }

    /// how long history is kept, and the database's size cap; the defaults
    /// when the setting cannot be read
    pub fn retention(&self) -> Retention {
        self.read_retention().unwrap_or_else(|error| {
            tracing::warn!("could not read the history settings: {error}");
            Retention::default()
        })
    }

    /// the saved retention, the defaults where none was saved, or the error
    /// that kept it from being read
    pub(super) fn read_retention(&self) -> rusqlite::Result<Retention> {
        let setting = |key: &str| -> rusqlite::Result<Option<u32>> {
            Ok(self
                .conn
                .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |row| row.get::<_, i64>(0))
                .optional()?
                .and_then(|value| u32::try_from(value).ok()))
        };
        let default = Retention::default();
        Ok(Retention {
            days: setting("retention_days")?.unwrap_or(default.days),
            max_db_mb: setting("retention_max_db_mb")?.unwrap_or(default.max_db_mb),
            log_connections: setting("connection_log")?.map_or(default.log_connections, |on| on != 0),
        }
        .clamped())
    }

    pub fn set_retention(&self, retention: Retention) -> rusqlite::Result<Retention> {
        let retention = retention.clamped();
        let tx = self.conn.unchecked_transaction()?;
        for (key, value) in [
            ("retention_days", retention.days),
            ("retention_max_db_mb", retention.max_db_mb),
            ("connection_log", u32::from(retention.log_connections)),
        ] {
            self.conn.execute(
                "INSERT INTO settings(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
                params![key, value],
            )?;
        }
        tx.commit()?;
        self.switch_connections(retention.log_connections);
        Ok(retention)
    }

    /// delete at most one batch per table: rows past the retention age, then,
    /// while the database is over its size cap, the oldest rows of every log.
    /// true while there is more to do; the caller repeats, taking the lock per
    /// step so the engine's own writes get in between
    pub fn prune_history_step(&self, now_ms: u64) -> bool {
        // pruning with the defaults could delete history the user chose to
        // keep longer, so an unreadable setting skips this round
        let retention = match self.read_retention() {
            Ok(retention) => retention,
            Err(error) => {
                tracing::warn!("history settings unreadable, not pruning this round: {error}");
                return false;
            }
        };
        self.prune_step(now_ms, retention.days, u64::from(retention.max_db_mb) * 1024 * 1024)
    }

    fn prune_step(&self, now_ms: u64, days: u32, max_bytes: u64) -> bool {
        let cutoff = now_ms.saturating_sub(u64::from(days) * DAY_MS).min(i64::MAX as u64) as i64;
        let mut more = false;
        for log in &AGED {
            more |= self.delete_batch(log, cutoff) == PRUNE_BATCH as usize;
        }
        if self.count(CONNECTIONS.table) * CONNECTION_BYTES > max_bytes / CONNECTION_SHARE {
            more |= self.delete_batch(&CONNECTIONS, i64::MAX) > 0;
        }
        if more || self.used_bytes() <= max_bytes {
            return more;
        }
        // over the cap: the oldest usage, DNS and connection rows go first, and the
        // security logs (alerts, blocked) only once those are gone, until a
        // step frees nothing
        self.write_unwritten();
        let (security, expendable) = AGED.split_at(2);
        let trim = |logs: &mut dyn Iterator<Item = &Prunable>| {
            logs.fold(0, |deleted, log| deleted + self.delete_batch(log, i64::MAX)) > 0
        };
        trim(&mut ROLLUPS.iter().chain(expendable)) || trim(&mut security.iter())
    }

    fn delete_batch(&self, log: &Prunable, before: i64) -> usize {
        let Prunable { table, time, keep } = log;
        let sql = format!(
            "DELETE FROM {table} WHERE rowid IN \
             (SELECT rowid FROM {table} WHERE {time} < ?1 AND NOT ({keep}) ORDER BY {time} LIMIT ?2)"
        );
        self.conn.prepare_cached(&sql).and_then(|mut statement| statement.execute(params![before, PRUNE_BATCH])).unwrap_or_else(|error| {
            tracing::warn!("could not prune {table}: {error}");
            0
        })
    }

    /// bytes the database's pages hold, less the free ones a later write reuses
    fn used_bytes(&self) -> u64 {
        let pragma = |name: &str| self.conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0)).unwrap_or(0);
        (pragma("page_count") - pragma("freelist_count")).max(0) as u64 * pragma("page_size").max(0) as u64
    }

    fn count(&self, table: &str) -> u64 {
        let rows = self.conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get::<_, i64>(0));
        rows.unwrap_or(0).max(0) as u64
    }

    /// the database's size and its row count per table, for a bug report
    pub fn stats(&self) -> (u64, Vec<(String, u64)>) {
        let pragma = |name: &str| self.conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0)).unwrap_or(0);
        let size = (pragma("page_count") * pragma("page_size")).max(0) as u64;
        let rows = COUNTED
            .iter()
            .map(|table| (table.to_string(), self.count(table)))
            .collect();
        (size, rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AlertKind, AppId, BlockedConnection, Direction, Endpoint, Protocol};

    fn new_app(path: &str) -> AlertKind {
        AlertKind::NewApp { app: AppId::from_path(path), remote: None, direction: None }
    }

    fn blocked(path: &str, addr: &str, last_ms: u64) -> BlockedConnection {
        BlockedConnection {
            app: AppId::from_path(path),
            remote: Endpoint { addr: addr.parse().unwrap(), port: 443, protocol: Protocol::Tcp },
            direction: Direction::Outbound,
            first_ms: last_ms,
            last_ms,
            count: 1,
        }
    }

    fn query(text: &str) -> HistoryQuery {
        HistoryQuery { text: text.into(), limit: 50, ..HistoryQuery::default() }
    }

    fn times(page: &HistoryPage) -> Vec<u64> {
        page.entries.iter().map(HistoryEntry::at_ms).collect()
    }

    #[test]
    fn search_merges_the_logs_newest_first_and_pages_through_them() {
        let mut store = Store::open_in_memory().unwrap();
        for at in [10, 40] {
            store.insert_alert(&new_app("c:\\apps\\a.exe"), at);
        }
        store.record_blocked(&[blocked("c:\\apps\\b.exe", "203.0.113.7", 30)]);
        store.record_dns(&[("c:\\apps\\c.exe".into(), "example.com".into(), 1)], 20);

        let all = store.search_history(&query(""));
        assert_eq!(times(&all), [40, 30, 20, 10]);
        assert!(!all.more);

        let first = store.search_history(&HistoryQuery { limit: 3, ..query("") });
        assert_eq!((times(&first), first.more), (vec![40, 30, 20], true));
        let rest = store.search_history(&HistoryQuery { offset: 3, limit: 3, ..query("") });
        assert_eq!((times(&rest), rest.more), (vec![10], false));

        let dns = store.search_history(&HistoryQuery { kind: Some(HistoryKind::Dns), ..query("") });
        assert_eq!(times(&dns), [20]);
        let window = store.search_history(&HistoryQuery { from_ms: Some(20), to_ms: Some(40), ..query("") });
        assert_eq!(times(&window), [30, 20]);
    }

    #[test]
    fn search_matches_paths_hosts_addresses_and_app_names() {
        let mut store = Store::open_in_memory().unwrap();
        store.ensure_app("c:\\apps\\a.exe", Some("Alpha Browser"), 1);
        store.insert_alert(&new_app("c:\\apps\\a.exe"), 10);
        store.record_blocked(&[blocked("c:\\apps\\b.exe", "203.0.113.7", 30)]);
        store.record_dns(&[("c:\\apps\\a.exe".into(), "Example.com".into(), 1)], 20);

        // a backslashed path matches inside the alert's JSON too
        assert_eq!(times(&store.search_history(&query("apps\\a.exe"))), [20, 10]);
        assert_eq!(times(&store.search_history(&query("alpha browser"))), [20, 10]);
        assert_eq!(times(&store.search_history(&query("203.0.113"))), [30]);
        assert_eq!(times(&store.search_history(&query("example.COM"))), [20]);
        assert!(store.search_history(&query("nothing")).entries.is_empty());
    }

    #[test]
    fn a_name_search_reaches_every_log_through_the_resolved_paths() {
        let mut store = Store::open_in_memory().unwrap();
        store.ensure_app("c:\\apps\\b.exe", Some("Beta Sync"), 1);
        store.ensure_app("c:\\apps\\c.exe", Some("Gamma"), 1);
        store.insert_alert(&new_app("c:\\apps\\b.exe"), 10);
        store.insert_alert(&new_app("c:\\apps\\c.exe"), 15);
        store.record_blocked(&[blocked("c:\\apps\\b.exe", "203.0.113.7", 30)]);
        store.record_dns(&[("c:\\apps\\b.exe".into(), "example.com".into(), 1)], 20);

        let mut search = HistorySearch::new(&query("beta"));
        search.resolve_names(&store);
        assert_eq!(search.named, r#"["c:\\apps\\b.exe"]"#);
        for kind in search.kinds() {
            search.read(&store, kind);
        }
        assert_eq!(times(&search.finish()), [30, 20, 10]);
        assert_eq!(times(&store.search_history(&query("beta"))), [30, 20, 10]);
        assert!(store.search_history(&query("delta")).entries.is_empty());
    }

    #[test]
    fn search_takes_like_wildcards_literally_and_caps_the_page() {
        let mut store = Store::open_in_memory().unwrap();
        store.record_dns(&[("c:\\a.exe".into(), "x100.example".into(), 1)], 1);
        store.record_dns(&[("c:\\a.exe".into(), "x_y%z.example".into(), 1)], 2);
        assert_eq!(times(&store.search_history(&query("%"))), [2]);
        assert_eq!(times(&store.search_history(&query("_y"))), [2]);
        assert!(store.search_history(&query("x_1")).entries.is_empty());
        assert_eq!(like_pattern("a%b_c\\d"), "%a\\%b\\_c\\\\d%");

        for at in 0..(HISTORY_PAGE_MAX as u64 + 5) {
            store.insert_alert(&new_app("c:\\a.exe"), 100 + at);
        }
        let page = store.search_history(&HistoryQuery { limit: u32::MAX, ..query("") });
        assert_eq!(page.entries.len(), HISTORY_PAGE_MAX as usize);
        assert!(page.more);
    }

    #[test]
    fn retention_defaults_persists_and_clamps() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.retention(), Retention::default());
        let saved = store.set_retention(Retention { days: 1, max_db_mb: 100, log_connections: true }).unwrap();
        assert_eq!(saved, Retention { days: 7, max_db_mb: 100, log_connections: true });
        assert_eq!(store.retention(), saved);
    }

    #[test]
    fn an_unreadable_retention_setting_skips_pruning() {
        let store = Store::open_in_memory().unwrap();
        let now = 400 * DAY_MS;
        store.set_retention(Retention { days: 365, max_db_mb: 500, log_connections: true }).unwrap();
        store.insert_alert(&new_app("c:\\kept.exe"), now - 100 * DAY_MS);
        store.conn.execute("UPDATE settings SET value = 'x' WHERE key = 'retention_days'", []).unwrap();
        assert!(!store.prune_history_step(now));
        assert_eq!(store.list_alerts(false).len(), 1, "the 90-day default must not apply");
    }

    #[test]
    fn the_size_cap_trims_usage_and_dns_before_the_security_logs() {
        let mut store = Store::open_in_memory().unwrap();
        let now = 200 * DAY_MS;
        store.insert_alert(&new_app("c:\\a.exe"), now - 2 * DAY_MS);
        store.record_blocked(&[blocked("c:\\b.exe", "203.0.113.7", now - 2 * DAY_MS)]);
        store.record_dns(&[("c:\\a.exe".into(), "old.example".into(), 1)], now - DAY_MS);
        // a cap of zero bytes can never be met, so every expendable row goes
        // before the first alert or blocked row
        assert!(store.prune_step(now, 90, 0));
        assert!(store.list_dns(10).is_empty());
        assert_eq!(store.list_alerts(false).len(), 1);
        assert_eq!(store.list_blocked(10).len(), 1);
        while store.prune_step(now, 90, 0) {}
        assert!(store.list_alerts(false).is_empty());
    }

    #[test]
    fn a_flood_of_connections_is_cut_to_its_share_and_pushes_nothing_else_out() {
        let mut store = Store::open_in_memory().unwrap();
        let now = 200 * DAY_MS;
        let old = now - 30 * DAY_MS;
        store.insert_alert(&new_app("c:\\a.exe"), old);
        store.record_dns(&[("c:\\a.exe".into(), "old.example".into(), 1)], old);
        store.add_usage("c:\\a.exe", old, 1, 1);
        store
            .conn
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000)
                 INSERT INTO connections SELECT i, 'c:\\program files\\example\\example.exe', 'host' || i || '.example.com', '203.0.113.7', 443,
                 NULL, 'tcp', 'outbound', 'Canada', ?1 + i, ?1 + i, 1, 1, 1 FROM n",
                [(now - DAY_MS) as i64],
            )
            .unwrap();
        let cap = 8 * 1024 * 1024;
        while store.prune_step(now, 90, cap) {}
        let left = store.count("connections");
        assert!((1..=cap / CONNECTION_SHARE / CONNECTION_BYTES).contains(&left), "{left}");
        assert_eq!((store.list_alerts(false).len(), store.list_dns(10).len()), (1, 1));
        assert_eq!(store.usage_bytes(None, 0, now), 2);
        // the newest stay, and age still applies
        let newest = store.search_history(&HistoryQuery { kind: Some(HistoryKind::Connection), limit: 1, ..query("") });
        assert_eq!(times(&newest), [now - DAY_MS + 30_000]);
        while store.prune_step(now + 91 * DAY_MS, 90, cap) {}
        assert_eq!(store.count("connections"), 0);
    }

    #[test]
    fn search_covers_saved_traffic_and_connections() {
        let mut store = Store::open_in_memory().unwrap();
        let hour = 3_600_000;
        store.ensure_app("c:\\apps\\a.exe", Some("Alpha"), 1);
        let usage = |path: &str, host: &str, recv| iris_core::HostUsage {
            app: AppId::from_path(path),
            host: host.into(),
            bytes: ByteCounts { sent: 1, recv },
        };
        store.record_host_usage(hour, &[usage("c:\\apps\\a.exe", "example.com", 10), usage("c:\\apps\\b.exe", "198.51.100.4", 5)]);
        store.record_host_usage(5 * hour, &[usage("c:\\apps\\a.exe", "example.com", 20)]);
        store
            .conn
            .execute(
                "INSERT INTO connections VALUES (1, 'c:\\apps\\a.exe', 'example.com', '203.0.113.7', 443, NULL, 'tcp', 'outbound', NULL, ?1, ?2, 1, 0, 0)",
                [2 * hour as i64, 4 * hour as i64],
            )
            .unwrap();

        let traffic = |text: &str| HistoryQuery { kind: Some(HistoryKind::Traffic), ..query(text) };
        let all = store.search_history(&traffic(""));
        assert_eq!(times(&all), [5 * hour, hour]);
        let HistoryEntry::Traffic(row) = &all.entries[0] else { panic!("traffic") };
        assert_eq!((row.host.as_str(), row.first_ms, row.bytes), ("example.com", hour, ByteCounts { sent: 2, recv: 30 }));
        for text in ["alpha", "apps\\a", "EXAMPLE.com"] {
            assert_eq!(times(&store.search_history(&traffic(text))), [5 * hour], "{text}");
        }
        assert_eq!(times(&store.search_history(&traffic("198.51"))), [hour]);
        // the bytes are those of the searched days, from the whole first hour
        let window = HistoryQuery { from_ms: Some(hour + 1), to_ms: Some(2 * hour), ..traffic("alpha") };
        let HistoryEntry::Traffic(row) = &store.search_history(&window).entries[0] else { panic!("traffic") };
        assert_eq!((row.last_ms, row.bytes.recv), (hour, 10));
        let page = store.search_history(&HistoryQuery { limit: 1, offset: 1, ..traffic("") });
        assert_eq!((times(&page), page.more), (vec![hour], false));

        let connections = |text: &str, from, to| {
            let query = HistoryQuery { kind: Some(HistoryKind::Connection), from_ms: Some(from), to_ms: Some(to), ..query(text) };
            store.search_history(&query).entries.len()
        };
        for text in ["alpha", "apps\\a", "example.com", "203.0.113"] {
            assert_eq!(connections(text, 0, 9 * hour), 1, "{text}");
        }
        assert_eq!(connections("198.51", 0, 9 * hour), 0);
        assert_eq!((connections("", 3 * hour, 3 * hour + 1), connections("", 5 * hour, 9 * hour)), (1, 0), "open then, closed later");
        assert_eq!(times(&store.search_history(&query(""))), [5 * hour, 4 * hour, hour]);
    }

    #[test]
    fn pruning_drops_old_rows_by_age_but_keeps_pending_decisions() {
        let mut store = Store::open_in_memory().unwrap();
        let now = 200 * DAY_MS;
        let old = now - 91 * DAY_MS;
        let read = store.insert_alert(&new_app("c:\\old.exe"), old);
        store.ack_alert(read.id);
        let pending = AlertKind::NewApp {
            app: AppId::from_path("c:\\ask.exe"),
            remote: Some(Endpoint { addr: "203.0.113.9".parse().unwrap(), port: 443, protocol: Protocol::Tcp }),
            direction: Some(Direction::Outbound),
        };
        let pending = store.insert_alert(&pending, old);
        let recent = store.insert_alert(&new_app("c:\\new.exe"), now - DAY_MS);
        store.record_blocked(&[blocked("c:\\b.exe", "203.0.113.7", old), blocked("c:\\b.exe", "203.0.113.8", now)]);
        store.record_dns(&[("c:\\a.exe".into(), "old.example".into(), 1)], old);

        while store.prune_history_step(now) {}
        let ids: Vec<i64> = store.list_alerts(false).iter().map(|alert| alert.id).collect();
        assert_eq!(ids, [recent.id, pending.id]);
        assert_eq!(store.list_blocked(10).len(), 1);
        assert!(store.list_dns(10).is_empty());
    }

    #[test]
    fn a_shorter_retention_prunes_the_database_file_and_survives_reopening() {
        let path = std::env::temp_dir().join(format!("iris-prune-{}.db", std::process::id()));
        let now = 200 * DAY_MS;
        {
            let mut store = Store::open(&path).unwrap();
            for days in [1, 6, 8, 40, 89] {
                let at = now - days * DAY_MS;
                store.insert_alert(&new_app(&format!("c:\\{days}.exe")), at);
                store.record_blocked(&[blocked(&format!("c:\\{days}.exe"), "203.0.113.7", at)]);
                store.record_dns(&[("c:\\a.exe".into(), format!("{days}.example"), 1)], at);
            }
            while store.prune_history_step(now) {}
            assert_eq!(store.list_alerts(false).len(), 5, "nothing is past the 90-day default");
            store.set_retention(Retention { days: 7, max_db_mb: 500, log_connections: true }).unwrap();
            store.close();
        }
        let left = {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.retention().days, 7);
            while store.prune_history_step(now) {}
            store.close();
            drop(store);
            let store = Store::open(&path).unwrap();
            [store.list_alerts(false).len(), store.list_blocked(10).len(), store.list_dns(10).len()]
        };
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        assert_eq!(left, [2, 2, 2], "only the rows from the last week stay");
    }

    #[test]
    fn pruning_works_in_batches_and_trims_to_the_size_cap() {
        let store = Store::open_in_memory().unwrap();
        let now = 200 * DAY_MS;
        {
            let tx = store.conn.unchecked_transaction().unwrap();
            for n in 0..(PRUNE_BATCH + 10) {
                store.insert_alert(&AlertKind::Plugin { source: "p".into(), message: "x".repeat(400) }, n as u64);
            }
            tx.commit().unwrap();
        }
        // the first step stops at one batch and says there is more
        assert!(store.prune_history_step(now));
        assert!(!store.prune_history_step(now));
        assert!(store.list_alerts(false).is_empty());

        // recent rows over the size cap go oldest first, a batch per step
        let plugin = |n: u64| AlertKind::Plugin { source: "p".into(), message: format!("{n} {}", "x".repeat(400)) };
        {
            let tx = store.conn.unchecked_transaction().unwrap();
            for n in 0..10_000 {
                store.insert_alert(&plugin(n), now - 10_000 + n);
            }
            tx.commit().unwrap();
        }
        let cap = 2 * 1024 * 1024;
        assert!(store.used_bytes() > cap);
        let mut steps = 0;
        while store.prune_step(now, 90, cap) {
            steps += 1;
        }
        assert!(steps > 1);
        assert!(store.used_bytes() <= cap);
        let left = store.search_history(&HistoryQuery { limit: 1, ..query("") });
        assert_eq!(times(&left), [now - 1]);
        assert!(store.stats().1[0].1 < 10_000);
    }
}

