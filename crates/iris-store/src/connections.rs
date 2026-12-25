//! the connection log. connections one app makes to the same address, port and
//! direction share a row until about ten minutes pass with none open, so a
//! browser or a poller costs one row and not one per socket. past
//! [`ROWS_PER_APP_HOUR`] new rows, an app's further connections are only counted, in one
//! row without an address, which bounds a port scan or a torrent client.
//! connections inside this PC (loopback) never leave it and are not logged.
//!
//! rows are held in memory and written with the usage counts: a new row when
//! its minute ends, its later changes once it falls idle or its hour ends. a
//! crash therefore loses at most a new row's minute, or an older row's end
//! time and bytes since the last write.

use super::{direction_name, protocol_name, HostRows, Store};
use iris_core::{is_loopback, AppId, ByteCounts, Conn, ConnState, Direction, Endpoint, Granularity, LoggedConnection, Protocol, StatsTick};
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

const GAP_MS: u64 = 10 * 60_000;
const ROWS_PER_APP_HOUR: u32 = 500;

/// v15: the connection log. `addr` is empty for a row that only counts
/// connections past the app's hourly limit; `local_port` is set for inbound ones
pub(super) const SCHEMA_V15_CONNECTIONS: &str = "
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    host TEXT,
    addr TEXT NOT NULL,
    port INTEGER NOT NULL,
    local_port INTEGER,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    country TEXT,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    count INTEGER NOT NULL,
    sent INTEGER NOT NULL,
    recv INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS connections_last ON connections(last_ms);
";

/// the values are totals, not additions, so writing a row twice is harmless
const UPSERT: &str = "INSERT INTO connections(id, path, host, addr, port, local_port, protocol, direction, country, first_ms, last_ms, count, sent, recv)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
     ON CONFLICT(id) DO UPDATE SET host = ?3, last_ms = ?11, count = ?12, sent = ?13, recv = ?14";

/// one socket for as long as it is listed
#[derive(PartialEq, Eq, Hash)]
struct SocketId {
    pid: u32,
    remote: IpAddr,
    remote_port: u16,
    local_port: u16,
}

struct Socket {
    row: i64,
    seen_ms: u64,
}

struct Row {
    app: AppId,
    direction: Direction,
    /// the address and the port that names the service: the far one going out,
    /// this PC's coming in. none for the row that counts what is past the
    /// hourly limit
    place: Option<(IpAddr, u16)>,
    /// the name, which can arrive a moment after the connection opens
    host: Option<String>,
    remote_port: u16,
    protocol: Protocol,
    country: Option<String>,
    first_ms: u64,
    last_ms: u64,
    count: u64,
    bytes: ByteCounts,
    stored: bool,
    changed: bool,
}

impl Row {
    /// whether one more connection belongs on this row. different names on one
    /// address (a shared server) are different places; a missing name is not
    fn takes(&self, app: &AppId, conn: &Conn, place: Option<(IpAddr, u16)>) -> bool {
        self.place == place
            && self.direction == conn.direction
            && self.app == *app
            && (self.host.is_none() || conn.host.is_none() || self.host == conn.host)
    }

    fn idle(&self, now: u64) -> bool {
        now.saturating_sub(self.last_ms) >= GAP_MS
    }

    fn due(&self, rows: HostRows, now: u64) -> bool {
        self.changed && (rows == HostRows::All || !self.stored || self.idle(now))
    }
}

#[derive(Default)]
pub(super) struct ConnectionLog {
    /// the setting, read when first needed
    enabled: Option<bool>,
    /// the next row's id; 0 until the last one saved has been read
    next_id: i64,
    open: HashMap<SocketId, Socket>,
    /// the rows held, by id
    rows: BTreeMap<i64, Row>,
    hour: u64,
    /// rows each app started this hour
    started: HashMap<AppId, u32>,
}

impl ConnectionLog {
    pub(super) fn is_due(&self, rows: HostRows, now: u64) -> bool {
        self.rows.values().any(|row| row.due(rows, now))
    }

    pub(super) fn write(&self, conn: &Connection, rows: HostRows, now: u64) -> rusqlite::Result<()> {
        let mut statement = conn.prepare_cached(UPSERT)?;
        for (id, row) in self.rows.iter().filter(|(_, row)| row.due(rows, now)) {
            statement.execute(params![
                id,
                row.app.as_str(),
                row.host,
                row.place.map_or_else(String::new, |(addr, _)| addr.to_string()),
                row.remote_port,
                row.place.filter(|_| row.direction == Direction::Inbound).map(|(_, port)| port),
                protocol_name(row.protocol),
                direction_name(row.direction),
                row.country,
                row.first_ms as i64,
                row.last_ms as i64,
                row.count as i64,
                row.bytes.sent as i64,
                row.bytes.recv as i64
            ])?;
        }
        Ok(())
    }

    /// what [`Self::write`] wrote is now in SQLite; rows with nothing more to
    /// come are let go
    pub(super) fn written(&mut self, rows: HostRows, now: u64) {
        self.rows.retain(|_, row| {
            if row.due(rows, now) {
                row.stored = true;
                row.changed = false;
            }
            row.changed || !row.idle(now)
        });
    }

    fn observe(&mut self, tick: &StatsTick, country: impl Fn(IpAddr) -> Option<String>) {
        let now = tick.at_ms;
        let hour = Granularity::Hour.bucket_start(now);
        if hour != self.hour {
            self.hour = hour;
            self.started.clear();
        }
        for app in &tick.apps {
            for process in &app.processes {
                // sockets that share an address and local port each carry that
                // pair's whole rate, so it is counted for the first only
                let mut counted: Vec<(IpAddr, u16)> = Vec::new();
                for conn in process.conns.iter().filter(|conn| !is_loopback(conn.remote.addr)) {
                    let id = SocketId {
                        pid: process.pid,
                        remote: conn.remote.addr,
                        remote_port: conn.remote.port,
                        local_port: conn.local_port,
                    };
                    let known = self.open.get(&id).map(|socket| socket.row).filter(|row| self.rows.contains_key(row));
                    let row_id = match known {
                        Some(row) => row,
                        // an attempt nothing answered is not a connection
                        None if conn.state == ConnState::Active || conn.rate_recv > 0 => self.start(&app.app, conn, now, &country),
                        None => continue,
                    };
                    if let Some(row) = self.rows.get_mut(&row_id) {
                        row.last_ms = row.last_ms.max(now);
                        row.changed = true;
                        if row.host.is_none() && row.place.is_some() {
                            row.host.clone_from(&conn.host);
                        }
                        let pair = (conn.remote.addr, conn.local_port);
                        if (conn.rate_sent, conn.rate_recv) != (0, 0) && !counted.contains(&pair) {
                            counted.push(pair);
                            row.bytes.add(ByteCounts { sent: conn.rate_sent, recv: conn.rate_recv });
                        }
                    }
                    self.open.insert(id, Socket { row: row_id, seen_ms: now });
                }
            }
        }
        self.open.retain(|_, socket| socket.seen_ms == now);
    }

    /// count a new connection on its row, starting the row if none is held
    fn start(&mut self, app: &AppId, conn: &Conn, now: u64, country: impl Fn(IpAddr) -> Option<String>) -> i64 {
        let port = match conn.direction {
            Direction::Outbound => conn.remote.port,
            Direction::Inbound => conn.local_port,
        };
        let held = |rows: &BTreeMap<i64, Row>, place| rows.iter().rev().find(|(_, row)| row.takes(app, conn, place)).map(|(id, _)| *id);
        let mut place = Some((conn.remote.addr, port));
        let mut found = held(&self.rows, place);
        if found.is_none() {
            let started = self.started.entry(app.clone()).or_default();
            if *started < ROWS_PER_APP_HOUR {
                *started += 1;
            } else {
                place = None;
                found = held(&self.rows, None);
            }
        }
        let id = found.unwrap_or(self.next_id);
        self.next_id = self.next_id.max(id + 1);
        let row = self.rows.entry(id).or_insert_with(|| Row {
            app: app.clone(),
            direction: conn.direction,
            place,
            host: None,
            remote_port: place.map_or(0, |_| conn.remote.port),
            protocol: conn.remote.protocol,
            country: place.and_then(|(addr, _)| country(addr)),
            first_ms: now,
            last_ms: now,
            count: 0,
            bytes: ByteCounts::default(),
            stored: false,
            changed: true,
        });
        row.count += 1;
        id
    }
}

/// a row read as `id, path, host, addr, port, local_port, protocol, direction,
/// country, first_ms, last_ms, count, sent, recv`
pub(super) fn connection_row(r: &rusqlite::Row) -> rusqlite::Result<LoggedConnection> {
    let number = |at: usize| r.get::<_, i64>(at).map(|n| n as u64);
    let protocol = if r.get_ref(6)?.as_str()? == "udp" { Protocol::Udp } else { Protocol::Tcp };
    let port = r.get(4)?;
    Ok(LoggedConnection {
        id: r.get(0)?,
        app: AppId(r.get(1)?),
        host: r.get(2)?,
        remote: r.get_ref(3)?.as_str()?.parse().ok().map(|addr| Endpoint { addr, port, protocol }),
        local_port: r.get(5)?,
        direction: if r.get_ref(7)?.as_str()? == "inbound" { Direction::Inbound } else { Direction::Outbound },
        country: r.get(8)?,
        first_ms: number(9)?,
        last_ms: number(10)?,
        count: number(11)?,
        bytes: ByteCounts { sent: number(12)?, recv: number(13)? },
    })
}

impl Store {
    /// add one tick's open connections to the connection log, unless it is
    /// switched off. `country` is asked once per new row
    pub fn record_connections(&self, tick: &StatsTick, country: impl Fn(IpAddr) -> Option<String>) {
        let mut log = self.connections.borrow_mut();
        if log.enabled.is_none() {
            // while the switch cannot be read, nothing is logged
            log.enabled = self.read_retention().ok().map(|retention| retention.log_connections);
        }
        if log.enabled != Some(true) {
            return;
        }
        if log.next_id == 0 {
            let last = self.conn.query_row("SELECT COALESCE(MAX(id), 0) FROM connections", [], |row| row.get::<_, i64>(0));
            let Ok(last) = last else { return };
            log.next_id = last + 1;
        }
        log.observe(tick, country);
    }

    /// write every held row now, for a search and before closing
    pub(super) fn write_connections(&self) {
        let mut log = self.connections.borrow_mut();
        // no row is idle at time 0, so all of them stay open to more connections
        if !log.is_due(HostRows::All, 0) {
            return;
        }
        let result = self.conn.unchecked_transaction().and_then(|transaction| {
            log.write(&transaction, HostRows::All, 0)?;
            transaction.commit()
        });
        match result {
            Ok(()) => log.written(HostRows::All, 0),
            Err(error) => tracing::warn!("could not write the connection log: {error}"),
        }
    }

    /// follow the switch: what was logged so far is saved, then either way
    /// logging starts over
    pub(super) fn switch_connections(&self, enabled: bool) {
        if self.connections.borrow().enabled == Some(enabled) {
            return;
        }
        self.write_connections();
        *self.connections.borrow_mut() = ConnectionLog { enabled: Some(enabled), ..ConnectionLog::default() };
    }

    /// delete the whole connection log. connections open now start new rows
    /// at the next tick
    pub fn clear_connections(&self) -> rusqlite::Result<()> {
        self.conn.execute("DELETE FROM connections", [])?;
        *self.connections.borrow_mut() = ConnectionLog::default();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AppSample, FirewallMode, HistoryEntry, HistoryKind, HistoryQuery, ProcSample, Retention};

    const MINUTE: u64 = 60_000;

    fn conn(addr: &str, port: u16, local_port: u16) -> Conn {
        Conn {
            remote: Endpoint { addr: addr.parse().unwrap(), port, protocol: Protocol::Tcp },
            host: None,
            local_port,
            direction: Direction::Outbound,
            state: ConnState::Active,
            rate_sent: 0,
            rate_recv: 0,
        }
    }

    fn tick(at_ms: u64, app: &str, conns: Vec<Conn>) -> StatsTick {
        let process = ProcSample { pid: 7, service: None, rate_sent: 0, rate_recv: 0, total: ByteCounts::default(), online: true, conns };
        let app = AppSample {
            app: AppId::from_path(app),
            name: None,
            rate_sent: 0,
            rate_recv: 0,
            total: ByteCounts::default(),
            connections: process.conns.len() as u32,
            online: true,
            hosts: Vec::new(),
            processes: vec![process],
        };
        StatsTick { at_ms, total_rate_sent: 0, total_rate_recv: 0, apps: vec![app], adapters: Vec::new(), mode: FirewallMode::default() }
    }

    /// one monitor tick, as the sample loop records it
    fn sample(store: &mut Store, tick: &StatsTick) {
        store.record_tick(tick);
        store.record_connections(tick, |addr| (addr.to_string() == "203.0.113.7").then(|| "Canada".into()));
    }

    fn at(store: &mut Store, at_ms: u64, conns: Vec<Conn>) {
        sample(store, &tick(at_ms, "c:\\apps\\a.exe", conns));
    }

    fn logged(store: &Store) -> Vec<LoggedConnection> {
        let query = HistoryQuery { kind: Some(HistoryKind::Connection), limit: 200, ..HistoryQuery::default() };
        store
            .search_history(&query)
            .entries
            .into_iter()
            .map(|entry| match entry {
                HistoryEntry::Connection(row) => row,
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    /// what a crash would leave behind
    fn saved(store: &Store) -> Vec<(u64, u64)> {
        store
            .conn
            .prepare("SELECT last_ms, count FROM connections ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn a_connection_keeps_its_details_times_and_bytes() {
        let mut store = Store::open_in_memory().unwrap();
        let busy = Conn { rate_sent: 10, rate_recv: 20, ..conn("203.0.113.7", 443, 50_000) };
        let named = Conn { host: Some("example.com".into()), ..busy.clone() };
        at(&mut store, 1_000, vec![busy]);
        at(&mut store, 2_000, vec![named.clone()]);
        at(&mut store, 5_000, vec![named]);
        at(&mut store, 6_000, Vec::new());
        let [row] = &logged(&store)[..] else { panic!("one row") };
        assert_eq!(row.app.as_str(), "c:\\apps\\a.exe");
        assert_eq!(row.remote, Some(conn("203.0.113.7", 443, 0).remote));
        assert_eq!(row.host.as_deref(), Some("example.com"));
        assert_eq!((row.local_port, row.direction), (None, Direction::Outbound));
        assert_eq!(row.country.as_deref(), Some("Canada"));
        assert_eq!((row.first_ms, row.last_ms, row.count), (1_000, 5_000, 1));
        assert_eq!(row.bytes, ByteCounts { sent: 30, recv: 60 });
    }

    #[test]
    fn repeated_connections_share_a_row_until_a_quiet_gap() {
        let mut store = Store::open_in_memory().unwrap();
        for (n, at_ms) in [0, 3 * MINUTE, 9 * MINUTE].into_iter().enumerate() {
            at(&mut store, at_ms + 1, vec![conn("203.0.113.7", 443, 50_000 + n as u16)]);
            at(&mut store, at_ms + 2_000, Vec::new());
        }
        assert_eq!(logged(&store).iter().map(|row| row.count).collect::<Vec<_>>(), [3]);
        // another port, address or direction is another row
        at(&mut store, 10 * MINUTE, vec![conn("203.0.113.7", 80, 50_010), conn("203.0.113.8", 443, 50_011)]);
        let inbound = Conn { direction: Direction::Inbound, ..conn("203.0.113.7", 50_012, 443) };
        at(&mut store, 10 * MINUTE + 1_000, vec![inbound]);
        assert_eq!(logged(&store).len(), 4);
        // after the gap the same place starts over
        at(&mut store, 25 * MINUTE, Vec::new());
        at(&mut store, 25 * MINUTE + 1_000, vec![conn("203.0.113.7", 443, 50_020)]);
        let rows = logged(&store);
        assert_eq!(rows.len(), 5);
        assert_eq!((rows[0].first_ms, rows[0].count), (25 * MINUTE + 1_000, 1));
    }

    #[test]
    fn a_name_learned_late_shares_the_row_but_two_names_on_one_address_do_not() {
        let mut store = Store::open_in_memory().unwrap();
        let named = |host: Option<&str>, local_port| Conn { host: host.map(Into::into), ..conn("203.0.113.7", 443, local_port) };
        at(&mut store, 1_000, vec![named(None, 50_000)]);
        at(&mut store, 2_000, vec![named(Some("a.example.com"), 50_000), named(Some("a.example.com"), 50_001)]);
        // the name can also be missing later on
        at(&mut store, 3_000, vec![named(None, 50_002)]);
        at(&mut store, 4_000, vec![named(Some("b.example.com"), 50_003)]);
        let rows: Vec<_> = logged(&store).into_iter().map(|row| (row.host.unwrap(), row.count)).collect();
        assert_eq!(rows, [("b.example.com".to_string(), 1), ("a.example.com".to_string(), 3)]);
    }

    #[test]
    fn inbound_connections_group_by_this_pcs_port_and_count_shared_bytes_once() {
        let mut store = Store::open_in_memory().unwrap();
        let client = |port| Conn { direction: Direction::Inbound, rate_recv: 100, ..conn("203.0.113.7", port, 3389) };
        at(&mut store, 1_000, vec![client(50_000), client(50_001)]);
        let [row] = &logged(&store)[..] else { panic!("one row") };
        assert_eq!((row.local_port, row.remote.as_ref().unwrap().port), (Some(3389), 50_000));
        assert_eq!((row.count, row.bytes.recv), (2, 100));
    }

    #[test]
    fn loopback_and_unanswered_attempts_are_not_logged() {
        let mut store = Store::open_in_memory().unwrap();
        let attempt = Conn { state: ConnState::Closing, ..conn("203.0.113.7", 443, 50_000) };
        let local = ["127.0.0.1", "::1", "::ffff:127.0.0.1"].map(|addr| conn(addr, 8080, 50_001));
        at(&mut store, 1_000, local.into_iter().chain([attempt.clone()]).collect());
        assert!(logged(&store).is_empty());
        // one seen only while closing counts once data came back
        at(&mut store, 2_000, vec![Conn { rate_recv: 5, ..attempt }]);
        assert_eq!(logged(&store).len(), 1);
    }

    #[test]
    fn a_scan_is_cut_to_its_hourly_rows_and_the_rest_is_counted() {
        let mut store = Store::open_in_memory().unwrap();
        let limit = ROWS_PER_APP_HOUR as usize;
        let extra = 340;
        for (n, chunk) in (0..limit + extra).collect::<Vec<_>>().chunks(60).enumerate() {
            let conns = chunk.iter().map(|port| conn("198.51.100.4", 1 + *port as u16, 50_000)).collect();
            at(&mut store, 1_000 * n as u64, conns);
        }
        store.write_connections();
        let rows = saved(&store);
        assert_eq!(rows.len(), limit + 1);
        assert_eq!(rows.last().unwrap().1, extra as u64);
        assert!(store.connections.borrow().open.len() <= 60);
        // another app is not held back, and neither is this one an hour later
        sample(&mut store, &tick(20_000, "c:\\apps\\b.exe", vec![conn("198.51.100.4", 9_000, 50_000)]));
        at(&mut store, 60 * MINUTE, vec![conn("198.51.100.4", 9_001, 50_000)]);
        store.write_connections();
        assert_eq!(saved(&store).len(), limit + 3);
        assert!(store.connections.borrow().rows.len() <= 2, "idle rows are let go");
    }

    #[test]
    fn rows_are_written_with_the_minute_and_an_open_one_again_only_by_the_hour() {
        let mut store = Store::open_in_memory().unwrap();
        let long = || vec![conn("203.0.113.7", 443, 50_000)];
        for second in 0..60 {
            at(&mut store, second * 1_000, long());
        }
        assert!(saved(&store).is_empty());
        at(&mut store, MINUTE, long());
        assert_eq!(saved(&store), [(59_000, 1)]);
        let changes = |store: &Store| store.conn.query_row("SELECT total_changes()", [], |row| row.get::<_, i64>(0)).unwrap();
        for minute in 2..60 {
            at(&mut store, minute * MINUTE, long());
        }
        assert_eq!(saved(&store), [(59_000, 1)], "a crash now leaves the row, with an older end");
        let before = changes(&store);
        at(&mut store, 60 * MINUTE, long());
        assert_eq!(saved(&store), [(59 * MINUTE, 1)]);
        assert_eq!(changes(&store) - before, 2, "the row and the app's last-seen time");
        // once closed, its real end follows after the quiet gap
        at(&mut store, 61 * MINUTE, Vec::new());
        at(&mut store, 71 * MINUTE, Vec::new());
        assert_eq!(saved(&store), [(60 * MINUTE, 1)]);
    }

    #[test]
    fn a_failed_write_is_tried_again_and_loses_nothing() {
        let mut store = Store::open_in_memory().unwrap();
        at(&mut store, 1_000, vec![conn("203.0.113.7", 443, 50_000)]);
        store.conn.execute_batch("ALTER TABLE connections RENAME TO away").unwrap();
        at(&mut store, MINUTE, vec![conn("203.0.113.7", 443, 50_000)]);
        store.conn.execute_batch("ALTER TABLE away RENAME TO connections").unwrap();
        at(&mut store, MINUTE + 1_000, vec![conn("203.0.113.7", 443, 50_000)]);
        assert_eq!(saved(&store), [(MINUTE, 1)]);
    }

    #[test]
    fn a_restart_keeps_the_log_and_starts_new_rows() {
        let dir = std::env::temp_dir().join(format!("iris-store-connections-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iris.db");
        for start in [1_000, 30_000] {
            let mut store = Store::open(&path).unwrap();
            at(&mut store, start, vec![conn("203.0.113.7", 443, 50_000)]);
            at(&mut store, start + 5_000, vec![conn("203.0.113.7", 443, 50_000)]);
            store.close();
        }
        let store = Store::open(&path).unwrap();
        let times: Vec<_> = logged(&store).iter().map(|row| (row.first_ms, row.last_ms, row.count)).collect();
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(times, [(30_000, 35_000, 1), (1_000, 6_000, 1)]);
    }

    #[test]
    fn the_switch_stops_logging_and_clearing_empties_only_this_log() {
        let mut store = Store::open_in_memory().unwrap();
        let set = |store: &Store, log_connections| store.set_retention(Retention { log_connections, ..Retention::default() }).unwrap();
        at(&mut store, 1_000, vec![conn("203.0.113.7", 443, 50_000)]);
        set(&store, false);
        assert!(!store.retention().log_connections);
        at(&mut store, 2_000, vec![conn("203.0.113.8", 443, 50_001)]);
        assert_eq!(logged(&store).len(), 1, "what was logged before stays");
        set(&store, true);
        at(&mut store, 3_000, vec![conn("203.0.113.9", 443, 50_002)]);
        assert_eq!(logged(&store).len(), 2);

        store.record_dns(&[("c:\\apps\\a.exe".into(), "example.com".into(), 1)], 1);
        store.clear_connections().unwrap();
        assert!(logged(&store).is_empty());
        assert_eq!(store.list_dns(10).len(), 1);
        // one still open is logged again from here
        at(&mut store, 4_000, vec![conn("203.0.113.9", 443, 50_002)]);
        assert_eq!(logged(&store)[0].first_ms, 4_000);
    }

    #[test]
    fn a_version_14_history_gains_the_log_and_keeps_its_data() {
        let dir = std::env::temp_dir().join(format!("iris-store-v14-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iris.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.ensure_app("c:\\apps\\a.exe", Some("Alpha"), 1);
            store.record_dns(&[("c:\\apps\\a.exe".into(), "example.com".into(), 3)], 5);
            store.insert_alert(&iris_core::AlertKind::Plugin { source: "p".into(), message: "m".into() }, 6);
            store.add_usage("c:\\apps\\a.exe", 7, 10, 20);
            store.set_retention(Retention { days: 30, max_db_mb: 200, log_connections: true }).unwrap();
            // back to what version 14 left on disk
            store
                .conn
                .execute_batch("DROP TABLE connections; DELETE FROM settings WHERE key = 'connection_log'; ALTER TABLE host_usage DROP COLUMN place; PRAGMA user_version = 14;")
                .unwrap();
            store.close();
        }
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0)).unwrap(), crate::SCHEMA_VERSION);
        assert_eq!(store.retention(), Retention { days: 30, max_db_mb: 200, log_connections: true });
        assert_eq!(store.list_apps()[0].name.as_deref(), Some("Alpha"));
        assert_eq!((store.list_dns(10)[0].count, store.list_alerts(false).len()), (3, 1));
        assert_eq!(store.usage_bytes(None, 0, MINUTE), 30);
        at(&mut store, 1_000, vec![conn("203.0.113.7", 443, 50_000)]);
        assert_eq!(logged(&store).len(), 1);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
