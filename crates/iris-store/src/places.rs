//! where the traffic went. each app's hour with a host also names the country
//! of the host's address, or the network scope of a local one, so a past
//! period can be shown on the map.

use super::Store;
use iris_core::{enrich::ip_scope, AppId, ByteCounts, Granularity, PlaceUsage};
use rusqlite::{params, Connection};
use std::net::IpAddr;

/// v17: where the host is, none when that is not known
pub(super) const SCHEMA_V17_HOST_PLACE: &str = "ALTER TABLE host_usage ADD COLUMN place TEXT";

/// lines a place gets: its busiest app and host pairs, then one for the rest
const LINES_PER_PLACE: i64 = 25;

/// give the hours saved before v18 a place where the history knows one: the
/// country the connection log has for the host, or the scope of its address.
/// TCP downloads used to be saved under this PC's own address, so an hour that
/// only received does not count as a local device's
pub(super) fn locate_saved(conn: &Connection) -> rusqlite::Result<()> {
    // v17, never released, did count those
    conn.execute("UPDATE host_usage SET place = NULL WHERE place IS NOT NULL", [])?;
    conn.execute(
        "WITH logged AS MATERIALIZED (
             SELECT COALESCE(host, addr) AS host, country, MAX(last_ms) FROM connections WHERE country IS NOT NULL GROUP BY 1
         )
         UPDATE host_usage SET place = logged.country FROM logged WHERE logged.host = host_usage.host",
        [],
    )?;
    let mut statement = conn.prepare("SELECT DISTINCT host FROM host_usage WHERE place IS NULL AND sent > 0")?;
    let hosts = statement.query_map([], |row| row.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let local: serde_json::Map<String, serde_json::Value> = hosts
        .into_iter()
        .filter_map(|host| {
            let scope = ip_scope(&host.parse::<IpAddr>().ok()?);
            (!matches!(scope, "Public internet" | "Unspecified")).then(|| (host, scope.into()))
        })
        .collect();
    conn.execute(
        // joined to the JSON itself, SQLite would read all of it again for every row
        "WITH local AS MATERIALIZED (SELECT key AS host, value AS scope FROM json_each(?1))
         UPDATE host_usage SET place = local.scope FROM local WHERE local.host = host_usage.host AND host_usage.place IS NULL AND host_usage.sent > 0",
        [serde_json::Value::Object(local).to_string()],
    )?;
    Ok(())
}

impl Store {
    /// traffic per place over a window. the lines of a place add up to all of
    /// its traffic: past the busiest, one line without app and host has the rest
    pub fn place_usage(&self, from_ms: u64, to_ms: u64) -> Vec<PlaceUsage> {
        self.write_unwritten();
        // a window that starts mid-hour still counts that hour's bucket
        let from = Granularity::Hour.bucket_start(from_ms) as i64;
        let result = self.conn.prepare_cached(
            "WITH hosts AS (
                 SELECT place, path, host, SUM(sent) AS sent, SUM(recv) AS recv FROM host_usage
                 WHERE bucket >= ?1 AND bucket < ?2 GROUP BY place, path, host
             ), lines AS (
                 SELECT *, MIN(?3, ROW_NUMBER() OVER (PARTITION BY place ORDER BY sent + recv DESC)) AS line FROM hosts
             )
             SELECT place, IIF(line = ?3, '', path), IIF(line = ?3, '', host), SUM(sent), SUM(recv)
             FROM lines GROUP BY place, line",
        );
        let row = |r: &rusqlite::Row| {
            Ok(PlaceUsage {
                place: r.get(0)?,
                app: AppId(r.get(1)?),
                host: r.get(2)?,
                bytes: ByteCounts { sent: r.get::<_, i64>(3)? as u64, recv: r.get::<_, i64>(4)? as u64 },
            })
        };
        result
            .and_then(|mut statement| statement.query_map(params![from, to_ms as i64, LINES_PER_PLACE], row)?.collect())
            .unwrap_or_else(|error| {
                tracing::warn!("could not read traffic by place: {error}");
                Vec::new()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::HostUsage;
    use std::cell::RefCell;

    const HOUR: u64 = 3_600_000;

    fn row(app: &str, host: &str, sent: u64, recv: u64) -> HostUsage {
        HostUsage { app: AppId(app.into()), host: host.into(), bytes: ByteCounts { sent, recv } }
    }

    fn lines(store: &Store, from: u64, to: u64) -> Vec<(Option<String>, String, String, u64, u64)> {
        let usage = store.place_usage(from, to);
        usage.into_iter().map(|line| (line.place, line.app.0, line.host, line.bytes.sent, line.bytes.recv)).collect()
    }

    #[test]
    fn traffic_adds_up_per_place_and_the_place_is_asked_once_an_hour() {
        let mut store = Store::open_in_memory().unwrap();
        let asked = RefCell::new(Vec::new());
        let mut record = |at, rows: &[HostUsage]| {
            store.record_host_usage_with(at, rows, |row| {
                asked.borrow_mut().push(row.host.clone());
                (row.host == "a.example").then(|| "Canada".into())
            })
        };
        record(HOUR, &[row("x", "a.example", 1, 2), row("x", "b.example", 3, 4)]);
        record(HOUR + 1_000, &[row("x", "a.example", 10, 20)]);
        assert_eq!(*asked.borrow(), ["a.example", "b.example"]);
        record(2 * HOUR, &[row("y", "a.example", 100, 200)]);
        assert_eq!(asked.borrow().len(), 3);

        let line = |place: Option<&str>, app: &str, host: &str, sent, recv| (place.map(String::from), app.into(), host.into(), sent, recv);
        let canada = [line(Some("Canada"), "y", "a.example", 100, 200), line(Some("Canada"), "x", "a.example", 11, 22)];
        assert_eq!(lines(&store, HOUR, 3 * HOUR), [vec![line(None, "x", "b.example", 3, 4)], canada.to_vec()].concat());
        assert_eq!(lines(&store, 2 * HOUR + 5, 3 * HOUR), canada[..1]);
        assert!(lines(&store, 0, HOUR).is_empty());

        // a read wrote the hour; a later count without a place keeps the saved one
        store.record_host_usage(2 * HOUR + 1_000, &[row("y", "a.example", 1, 1)]);
        assert_eq!(lines(&store, 2 * HOUR, 3 * HOUR), [line(Some("Canada"), "y", "a.example", 101, 201)]);
    }

    #[test]
    fn a_place_with_many_hosts_keeps_its_whole_total() {
        let mut store = Store::open_in_memory().unwrap();
        let rows: Vec<HostUsage> = (1..=100).map(|i| row("x", &format!("h{i}.example"), 0, i)).collect();
        store.record_host_usage_with(HOUR, &rows, |_| Some("Japan".into()));
        let usage = store.place_usage(0, 2 * HOUR);
        assert_eq!(usage.len(), LINES_PER_PLACE as usize);
        assert_eq!((usage[0].host.as_str(), usage[0].bytes.recv), ("h100.example", 100));
        let rest = usage.last().unwrap();
        assert_eq!((rest.app.as_str(), rest.host.as_str()), ("", ""));
        assert_eq!(usage.iter().map(|line| line.bytes.recv).sum::<u64>(), 5_050);
    }

    #[test]
    fn hours_saved_before_the_upgrade_get_the_place_the_history_knows() {
        let path = std::env::temp_dir().join(format!("iris-places-{}.db", std::process::id()));
        {
            let mut store = Store::open(&path).unwrap();
            let hosts = ["moved.example", "203.0.113.7", "192.168.1.9", "198.51.100.1", "unlogged.example"];
            store.record_host_usage(HOUR, &hosts.map(|host| row("x", host, 1, 1)));
            // downloads used to be saved under this PC's own address
            store.record_host_usage(HOUR, &[row("x", "192.168.1.2", 0, 9)]);
            store.write_unwritten();
            let logged = "INSERT INTO connections(path, host, addr, port, protocol, direction, country, first_ms, last_ms, count, sent, recv)
                 VALUES ('x', ?1, ?2, 443, 'tcp', 'outbound', ?3, ?4, ?4, 1, 0, 0)";
            for (host, addr, country, at) in [
                (Some("moved.example"), "203.0.113.1", Some("Japan"), 20),
                (Some("moved.example"), "203.0.113.2", Some("Canada"), 10),
                (None, "203.0.113.7", Some("France"), 10),
                (None, "198.51.100.1", None, 10),
            ] {
                store.conn.execute(logged, params![host, addr, country, at]).unwrap();
            }
            store.conn.execute_batch("ALTER TABLE host_usage DROP COLUMN place; PRAGMA user_version = 16;").unwrap();
        }
        let upgraded = || {
            let store = Store::open(&path).unwrap();
            let places: Vec<_> = lines(&store, 0, 2 * HOUR).into_iter().map(|(place, _, host, ..)| (host, place)).collect();
            (store, places)
        };
        let (store, places) = upgraded();
        // what a 0.7.2 test build saved: that address counted as a local device
        store.conn.execute_batch("UPDATE host_usage SET place = 'Private network' WHERE host = '192.168.1.2'; PRAGMA user_version = 17;").unwrap();
        store.close();
        drop(store);
        let (store, again) = upgraded();
        store.close();
        drop(store);
        std::fs::remove_file(&path).unwrap();
        let known = |host: &str| places.iter().find(|(name, _)| name == host).unwrap().1.as_deref();
        assert_eq!(known("moved.example"), Some("Japan"));
        assert_eq!(known("203.0.113.7"), Some("France"));
        assert_eq!(known("192.168.1.9"), Some("Private network"));
        assert_eq!(known("192.168.1.2"), None);
        assert_eq!(known("198.51.100.1"), None);
        assert_eq!(known("unlogged.example"), None);
        assert_eq!(places, again);
    }
}
