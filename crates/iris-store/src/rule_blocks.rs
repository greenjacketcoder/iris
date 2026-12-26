//! how often each block rule has stopped a connection. a count belongs to its
//! rule, not to the history: neither the retention age nor the size cap prunes it.

use super::Store;
use iris_core::BlockCount;
use rusqlite::{params, Connection};
use std::collections::HashMap;

/// v16: blocked attempts per rule
pub(super) const SCHEMA_V16_RULE_BLOCKS: &str = "
CREATE TABLE IF NOT EXISTS rule_blocks (
    rule_id INTEGER PRIMARY KEY,
    count INTEGER NOT NULL,
    last_ms INTEGER NOT NULL
);
";

/// add each rule's new drops to its count
pub(super) fn add(conn: &Connection, by_rule: &[(i64, BlockCount)]) -> rusqlite::Result<()> {
    let mut statement = conn.prepare_cached(
        "INSERT INTO rule_blocks(rule_id, count, last_ms) VALUES (?1, ?2, ?3)
         ON CONFLICT(rule_id) DO UPDATE SET count = count + ?2, last_ms = MAX(last_ms, ?3)",
    )?;
    for (rule_id, blocks) in by_rule {
        statement.execute(params![rule_id, blocks.count as i64, blocks.last_ms as i64])?;
    }
    Ok(())
}

impl Store {
    /// what each block rule has stopped so far, by rule id
    pub fn rule_blocks(&self) -> HashMap<i64, BlockCount> {
        let result = self.conn.prepare_cached("SELECT rule_id, count, last_ms FROM rule_blocks").and_then(|mut statement| {
            let rows = statement.query_map([], |row| {
                Ok((row.get(0)?, BlockCount { count: row.get::<_, i64>(1)? as u64, last_ms: row.get::<_, i64>(2)? as u64 }))
            })?;
            rows.collect()
        });
        result.unwrap_or_else(|error| {
            tracing::warn!("could not read block counts: {error}");
            HashMap::new()
        })
    }

    /// forget the counts of every rule not in `rule_ids`
    pub fn keep_rule_blocks(&self, rule_ids: &[i64]) {
        let ids = serde_json::json!(rule_ids).to_string();
        if let Err(error) =
            self.conn.execute("DELETE FROM rule_blocks WHERE rule_id NOT IN (SELECT value FROM json_each(?1))", [ids])
        {
            tracing::warn!("could not drop the block counts of removed rules: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Store, SCHEMA_VERSION};
    use iris_core::{AppId, BlockCount, BlockedConnection, Direction, Endpoint, Protocol};
    use std::collections::HashMap;

    fn drops(last_ms: u64) -> [BlockedConnection; 1] {
        [BlockedConnection {
            app: AppId::from_path("c:\\apps\\a.exe"),
            remote: Endpoint { addr: "203.0.113.7".parse().unwrap(), port: 443, protocol: Protocol::Tcp },
            direction: Direction::Outbound,
            first_ms: last_ms,
            last_ms,
            count: 1,
        }]
    }

    fn blocks(count: u64, last_ms: u64) -> BlockCount {
        BlockCount { count, last_ms }
    }

    #[test]
    fn counts_add_up_and_survive_a_reopen_and_history_pruning() {
        let dir = std::env::temp_dir().join(format!("iris-store-rule-blocks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iris.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.record_blocked(&drops(100), &[(1, blocks(3, 100)), (2, blocks(1, 90))]);
            store.record_blocked(&drops(200), &[(1, blocks(2, 200))]);
            store.close();
        }
        let store = Store::open(&path).unwrap();
        while store.prune_history_step(iris_core::now_ms()) {}
        assert!(store.list_blocked(10).is_empty(), "the log itself is long past its age");
        assert_eq!(store.rule_blocks(), HashMap::from([(1, blocks(5, 200)), (2, blocks(1, 90))]));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_given_rules_keep_their_counts() {
        let mut store = Store::open_in_memory().unwrap();
        store.record_blocked(&drops(1), &[(1, blocks(1, 1)), (2, blocks(2, 1)), (3, blocks(3, 1))]);
        store.keep_rule_blocks(&[1, 3, 9]);
        assert_eq!(store.rule_blocks(), HashMap::from([(1, blocks(1, 1)), (3, blocks(3, 1))]));
        store.keep_rule_blocks(&[]);
        assert!(store.rule_blocks().is_empty());
    }

    #[test]
    fn a_version_15_history_gains_the_counts_and_keeps_its_data() {
        let dir = std::env::temp_dir().join(format!("iris-store-v15-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iris.db");
        {
            let mut store = Store::open(&path).unwrap();
            store.ensure_app("c:\\apps\\a.exe", Some("Alpha"), 1);
            store.record_blocked(&drops(5), &[]);
            // back to what version 15 left on disk
            store.conn.execute_batch("DROP TABLE rule_blocks; ALTER TABLE host_usage DROP COLUMN place; PRAGMA user_version = 15;").unwrap();
            store.close();
        }
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0)).unwrap(), SCHEMA_VERSION);
        assert_eq!(store.list_apps()[0].name.as_deref(), Some("Alpha"));
        assert_eq!(store.list_blocked(10), drops(5));
        assert!(store.rule_blocks().is_empty());
        store.record_blocked(&drops(6), &[(1, blocks(1, 6))]);
        assert_eq!(store.rule_blocks(), HashMap::from([(1, blocks(1, 6))]));
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
