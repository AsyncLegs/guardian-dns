use anyhow::Result;
use guardian_metrics::CounterSnapshot;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::store::GuardianStore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSnapshot {
    pub timestamp: u64,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cached_queries: u64,
    pub forwarded_queries: u64,
}

impl From<&CounterSnapshot> for StoredSnapshot {
    fn from(snap: &CounterSnapshot) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            timestamp,
            total_queries: snap.total_queries,
            blocked_queries: snap.blocked_queries,
            cached_queries: snap.cached_queries,
            forwarded_queries: snap.forwarded_queries,
        }
    }
}

impl GuardianStore {
    /// Save a metrics snapshot with current timestamp.
    pub async fn save_metrics_snapshot(&self, snapshot: &CounterSnapshot) -> Result<()> {
        let stored = StoredSnapshot::from(snapshot);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO metrics_snapshots (timestamp, total_queries, blocked_queries, cached_queries, forwarded_queries)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                stored.timestamp as i64,
                stored.total_queries as i64,
                stored.blocked_queries as i64,
                stored.cached_queries as i64,
                stored.forwarded_queries as i64,
            ],
        )?;
        Ok(())
    }

    /// Load recent metrics snapshots (all stored).
    pub async fn list_metrics_snapshots(&self) -> Result<Vec<StoredSnapshot>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT timestamp, total_queries, blocked_queries, cached_queries, forwarded_queries
             FROM metrics_snapshots ORDER BY timestamp",
        )?;
        let snapshots = stmt
            .query_map([], |row| {
                Ok(StoredSnapshot {
                    timestamp: row.get::<_, i64>(0)? as u64,
                    total_queries: row.get::<_, i64>(1)? as u64,
                    blocked_queries: row.get::<_, i64>(2)? as u64,
                    cached_queries: row.get::<_, i64>(3)? as u64,
                    forwarded_queries: row.get::<_, i64>(4)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(snapshots)
    }
}
