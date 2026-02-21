use anyhow::Result;
use guardian_metrics::CounterSnapshot;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::keys;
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
        let key = keys::metrics::key(stored.timestamp);
        let value = serde_json::to_vec(&stored)?;
        self.put(&key, value).await
    }

    /// Load recent metrics snapshots (all stored).
    pub async fn list_metrics_snapshots(&self) -> Result<Vec<StoredSnapshot>> {
        let pairs = self.scan_prefix(keys::metrics::PREFIX).await?;
        let mut snapshots = Vec::with_capacity(pairs.len());
        for (_key, value) in pairs {
            if let Ok(snap) = serde_json::from_slice::<StoredSnapshot>(&value) {
                snapshots.push(snap);
            }
        }
        Ok(snapshots)
    }
}
