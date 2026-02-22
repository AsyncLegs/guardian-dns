use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::keys;
use crate::store::GuardianStore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogEntry {
    pub timestamp: u64,
    pub domain: String,
    pub query_type: String,
    pub client_addr: String,
    pub action: String, // "allowed", "blocked", "cached"
    pub upstream: Option<String>,
    #[serde(default)]
    pub client_name: Option<String>,
}

impl GuardianStore {
    /// Log a DNS query.
    pub async fn log_query(&self, entry: &QueryLogEntry) -> Result<()> {
        let ts_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let key = keys::querylog::key(ts_nanos);
        let value = serde_json::to_vec(entry)?;
        self.put(&key, value).await
    }

    /// Delete query log entries older than `retention_hours`.
    /// Returns the number of entries deleted.
    pub async fn cleanup_query_log(&self, retention_hours: u64) -> Result<u64> {
        if retention_hours == 0 {
            return Ok(0);
        }
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let cutoff_nanos = now_nanos.saturating_sub((retention_hours as u128) * 3600 * 1_000_000_000);
        let cutoff_key = keys::querylog::key(cutoff_nanos);

        let pairs = self.scan_prefix(keys::querylog::PREFIX).await?;
        let mut deleted = 0u64;
        for (key, _value) in pairs {
            if key < cutoff_key {
                self.delete(&key).await?;
                deleted += 1;
            } else {
                break; // keys are sorted, no need to check further
            }
        }
        Ok(deleted)
    }

    /// Load recent query log entries.
    pub async fn list_query_log(&self, limit: usize) -> Result<Vec<QueryLogEntry>> {
        let pairs = self.scan_prefix(keys::querylog::PREFIX).await?;
        // Return the most recent entries (keys are timestamp-ordered)
        let entries: Vec<QueryLogEntry> = pairs
            .into_iter()
            .rev()
            .take(limit)
            .filter_map(|(_key, value)| serde_json::from_slice::<QueryLogEntry>(&value).ok())
            .collect();
        Ok(entries)
    }
}
