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
