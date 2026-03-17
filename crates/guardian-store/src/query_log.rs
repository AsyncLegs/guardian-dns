use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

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
        let timestamp = entry.timestamp as i64;
        let domain = entry.domain.clone();
        let query_type = entry.query_type.clone();
        let client_addr = entry.client_addr.clone();
        let action = entry.action.clone();
        let upstream = entry.upstream.clone();
        let client_name = entry.client_name.clone();

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO query_log (timestamp, domain, query_type, client_addr, action, upstream, client_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![timestamp, domain, query_type, client_addr, action, upstream, client_name],
        )?;
        Ok(())
    }

    /// Delete query log entries older than `retention_hours`.
    /// Returns the number of entries deleted.
    pub async fn cleanup_query_log(&self, retention_hours: u64) -> Result<u64> {
        if retention_hours == 0 {
            return Ok(0);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cutoff = now.saturating_sub(retention_hours * 3600) as i64;

        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM query_log WHERE timestamp < ?1",
            rusqlite::params![cutoff],
        )?;
        Ok(deleted as u64)
    }

    /// Load recent query log entries.
    pub async fn list_query_log(&self, limit: usize) -> Result<Vec<QueryLogEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT timestamp, domain, query_type, client_addr, action, upstream, client_name
             FROM query_log ORDER BY id DESC LIMIT ?1",
        )?;
        let entries = stmt
            .query_map(rusqlite::params![limit as i64], |row| {
                Ok(QueryLogEntry {
                    timestamp: row.get::<_, i64>(0)? as u64,
                    domain: row.get(1)?,
                    query_type: row.get(2)?,
                    client_addr: row.get(3)?,
                    action: row.get(4)?,
                    upstream: row.get(5)?,
                    client_name: row.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(entries)
    }
}
