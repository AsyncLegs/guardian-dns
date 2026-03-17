use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::store::GuardianStore;

/// Persisted local DNS record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedLocalRecord {
    pub domain: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
}

/// Persisted conditional forwarding rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedForwardRule {
    pub domain: String,
    pub servers: Vec<String>,
}

impl GuardianStore {
    // --- Local DNS Records ---

    pub async fn save_local_record(&self, rec: &PersistedLocalRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO local_records (domain, record_type, value, ttl) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![rec.domain, rec.record_type, rec.value, rec.ttl as i64],
        )?;
        Ok(())
    }

    pub async fn remove_local_record(&self, domain: &str, record_type: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM local_records WHERE domain = ?1 AND record_type = ?2",
            rusqlite::params![domain, record_type],
        )?;
        Ok(())
    }

    pub async fn list_local_records(&self) -> Result<Vec<PersistedLocalRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT domain, record_type, value, ttl FROM local_records")?;
        let records = stmt
            .query_map([], |row| {
                Ok(PersistedLocalRecord {
                    domain: row.get(0)?,
                    record_type: row.get(1)?,
                    value: row.get(2)?,
                    ttl: row.get::<_, i64>(3)? as u32,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(records)
    }

    // --- Conditional Forwarding ---

    pub async fn save_forwarding_rule(&self, rule: &PersistedForwardRule) -> Result<()> {
        let servers_json = serde_json::to_string(&rule.servers)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO forwarding_rules (domain, servers) VALUES (?1, ?2)",
            rusqlite::params![rule.domain, servers_json],
        )?;
        Ok(())
    }

    pub async fn remove_forwarding_rule(&self, domain: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM forwarding_rules WHERE domain = ?1",
            rusqlite::params![domain],
        )?;
        Ok(())
    }

    pub async fn list_forwarding_rules(&self) -> Result<Vec<PersistedForwardRule>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT domain, servers FROM forwarding_rules")?;
        let rules = stmt
            .query_map([], |row| {
                let domain: String = row.get(0)?;
                let servers_json: String = row.get(1)?;
                let servers: Vec<String> =
                    serde_json::from_str(&servers_json).unwrap_or_default();
                Ok(PersistedForwardRule { domain, servers })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rules)
    }
}
