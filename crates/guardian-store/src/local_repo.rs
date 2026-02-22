use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::keys;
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
        let key = keys::local_records::key(&rec.domain, &rec.record_type);
        let value = serde_json::to_vec(rec)?;
        self.put(&key, value).await
    }

    pub async fn remove_local_record(&self, domain: &str, record_type: &str) -> Result<()> {
        let key = keys::local_records::key(domain, record_type);
        self.delete(&key).await
    }

    pub async fn list_local_records(&self) -> Result<Vec<PersistedLocalRecord>> {
        let pairs = self.scan_prefix(keys::local_records::PREFIX).await?;
        let mut records = Vec::with_capacity(pairs.len());
        for (_key, value) in pairs {
            if let Ok(rec) = serde_json::from_slice::<PersistedLocalRecord>(&value) {
                records.push(rec);
            }
        }
        Ok(records)
    }

    // --- Conditional Forwarding ---

    pub async fn save_forwarding_rule(&self, rule: &PersistedForwardRule) -> Result<()> {
        let key = keys::forwarding::key(&rule.domain);
        let value = serde_json::to_vec(rule)?;
        self.put(&key, value).await
    }

    pub async fn remove_forwarding_rule(&self, domain: &str) -> Result<()> {
        let key = keys::forwarding::key(domain);
        self.delete(&key).await
    }

    pub async fn list_forwarding_rules(&self) -> Result<Vec<PersistedForwardRule>> {
        let pairs = self.scan_prefix(keys::forwarding::PREFIX).await?;
        let mut rules = Vec::with_capacity(pairs.len());
        for (_key, value) in pairs {
            if let Ok(rule) = serde_json::from_slice::<PersistedForwardRule>(&value) {
                rules.push(rule);
            }
        }
        Ok(rules)
    }
}
