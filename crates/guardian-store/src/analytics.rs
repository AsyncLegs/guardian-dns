use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;

use crate::keys;
use crate::query_log::QueryLogEntry;
use crate::store::GuardianStore;

#[derive(Debug, Clone, Serialize)]
pub struct QueryAnalytics {
    pub top_blocked_domains: Vec<DomainCount>,
    pub top_clients: Vec<ClientCount>,
    pub queries_over_time: Vec<TimeBucket>,
    pub total_queries: u64,
    pub total_blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientCount {
    pub client: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeBucket {
    /// Hour timestamp (truncated to hour)
    pub timestamp: u64,
    pub total: u64,
    pub blocked: u64,
}

impl GuardianStore {
    /// Compute analytics from query log entries.
    /// Reads all stored query log entries and aggregates them.
    pub async fn get_analytics(&self, max_entries: usize) -> Result<QueryAnalytics> {
        let pairs = self.scan_prefix(keys::querylog::PREFIX).await?;

        let entries: Vec<QueryLogEntry> = pairs
            .into_iter()
            .rev()
            .take(max_entries)
            .filter_map(|(_key, value)| serde_json::from_slice::<QueryLogEntry>(&value).ok())
            .collect();

        let mut blocked_domains: HashMap<String, u64> = HashMap::new();
        let mut clients: HashMap<String, u64> = HashMap::new();
        let mut time_buckets: HashMap<u64, (u64, u64)> = HashMap::new();
        let mut total_queries: u64 = 0;
        let mut total_blocked: u64 = 0;

        for entry in &entries {
            total_queries += 1;

            // Client stats
            // Strip port from client_addr
            let client = entry.client_addr.split(':').next()
                .unwrap_or(&entry.client_addr).to_string();
            *clients.entry(client).or_default() += 1;

            // Blocked domains
            let is_blocked = entry.action == "blocked" || entry.action == "blocked_cname";
            if is_blocked {
                total_blocked += 1;
                *blocked_domains.entry(entry.domain.clone()).or_default() += 1;
            }

            // Time buckets (hourly)
            let hour = entry.timestamp / 3600 * 3600;
            let bucket = time_buckets.entry(hour).or_insert((0, 0));
            bucket.0 += 1;
            if is_blocked {
                bucket.1 += 1;
            }
        }

        // Sort blocked domains by count (descending)
        let mut top_blocked: Vec<DomainCount> = blocked_domains
            .into_iter()
            .map(|(domain, count)| DomainCount { domain, count })
            .collect();
        top_blocked.sort_by(|a, b| b.count.cmp(&a.count));
        top_blocked.truncate(10);

        // Sort clients by count (descending)
        let mut top_clients: Vec<ClientCount> = clients
            .into_iter()
            .map(|(client, count)| ClientCount { client, count })
            .collect();
        top_clients.sort_by(|a, b| b.count.cmp(&a.count));
        top_clients.truncate(10);

        // Sort time buckets by timestamp
        let mut queries_over_time: Vec<TimeBucket> = time_buckets
            .into_iter()
            .map(|(timestamp, (total, blocked))| TimeBucket {
                timestamp,
                total,
                blocked,
            })
            .collect();
        queries_over_time.sort_by_key(|b| b.timestamp);
        // Keep last 24 hours
        if queries_over_time.len() > 24 {
            let skip = queries_over_time.len() - 24;
            queries_over_time = queries_over_time.into_iter().skip(skip).collect();
        }

        Ok(QueryAnalytics {
            top_blocked_domains: top_blocked,
            top_clients,
            queries_over_time,
            total_queries,
            total_blocked,
        })
    }
}
