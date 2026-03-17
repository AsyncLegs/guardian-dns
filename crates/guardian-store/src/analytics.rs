use anyhow::Result;
use serde::Serialize;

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
    pub async fn get_analytics(&self, max_entries: usize) -> Result<QueryAnalytics> {
        let conn = self.conn.lock().unwrap();

        // Total and blocked counts from the most recent max_entries
        let (total_queries, total_blocked) = {
            let mut stmt = conn.prepare(
                "SELECT COUNT(*),
                        SUM(CASE WHEN action IN ('blocked','blocked_cname') THEN 1 ELSE 0 END)
                 FROM (SELECT action FROM query_log ORDER BY id DESC LIMIT ?1)",
            )?;
            stmt.query_row(rusqlite::params![max_entries as i64], |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, Option<i64>>(1)?.unwrap_or(0) as u64,
                ))
            })?
        };

        // Top blocked domains
        let top_blocked_domains = {
            let mut stmt = conn.prepare(
                "SELECT domain, COUNT(*) as cnt FROM (
                    SELECT domain, action FROM query_log ORDER BY id DESC LIMIT ?1
                 ) WHERE action IN ('blocked','blocked_cname')
                 GROUP BY domain ORDER BY cnt DESC LIMIT 10",
            )?;
            let result = stmt.query_map(rusqlite::params![max_entries as i64], |row| {
                Ok(DomainCount {
                    domain: row.get(0)?,
                    count: row.get::<_, i64>(1)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
            result
        };

        // Top clients (strip port in SQL using substr+instr)
        let top_clients = {
            let mut stmt = conn.prepare(
                "SELECT
                    CASE WHEN INSTR(client_addr, ':') > 0
                         THEN SUBSTR(client_addr, 1, INSTR(client_addr, ':') - 1)
                         ELSE client_addr
                    END as client_ip,
                    COUNT(*) as cnt
                 FROM (SELECT client_addr FROM query_log ORDER BY id DESC LIMIT ?1)
                 GROUP BY client_ip ORDER BY cnt DESC LIMIT 10",
            )?;
            let result = stmt.query_map(rusqlite::params![max_entries as i64], |row| {
                Ok(ClientCount {
                    client: row.get(0)?,
                    count: row.get::<_, i64>(1)? as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
            result
        };

        // Time buckets (hourly, last 24)
        let queries_over_time = {
            let mut stmt = conn.prepare(
                "SELECT (timestamp / 3600 * 3600) as hour,
                        COUNT(*) as total,
                        SUM(CASE WHEN action IN ('blocked','blocked_cname') THEN 1 ELSE 0 END) as blocked
                 FROM (SELECT timestamp, action FROM query_log ORDER BY id DESC LIMIT ?1)
                 GROUP BY hour ORDER BY hour DESC LIMIT 24",
            )?;
            let mut buckets: Vec<TimeBucket> = stmt
                .query_map(rusqlite::params![max_entries as i64], |row| {
                    Ok(TimeBucket {
                        timestamp: row.get::<_, i64>(0)? as u64,
                        total: row.get::<_, i64>(1)? as u64,
                        blocked: row.get::<_, Option<i64>>(2)?.unwrap_or(0) as u64,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            buckets.reverse(); // ascending order
            buckets
        };

        Ok(QueryAnalytics {
            top_blocked_domains,
            top_clients,
            queries_over_time,
            total_queries,
            total_blocked,
        })
    }
}
