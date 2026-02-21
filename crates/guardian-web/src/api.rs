use std::sync::Arc;

use serde::Serialize;

use crate::state::WebState;

#[derive(Serialize)]
pub struct StatusJson {
    pub version: String,
    pub uptime_secs: u64,
    pub blocklist_size: u64,
    pub cache_size: u64,
    pub block_mode: String,
    pub upstream_servers: Vec<String>,
}

#[derive(Serialize)]
pub struct MetricsJson {
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cached_queries: u64,
    pub forwarded_queries: u64,
    pub rate_limited_queries: u64,
    pub blocked_percentage: f64,
}

#[derive(Serialize)]
pub struct DomainListJson {
    pub domains: Vec<String>,
}

pub fn get_status(state: &Arc<WebState>) -> String {
    let mode = state.block_mode.load();
    let status = StatusJson {
        version: state.version.clone(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        blocklist_size: state.blocklist.len() as u64,
        cache_size: (state.cache_len)() as u64,
        block_mode: format!("{:?}", *mode).to_lowercase(),
        upstream_servers: state.upstream_servers.clone(),
    };
    serde_json::to_string(&status).unwrap_or_default()
}

pub fn get_metrics(state: &Arc<WebState>) -> String {
    let snap = state.counters.snapshot();
    let metrics = MetricsJson {
        total_queries: snap.total_queries,
        blocked_queries: snap.blocked_queries,
        cached_queries: snap.cached_queries,
        forwarded_queries: snap.forwarded_queries,
        rate_limited_queries: snap.rate_limited_queries,
        blocked_percentage: snap.blocked_percentage(),
    };
    serde_json::to_string(&metrics).unwrap_or_default()
}

pub fn get_allowlist(state: &Arc<WebState>) -> String {
    let list = DomainListJson {
        domains: state.allowlist.list(),
    };
    serde_json::to_string(&list).unwrap_or_default()
}

pub fn get_denylist(state: &Arc<WebState>) -> String {
    let list = DomainListJson {
        domains: state.denylist.list(),
    };
    serde_json::to_string(&list).unwrap_or_default()
}

pub async fn get_query_log(state: &Arc<WebState>, limit: usize) -> String {
    if let Some(ref store) = state.store {
        match store.list_query_log(limit).await {
            Ok(entries) => {
                let items: Vec<serde_json::Value> = entries
                    .into_iter()
                    .map(|e| {
                        serde_json::json!({
                            "timestamp": e.timestamp,
                            "domain": e.domain,
                            "query_type": e.query_type,
                            "client_addr": e.client_addr,
                            "action": e.action
                        })
                    })
                    .collect();
                serde_json::to_string(&items).unwrap_or_default()
            }
            Err(_) => "[]".to_string(),
        }
    } else {
        "[]".to_string()
    }
}
