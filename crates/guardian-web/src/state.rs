use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use guardian_core::config::BlockMode;
use guardian_filter::{BlocklistStore, DomainSet};
use guardian_metrics::DnsCounters;
use guardian_store::GuardianStore;

/// Shared state for the web dashboard.
pub struct WebState {
    pub counters: Arc<DnsCounters>,
    pub blocklist: Arc<BlocklistStore>,
    pub allowlist: Arc<DomainSet>,
    pub denylist: Arc<DomainSet>,
    pub store: Option<Arc<GuardianStore>>,
    pub cache_len: Arc<dyn Fn() -> usize + Send + Sync>,
    pub block_mode: Arc<ArcSwap<BlockMode>>,
    pub started_at: Instant,
    pub version: String,
    pub upstream_servers: Vec<String>,
}
