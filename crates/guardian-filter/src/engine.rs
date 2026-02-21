use guardian_core::{FilterDecision, QueryContext};
use std::sync::Arc;

use crate::blocklist::BlocklistStore;

/// The filtering engine that decides whether to block or allow a query.
/// Pipeline: Cache → Allowlist → Exact denylist → Subdomain match → Regex → Forward
/// Phase 1 implements: denylist check only.
pub struct FilterEngine {
    blocklist: Arc<BlocklistStore>,
}

impl FilterEngine {
    pub fn new(blocklist: Arc<BlocklistStore>) -> Self {
        Self { blocklist }
    }

    /// Decide whether to block or allow a query.
    pub fn decide(&self, ctx: &QueryContext) -> FilterDecision {
        if self.blocklist.is_blocked(&ctx.domain) {
            FilterDecision::Block {
                reason: format!("domain {} is on blocklist", ctx.domain),
            }
        } else {
            FilterDecision::Allow
        }
    }

    pub fn blocklist(&self) -> &BlocklistStore {
        &self.blocklist
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahash::AHashSet;
    use std::net::IpAddr;
    use std::time::Instant;

    fn make_ctx(domain: &str) -> QueryContext {
        QueryContext {
            domain: domain.to_string(),
            query_type: guardian_core::QueryType::A,
            client_addr: "127.0.0.1".parse::<IpAddr>().unwrap(),
            received_at: Instant::now(),
        }
    }

    #[test]
    fn test_engine_block() {
        let store = Arc::new(BlocklistStore::new());
        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        store.swap(set);

        let engine = FilterEngine::new(store);
        assert_eq!(
            engine.decide(&make_ctx("ads.example.com")),
            FilterDecision::Block {
                reason: "domain ads.example.com is on blocklist".to_string()
            }
        );
    }

    #[test]
    fn test_engine_allow() {
        let store = Arc::new(BlocklistStore::new());
        let engine = FilterEngine::new(store);
        assert_eq!(engine.decide(&make_ctx("example.com")), FilterDecision::Allow);
    }
}
