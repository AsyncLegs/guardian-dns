use ahash::AHashSet;
use arc_swap::ArcSwap;
use guardian_core::{FilterDecision, QueryContext};
use std::sync::Arc;

use crate::blocklist::BlocklistStore;
use crate::regex_set::RegexSet;

/// A lock-free, atomically swappable domain set for allowlist/denylist.
pub struct DomainSet {
    inner: ArcSwap<AHashSet<String>>,
}

impl DomainSet {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::new(Arc::new(AHashSet::new())),
        }
    }

    pub fn contains(&self, domain: &str) -> bool {
        self.inner.load().contains(domain)
    }

    pub fn swap(&self, new_set: AHashSet<String>) {
        self.inner.store(Arc::new(new_set));
    }

    pub fn add(&self, domain: String) {
        let mut set = (**self.inner.load()).clone();
        set.insert(domain);
        self.inner.store(Arc::new(set));
    }

    pub fn remove(&self, domain: &str) {
        let mut set = (**self.inner.load()).clone();
        set.remove(domain);
        self.inner.store(Arc::new(set));
    }

    pub fn len(&self) -> usize {
        self.inner.load().len()
    }

    pub fn list(&self) -> Vec<String> {
        self.inner.load().iter().cloned().collect()
    }
}

/// The filtering engine that decides whether to block or allow a query.
/// Pipeline: Allowlist (exact+regex) → Denylist (exact+regex) → Blocklist
pub struct FilterEngine {
    blocklist: Arc<BlocklistStore>,
    allowlist: Arc<DomainSet>,
    denylist: Arc<DomainSet>,
    allow_regex: Arc<RegexSet>,
    deny_regex: Arc<RegexSet>,
}

impl FilterEngine {
    pub fn new(
        blocklist: Arc<BlocklistStore>,
        allowlist: Arc<DomainSet>,
        denylist: Arc<DomainSet>,
    ) -> Self {
        Self {
            blocklist,
            allowlist,
            denylist,
            allow_regex: Arc::new(RegexSet::new()),
            deny_regex: Arc::new(RegexSet::new()),
        }
    }

    pub fn with_regex(
        mut self,
        allow_regex: Arc<RegexSet>,
        deny_regex: Arc<RegexSet>,
    ) -> Self {
        self.allow_regex = allow_regex;
        self.deny_regex = deny_regex;
        self
    }

    /// Decide whether to block or allow a query.
    /// Order: allowlist exact → allow_regex → denylist exact → deny_regex → blocklist
    pub fn decide(&self, ctx: &QueryContext) -> FilterDecision {
        // 1. Allowlist exact — always allow, bypass all blocking
        if self.allowlist.contains(&ctx.domain) {
            return FilterDecision::Allowlisted;
        }

        // 2. Allow regex — regex pattern allowlist
        if self.allow_regex.matches(&ctx.domain) {
            return FilterDecision::Allowlisted;
        }

        // 3. Denylist exact — force block even if not in blocklist
        if self.denylist.contains(&ctx.domain) {
            return FilterDecision::Block {
                reason: format!("domain {} is on denylist", ctx.domain),
            };
        }

        // 4. Deny regex — regex pattern denylist
        if self.deny_regex.matches(&ctx.domain) {
            return FilterDecision::Block {
                reason: format!("domain {} matches deny regex", ctx.domain),
            };
        }

        // 5. Blocklist — block if matched (exact or subdomain)
        if self.blocklist.is_blocked(&ctx.domain) {
            return FilterDecision::Block {
                reason: format!("domain {} is on blocklist", ctx.domain),
            };
        }

        FilterDecision::Allow
    }

    pub fn blocklist(&self) -> &BlocklistStore {
        &self.blocklist
    }

    pub fn allowlist(&self) -> &DomainSet {
        &self.allowlist
    }

    pub fn denylist(&self) -> &DomainSet {
        &self.denylist
    }

    pub fn allow_regex(&self) -> &RegexSet {
        &self.allow_regex
    }

    pub fn deny_regex(&self) -> &RegexSet {
        &self.deny_regex
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn make_engine() -> (Arc<BlocklistStore>, Arc<DomainSet>, Arc<DomainSet>, FilterEngine) {
        let blocklist = Arc::new(BlocklistStore::new());
        let allowlist = Arc::new(DomainSet::new());
        let denylist = Arc::new(DomainSet::new());
        let engine = FilterEngine::new(
            Arc::clone(&blocklist),
            Arc::clone(&allowlist),
            Arc::clone(&denylist),
        );
        (blocklist, allowlist, denylist, engine)
    }

    #[test]
    fn test_engine_block() {
        let (blocklist, _, _, engine) = make_engine();
        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        blocklist.swap(set);

        assert_eq!(
            engine.decide(&make_ctx("ads.example.com")),
            FilterDecision::Block {
                reason: "domain ads.example.com is on blocklist".to_string()
            }
        );
    }

    #[test]
    fn test_engine_allow() {
        let (_, _, _, engine) = make_engine();
        assert_eq!(engine.decide(&make_ctx("example.com")), FilterDecision::Allow);
    }

    #[test]
    fn test_allowlist_bypasses_blocklist() {
        let (blocklist, allowlist, _, engine) = make_engine();
        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        blocklist.swap(set);
        allowlist.add("ads.example.com".to_string());

        assert_eq!(
            engine.decide(&make_ctx("ads.example.com")),
            FilterDecision::Allowlisted
        );
    }

    #[test]
    fn test_denylist_blocks_without_blocklist() {
        let (_, _, denylist, engine) = make_engine();
        denylist.add("evil.com".to_string());

        assert_eq!(
            engine.decide(&make_ctx("evil.com")),
            FilterDecision::Block {
                reason: "domain evil.com is on denylist".to_string()
            }
        );
    }

    #[test]
    fn test_allowlist_overrides_denylist() {
        let (_, allowlist, denylist, engine) = make_engine();
        allowlist.add("example.com".to_string());
        denylist.add("example.com".to_string());

        // Allowlist takes priority
        assert_eq!(
            engine.decide(&make_ctx("example.com")),
            FilterDecision::Allowlisted
        );
    }

    #[test]
    fn test_denylist_add_remove() {
        let (_, _, denylist, engine) = make_engine();
        denylist.add("evil.com".to_string());
        assert_eq!(
            engine.decide(&make_ctx("evil.com")),
            FilterDecision::Block {
                reason: "domain evil.com is on denylist".to_string()
            }
        );

        denylist.remove("evil.com");
        assert_eq!(engine.decide(&make_ctx("evil.com")), FilterDecision::Allow);
    }
}
