use arc_swap::ArcSwap;
use guardian_core::config::BlockMode;
use guardian_core::{FilterDecision, QueryContext, QueryType};
use guardian_filter::FilterEngine;
use guardian_metrics::DnsCounters;
use guardian_store::query_log::QueryLogEntry;
use guardian_store::GuardianStore;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

use crate::cache::{self, CacheKey, ResponseCache};
use crate::client_names::ClientNameResolver;
use crate::conditional::ConditionalForwarder;
use crate::local_dns::LocalRecordStore;
use crate::rate_limit::RateLimiter;
use crate::resolver::UpstreamResolver;
use crate::response::{build_block_response, build_refused_response, build_servfail_response};

/// The central query handler that implements the DNS pipeline:
/// 1. Parse query
/// 2. Rate limit check
/// 3. Check local DNS records
/// 4. Check cache
/// 5. Check filter engine (allowlist → denylist → blocklist)
/// 6. Forward to upstream (conditional or default)
/// 7. CNAME cloaking detection
/// 8. Cache response
/// 9. Log query (async, non-blocking)
pub struct QueryHandler {
    filter: Arc<FilterEngine>,
    resolver: Arc<ArcSwap<UpstreamResolver>>,
    cache: Arc<ResponseCache>,
    counters: Arc<DnsCounters>,
    block_mode: Arc<ArcSwap<BlockMode>>,
    store: Option<Arc<GuardianStore>>,
    rate_limiter: Option<Arc<RateLimiter>>,
    local_records: Arc<LocalRecordStore>,
    conditional: Arc<ConditionalForwarder>,
    cname_cloaking: bool,
    client_names: Option<Arc<ClientNameResolver>>,
}

impl QueryHandler {
    pub fn new(
        filter: Arc<FilterEngine>,
        resolver: Arc<ArcSwap<UpstreamResolver>>,
        cache: Arc<ResponseCache>,
        counters: Arc<DnsCounters>,
        block_mode: Arc<ArcSwap<BlockMode>>,
        store: Option<Arc<GuardianStore>>,
        local_records: Arc<LocalRecordStore>,
        conditional: Arc<ConditionalForwarder>,
        cname_cloaking: bool,
    ) -> Self {
        Self {
            filter,
            resolver,
            cache,
            counters,
            block_mode,
            store,
            rate_limiter: None,
            local_records,
            conditional,
            cname_cloaking,
            client_names: None,
        }
    }

    pub fn with_rate_limiter(mut self, limiter: Arc<RateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    pub fn with_client_names(mut self, resolver: Arc<ClientNameResolver>) -> Self {
        self.client_names = Some(resolver);
        self
    }

    /// Handle a raw DNS query and return the raw response bytes.
    pub async fn handle_query(&self, query_bytes: &[u8], client_addr: SocketAddr) -> Vec<u8> {
        let start = Instant::now();
        self.counters.inc_total();

        // Parse the DNS message
        let request = match Message::from_bytes(query_bytes) {
            Ok(msg) => msg,
            Err(e) => {
                warn!(error = %e, "failed to parse DNS query");
                return Vec::new();
            }
        };

        // Rate limit check (before any expensive work)
        if let Some(ref limiter) = self.rate_limiter {
            if !limiter.check(client_addr.ip()) {
                self.counters.inc_rate_limited();
                debug!(client = %client_addr, "rate limited");
                self.counters.observe_latency(start.elapsed().as_micros() as u64);
                return build_refused_response(&request)
                    .to_bytes()
                    .unwrap_or_default();
            }
        }

        let query = match request.queries().first() {
            Some(q) => q,
            None => {
                warn!("DNS query with no questions");
                self.counters.observe_latency(start.elapsed().as_micros() as u64);
                return build_servfail_response(&request)
                    .to_bytes()
                    .unwrap_or_default();
            }
        };

        let domain = query.name().to_string().trim_end_matches('.').to_lowercase();
        let query_type_raw = query.query_type();
        let query_type = map_query_type(query_type_raw);

        // Track query type distribution
        self.counters.inc_query_type(&format!("{:?}", query_type));

        let cache_key = CacheKey {
            domain: domain.clone(),
            query_type: query_type_raw.into(),
        };

        // Resolve client name (non-blocking best-effort)
        let client_name = self.resolve_client_name(client_addr);

        // 1. Check local DNS records first
        if let Some(local_response) = self.local_records.lookup(&request) {
            debug!(domain = %domain, "answered from local DNS records");
            self.log_query(&domain, &query_type, &client_addr, "local", None, client_name.as_deref());
            self.counters.observe_latency(start.elapsed().as_micros() as u64);
            return local_response.to_bytes().unwrap_or_default();
        }

        // 2. Check cache
        if let Some(cached) = self.cache.get(&cache_key) {
            self.counters.inc_cached();
            debug!(domain = %domain, "cache hit");
            self.log_query(&domain, &query_type, &client_addr, "cached", None, client_name.as_deref());
            self.counters.observe_latency(start.elapsed().as_micros() as u64);
            return update_response_id(&cached, request.id());
        }

        // 3. Check filter engine (allowlist → denylist → blocklist)
        let ctx = QueryContext {
            domain: domain.clone(),
            query_type,
            client_addr: client_addr.ip(),
            received_at: Instant::now(),
        };

        let decision = self.filter.decide(&ctx);
        match decision {
            FilterDecision::Block { ref reason } => {
                self.counters.inc_blocked();
                info!(domain = %domain, client = %client_addr, reason = %reason, "blocked");
                self.log_query(&domain, &query_type, &client_addr, "blocked", None, client_name.as_deref());
                let mode = self.block_mode.load();
                let response = build_block_response(&request, &mode);
                self.counters.observe_latency(start.elapsed().as_micros() as u64);
                return response.to_bytes().unwrap_or_default();
            }
            FilterDecision::Allowlisted => {
                debug!(domain = %domain, "allowlisted, bypassing filter");
            }
            FilterDecision::Allow => {}
        }

        // 4. Forward to upstream (conditional forwarding or default)
        self.counters.inc_forwarded();

        let resolve_result = if let Some(result) = self.conditional.resolve(&domain, query_bytes).await {
            debug!(domain = %domain, "using conditional forwarding");
            result
        } else {
            debug!(domain = %domain, "forwarding to default upstream");
            let resolver = self.resolver.load();
            resolver.resolve(query_bytes).await
        };

        let result = match resolve_result {
            Ok(response_bytes) => {
                // 5. CNAME cloaking detection
                if self.cname_cloaking {
                    if let Some(cloaked_domain) = self.check_cname_cloaking(&response_bytes) {
                        self.counters.inc_blocked();
                        info!(
                            domain = %domain,
                            cname_target = %cloaked_domain,
                            "CNAME cloaking detected, blocking"
                        );
                        self.log_query(&domain, &query_type, &client_addr, "blocked_cname", None, client_name.as_deref());
                        let mode = self.block_mode.load();
                        let response = build_block_response(&request, &mode);
                        self.counters.observe_latency(start.elapsed().as_micros() as u64);
                        return response.to_bytes().unwrap_or_default();
                    }
                }

                // Cache the response
                if let Ok(response_msg) = Message::from_bytes(&response_bytes) {
                    let ttl = cache::extract_ttl(&response_msg);
                    self.cache.insert(cache_key, &response_bytes, ttl);
                }
                let action = if matches!(decision, FilterDecision::Allowlisted) {
                    "allowlisted"
                } else {
                    "allowed"
                };
                self.log_query(&domain, &query_type, &client_addr, action, None, client_name.as_deref());
                response_bytes
            }
            Err(e) => {
                warn!(domain = %domain, error = %e, "upstream resolution failed");
                self.log_query(&domain, &query_type, &client_addr, "error", None, client_name.as_deref());
                build_servfail_response(&request)
                    .to_bytes()
                    .unwrap_or_default()
            }
        };

        self.counters.observe_latency(start.elapsed().as_micros() as u64);
        result
    }

    /// Check if any CNAME targets in the response are in the blocklist.
    fn check_cname_cloaking(&self, response_bytes: &[u8]) -> Option<String> {
        let response = Message::from_bytes(response_bytes).ok()?;
        for record in response.answers() {
            if record.record_type() == RecordType::CNAME {
                let target = record.data().to_string().trim_end_matches('.').to_lowercase();
                if target.is_empty() {
                    continue;
                }
                let ctx = QueryContext {
                    domain: target.clone(),
                    query_type: QueryType::CNAME,
                    client_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    received_at: Instant::now(),
                };
                if matches!(self.filter.decide(&ctx), FilterDecision::Block { .. }) {
                    return Some(target);
                }
            }
        }
        None
    }

    fn resolve_client_name(&self, client_addr: SocketAddr) -> Option<String> {
        self.client_names
            .as_ref()
            .map(|resolver| resolver.resolve_sync(client_addr.ip()))
    }

    /// Log a DNS query to TiKV asynchronously (fire-and-forget).
    fn log_query(
        &self,
        domain: &str,
        query_type: &QueryType,
        client_addr: &SocketAddr,
        action: &str,
        upstream: Option<&str>,
        client_name: Option<&str>,
    ) {
        if let Some(ref store) = self.store {
            let entry = QueryLogEntry {
                timestamp: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                domain: domain.to_string(),
                query_type: format!("{:?}", query_type),
                client_addr: client_addr.to_string(),
                action: action.to_string(),
                upstream: upstream.map(|s| s.to_string()),
                client_name: client_name.map(|s| s.to_string()),
            };
            let store = Arc::clone(store);
            tokio::spawn(async move {
                if let Err(e) = store.log_query(&entry).await {
                    debug!(error = %e, "failed to log query to TiKV");
                }
            });
        }
    }
}

fn map_query_type(rt: hickory_proto::rr::RecordType) -> QueryType {
    match rt {
        hickory_proto::rr::RecordType::A => QueryType::A,
        hickory_proto::rr::RecordType::AAAA => QueryType::AAAA,
        hickory_proto::rr::RecordType::CNAME => QueryType::CNAME,
        hickory_proto::rr::RecordType::MX => QueryType::MX,
        hickory_proto::rr::RecordType::TXT => QueryType::TXT,
        hickory_proto::rr::RecordType::NS => QueryType::NS,
        hickory_proto::rr::RecordType::SOA => QueryType::SOA,
        hickory_proto::rr::RecordType::PTR => QueryType::PTR,
        hickory_proto::rr::RecordType::SRV => QueryType::SRV,
        other => QueryType::Other(u16::from(other)),
    }
}

/// Update the transaction ID of a cached DNS response to match the new request.
fn update_response_id(response: &[u8], new_id: u16) -> Vec<u8> {
    if response.len() < 2 {
        return response.to_vec();
    }
    let mut resp = response.to_vec();
    let id_bytes = new_id.to_be_bytes();
    resp[0] = id_bytes[0];
    resp[1] = id_bytes[1];
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahash::AHashSet;
    use guardian_filter::{BlocklistStore, DomainSet, FilterEngine, RegexSet};
    use hickory_proto::op::{Header, Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::serialize::binary::BinEncodable;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    fn build_query(domain: &str, qtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_message_type(MessageType::Query);
        msg.set_op_code(OpCode::Query);
        msg.set_recursion_desired(true);
        let name = Name::from_ascii(domain).unwrap();
        let query = Query::query(name, qtype);
        msg.add_query(query);
        msg.to_bytes().unwrap()
    }

    fn build_upstream_response(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
        let mut msg = Message::new();
        let mut header = Header::new();
        header.set_id(id);
        header.set_message_type(MessageType::Response);
        header.set_response_code(ResponseCode::NoError);
        msg.set_header(header);
        let name = Name::from_ascii(domain).unwrap();
        let query = Query::query(name.clone(), qtype);
        msg.add_query(query);
        if qtype == RecordType::A {
            let record = Record::from_rdata(name, 300, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))));
            msg.add_answer(record);
        }
        msg.to_bytes().unwrap()
    }

    struct TestEnv {
        handler: QueryHandler,
        blocklist: Arc<BlocklistStore>,
        allowlist: Arc<DomainSet>,
        denylist: Arc<DomainSet>,
        cache: Arc<ResponseCache>,
        _deny_regex: Arc<RegexSet>,
    }

    /// Start a mock UDP "upstream" server that returns a canned response.
    async fn start_mock_upstream(response_bytes: Vec<u8>) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((len, peer)) => {
                        // Copy transaction ID from query to response
                        let mut resp = response_bytes.clone();
                        if len >= 2 && resp.len() >= 2 {
                            resp[0] = buf[0];
                            resp[1] = buf[1];
                        }
                        let _ = socket.send_to(&resp, peer).await;
                    }
                    Err(_) => break,
                }
            }
        });
        addr
    }

    async fn setup_with_upstream(upstream_addr: SocketAddr) -> TestEnv {
        let blocklist = Arc::new(BlocklistStore::new());
        let allowlist = Arc::new(DomainSet::new());
        let denylist = Arc::new(DomainSet::new());
        let allow_regex = Arc::new(RegexSet::new());
        let deny_regex = Arc::new(RegexSet::new());
        let filter = Arc::new(
            FilterEngine::new(
                Arc::clone(&blocklist),
                Arc::clone(&allowlist),
                Arc::clone(&denylist),
            )
            .with_regex(Arc::clone(&allow_regex), Arc::clone(&deny_regex)),
        );
        let resolver = Arc::new(ArcSwap::from_pointee(
            UpstreamResolver::new(&[upstream_addr.to_string()]).unwrap(),
        ));
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());
        let block_mode = Arc::new(ArcSwap::from_pointee(BlockMode::Null));
        let local_records = Arc::new(LocalRecordStore::new());
        let conditional = Arc::new(ConditionalForwarder::new());

        let handler = QueryHandler::new(
            filter,
            resolver,
            Arc::clone(&cache),
            counters,
            block_mode,
            None,
            local_records,
            conditional,
            false,
        );

        TestEnv {
            handler,
            blocklist,
            allowlist,
            denylist,
            cache,
            _deny_regex: deny_regex,
        }
    }

    fn parse_response(bytes: &[u8]) -> Message {
        Message::from_bytes(bytes).expect("failed to parse response")
    }

    fn client_addr() -> SocketAddr {
        "127.0.0.1:12345".parse().unwrap()
    }

    #[tokio::test]
    async fn test_blocked_domain_null_mode() {
        let resp_bytes = build_upstream_response("ads.example.com", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;
        let env = setup_with_upstream(upstream).await;

        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        env.blocklist.swap(set);

        let query = build_query("ads.example.com", RecordType::A);
        let response = env.handler.handle_query(&query, client_addr()).await;
        let msg = parse_response(&response);

        assert_eq!(msg.response_code(), ResponseCode::NoError);
        // Null mode: should have 0.0.0.0 answer
        assert!(!msg.answers().is_empty());
        let answer = &msg.answers()[0];
        assert_eq!(answer.data().to_string(), "0.0.0.0");
    }

    #[tokio::test]
    async fn test_blocked_domain_nxdomain_mode() {
        let resp_bytes = build_upstream_response("ads.example.com", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;

        let blocklist = Arc::new(BlocklistStore::new());
        let allowlist = Arc::new(DomainSet::new());
        let denylist = Arc::new(DomainSet::new());
        let filter = Arc::new(FilterEngine::new(
            Arc::clone(&blocklist),
            Arc::clone(&allowlist),
            Arc::clone(&denylist),
        ));
        let resolver = Arc::new(ArcSwap::from_pointee(
            UpstreamResolver::new(&[upstream.to_string()]).unwrap(),
        ));
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());
        let block_mode = Arc::new(ArcSwap::from_pointee(BlockMode::Nxdomain));
        let local_records = Arc::new(LocalRecordStore::new());
        let conditional = Arc::new(ConditionalForwarder::new());

        let handler = QueryHandler::new(
            filter, resolver, cache, counters, block_mode, None,
            local_records, conditional, false,
        );

        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        blocklist.swap(set);

        let query = build_query("ads.example.com", RecordType::A);
        let response = handler.handle_query(&query, client_addr()).await;
        let msg = parse_response(&response);

        assert_eq!(msg.response_code(), ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn test_allowed_domain_forwarded() {
        let resp_bytes = build_upstream_response("example.com", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;
        let env = setup_with_upstream(upstream).await;

        let query = build_query("example.com", RecordType::A);
        let response = env.handler.handle_query(&query, client_addr()).await;
        let msg = parse_response(&response);

        assert_eq!(msg.response_code(), ResponseCode::NoError);
        assert!(!msg.answers().is_empty());
        assert_eq!(msg.answers()[0].data().to_string(), "1.2.3.4");
    }

    #[tokio::test]
    async fn test_allowlist_overrides_blocklist() {
        let resp_bytes = build_upstream_response("ads.example.com", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;
        let env = setup_with_upstream(upstream).await;

        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        env.blocklist.swap(set);
        env.allowlist.add("ads.example.com".to_string());

        let query = build_query("ads.example.com", RecordType::A);
        let response = env.handler.handle_query(&query, client_addr()).await;
        let msg = parse_response(&response);

        // Should be forwarded, not blocked
        assert_eq!(msg.response_code(), ResponseCode::NoError);
        assert!(!msg.answers().is_empty());
        assert_eq!(msg.answers()[0].data().to_string(), "1.2.3.4");
    }

    #[tokio::test]
    async fn test_cache_hit() {
        let resp_bytes = build_upstream_response("cached.com", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;
        let env = setup_with_upstream(upstream).await;

        // First query: should go to upstream
        let query = build_query("cached.com", RecordType::A);
        let response1 = env.handler.handle_query(&query, client_addr()).await;
        let msg1 = parse_response(&response1);
        assert_eq!(msg1.response_code(), ResponseCode::NoError);

        // Second query: should come from cache
        let query2 = build_query("cached.com", RecordType::A);
        let response2 = env.handler.handle_query(&query2, client_addr()).await;
        let msg2 = parse_response(&response2);
        assert_eq!(msg2.response_code(), ResponseCode::NoError);
        assert!(!msg2.answers().is_empty());

        // Verify cache has an entry
        assert!(env.cache.len() >= 1);
    }

    #[tokio::test]
    async fn test_local_dns_priority() {
        let resp_bytes = build_upstream_response("myserver.home", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;

        let blocklist = Arc::new(BlocklistStore::new());
        let allowlist = Arc::new(DomainSet::new());
        let denylist = Arc::new(DomainSet::new());
        let filter = Arc::new(FilterEngine::new(
            Arc::clone(&blocklist),
            Arc::clone(&allowlist),
            Arc::clone(&denylist),
        ));
        let resolver = Arc::new(ArcSwap::from_pointee(
            UpstreamResolver::new(&[upstream.to_string()]).unwrap(),
        ));
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());
        let block_mode = Arc::new(ArcSwap::from_pointee(BlockMode::Null));
        let local_records = Arc::new(LocalRecordStore::new());
        let conditional = Arc::new(ConditionalForwarder::new());

        // Add a local DNS record
        local_records.add(&crate::local_dns::DnsRecordEntry {
            domain: "myserver.home".to_string(),
            record_type: "A".to_string(),
            value: "192.168.1.100".to_string(),
            ttl: 300,
        });

        let handler = QueryHandler::new(
            filter, resolver, cache, counters, block_mode, None,
            local_records, conditional, false,
        );

        let query = build_query("myserver.home.", RecordType::A);
        let response = handler.handle_query(&query, client_addr()).await;
        let msg = parse_response(&response);

        assert_eq!(msg.response_code(), ResponseCode::NoError);
        assert!(!msg.answers().is_empty());
        // Local record should return 192.168.1.100, not 1.2.3.4 from upstream
        assert_eq!(msg.answers()[0].data().to_string(), "192.168.1.100");
    }

    #[tokio::test]
    async fn test_denylist_blocks() {
        let resp_bytes = build_upstream_response("evil.com", RecordType::A, 0);
        let upstream = start_mock_upstream(resp_bytes).await;
        let env = setup_with_upstream(upstream).await;

        env.denylist.add("evil.com".to_string());

        let query = build_query("evil.com", RecordType::A);
        let response = env.handler.handle_query(&query, client_addr()).await;
        let msg = parse_response(&response);

        // Denylist should block with null response (0.0.0.0)
        assert_eq!(msg.response_code(), ResponseCode::NoError);
        assert!(!msg.answers().is_empty());
        assert_eq!(msg.answers()[0].data().to_string(), "0.0.0.0");
    }
}
