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
