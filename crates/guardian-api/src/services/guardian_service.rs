use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use guardian_core::config::{BlockMode, BlocklistSource, SourceFormat};
use guardian_filter::{BlocklistStore, DomainSet};
use guardian_metrics::DnsCounters;
use guardian_store::GuardianStore;

// Re-export types from guardian-dns that we receive via ServiceState
// These are passed as trait objects to avoid circular deps.

use crate::proto::guardian_service_server::GuardianService;
use crate::proto::*;

/// Callback type for swapping upstream resolver at runtime.
pub type SetUpstreamFn = Arc<dyn Fn(&[String]) -> Result<(), String> + Send + Sync>;

/// Callback types for local DNS records (avoid circular dep on guardian-dns).
pub type ListLocalRecordsFn = Arc<dyn Fn() -> Vec<LocalRecordInfo> + Send + Sync>;
pub type AddLocalRecordFn = Arc<dyn Fn(&str, &str, &str, u32) -> bool + Send + Sync>;
pub type RemoveLocalRecordFn = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Callback types for conditional forwarding.
pub type ListForwardingRulesFn = Arc<dyn Fn() -> Vec<ForwardingRuleInfo> + Send + Sync>;
pub type AddForwardingRuleFn = Arc<dyn Fn(&str, &[String]) -> Result<(), String> + Send + Sync>;
pub type RemoveForwardingRuleFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Callback types for regex patterns.
pub type ListRegexFn = Arc<dyn Fn() -> Vec<String> + Send + Sync>;
pub type AddRegexFn = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;
pub type RemoveRegexFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Callback types for client name resolution.
pub type ListClientNamesFn = Arc<dyn Fn() -> Vec<(IpAddr, String)> + Send + Sync>;
pub type AddClientNameFn = Arc<dyn Fn(IpAddr, String) + Send + Sync>;
pub type RemoveClientNameFn = Arc<dyn Fn(&IpAddr) -> bool + Send + Sync>;

/// Info struct for local DNS record (decoupled from guardian-dns types).
#[derive(Clone)]
pub struct LocalRecordInfo {
    pub domain: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
}

/// Info struct for forwarding rules.
#[derive(Clone)]
pub struct ForwardingRuleInfo {
    pub domain: String,
    pub servers: Vec<String>,
}

/// Shared state for the gRPC service.
pub struct ServiceState {
    pub blocklist: Arc<BlocklistStore>,
    pub allowlist: Arc<DomainSet>,
    pub denylist: Arc<DomainSet>,
    pub counters: Arc<DnsCounters>,
    pub store: Option<Arc<GuardianStore>>,
    pub cache_len: Arc<dyn Fn() -> usize + Send + Sync>,
    pub cache_flush: Arc<dyn Fn() + Send + Sync>,
    pub started_at: Instant,
    pub config: guardian_core::GuardianConfig,
    pub force_update_tx: mpsc::Sender<()>,
    pub block_mode: Arc<ArcSwap<BlockMode>>,
    pub set_upstream: SetUpstreamFn,
    pub list_local_records: ListLocalRecordsFn,
    pub add_local_record: AddLocalRecordFn,
    pub remove_local_record: RemoveLocalRecordFn,
    pub list_forwarding_rules: ListForwardingRulesFn,
    pub add_forwarding_rule: AddForwardingRuleFn,
    pub remove_forwarding_rule: RemoveForwardingRuleFn,
    pub list_deny_regex: ListRegexFn,
    pub add_deny_regex: AddRegexFn,
    pub remove_deny_regex: RemoveRegexFn,
    pub list_allow_regex: ListRegexFn,
    pub add_allow_regex: AddRegexFn,
    pub remove_allow_regex: RemoveRegexFn,
    pub list_client_names: ListClientNamesFn,
    pub add_client_name: AddClientNameFn,
    pub remove_client_name: RemoveClientNameFn,
}

pub struct GuardianServiceImpl {
    state: Arc<ServiceState>,
}

impl GuardianServiceImpl {
    pub fn new(state: Arc<ServiceState>) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl GuardianService for GuardianServiceImpl {
    async fn get_status(&self, _req: Request<Empty>) -> Result<Response<StatusResponse>, Status> {
        let uptime = self.state.started_at.elapsed().as_secs();
        let current_mode = self.state.block_mode.load();
        let resp = StatusResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: uptime,
            blocklist_size: self.state.blocklist.len() as u64,
            cache_size: (self.state.cache_len)() as u64,
            block_mode: format!("{:?}", *current_mode).to_lowercase(),
            upstream_servers: self.state.config.upstream.servers.clone(),
        };
        Ok(Response::new(resp))
    }

    async fn get_metrics(&self, _req: Request<Empty>) -> Result<Response<MetricsResponse>, Status> {
        let snap = self.state.counters.snapshot();
        let resp = MetricsResponse {
            total_queries: snap.total_queries,
            blocked_queries: snap.blocked_queries,
            cached_queries: snap.cached_queries,
            forwarded_queries: snap.forwarded_queries,
            blocked_percentage: snap.blocked_percentage(),
            avg_latency_ms: snap.avg_latency_ms(),
        };
        Ok(Response::new(resp))
    }

    async fn list_sources(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<SourceListResponse>, Status> {
        let store = self.require_store()?;
        let sources = store
            .list_sources()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let protos: Vec<BlocklistSourceProto> = sources
            .into_iter()
            .map(|s| BlocklistSourceProto {
                name: s.name,
                url: s.url,
                format: format!("{:?}", s.format).to_lowercase(),
            })
            .collect();
        Ok(Response::new(SourceListResponse { sources: protos }))
    }

    async fn add_source(
        &self,
        req: Request<AddSourceRequest>,
    ) -> Result<Response<SourceResponse>, Status> {
        let store = self.require_store()?;
        let r = req.into_inner();
        let format = parse_source_format(&r.format);
        let source = BlocklistSource {
            name: r.name,
            url: r.url,
            format,
        };
        store
            .save_source(&source)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        info!(name = %source.name, "added blocklist source via gRPC");
        let proto = BlocklistSourceProto {
            name: source.name,
            url: source.url,
            format: r.format,
        };
        Ok(Response::new(SourceResponse {
            source: Some(proto),
        }))
    }

    async fn remove_source(
        &self,
        req: Request<RemoveSourceRequest>,
    ) -> Result<Response<Empty>, Status> {
        let store = self.require_store()?;
        let name = req.into_inner().name;
        store
            .remove_source(&name)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        info!(name = %name, "removed blocklist source via gRPC");
        Ok(Response::new(Empty {}))
    }

    async fn force_update(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<UpdateResponse>, Status> {
        self.state
            .force_update_tx
            .send(())
            .await
            .map_err(|_| Status::internal("gravity service not running"))?;
        info!("force update signaled via gRPC");
        let resp = UpdateResponse {
            total_domains: self.state.blocklist.len() as u64,
            sources_fetched: self.state.config.blocklist.sources.len() as u32,
        };
        Ok(Response::new(resp))
    }

    async fn get_config(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<ConfigResponse>, Status> {
        let current_mode = self.state.block_mode.load();
        let resp = ConfigResponse {
            block_mode: format!("{:?}", *current_mode).to_lowercase(),
            upstream_servers: self.state.config.upstream.servers.clone(),
            listen_udp: self.state.config.dns.listen_udp.to_string(),
            listen_tcp: self.state.config.dns.listen_tcp.to_string(),
            refresh_interval_secs: self.state.config.blocklist.refresh_interval_secs,
        };
        Ok(Response::new(resp))
    }

    async fn set_block_mode(
        &self,
        req: Request<SetBlockModeRequest>,
    ) -> Result<Response<Empty>, Status> {
        let mode_str = req.into_inner().mode;
        let new_mode = match mode_str.to_lowercase().as_str() {
            "null" => BlockMode::Null,
            "nxdomain" => BlockMode::Nxdomain,
            _ => return Err(Status::invalid_argument(format!("unknown block mode: {mode_str}"))),
        };
        self.state.block_mode.store(Arc::new(new_mode));
        info!(mode = %mode_str, "block mode changed at runtime");
        Ok(Response::new(Empty {}))
    }

    async fn set_upstream(
        &self,
        req: Request<SetUpstreamRequest>,
    ) -> Result<Response<Empty>, Status> {
        let servers = req.into_inner().servers;
        if servers.is_empty() {
            return Err(Status::invalid_argument("at least one upstream server required"));
        }
        (self.state.set_upstream)(&servers)
            .map_err(|e| Status::invalid_argument(format!("invalid upstream servers: {e}")))?;
        info!(servers = ?servers, "upstream servers changed at runtime");
        Ok(Response::new(Empty {}))
    }

    async fn list_allowlist(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<DomainListResponse>, Status> {
        let domains = self.state.allowlist.list();
        Ok(Response::new(DomainListResponse { domains }))
    }

    async fn add_to_allowlist(
        &self,
        req: Request<DomainRequest>,
    ) -> Result<Response<Empty>, Status> {
        let domain = req.into_inner().domain;

        // Update in-memory set (takes effect immediately)
        self.state.allowlist.add(domain.clone());

        // Persist to TiKV if available
        if let Some(ref store) = self.state.store {
            if let Err(e) = store.add_to_allowlist(&domain).await {
                warn!(error = %e, "failed to persist allowlist to TiKV");
            }
        }

        info!(domain = %domain, "added to allowlist");
        Ok(Response::new(Empty {}))
    }

    async fn remove_from_allowlist(
        &self,
        req: Request<DomainRequest>,
    ) -> Result<Response<Empty>, Status> {
        let domain = req.into_inner().domain;
        self.state.allowlist.remove(&domain);

        if let Some(ref store) = self.state.store {
            if let Err(e) = store.remove_from_allowlist(&domain).await {
                warn!(error = %e, "failed to persist allowlist removal to TiKV");
            }
        }

        info!(domain = %domain, "removed from allowlist");
        Ok(Response::new(Empty {}))
    }

    async fn list_denylist(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<DomainListResponse>, Status> {
        let domains = self.state.denylist.list();
        Ok(Response::new(DomainListResponse { domains }))
    }

    async fn add_to_denylist(
        &self,
        req: Request<DomainRequest>,
    ) -> Result<Response<Empty>, Status> {
        let domain = req.into_inner().domain;

        // Update in-memory set (takes effect immediately)
        self.state.denylist.add(domain.clone());

        // Persist to TiKV if available
        if let Some(ref store) = self.state.store {
            if let Err(e) = store.add_to_denylist(&domain).await {
                warn!(error = %e, "failed to persist denylist to TiKV");
            }
        }

        info!(domain = %domain, "added to denylist");
        Ok(Response::new(Empty {}))
    }

    async fn remove_from_denylist(
        &self,
        req: Request<DomainRequest>,
    ) -> Result<Response<Empty>, Status> {
        let domain = req.into_inner().domain;
        self.state.denylist.remove(&domain);

        if let Some(ref store) = self.state.store {
            if let Err(e) = store.remove_from_denylist(&domain).await {
                warn!(error = %e, "failed to persist denylist removal to TiKV");
            }
        }

        info!(domain = %domain, "removed from denylist");
        Ok(Response::new(Empty {}))
    }

    async fn get_query_log(
        &self,
        req: Request<QueryLogRequest>,
    ) -> Result<Response<QueryLogResponse>, Status> {
        let store = self.require_store()?;
        let limit = req.into_inner().limit as usize;
        let limit = if limit == 0 { 100 } else { limit };
        let entries = store
            .list_query_log(limit)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let proto_entries: Vec<crate::proto::QueryLogEntry> = entries
            .into_iter()
            .map(|e| crate::proto::QueryLogEntry {
                timestamp: e.timestamp,
                domain: e.domain,
                query_type: e.query_type,
                client_addr: e.client_addr,
                action: e.action,
                client_name: e.client_name.unwrap_or_default(),
            })
            .collect();
        Ok(Response::new(QueryLogResponse {
            entries: proto_entries,
        }))
    }

    async fn flush_cache(&self, _req: Request<Empty>) -> Result<Response<Empty>, Status> {
        (self.state.cache_flush)();
        info!("cache flushed via gRPC");
        Ok(Response::new(Empty {}))
    }

    async fn get_cache_stats(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<CacheStatsResponse>, Status> {
        let entries = (self.state.cache_len)() as u64;
        Ok(Response::new(CacheStatsResponse { entries }))
    }

    // --- Local DNS Records ---

    async fn list_local_records(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<LocalRecordListResponse>, Status> {
        let records: Vec<LocalRecordProto> = (self.state.list_local_records)()
            .into_iter()
            .map(|r| LocalRecordProto {
                domain: r.domain,
                record_type: r.record_type,
                value: r.value,
                ttl: r.ttl,
            })
            .collect();
        Ok(Response::new(LocalRecordListResponse { records }))
    }

    async fn add_local_record(
        &self,
        req: Request<AddLocalRecordRequest>,
    ) -> Result<Response<Empty>, Status> {
        let r = req.into_inner();
        if !(self.state.add_local_record)(&r.domain, &r.record_type, &r.value, r.ttl) {
            return Err(Status::invalid_argument(format!(
                "invalid record: {} {} {}",
                r.domain, r.record_type, r.value
            )));
        }

        // Persist to TiKV
        if let Some(ref store) = self.state.store {
            let rec = guardian_store::local_repo::PersistedLocalRecord {
                domain: r.domain.clone(),
                record_type: r.record_type.clone(),
                value: r.value.clone(),
                ttl: r.ttl,
            };
            if let Err(e) = store.save_local_record(&rec).await {
                warn!(error = %e, "failed to persist local record to TiKV");
            }
        }

        info!(domain = %r.domain, rtype = %r.record_type, value = %r.value, "added local DNS record");
        Ok(Response::new(Empty {}))
    }

    async fn remove_local_record(
        &self,
        req: Request<RemoveLocalRecordRequest>,
    ) -> Result<Response<Empty>, Status> {
        let r = req.into_inner();
        if !(self.state.remove_local_record)(&r.domain, &r.record_type) {
            return Err(Status::not_found(format!(
                "no record found: {} {}",
                r.domain, r.record_type
            )));
        }

        // Persist removal to TiKV
        if let Some(ref store) = self.state.store {
            if let Err(e) = store.remove_local_record(&r.domain, &r.record_type).await {
                warn!(error = %e, "failed to persist local record removal to TiKV");
            }
        }

        info!(domain = %r.domain, rtype = %r.record_type, "removed local DNS record");
        Ok(Response::new(Empty {}))
    }

    // --- Conditional Forwarding ---

    async fn list_forwarding_rules(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<ForwardingRuleListResponse>, Status> {
        let rules: Vec<ForwardingRuleProto> = (self.state.list_forwarding_rules)()
            .into_iter()
            .map(|r| ForwardingRuleProto {
                domain: r.domain,
                servers: r.servers,
            })
            .collect();
        Ok(Response::new(ForwardingRuleListResponse { rules }))
    }

    async fn add_forwarding_rule(
        &self,
        req: Request<AddForwardingRuleRequest>,
    ) -> Result<Response<Empty>, Status> {
        let r = req.into_inner();
        if r.servers.is_empty() {
            return Err(Status::invalid_argument("at least one server required"));
        }
        (self.state.add_forwarding_rule)(&r.domain, &r.servers)
            .map_err(|e| Status::invalid_argument(e))?;

        // Persist to TiKV
        if let Some(ref store) = self.state.store {
            let rule = guardian_store::local_repo::PersistedForwardRule {
                domain: r.domain.clone(),
                servers: r.servers.clone(),
            };
            if let Err(e) = store.save_forwarding_rule(&rule).await {
                warn!(error = %e, "failed to persist forwarding rule to TiKV");
            }
        }

        info!(domain = %r.domain, servers = ?r.servers, "added conditional forwarding rule");
        Ok(Response::new(Empty {}))
    }

    async fn remove_forwarding_rule(
        &self,
        req: Request<RemoveForwardingRuleRequest>,
    ) -> Result<Response<Empty>, Status> {
        let r = req.into_inner();
        if !(self.state.remove_forwarding_rule)(&r.domain) {
            return Err(Status::not_found(format!("no rule found for: {}", r.domain)));
        }

        // Persist removal to TiKV
        if let Some(ref store) = self.state.store {
            if let Err(e) = store.remove_forwarding_rule(&r.domain).await {
                warn!(error = %e, "failed to persist forwarding rule removal to TiKV");
            }
        }

        info!(domain = %r.domain, "removed conditional forwarding rule");
        Ok(Response::new(Empty {}))
    }

    // --- Deny regex ---

    async fn list_deny_regex(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<PatternListResponse>, Status> {
        let patterns = (self.state.list_deny_regex)();
        Ok(Response::new(PatternListResponse { patterns }))
    }

    async fn add_deny_regex(
        &self,
        req: Request<PatternRequest>,
    ) -> Result<Response<Empty>, Status> {
        let pattern = req.into_inner().pattern;
        (self.state.add_deny_regex)(&pattern)
            .map_err(|e| Status::invalid_argument(e))?;

        if let Some(ref store) = self.state.store {
            if let Err(e) = store.add_deny_regex(&pattern).await {
                warn!(error = %e, "failed to persist deny regex to TiKV");
            }
        }

        info!(pattern = %pattern, "added deny regex");
        Ok(Response::new(Empty {}))
    }

    async fn remove_deny_regex(
        &self,
        req: Request<PatternRequest>,
    ) -> Result<Response<Empty>, Status> {
        let pattern = req.into_inner().pattern;
        if !(self.state.remove_deny_regex)(&pattern) {
            return Err(Status::not_found(format!("pattern not found: {}", pattern)));
        }

        if let Some(ref store) = self.state.store {
            if let Err(e) = store.remove_deny_regex(&pattern).await {
                warn!(error = %e, "failed to persist deny regex removal to TiKV");
            }
        }

        info!(pattern = %pattern, "removed deny regex");
        Ok(Response::new(Empty {}))
    }

    // --- Allow regex ---

    async fn list_allow_regex(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<PatternListResponse>, Status> {
        let patterns = (self.state.list_allow_regex)();
        Ok(Response::new(PatternListResponse { patterns }))
    }

    async fn add_allow_regex(
        &self,
        req: Request<PatternRequest>,
    ) -> Result<Response<Empty>, Status> {
        let pattern = req.into_inner().pattern;
        (self.state.add_allow_regex)(&pattern)
            .map_err(|e| Status::invalid_argument(e))?;

        if let Some(ref store) = self.state.store {
            if let Err(e) = store.add_allow_regex(&pattern).await {
                warn!(error = %e, "failed to persist allow regex to TiKV");
            }
        }

        info!(pattern = %pattern, "added allow regex");
        Ok(Response::new(Empty {}))
    }

    async fn remove_allow_regex(
        &self,
        req: Request<PatternRequest>,
    ) -> Result<Response<Empty>, Status> {
        let pattern = req.into_inner().pattern;
        if !(self.state.remove_allow_regex)(&pattern) {
            return Err(Status::not_found(format!("pattern not found: {}", pattern)));
        }

        if let Some(ref store) = self.state.store {
            if let Err(e) = store.remove_allow_regex(&pattern).await {
                warn!(error = %e, "failed to persist allow regex removal to TiKV");
            }
        }

        info!(pattern = %pattern, "removed allow regex");
        Ok(Response::new(Empty {}))
    }

    // --- Analytics ---

    async fn get_analytics(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<AnalyticsResponse>, Status> {
        let store = self.require_store()?;
        let analytics = store
            .get_analytics(10000)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let resp = AnalyticsResponse {
            top_blocked_domains: analytics
                .top_blocked_domains
                .into_iter()
                .map(|d| crate::proto::DomainCount { domain: d.domain, count: d.count })
                .collect(),
            top_clients: analytics
                .top_clients
                .into_iter()
                .map(|c| crate::proto::ClientCount { client: c.client, count: c.count, name: String::new() })
                .collect(),
            queries_over_time: analytics
                .queries_over_time
                .into_iter()
                .map(|t| crate::proto::TimeBucket {
                    timestamp: t.timestamp,
                    total: t.total,
                    blocked: t.blocked,
                })
                .collect(),
            total_queries: analytics.total_queries,
            total_blocked: analytics.total_blocked,
        };
        Ok(Response::new(resp))
    }

    // --- Client Names ---

    async fn list_client_names(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<ClientNameListResponse>, Status> {
        let entries: Vec<ClientNameEntry> = (self.state.list_client_names)()
            .into_iter()
            .map(|(ip, name)| ClientNameEntry {
                ip: ip.to_string(),
                name,
            })
            .collect();
        Ok(Response::new(ClientNameListResponse { entries }))
    }

    async fn add_client_name(
        &self,
        req: Request<ClientNameRequest>,
    ) -> Result<Response<Empty>, Status> {
        let r = req.into_inner();
        let ip: IpAddr = r.ip.parse()
            .map_err(|_| Status::invalid_argument(format!("invalid IP: {}", r.ip)))?;
        (self.state.add_client_name)(ip, r.name.clone());
        info!(ip = %r.ip, name = %r.name, "added client name mapping");
        Ok(Response::new(Empty {}))
    }

    async fn remove_client_name(
        &self,
        req: Request<RemoveClientNameRequest>,
    ) -> Result<Response<Empty>, Status> {
        let r = req.into_inner();
        let ip: IpAddr = r.ip.parse()
            .map_err(|_| Status::invalid_argument(format!("invalid IP: {}", r.ip)))?;
        if !(self.state.remove_client_name)(&ip) {
            return Err(Status::not_found(format!("no name mapping for: {}", r.ip)));
        }
        info!(ip = %r.ip, "removed client name mapping");
        Ok(Response::new(Empty {}))
    }
}

impl GuardianServiceImpl {
    fn require_store(&self) -> Result<&Arc<GuardianStore>, Status> {
        self.state
            .store
            .as_ref()
            .ok_or_else(|| Status::unavailable("TiKV store is not configured"))
    }
}

fn parse_source_format(s: &str) -> SourceFormat {
    match s.to_lowercase().as_str() {
        "hosts" => SourceFormat::Hosts,
        "domains" => SourceFormat::Domains,
        "abp" => SourceFormat::Abp,
        _ => SourceFormat::Auto,
    }
}
