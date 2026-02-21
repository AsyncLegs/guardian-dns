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

use crate::proto::guardian_service_server::GuardianService;
use crate::proto::*;

/// Callback type for swapping upstream resolver at runtime.
pub type SetUpstreamFn = Arc<dyn Fn(&[String]) -> Result<(), String> + Send + Sync>;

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
