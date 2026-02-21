use arc_swap::ArcSwap;
use guardian_api::services::guardian_service::ServiceState;
use guardian_core::config::BlockMode;
use guardian_core::GuardianConfig;
use guardian_filter::{BlocklistStore, DomainSet, FilterEngine};
use guardian_gravity::GravityService;
use guardian_metrics::{DnsCounters, MetricsState};
use guardian_store::GuardianStore;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::cache::ResponseCache;
use crate::handler::QueryHandler;
use crate::rate_limit::RateLimiter;
use crate::resolver::UpstreamResolver;
use crate::{tcp, udp};

/// The main DNS server that ties everything together.
pub struct DnsServer {
    config: GuardianConfig,
    handler: Arc<QueryHandler>,
    counters: Arc<DnsCounters>,
    blocklist: Arc<BlocklistStore>,
    allowlist: Arc<DomainSet>,
    denylist: Arc<DomainSet>,
    cache: Arc<ResponseCache>,
    store: Option<Arc<GuardianStore>>,
    block_mode: Arc<ArcSwap<BlockMode>>,
    resolver: Arc<ArcSwap<UpstreamResolver>>,
    rate_limiter: Option<Arc<RateLimiter>>,
    started_at: Instant,
}

impl DnsServer {
    pub async fn new(config: GuardianConfig) -> anyhow::Result<Self> {
        let blocklist = Arc::new(BlocklistStore::new());
        let allowlist = Arc::new(DomainSet::new());
        let denylist = Arc::new(DomainSet::new());

        let filter = Arc::new(FilterEngine::new(
            Arc::clone(&blocklist),
            Arc::clone(&allowlist),
            Arc::clone(&denylist),
        ));
        let resolver = Arc::new(ArcSwap::from_pointee(UpstreamResolver::new(
            &config.upstream.servers,
        )?));
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());
        let block_mode = Arc::new(ArcSwap::from_pointee(config.blocking.mode.clone()));

        // Optionally connect to TiKV
        let store = if config.store.enabled {
            match GuardianStore::connect(config.store.pd_endpoints.clone()).await {
                Ok(s) => {
                    info!("connected to TiKV store");
                    Some(Arc::new(s))
                }
                Err(e) => {
                    warn!(error = %e, "failed to connect to TiKV, running without persistence");
                    None
                }
            }
        } else {
            None
        };

        let mut handler = QueryHandler::new(
            filter,
            Arc::clone(&resolver),
            Arc::clone(&cache),
            Arc::clone(&counters),
            Arc::clone(&block_mode),
            store.clone(),
        );

        // Set up rate limiter if enabled
        let rate_limiter = if config.rate_limit.enabled {
            let limiter = Arc::new(RateLimiter::new(
                config.rate_limit.queries_per_second,
                config.rate_limit.burst,
            ));
            handler = handler.with_rate_limiter(Arc::clone(&limiter));
            info!(
                qps = config.rate_limit.queries_per_second,
                burst = config.rate_limit.burst,
                "rate limiting enabled"
            );
            Some(limiter)
        } else {
            None
        };

        let handler = Arc::new(handler);

        Ok(Self {
            config,
            handler,
            counters,
            blocklist,
            allowlist,
            denylist,
            cache,
            store,
            block_mode,
            resolver,
            rate_limiter,
            started_at: Instant::now(),
        })
    }

    pub fn counters(&self) -> &Arc<DnsCounters> {
        &self.counters
    }

    pub fn blocklist(&self) -> &Arc<BlocklistStore> {
        &self.blocklist
    }

    /// Start the DNS server (UDP + TCP + gravity + gRPC + metrics + cache eviction).
    /// Runs until Ctrl+C is received, then shuts down gracefully.
    pub async fn run(&self) -> anyhow::Result<()> {
        let udp_handler = Arc::clone(&self.handler);
        let tcp_handler = Arc::clone(&self.handler);
        let udp_addr = self.config.dns.listen_udp;
        let tcp_addr = self.config.dns.listen_tcp;

        // Force update channel for gravity
        let (force_tx, force_rx) = mpsc::channel::<()>(1);

        let gravity = GravityService::new(
            self.config.blocklist.clone(),
            Arc::clone(&self.blocklist),
            force_rx,
        );

        // Load allowlist/denylist from store if available
        if let Some(ref store) = self.store {
            if let Ok(domains) = store.list_allowlist().await {
                if !domains.is_empty() {
                    let mut set = ahash::AHashSet::new();
                    for d in &domains {
                        set.insert(d.clone());
                    }
                    self.allowlist.swap(set);
                    info!(count = domains.len(), "loaded allowlist from TiKV");
                }
            }
            if let Ok(domains) = store.list_denylist().await {
                if !domains.is_empty() {
                    let mut set = ahash::AHashSet::new();
                    for d in &domains {
                        set.insert(d.clone());
                    }
                    self.denylist.swap(set);
                    info!(count = domains.len(), "loaded denylist from TiKV");
                }
            }
        }

        info!(
            udp = %udp_addr,
            tcp = %tcp_addr,
            "starting Guardian DNS server"
        );

        // Build gRPC service state
        let cache_for_len = Arc::clone(&self.cache);
        let cache_for_flush = Arc::clone(&self.cache);
        let state = Arc::new(ServiceState {
            blocklist: Arc::clone(&self.blocklist),
            allowlist: Arc::clone(&self.allowlist),
            denylist: Arc::clone(&self.denylist),
            counters: Arc::clone(&self.counters),
            store: self.store.clone(),
            cache_len: Arc::new(move || cache_for_len.len()),
            cache_flush: Arc::new(move || cache_for_flush.flush()),
            started_at: self.started_at,
            config: self.config.clone(),
            force_update_tx: force_tx,
            block_mode: Arc::clone(&self.block_mode),
            set_upstream: {
                let resolver = Arc::clone(&self.resolver);
                Arc::new(move |servers: &[String]| {
                    let new_resolver = UpstreamResolver::new(servers).map_err(|e| e.to_string())?;
                    resolver.store(Arc::new(new_resolver));
                    Ok(())
                })
            },
        });

        // Cache eviction + rate limiter cleanup background task
        let cache_for_evict = Arc::clone(&self.cache);
        let rate_limiter_for_cleanup = self.rate_limiter.clone();
        let eviction_task = async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let before = cache_for_evict.len();
                cache_for_evict.evict_expired();
                let after = cache_for_evict.len();
                if before != after {
                    debug!(evicted = before - after, remaining = after, "cache eviction");
                }
                if let Some(ref limiter) = rate_limiter_for_cleanup {
                    limiter.cleanup();
                }
            }
        };

        // Web dashboard (spawned as background task)
        if self.config.web.enabled {
            let web_addr = self.config.web.listen;
            let web_cache = Arc::clone(&self.cache);
            let web_state = Arc::new(guardian_web::state::WebState {
                counters: Arc::clone(&self.counters),
                blocklist: Arc::clone(&self.blocklist),
                allowlist: Arc::clone(&self.allowlist),
                denylist: Arc::clone(&self.denylist),
                store: self.store.clone(),
                cache_len: Arc::new(move || web_cache.len()),
                block_mode: Arc::clone(&self.block_mode),
                started_at: self.started_at,
                version: env!("CARGO_PKG_VERSION").to_string(),
                upstream_servers: self.config.upstream.servers.clone(),
            });
            tokio::spawn(async move {
                if let Err(e) = guardian_web::start_web_server(web_addr, web_state).await {
                    warn!(error = %e, "web dashboard failed");
                }
            });
            info!(web = %web_addr, "web dashboard enabled");
        }

        // Prometheus metrics server (spawned as background task)
        if self.config.metrics.enabled {
            let metrics_addr = self.config.metrics.listen;
            let blocklist_for_metrics = Arc::clone(&self.blocklist);
            let cache_for_metrics = Arc::clone(&self.cache);
            let metrics_state = Arc::new(MetricsState {
                counters: Arc::clone(&self.counters),
                blocklist_len: Arc::new(move || blocklist_for_metrics.len()),
                cache_len: Arc::new(move || cache_for_metrics.len()),
                started_at: self.started_at,
            });
            tokio::spawn(async move {
                if let Err(e) = guardian_metrics::run_metrics_server(metrics_addr, metrics_state).await {
                    warn!(error = %e, "metrics server failed");
                }
            });
        }

        // All services run concurrently; Ctrl+C triggers graceful shutdown
        let services = async {
            if self.config.api.enabled {
                let api_addr = self.config.api.listen;
                info!(api = %api_addr, "gRPC API enabled");

                tokio::try_join!(
                    udp::run_udp_listener(udp_addr, udp_handler),
                    tcp::run_tcp_listener(tcp_addr, tcp_handler),
                    async { gravity.run().await },
                    async { guardian_api::start_grpc_server(api_addr, state).await },
                    async { eviction_task.await; Ok::<(), anyhow::Error>(()) },
                )?;
            } else {
                tokio::try_join!(
                    udp::run_udp_listener(udp_addr, udp_handler),
                    tcp::run_tcp_listener(tcp_addr, tcp_handler),
                    async { gravity.run().await },
                    async { eviction_task.await; Ok::<(), anyhow::Error>(()) },
                )?;
            }
            Ok::<(), anyhow::Error>(())
        };

        tokio::select! {
            result = services => result,
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl+C, shutting down gracefully");
                Ok(())
            }
        }
    }
}
