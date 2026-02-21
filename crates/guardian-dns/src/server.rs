use guardian_api::services::guardian_service::ServiceState;
use guardian_core::GuardianConfig;
use guardian_filter::{BlocklistStore, FilterEngine};
use guardian_gravity::GravityService;
use guardian_metrics::DnsCounters;
use guardian_store::GuardianStore;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::cache::ResponseCache;
use crate::handler::QueryHandler;
use crate::resolver::UpstreamResolver;
use crate::{tcp, udp};

/// The main DNS server that ties everything together.
pub struct DnsServer {
    config: GuardianConfig,
    handler: Arc<QueryHandler>,
    counters: Arc<DnsCounters>,
    blocklist: Arc<BlocklistStore>,
    cache: Arc<ResponseCache>,
    store: Option<Arc<GuardianStore>>,
    started_at: Instant,
}

impl DnsServer {
    pub async fn new(config: GuardianConfig) -> anyhow::Result<Self> {
        let blocklist = Arc::new(BlocklistStore::new());

        // Blocklist loading is handled by GravityService in run()

        let filter = Arc::new(FilterEngine::new(Arc::clone(&blocklist)));
        let resolver = Arc::new(UpstreamResolver::new(&config.upstream.servers)?);
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());

        let handler = Arc::new(QueryHandler::new(
            filter,
            resolver,
            Arc::clone(&cache),
            Arc::clone(&counters),
            config.blocking.mode.clone(),
        ));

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

        Ok(Self {
            config,
            handler,
            counters,
            blocklist,
            cache,
            store,
            started_at: Instant::now(),
        })
    }

    pub fn counters(&self) -> &Arc<DnsCounters> {
        &self.counters
    }

    pub fn blocklist(&self) -> &Arc<BlocklistStore> {
        &self.blocklist
    }

    /// Start the DNS server (UDP + TCP + gravity + gRPC).
    pub async fn run(&self) -> anyhow::Result<()> {
        let udp_handler = Arc::clone(&self.handler);
        let tcp_handler = Arc::clone(&self.handler);
        let udp_addr = self.config.dns.listen_udp;
        let tcp_addr = self.config.dns.listen_tcp;

        let gravity = GravityService::new(
            self.config.blocklist.clone(),
            Arc::clone(&self.blocklist),
        );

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
            counters: Arc::clone(&self.counters),
            store: self.store.clone(),
            cache_len: Arc::new(move || cache_for_len.len()),
            cache_flush: Arc::new(move || cache_for_flush.flush()),
            started_at: self.started_at,
            config: self.config.clone(),
        });

        if self.config.api.enabled {
            let api_addr = self.config.api.listen;
            info!(api = %api_addr, "gRPC API enabled");

            tokio::try_join!(
                udp::run_udp_listener(udp_addr, udp_handler),
                tcp::run_tcp_listener(tcp_addr, tcp_handler),
                async { gravity.run().await },
                async { guardian_api::start_grpc_server(api_addr, state).await },
            )?;
        } else {
            tokio::try_join!(
                udp::run_udp_listener(udp_addr, udp_handler),
                tcp::run_tcp_listener(tcp_addr, tcp_handler),
                async { gravity.run().await },
            )?;
        }

        Ok(())
    }
}
