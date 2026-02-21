use guardian_core::GuardianConfig;
use guardian_filter::{BlocklistStore, FilterEngine};
use guardian_metrics::DnsCounters;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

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
}

impl DnsServer {
    pub fn new(config: GuardianConfig) -> anyhow::Result<Self> {
        let blocklist = Arc::new(BlocklistStore::new());

        // Load blocklist from file if configured
        if let Some(ref path) = config.blocklist.file {
            let count = blocklist.load_from_file(path)?;
            info!(path = %path.display(), domains = count, "loaded blocklist from file");
        }

        let filter = Arc::new(FilterEngine::new(Arc::clone(&blocklist)));
        let resolver = Arc::new(UpstreamResolver::new(&config.upstream.servers)?);
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());

        let handler = Arc::new(QueryHandler::new(
            filter,
            resolver,
            cache,
            Arc::clone(&counters),
            config.blocking.mode.clone(),
        ));

        Ok(Self {
            config,
            handler,
            counters,
            blocklist,
        })
    }

    pub fn counters(&self) -> &Arc<DnsCounters> {
        &self.counters
    }

    pub fn blocklist(&self) -> &Arc<BlocklistStore> {
        &self.blocklist
    }

    /// Start the DNS server (UDP + TCP listeners).
    pub async fn run(&self) -> anyhow::Result<()> {
        let udp_handler = Arc::clone(&self.handler);
        let tcp_handler = Arc::clone(&self.handler);
        let udp_addr = self.config.dns.listen_udp;
        let tcp_addr = self.config.dns.listen_tcp;

        info!(
            udp = %udp_addr,
            tcp = %tcp_addr,
            blocklist_size = self.blocklist.len(),
            "starting Guardian DNS server"
        );

        tokio::try_join!(
            udp::run_udp_listener(udp_addr, udp_handler),
            tcp::run_tcp_listener(tcp_addr, tcp_handler),
        )?;

        Ok(())
    }
}
