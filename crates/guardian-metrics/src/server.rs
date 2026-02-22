use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tracing::{debug, warn};

use crate::counters::UpstreamStats;
use crate::prometheus::render_prometheus;
use crate::DnsCounters;

/// State needed by the metrics HTTP server.
pub struct MetricsState {
    pub counters: Arc<DnsCounters>,
    pub blocklist_len: Arc<dyn Fn() -> usize + Send + Sync>,
    pub cache_len: Arc<dyn Fn() -> usize + Send + Sync>,
    pub started_at: Instant,
    pub upstream_stats: Arc<dyn Fn() -> Vec<(String, UpstreamStats)> + Send + Sync>,
}

/// Run a lightweight HTTP server that serves /metrics in Prometheus format.
pub async fn run_metrics_server(addr: SocketAddr, state: Arc<MetricsState>) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(addr = %addr, "Prometheus metrics server listening");

    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(error = %e, "metrics server accept error");
                continue;
            }
        };

        let state = Arc::clone(&state);
        tokio::spawn(async move {
            // Read the request (we only care that it's HTTP, ignore details)
            let mut buf = [0u8; 1024];
            if let Err(e) = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                debug!(error = %e, peer = %peer, "metrics read error");
                return;
            }

            let snap = state.counters.snapshot();
            let blocklist_size = (state.blocklist_len)() as u64;
            let cache_size = (state.cache_len)() as u64;
            let uptime = state.started_at.elapsed().as_secs();
            let upstream = (state.upstream_stats)();

            let body = render_prometheus(&snap, blocklist_size, cache_size, uptime, &upstream);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );

            if let Err(e) = stream.write_all(response.as_bytes()).await {
                debug!(error = %e, peer = %peer, "metrics write error");
            }
        });
    }
}
