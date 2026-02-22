use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use guardian_metrics::UpstreamStats;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

/// Atomic per-upstream server statistics.
struct AtomicUpstreamStats {
    queries: AtomicU64,
    errors: AtomicU64,
    latency_sum_micros: AtomicU64,
    latency_count: AtomicU64,
}

impl AtomicUpstreamStats {
    fn new() -> Self {
        Self {
            queries: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            latency_sum_micros: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> UpstreamStats {
        UpstreamStats {
            queries: self.queries.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            latency_sum_micros: self.latency_sum_micros.load(Ordering::Relaxed),
            latency_count: self.latency_count.load(Ordering::Relaxed),
        }
    }
}

/// Forwards a DNS query to an upstream resolver and returns the raw response.
pub struct UpstreamResolver {
    upstream_addrs: Vec<SocketAddr>,
    stats: DashMap<String, AtomicUpstreamStats>,
}

impl UpstreamResolver {
    pub fn new(upstream_servers: &[String]) -> anyhow::Result<Self> {
        let mut addrs = Vec::new();
        for s in upstream_servers {
            let addr: SocketAddr = if s.contains(':') {
                s.parse()?
            } else {
                format!("{s}:53").parse()?
            };
            addrs.push(addr);
        }
        if addrs.is_empty() {
            anyhow::bail!("no upstream DNS servers configured");
        }
        let stats = DashMap::new();
        for addr in &addrs {
            stats.insert(addr.to_string(), AtomicUpstreamStats::new());
        }
        Ok(Self {
            upstream_addrs: addrs,
            stats,
        })
    }

    /// Forward a raw DNS query to upstream and return the raw response bytes.
    pub async fn resolve(&self, query_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        // Try each upstream server in order
        let mut last_err = None;
        for addr in &self.upstream_addrs {
            let server_key = addr.to_string();
            let start = Instant::now();

            // Increment query count
            if let Some(s) = self.stats.get(&server_key) {
                s.queries.fetch_add(1, Ordering::Relaxed);
            }

            match self.query_upstream(*addr, query_bytes).await {
                Ok(response) => {
                    let elapsed = start.elapsed().as_micros() as u64;
                    if let Some(s) = self.stats.get(&server_key) {
                        s.latency_sum_micros.fetch_add(elapsed, Ordering::Relaxed);
                        s.latency_count.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(response);
                }
                Err(e) => {
                    if let Some(s) = self.stats.get(&server_key) {
                        s.errors.fetch_add(1, Ordering::Relaxed);
                    }
                    warn!(upstream = %addr, error = %e, "upstream query failed, trying next");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no upstream servers available")))
    }

    /// Get a snapshot of all upstream server statistics.
    pub fn get_stats(&self) -> Vec<(String, UpstreamStats)> {
        self.stats
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().snapshot()))
            .collect()
    }

    async fn query_upstream(&self, addr: SocketAddr, query_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.send_to(query_bytes, addr).await?;

        let mut buf = vec![0u8; 4096];
        let timeout = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            socket.recv_from(&mut buf),
        )
        .await;

        match timeout {
            Ok(Ok((len, _))) => {
                buf.truncate(len);
                debug!(upstream = %addr, response_len = len, "received upstream response");
                Ok(buf)
            }
            Ok(Err(e)) => Err(e.into()),
            Err(_) => Err(anyhow::anyhow!("upstream query timed out")),
        }
    }
}
