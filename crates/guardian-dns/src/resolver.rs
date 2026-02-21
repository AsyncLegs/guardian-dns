use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

/// Forwards a DNS query to an upstream resolver and returns the raw response.
pub struct UpstreamResolver {
    upstream_addrs: Vec<SocketAddr>,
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
        Ok(Self {
            upstream_addrs: addrs,
        })
    }

    /// Forward a raw DNS query to upstream and return the raw response bytes.
    pub async fn resolve(&self, query_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        // Try each upstream server in order
        let mut last_err = None;
        for addr in &self.upstream_addrs {
            match self.query_upstream(*addr, query_bytes).await {
                Ok(response) => return Ok(response),
                Err(e) => {
                    warn!(upstream = %addr, error = %e, "upstream query failed, trying next");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no upstream servers available")))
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
