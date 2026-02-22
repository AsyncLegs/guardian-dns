use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info};

use crate::handler::QueryHandler;
use crate::tcp::handle_tcp_connection;

/// Run the DNS-over-TLS (DoT) listener on port 853.
/// Accepts TCP connections, performs TLS handshake, then handles
/// DNS queries using the same DNS-over-TCP framing (2-byte length prefix).
pub async fn run_dot_listener(
    bind_addr: SocketAddr,
    handler: Arc<QueryHandler>,
    acceptor: TlsAcceptor,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!(addr = %bind_addr, "DoT (DNS over TLS) listener started");

    loop {
        let (stream, src) = match listener.accept().await {
            Ok(result) => result,
            Err(e) => {
                error!(error = %e, "DoT accept error");
                continue;
            }
        };

        let handler = Arc::clone(&handler);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    debug!(error = %e, client = %src, "DoT TLS handshake failed");
                    return;
                }
            };

            if let Err(e) = handle_tcp_connection(tls_stream, src, &handler).await {
                debug!(error = %e, client = %src, "DoT connection error");
            }
        });
    }
}
