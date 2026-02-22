use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, error, info, warn};

use crate::handler::QueryHandler;

/// Run the TCP DNS listener.
/// DNS over TCP uses a 2-byte length prefix before each message.
pub async fn run_tcp_listener(
    bind_addr: SocketAddr,
    handler: Arc<QueryHandler>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!(addr = %bind_addr, "TCP DNS listener started");

    loop {
        let (stream, src) = match listener.accept().await {
            Ok(result) => result,
            Err(e) => {
                error!(error = %e, "TCP accept error");
                continue;
            }
        };

        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            if let Err(e) = handle_tcp_connection(stream, src, &handler).await {
                debug!(error = %e, client = %src, "TCP connection error");
            }
        });
    }
}

/// Handle a DNS-over-TCP connection on any async stream.
/// Accepts TcpStream directly, or TLS-wrapped streams for DoT.
pub(crate) async fn handle_tcp_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    src: SocketAddr,
    handler: &QueryHandler,
) -> anyhow::Result<()> {
    // DNS TCP: read 2-byte length prefix, then message
    loop {
        // Read length prefix
        let mut len_buf = [0u8; 2];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;

        if msg_len == 0 || msg_len > 65535 {
            warn!(client = %src, len = msg_len, "invalid TCP DNS message length");
            break;
        }

        // Read the DNS message
        let mut query = vec![0u8; msg_len];
        stream.read_exact(&mut query).await?;

        // Handle query
        let response = handler.handle_query(&query, src).await;

        if !response.is_empty() {
            // Write length prefix + response
            let len_bytes = (response.len() as u16).to_be_bytes();
            stream.write_all(&len_bytes).await?;
            stream.write_all(&response).await?;
        }
    }

    Ok(())
}
