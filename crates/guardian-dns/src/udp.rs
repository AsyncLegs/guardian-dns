use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tracing::{error, info};

use crate::handler::QueryHandler;

/// Run the UDP DNS listener.
pub async fn run_udp_listener(
    bind_addr: SocketAddr,
    handler: Arc<QueryHandler>,
) -> anyhow::Result<()> {
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    info!(addr = %bind_addr, "UDP DNS listener started");

    let mut buf = vec![0u8; 4096];
    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(result) => result,
            Err(e) => {
                error!(error = %e, "UDP recv error");
                continue;
            }
        };

        let query = buf[..len].to_vec();
        let handler = Arc::clone(&handler);
        let socket = Arc::clone(&socket);

        tokio::spawn(async move {
            let response = handler.handle_query(&query, src).await;
            if !response.is_empty() {
                if let Err(e) = socket.send_to(&response, src).await {
                    error!(error = %e, client = %src, "failed to send UDP response");
                }
            }
        });
    }
}
