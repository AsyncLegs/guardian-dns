use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::api;
use crate::dashboard::DASHBOARD_HTML;
use crate::state::WebState;

/// Start the web dashboard HTTP server.
pub async fn start_web_server(addr: SocketAddr, state: Arc<WebState>) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!(addr = %addr, "web dashboard listening");

    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(error = %e, "web server accept error");
                continue;
            }
        };

        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = match stream.read(&mut buf).await {
                Ok(n) if n > 0 => n,
                _ => return,
            };

            let request = String::from_utf8_lossy(&buf[..n]);
            let path = extract_path(&request);

            let (content_type, body) = match path {
                "/" => ("text/html; charset=utf-8", DASHBOARD_HTML.to_string()),
                "/api/status" => ("application/json", api::get_status(&state)),
                "/api/metrics" => ("application/json", api::get_metrics(&state)),
                "/api/allowlist" => ("application/json", api::get_allowlist(&state)),
                "/api/denylist" => ("application/json", api::get_denylist(&state)),
                "/api/querylog" => ("application/json", api::get_query_log(&state, 50).await),
                _ => {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
            };

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}",
                content_type,
                body.len(),
                body
            );

            if let Err(e) = stream.write_all(response.as_bytes()).await {
                debug!(error = %e, peer = %peer, "web write error");
            }
        });
    }
}

fn extract_path(request: &str) -> &str {
    // Parse "GET /path HTTP/1.1"
    request
        .lines()
        .next()
        .and_then(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts.get(1).copied()
        })
        .unwrap_or("/")
}
