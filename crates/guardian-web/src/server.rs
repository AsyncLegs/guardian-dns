use std::net::SocketAddr;

use rust_embed::Embed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

#[derive(Embed)]
#[folder = "../../frontend/dist"]
struct FrontendAssets;

/// Start the web dashboard HTTP server.
/// Serves the pre-built Leptos CSR frontend as static files.
pub async fn start_web_server(addr: SocketAddr) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!(addr = %addr, "web dashboard serving static files");

    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(error = %e, "web server accept error");
                continue;
            }
        };

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = match stream.read(&mut buf).await {
                Ok(n) if n > 0 => n,
                _ => return,
            };

            let request = String::from_utf8_lossy(&buf[..n]);
            let path = extract_path(&request);

            // Map "/" to "index.html", strip leading "/"
            let file_path = match path {
                "/" => "index.html",
                p => p.trim_start_matches('/'),
            };

            let (status, content_type, body) = match FrontendAssets::get(file_path) {
                Some(file) => ("200 OK", mime_type(file_path), file.data.to_vec()),
                None => {
                    // SPA fallback: serve index.html for unknown paths (Leptos Router handles routing)
                    match FrontendAssets::get("index.html") {
                        Some(file) => ("200 OK", "text/html; charset=utf-8", file.data.to_vec()),
                        None => ("404 Not Found", "text/plain", b"Not Found".to_vec()),
                    }
                }
            };

            let header = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n",
                status, content_type, body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            if let Err(e) = stream.write_all(&body).await {
                debug!(error = %e, peer = %peer, "web write error");
            }
        });
    }
}

fn extract_path(request: &str) -> &str {
    request
        .lines()
        .next()
        .and_then(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts.get(1).copied()
        })
        .unwrap_or("/")
}

fn mime_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "application/javascript",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}
