use std::net::SocketAddr;
use std::sync::Arc;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info};

use crate::handler::QueryHandler;

/// Run the DNS-over-HTTPS (DoH) listener.
/// Accepts HTTPS connections on /dns-query.
/// Supports:
/// - POST with Content-Type: application/dns-message (raw DNS wire format)
/// - GET with ?dns=<base64url> query parameter
pub async fn run_doh_listener(
    bind_addr: SocketAddr,
    handler: Arc<QueryHandler>,
    acceptor: TlsAcceptor,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!(addr = %bind_addr, "DoH (DNS over HTTPS) listener started");

    loop {
        let (stream, src) = match listener.accept().await {
            Ok(result) => result,
            Err(e) => {
                error!(error = %e, "DoH accept error");
                continue;
            }
        };

        let handler = Arc::clone(&handler);
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    debug!(error = %e, client = %src, "DoH TLS handshake failed");
                    return;
                }
            };

            if let Err(e) = handle_doh_connection(tls_stream, src, &handler).await {
                debug!(error = %e, client = %src, "DoH connection error");
            }
        });
    }
}

async fn handle_doh_connection<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    src: SocketAddr,
    handler: &QueryHandler,
) -> anyhow::Result<()> {
    // Read the HTTP request (up to 8KB should be plenty for DNS)
    let mut buf = vec![0u8; 8192];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let request = &buf[..n];

    // Parse the HTTP request line and headers minimally
    let request_str = String::from_utf8_lossy(request);
    let first_line = request_str.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        send_http_error(&mut stream, 400, "Bad Request").await?;
        return Ok(());
    }

    let method = parts[0];
    let path = parts[1];

    // Only accept /dns-query
    let query_path = path.split('?').next().unwrap_or(path);
    if query_path != "/dns-query" {
        send_http_error(&mut stream, 404, "Not Found").await?;
        return Ok(());
    }

    let dns_query = match method {
        "GET" => {
            // Extract ?dns= parameter
            let query_string = path.split('?').nth(1).unwrap_or("");
            let dns_param = query_string
                .split('&')
                .find_map(|p| p.strip_prefix("dns="));

            match dns_param {
                Some(encoded) => {
                    match URL_SAFE_NO_PAD.decode(encoded) {
                        Ok(decoded) => decoded,
                        Err(_) => {
                            send_http_error(&mut stream, 400, "Invalid base64url").await?;
                            return Ok(());
                        }
                    }
                }
                None => {
                    send_http_error(&mut stream, 400, "Missing dns parameter").await?;
                    return Ok(());
                }
            }
        }
        "POST" => {
            // Find the body after \r\n\r\n
            let header_end = find_header_end(request);
            if header_end >= n {
                send_http_error(&mut stream, 400, "No body").await?;
                return Ok(());
            }

            // Get content length
            let content_length = parse_content_length(&request_str);
            let body_start = header_end;
            let mut body = request[body_start..n].to_vec();

            // Read remaining body if needed
            if let Some(cl) = content_length {
                while body.len() < cl {
                    let mut extra = vec![0u8; cl - body.len()];
                    let read = stream.read(&mut extra).await?;
                    if read == 0 {
                        break;
                    }
                    body.extend_from_slice(&extra[..read]);
                }
            }

            body
        }
        _ => {
            send_http_error(&mut stream, 405, "Method Not Allowed").await?;
            return Ok(());
        }
    };

    if dns_query.is_empty() {
        send_http_error(&mut stream, 400, "Empty DNS query").await?;
        return Ok(());
    }

    // Process the DNS query
    let response = handler.handle_query(&dns_query, src).await;

    if response.is_empty() {
        send_http_error(&mut stream, 500, "Empty DNS response").await?;
        return Ok(());
    }

    // Send HTTP response with DNS wire format
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nCache-Control: no-cache\r\n\r\n",
        response.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&response).await?;

    Ok(())
}

fn find_header_end(data: &[u8]) -> usize {
    for i in 0..data.len().saturating_sub(3) {
        if &data[i..i + 4] == b"\r\n\r\n" {
            return i + 4;
        }
    }
    data.len()
}

fn parse_content_length(request: &str) -> Option<usize> {
    for line in request.lines() {
        if let Some(value) = line.strip_prefix("Content-Length: ")
            .or_else(|| line.strip_prefix("content-length: "))
        {
            return value.trim().parse().ok();
        }
    }
    None
}

async fn send_http_error<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    message: &str,
) -> anyhow::Result<()> {
    let body = format!("{} {}", code, message);
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code, message, body.len(), body
    );
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_header_end() {
        let data = b"GET /dns-query HTTP/1.1\r\nHost: localhost\r\n\r\nbody";
        let end = find_header_end(data);
        assert_eq!(&data[end..], b"body");
    }

    #[test]
    fn test_parse_content_length() {
        let req = "POST /dns-query HTTP/1.1\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(parse_content_length(req), Some(42));
    }

    #[test]
    fn test_parse_content_length_missing() {
        let req = "GET /dns-query?dns=AAAB HTTP/1.1\r\n\r\n";
        assert_eq!(parse_content_length(req), None);
    }
}
