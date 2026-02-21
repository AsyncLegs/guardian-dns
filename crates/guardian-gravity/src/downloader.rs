use anyhow::{Context, Result};
use std::time::Duration;
use tracing::debug;

/// Download blocklist content from a URL.
pub async fn fetch(url: &str) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent("guardian-dns/0.1")
        .build()
        .context("failed to build HTTP client")?;

    debug!(url = url, "downloading blocklist");

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed to fetch {}", url))?;

    let status = response.status();
    if !status.is_success() {
        anyhow::bail!("HTTP {} for {}", status, url);
    }

    let body = response
        .text()
        .await
        .with_context(|| format!("failed to read body from {}", url))?;

    debug!(url = url, bytes = body.len(), "download complete");
    Ok(body)
}
