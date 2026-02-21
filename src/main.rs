use anyhow::Context;
use guardian_core::GuardianConfig;
use guardian_dns::DnsServer;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    info!("Guardian DNS starting...");

    // Load configuration
    let config = GuardianConfig::load().context("failed to load configuration")?;
    info!(
        udp = %config.dns.listen_udp,
        tcp = %config.dns.listen_tcp,
        upstreams = ?config.upstream.servers,
        "configuration loaded"
    );

    // Create and run the DNS server
    let server = DnsServer::new(config).await.context("failed to initialize DNS server")?;
    server.run().await?;

    Ok(())
}
