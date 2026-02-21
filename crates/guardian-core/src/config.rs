use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
pub struct GuardianConfig {
    pub dns: DnsConfig,
    pub upstream: UpstreamConfig,
    pub blocking: BlockingConfig,
    pub blocklist: BlocklistConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsConfig {
    pub listen_udp: SocketAddr,
    pub listen_tcp: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamConfig {
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockingConfig {
    pub mode: BlockMode,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockMode {
    /// Respond with 0.0.0.0 / :: for blocked domains
    Null,
    /// Respond with NXDOMAIN for blocked domains
    Nxdomain,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlocklistConfig {
    /// Path to a local blocklist file (one domain per line or hosts format)
    pub file: Option<PathBuf>,
}

impl GuardianConfig {
    pub fn load() -> anyhow::Result<Self> {
        let cfg = config::Config::builder()
            .add_source(config::File::with_name("config/default").required(false))
            .add_source(config::Environment::with_prefix("GUARDIAN").separator("__"))
            .build()?;

        let config: GuardianConfig = cfg.try_deserialize()?;
        Ok(config)
    }
}
