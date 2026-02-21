use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
pub struct GuardianConfig {
    pub dns: DnsConfig,
    pub upstream: UpstreamConfig,
    pub blocking: BlockingConfig,
    pub blocklist: BlocklistConfig,
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub api: ApiConfig,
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
    /// Remote blocklist sources
    #[serde(default)]
    pub sources: Vec<BlocklistSource>,
    /// How often to refresh remote sources (in seconds). Default: 86400 (24h)
    #[serde(default = "default_refresh_interval")]
    pub refresh_interval_secs: u64,
}

fn default_refresh_interval() -> u64 {
    86400
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistSource {
    /// Human-readable name for logging
    pub name: String,
    /// URL to download from
    pub url: String,
    /// Format of the list
    #[serde(default)]
    pub format: SourceFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SourceFormat {
    #[default]
    Auto,
    Hosts,
    Domains,
    Abp,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StoreConfig {
    pub enabled: bool,
    pub pd_endpoints: Vec<String>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pd_endpoints: vec!["127.0.0.1:2379".to_string()],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:50051".parse().unwrap(),
        }
    }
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
