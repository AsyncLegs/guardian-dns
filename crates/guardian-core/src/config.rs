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
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub dot: DotConfig,
    #[serde(default)]
    pub doh: DohConfig,
    #[serde(default)]
    pub local_dns: Vec<LocalDnsRecord>,
    #[serde(default)]
    pub conditional_forwarding: Vec<ConditionalForwardRule>,
    #[serde(default)]
    pub cname_cloaking: CnameCloakingConfig,
    #[serde(default)]
    pub client_names: ClientNamesConfig,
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
    /// Query log retention in hours. 0 = keep forever. Default: 720 (30 days).
    #[serde(default = "default_querylog_retention")]
    pub querylog_retention_hours: u64,
}

fn default_querylog_retention() -> u64 {
    720
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pd_endpoints: vec!["127.0.0.1:2379".to_string()],
            querylog_retention_hours: 720,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:9153".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    /// Maximum queries per second per client IP.
    pub queries_per_second: u32,
    /// Burst capacity (token bucket size).
    pub burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            queries_per_second: 100,
            burst: 150,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct WebConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:8080".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DotConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub tls: Option<TlsConfig>,
}

impl Default for DotConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:853".parse().unwrap(),
            tls: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DohConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub tls: Option<TlsConfig>,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:443".parse().unwrap(),
            tls: None,
        }
    }
}

/// A local DNS record (A, AAAA, or CNAME).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDnsRecord {
    /// Domain name (e.g., "myserver.home")
    pub domain: String,
    /// Record type: "A", "AAAA", or "CNAME"
    #[serde(rename = "type")]
    pub record_type: String,
    /// Record value (IP address or CNAME target)
    pub value: String,
    /// TTL in seconds (default: 300)
    #[serde(default = "default_local_ttl")]
    pub ttl: u32,
}

fn default_local_ttl() -> u32 {
    300
}

/// Conditional forwarding rule: forward queries for matching domains to specific upstream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConditionalForwardRule {
    /// Domain suffix to match (e.g., "local", "corp.example.com")
    pub domain: String,
    /// Upstream servers for this domain
    pub servers: Vec<String>,
}

/// CNAME cloaking detection settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CnameCloakingConfig {
    pub enabled: bool,
}

impl Default for CnameCloakingConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Client name resolution settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ClientNamesConfig {
    pub enabled: bool,
    #[serde(default)]
    pub static_mappings: Vec<ClientMapping>,
}

impl Default for ClientNamesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            static_mappings: Vec::new(),
        }
    }
}

/// Static client IP → name mapping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientMapping {
    pub ip: String,
    pub name: String,
}

impl GuardianConfig {
    pub fn load() -> anyhow::Result<Self> {
        let config_file = std::env::var("GUARDIAN_CONFIG")
            .unwrap_or_else(|_| "config/default".to_string());
        let cfg = config::Config::builder()
            .add_source(config::File::with_name(&config_file).required(false))
            .add_source(config::Environment::with_prefix("GUARDIAN").separator("__"))
            .build()?;

        let config: GuardianConfig = cfg.try_deserialize()?;
        Ok(config)
    }
}
