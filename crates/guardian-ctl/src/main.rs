use clap::{Parser, Subcommand};
use guardian_api::proto::guardian_service_client::GuardianServiceClient;
use guardian_api::proto::*;
use tonic::transport::Channel;

#[derive(Parser)]
#[command(name = "guardian-ctl", about = "Guardian DNS management CLI")]
struct Cli {
    /// gRPC server address
    #[arg(long, default_value = "http://127.0.0.1:50051", global = true)]
    server: String,

    /// Output as JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show server status
    Status,
    /// Show query metrics
    Metrics,
    /// Trigger blocklist update
    Update,
    /// Manage blocklist sources
    #[command(subcommand)]
    Sources(SourcesCmd),
    /// View or change configuration
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Manage allowlist
    #[command(subcommand)]
    Allowlist(DomainListCmd),
    /// Manage denylist
    #[command(subcommand)]
    Denylist(DomainListCmd),
    /// View DNS query log
    Querylog {
        /// Maximum number of entries to show
        #[arg(long, default_value = "50")]
        limit: u32,
    },
    /// Cache operations
    #[command(subcommand)]
    Cache(CacheCmd),
    /// Manage local DNS records
    #[command(subcommand)]
    Local(LocalCmd),
    /// Manage conditional forwarding rules
    #[command(subcommand)]
    Forward(ForwardCmd),
    /// Manage deny regex patterns
    #[command(subcommand)]
    DenyRegex(PatternCmd),
    /// Manage allow regex patterns
    #[command(subcommand)]
    AllowRegex(PatternCmd),
    /// Manage client name mappings
    #[command(subcommand)]
    ClientNames(ClientNamesCmd),
}

#[derive(Subcommand)]
enum ClientNamesCmd {
    /// List static client name mappings
    List,
    /// Add a client name mapping
    Add {
        /// IP address
        ip: String,
        /// Human-readable name
        name: String,
    },
    /// Remove a client name mapping
    Remove {
        /// IP address
        ip: String,
    },
}

#[derive(Subcommand)]
enum SourcesCmd {
    /// List configured blocklist sources
    List,
    /// Add a new blocklist source
    Add {
        /// Human-readable name
        name: String,
        /// URL to download from
        url: String,
        /// Format: hosts, domains, abp (default: auto)
        #[arg(long, default_value = "auto")]
        format: String,
    },
    /// Remove a blocklist source
    Remove {
        /// Source name to remove
        name: String,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show current configuration
    Show,
    /// Set the block mode (null or nxdomain)
    BlockMode {
        /// Mode: null or nxdomain
        mode: String,
    },
    /// Set upstream DNS servers
    Upstream {
        /// Comma-separated list of servers (e.g. 1.1.1.1:53,8.8.8.8:53)
        servers: String,
    },
}

#[derive(Subcommand)]
enum DomainListCmd {
    /// List all domains
    List,
    /// Add a domain
    Add {
        /// Domain name
        domain: String,
    },
    /// Remove a domain
    Remove {
        /// Domain name
        domain: String,
    },
}

#[derive(Subcommand)]
enum LocalCmd {
    /// List local DNS records
    List,
    /// Add a local DNS record
    Add {
        /// Domain name (e.g., myserver.home)
        domain: String,
        /// Record type: A, AAAA, or CNAME
        #[arg(long, default_value = "A")]
        r#type: String,
        /// Record value (IP or CNAME target)
        value: String,
        /// TTL in seconds
        #[arg(long, default_value = "300")]
        ttl: u32,
    },
    /// Remove a local DNS record
    Remove {
        /// Domain name
        domain: String,
        /// Record type: A, AAAA, or CNAME
        #[arg(long, default_value = "A")]
        r#type: String,
    },
}

#[derive(Subcommand)]
enum ForwardCmd {
    /// List conditional forwarding rules
    List,
    /// Add a forwarding rule
    Add {
        /// Domain suffix (e.g., local, corp.example.com)
        domain: String,
        /// Comma-separated upstream servers
        servers: String,
    },
    /// Remove a forwarding rule
    Remove {
        /// Domain suffix
        domain: String,
    },
}

#[derive(Subcommand)]
enum CacheCmd {
    /// Show cache statistics
    Stats,
    /// Flush the cache
    Flush,
}

#[derive(Subcommand)]
enum PatternCmd {
    /// List patterns
    List,
    /// Add a regex pattern
    Add {
        /// Regex pattern (e.g., ".*tracking.*")
        pattern: String,
    },
    /// Remove a regex pattern
    Remove {
        /// Regex pattern to remove
        pattern: String,
    },
}

type Client = GuardianServiceClient<Channel>;

async fn connect(server: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let client = GuardianServiceClient::connect(server.to_string()).await?;
    Ok(client)
}

fn print_kv(key: &str, value: &str) {
    println!("  {:<24} {}", key, value);
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if let Err(e) = run(cli).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = connect(&cli.server).await?;
    let json = cli.json;

    match cli.command {
        Commands::Status => cmd_status(&mut client, json).await?,
        Commands::Metrics => cmd_metrics(&mut client, json).await?,
        Commands::Update => cmd_update(&mut client, json).await?,
        Commands::Sources(cmd) => cmd_sources(&mut client, cmd, json).await?,
        Commands::Config(cmd) => cmd_config(&mut client, cmd, json).await?,
        Commands::Allowlist(cmd) => cmd_domainlist(&mut client, cmd, json, ListKind::Allowlist).await?,
        Commands::Denylist(cmd) => cmd_domainlist(&mut client, cmd, json, ListKind::Denylist).await?,
        Commands::Querylog { limit } => cmd_querylog(&mut client, limit, json).await?,
        Commands::Cache(cmd) => cmd_cache(&mut client, cmd, json).await?,
        Commands::Local(cmd) => cmd_local(&mut client, cmd, json).await?,
        Commands::Forward(cmd) => cmd_forward(&mut client, cmd, json).await?,
        Commands::DenyRegex(cmd) => cmd_regex(&mut client, cmd, json, RegexKind::Deny).await?,
        Commands::AllowRegex(cmd) => cmd_regex(&mut client, cmd, json, RegexKind::Allow).await?,
        Commands::ClientNames(cmd) => cmd_client_names(&mut client, cmd, json).await?,
    }

    Ok(())
}

async fn cmd_status(client: &mut Client, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.get_status(Empty {}).await?.into_inner();

    if json {
        println!("{}", serde_json::json!({
            "version": resp.version,
            "uptime_secs": resp.uptime_secs,
            "blocklist_size": resp.blocklist_size,
            "cache_size": resp.cache_size,
            "block_mode": resp.block_mode,
            "upstream_servers": resp.upstream_servers,
        }));
    } else {
        println!("Guardian DNS Status");
        println!("  {}", "─".repeat(40));
        print_kv("Version:", &resp.version);
        print_kv("Uptime:", &format_duration(resp.uptime_secs));
        print_kv("Blocklist size:", &resp.blocklist_size.to_string());
        print_kv("Cache size:", &resp.cache_size.to_string());
        print_kv("Block mode:", &resp.block_mode);
        print_kv("Upstream:", &resp.upstream_servers.join(", "));
    }
    Ok(())
}

async fn cmd_metrics(client: &mut Client, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.get_metrics(Empty {}).await?.into_inner();

    if json {
        println!("{}", serde_json::json!({
            "total_queries": resp.total_queries,
            "blocked_queries": resp.blocked_queries,
            "cached_queries": resp.cached_queries,
            "forwarded_queries": resp.forwarded_queries,
            "blocked_percentage": resp.blocked_percentage,
            "avg_latency_ms": resp.avg_latency_ms,
        }));
    } else {
        println!("Query Metrics");
        println!("  {}", "─".repeat(40));
        print_kv("Total queries:", &resp.total_queries.to_string());
        print_kv("Blocked:", &format!("{} ({:.1}%)", resp.blocked_queries, resp.blocked_percentage));
        print_kv("Cached:", &resp.cached_queries.to_string());
        print_kv("Forwarded:", &resp.forwarded_queries.to_string());
        print_kv("Avg Latency:", &format!("{:.2}ms", resp.avg_latency_ms));
    }
    Ok(())
}

async fn cmd_update(client: &mut Client, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.force_update(Empty {}).await?.into_inner();

    if json {
        println!("{}", serde_json::json!({
            "total_domains": resp.total_domains,
            "sources_fetched": resp.sources_fetched,
        }));
    } else {
        println!("Blocklist update triggered");
        print_kv("Sources fetched:", &resp.sources_fetched.to_string());
        print_kv("Total domains:", &resp.total_domains.to_string());
    }
    Ok(())
}

async fn cmd_sources(client: &mut Client, cmd: SourcesCmd, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        SourcesCmd::List => {
            let resp = client.list_sources(Empty {}).await?.into_inner();
            if json {
                let sources: Vec<_> = resp.sources.iter().map(|s| {
                    serde_json::json!({"name": s.name, "url": s.url, "format": s.format})
                }).collect();
                println!("{}", serde_json::json!(sources));
            } else if resp.sources.is_empty() {
                println!("No blocklist sources configured.");
            } else {
                println!("{:<20} {:<8} {}", "NAME", "FORMAT", "URL");
                println!("{}", "─".repeat(70));
                for s in &resp.sources {
                    println!("{:<20} {:<8} {}", s.name, s.format, s.url);
                }
            }
        }
        SourcesCmd::Add { name, url, format } => {
            let resp = client.add_source(AddSourceRequest {
                name: name.clone(),
                url: url.clone(),
                format: format.clone(),
            }).await?.into_inner();
            if json {
                if let Some(s) = &resp.source {
                    println!("{}", serde_json::json!({"name": s.name, "url": s.url, "format": s.format}));
                }
            } else {
                println!("Added source: {} ({})", name, url);
            }
        }
        SourcesCmd::Remove { name } => {
            client.remove_source(RemoveSourceRequest { name: name.clone() }).await?;
            if json {
                println!("{}", serde_json::json!({"removed": name}));
            } else {
                println!("Removed source: {}", name);
            }
        }
    }
    Ok(())
}

async fn cmd_config(client: &mut Client, cmd: ConfigCmd, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        ConfigCmd::Show => {
            let resp = client.get_config(Empty {}).await?.into_inner();
            if json {
                println!("{}", serde_json::json!({
                    "block_mode": resp.block_mode,
                    "upstream_servers": resp.upstream_servers,
                    "listen_udp": resp.listen_udp,
                    "listen_tcp": resp.listen_tcp,
                    "refresh_interval_secs": resp.refresh_interval_secs,
                }));
            } else {
                println!("Configuration");
                println!("  {}", "─".repeat(40));
                print_kv("Block mode:", &resp.block_mode);
                print_kv("Upstream:", &resp.upstream_servers.join(", "));
                print_kv("Listen UDP:", &resp.listen_udp);
                print_kv("Listen TCP:", &resp.listen_tcp);
                print_kv("Refresh interval:", &format!("{}s", resp.refresh_interval_secs));
            }
        }
        ConfigCmd::BlockMode { mode } => {
            client.set_block_mode(SetBlockModeRequest { mode: mode.clone() }).await?;
            if json {
                println!("{}", serde_json::json!({"block_mode": mode}));
            } else {
                println!("Block mode set to: {}", mode);
            }
        }
        ConfigCmd::Upstream { servers } => {
            let server_list: Vec<String> = servers.split(',').map(|s| s.trim().to_string()).collect();
            client.set_upstream(SetUpstreamRequest { servers: server_list.clone() }).await?;
            if json {
                println!("{}", serde_json::json!({"upstream_servers": server_list}));
            } else {
                println!("Upstream servers set to: {}", servers);
            }
        }
    }
    Ok(())
}

enum ListKind {
    Allowlist,
    Denylist,
}

async fn cmd_domainlist(
    client: &mut Client,
    cmd: DomainListCmd,
    json: bool,
    kind: ListKind,
) -> Result<(), Box<dyn std::error::Error>> {
    let label = match kind {
        ListKind::Allowlist => "allowlist",
        ListKind::Denylist => "denylist",
    };

    match cmd {
        DomainListCmd::List => {
            let resp = match kind {
                ListKind::Allowlist => client.list_allowlist(Empty {}).await?.into_inner(),
                ListKind::Denylist => client.list_denylist(Empty {}).await?.into_inner(),
            };
            if json {
                println!("{}", serde_json::json!(resp.domains));
            } else if resp.domains.is_empty() {
                println!("No domains in {}.", label);
            } else {
                println!("{} ({} domains):", label, resp.domains.len());
                for d in &resp.domains {
                    println!("  {}", d);
                }
            }
        }
        DomainListCmd::Add { domain } => {
            let req = DomainRequest { domain: domain.clone() };
            match kind {
                ListKind::Allowlist => { client.add_to_allowlist(req).await?; }
                ListKind::Denylist => { client.add_to_denylist(req).await?; }
            }
            if json {
                println!("{}", serde_json::json!({"added": domain, "list": label}));
            } else {
                println!("Added {} to {}", domain, label);
            }
        }
        DomainListCmd::Remove { domain } => {
            let req = DomainRequest { domain: domain.clone() };
            match kind {
                ListKind::Allowlist => { client.remove_from_allowlist(req).await?; }
                ListKind::Denylist => { client.remove_from_denylist(req).await?; }
            }
            if json {
                println!("{}", serde_json::json!({"removed": domain, "list": label}));
            } else {
                println!("Removed {} from {}", domain, label);
            }
        }
    }
    Ok(())
}

async fn cmd_querylog(client: &mut Client, limit: u32, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.get_query_log(QueryLogRequest { limit }).await?.into_inner();

    if json {
        let entries: Vec<_> = resp.entries.iter().map(|e| {
            serde_json::json!({
                "timestamp": e.timestamp,
                "domain": e.domain,
                "query_type": e.query_type,
                "client_addr": e.client_addr,
                "action": e.action,
            })
        }).collect();
        println!("{}", serde_json::json!(entries));
    } else if resp.entries.is_empty() {
        println!("No query log entries.");
    } else {
        println!("{:<20} {:<40} {:<6} {:<22} {}", "TIMESTAMP", "DOMAIN", "TYPE", "CLIENT", "ACTION");
        println!("{}", "─".repeat(100));
        for e in &resp.entries {
            let ts = format_timestamp(e.timestamp);
            println!("{:<20} {:<40} {:<6} {:<22} {}", ts, e.domain, e.query_type, e.client_addr, e.action);
        }
    }
    Ok(())
}

async fn cmd_cache(client: &mut Client, cmd: CacheCmd, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        CacheCmd::Stats => {
            let resp = client.get_cache_stats(Empty {}).await?.into_inner();
            if json {
                println!("{}", serde_json::json!({"entries": resp.entries}));
            } else {
                println!("Cache Statistics");
                println!("  {}", "─".repeat(40));
                print_kv("Entries:", &resp.entries.to_string());
            }
        }
        CacheCmd::Flush => {
            client.flush_cache(Empty {}).await?;
            if json {
                println!("{}", serde_json::json!({"flushed": true}));
            } else {
                println!("Cache flushed.");
            }
        }
    }
    Ok(())
}

async fn cmd_local(client: &mut Client, cmd: LocalCmd, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        LocalCmd::List => {
            let resp = client.list_local_records(Empty {}).await?.into_inner();
            if json {
                let records: Vec<_> = resp.records.iter().map(|r| {
                    serde_json::json!({"domain": r.domain, "type": r.record_type, "value": r.value, "ttl": r.ttl})
                }).collect();
                println!("{}", serde_json::json!(records));
            } else if resp.records.is_empty() {
                println!("No local DNS records.");
            } else {
                println!("{:<30} {:<6} {:<40} {}", "DOMAIN", "TYPE", "VALUE", "TTL");
                println!("{}", "─".repeat(85));
                for r in &resp.records {
                    println!("{:<30} {:<6} {:<40} {}s", r.domain, r.record_type, r.value, r.ttl);
                }
            }
        }
        LocalCmd::Add { domain, r#type, value, ttl } => {
            client.add_local_record(AddLocalRecordRequest {
                domain: domain.clone(),
                record_type: r#type.clone().to_uppercase(),
                value: value.clone(),
                ttl,
            }).await?;
            if json {
                println!("{}", serde_json::json!({"added": {"domain": domain, "type": r#type, "value": value, "ttl": ttl}}));
            } else {
                println!("Added local record: {} {} {} (TTL: {}s)", domain, r#type.to_uppercase(), value, ttl);
            }
        }
        LocalCmd::Remove { domain, r#type } => {
            client.remove_local_record(RemoveLocalRecordRequest {
                domain: domain.clone(),
                record_type: r#type.clone().to_uppercase(),
            }).await?;
            if json {
                println!("{}", serde_json::json!({"removed": {"domain": domain, "type": r#type}}));
            } else {
                println!("Removed local record: {} {}", domain, r#type.to_uppercase());
            }
        }
    }
    Ok(())
}

async fn cmd_forward(client: &mut Client, cmd: ForwardCmd, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        ForwardCmd::List => {
            let resp = client.list_forwarding_rules(Empty {}).await?.into_inner();
            if json {
                let rules: Vec<_> = resp.rules.iter().map(|r| {
                    serde_json::json!({"domain": r.domain, "servers": r.servers})
                }).collect();
                println!("{}", serde_json::json!(rules));
            } else if resp.rules.is_empty() {
                println!("No conditional forwarding rules.");
            } else {
                println!("{:<30} {}", "DOMAIN SUFFIX", "UPSTREAM SERVERS");
                println!("{}", "─".repeat(60));
                for r in &resp.rules {
                    println!("{:<30} {}", r.domain, r.servers.join(", "));
                }
            }
        }
        ForwardCmd::Add { domain, servers } => {
            let server_list: Vec<String> = servers.split(',').map(|s| s.trim().to_string()).collect();
            client.add_forwarding_rule(AddForwardingRuleRequest {
                domain: domain.clone(),
                servers: server_list.clone(),
            }).await?;
            if json {
                println!("{}", serde_json::json!({"added": {"domain": domain, "servers": server_list}}));
            } else {
                println!("Added forwarding rule: *.{} -> {}", domain, servers);
            }
        }
        ForwardCmd::Remove { domain } => {
            client.remove_forwarding_rule(RemoveForwardingRuleRequest {
                domain: domain.clone(),
            }).await?;
            if json {
                println!("{}", serde_json::json!({"removed": domain}));
            } else {
                println!("Removed forwarding rule: {}", domain);
            }
        }
    }
    Ok(())
}

fn format_duration(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    if days > 0 {
        format!("{}d {}h {}m {}s", days, hours, mins, s)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, mins, s)
    } else if mins > 0 {
        format!("{}m {}s", mins, s)
    } else {
        format!("{}s", s)
    }
}

enum RegexKind {
    Deny,
    Allow,
}

async fn cmd_regex(
    client: &mut Client,
    cmd: PatternCmd,
    json: bool,
    kind: RegexKind,
) -> Result<(), Box<dyn std::error::Error>> {
    let label = match kind {
        RegexKind::Deny => "deny-regex",
        RegexKind::Allow => "allow-regex",
    };

    match cmd {
        PatternCmd::List => {
            let resp = match kind {
                RegexKind::Deny => client.list_deny_regex(Empty {}).await?.into_inner(),
                RegexKind::Allow => client.list_allow_regex(Empty {}).await?.into_inner(),
            };
            if json {
                println!("{}", serde_json::json!(resp.patterns));
            } else if resp.patterns.is_empty() {
                println!("No patterns in {}.", label);
            } else {
                println!("{} ({} patterns):", label, resp.patterns.len());
                for p in &resp.patterns {
                    println!("  {}", p);
                }
            }
        }
        PatternCmd::Add { pattern } => {
            let req = PatternRequest { pattern: pattern.clone() };
            match kind {
                RegexKind::Deny => { client.add_deny_regex(req).await?; }
                RegexKind::Allow => { client.add_allow_regex(req).await?; }
            }
            if json {
                println!("{}", serde_json::json!({"added": pattern, "list": label}));
            } else {
                println!("Added pattern to {}: {}", label, pattern);
            }
        }
        PatternCmd::Remove { pattern } => {
            let req = PatternRequest { pattern: pattern.clone() };
            match kind {
                RegexKind::Deny => { client.remove_deny_regex(req).await?; }
                RegexKind::Allow => { client.remove_allow_regex(req).await?; }
            }
            if json {
                println!("{}", serde_json::json!({"removed": pattern, "list": label}));
            } else {
                println!("Removed pattern from {}: {}", label, pattern);
            }
        }
    }
    Ok(())
}

async fn cmd_client_names(client: &mut Client, cmd: ClientNamesCmd, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        ClientNamesCmd::List => {
            let resp = client.list_client_names(Empty {}).await?.into_inner();
            if json {
                let entries: Vec<_> = resp.entries.iter().map(|e| {
                    serde_json::json!({"ip": e.ip, "name": e.name})
                }).collect();
                println!("{}", serde_json::json!(entries));
            } else if resp.entries.is_empty() {
                println!("No client name mappings.");
            } else {
                println!("{:<20} {}", "IP", "NAME");
                println!("{}", "─".repeat(50));
                for e in &resp.entries {
                    println!("{:<20} {}", e.ip, e.name);
                }
            }
        }
        ClientNamesCmd::Add { ip, name } => {
            client.add_client_name(ClientNameRequest { ip: ip.clone(), name: name.clone() }).await?;
            if json {
                println!("{}", serde_json::json!({"added": {"ip": ip, "name": name}}));
            } else {
                println!("Added client name: {} -> {}", ip, name);
            }
        }
        ClientNamesCmd::Remove { ip } => {
            client.remove_client_name(RemoveClientNameRequest { ip: ip.clone() }).await?;
            if json {
                println!("{}", serde_json::json!({"removed": ip}));
            } else {
                println!("Removed client name mapping: {}", ip);
            }
        }
    }
    Ok(())
}

fn format_timestamp(ts: u64) -> String {
    // Simple epoch seconds to readable time
    let secs = ts;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", hours, mins, s)
}
