use arc_swap::ArcSwap;
use guardian_api::services::guardian_service::ServiceState;
use guardian_core::config::BlockMode;
use guardian_core::GuardianConfig;
use guardian_filter::{BlocklistStore, DomainSet, FilterEngine, RegexSet};
use guardian_gravity::GravityService;
use guardian_metrics::{DnsCounters, MetricsState};
use guardian_store::GuardianStore;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::cache::ResponseCache;
use crate::client_names::ClientNameResolver;
use crate::conditional::ConditionalForwarder;
use crate::handler::QueryHandler;
use crate::local_dns::LocalRecordStore;
use crate::rate_limit::RateLimiter;
use crate::resolver::UpstreamResolver;
use crate::{tcp, udp};

/// The main DNS server that ties everything together.
pub struct DnsServer {
    config: GuardianConfig,
    handler: Arc<QueryHandler>,
    counters: Arc<DnsCounters>,
    blocklist: Arc<BlocklistStore>,
    allowlist: Arc<DomainSet>,
    denylist: Arc<DomainSet>,
    allow_regex: Arc<RegexSet>,
    deny_regex: Arc<RegexSet>,
    cache: Arc<ResponseCache>,
    store: Option<Arc<GuardianStore>>,
    block_mode: Arc<ArcSwap<BlockMode>>,
    resolver: Arc<ArcSwap<UpstreamResolver>>,
    rate_limiter: Option<Arc<RateLimiter>>,
    local_records: Arc<LocalRecordStore>,
    conditional: Arc<ConditionalForwarder>,
    client_names: Option<Arc<ClientNameResolver>>,
    started_at: Instant,
}

impl DnsServer {
    pub async fn new(config: GuardianConfig) -> anyhow::Result<Self> {
        let blocklist = Arc::new(BlocklistStore::new());
        let allowlist = Arc::new(DomainSet::new());
        let denylist = Arc::new(DomainSet::new());
        let allow_regex = Arc::new(RegexSet::new());
        let deny_regex = Arc::new(RegexSet::new());

        let filter = Arc::new(
            FilterEngine::new(
                Arc::clone(&blocklist),
                Arc::clone(&allowlist),
                Arc::clone(&denylist),
            )
            .with_regex(Arc::clone(&allow_regex), Arc::clone(&deny_regex)),
        );
        let resolver = Arc::new(ArcSwap::from_pointee(UpstreamResolver::new(
            &config.upstream.servers,
        )?));
        let cache = Arc::new(ResponseCache::new(Duration::from_secs(300)));
        let counters = Arc::new(DnsCounters::new());
        let block_mode = Arc::new(ArcSwap::from_pointee(config.blocking.mode.clone()));

        // Optionally open SQLite store
        let store = if config.store.enabled {
            match GuardianStore::connect_sqlite(&config.store.db_path).await {
                Ok(s) => {
                    info!("opened SQLite store");
                    Some(Arc::new(s))
                }
                Err(e) => {
                    warn!(error = %e, "failed to open SQLite store, running without persistence");
                    None
                }
            }
        } else {
            None
        };

        // Local DNS records
        let local_records = Arc::new(LocalRecordStore::new());
        local_records.load_from_config(&config.local_dns);
        if !config.local_dns.is_empty() {
            info!(count = config.local_dns.len(), "loaded local DNS records");
        }

        // Conditional forwarding
        let conditional = Arc::new(ConditionalForwarder::new());
        conditional.load_from_config(&config.conditional_forwarding);
        if !config.conditional_forwarding.is_empty() {
            info!(count = config.conditional_forwarding.len(), "loaded conditional forwarding rules");
        }

        // Client name resolver
        let client_names = if config.client_names.enabled {
            let resolver = Arc::new(ClientNameResolver::new());
            for mapping in &config.client_names.static_mappings {
                if let Ok(ip) = mapping.ip.parse() {
                    resolver.add_static(ip, mapping.name.clone());
                }
            }
            info!("client name resolution enabled");
            Some(resolver)
        } else {
            None
        };

        let mut handler = QueryHandler::new(
            filter,
            Arc::clone(&resolver),
            Arc::clone(&cache),
            Arc::clone(&counters),
            Arc::clone(&block_mode),
            store.clone(),
            Arc::clone(&local_records),
            Arc::clone(&conditional),
            config.cname_cloaking.enabled,
        );

        if let Some(ref cn) = client_names {
            handler = handler.with_client_names(Arc::clone(cn));
        }

        // Set up rate limiter if enabled
        let rate_limiter = if config.rate_limit.enabled {
            let limiter = Arc::new(RateLimiter::new(
                config.rate_limit.queries_per_second,
                config.rate_limit.burst,
            ));
            handler = handler.with_rate_limiter(Arc::clone(&limiter));
            info!(
                qps = config.rate_limit.queries_per_second,
                burst = config.rate_limit.burst,
                "rate limiting enabled"
            );
            Some(limiter)
        } else {
            None
        };

        let handler = Arc::new(handler);

        Ok(Self {
            config,
            handler,
            counters,
            blocklist,
            allowlist,
            denylist,
            allow_regex,
            deny_regex,
            cache,
            store,
            block_mode,
            resolver,
            rate_limiter,
            local_records,
            conditional,
            client_names,
            started_at: Instant::now(),
        })
    }

    pub fn counters(&self) -> &Arc<DnsCounters> {
        &self.counters
    }

    pub fn blocklist(&self) -> &Arc<BlocklistStore> {
        &self.blocklist
    }

    /// Start the DNS server (UDP + TCP + gravity + gRPC + metrics + cache eviction).
    /// Runs until Ctrl+C is received, then shuts down gracefully.
    pub async fn run(&self) -> anyhow::Result<()> {
        let udp_handler = Arc::clone(&self.handler);
        let tcp_handler = Arc::clone(&self.handler);
        let udp_addr = self.config.dns.listen_udp;
        let tcp_addr = self.config.dns.listen_tcp;

        // Force update channel for gravity
        let (force_tx, force_rx) = mpsc::channel::<()>(1);

        let gravity = GravityService::new(
            self.config.blocklist.clone(),
            Arc::clone(&self.blocklist),
            force_rx,
        );

        // Load data from store on startup
        if let Some(ref store) = self.store {
            if let Ok(domains) = store.list_allowlist().await {
                if !domains.is_empty() {
                    let mut set = ahash::AHashSet::new();
                    for d in &domains {
                        set.insert(d.clone());
                    }
                    self.allowlist.swap(set);
                    info!(count = domains.len(), "loaded allowlist from store");
                }
            }
            if let Ok(domains) = store.list_denylist().await {
                if !domains.is_empty() {
                    let mut set = ahash::AHashSet::new();
                    for d in &domains {
                        set.insert(d.clone());
                    }
                    self.denylist.swap(set);
                    info!(count = domains.len(), "loaded denylist from store");
                }
            }

            // Load regex patterns from store
            if let Ok(patterns) = store.list_deny_regex().await {
                for p in &patterns {
                    if let Err(e) = self.deny_regex.add(p) {
                        warn!(error = %e, pattern = %p, "failed to load deny regex from store");
                    }
                }
                if !patterns.is_empty() {
                    info!(count = patterns.len(), "loaded deny regex from store");
                }
            }
            if let Ok(patterns) = store.list_allow_regex().await {
                for p in &patterns {
                    if let Err(e) = self.allow_regex.add(p) {
                        warn!(error = %e, pattern = %p, "failed to load allow regex from store");
                    }
                }
                if !patterns.is_empty() {
                    info!(count = patterns.len(), "loaded allow regex from store");
                }
            }

            // Load local DNS records from store
            if let Ok(records) = store.list_local_records().await {
                for rec in &records {
                    self.local_records.add(&crate::local_dns::DnsRecordEntry {
                        domain: rec.domain.clone(),
                        record_type: rec.record_type.clone(),
                        value: rec.value.clone(),
                        ttl: rec.ttl,
                    });
                }
                if !records.is_empty() {
                    info!(count = records.len(), "loaded local DNS records from store");
                }
            }

            // Load conditional forwarding rules from store
            if let Ok(rules) = store.list_forwarding_rules().await {
                for rule in &rules {
                    if let Err(e) = self.conditional.add(&rule.domain, &rule.servers) {
                        warn!(error = %e, domain = %rule.domain, "failed to load forwarding rule from store");
                    }
                }
                if !rules.is_empty() {
                    info!(count = rules.len(), "loaded forwarding rules from store");
                }
            }
        }

        info!(
            udp = %udp_addr,
            tcp = %tcp_addr,
            "starting Guardian DNS server"
        );

        // Build gRPC service state
        let cache_for_len = Arc::clone(&self.cache);
        let cache_for_flush = Arc::clone(&self.cache);
        let state = Arc::new(ServiceState {
            blocklist: Arc::clone(&self.blocklist),
            allowlist: Arc::clone(&self.allowlist),
            denylist: Arc::clone(&self.denylist),
            counters: Arc::clone(&self.counters),
            store: self.store.clone(),
            cache_len: Arc::new(move || cache_for_len.len()),
            cache_flush: Arc::new(move || cache_for_flush.flush()),
            started_at: self.started_at,
            config: self.config.clone(),
            force_update_tx: force_tx.clone(),
            block_mode: Arc::clone(&self.block_mode),
            set_upstream: {
                let resolver = Arc::clone(&self.resolver);
                Arc::new(move |servers: &[String]| {
                    let new_resolver = UpstreamResolver::new(servers).map_err(|e| e.to_string())?;
                    resolver.store(Arc::new(new_resolver));
                    Ok(())
                })
            },
            list_local_records: {
                let lr = Arc::clone(&self.local_records);
                Arc::new(move || {
                    lr.list().into_iter().map(|r| {
                        guardian_api::services::guardian_service::LocalRecordInfo {
                            domain: r.domain,
                            record_type: r.record_type,
                            value: r.value,
                            ttl: r.ttl,
                        }
                    }).collect()
                })
            },
            add_local_record: {
                let lr = Arc::clone(&self.local_records);
                Arc::new(move |domain: &str, rtype: &str, value: &str, ttl: u32| {
                    lr.add(&crate::local_dns::DnsRecordEntry {
                        domain: domain.to_string(),
                        record_type: rtype.to_string(),
                        value: value.to_string(),
                        ttl,
                    })
                })
            },
            remove_local_record: {
                let lr = Arc::clone(&self.local_records);
                Arc::new(move |domain: &str, rtype: &str| {
                    lr.remove(domain, rtype)
                })
            },
            list_forwarding_rules: {
                let cf = Arc::clone(&self.conditional);
                Arc::new(move || {
                    cf.list().into_iter().map(|r| {
                        guardian_api::services::guardian_service::ForwardingRuleInfo {
                            domain: r.domain,
                            servers: r.servers,
                        }
                    }).collect()
                })
            },
            add_forwarding_rule: {
                let cf = Arc::clone(&self.conditional);
                Arc::new(move |domain: &str, servers: &[String]| {
                    cf.add(domain, servers)
                })
            },
            remove_forwarding_rule: {
                let cf = Arc::clone(&self.conditional);
                Arc::new(move |domain: &str| {
                    cf.remove(domain)
                })
            },
            list_deny_regex: {
                let dr = Arc::clone(&self.deny_regex);
                Arc::new(move || dr.list())
            },
            add_deny_regex: {
                let dr = Arc::clone(&self.deny_regex);
                Arc::new(move |pattern: &str| dr.add(pattern))
            },
            remove_deny_regex: {
                let dr = Arc::clone(&self.deny_regex);
                Arc::new(move |pattern: &str| dr.remove(pattern))
            },
            list_allow_regex: {
                let ar = Arc::clone(&self.allow_regex);
                Arc::new(move || ar.list())
            },
            add_allow_regex: {
                let ar = Arc::clone(&self.allow_regex);
                Arc::new(move |pattern: &str| ar.add(pattern))
            },
            remove_allow_regex: {
                let ar = Arc::clone(&self.allow_regex);
                Arc::new(move |pattern: &str| ar.remove(pattern))
            },
            list_client_names: {
                let cn = self.client_names.clone();
                Arc::new(move || {
                    cn.as_ref().map_or_else(Vec::new, |r| r.list_static())
                })
            },
            add_client_name: {
                let cn = self.client_names.clone();
                Arc::new(move |ip, name| {
                    if let Some(ref r) = cn {
                        r.add_static(ip, name);
                    }
                })
            },
            remove_client_name: {
                let cn = self.client_names.clone();
                Arc::new(move |ip| {
                    cn.as_ref().map_or(false, |r| r.remove_static(ip))
                })
            },
        });

        // Cache eviction + rate limiter cleanup + query log retention background task
        let cache_for_evict = Arc::clone(&self.cache);
        let rate_limiter_for_cleanup = self.rate_limiter.clone();
        let store_for_cleanup = self.store.clone();
        let retention_hours = self.config.store.querylog_retention_hours;
        let eviction_task = async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            let mut cleanup_counter = 0u32;
            loop {
                interval.tick().await;
                let before = cache_for_evict.len();
                cache_for_evict.evict_expired();
                let after = cache_for_evict.len();
                if before != after {
                    debug!(evicted = before - after, remaining = after, "cache eviction");
                }
                if let Some(ref limiter) = rate_limiter_for_cleanup {
                    limiter.cleanup();
                }
                // Query log retention cleanup every 10 minutes
                cleanup_counter += 1;
                if cleanup_counter >= 10 {
                    cleanup_counter = 0;
                    if retention_hours > 0 {
                        if let Some(ref store) = store_for_cleanup {
                            match store.cleanup_query_log(retention_hours).await {
                                Ok(deleted) if deleted > 0 => {
                                    info!(deleted, "query log retention cleanup");
                                }
                                Err(e) => {
                                    debug!(error = %e, "query log cleanup failed");
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        };

        // DoT listener (spawned as background task)
        if self.config.dot.enabled {
            if let Some(ref tls_config) = self.config.dot.tls {
                match crate::tls::build_tls_acceptor(tls_config) {
                    Ok(acceptor) => {
                        let dot_addr = self.config.dot.listen;
                        let dot_handler = Arc::clone(&self.handler);
                        tokio::spawn(async move {
                            if let Err(e) = crate::dot::run_dot_listener(dot_addr, dot_handler, acceptor).await {
                                warn!(error = %e, "DoT listener failed");
                            }
                        });
                        info!(dot = %self.config.dot.listen, "DoT (DNS over TLS) enabled");
                    }
                    Err(e) => {
                        warn!(error = %e, "failed to initialize DoT TLS, DoT disabled");
                    }
                }
            } else {
                warn!("DoT enabled but no TLS config provided, skipping");
            }
        }

        // DoH listener (spawned as background task)
        if self.config.doh.enabled {
            if let Some(ref tls_config) = self.config.doh.tls {
                match crate::tls::build_tls_acceptor(tls_config) {
                    Ok(acceptor) => {
                        let doh_addr = self.config.doh.listen;
                        let doh_handler = Arc::clone(&self.handler);
                        tokio::spawn(async move {
                            if let Err(e) = crate::doh::run_doh_listener(doh_addr, doh_handler, acceptor).await {
                                warn!(error = %e, "DoH listener failed");
                            }
                        });
                        info!(doh = %self.config.doh.listen, "DoH (DNS over HTTPS) enabled");
                    }
                    Err(e) => {
                        warn!(error = %e, "failed to initialize DoH TLS, DoH disabled");
                    }
                }
            } else {
                warn!("DoH enabled but no TLS config provided, skipping");
            }
        }

        // Web dashboard (spawned as background task) — serves Leptos CSR static files
        if self.config.web.enabled {
            let web_addr = self.config.web.listen;
            tokio::spawn(async move {
                if let Err(e) = guardian_web::start_web_server(web_addr).await {
                    warn!(error = %e, "web dashboard failed");
                }
            });
            info!(web = %web_addr, "web dashboard enabled");
        }

        // Prometheus metrics server (spawned as background task)
        if self.config.metrics.enabled {
            let metrics_addr = self.config.metrics.listen;
            let blocklist_for_metrics = Arc::clone(&self.blocklist);
            let cache_for_metrics = Arc::clone(&self.cache);
            let resolver_for_metrics = Arc::clone(&self.resolver);
            let metrics_state = Arc::new(MetricsState {
                counters: Arc::clone(&self.counters),
                blocklist_len: Arc::new(move || blocklist_for_metrics.len()),
                cache_len: Arc::new(move || cache_for_metrics.len()),
                started_at: self.started_at,
                upstream_stats: Arc::new(move || {
                    let resolver = resolver_for_metrics.load();
                    resolver.get_stats()
                }),
            });
            tokio::spawn(async move {
                if let Err(e) = guardian_metrics::run_metrics_server(metrics_addr, metrics_state).await {
                    warn!(error = %e, "metrics server failed");
                }
            });
        }

        // All services run concurrently; Ctrl+C triggers graceful shutdown
        let services = async {
            if self.config.api.enabled {
                let api_addr = self.config.api.listen;
                info!(api = %api_addr, "gRPC API enabled");

                tokio::try_join!(
                    udp::run_udp_listener(udp_addr, udp_handler),
                    tcp::run_tcp_listener(tcp_addr, tcp_handler),
                    async { gravity.run().await },
                    async { guardian_api::start_grpc_server(api_addr, state).await },
                    async { eviction_task.await; Ok::<(), anyhow::Error>(()) },
                )?;
            } else {
                tokio::try_join!(
                    udp::run_udp_listener(udp_addr, udp_handler),
                    tcp::run_tcp_listener(tcp_addr, tcp_handler),
                    async { gravity.run().await },
                    async { eviction_task.await; Ok::<(), anyhow::Error>(()) },
                )?;
            }
            Ok::<(), anyhow::Error>(())
        };

        tokio::select! {
            result = services => result,
            _ = tokio::signal::ctrl_c() => {
                info!("received Ctrl+C, shutting down gracefully");
                Ok(())
            }
        }
    }
}
