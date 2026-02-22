use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use tokio::sync::mpsc;
use tonic::transport::Channel;

use guardian_api::proto::guardian_service_client::GuardianServiceClient;
use guardian_api::proto::*;
use guardian_api::services::guardian_service::ServiceState;
use guardian_core::config::BlockMode;
use guardian_filter::{BlocklistStore, DomainSet};
use guardian_metrics::DnsCounters;

fn test_config() -> guardian_core::GuardianConfig {
    guardian_core::GuardianConfig {
        dns: guardian_core::config::DnsConfig {
            listen_udp: "127.0.0.1:5353".parse().unwrap(),
            listen_tcp: "127.0.0.1:5353".parse().unwrap(),
        },
        upstream: guardian_core::config::UpstreamConfig {
            servers: vec!["1.1.1.1:53".into()],
        },
        blocking: guardian_core::config::BlockingConfig {
            mode: BlockMode::Null,
        },
        blocklist: guardian_core::config::BlocklistConfig {
            file: None,
            sources: vec![],
            refresh_interval_secs: 86400,
        },
        store: Default::default(),
        api: Default::default(),
        metrics: Default::default(),
        rate_limit: Default::default(),
        web: Default::default(),
        dot: Default::default(),
        doh: Default::default(),
        local_dns: vec![],
        conditional_forwarding: vec![],
        cname_cloaking: Default::default(),
        client_names: Default::default(),
    }
}

/// Start a test gRPC server on a random port, return the client.
async fn start_test_server() -> GuardianServiceClient<Channel> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let blocklist = Arc::new(BlocklistStore::new());
    let allowlist = Arc::new(DomainSet::new());
    let denylist = Arc::new(DomainSet::new());
    let counters = Arc::new(DnsCounters::new());
    let (force_tx, _force_rx) = mpsc::channel(1);
    let block_mode = Arc::new(ArcSwap::new(Arc::new(BlockMode::Null)));

    // Shared state for local records (simple Vec behind mutex)
    let local_records: Arc<std::sync::Mutex<Vec<guardian_api::services::guardian_service::LocalRecordInfo>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let lr_list = Arc::clone(&local_records);
    let lr_add = Arc::clone(&local_records);
    let lr_remove = Arc::clone(&local_records);

    // Shared state for forwarding rules
    let fwd_rules: Arc<std::sync::Mutex<Vec<guardian_api::services::guardian_service::ForwardingRuleInfo>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let fwd_list = Arc::clone(&fwd_rules);
    let fwd_add = Arc::clone(&fwd_rules);
    let fwd_remove = Arc::clone(&fwd_rules);

    // Regex sets
    let deny_regex = Arc::new(guardian_filter::RegexSet::new());
    let allow_regex = Arc::new(guardian_filter::RegexSet::new());
    let dr_list = Arc::clone(&deny_regex);
    let dr_add = Arc::clone(&deny_regex);
    let dr_remove = Arc::clone(&deny_regex);
    let ar_list = Arc::clone(&allow_regex);
    let ar_add = Arc::clone(&allow_regex);
    let ar_remove = Arc::clone(&allow_regex);

    // Client names
    let client_names: Arc<std::sync::Mutex<Vec<(IpAddr, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let cn_list = Arc::clone(&client_names);
    let cn_add = Arc::clone(&client_names);
    let cn_remove = Arc::clone(&client_names);

    let cache_size = Arc::new(std::sync::atomic::AtomicUsize::new(5));
    let cs = Arc::clone(&cache_size);
    let cs_flush = Arc::clone(&cache_size);

    let state = Arc::new(ServiceState {
        blocklist,
        allowlist,
        denylist,
        counters,
        store: None,
        cache_len: Arc::new(move || cs.load(std::sync::atomic::Ordering::Relaxed)),
        cache_flush: Arc::new(move || {
            cs_flush.store(0, std::sync::atomic::Ordering::Relaxed);
        }),
        started_at: Instant::now(),
        config: test_config(),
        force_update_tx: force_tx,
        block_mode,
        set_upstream: Arc::new(|_servers: &[String]| Ok(())),
        list_local_records: Arc::new(move || lr_list.lock().unwrap().clone()),
        add_local_record: Arc::new(move |domain: &str, rtype: &str, value: &str, ttl: u32| {
            lr_add.lock().unwrap().push(
                guardian_api::services::guardian_service::LocalRecordInfo {
                    domain: domain.to_string(),
                    record_type: rtype.to_string(),
                    value: value.to_string(),
                    ttl,
                },
            );
            true
        }),
        remove_local_record: Arc::new(move |domain: &str, rtype: &str| {
            let mut recs = lr_remove.lock().unwrap();
            let before = recs.len();
            recs.retain(|r| !(r.domain == domain && r.record_type == rtype));
            recs.len() < before
        }),
        list_forwarding_rules: Arc::new(move || fwd_list.lock().unwrap().clone()),
        add_forwarding_rule: Arc::new(move |domain: &str, servers: &[String]| {
            fwd_add.lock().unwrap().push(
                guardian_api::services::guardian_service::ForwardingRuleInfo {
                    domain: domain.to_string(),
                    servers: servers.to_vec(),
                },
            );
            Ok(())
        }),
        remove_forwarding_rule: Arc::new(move |domain: &str| {
            let mut rules = fwd_remove.lock().unwrap();
            let before = rules.len();
            rules.retain(|r| r.domain != domain);
            rules.len() < before
        }),
        list_deny_regex: Arc::new(move || dr_list.list()),
        add_deny_regex: Arc::new(move |pattern: &str| dr_add.add(pattern)),
        remove_deny_regex: Arc::new(move |pattern: &str| dr_remove.remove(pattern)),
        list_allow_regex: Arc::new(move || ar_list.list()),
        add_allow_regex: Arc::new(move |pattern: &str| ar_add.add(pattern)),
        remove_allow_regex: Arc::new(move |pattern: &str| ar_remove.remove(pattern)),
        list_client_names: Arc::new(move || cn_list.lock().unwrap().clone()),
        add_client_name: Arc::new(move |ip: IpAddr, name: String| {
            cn_add.lock().unwrap().push((ip, name));
        }),
        remove_client_name: Arc::new(move |ip: &IpAddr| {
            let mut names = cn_remove.lock().unwrap();
            let before = names.len();
            names.retain(|(i, _)| i != ip);
            names.len() < before
        }),
    });

    let service = guardian_api::services::GuardianServiceImpl::new(Arc::clone(&state));
    let server = guardian_api::proto::guardian_service_server::GuardianServiceServer::new(service);

    // Drop the listener and use serve() with the addr directly
    drop(listener);

    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(server)
            .serve(addr)
            .await
            .unwrap();
    });

    // Wait briefly for server to start
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let channel = Channel::from_shared(format!("http://{}", addr))
        .unwrap()
        .connect()
        .await
        .unwrap();
    GuardianServiceClient::new(channel)
}

#[tokio::test]
async fn test_get_status() {
    let mut client = start_test_server().await;
    let resp = client.get_status(Empty {}).await.unwrap().into_inner();

    assert!(!resp.version.is_empty());
    assert!(resp.uptime_secs < 5); // just started
    assert_eq!(resp.block_mode, "null");
}

#[tokio::test]
async fn test_get_metrics() {
    let mut client = start_test_server().await;
    let resp = client.get_metrics(Empty {}).await.unwrap().into_inner();

    assert_eq!(resp.total_queries, 0);
    assert_eq!(resp.blocked_queries, 0);
}

#[tokio::test]
async fn test_allowlist_crud() {
    let mut client = start_test_server().await;

    // Initially empty
    let list = client.list_allowlist(Empty {}).await.unwrap().into_inner();
    assert!(list.domains.is_empty());

    // Add
    client
        .add_to_allowlist(DomainRequest {
            domain: "example.com".into(),
        })
        .await
        .unwrap();

    // List — should contain
    let list = client.list_allowlist(Empty {}).await.unwrap().into_inner();
    assert!(list.domains.contains(&"example.com".to_string()));

    // Remove
    client
        .remove_from_allowlist(DomainRequest {
            domain: "example.com".into(),
        })
        .await
        .unwrap();

    // List — should be empty
    let list = client.list_allowlist(Empty {}).await.unwrap().into_inner();
    assert!(!list.domains.contains(&"example.com".to_string()));
}

#[tokio::test]
async fn test_denylist_crud() {
    let mut client = start_test_server().await;

    let list = client.list_denylist(Empty {}).await.unwrap().into_inner();
    assert!(list.domains.is_empty());

    client
        .add_to_denylist(DomainRequest {
            domain: "evil.com".into(),
        })
        .await
        .unwrap();

    let list = client.list_denylist(Empty {}).await.unwrap().into_inner();
    assert!(list.domains.contains(&"evil.com".to_string()));

    client
        .remove_from_denylist(DomainRequest {
            domain: "evil.com".into(),
        })
        .await
        .unwrap();

    let list = client.list_denylist(Empty {}).await.unwrap().into_inner();
    assert!(list.domains.is_empty());
}

#[tokio::test]
async fn test_deny_regex_crud() {
    let mut client = start_test_server().await;

    let list = client.list_deny_regex(Empty {}).await.unwrap().into_inner();
    assert!(list.patterns.is_empty());

    client
        .add_deny_regex(PatternRequest {
            pattern: ".*tracking.*".into(),
        })
        .await
        .unwrap();

    let list = client.list_deny_regex(Empty {}).await.unwrap().into_inner();
    assert_eq!(list.patterns.len(), 1);
    assert!(list.patterns.contains(&".*tracking.*".to_string()));

    client
        .remove_deny_regex(PatternRequest {
            pattern: ".*tracking.*".into(),
        })
        .await
        .unwrap();

    let list = client.list_deny_regex(Empty {}).await.unwrap().into_inner();
    assert!(list.patterns.is_empty());
}

#[tokio::test]
async fn test_local_records_crud() {
    let mut client = start_test_server().await;

    let list = client
        .list_local_records(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert!(list.records.is_empty());

    client
        .add_local_record(AddLocalRecordRequest {
            domain: "myhost.local".into(),
            record_type: "A".into(),
            value: "192.168.1.100".into(),
            ttl: 300,
        })
        .await
        .unwrap();

    let list = client
        .list_local_records(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.records.len(), 1);
    assert_eq!(list.records[0].domain, "myhost.local");

    client
        .remove_local_record(RemoveLocalRecordRequest {
            domain: "myhost.local".into(),
            record_type: "A".into(),
        })
        .await
        .unwrap();

    let list = client
        .list_local_records(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert!(list.records.is_empty());
}

#[tokio::test]
async fn test_forwarding_rules_crud() {
    let mut client = start_test_server().await;

    let list = client
        .list_forwarding_rules(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert!(list.rules.is_empty());

    client
        .add_forwarding_rule(AddForwardingRuleRequest {
            domain: "local".into(),
            servers: vec!["192.168.1.1:53".into()],
        })
        .await
        .unwrap();

    let list = client
        .list_forwarding_rules(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.rules.len(), 1);
    assert_eq!(list.rules[0].domain, "local");

    client
        .remove_forwarding_rule(RemoveForwardingRuleRequest {
            domain: "local".into(),
        })
        .await
        .unwrap();

    let list = client
        .list_forwarding_rules(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert!(list.rules.is_empty());
}

#[tokio::test]
async fn test_cache_flush() {
    let mut client = start_test_server().await;

    // Cache starts with 5 entries (mock)
    let stats = client
        .get_cache_stats(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stats.entries, 5);

    // Flush
    client.flush_cache(Empty {}).await.unwrap();

    // Cache should be 0
    let stats = client
        .get_cache_stats(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stats.entries, 0);
}

#[tokio::test]
async fn test_block_mode_change() {
    let mut client = start_test_server().await;

    // Default is null
    let config = client.get_config(Empty {}).await.unwrap().into_inner();
    assert_eq!(config.block_mode, "null");

    // Change to nxdomain
    client
        .set_block_mode(SetBlockModeRequest {
            mode: "nxdomain".into(),
        })
        .await
        .unwrap();

    let config = client.get_config(Empty {}).await.unwrap().into_inner();
    assert_eq!(config.block_mode, "nxdomain");

    // Change back to null
    client
        .set_block_mode(SetBlockModeRequest {
            mode: "null".into(),
        })
        .await
        .unwrap();

    let config = client.get_config(Empty {}).await.unwrap().into_inner();
    assert_eq!(config.block_mode, "null");

    // Invalid mode should fail
    let result = client
        .set_block_mode(SetBlockModeRequest {
            mode: "invalid".into(),
        })
        .await;
    assert!(result.is_err());
}
