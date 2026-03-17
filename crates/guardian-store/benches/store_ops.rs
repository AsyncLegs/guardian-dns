use criterion::{criterion_group, criterion_main, Criterion};
use guardian_store::GuardianStore;
use tokio::runtime::Runtime;

fn open_temp_store() -> GuardianStore {
    GuardianStore::open(":memory:").expect("failed to open in-memory SQLite")
}

fn bench_insert_query_log(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let store = open_temp_store();

    let entry = guardian_store::query_log::QueryLogEntry {
        timestamp: 1_700_000_000,
        domain: "tracker.ads.example.com".to_string(),
        query_type: "A".to_string(),
        client_addr: "192.168.1.42:51234".to_string(),
        action: "blocked".to_string(),
        upstream: Some("8.8.8.8:53".to_string()),
        client_name: None,
    };

    let mut group = c.benchmark_group("sqlite");
    group.bench_function("insert_query_log", |b| {
        b.to_async(&rt).iter(|| store.log_query(&entry))
    });
    group.finish();
}

fn bench_list_query_log(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let store = open_temp_store();

    // Seed 1000 entries
    rt.block_on(async {
        for i in 0..1000 {
            let entry = guardian_store::query_log::QueryLogEntry {
                timestamp: 1_700_000_000 + i,
                domain: format!("domain-{}.example.com", i % 100),
                query_type: "A".to_string(),
                client_addr: "192.168.1.10:12345".to_string(),
                action: "allowed".to_string(),
                upstream: None,
                client_name: None,
            };
            store.log_query(&entry).await.unwrap();
        }
    });

    let mut group = c.benchmark_group("sqlite");
    group.bench_function("list_query_log_100", |b| {
        b.to_async(&rt).iter(|| store.list_query_log(100))
    });
    group.finish();
}

fn bench_allowlist_ops(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let store = open_temp_store();

    let mut group = c.benchmark_group("sqlite/allowlist");
    group.bench_function("add", |b| {
        b.to_async(&rt)
            .iter(|| store.add_to_allowlist("test.example.com"))
    });

    // Seed some entries for list benchmark
    rt.block_on(async {
        for i in 0..100 {
            store
                .add_to_allowlist(&format!("domain-{}.example.com", i))
                .await
                .unwrap();
        }
    });

    group.bench_function("list_100", |b| {
        b.to_async(&rt).iter(|| store.list_allowlist())
    });
    group.finish();
}

criterion_group!(benches, bench_insert_query_log, bench_list_query_log, bench_allowlist_ops);
criterion_main!(benches);
