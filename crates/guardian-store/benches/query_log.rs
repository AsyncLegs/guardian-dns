use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use guardian_store::query_log::QueryLogEntry;
use guardian_store::GuardianStore;
use tokio::runtime::Runtime;

fn open_temp_store() -> GuardianStore {
    GuardianStore::open(":memory:").expect("failed to open in-memory SQLite")
}

fn sample_entry(i: usize) -> QueryLogEntry {
    let actions = ["allowed", "blocked", "cached", "blocked_cname"];
    let clients = [
        "192.168.1.10:12345",
        "192.168.1.20:23456",
        "192.168.1.30:34567",
        "10.0.0.5:45678",
    ];
    QueryLogEntry {
        timestamp: 1_700_000_000 + (i as u64) * 60,
        domain: format!("domain-{}.example.com", i % 500),
        query_type: if i % 5 == 0 { "AAAA" } else { "A" }.to_string(),
        client_addr: clients[i % clients.len()].to_string(),
        action: actions[i % actions.len()].to_string(),
        upstream: if i % 3 == 0 {
            Some("8.8.8.8:53".to_string())
        } else {
            None
        },
        client_name: None,
    }
}

fn seed_entries(rt: &Runtime, store: &GuardianStore, count: usize) {
    rt.block_on(async {
        for i in 0..count {
            store.log_query(&sample_entry(i)).await.unwrap();
        }
    });
}

fn bench_log_query_single(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let store = open_temp_store();

    let entry = sample_entry(0);
    let mut group = c.benchmark_group("query_log");
    group.bench_function("log_query_single", |b| {
        b.to_async(&rt).iter(|| store.log_query(&entry))
    });
    group.finish();
}

fn bench_list_query_log(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("query_log/list");

    for &count in &[100, 1_000, 10_000] {
        let store = open_temp_store();
        seed_entries(&rt, &store, count);
        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &count,
            |b, &count| {
                b.to_async(&rt).iter(|| store.list_query_log(count))
            },
        );
    }

    group.finish();
}

fn bench_get_analytics(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("analytics/get_analytics");

    for &count in &[100, 1_000, 10_000] {
        let store = open_temp_store();
        seed_entries(&rt, &store, count);
        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &count,
            |b, &count| {
                b.to_async(&rt).iter(|| store.get_analytics(count))
            },
        );
    }

    group.finish();
}

fn bench_cleanup_noop(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let store = open_temp_store();

    let mut group = c.benchmark_group("query_log");
    group.bench_function("cleanup_noop", |b| {
        b.to_async(&rt).iter(|| store.cleanup_query_log(0))
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_log_query_single,
    bench_list_query_log,
    bench_get_analytics,
    bench_cleanup_noop
);
criterion_main!(benches);
