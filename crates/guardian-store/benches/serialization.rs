use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use guardian_core::config::{BlocklistSource, SourceFormat};
use guardian_store::local_repo::PersistedLocalRecord;
use guardian_store::query_log::QueryLogEntry;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn sample_query_log_entry() -> QueryLogEntry {
    QueryLogEntry {
        timestamp: 1_700_000_000,
        domain: "tracker.ads.example.com".to_string(),
        query_type: "A".to_string(),
        client_addr: "192.168.1.42:51234".to_string(),
        action: "blocked".to_string(),
        upstream: Some("8.8.8.8:53".to_string()),
        client_name: Some("living-room-tv".to_string()),
    }
}

fn sample_local_record() -> PersistedLocalRecord {
    PersistedLocalRecord {
        domain: "nas.home.local".to_string(),
        record_type: "A".to_string(),
        value: "192.168.1.100".to_string(),
        ttl: 3600,
    }
}

fn sample_blocklist_source() -> BlocklistSource {
    BlocklistSource {
        name: "adaway".to_string(),
        url: "https://adaway.org/hosts.txt".to_string(),
        format: SourceFormat::Hosts,
    }
}

fn generate_domains(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("subdomain-{}.tracker-{}.ads.example.com", i, i % 100))
        .collect()
}

fn generate_entries(count: usize) -> Vec<QueryLogEntry> {
    let actions = ["allowed", "blocked", "cached", "blocked_cname"];
    let clients = [
        "192.168.1.10:12345",
        "192.168.1.20:23456",
        "192.168.1.30:34567",
        "10.0.0.5:45678",
    ];
    (0..count)
        .map(|i| QueryLogEntry {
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
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Analytics aggregation (pure CPU, no I/O)
// ---------------------------------------------------------------------------

fn aggregate_analytics(entries: &[QueryLogEntry]) {
    let mut blocked_domains: HashMap<String, u64> = HashMap::new();
    let mut clients: HashMap<String, u64> = HashMap::new();
    let mut time_buckets: HashMap<u64, (u64, u64)> = HashMap::new();
    let mut total_queries: u64 = 0;
    let mut total_blocked: u64 = 0;

    for entry in entries {
        total_queries += 1;
        let client = entry
            .client_addr
            .split(':')
            .next()
            .unwrap_or(&entry.client_addr)
            .to_string();
        *clients.entry(client).or_default() += 1;

        let is_blocked = entry.action == "blocked" || entry.action == "blocked_cname";
        if is_blocked {
            total_blocked += 1;
            *blocked_domains.entry(entry.domain.clone()).or_default() += 1;
        }
        let hour = entry.timestamp / 3600 * 3600;
        let bucket = time_buckets.entry(hour).or_insert((0, 0));
        bucket.0 += 1;
        if is_blocked {
            bucket.1 += 1;
        }
    }

    // Sort top blocked
    let mut top_blocked: Vec<_> = blocked_domains.into_iter().collect();
    top_blocked.sort_by(|a, b| b.1.cmp(&a.1));
    top_blocked.truncate(10);

    // Sort top clients
    let mut top_clients: Vec<_> = clients.into_iter().collect();
    top_clients.sort_by(|a, b| b.1.cmp(&a.1));
    top_clients.truncate(10);

    black_box((total_queries, total_blocked, top_blocked, top_clients, time_buckets));
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

fn bench_serialize(c: &mut Criterion) {
    let mut group = c.benchmark_group("serialize");

    // Single-struct benchmarks
    let entry = sample_query_log_entry();
    group.bench_function("query_log_entry", |b| {
        b.iter(|| serde_json::to_vec(black_box(&entry)).unwrap())
    });

    let record = sample_local_record();
    group.bench_function("local_record", |b| {
        b.iter(|| serde_json::to_vec(black_box(&record)).unwrap())
    });

    let source = sample_blocklist_source();
    group.bench_function("blocklist_source", |b| {
        b.iter(|| serde_json::to_vec(black_box(&source)).unwrap())
    });

    // Domain list benchmarks
    for &count in &[10_000, 100_000, 500_000] {
        let domains = generate_domains(count);
        group.bench_with_input(
            BenchmarkId::new("domain_list", count),
            &domains,
            |b, domains| b.iter(|| serde_json::to_vec(black_box(domains)).unwrap()),
        );
    }

    group.finish();
}

fn bench_deserialize(c: &mut Criterion) {
    let mut group = c.benchmark_group("deserialize");

    // Single-struct benchmarks
    let entry_json = serde_json::to_vec(&sample_query_log_entry()).unwrap();
    group.bench_function("query_log_entry", |b| {
        b.iter(|| serde_json::from_slice::<QueryLogEntry>(black_box(&entry_json)).unwrap())
    });

    let record_json = serde_json::to_vec(&sample_local_record()).unwrap();
    group.bench_function("local_record", |b| {
        b.iter(|| serde_json::from_slice::<PersistedLocalRecord>(black_box(&record_json)).unwrap())
    });

    let source_json = serde_json::to_vec(&sample_blocklist_source()).unwrap();
    group.bench_function("blocklist_source", |b| {
        b.iter(|| serde_json::from_slice::<BlocklistSource>(black_box(&source_json)).unwrap())
    });

    // Domain list benchmarks
    for &count in &[10_000, 100_000, 500_000] {
        let domains = generate_domains(count);
        let json = serde_json::to_vec(&domains).unwrap();
        group.bench_with_input(BenchmarkId::new("domain_list", count), &json, |b, json| {
            b.iter(|| serde_json::from_slice::<Vec<String>>(black_box(json)).unwrap())
        });
    }

    group.finish();
}

fn bench_analytics_aggregation(c: &mut Criterion) {
    let mut group = c.benchmark_group("analytics/aggregation_only");

    for &count in &[100, 1_000, 10_000] {
        let entries = generate_entries(count);
        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &entries,
            |b, entries| b.iter(|| aggregate_analytics(black_box(entries))),
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_serialize,
    bench_deserialize,
    bench_analytics_aggregation
);
criterion_main!(benches);
