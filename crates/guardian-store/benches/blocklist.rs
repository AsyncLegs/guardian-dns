use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use guardian_store::GuardianStore;
use tokio::runtime::Runtime;

fn open_temp_store() -> GuardianStore {
    GuardianStore::open(":memory:").expect("failed to open in-memory SQLite")
}

fn generate_domains(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("subdomain-{}.tracker-{}.ads.example.com", i, i % 100))
        .collect()
}

fn bench_save_domains(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("blocklist/save_domains");

    for &count in &[10_000, 100_000] {
        let store = open_temp_store();
        let domains = generate_domains(count);
        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &domains,
            |b, domains| {
                b.to_async(&rt)
                    .iter(|| store.save_blocklist_domains(domains))
            },
        );
    }

    group.finish();
}

fn bench_load_domains(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("blocklist/load_domains");

    for &count in &[10_000, 100_000] {
        let store = open_temp_store();
        let domains = generate_domains(count);
        rt.block_on(store.save_blocklist_domains(&domains)).unwrap();

        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &count,
            |b, _| {
                b.to_async(&rt)
                    .iter(|| store.load_blocklist_domains())
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_save_domains, bench_load_domains);
criterion_main!(benches);
