use std::fmt::Write;

use crate::counters::{UpstreamStats, LATENCY_BUCKET_LE};
use crate::CounterSnapshot;

/// Render metrics in Prometheus text exposition format.
pub fn render_prometheus(
    snap: &CounterSnapshot,
    blocklist_size: u64,
    cache_size: u64,
    uptime_secs: u64,
    upstream_stats: &[(String, UpstreamStats)],
) -> String {
    let mut out = String::with_capacity(2048);

    write_counter(&mut out, "guardian_dns_queries_total", "Total DNS queries received", snap.total_queries);
    write_counter(&mut out, "guardian_dns_queries_blocked", "DNS queries blocked by filter", snap.blocked_queries);
    write_counter(&mut out, "guardian_dns_queries_cached", "DNS queries served from cache", snap.cached_queries);
    write_counter(&mut out, "guardian_dns_queries_forwarded", "DNS queries forwarded to upstream", snap.forwarded_queries);
    write_counter(&mut out, "guardian_dns_queries_rate_limited", "DNS queries dropped by rate limiter", snap.rate_limited_queries);

    write_gauge(&mut out, "guardian_dns_blocked_percentage", "Percentage of queries blocked", snap.blocked_percentage());
    write_gauge(&mut out, "guardian_dns_blocklist_size", "Number of domains in blocklist", blocklist_size as f64);
    write_gauge(&mut out, "guardian_dns_cache_size", "Number of entries in response cache", cache_size as f64);
    write_gauge(&mut out, "guardian_dns_uptime_seconds", "Server uptime in seconds", uptime_secs as f64);

    // Latency histogram
    write_histogram(&mut out, snap);

    // Per-upstream metrics
    if !upstream_stats.is_empty() {
        write_upstream_metrics(&mut out, upstream_stats);
    }

    // Query type distribution
    if !snap.query_types.is_empty() {
        write_query_type_metrics(&mut out, &snap.query_types);
    }

    out
}

fn write_histogram(out: &mut String, snap: &CounterSnapshot) {
    let _ = writeln!(out, "# HELP guardian_dns_query_duration_seconds DNS query processing duration");
    let _ = writeln!(out, "# TYPE guardian_dns_query_duration_seconds histogram");
    for (i, le) in LATENCY_BUCKET_LE.iter().enumerate() {
        let _ = writeln!(out, "guardian_dns_query_duration_seconds_bucket{{le=\"{le}\"}} {}", snap.latency_buckets[i]);
    }
    let _ = writeln!(out, "guardian_dns_query_duration_seconds_bucket{{le=\"+Inf\"}} {}", snap.latency_buckets[8]);
    let sum_secs = snap.latency_sum_micros as f64 / 1_000_000.0;
    let _ = writeln!(out, "guardian_dns_query_duration_seconds_sum {sum_secs}");
    let _ = writeln!(out, "guardian_dns_query_duration_seconds_count {}", snap.latency_count);
}

fn write_upstream_metrics(out: &mut String, stats: &[(String, UpstreamStats)]) {
    let _ = writeln!(out, "# HELP guardian_dns_upstream_queries_total Total queries sent to upstream server");
    let _ = writeln!(out, "# TYPE guardian_dns_upstream_queries_total counter");
    for (server, s) in stats {
        let _ = writeln!(out, "guardian_dns_upstream_queries_total{{server=\"{server}\"}} {}", s.queries);
    }

    let _ = writeln!(out, "# HELP guardian_dns_upstream_errors_total Total errors from upstream server");
    let _ = writeln!(out, "# TYPE guardian_dns_upstream_errors_total counter");
    for (server, s) in stats {
        let _ = writeln!(out, "guardian_dns_upstream_errors_total{{server=\"{server}\"}} {}", s.errors);
    }

    let _ = writeln!(out, "# HELP guardian_dns_upstream_latency_seconds_sum Sum of upstream query latencies");
    let _ = writeln!(out, "# TYPE guardian_dns_upstream_latency_seconds_sum counter");
    for (server, s) in stats {
        let sum_secs = s.latency_sum_micros as f64 / 1_000_000.0;
        let _ = writeln!(out, "guardian_dns_upstream_latency_seconds_sum{{server=\"{server}\"}} {sum_secs}");
    }
}

fn write_query_type_metrics(out: &mut String, query_types: &[(String, u64)]) {
    let _ = writeln!(out, "# HELP guardian_dns_queries_by_type DNS queries by query type");
    let _ = writeln!(out, "# TYPE guardian_dns_queries_by_type counter");
    for (qtype, count) in query_types {
        let _ = writeln!(out, "guardian_dns_queries_by_type{{type=\"{qtype}\"}} {count}");
    }
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}

fn write_gauge(out: &mut String, name: &str, help: &str, value: f64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_prometheus() {
        let snap = CounterSnapshot {
            total_queries: 100,
            blocked_queries: 25,
            cached_queries: 30,
            forwarded_queries: 45,
            rate_limited_queries: 0,
            latency_buckets: [10, 20, 30, 40, 50, 60, 70, 80, 100],
            latency_sum_micros: 500_000,
            latency_count: 100,
            query_types: vec![("A".to_string(), 80), ("AAAA".to_string(), 20)],
        };
        let output = render_prometheus(&snap, 50000, 128, 3600, &[]);
        assert!(output.contains("guardian_dns_queries_total 100"));
        assert!(output.contains("guardian_dns_queries_blocked 25"));
        assert!(output.contains("guardian_dns_blocklist_size 50000"));
        assert!(output.contains("# TYPE guardian_dns_queries_total counter"));
        assert!(output.contains("# TYPE guardian_dns_blocklist_size gauge"));
        assert!(output.contains("guardian_dns_query_duration_seconds_bucket{le=\"0.0001\"} 10"));
        assert!(output.contains("guardian_dns_query_duration_seconds_bucket{le=\"+Inf\"} 100"));
        assert!(output.contains("guardian_dns_query_duration_seconds_sum 0.5"));
        assert!(output.contains("guardian_dns_query_duration_seconds_count 100"));
        assert!(output.contains("guardian_dns_queries_by_type{type=\"A\"} 80"));
    }

    #[test]
    fn test_render_upstream_metrics() {
        let snap = CounterSnapshot {
            total_queries: 10,
            blocked_queries: 0,
            cached_queries: 0,
            forwarded_queries: 10,
            rate_limited_queries: 0,
            latency_buckets: [0; 9],
            latency_sum_micros: 0,
            latency_count: 0,
            query_types: vec![],
        };
        let upstream = vec![
            ("1.1.1.1:53".to_string(), UpstreamStats {
                queries: 10,
                errors: 1,
                latency_sum_micros: 50_000,
                latency_count: 10,
            }),
        ];
        let output = render_prometheus(&snap, 0, 0, 0, &upstream);
        assert!(output.contains("guardian_dns_upstream_queries_total{server=\"1.1.1.1:53\"} 10"));
        assert!(output.contains("guardian_dns_upstream_errors_total{server=\"1.1.1.1:53\"} 1"));
    }
}
