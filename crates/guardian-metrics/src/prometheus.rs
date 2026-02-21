use std::fmt::Write;

use crate::CounterSnapshot;

/// Render metrics in Prometheus text exposition format.
pub fn render_prometheus(
    snap: &CounterSnapshot,
    blocklist_size: u64,
    cache_size: u64,
    uptime_secs: u64,
) -> String {
    let mut out = String::with_capacity(1024);

    write_counter(&mut out, "guardian_dns_queries_total", "Total DNS queries received", snap.total_queries);
    write_counter(&mut out, "guardian_dns_queries_blocked", "DNS queries blocked by filter", snap.blocked_queries);
    write_counter(&mut out, "guardian_dns_queries_cached", "DNS queries served from cache", snap.cached_queries);
    write_counter(&mut out, "guardian_dns_queries_forwarded", "DNS queries forwarded to upstream", snap.forwarded_queries);
    write_counter(&mut out, "guardian_dns_queries_rate_limited", "DNS queries dropped by rate limiter", snap.rate_limited_queries);

    write_gauge(&mut out, "guardian_dns_blocked_percentage", "Percentage of queries blocked", snap.blocked_percentage());
    write_gauge(&mut out, "guardian_dns_blocklist_size", "Number of domains in blocklist", blocklist_size as f64);
    write_gauge(&mut out, "guardian_dns_cache_size", "Number of entries in response cache", cache_size as f64);
    write_gauge(&mut out, "guardian_dns_uptime_seconds", "Server uptime in seconds", uptime_secs as f64);

    out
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
        };
        let output = render_prometheus(&snap, 50000, 128, 3600);
        assert!(output.contains("guardian_dns_queries_total 100"));
        assert!(output.contains("guardian_dns_queries_blocked 25"));
        assert!(output.contains("guardian_dns_blocklist_size 50000"));
        assert!(output.contains("# TYPE guardian_dns_queries_total counter"));
        assert!(output.contains("# TYPE guardian_dns_blocklist_size gauge"));
    }
}
