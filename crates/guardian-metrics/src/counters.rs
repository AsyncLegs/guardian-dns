use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;

/// Bucket boundaries in microseconds for query latency histogram.
const LATENCY_BUCKET_BOUNDS: [u64; 8] = [
    100,      // 100μs
    500,      // 500μs
    1_000,    // 1ms
    5_000,    // 5ms
    10_000,   // 10ms
    50_000,   // 50ms
    100_000,  // 100ms
    500_000,  // 500ms
];

/// Lightweight atomic counters for DNS server metrics.
pub struct DnsCounters {
    pub total_queries: AtomicU64,
    pub blocked_queries: AtomicU64,
    pub cached_queries: AtomicU64,
    pub forwarded_queries: AtomicU64,
    pub rate_limited_queries: AtomicU64,

    // Latency histogram: 8 finite buckets + 1 +Inf bucket
    pub latency_buckets: [AtomicU64; 9],
    pub latency_sum: AtomicU64,   // sum in microseconds
    pub latency_count: AtomicU64,

    // Query type distribution
    pub query_types: DashMap<String, AtomicU64>,
}

impl DnsCounters {
    pub fn new() -> Self {
        Self {
            total_queries: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            cached_queries: AtomicU64::new(0),
            forwarded_queries: AtomicU64::new(0),
            rate_limited_queries: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            query_types: DashMap::new(),
        }
    }

    pub fn inc_total(&self) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_blocked(&self) {
        self.blocked_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cached(&self) {
        self.cached_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_forwarded(&self) {
        self.forwarded_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_queries.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a query latency observation in microseconds.
    pub fn observe_latency(&self, micros: u64) {
        self.latency_sum.fetch_add(micros, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        // Increment all buckets where micros <= bound (cumulative histogram)
        for (i, &bound) in LATENCY_BUCKET_BOUNDS.iter().enumerate() {
            if micros <= bound {
                self.latency_buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        // +Inf bucket always gets incremented
        self.latency_buckets[8].fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the counter for a specific query type (e.g., "A", "AAAA").
    pub fn inc_query_type(&self, qtype: &str) {
        if let Some(counter) = self.query_types.get(qtype) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            self.query_types
                .entry(qtype.to_string())
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> CounterSnapshot {
        let mut latency_buckets = [0u64; 9];
        for (i, b) in self.latency_buckets.iter().enumerate() {
            latency_buckets[i] = b.load(Ordering::Relaxed);
        }

        let mut query_types = Vec::new();
        for entry in self.query_types.iter() {
            query_types.push((entry.key().clone(), entry.value().load(Ordering::Relaxed)));
        }
        query_types.sort_by(|a, b| b.1.cmp(&a.1));

        CounterSnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            cached_queries: self.cached_queries.load(Ordering::Relaxed),
            forwarded_queries: self.forwarded_queries.load(Ordering::Relaxed),
            rate_limited_queries: self.rate_limited_queries.load(Ordering::Relaxed),
            latency_buckets,
            latency_sum_micros: self.latency_sum.load(Ordering::Relaxed),
            latency_count: self.latency_count.load(Ordering::Relaxed),
            query_types,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CounterSnapshot {
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cached_queries: u64,
    pub forwarded_queries: u64,
    pub rate_limited_queries: u64,
    pub latency_buckets: [u64; 9],
    pub latency_sum_micros: u64,
    pub latency_count: u64,
    pub query_types: Vec<(String, u64)>,
}

impl CounterSnapshot {
    pub fn blocked_percentage(&self) -> f64 {
        if self.total_queries == 0 {
            0.0
        } else {
            (self.blocked_queries as f64 / self.total_queries as f64) * 100.0
        }
    }

    /// Average latency in milliseconds.
    pub fn avg_latency_ms(&self) -> f64 {
        if self.latency_count == 0 {
            0.0
        } else {
            (self.latency_sum_micros as f64 / self.latency_count as f64) / 1000.0
        }
    }
}

/// Bucket boundaries in seconds for Prometheus output.
pub const LATENCY_BUCKET_LE: [&str; 8] = [
    "0.0001", "0.0005", "0.001", "0.005", "0.01", "0.05", "0.1", "0.5",
];

/// Per-upstream server statistics.
#[derive(Debug, Clone)]
pub struct UpstreamStats {
    pub queries: u64,
    pub errors: u64,
    pub latency_sum_micros: u64,
    pub latency_count: u64,
}
