use std::sync::atomic::{AtomicU64, Ordering};

/// Lightweight atomic counters for DNS server metrics.
pub struct DnsCounters {
    pub total_queries: AtomicU64,
    pub blocked_queries: AtomicU64,
    pub cached_queries: AtomicU64,
    pub forwarded_queries: AtomicU64,
    pub rate_limited_queries: AtomicU64,
}

impl DnsCounters {
    pub const fn new() -> Self {
        Self {
            total_queries: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            cached_queries: AtomicU64::new(0),
            forwarded_queries: AtomicU64::new(0),
            rate_limited_queries: AtomicU64::new(0),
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

    pub fn snapshot(&self) -> CounterSnapshot {
        CounterSnapshot {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            cached_queries: self.cached_queries.load(Ordering::Relaxed),
            forwarded_queries: self.forwarded_queries.load(Ordering::Relaxed),
            rate_limited_queries: self.rate_limited_queries.load(Ordering::Relaxed),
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
}

impl CounterSnapshot {
    pub fn blocked_percentage(&self) -> f64 {
        if self.total_queries == 0 {
            0.0
        } else {
            (self.blocked_queries as f64 / self.total_queries as f64) * 100.0
        }
    }
}
