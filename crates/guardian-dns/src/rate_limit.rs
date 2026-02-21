use dashmap::DashMap;
use std::net::IpAddr;
use std::time::Instant;

/// Per-client-IP token bucket rate limiter.
pub struct RateLimiter {
    buckets: DashMap<IpAddr, TokenBucket>,
    rate: f64,   // tokens per second
    burst: u32,  // max tokens
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl RateLimiter {
    pub fn new(queries_per_second: u32, burst: u32) -> Self {
        Self {
            buckets: DashMap::new(),
            rate: queries_per_second as f64,
            burst,
        }
    }

    /// Returns true if the request is allowed, false if rate-limited.
    pub fn check(&self, client_ip: IpAddr) -> bool {
        let now = Instant::now();

        let mut entry = self.buckets.entry(client_ip).or_insert_with(|| TokenBucket {
            tokens: self.burst as f64,
            last_refill: now,
        });

        let bucket = entry.value_mut();
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst as f64);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Remove stale entries (clients inactive for over 60 seconds).
    pub fn cleanup(&self) {
        let now = Instant::now();
        self.buckets.retain(|_, bucket| {
            now.duration_since(bucket.last_refill).as_secs() < 60
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_allows_within_burst() {
        let limiter = RateLimiter::new(10, 5);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

        // Should allow up to burst
        for _ in 0..5 {
            assert!(limiter.check(ip));
        }
        // Next should be denied (no time passed)
        assert!(!limiter.check(ip));
    }

    #[test]
    fn test_different_ips_independent() {
        let limiter = RateLimiter::new(10, 2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        assert!(limiter.check(ip1));
        assert!(limiter.check(ip1));
        assert!(!limiter.check(ip1));

        // ip2 still has its own bucket
        assert!(limiter.check(ip2));
    }

    #[test]
    fn test_cleanup_removes_stale() {
        let limiter = RateLimiter::new(10, 5);
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        limiter.check(ip);
        assert_eq!(limiter.buckets.len(), 1);
        // Cleanup won't remove fresh entries
        limiter.cleanup();
        assert_eq!(limiter.buckets.len(), 1);
    }
}
