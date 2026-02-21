use dashmap::DashMap;
use hickory_proto::op::Message;
use std::time::{Duration, Instant};

/// A simple DNS response cache using DashMap for concurrent access.
pub struct ResponseCache {
    entries: DashMap<CacheKey, CacheEntry>,
    default_ttl: Duration,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CacheKey {
    pub domain: String,
    pub query_type: u16,
}

struct CacheEntry {
    response: Vec<u8>,
    inserted_at: Instant,
    ttl: Duration,
}

impl ResponseCache {
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            entries: DashMap::new(),
            default_ttl,
        }
    }

    /// Look up a cached response. Returns None if expired or not found.
    pub fn get(&self, key: &CacheKey) -> Option<Vec<u8>> {
        let entry = self.entries.get(key)?;
        if entry.inserted_at.elapsed() > entry.ttl {
            drop(entry);
            self.entries.remove(key);
            return None;
        }
        Some(entry.response.clone())
    }

    /// Insert a response into the cache.
    pub fn insert(&self, key: CacheKey, response: &[u8], ttl: Option<Duration>) {
        let ttl = ttl.unwrap_or(self.default_ttl);
        self.entries.insert(
            key,
            CacheEntry {
                response: response.to_vec(),
                inserted_at: Instant::now(),
                ttl,
            },
        );
    }

    /// Remove expired entries.
    pub fn evict_expired(&self) {
        self.entries.retain(|_, entry| entry.inserted_at.elapsed() <= entry.ttl);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn flush(&self) {
        self.entries.clear();
    }
}

/// Extract the minimum TTL from a DNS message for cache duration.
pub fn extract_ttl(message: &Message) -> Option<Duration> {
    message
        .answers()
        .iter()
        .map(|r| r.ttl())
        .min()
        .map(|ttl| Duration::from_secs(ttl as u64))
}
