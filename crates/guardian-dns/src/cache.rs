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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_key(domain: &str) -> CacheKey {
        CacheKey {
            domain: domain.to_string(),
            query_type: 1, // A record
        }
    }

    #[test]
    fn test_insert_and_get() {
        let cache = ResponseCache::new(Duration::from_secs(60));
        let key = make_key("example.com");
        let data = vec![1, 2, 3, 4];
        cache.insert(key.clone(), &data, None);

        let result = cache.get(&key);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), data);
    }

    #[test]
    fn test_expired_entry() {
        let cache = ResponseCache::new(Duration::from_millis(1));
        let key = make_key("example.com");
        cache.insert(key.clone(), &[1, 2, 3], Some(Duration::from_millis(1)));

        // Sleep briefly to let entry expire
        std::thread::sleep(Duration::from_millis(10));

        assert!(cache.get(&key).is_none());
    }

    #[test]
    fn test_evict_expired() {
        let cache = ResponseCache::new(Duration::from_millis(1));
        cache.insert(make_key("a.com"), &[1], Some(Duration::from_millis(1)));
        cache.insert(make_key("b.com"), &[2], Some(Duration::from_secs(3600)));

        std::thread::sleep(Duration::from_millis(10));
        cache.evict_expired();

        // Only the non-expired entry remains
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&make_key("b.com")).is_some());
    }

    #[test]
    fn test_len() {
        let cache = ResponseCache::new(Duration::from_secs(60));
        assert_eq!(cache.len(), 0);

        cache.insert(make_key("a.com"), &[1], None);
        assert_eq!(cache.len(), 1);

        cache.insert(make_key("b.com"), &[2], None);
        assert_eq!(cache.len(), 2);

        cache.flush();
        assert_eq!(cache.len(), 0);
    }
}
