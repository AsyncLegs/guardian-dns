use ahash::AHashMap;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

/// Resolves client IP addresses to human-readable names.
/// Uses a combination of static mappings and a PTR lookup cache.
pub struct ClientNameResolver {
    static_names: ArcSwap<AHashMap<IpAddr, String>>,
    cache: DashMap<IpAddr, (String, Instant)>,
    cache_ttl_secs: u64,
}

impl ClientNameResolver {
    pub fn new() -> Self {
        Self {
            static_names: ArcSwap::new(Arc::new(AHashMap::new())),
            cache: DashMap::new(),
            cache_ttl_secs: 3600, // 1 hour
        }
    }

    /// Synchronous resolve: check static names first, then cached PTR, fallback to IP string.
    pub fn resolve_sync(&self, ip: IpAddr) -> String {
        // 1. Check static names
        let statics = self.static_names.load();
        if let Some(name) = statics.get(&ip) {
            return name.clone();
        }

        // 2. Check PTR cache
        if let Some(entry) = self.cache.get(&ip) {
            let (ref name, ref inserted_at) = *entry;
            if inserted_at.elapsed().as_secs() < self.cache_ttl_secs {
                return name.clone();
            }
            // Expired — remove and fall through
            drop(entry);
            self.cache.remove(&ip);
        }

        // 3. Fallback to IP string
        ip.to_string()
    }

    /// Cache a PTR lookup result.
    pub fn cache_ptr(&self, ip: IpAddr, name: String) {
        self.cache.insert(ip, (name, Instant::now()));
    }

    /// Add a static IP → name mapping.
    pub fn add_static(&self, ip: IpAddr, name: String) {
        let mut map = (**self.static_names.load()).clone();
        map.insert(ip, name);
        self.static_names.store(Arc::new(map));
    }

    /// Remove a static IP → name mapping.
    pub fn remove_static(&self, ip: &IpAddr) -> bool {
        let mut map = (**self.static_names.load()).clone();
        let removed = map.remove(ip).is_some();
        self.static_names.store(Arc::new(map));
        removed
    }

    /// List all static IP → name mappings.
    pub fn list_static(&self) -> Vec<(IpAddr, String)> {
        self.static_names
            .load()
            .iter()
            .map(|(ip, name)| (*ip, name.clone()))
            .collect()
    }
}
