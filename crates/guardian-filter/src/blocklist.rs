use ahash::AHashSet;
use arc_swap::ArcSwap;
use std::path::Path;
use std::sync::Arc;

/// Lock-free, atomically swappable blocklist store.
/// The hot path (DNS query checking) uses `load()` which is wait-free.
pub struct BlocklistStore {
    inner: ArcSwap<AHashSet<String>>,
}

impl BlocklistStore {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::new(Arc::new(AHashSet::new())),
        }
    }

    /// Check if a domain is blocked. This is the hot path — lock-free read.
    pub fn is_blocked(&self, domain: &str) -> bool {
        let set = self.inner.load();

        // Exact match
        if set.contains(domain) {
            return true;
        }

        // Subdomain match: check parent domains
        // e.g., for "sub.ads.example.com", check "ads.example.com", "example.com"
        let mut d = domain;
        while let Some(pos) = d.find('.') {
            d = &d[pos + 1..];
            if set.contains(d) {
                return true;
            }
        }

        false
    }

    /// Atomically swap the entire blocklist. Used during reload.
    pub fn swap(&self, new_set: AHashSet<String>) {
        self.inner.store(Arc::new(new_set));
    }

    /// Get the current number of blocked domains.
    pub fn len(&self) -> usize {
        self.inner.load().len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.load().is_empty()
    }

    /// Load domains from a file. Supports:
    /// - Plain domain list (one per line)
    /// - Hosts file format (`0.0.0.0 domain` or `127.0.0.1 domain`)
    /// Lines starting with `#` are comments.
    pub fn load_from_file(&self, path: &Path) -> anyhow::Result<usize> {
        let contents = std::fs::read_to_string(path)?;
        let set = parse_blocklist(&contents);
        let count = set.len();
        self.swap(set);
        Ok(count)
    }
}

/// Parse a blocklist file into a set of domains.
pub fn parse_blocklist(contents: &str) -> AHashSet<String> {
    let mut set = AHashSet::new();

    for line in contents.lines() {
        let line = line.trim();

        // Skip empty lines and comments
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Try hosts file format: "0.0.0.0 domain" or "127.0.0.1 domain"
        if line.starts_with("0.0.0.0") || line.starts_with("127.0.0.1") {
            if let Some(domain) = line.split_whitespace().nth(1) {
                let domain = domain.to_lowercase();
                // Skip localhost entries
                if domain != "localhost"
                    && domain != "localhost.localdomain"
                    && domain != "local"
                    && !domain.is_empty()
                {
                    set.insert(domain);
                }
            }
            continue;
        }

        // Plain domain format (possibly with inline comment)
        let domain = line.split('#').next().unwrap_or("").trim();
        if !domain.is_empty() && domain.contains('.') {
            set.insert(domain.to_lowercase());
        }
    }

    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hosts_format() {
        let input = r#"
# Comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.com
0.0.0.0 localhost
"#;
        let set = parse_blocklist(input);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.example.com"));
        assert!(!set.contains("localhost"));
    }

    #[test]
    fn test_parse_domain_list() {
        let input = r#"
# Blocklist
ads.example.com
tracker.example.com
malware.bad.com  # inline comment
"#;
        let set = parse_blocklist(input);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.example.com"));
        assert!(set.contains("malware.bad.com"));
    }

    #[test]
    fn test_subdomain_matching() {
        let store = BlocklistStore::new();
        let mut set = AHashSet::new();
        set.insert("ads.example.com".to_string());
        store.swap(set);

        assert!(store.is_blocked("ads.example.com"));
        assert!(store.is_blocked("sub.ads.example.com"));
        assert!(!store.is_blocked("example.com"));
        assert!(!store.is_blocked("other.com"));
    }
}
