use arc_swap::ArcSwap;
use regex::Regex;
use std::sync::Arc;

/// A lock-free set of regex patterns for domain matching.
/// Thread-safe via ArcSwap for lock-free reads on the hot path.
pub struct RegexSet {
    inner: ArcSwap<Vec<(String, Regex)>>,
}

impl RegexSet {
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(Vec::new()),
        }
    }

    /// Add a regex pattern. Returns Err if the pattern is invalid.
    pub fn add(&self, pattern: &str) -> Result<(), String> {
        let compiled = Regex::new(pattern).map_err(|e| format!("invalid regex: {e}"))?;
        let current = self.inner.load();
        // Don't add duplicates
        if current.iter().any(|(p, _)| p == pattern) {
            return Ok(());
        }
        let mut new_vec = (**current).clone();
        new_vec.push((pattern.to_string(), compiled));
        self.inner.store(Arc::new(new_vec));
        Ok(())
    }

    /// Remove a regex pattern by its string representation.
    pub fn remove(&self, pattern: &str) -> bool {
        let current = self.inner.load();
        if !current.iter().any(|(p, _)| p == pattern) {
            return false;
        }
        let new_vec: Vec<_> = current
            .iter()
            .filter(|(p, _)| p != pattern)
            .cloned()
            .collect();
        self.inner.store(Arc::new(new_vec));
        true
    }

    /// Check if any pattern matches the given domain.
    pub fn matches(&self, domain: &str) -> bool {
        let current = self.inner.load();
        current.iter().any(|(_, regex)| regex.is_match(domain))
    }

    /// List all pattern strings.
    pub fn list(&self) -> Vec<String> {
        let current = self.inner.load();
        current.iter().map(|(p, _)| p.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.load().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_and_match() {
        let set = RegexSet::new();
        set.add(r".*tracking.*").unwrap();
        assert!(set.matches("ads.tracking.example.com"));
        assert!(!set.matches("example.com"));
    }

    #[test]
    fn test_invalid_regex() {
        let set = RegexSet::new();
        assert!(set.add(r"[invalid").is_err());
    }

    #[test]
    fn test_remove() {
        let set = RegexSet::new();
        set.add(r".*ads.*").unwrap();
        assert!(set.matches("ads.example.com"));
        assert!(set.remove(r".*ads.*"));
        assert!(!set.matches("ads.example.com"));
    }

    #[test]
    fn test_list() {
        let set = RegexSet::new();
        set.add(r"^ad\.").unwrap();
        set.add(r".*tracker.*").unwrap();
        let list = set.list();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn test_no_duplicates() {
        let set = RegexSet::new();
        set.add(r".*test.*").unwrap();
        set.add(r".*test.*").unwrap();
        assert_eq!(set.len(), 1);
    }
}
