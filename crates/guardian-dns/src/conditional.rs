use arc_swap::ArcSwap;
use guardian_core::config::ConditionalForwardRule;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::debug;

use crate::resolver::UpstreamResolver;

/// Conditional forwarding rules: map domain suffixes to specific upstream resolvers.
pub struct ConditionalForwarder {
    rules: ArcSwap<Vec<ForwardEntry>>,
}

struct ForwardEntry {
    /// Domain suffix to match (stored in lowercase)
    domain_suffix: String,
    /// Resolver for this domain
    resolver: UpstreamResolver,
    /// Original server list (for listing)
    servers: Vec<String>,
}

/// Serializable rule for API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardRuleEntry {
    pub domain: String,
    pub servers: Vec<String>,
}

impl ConditionalForwarder {
    pub fn new() -> Self {
        Self {
            rules: ArcSwap::from_pointee(Vec::new()),
        }
    }

    /// Load rules from config.
    pub fn load_from_config(&self, rules: &[ConditionalForwardRule]) {
        let mut entries = Vec::new();
        for rule in rules {
            match UpstreamResolver::new(&rule.servers) {
                Ok(resolver) => {
                    entries.push(ForwardEntry {
                        domain_suffix: rule.domain.to_lowercase(),
                        resolver,
                        servers: rule.servers.clone(),
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        domain = %rule.domain,
                        error = %e,
                        "failed to create resolver for conditional forwarding rule"
                    );
                }
            }
        }
        self.rules.store(Arc::new(entries));
    }

    /// Add a rule at runtime.
    pub fn add(&self, domain: &str, servers: &[String]) -> Result<(), String> {
        let resolver = UpstreamResolver::new(servers).map_err(|e| e.to_string())?;
        let current = self.rules.load();
        let mut new_rules = (**current).clone();
        // Remove existing rule for same domain if any
        let domain_lower = domain.to_lowercase();
        new_rules.retain(|e| e.domain_suffix != domain_lower);
        new_rules.push(ForwardEntry {
            domain_suffix: domain_lower,
            resolver,
            servers: servers.to_vec(),
        });
        self.rules.store(Arc::new(new_rules));
        Ok(())
    }

    /// Remove a rule.
    pub fn remove(&self, domain: &str) -> bool {
        let domain_lower = domain.to_lowercase();
        let current = self.rules.load();
        let old_len = current.len();
        let mut new_rules = (**current).clone();
        new_rules.retain(|e| e.domain_suffix != domain_lower);
        if new_rules.len() == old_len {
            return false;
        }
        self.rules.store(Arc::new(new_rules));
        true
    }

    /// List all rules.
    pub fn list(&self) -> Vec<ForwardRuleEntry> {
        let current = self.rules.load();
        current
            .iter()
            .map(|e| ForwardRuleEntry {
                domain: e.domain_suffix.clone(),
                servers: e.servers.clone(),
            })
            .collect()
    }

    /// Find a matching resolver for a domain.
    /// Returns None if no conditional rule matches (use default upstream).
    pub async fn resolve(&self, domain: &str, query_bytes: &[u8]) -> Option<anyhow::Result<Vec<u8>>> {
        let domain_lower = domain.to_lowercase();
        let current = self.rules.load();

        // Find the most specific (longest) matching suffix
        let mut best: Option<&ForwardEntry> = None;
        for entry in current.iter() {
            if domain_lower == entry.domain_suffix
                || domain_lower.ends_with(&format!(".{}", entry.domain_suffix))
            {
                if best.is_none() || entry.domain_suffix.len() > best.unwrap().domain_suffix.len() {
                    best = Some(entry);
                }
            }
        }

        if let Some(entry) = best {
            debug!(
                domain = %domain,
                rule = %entry.domain_suffix,
                "conditional forwarding match"
            );
            Some(entry.resolver.resolve(query_bytes).await)
        } else {
            None
        }
    }
}

// ForwardEntry can't derive Clone because UpstreamResolver doesn't impl Clone,
// but we can rebuild from servers.
impl Clone for ForwardEntry {
    fn clone(&self) -> Self {
        Self {
            domain_suffix: self.domain_suffix.clone(),
            resolver: UpstreamResolver::new(&self.servers).expect("servers were valid at creation"),
            servers: self.servers.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_and_list() {
        let fwd = ConditionalForwarder::new();
        fwd.load_from_config(&[ConditionalForwardRule {
            domain: "local".into(),
            servers: vec!["192.168.1.1:53".into()],
        }]);
        let rules = fwd.list();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].domain, "local");
    }

    #[test]
    fn test_add_and_remove() {
        let fwd = ConditionalForwarder::new();
        fwd.add("corp.example.com", &["10.0.0.1:53".into()]).unwrap();
        assert_eq!(fwd.list().len(), 1);
        assert!(fwd.remove("corp.example.com"));
        assert_eq!(fwd.list().len(), 0);
    }

    #[test]
    fn test_remove_nonexistent() {
        let fwd = ConditionalForwarder::new();
        assert!(!fwd.remove("nonexistent"));
    }
}
