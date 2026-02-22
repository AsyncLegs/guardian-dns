use anyhow::Result;
use guardian_core::config::BlocklistSource;
use tracing::info;

use crate::keys;
use crate::store::GuardianStore;

impl GuardianStore {
    /// Save a blocklist source definition.
    pub async fn save_source(&self, source: &BlocklistSource) -> Result<()> {
        let key = keys::sources::key(&source.name);
        let value = serde_json::to_vec(source)?;
        self.put(&key, value).await
    }

    /// List all saved blocklist sources.
    pub async fn list_sources(&self) -> Result<Vec<BlocklistSource>> {
        let pairs = self.scan_prefix(keys::sources::PREFIX).await?;
        let mut sources = Vec::with_capacity(pairs.len());
        for (_key, value) in pairs {
            let source: BlocklistSource = serde_json::from_slice(&value)?;
            sources.push(source);
        }
        Ok(sources)
    }

    /// Remove a blocklist source by name.
    pub async fn remove_source(&self, name: &str) -> Result<()> {
        let key = keys::sources::key(name);
        self.delete(&key).await
    }

    /// Save the merged blocklist domains set (serialized as JSON array).
    pub async fn save_blocklist_domains(&self, domains: &[String]) -> Result<()> {
        let value = serde_json::to_vec(domains)?;
        self.put(keys::blocklist::DOMAINS_KEY, value).await?;
        info!(domains = domains.len(), "saved blocklist domains to TiKV");
        Ok(())
    }

    /// Load the merged blocklist domains set.
    pub async fn load_blocklist_domains(&self) -> Result<Option<Vec<String>>> {
        match self.get(keys::blocklist::DOMAINS_KEY).await? {
            Some(value) => {
                let domains: Vec<String> = serde_json::from_slice(&value)?;
                Ok(Some(domains))
            }
            None => Ok(None),
        }
    }

    /// Add a domain to the allowlist.
    pub async fn add_to_allowlist(&self, domain: &str) -> Result<()> {
        let key = keys::allowlist::key(domain);
        self.put(&key, Vec::new()).await
    }

    /// Remove a domain from the allowlist.
    pub async fn remove_from_allowlist(&self, domain: &str) -> Result<()> {
        let key = keys::allowlist::key(domain);
        self.delete(&key).await
    }

    /// List all allowlisted domains.
    pub async fn list_allowlist(&self) -> Result<Vec<String>> {
        let pairs = self.scan_prefix(keys::allowlist::PREFIX).await?;
        Ok(pairs
            .into_iter()
            .map(|(key, _)| key.strip_prefix(keys::allowlist::PREFIX).unwrap_or(&key).to_string())
            .collect())
    }

    /// Add a domain to the denylist.
    pub async fn add_to_denylist(&self, domain: &str) -> Result<()> {
        let key = keys::denylist::key(domain);
        self.put(&key, Vec::new()).await
    }

    /// Remove a domain from the denylist.
    pub async fn remove_from_denylist(&self, domain: &str) -> Result<()> {
        let key = keys::denylist::key(domain);
        self.delete(&key).await
    }

    /// List all denylisted domains.
    pub async fn list_denylist(&self) -> Result<Vec<String>> {
        let pairs = self.scan_prefix(keys::denylist::PREFIX).await?;
        Ok(pairs
            .into_iter()
            .map(|(key, _)| key.strip_prefix(keys::denylist::PREFIX).unwrap_or(&key).to_string())
            .collect())
    }

    // --- Deny regex patterns ---

    pub async fn add_deny_regex(&self, pattern: &str) -> Result<()> {
        let key = keys::deny_regex::key(pattern);
        self.put(&key, Vec::new()).await
    }

    pub async fn remove_deny_regex(&self, pattern: &str) -> Result<()> {
        let key = keys::deny_regex::key(pattern);
        self.delete(&key).await
    }

    pub async fn list_deny_regex(&self) -> Result<Vec<String>> {
        let pairs = self.scan_prefix(keys::deny_regex::PREFIX).await?;
        Ok(pairs
            .into_iter()
            .map(|(key, _)| key.strip_prefix(keys::deny_regex::PREFIX).unwrap_or(&key).to_string())
            .collect())
    }

    // --- Allow regex patterns ---

    pub async fn add_allow_regex(&self, pattern: &str) -> Result<()> {
        let key = keys::allow_regex::key(pattern);
        self.put(&key, Vec::new()).await
    }

    pub async fn remove_allow_regex(&self, pattern: &str) -> Result<()> {
        let key = keys::allow_regex::key(pattern);
        self.delete(&key).await
    }

    pub async fn list_allow_regex(&self) -> Result<Vec<String>> {
        let pairs = self.scan_prefix(keys::allow_regex::PREFIX).await?;
        Ok(pairs
            .into_iter()
            .map(|(key, _)| key.strip_prefix(keys::allow_regex::PREFIX).unwrap_or(&key).to_string())
            .collect())
    }
}
