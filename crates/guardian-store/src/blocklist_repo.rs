use anyhow::Result;
use guardian_core::config::BlocklistSource;
use tracing::info;

use crate::store::GuardianStore;

impl GuardianStore {
    /// Save a blocklist source definition.
    pub async fn save_source(&self, source: &BlocklistSource) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO blocklist_sources (name, url, format) VALUES (?1, ?2, ?3)",
            rusqlite::params![source.name, source.url, format!("{:?}", source.format)],
        )?;
        Ok(())
    }

    /// List all saved blocklist sources.
    pub async fn list_sources(&self) -> Result<Vec<BlocklistSource>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT name, url, format FROM blocklist_sources")?;
        let sources = stmt
            .query_map([], |row| {
                let format_str: String = row.get(2)?;
                let format = match format_str.as_str() {
                    "Hosts" => guardian_core::config::SourceFormat::Hosts,
                    "Domains" => guardian_core::config::SourceFormat::Domains,
                    "Abp" => guardian_core::config::SourceFormat::Abp,
                    _ => guardian_core::config::SourceFormat::Auto,
                };
                Ok(BlocklistSource {
                    name: row.get(0)?,
                    url: row.get(1)?,
                    format,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(sources)
    }

    /// Remove a blocklist source by name.
    pub async fn remove_source(&self, name: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM blocklist_sources WHERE name = ?1",
            rusqlite::params![name],
        )?;
        Ok(())
    }

    /// Save the merged blocklist domains set.
    pub async fn save_blocklist_domains(&self, domains: &[String]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM blocklist_domains", [])?;
        {
            let mut stmt =
                conn.prepare("INSERT OR IGNORE INTO blocklist_domains (domain) VALUES (?1)")?;
            for domain in domains {
                stmt.execute(rusqlite::params![domain])?;
            }
        }
        info!(domains = domains.len(), "saved blocklist domains to SQLite");
        Ok(())
    }

    /// Load the merged blocklist domains set.
    pub async fn load_blocklist_domains(&self) -> Result<Option<Vec<String>>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT domain FROM blocklist_domains")?;
        let domains: Vec<String> = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if domains.is_empty() {
            Ok(None)
        } else {
            Ok(Some(domains))
        }
    }

    /// Add a domain to the allowlist.
    pub async fn add_to_allowlist(&self, domain: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO allowlist (domain) VALUES (?1)",
            rusqlite::params![domain],
        )?;
        Ok(())
    }

    /// Remove a domain from the allowlist.
    pub async fn remove_from_allowlist(&self, domain: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM allowlist WHERE domain = ?1",
            rusqlite::params![domain],
        )?;
        Ok(())
    }

    /// List all allowlisted domains.
    pub async fn list_allowlist(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT domain FROM allowlist")?;
        let domains = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(domains)
    }

    /// Add a domain to the denylist.
    pub async fn add_to_denylist(&self, domain: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO denylist (domain) VALUES (?1)",
            rusqlite::params![domain],
        )?;
        Ok(())
    }

    /// Remove a domain from the denylist.
    pub async fn remove_from_denylist(&self, domain: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM denylist WHERE domain = ?1",
            rusqlite::params![domain],
        )?;
        Ok(())
    }

    /// List all denylisted domains.
    pub async fn list_denylist(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT domain FROM denylist")?;
        let domains = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(domains)
    }

    // --- Deny regex patterns ---

    pub async fn add_deny_regex(&self, pattern: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO deny_regex (pattern) VALUES (?1)",
            rusqlite::params![pattern],
        )?;
        Ok(())
    }

    pub async fn remove_deny_regex(&self, pattern: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM deny_regex WHERE pattern = ?1",
            rusqlite::params![pattern],
        )?;
        Ok(())
    }

    pub async fn list_deny_regex(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT pattern FROM deny_regex")?;
        let patterns = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(patterns)
    }

    // --- Allow regex patterns ---

    pub async fn add_allow_regex(&self, pattern: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO allow_regex (pattern) VALUES (?1)",
            rusqlite::params![pattern],
        )?;
        Ok(())
    }

    pub async fn remove_allow_regex(&self, pattern: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM allow_regex WHERE pattern = ?1",
            rusqlite::params![pattern],
        )?;
        Ok(())
    }

    pub async fn list_allow_regex(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT pattern FROM allow_regex")?;
        let patterns = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(patterns)
    }
}
