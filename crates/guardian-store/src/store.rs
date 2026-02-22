use anyhow::{Context, Result};
use tikv_client::RawClient;
use tracing::{debug, info};

/// Wrapper around TiKV RawClient providing typed operations.
pub struct GuardianStore {
    client: RawClient,
}

impl GuardianStore {
    /// Connect to TiKV cluster via PD endpoints with a 10-second timeout.
    pub async fn connect(pd_endpoints: Vec<String>) -> Result<Self> {
        info!(endpoints = ?pd_endpoints, "connecting to TiKV");
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            RawClient::new(pd_endpoints),
        )
        .await
        .context("TiKV connection timed out (10s)")?
        .context("failed to connect to TiKV")?;
        info!("connected to TiKV");
        Ok(Self { client })
    }

    /// Get a value by key.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let value = self
            .client
            .get(key.to_owned())
            .await
            .with_context(|| format!("TiKV get failed for key: {}", key))?;
        Ok(value)
    }

    /// Put a key-value pair.
    pub async fn put(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.client
            .put(key.to_owned(), value)
            .await
            .with_context(|| format!("TiKV put failed for key: {}", key))?;
        debug!(key = key, "stored value in TiKV");
        Ok(())
    }

    /// Delete a key.
    pub async fn delete(&self, key: &str) -> Result<()> {
        self.client
            .delete(key.to_owned())
            .await
            .with_context(|| format!("TiKV delete failed for key: {}", key))?;
        debug!(key = key, "deleted key from TiKV");
        Ok(())
    }

    /// Scan all key-value pairs with a given prefix.
    /// Returns an empty vec if no keys match (or if TiKV has no regions for the range yet).
    pub async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let end_key = prefix_end(prefix);
        // TiKV raw scan limit is 10240
        let pairs = match self
            .client
            .scan(prefix.to_owned()..end_key, 10240)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                // TiKV may return an error when scanning a range with no data yet
                debug!(prefix = prefix, error = %e, "TiKV scan returned error, treating as empty");
                return Ok(Vec::new());
            }
        };

        let result: Vec<(String, Vec<u8>)> = pairs
            .into_iter()
            .map(|kv| {
                let key_bytes: Vec<u8> = kv.0.into();
                let key = String::from_utf8_lossy(&key_bytes).to_string();
                let value = kv.1;
                (key, value)
            })
            .collect();

        debug!(prefix = prefix, count = result.len(), "scanned TiKV prefix");
        Ok(result)
    }
}

/// Compute the exclusive end key for a prefix scan.
/// Increments the last byte of the prefix.
fn prefix_end(prefix: &str) -> String {
    let mut bytes = prefix.as_bytes().to_vec();
    for i in (0..bytes.len()).rev() {
        if bytes[i] < 0xFF {
            bytes[i] += 1;
            bytes.truncate(i + 1);
            return String::from_utf8_lossy(&bytes).to_string();
        }
    }
    // All 0xFF — unlikely for string keys
    String::new()
}
