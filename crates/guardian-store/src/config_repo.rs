use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::keys;
use crate::store::GuardianStore;

impl GuardianStore {
    /// Save a configuration value (serialized as JSON).
    pub async fn save_config<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let key = keys::config::key(name);
        let data = serde_json::to_vec(value)?;
        self.put(&key, data).await
    }

    /// Load a configuration value.
    pub async fn load_config<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        let key = keys::config::key(name);
        match self.get(&key).await? {
            Some(data) => {
                let value: T = serde_json::from_slice(&data)?;
                Ok(Some(value))
            }
            None => Ok(None),
        }
    }

    /// Delete a configuration value.
    pub async fn delete_config(&self, name: &str) -> Result<()> {
        let key = keys::config::key(name);
        self.delete(&key).await
    }
}
