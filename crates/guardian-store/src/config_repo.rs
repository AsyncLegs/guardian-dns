use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::store::GuardianStore;

impl GuardianStore {
    /// Save a configuration value (serialized as JSON).
    pub async fn save_config<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let json = serde_json::to_string(value)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO config (name, value) VALUES (?1, ?2)",
            rusqlite::params![name, json],
        )?;
        Ok(())
    }

    /// Load a configuration value.
    pub async fn load_config<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT value FROM config WHERE name = ?1")?;
        let result = stmt.query_row(rusqlite::params![name], |row| {
            let json: String = row.get(0)?;
            Ok(json)
        });
        match result {
            Ok(json) => {
                let value: T = serde_json::from_str(&json)?;
                Ok(Some(value))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete a configuration value.
    pub async fn delete_config(&self, name: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM config WHERE name = ?1",
            rusqlite::params![name],
        )?;
        Ok(())
    }
}
