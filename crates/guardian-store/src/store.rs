use anyhow::{Context, Result};
use rusqlite::Connection;
use std::sync::Mutex;
use tracing::info;

/// SQLite-backed store for Guardian DNS.
pub struct GuardianStore {
    pub(crate) conn: Mutex<Connection>,
}

impl GuardianStore {
    /// Open a SQLite database at `db_path` (synchronous).
    pub fn open(db_path: &str) -> Result<Self> {
        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open SQLite database: {}", db_path))?;

        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;",
        )
        .context("failed to set SQLite PRAGMAs")?;

        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        info!(db_path = db_path, "opened SQLite store");
        Ok(store)
    }

    /// Async wrapper for compatibility with server.rs startup.
    pub async fn connect_sqlite(db_path: &str) -> Result<Self> {
        let path = db_path.to_string();
        tokio::task::block_in_place(|| Self::open(&path))
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS query_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                domain TEXT NOT NULL,
                query_type TEXT NOT NULL,
                client_addr TEXT NOT NULL,
                action TEXT NOT NULL,
                upstream TEXT,
                client_name TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_query_log_ts ON query_log(timestamp);

            CREATE TABLE IF NOT EXISTS blocklist_sources (
                name TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                format TEXT NOT NULL DEFAULT 'Auto'
            );

            CREATE TABLE IF NOT EXISTS blocklist_domains (
                domain TEXT PRIMARY KEY
            );

            CREATE TABLE IF NOT EXISTS allowlist (domain TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS denylist (domain TEXT PRIMARY KEY);

            CREATE TABLE IF NOT EXISTS deny_regex (pattern TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS allow_regex (pattern TEXT PRIMARY KEY);

            CREATE TABLE IF NOT EXISTS local_records (
                domain TEXT NOT NULL,
                record_type TEXT NOT NULL,
                value TEXT NOT NULL,
                ttl INTEGER NOT NULL DEFAULT 3600,
                PRIMARY KEY (domain, record_type)
            );

            CREATE TABLE IF NOT EXISTS forwarding_rules (
                domain TEXT PRIMARY KEY,
                servers TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS config (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS metrics_snapshots (
                timestamp INTEGER PRIMARY KEY,
                total_queries INTEGER NOT NULL,
                blocked_queries INTEGER NOT NULL,
                cached_queries INTEGER NOT NULL,
                forwarded_queries INTEGER NOT NULL
            );",
        )
        .context("failed to initialize SQLite schema")?;
        Ok(())
    }
}
