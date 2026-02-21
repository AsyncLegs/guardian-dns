use ahash::AHashSet;
use anyhow::Result;
use guardian_core::config::BlocklistConfig;
use guardian_filter::BlocklistStore;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use crate::downloader;
use crate::parser;

pub struct GravityService {
    config: BlocklistConfig,
    store: Arc<BlocklistStore>,
    force_rx: mpsc::Receiver<()>,
}

impl GravityService {
    pub fn new(
        config: BlocklistConfig,
        store: Arc<BlocklistStore>,
        force_rx: mpsc::Receiver<()>,
    ) -> Self {
        Self {
            config,
            store,
            force_rx,
        }
    }

    /// Perform a single update cycle: fetch all sources, parse, merge, swap.
    /// Returns the total number of unique domains in the merged set.
    pub async fn update(&self) -> Result<usize> {
        let mut merged = AHashSet::new();

        // Load local file if configured
        if let Some(ref path) = self.config.file {
            match std::fs::read_to_string(path) {
                Ok(contents) => {
                    let local = guardian_filter::blocklist::parse_blocklist(&contents);
                    info!(path = %path.display(), domains = local.len(), "loaded local blocklist");
                    merged.extend(local);
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed to read local blocklist");
                }
            }
        }

        // Fetch and parse each remote source
        for source in &self.config.sources {
            match downloader::fetch(&source.url).await {
                Ok(body) => {
                    let domains = parser::parse(&body, &source.format);
                    info!(
                        name = %source.name,
                        url = %source.url,
                        domains = domains.len(),
                        "parsed remote blocklist"
                    );
                    merged.extend(domains);
                }
                Err(e) => {
                    error!(
                        name = %source.name,
                        url = %source.url,
                        error = %e,
                        "failed to download blocklist, skipping"
                    );
                }
            }
        }

        let count = merged.len();
        self.store.swap(merged);
        info!(total_domains = count, "blocklist updated");

        Ok(count)
    }

    /// Run the gravity service as a background loop.
    /// Performs an immediate update, then repeats at the configured interval
    /// or when a force_update signal is received.
    pub async fn run(mut self) -> Result<()> {
        // Initial load
        if let Err(e) = self.update().await {
            error!(error = %e, "initial gravity update failed");
        }

        let interval_secs = self.config.refresh_interval_secs;
        let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
        interval.tick().await; // consume the immediate first tick

        if self.config.sources.is_empty() {
            info!("no remote blocklist sources configured, waiting for force_update signals");
        } else {
            info!(
                interval_secs = interval_secs,
                sources = self.config.sources.len(),
                "gravity service running"
            );
        }

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if !self.config.sources.is_empty() {
                        if let Err(e) = self.update().await {
                            error!(error = %e, "gravity update failed");
                        }
                    }
                }
                Some(()) = self.force_rx.recv() => {
                    info!("force update requested");
                    if let Err(e) = self.update().await {
                        error!(error = %e, "forced gravity update failed");
                    }
                }
            }
        }
    }
}
