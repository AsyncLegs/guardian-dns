use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardianError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("DNS error: {0}")]
    Dns(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("blocklist error: {0}")]
    Blocklist(String),

    #[error("resolver error: {0}")]
    Resolver(String),
}
