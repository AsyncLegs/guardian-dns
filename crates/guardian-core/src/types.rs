use std::net::IpAddr;
use std::time::Instant;

/// The result of filtering a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterDecision {
    /// Domain is allowed — forward to upstream.
    Allow,
    /// Domain is blocked — return block response.
    Block { reason: String },
    /// Domain is on the explicit allowlist — always forward.
    Allowlisted,
}

/// Context for a single DNS query as it flows through the pipeline.
#[derive(Debug, Clone)]
pub struct QueryContext {
    pub domain: String,
    pub query_type: QueryType,
    pub client_addr: IpAddr,
    pub received_at: Instant,
}

/// Simplified DNS query type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryType {
    A,
    AAAA,
    CNAME,
    MX,
    TXT,
    NS,
    SOA,
    PTR,
    SRV,
    Other(u16),
}

impl std::fmt::Display for QueryType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryType::A => write!(f, "A"),
            QueryType::AAAA => write!(f, "AAAA"),
            QueryType::CNAME => write!(f, "CNAME"),
            QueryType::MX => write!(f, "MX"),
            QueryType::TXT => write!(f, "TXT"),
            QueryType::NS => write!(f, "NS"),
            QueryType::SOA => write!(f, "SOA"),
            QueryType::PTR => write!(f, "PTR"),
            QueryType::SRV => write!(f, "SRV"),
            QueryType::Other(n) => write!(f, "TYPE{n}"),
        }
    }
}
