/// Key namespace conventions for TiKV storage.
///
/// All keys are prefixed with `guardian:` to avoid collisions.

pub const PREFIX: &str = "guardian:";

pub mod config {
    pub const PREFIX: &str = "guardian:config:";

    pub fn key(name: &str) -> String {
        format!("{}{}", PREFIX, name)
    }
}

pub mod sources {
    pub const PREFIX: &str = "guardian:sources:";

    pub fn key(name: &str) -> String {
        format!("{}{}", PREFIX, name)
    }
}

pub mod blocklist {
    pub const DOMAINS_KEY: &str = "guardian:blocklist:domains";
}

pub mod metrics {
    pub const PREFIX: &str = "guardian:metrics:snapshot:";

    pub fn key(timestamp: u64) -> String {
        format!("{}{:020}", PREFIX, timestamp)
    }
}

pub mod querylog {
    pub const PREFIX: &str = "guardian:querylog:";

    pub fn key(timestamp_nanos: u128) -> String {
        format!("{}{:030}", PREFIX, timestamp_nanos)
    }
}

pub mod allowlist {
    pub const PREFIX: &str = "guardian:allowlist:";

    pub fn key(domain: &str) -> String {
        format!("{}{}", PREFIX, domain)
    }
}

pub mod denylist {
    pub const PREFIX: &str = "guardian:denylist:";

    pub fn key(domain: &str) -> String {
        format!("{}{}", PREFIX, domain)
    }
}

pub mod deny_regex {
    pub const PREFIX: &str = "guardian:deny_regex:";

    pub fn key(pattern: &str) -> String {
        format!("{}{}", PREFIX, pattern)
    }
}

pub mod allow_regex {
    pub const PREFIX: &str = "guardian:allow_regex:";

    pub fn key(pattern: &str) -> String {
        format!("{}{}", PREFIX, pattern)
    }
}

pub mod local_records {
    pub const PREFIX: &str = "guardian:localrecord:";

    /// Key format: guardian:localrecord:{domain}:{type}
    pub fn key(domain: &str, record_type: &str) -> String {
        format!("{}{}:{}", PREFIX, domain.to_lowercase(), record_type.to_uppercase())
    }
}

pub mod forwarding {
    pub const PREFIX: &str = "guardian:forwarding:";

    pub fn key(domain: &str) -> String {
        format!("{}{}", PREFIX, domain.to_lowercase())
    }
}
