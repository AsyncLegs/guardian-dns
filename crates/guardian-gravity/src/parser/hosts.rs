use ahash::AHashSet;

/// Parse hosts-format blocklist content.
/// Lines like: `0.0.0.0 ads.example.com` or `127.0.0.1 tracker.com`
pub fn parse(contents: &str) -> AHashSet<String> {
    let mut set = AHashSet::new();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if line.starts_with("0.0.0.0") || line.starts_with("127.0.0.1") {
            if let Some(domain) = line.split_whitespace().nth(1) {
                // Strip inline comment
                let domain = domain.split('#').next().unwrap_or(domain);
                let domain = domain.to_lowercase();
                if domain != "localhost"
                    && domain != "localhost.localdomain"
                    && domain != "local"
                    && !domain.is_empty()
                {
                    set.insert(domain);
                }
            }
        }
    }

    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_hosts() {
        let input = "0.0.0.0 ads.example.com\n127.0.0.1 tracker.net\n";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn test_skips_localhost() {
        let input = "0.0.0.0 localhost\n0.0.0.0 localhost.localdomain\n0.0.0.0 local\n0.0.0.0 ads.com\n";
        let set = parse(input);
        assert_eq!(set.len(), 1);
        assert!(set.contains("ads.com"));
    }

    #[test]
    fn test_comments() {
        let input = "# comment line\n0.0.0.0 ads.example.com\n  # another comment\n";
        let set = parse(input);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn test_case_insensitive() {
        let input = "0.0.0.0 ADS.Example.COM\n";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
    }

    #[test]
    fn test_ignores_plain_domains() {
        let input = "ads.example.com\n0.0.0.0 tracker.net\n";
        let set = parse(input);
        assert!(!set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
    }
}
