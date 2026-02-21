use ahash::AHashSet;

/// Parse ABP filter format and extract blocked domains.
///
/// Supported:
/// - `||example.com^` — block domain and subdomains
/// - `||ads.example.com^$third-party` — extract domain, ignore options
/// - `@@||domain^` — exception (removes from blocked set)
///
/// Ignored:
/// - Element hiding (`##`, `#@#`, `#?#`)
/// - URL path patterns (lines without `||` prefix)
/// - Comments (`!`) and metadata (`[Adblock Plus...]`)
pub fn parse(contents: &str) -> AHashSet<String> {
    let mut blocked = AHashSet::new();
    let mut exceptions = AHashSet::new();

    for line in contents.lines() {
        let line = line.trim();

        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }

        // Skip element hiding rules
        if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
            continue;
        }

        // Exception rules: @@||domain^
        if let Some(rest) = line.strip_prefix("@@||") {
            if let Some(domain) = extract_domain(rest) {
                exceptions.insert(domain);
            }
            continue;
        }

        // Domain block rules: ||domain^
        if let Some(rest) = line.strip_prefix("||") {
            if let Some(domain) = extract_domain(rest) {
                blocked.insert(domain);
            }
        }
    }

    for exception in &exceptions {
        blocked.remove(exception);
    }

    blocked
}

/// Extract a domain from the remainder after `||`.
/// The domain ends at `^`, `/`, `$`, `*`, or end of string.
fn extract_domain(rest: &str) -> Option<String> {
    let end = rest
        .find(|c: char| c == '^' || c == '/' || c == '$' || c == '*')
        .unwrap_or(rest.len());

    let domain = &rest[..end];

    if domain.is_empty() || !domain.contains('.') {
        return None;
    }

    if domain
        .chars()
        .any(|c| !c.is_alphanumeric() && c != '.' && c != '-')
    {
        return None;
    }

    Some(domain.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_domain_block() {
        let input = "||ads.example.com^\n||tracker.net^";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
    }

    #[test]
    fn test_exception_removes_domain() {
        let input = "||ads.example.com^\n@@||ads.example.com^";
        let set = parse(input);
        assert!(!set.contains("ads.example.com"));
    }

    #[test]
    fn test_options_ignored() {
        let input = "||ads.example.com^$third-party,important";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
    }

    #[test]
    fn test_comments_and_metadata_skipped() {
        let input = "! Title: My List\n[Adblock Plus 2.0]\n||ads.example.com^";
        let set = parse(input);
        assert_eq!(set.len(), 1);
        assert!(set.contains("ads.example.com"));
    }

    #[test]
    fn test_element_hiding_skipped() {
        let input = "example.com##.ad-banner\n||ads.example.com^";
        let set = parse(input);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn test_path_patterns_skipped() {
        let input = "/ads/banner.js\n||ads.example.com^";
        let set = parse(input);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn test_domain_without_caret() {
        let input = "||ads.example.com";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
    }
}
