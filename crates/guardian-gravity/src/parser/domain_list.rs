use ahash::AHashSet;

/// Parse a plain domain list (one domain per line, optional inline comments with #).
pub fn parse(contents: &str) -> AHashSet<String> {
    let mut set = AHashSet::new();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let domain = line.split('#').next().unwrap_or("").trim();
        if !domain.is_empty() && domain.contains('.') {
            set.insert(domain.to_lowercase());
        }
    }

    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_domains() {
        let input = "ads.example.com\ntracker.net\nmalware.bad.org\n";
        let set = parse(input);
        assert_eq!(set.len(), 3);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
        assert!(set.contains("malware.bad.org"));
    }

    #[test]
    fn test_inline_comments() {
        let input = "ads.example.com # advertising\ntracker.net\n";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
    }

    #[test]
    fn test_skips_no_dot() {
        let input = "localhost\nads.example.com\n";
        let set = parse(input);
        assert_eq!(set.len(), 1);
        assert!(set.contains("ads.example.com"));
    }

    #[test]
    fn test_comments_and_empty_lines() {
        let input = "# header\n\nads.example.com\n\n# footer\n";
        let set = parse(input);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn test_case_insensitive() {
        let input = "ADS.Example.COM\n";
        let set = parse(input);
        assert!(set.contains("ads.example.com"));
    }
}
