pub mod abp;
pub mod domain_list;
pub mod hosts;

use ahash::AHashSet;
use guardian_core::config::SourceFormat;

/// Parse raw blocklist content into a set of domains.
pub fn parse(contents: &str, format: &SourceFormat) -> AHashSet<String> {
    match format {
        SourceFormat::Hosts => hosts::parse(contents),
        SourceFormat::Domains => domain_list::parse(contents),
        SourceFormat::Abp => abp::parse(contents),
        SourceFormat::Auto => parse_auto(contents),
    }
}

/// Auto-detect format by inspecting first non-comment, non-empty lines.
fn parse_auto(contents: &str) -> AHashSet<String> {
    let sample: Vec<&str> = contents
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .take(20)
        .collect();

    let abp_count = sample
        .iter()
        .filter(|l| l.starts_with("||") || l.starts_with("@@"))
        .count();
    let hosts_count = sample
        .iter()
        .filter(|l| l.starts_with("0.0.0.0") || l.starts_with("127.0.0.1"))
        .count();

    if abp_count > hosts_count && abp_count > sample.len() / 4 {
        abp::parse(contents)
    } else if hosts_count > 0 {
        hosts::parse(contents)
    } else {
        domain_list::parse(contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_detect_hosts() {
        let input = "0.0.0.0 ads.example.com\n0.0.0.0 tracker.net\n";
        let set = parse(input, &SourceFormat::Auto);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
    }

    #[test]
    fn test_auto_detect_abp() {
        let input = "! Title: Test\n||ads.example.com^\n||tracker.net^\n@@||safe.com^\n";
        let set = parse(input, &SourceFormat::Auto);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
        assert!(!set.contains("safe.com"));
    }

    #[test]
    fn test_auto_detect_domains() {
        let input = "ads.example.com\ntracker.net\n";
        let set = parse(input, &SourceFormat::Auto);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.net"));
    }
}
