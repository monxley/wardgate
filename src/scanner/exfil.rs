use super::Finding;
use crate::policy::engine::blocked_ip;
use regex::Regex;
use std::sync::LazyLock;
static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\x00|%00|%2e%2e|(?:\.|%2e){2}(?:[/\\]|%2f|%5c)|(?:^|[/\\])\.\.$").unwrap()
});
static HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\blocalhost\b|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap());
static IPV6: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[a-f0-9:]*:[a-f0-9:]*:[a-f0-9:]+").unwrap());
pub fn find(s: &str, out: &mut Vec<Finding>) {
    for m in PATH.find_iter(s) {
        out.push(Finding {
            kind: "TRAVERSAL",
            range: m.range(),
        });
    }
    for m in HOST.find_iter(s).chain(IPV6.find_iter(s)) {
        let h = m.as_str();
        if h.eq_ignore_ascii_case("localhost") || h.parse().is_ok_and(blocked_ip) {
            out.push(Finding {
                kind: "SSRF",
                range: m.range(),
            });
        }
    }
}
