use super::Finding;
use crate::policy::engine::blocked_ip;
use regex::Regex;
use std::sync::LazyLock;
use url::Url;

static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\x00|%00|%2e%2e|%252e%252e|(?:\.|%2e){2}(?:[/\\]|%2f|%5c)|(?:^|[/\\])\.\.$")
        .unwrap()
});
static HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\blocalhost\b|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap());
static IPV6: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[a-f0-9:]*:[a-f0-9:]*:[a-f0-9:]+").unwrap());
static URLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?|file)://[^\s"'<>]+"#).unwrap());
static DECIMAL_HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:https?://)?(\d{8,10}|0x[0-9a-f]{1,8})\b").unwrap());

pub fn find(s: &str, out: &mut Vec<Finding>) {
    for m in PATH.find_iter(s) {
        out.push(Finding {
            kind: "TRAVERSAL".into(),
            range: m.range(),
        });
    }
    for m in HOST.find_iter(s).chain(IPV6.find_iter(s)) {
        let h = m.as_str();
        if h.eq_ignore_ascii_case("localhost") || h.parse().is_ok_and(blocked_ip) {
            out.push(Finding {
                kind: "SSRF".into(),
                range: m.range(),
            });
        }
    }
    for m in URLISH.find_iter(s) {
        if let Ok(url) = Url::parse(m.as_str()) {
            if url.scheme() == "file" {
                out.push(Finding {
                    kind: "TRAVERSAL".into(),
                    range: m.range(),
                });
                continue;
            }
            if let Some(host) = url.host_str() {
                let host = host.trim_matches(|c| c == '[' || c == ']');
                if host.eq_ignore_ascii_case("localhost")
                    || host.ends_with(".localhost")
                    || host == "metadata.google.internal"
                    || host.parse().is_ok_and(blocked_ip)
                {
                    out.push(Finding {
                        kind: "SSRF".into(),
                        range: m.range(),
                    });
                }
            }
        }
    }
    for caps in DECIMAL_HOST.captures_iter(s) {
        let raw = caps.get(1).unwrap().as_str();
        if let Some(ip) = parse_weird_ipv4(raw) {
            if blocked_ip(ip.into()) {
                out.push(Finding {
                    kind: "SSRF".into(),
                    range: caps.get(0).unwrap().range(),
                });
            }
        }
    }
}

fn parse_weird_ipv4(raw: &str) -> Option<std::net::Ipv4Addr> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        let n = u32::from_str_radix(hex, 16).ok()?;
        return Some(n.into());
    }
    let n: u32 = raw.parse().ok()?;
    Some(n.into())
}
