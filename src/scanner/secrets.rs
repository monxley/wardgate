use super::Finding;
use aho_corasick::AhoCorasick;
use base64::{engine::general_purpose::*, Engine};
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

const RULES: &[(&str, &str)] = &[
    ("AWS", r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    ("GITHUB", r"(?:gh[pousr]_|github_pat_)[a-zA-Z0-9_]{20,}"),
    ("ANTHROPIC", r"sk-ant-[a-zA-Z0-9_-]{16,}"),
    ("OPENAI", r"sk-[a-zA-Z0-9_-]{20,}"),
    ("JWT", r"eyJ[\w-]+\.[\w-]+\.[\w-]+"),
    (
        "PEM",
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    ),
    ("TELEGRAM", r"[0-9]{8,10}:[A-Za-z0-9_-]{35}"),
    ("SLACK", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("STRIPE", r"(?:sk|rk)_(?:live|test)_[a-zA-Z0-9]{16,}"),
    (
        "QUERY",
        r#"(?i)[?&](?:api[_-]?key|key|(?:access_|refresh_|auth_)?token|secret|client_secret|password|signature|sig)=([^&\s#"'<>]+)"#,
    ),
    (
        "ENTROPY",
        r#"(?i)(?:(?:api[_-]?key|key|token|secret|password|authorization|credential|passwd|auth)["']?\s*[:=]\s*["']?\s*(?:(?:bearer|basic)\s+)?|\bbearer\s+)([a-z0-9_+./=~-]{20,})"#,
    ),
];
struct Patterns {
    prefix: AhoCorasick,
    set: RegexSet,
    patterns: Vec<Regex>,
    blob: Regex,
}
static P: LazyLock<Patterns> = LazyLock::new(|| Patterns {
    prefix: AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build([
            "AKIA",
            "ASIA",
            "gh",
            "github_pat_",
            "sk-",
            "eyJ",
            "-----BEGIN",
            ":",
            "xox",
            "sk_",
            "rk_",
            "?",
            "&",
            "key",
            "token",
            "secret",
            "password",
            "authorization",
            "credential",
            "bearer",
            "passwd",
            "auth",
        ])
        .unwrap(),
    set: RegexSet::new(RULES.iter().map(|r| r.1)).unwrap(),
    patterns: RULES.iter().map(|r| Regex::new(r.1).unwrap()).collect(),
    blob: Regex::new(r"[A-Za-z0-9+/_-]{16,}={0,2}").unwrap(),
});
fn high_entropy(s: &str) -> bool {
    if s.len() < 20 || s.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
        return false;
    }
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    counts
        .into_iter()
        .filter(|&n| n > 0)
        .map(|n| {
            let p = n as f64 / s.len() as f64;
            -p * p.log2()
        })
        .sum::<f64>()
        >= 3.8
}
fn direct(s: &str, out: &mut Vec<Finding>) {
    if !P.prefix.is_match(s) {
        return;
    }
    for i in P.set.matches(s).iter() {
        let kind = RULES[i].0;
        for caps in P.patterns[i].captures_iter(s) {
            let m = caps.get(1).unwrap_or_else(|| caps.get(0).unwrap());
            if kind != "ENTROPY" || high_entropy(m.as_str()) {
                out.push(Finding {
                    kind: kind.into(),
                    range: m.range(),
                });
            }
        }
    }
}
static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:key|token|secret|password|authorization|credential|passwd|auth)$").unwrap()
});
pub fn find(s: &str, key: &str, out: &mut Vec<Finding>) {
    direct(s, out);
    let token = s.strip_prefix("Basic ").unwrap_or(s);
    if FIELD.is_match(key) && token.bytes().all(|c| c.is_ascii_graphic()) && high_entropy(token) {
        out.push(Finding {
            kind: "ENTROPY".into(),
            range: 0..s.len(),
        });
    }
    for m in P.blob.find_iter(s) {
        let token = m.as_str().trim_end_matches('=');
        let Ok(bytes) = STANDARD_NO_PAD
            .decode(token)
            .or_else(|_| URL_SAFE_NO_PAD.decode(token))
        else {
            continue;
        };
        let decoded = String::from_utf8_lossy(&bytes);
        let mut matches = vec![];
        direct(&decoded, &mut matches);
        if matches.is_empty() {
            if let Some(unescaped) = super::decode::percent_decode(&decoded) {
                direct(&unescaped, &mut matches);
            }
        }
        if !matches.is_empty() {
            out.push(Finding {
                kind: "BASE64".into(),
                range: m.range(),
            });
        }
    }
}
