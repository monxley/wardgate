mod decode;
pub mod egress;
mod exfil;
mod secrets;
use crate::policy::schema::{compile_secret_regex, Defaults};
use anyhow::Result;
use regex::Regex;
use serde_json::Value;
use std::borrow::Cow;

#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: Cow<'static, str>,
    pub range: std::ops::Range<usize>,
}

#[derive(Clone, Default)]
pub struct SecretConfig {
    patterns: Vec<(String, Regex)>,
    allowlist: Vec<(Regex, Vec<String>)>,
}

impl SecretConfig {
    pub fn from_defaults(defaults: &Defaults) -> Result<Self> {
        let mut patterns = Vec::new();
        for p in &defaults.secret_patterns {
            patterns.push((p.name.clone(), compile_secret_regex(&p.pattern)?));
        }
        let mut allowlist = Vec::new();
        for a in &defaults.secret_allowlist {
            allowlist.push((compile_secret_regex(&a.pattern)?, a.tools.clone()));
        }
        Ok(Self {
            patterns,
            allowlist,
        })
    }
    fn extra_hits(&self, s: &str, out: &mut Vec<Finding>) {
        for (name, re) in &self.patterns {
            for m in re.find_iter(s) {
                out.push(Finding {
                    kind: Cow::Owned(name.clone()),
                    range: m.range(),
                });
            }
        }
    }
    fn suppressed(&self, tool: &str, text: &str) -> bool {
        self.allowlist.iter().any(|(re, tools)| {
            (tools.is_empty() || tools.iter().any(|t| t == tool)) && re.is_match(text)
        })
    }
    pub fn filter(&self, tool: &str, source: &str, hits: Vec<Finding>) -> Vec<Finding> {
        hits.into_iter()
            .filter(|h| {
                let matched = source.get(h.range.clone()).unwrap_or(source);
                !self.suppressed(tool, matched) && !self.suppressed(tool, source)
            })
            .collect()
    }
}

pub fn scan(s: &str) -> Vec<Finding> {
    scan_with(s, &SecretConfig::default())
}
pub fn scan_with(s: &str, extra: &SecretConfig) -> Vec<Finding> {
    let mut out = vec![];
    scan_into(s, "", extra, &mut out);
    extra.filter("", s, out)
}
fn scan_into(s: &str, key: &str, extra: &SecretConfig, out: &mut Vec<Finding>) {
    secrets::find(s, key, out);
    extra.extra_hits(s, out);
    exfil::find(s, out);
    if let Some(decoded) = decode::percent_decode(s) {
        secrets::find(&decoded, key, out);
        extra.extra_hits(&decoded, out);
        exfil::find(&decoded, out);
        if let Some(again) = decode::percent_decode(&decoded) {
            secrets::find(&again, key, out);
            extra.extra_hits(&again, out);
            exfil::find(&again, out);
        }
    }
    if let Some(bytes) = decode::hex_decode(s) {
        let decoded = String::from_utf8_lossy(&bytes);
        secrets::find(&decoded, key, out);
        extra.extra_hits(&decoded, out);
        exfil::find(&decoded, out);
    }
}
pub fn pre_call(v: &Value) -> Vec<Finding> {
    pre_call_with(v, "", &SecretConfig::default())
}
pub fn pre_call_with(v: &Value, tool: &str, extra: &SecretConfig) -> Vec<Finding> {
    fn visit(
        v: &Value,
        key: &str,
        extra: &SecretConfig,
        out: &mut Vec<Finding>,
        joined: &mut String,
        strings: &mut usize,
    ) {
        match v {
            Value::String(s) => {
                scan_into(s, key, extra, out);
                joined.push_str(s);
                *strings += 1;
            }
            Value::Object(o) => {
                for (k, v) in o {
                    scan_into(k, "", extra, out);
                    visit(v, k, extra, out, joined, strings);
                }
            }
            Value::Array(a) => {
                for item in a {
                    visit(item, key, extra, out, joined, strings);
                }
            }
            _ => (),
        }
    }
    let mut out = vec![];
    let mut joined = String::new();
    let mut strings = 0;
    visit(v, "", extra, &mut out, &mut joined, &mut strings);
    if strings > 1 && joined.len() >= 16 {
        scan_into(&joined, "", extra, &mut out);
    }
    extra.filter(tool, &joined, out)
}
fn replace_with(s: &mut String, key: &str, extra: &SecretConfig) -> usize {
    let mut hits = vec![];
    secrets::find(s, key, &mut hits);
    extra.extra_hits(s, &mut hits);
    hits = extra.filter("", s, hits);
    if hits.is_empty() {
        if let Some(decoded) = decode::percent_decode(s) {
            secrets::find(&decoded, key, &mut hits);
            extra.extra_hits(&decoded, &mut hits);
            hits = extra.filter("", &decoded, hits);
            if !hits.is_empty() {
                *s = "[REDACTED:ENCODED]".into();
                return 1;
            }
        }
        return 0;
    }
    hits.sort_by_key(|h| h.range.start);
    let mut result = String::new();
    let mut end = 0;
    let mut count = 0;
    for h in hits {
        if h.range.start >= end {
            result.push_str(&s[end..h.range.start]);
            result.push_str(&format!("[REDACTED:{}]", h.kind));
            count += 1;
        }
        end = end.max(h.range.end);
    }
    result.push_str(&s[end..]);
    *s = result;
    count
}
pub fn redact(v: &mut Value) -> usize {
    redact_with(v, &SecretConfig::default())
}
pub fn redact_with(v: &mut Value, extra: &SecretConfig) -> usize {
    fn visit(v: &mut Value, key: &str, extra: &SecretConfig) -> usize {
        match v {
            Value::String(s) => replace_with(s, key, extra),
            Value::Array(a) => a.iter_mut().map(|x| visit(x, key, extra)).sum(),
            Value::Object(o) => {
                let mut count = 0;
                for (mut k, mut val) in std::mem::take(o) {
                    count += visit(&mut val, &k, extra);
                    count += replace_with(&mut k, "", extra);
                    o.insert(k, val);
                }
                count
            }
            _ => 0,
        }
    }
    visit(v, "", extra)
}
pub fn response(bytes: Vec<u8>) -> anyhow::Result<(Vec<u8>, usize)> {
    response_with_overlap(bytes, "")
}
pub fn response_with_overlap(bytes: Vec<u8>, overlap: &str) -> anyhow::Result<(Vec<u8>, usize)> {
    response_with_overlap_cfg(bytes, overlap, &SecretConfig::default())
}
pub fn response_with_overlap_cfg(
    bytes: Vec<u8>,
    overlap: &str,
    extra: &SecretConfig,
) -> anyhow::Result<(Vec<u8>, usize)> {
    if !overlap.is_empty() {
        let mut joined = overlap.to_owned();
        joined.push_str(&String::from_utf8_lossy(&bytes));
        if !scan_with(&joined, extra).is_empty()
            && scan_with(&String::from_utf8_lossy(&bytes), extra).is_empty()
        {
            if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
                let count = redact_with(&mut v, extra).max(1);
                return Ok((serde_json::to_vec(&v)?, count));
            }
            return Ok((b"[REDACTED:SPLIT]".to_vec(), 1));
        }
    }
    if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
        let count = redact_with(&mut v, extra);
        return Ok((
            if count == 0 {
                bytes
            } else {
                serde_json::to_vec(&v)?
            },
            count,
        ));
    }
    let mut s = String::from_utf8(bytes)?;
    let count = replace_with(&mut s, "", extra);
    Ok((s.into_bytes(), count))
}
pub fn tail_overlap(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let mut start = s.len().saturating_sub(48);
    while start > 0 && !s.is_char_boundary(start) {
        start -= 1;
    }
    s[start..].to_owned()
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn tail_overlap_respects_utf8_boundaries() {
        let text = "می‌خواهم 👩‍💻 नमस्ते and more padding to exceed the window";
        let tail = tail_overlap(text.as_bytes());
        assert!(text.ends_with(&tail));
        assert!(tail.is_char_boundary(0));
    }
    #[test]
    fn secrets_and_context() {
        let stripe_fixture = ["sk", "live", "abcdefghijklmnopqrstuvwxyz"].join("_");
        for s in [
            "AKIAABCDEFGHIJKLMNOP",
            "ghp_abcdefghijklmnopqrstuvwxyz",
            "sk-ant-abcdefghijklmnopqrstuvwxyz",
            "sk-proj-abcdefghijklmnopqrstuvwxyz",
            "eyJabc.abc.def",
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
            "123456789:abcdefghijklmnopqrstuvwxyz123456789",
            "xoxb-123456789abcdef",
            stripe_fixture.as_str(),
            "?token=short",
            "QUtJQUFCQ0RFRkdISUpLTE1OT1A=",
            "Authorization: Bearer A1b2C3d4E5f6G7h8I9j0",
        ] {
            assert!(!scan(s).is_empty(), "{s}");
            let mut v = json!([s]);
            assert_eq!(redact(&mut v), 1, "{s}");
            assert!(!v[0].as_str().unwrap().contains(s));
        }
        for s in [
            "normal text about the project",
            "token=123e4567-e89b-12d3-a456-426614174000",
            "key=abcdef0123456789abcdef0123456789",
            "A1b2C3d4E5f6G7h8I9j0",
        ] {
            assert!(scan(s).is_empty(), "{s}");
        }
        assert!(!pre_call(&json!({"api_key":"A1b2C3d4E5f6G7h8I9j0"})).is_empty());
    }
    #[test]
    fn encoded_and_split() {
        assert!(
            !scan("AKIAABCDEFGHIJKLMNOP".replace('A', "%41").as_str()).is_empty()
                || !scan("%41KIAABCDEFGHIJKLMNOP").is_empty()
        );
        assert!(!pre_call(&json!({"a":"AKIAABCD","b":"EFGHIJKLMNOP"})).is_empty());
        assert!(!scan(&hex::encode("AKIAABCDEFGHIJKLMNOP")).is_empty());
    }
    #[test]
    fn exfiltration() {
        for h in [
            "../",
            "..\\",
            "%2E%2e",
            "\0",
            "127.2.3.4",
            "169.254.169.254",
            "10.0.0.1",
            "172.31.0.1",
            "192.168.0.9",
            "::1",
            "fc00::a",
            "fdff::2",
            "fe80::a",
            "0.0.0.0",
            "localhost",
        ] {
            assert!(
                !pre_call(&json!({"nested":[format!("http://{h}")]})).is_empty(),
                "{h}"
            );
        }
        assert!(!scan("http://2130706433/").is_empty());
    }
}
