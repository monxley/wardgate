mod exfil;
mod secrets;
use serde_json::Value;
#[derive(Debug)]
pub struct Finding {
    pub kind: &'static str,
    pub range: std::ops::Range<usize>,
}
pub fn scan(s: &str) -> Vec<Finding> {
    let mut out = vec![];
    secrets::find(s, "", &mut out);
    exfil::find(s, &mut out);
    out
}
pub fn pre_call(v: &Value) -> Vec<Finding> {
    fn visit(v: &Value, key: &str, out: &mut Vec<Finding>) {
        match v {
            Value::String(s) => {
                secrets::find(s, key, out);
                exfil::find(s, out);
            }
            Value::Object(o) => {
                for (k, v) in o {
                    out.extend(scan(k));
                    visit(v, k, out);
                }
            }
            Value::Array(a) => {
                for item in a {
                    visit(item, key, out);
                }
            }
            _ => (),
        }
    }
    let mut out = vec![];
    visit(v, "", &mut out);
    out
}
fn replace(s: &mut String, key: &str) -> usize {
    let mut hits = vec![];
    secrets::find(s, key, &mut hits);
    if hits.is_empty() {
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
    fn visit(v: &mut Value, key: &str) -> usize {
        match v {
            Value::String(s) => replace(s, key),
            Value::Array(a) => a.iter_mut().map(|x| visit(x, key)).sum(),
            Value::Object(o) => {
                let mut count = 0;
                for (mut k, mut val) in std::mem::take(o) {
                    count += visit(&mut val, &k);
                    count += replace(&mut k, "");
                    o.insert(k, val);
                }
                count
            }
            _ => 0,
        }
    }
    visit(v, "")
}
pub fn response(bytes: Vec<u8>) -> anyhow::Result<(Vec<u8>, usize)> {
    if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
        let count = redact(&mut v);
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
    let count = replace(&mut s, "");
    Ok((s.into_bytes(), count))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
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
    }
}
