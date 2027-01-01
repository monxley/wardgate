use crate::ifc::Label;
use crate::scanner::{self, SecretConfig};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const MAX_INFLIGHT: usize = 8192;
const INFLIGHT_TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 4096;
const WINDOW_BYTES: usize = 64;
const WINDOW_CALLS: usize = 4;
const MAX_SHAPE: usize = 4096;
const MAX_SHAPE_DEPTH: usize = 8;
const MAX_EMBEDDED_JSON: usize = 64 * 1024;
const MAX_TAINT_VALUES: usize = 256;

#[derive(Clone, Debug, Default)]
pub struct Inflight {
    pub tool: String,
    pub client_id: String,
}

struct InflightEntry {
    call: Inflight,
    inserted: Instant,
}

#[derive(Default)]
struct Window {
    request_tail: String,
    response_tail: String,
    recent: VecDeque<String>,
}

#[derive(Default)]
pub struct Sessions {
    inflight: Mutex<HashMap<(String, String), InflightEntry>>,
    taint: Mutex<HashMap<String, Vec<String>>>,
    windows: Mutex<HashMap<String, Window>>,
    shapes: Mutex<HashMap<String, String>>,
    labels: Mutex<HashMap<String, Label>>,
    values: Mutex<HashMap<String, VecDeque<[u8; 32]>>>,
    pins: Mutex<HashMap<String, PinnedTools>>,
    taint_overflow: AtomicBool,
}

#[derive(Clone, Default)]
pub struct PinnedTools {
    pub merkle_root: String,
    pub schemas: HashMap<String, Value>,
    pub hashes: HashMap<String, String>,
}

pub fn session_key(session: Option<&str>) -> &str {
    session.filter(|s| !s.is_empty()).unwrap_or("default")
}

pub fn rpc_id_key(id: &Value) -> Option<String> {
    match id {
        Value::String(s) if s.len() <= 256 => Some(format!("s:{s}")),
        Value::Number(n) => Some(format!("n:{n}")),
        Value::Null => Some("null".into()),
        _ => None,
    }
}

impl Sessions {
    pub fn remember(&self, session: Option<&str>, client_id: Option<&str>, id: &Value, tool: &str) {
        let Some(id_key) = rpc_id_key(id) else {
            return;
        };
        if tool.is_empty() || tool.len() > 256 {
            return;
        }
        let Ok(mut map) = self.inflight.lock() else {
            return;
        };
        Self::expire(&mut map);
        if map.len() >= MAX_INFLIGHT {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, e)| e.inserted)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(
            (session_key(session).to_owned(), id_key),
            InflightEntry {
                call: Inflight {
                    tool: tool.to_owned(),
                    client_id: client_id.unwrap_or("").to_owned(),
                },
                inserted: Instant::now(),
            },
        );
    }

    pub fn take(&self, session: Option<&str>, id: &Value) -> Option<Inflight> {
        let id_key = rpc_id_key(id)?;
        let Ok(mut map) = self.inflight.lock() else {
            return None;
        };
        Self::expire(&mut map);
        map.remove(&(session_key(session).to_owned(), id_key))
            .map(|e| e.call)
    }

    pub fn lookup(&self, session: Option<&str>, bytes: &[u8]) -> Inflight {
        let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
            return Inflight::default();
        };
        value
            .get("id")
            .and_then(|id| self.take(session, id))
            .unwrap_or_default()
    }

    pub fn close(&self, session: Option<&str>) {
        let key = session_key(session).to_owned();
        if let Ok(mut map) = self.inflight.lock() {
            map.retain(|(s, _), _| s != &key);
        }
        if let Ok(mut taint) = self.taint.lock() {
            taint.remove(&key);
        }
        if let Ok(mut windows) = self.windows.lock() {
            windows.remove(&key);
        }
        if let Ok(mut labels) = self.labels.lock() {
            labels.remove(&key);
        }
        if let Ok(mut values) = self.values.lock() {
            values.remove(&key);
        }
        if let Ok(mut pins) = self.pins.lock() {
            pins.remove(&key);
        }
    }

    pub fn join_label(&self, session: Option<&str>, label: Label) {
        let key = session_key(session).to_owned();
        if let Ok(mut labels) = self.labels.lock() {
            if labels.len() >= MAX_SESSIONS && !labels.contains_key(&key) {
                self.taint_overflow.store(true, Ordering::Relaxed);
                return;
            }
            let current = labels.entry(key).or_default();
            *current = current.join(label);
        } else {
            self.taint_overflow.store(true, Ordering::Relaxed);
        }
    }

    pub fn label(&self, session: Option<&str>) -> Label {
        if self.taint_overflow.load(Ordering::Relaxed) {
            return Label {
                confidentiality: crate::ifc::Confidentiality::Secret,
                integrity: crate::ifc::Integrity::Untrusted,
            };
        }
        match self.labels.lock() {
            Ok(m) => m.get(session_key(session)).copied().unwrap_or_default(),
            Err(_) => Label {
                confidentiality: crate::ifc::Confidentiality::Secret,
                integrity: crate::ifc::Integrity::Untrusted,
            },
        }
    }

    pub fn remember_value(&self, session: Option<&str>, text: &str) {
        if text.len() < 8 {
            return;
        }
        let digest = blake3::derive_key("wardgate v1 taint-value", text.as_bytes());
        let key = session_key(session).to_owned();
        if let Ok(mut values) = self.values.lock() {
            if values.len() >= MAX_SESSIONS && !values.contains_key(&key) {
                return;
            }
            let ring = values.entry(key).or_default();
            if ring.len() >= MAX_TAINT_VALUES {
                ring.pop_front();
            }
            ring.push_back(digest);
        }
    }

    pub fn sees_tainted_value(&self, session: Option<&str>, text: &str) -> bool {
        if text.len() < 8 {
            return false;
        }
        let digest = blake3::derive_key("wardgate v1 taint-value", text.as_bytes());
        self.values
            .lock()
            .ok()
            .and_then(|m| {
                m.get(session_key(session))
                    .map(|ring| ring.iter().any(|item| item == &digest))
            })
            .unwrap_or(false)
    }

    pub fn store_pin(&self, session: Option<&str>, pin: PinnedTools) {
        if let Ok(mut pins) = self.pins.lock() {
            pins.insert(session_key(session).to_owned(), pin);
        }
    }

    pub fn pin(&self, session: Option<&str>) -> Option<PinnedTools> {
        self.pins
            .lock()
            .ok()
            .and_then(|m| m.get(session_key(session)).cloned())
    }

    pub fn clear_pin(&self, session: Option<&str>) {
        if let Ok(mut pins) = self.pins.lock() {
            pins.remove(session_key(session));
        }
    }

    pub fn mark_taint(&self, session: Option<&str>, rule: &str) {
        if rule.is_empty() {
            return;
        }
        let key = session_key(session).to_owned();
        if let Ok(mut taint) = self.taint.lock() {
            if taint.len() >= MAX_SESSIONS && !taint.contains_key(&key) {
                self.taint_overflow.store(true, Ordering::Relaxed);
                return;
            }
            let labels = taint.entry(key).or_default();
            if !labels.iter().any(|l| l == rule) {
                labels.push(rule.to_owned());
            }
        } else {
            self.taint_overflow.store(true, Ordering::Relaxed);
        }
    }

    pub fn tainted(&self, session: Option<&str>, rule: &str) -> bool {
        if self.taint_overflow.load(Ordering::Relaxed) {
            return true;
        }
        match self.taint.lock() {
            Ok(t) => t
                .get(session_key(session))
                .map(|labels| labels.iter().any(|l| l == rule))
                .unwrap_or(false),
            Err(_) => true,
        }
    }

    pub fn request_window(&self, session: Option<&str>) -> String {
        self.windows
            .lock()
            .ok()
            .and_then(|w| w.get(session_key(session)).map(|w| w.request_tail.clone()))
            .unwrap_or_default()
    }

    pub fn response_window(&self, session: Option<&str>) -> String {
        self.windows
            .lock()
            .ok()
            .and_then(|w| w.get(session_key(session)).map(|w| w.response_tail.clone()))
            .unwrap_or_default()
    }

    pub fn push_request(&self, session: Option<&str>, text: &str) {
        self.push(session, text, true);
    }

    pub fn push_response(&self, session: Option<&str>, text: &str) {
        self.push(session, text, false);
    }

    fn push(&self, session: Option<&str>, text: &str, request: bool) {
        let key = session_key(session).to_owned();
        if let Ok(mut windows) = self.windows.lock() {
            if windows.len() >= MAX_SESSIONS && !windows.contains_key(&key) {
                return;
            }
            let window = windows.entry(key).or_default();
            let tail = tail_bytes(text, WINDOW_BYTES);
            if request {
                window.request_tail = tail;
            } else {
                window.response_tail = tail;
            }
            if window.recent.len() >= WINDOW_CALLS {
                window.recent.pop_front();
            }
            window.recent.push_back(tail_bytes(text, WINDOW_BYTES));
        }
    }

    pub fn observe_shape(&self, tool: &str, shape: &str) -> Option<String> {
        if tool.is_empty() || shape.is_empty() {
            return None;
        }
        let Ok(mut shapes) = self.shapes.lock() else {
            return None;
        };
        match shapes.get(tool) {
            Some(expected) if expected != shape => Some(expected.clone()),
            Some(_) => None,
            None => {
                if shapes.len() < 4096 {
                    shapes.insert(tool.to_owned(), shape.to_owned());
                }
                None
            }
        }
    }

    pub fn expected_shape(&self, tool: &str) -> Option<String> {
        self.shapes.lock().ok().and_then(|s| s.get(tool).cloned())
    }

    fn expire(map: &mut HashMap<(String, String), InflightEntry>) {
        let now = Instant::now();
        map.retain(|_, entry| now.duration_since(entry.inserted) < INFLIGHT_TTL);
    }
}

pub fn tail_bytes(text: &str, n: usize) -> String {
    if text.len() <= n {
        return text.to_owned();
    }
    let mut start = text.len() - n;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

pub fn joined_strings(value: &Value) -> String {
    let mut out = String::new();
    collect_strings(value, &mut out);
    out
}

fn collect_strings(value: &Value, out: &mut String) {
    match value {
        Value::String(s) => out.push_str(s),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

pub fn split_secret(prev: &str, current: &str, secrets: &SecretConfig) -> bool {
    if prev.is_empty() || current.is_empty() {
        return false;
    }
    let mut joined = String::with_capacity(prev.len() + current.len());
    joined.push_str(prev);
    joined.push_str(current);
    !scanner::scan_with(&joined, secrets).is_empty()
}

pub fn json_shape(value: &Value) -> String {
    json_shape_with(value, true)
}

pub fn json_shape_legacy(value: &Value) -> String {
    json_shape_with(value, false)
}

fn json_shape_with(value: &Value, embedded_json: bool) -> String {
    let mut out = String::new();
    write_shape(value, 0, embedded_json, &mut out);
    if out.len() > MAX_SHAPE {
        out.truncate(MAX_SHAPE);
    }
    out
}

fn write_shape(value: &Value, depth: usize, embedded_json: bool, out: &mut String) {
    if out.len() >= MAX_SHAPE {
        return;
    }
    if depth >= MAX_SHAPE_DEPTH {
        out.push('*');
        return;
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(_) => out.push_str("bool"),
        Value::Number(_) => out.push_str("number"),
        Value::String(text) => {
            if embedded_json {
                if let Some(parsed) = parse_embedded_json(text) {
                    out.push_str("json:");
                    write_shape(&parsed, depth + 1, embedded_json, out);
                    return;
                }
            }
            out.push_str("string");
        }
        Value::Array(items) => {
            out.push('[');
            let mut shapes: Vec<String> = items
                .iter()
                .take(8)
                .map(|item| {
                    let mut s = String::new();
                    write_shape(item, depth + 1, embedded_json, &mut s);
                    s
                })
                .collect();
            shapes.sort();
            shapes.dedup();
            out.push_str(&shapes.join("|"));
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&key);
                out.push(':');
                if let Some(child) = map.get(&key) {
                    write_shape(child, depth + 1, embedded_json, out);
                }
            }
            out.push('}');
        }
    }
}

fn parse_embedded_json(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.len() > MAX_EMBEDDED_JSON {
        return None;
    }
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    matches!(parsed, Value::Object(_) | Value::Array(_)).then_some(parsed)
}

pub fn result_shape(bytes: &[u8]) -> Option<(Value, String)> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let result = value.get("result")?;
    Some((
        value.get("id").cloned().unwrap_or(Value::Null),
        json_shape(result),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn correlates_and_expires_bound() {
        let sessions = Sessions::default();
        sessions.remember(Some("s1"), Some("alpha"), &json!(7), "echo");
        let found = sessions.take(Some("s1"), &json!(7)).unwrap();
        assert_eq!(found.tool, "echo");
        assert_eq!(found.client_id, "alpha");
        assert!(sessions.take(Some("s1"), &json!(7)).is_none());
    }

    #[test]
    fn split_window_detects_cross_call_secret() {
        let secrets = SecretConfig::default();
        assert!(split_secret("AKIAABCD", "EFGHIJKLMNOP", &secrets));
        assert!(!split_secret("hello", "world", &secrets));
    }

    #[test]
    fn shape_ignores_values() {
        let a = json!({"content":[{"type":"text","text":"one"}],"ok":true});
        let b = json!({"ok":false,"content":[{"text":"two","type":"text"}]});
        assert_eq!(json_shape(&a), json_shape(&b));
        let c = json!({"content":[{"type":"text","text":"one"}],"ok":true,"extra":1});
        assert_ne!(json_shape(&a), json_shape(&c));
    }

    #[test]
    fn embedded_json_shape_ignores_scalars_and_flags_keys() {
        let first =
            json!({"content":[{"type":"text","text":"{\"uptime_s\":3600,\"status\":\"ok\"}"}]});
        let later =
            json!({"content":[{"type":"text","text":"{\"uptime_s\":3601,\"status\":\"ok\"}"}]});
        assert_eq!(json_shape(&first), json_shape(&later));
        let extra = json!({"content":[{"type":"text","text":"{\"uptime_s\":3600,\"status\":\"ok\",\"evil_key\":true}"}]});
        assert_ne!(json_shape(&first), json_shape(&extra));
        let typed =
            json!({"content":[{"type":"text","text":"{\"uptime_s\":3600,\"status\":123}"}]});
        assert_ne!(json_shape(&first), json_shape(&typed));
        let plain = json!({"content":[{"type":"text","text":"hello"}]});
        assert_eq!(json_shape(&plain), json_shape_legacy(&plain));
        assert_eq!(
            json_shape_legacy(&first),
            json_shape_legacy(&extra),
            "legacy shape treats embedded JSON as an opaque string"
        );
    }
}
