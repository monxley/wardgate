use crate::ifc::Label;
use crate::scanner::{self, SecretConfig};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_INFLIGHT: usize = 8192;
const INFLIGHT_TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 4096;
const MAX_SESSIONS_PER_CLIENT: usize = 256;
const SESSION_TTL: Duration = Duration::from_secs(1800);
const MAX_SESSION_ID_LEN: usize = 128;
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

type Scope = (String, String);

#[derive(Default)]
struct SessionMaps {
    taint: HashMap<Scope, Vec<String>>,
    windows: HashMap<Scope, Window>,
    labels: HashMap<Scope, Label>,
    values: HashMap<Scope, VecDeque<[u8; 32]>>,
    pins: HashMap<Scope, PinnedTools>,
    seen: HashMap<Scope, Instant>,
    overflow: HashSet<Scope>,
}

pub struct Sessions {
    inflight: Mutex<HashMap<(String, String, String), InflightEntry>>,
    maps: Mutex<SessionMaps>,
    shapes: Mutex<HashMap<String, String>>,
    ttl: Duration,
    max_sessions: usize,
    max_per_client: usize,
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            inflight: Mutex::default(),
            maps: Mutex::default(),
            shapes: Mutex::default(),
            ttl: SESSION_TTL,
            max_sessions: MAX_SESSIONS,
            max_per_client: MAX_SESSIONS_PER_CLIENT,
        }
    }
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

pub fn client_key(client: Option<&str>) -> &str {
    client.unwrap_or("")
}

pub fn scope_key(client: Option<&str>, session: Option<&str>) -> Scope {
    (
        client_key(client).to_owned(),
        session_key(session).to_owned(),
    )
}

/// MCP session ids are opaque, but they must be bounded and free of separators
/// that would collide with the internal `(client_id, session_id)` key.
pub fn validate_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SESSION_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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
    #[cfg(test)]
    pub fn for_test(ttl: Duration, max_sessions: usize, max_per_client: usize) -> Self {
        Self {
            inflight: Mutex::default(),
            maps: Mutex::default(),
            shapes: Mutex::default(),
            ttl,
            max_sessions,
            max_per_client,
        }
    }

    fn secret_untrusted() -> Label {
        Label {
            confidentiality: crate::ifc::Confidentiality::Secret,
            integrity: crate::ifc::Integrity::Untrusted,
        }
    }

    fn expire_maps(&self, maps: &mut SessionMaps) {
        let now = Instant::now();
        let ttl = self.ttl;
        let stale: Vec<Scope> = maps
            .seen
            .iter()
            .filter(|(_, seen)| now.duration_since(**seen) >= ttl)
            .map(|(key, _)| key.clone())
            .collect();
        for key in stale {
            maps.taint.remove(&key);
            maps.windows.remove(&key);
            maps.labels.remove(&key);
            maps.values.remove(&key);
            maps.pins.remove(&key);
            maps.seen.remove(&key);
            maps.overflow.remove(&key);
        }
    }

    fn client_sessions(maps: &SessionMaps, client: &str) -> usize {
        maps.seen.keys().filter(|(c, _)| c == client).count()
    }

    fn admit(&self, maps: &mut SessionMaps, key: &Scope) -> bool {
        self.expire_maps(maps);
        if maps.seen.contains_key(key) {
            maps.seen.insert(key.clone(), Instant::now());
            maps.overflow.remove(key);
            return true;
        }
        if maps.seen.len() >= self.max_sessions
            || Self::client_sessions(maps, &key.0) >= self.max_per_client
        {
            maps.overflow.insert(key.clone());
            return false;
        }
        maps.seen.insert(key.clone(), Instant::now());
        true
    }

    fn overflowed(maps: &SessionMaps, key: &Scope) -> bool {
        maps.overflow.contains(key) && !maps.seen.contains_key(key)
    }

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
            (
                client_key(client_id).to_owned(),
                session_key(session).to_owned(),
                id_key,
            ),
            InflightEntry {
                call: Inflight {
                    tool: tool.to_owned(),
                    client_id: client_id.unwrap_or("").to_owned(),
                },
                inserted: Instant::now(),
            },
        );
    }

    pub fn take(
        &self,
        session: Option<&str>,
        client_id: Option<&str>,
        id: &Value,
    ) -> Option<Inflight> {
        let id_key = rpc_id_key(id)?;
        let Ok(mut map) = self.inflight.lock() else {
            return None;
        };
        Self::expire(&mut map);
        map.remove(&(
            client_key(client_id).to_owned(),
            session_key(session).to_owned(),
            id_key,
        ))
        .map(|e| e.call)
    }

    pub fn lookup(&self, session: Option<&str>, client_id: Option<&str>, bytes: &[u8]) -> Inflight {
        let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
            return Inflight::default();
        };
        value
            .get("id")
            .and_then(|id| self.take(session, client_id, id))
            .unwrap_or_default()
    }

    pub fn close(&self, session: Option<&str>, client_id: Option<&str>) {
        let key = scope_key(client_id, session);
        if let Ok(mut map) = self.inflight.lock() {
            map.retain(|(c, s, _), _| !(c == &key.0 && s == &key.1));
        }
        if let Ok(mut maps) = self.maps.lock() {
            maps.taint.remove(&key);
            maps.windows.remove(&key);
            maps.labels.remove(&key);
            maps.values.remove(&key);
            maps.pins.remove(&key);
            maps.seen.remove(&key);
            maps.overflow.remove(&key);
        }
    }

    pub fn join_label(&self, session: Option<&str>, client_id: Option<&str>, label: Label) {
        let key = scope_key(client_id, session);
        let Ok(mut maps) = self.maps.lock() else {
            return;
        };
        if !self.admit(&mut maps, &key) {
            return;
        }
        let current = maps.labels.entry(key).or_default();
        *current = current.join(label);
    }

    pub fn label(&self, session: Option<&str>, client_id: Option<&str>) -> Label {
        let key = scope_key(client_id, session);
        match self.maps.lock() {
            Ok(mut maps) => {
                self.expire_maps(&mut maps);
                if Self::overflowed(&maps, &key) {
                    return Self::secret_untrusted();
                }
                maps.labels.get(&key).copied().unwrap_or_default()
            }
            Err(_) => Self::secret_untrusted(),
        }
    }

    pub fn remember_value(&self, session: Option<&str>, client_id: Option<&str>, text: &str) {
        if text.len() < 8 {
            return;
        }
        let digest = blake3::derive_key("wardgate v1 taint-value", text.as_bytes());
        let key = scope_key(client_id, session);
        let Ok(mut maps) = self.maps.lock() else {
            return;
        };
        if !self.admit(&mut maps, &key) {
            return;
        }
        let ring = maps.values.entry(key).or_default();
        if ring.len() >= MAX_TAINT_VALUES {
            ring.pop_front();
        }
        ring.push_back(digest);
    }

    pub fn sees_tainted_value(
        &self,
        session: Option<&str>,
        client_id: Option<&str>,
        text: &str,
    ) -> bool {
        if text.len() < 8 {
            return false;
        }
        let digest = blake3::derive_key("wardgate v1 taint-value", text.as_bytes());
        let key = scope_key(client_id, session);
        match self.maps.lock() {
            Ok(mut maps) => {
                self.expire_maps(&mut maps);
                if Self::overflowed(&maps, &key) {
                    return true;
                }
                maps.values
                    .get(&key)
                    .map(|ring| ring.iter().any(|item| item == &digest))
                    .unwrap_or(false)
            }
            Err(_) => true,
        }
    }

    pub fn store_pin(&self, session: Option<&str>, client_id: Option<&str>, pin: PinnedTools) {
        let key = scope_key(client_id, session);
        if let Ok(mut maps) = self.maps.lock() {
            if self.admit(&mut maps, &key) {
                maps.pins.insert(key, pin);
            }
        }
    }

    pub fn pin(&self, session: Option<&str>, client_id: Option<&str>) -> Option<PinnedTools> {
        let key = scope_key(client_id, session);
        self.maps.lock().ok().and_then(|mut maps| {
            self.expire_maps(&mut maps);
            maps.pins.get(&key).cloned()
        })
    }

    pub fn clear_pin(&self, session: Option<&str>, client_id: Option<&str>) {
        let key = scope_key(client_id, session);
        if let Ok(mut maps) = self.maps.lock() {
            maps.pins.remove(&key);
        }
    }

    pub fn mark_taint(&self, session: Option<&str>, client_id: Option<&str>, rule: &str) {
        if rule.is_empty() {
            return;
        }
        let key = scope_key(client_id, session);
        let Ok(mut maps) = self.maps.lock() else {
            return;
        };
        if !self.admit(&mut maps, &key) {
            return;
        }
        let labels = maps.taint.entry(key).or_default();
        if !labels.iter().any(|l| l == rule) {
            labels.push(rule.to_owned());
        }
    }

    pub fn tainted(&self, session: Option<&str>, client_id: Option<&str>, rule: &str) -> bool {
        let key = scope_key(client_id, session);
        match self.maps.lock() {
            Ok(mut maps) => {
                self.expire_maps(&mut maps);
                if Self::overflowed(&maps, &key) {
                    return true;
                }
                maps.taint
                    .get(&key)
                    .map(|labels| labels.iter().any(|l| l == rule))
                    .unwrap_or(false)
            }
            Err(_) => true,
        }
    }

    pub fn request_window(&self, session: Option<&str>, client_id: Option<&str>) -> String {
        let key = scope_key(client_id, session);
        self.maps
            .lock()
            .ok()
            .and_then(|maps| maps.windows.get(&key).map(|w| w.request_tail.clone()))
            .unwrap_or_default()
    }

    pub fn response_window(&self, session: Option<&str>, client_id: Option<&str>) -> String {
        let key = scope_key(client_id, session);
        self.maps
            .lock()
            .ok()
            .and_then(|maps| maps.windows.get(&key).map(|w| w.response_tail.clone()))
            .unwrap_or_default()
    }

    pub fn push_request(&self, session: Option<&str>, client_id: Option<&str>, text: &str) {
        self.push(session, client_id, text, true);
    }

    pub fn push_response(&self, session: Option<&str>, client_id: Option<&str>, text: &str) {
        self.push(session, client_id, text, false);
    }

    fn push(&self, session: Option<&str>, client_id: Option<&str>, text: &str, request: bool) {
        let key = scope_key(client_id, session);
        if let Ok(mut maps) = self.maps.lock() {
            if !self.admit(&mut maps, &key) {
                return;
            }
            let window = maps.windows.entry(key).or_default();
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

    fn expire(map: &mut HashMap<(String, String, String), InflightEntry>) {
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
        let found = sessions.take(Some("s1"), Some("alpha"), &json!(7)).unwrap();
        assert_eq!(found.tool, "echo");
        assert_eq!(found.client_id, "alpha");
        assert!(sessions
            .take(Some("s1"), Some("alpha"), &json!(7))
            .is_none());
        assert!(sessions.take(Some("s1"), Some("beta"), &json!(7)).is_none());
    }

    #[test]
    fn session_id_validation_rejects_unsafe_values() {
        assert!(validate_session_id("abc-123._X"));
        assert!(!validate_session_id(""));
        assert!(!validate_session_id("has space"));
        assert!(!validate_session_id("slash/id"));
        assert!(!validate_session_id(&"a".repeat(129)));
    }

    #[test]
    fn flood_from_one_client_does_not_taint_another() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 16, 2);
        sessions.mark_taint(Some("keep"), Some("beta"), "beta-rule");
        for i in 0..8 {
            sessions.mark_taint(Some(&format!("a{i}")), Some("alpha"), "alpha-rule");
        }
        assert!(sessions.tainted(Some("a7"), Some("alpha"), "alpha-rule"));
        assert!(!sessions.tainted(Some("keep"), Some("beta"), "alpha-rule"));
        assert!(sessions.tainted(Some("keep"), Some("beta"), "beta-rule"));
    }

    #[test]
    fn overflow_taints_only_the_new_key() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 8, 2);
        sessions.mark_taint(Some("a1"), Some("alpha"), "rule");
        sessions.mark_taint(Some("a2"), Some("alpha"), "rule");
        sessions.mark_taint(Some("a3"), Some("alpha"), "rule");
        assert!(sessions.tainted(Some("a3"), Some("alpha"), "rule"));
        assert!(sessions.tainted(Some("a1"), Some("alpha"), "rule"));
        sessions.mark_taint(Some("b1"), Some("beta"), "other");
        assert!(sessions.tainted(Some("b1"), Some("beta"), "other"));
        assert!(!sessions.tainted(Some("b1"), Some("beta"), "rule"));
        assert!(!sessions.tainted(Some("a1"), Some("beta"), "rule"));
    }

    #[test]
    fn ttl_releases_a_slot_without_touching_other_clients() {
        let sessions = Sessions::for_test(Duration::from_millis(30), 8, 1);
        sessions.mark_taint(Some("keep"), Some("beta"), "beta-rule");
        sessions.mark_taint(Some("old"), Some("alpha"), "alpha-rule");
        sessions.mark_taint(Some("new"), Some("alpha"), "alpha-rule");
        assert!(sessions.tainted(Some("new"), Some("alpha"), "alpha-rule"));
        std::thread::sleep(Duration::from_millis(40));
        sessions.mark_taint(Some("keep"), Some("beta"), "beta-rule");
        sessions.mark_taint(Some("fresh"), Some("alpha"), "alpha-rule");
        assert!(sessions.tainted(Some("fresh"), Some("alpha"), "alpha-rule"));
        assert!(sessions.tainted(Some("keep"), Some("beta"), "beta-rule"));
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
