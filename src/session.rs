use crate::ifc::Label;
use crate::scanner::{self, SecretConfig};
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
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

struct Live {
    touched: Instant,
    gen: u64,
}

#[derive(Default)]
struct SessionMaps {
    taint: HashMap<Scope, Vec<String>>,
    windows: HashMap<Scope, Window>,
    labels: HashMap<Scope, Label>,
    values: HashMap<Scope, VecDeque<[u8; 32]>>,
    pins: HashMap<Scope, PinnedTools>,
    seen: HashMap<Scope, Live>,
    /// Tombstones are removed only by session DELETE. They have no TTL.
    /// Expiry lands here. When a tombstone cannot be stored, the live session
    /// stays tainted in place and is not admitted again as a clean session.
    tombstones: HashSet<Scope>,
    tombstone_clients: HashMap<String, usize>,
    clients: HashMap<String, usize>,
    expiry: BinaryHeap<Reverse<(Instant, u64, Scope)>>,
    gen: u64,
}

pub struct Sessions {
    inflight: Mutex<HashMap<(String, String, String), InflightEntry>>,
    maps: Mutex<SessionMaps>,
    shapes: Mutex<HashMap<String, String>>,
    ttl: Duration,
    max_sessions: usize,
    max_per_client: usize,
    anonymous_share_percent: usize,
    clock_start: Instant,
    clock_offset: Mutex<Duration>,
    #[cfg(test)]
    tombstone_fail: std::sync::atomic::AtomicBool,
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
            anonymous_share_percent: 25,
            clock_start: Instant::now(),
            clock_offset: Mutex::new(Duration::ZERO),
            #[cfg(test)]
            tombstone_fail: std::sync::atomic::AtomicBool::new(false),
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
            anonymous_share_percent: 25,
            clock_start: Instant::now(),
            clock_offset: Mutex::new(Duration::ZERO),
            tombstone_fail: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub fn fail_tombstones(&self) {
        self.tombstone_fail
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub fn advance(&self, by: Duration) {
        if let Ok(mut offset) = self.clock_offset.lock() {
            *offset += by;
        }
    }

    #[cfg(test)]
    pub fn tombstone_len(&self) -> usize {
        self.maps
            .lock()
            .map(|maps| maps.tombstones.len())
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub fn live_len(&self) -> usize {
        self.maps.lock().map(|maps| maps.seen.len()).unwrap_or(0)
    }

    fn now(&self) -> Instant {
        let offset = self
            .clock_offset
            .lock()
            .map(|offset| *offset)
            .unwrap_or(Duration::ZERO);
        self.clock_start + offset
    }

    fn secret_untrusted() -> Label {
        Label {
            confidentiality: crate::ifc::Confidentiality::Secret,
            integrity: crate::ifc::Integrity::Untrusted,
        }
    }

    pub fn with_limits(
        ttl: Duration,
        max_sessions: usize,
        max_per_client: usize,
        anonymous_share_percent: usize,
    ) -> Self {
        if max_sessions == 0 || max_per_client == 0 || anonymous_share_percent == 0 {
            tracing::warn!("session limit 0 is coerced to 1");
        }
        Self {
            inflight: Mutex::default(),
            maps: Mutex::default(),
            shapes: Mutex::default(),
            ttl,
            max_sessions: max_sessions.clamp(1, 1_000_000),
            max_per_client: max_per_client.clamp(1, 1_000_000),
            anonymous_share_percent: anonymous_share_percent.clamp(1, 100),
            clock_start: Instant::now(),
            clock_offset: Mutex::new(Duration::ZERO),
            #[cfg(test)]
            tombstone_fail: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn client_cap(&self, client: &str) -> usize {
        if client.is_empty() {
            let share = self
                .max_sessions
                .saturating_mul(self.anonymous_share_percent)
                / 100;
            // At least one anonymous slot, and at least one slot left for an
            // authenticated client.
            share.max(1).min(self.max_sessions.saturating_sub(1))
        } else {
            self.max_per_client
        }
    }

    fn client_used(maps: &SessionMaps, client: &str) -> usize {
        let live = maps.clients.get(client).copied().unwrap_or(0);
        let dead = maps.tombstone_clients.get(client).copied().unwrap_or(0);
        live + dead
    }

    fn expire_maps(&self, maps: &mut SessionMaps) {
        let now = self.now();
        let ttl = self.ttl;
        let mut deferred = Vec::new();
        while let Some(Reverse((deadline, gen, key))) = maps.expiry.peek().cloned() {
            if deadline > now {
                break;
            }
            maps.expiry.pop();
            let Some(live) = maps.seen.get(&key) else {
                continue;
            };
            if live.gen != gen || now.duration_since(live.touched) < ttl {
                continue;
            }
            if self.store_tombstone(maps, key.clone()) {
                Self::drop_live(maps, &key);
            } else {
                deferred.push(Reverse((deadline, gen, key)));
            }
        }
        for entry in deferred {
            maps.expiry.push(entry);
        }
        if maps.expiry.len() > maps.seen.len().saturating_mul(2).saturating_add(16) {
            maps.expiry = maps
                .seen
                .iter()
                .map(|(key, live)| Reverse((live.touched + ttl, live.gen, key.clone())))
                .collect();
        }
    }

    fn store_tombstone(&self, maps: &mut SessionMaps, key: Scope) -> bool {
        #[cfg(test)]
        if self
            .tombstone_fail
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return false;
        }
        if maps.tombstones.contains(&key) {
            return true;
        }
        if maps.tombstones.len() >= self.max_sessions {
            return false;
        }
        maps.tombstones.insert(key.clone());
        *maps.tombstone_clients.entry(key.0).or_insert(0) += 1;
        true
    }

    fn drop_live(maps: &mut SessionMaps, key: &Scope) {
        if maps.seen.remove(key).is_some() {
            if let Some(count) = maps.clients.get_mut(&key.0) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    maps.clients.remove(&key.0);
                }
            }
        }
        maps.taint.remove(key);
        maps.windows.remove(key);
        maps.labels.remove(key);
        maps.values.remove(key);
        maps.pins.remove(key);
    }

    fn refresh(maps: &mut SessionMaps, key: &Scope, now: Instant, ttl: Duration) {
        maps.gen = maps.gen.saturating_add(1);
        let gen = maps.gen;
        if let Some(live) = maps.seen.get_mut(key) {
            live.touched = now;
            live.gen = gen;
        }
        maps.expiry.push(Reverse((now + ttl, gen, key.clone())));
    }

    fn live_session(&self, maps: &mut SessionMaps, key: &Scope) -> bool {
        self.expire_maps(maps);
        if maps.tombstones.contains(key) {
            return false;
        }
        let now = self.now();
        let Some(live) = maps.seen.get(key) else {
            return false;
        };
        if now.duration_since(live.touched) >= self.ttl {
            return false;
        }
        Self::refresh(maps, key, now, self.ttl);
        true
    }

    /// Create a session only when the upstream opens it. Unknown ids are never
    /// inserted here.
    pub fn open_session(&self, session: Option<&str>, client_id: Option<&str>) -> bool {
        let key = scope_key(client_id, session);
        let Ok(mut maps) = self.maps.lock() else {
            return false;
        };
        self.expire_maps(&mut maps);
        if maps.tombstones.contains(&key) {
            return false;
        }
        if maps.seen.contains_key(&key) {
            return self.live_session(&mut maps, &key);
        }
        if !self.can_open_locked(&maps, &key.0) {
            return false;
        }
        let now = self.now();
        maps.gen = maps.gen.saturating_add(1);
        let gen = maps.gen;
        maps.seen.insert(key.clone(), Live { touched: now, gen });
        *maps.clients.entry(key.0.clone()).or_insert(0) += 1;
        maps.expiry.push(Reverse((now + self.ttl, gen, key)));
        true
    }

    fn can_open_locked(&self, maps: &SessionMaps, client: &str) -> bool {
        let global = maps.seen.len() + maps.tombstones.len();
        global < self.max_sessions && Self::client_used(maps, client) < self.client_cap(client)
    }

    /// True when this client may start a new initialize. Saturation denies only
    /// that initialize; it does not create session state.
    pub fn can_open(&self, client_id: Option<&str>) -> bool {
        let client = client_key(client_id);
        match self.maps.lock() {
            Ok(mut maps) => {
                self.expire_maps(&mut maps);
                self.can_open_locked(&maps, client)
            }
            Err(_) => false,
        }
    }

    /// True when this already-opened session may proceed. Unknown ids are denied
    /// and create no state.
    pub fn allow_session(&self, session: Option<&str>, client_id: Option<&str>) -> bool {
        let key = scope_key(client_id, session);
        match self.maps.lock() {
            Ok(mut maps) => self.live_session(&mut maps, &key),
            Err(_) => false,
        }
    }

    pub fn knows_session(&self, session: Option<&str>, client_id: Option<&str>) -> bool {
        let key = scope_key(client_id, session);
        self.maps
            .lock()
            .map(|maps| maps.seen.contains_key(&key) || maps.tombstones.contains(&key))
            .unwrap_or(false)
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

    /// Remove this caller's session. Returns false when the id is unknown for
    /// that client, including a foreign or never-issued id.
    pub fn close(&self, session: Option<&str>, client_id: Option<&str>) -> bool {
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
            let removed_live = maps.seen.remove(&key).is_some();
            if removed_live {
                if let Some(count) = maps.clients.get_mut(&key.0) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        maps.clients.remove(&key.0);
                    }
                }
            }
            let removed_tombstone = maps.tombstones.remove(&key);
            if removed_tombstone {
                if let Some(count) = maps.tombstone_clients.get_mut(&key.0) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        maps.tombstone_clients.remove(&key.0);
                    }
                }
            }
            removed_live || removed_tombstone
        } else {
            false
        }
    }

    pub fn join_label(&self, session: Option<&str>, client_id: Option<&str>, label: Label) {
        let key = scope_key(client_id, session);
        let Ok(mut maps) = self.maps.lock() else {
            return;
        };
        if !self.live_session(&mut maps, &key) {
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
                if maps.tombstones.contains(&key) || !maps.seen.contains_key(&key) {
                    return Self::secret_untrusted();
                }
                let now = self.now();
                if maps
                    .seen
                    .get(&key)
                    .is_some_and(|live| now.duration_since(live.touched) >= self.ttl)
                {
                    return Self::secret_untrusted();
                }
                Self::refresh(&mut maps, &key, now, self.ttl);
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
        if !self.live_session(&mut maps, &key) {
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
                if maps.tombstones.contains(&key) {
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
            if self.live_session(&mut maps, &key) {
                maps.pins.insert(key, pin);
            }
        }
    }

    pub fn pin(&self, session: Option<&str>, client_id: Option<&str>) -> Option<PinnedTools> {
        let key = scope_key(client_id, session);
        self.maps.lock().ok().and_then(|mut maps| {
            self.expire_maps(&mut maps);
            if maps.tombstones.contains(&key) {
                return None;
            }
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
        if !self.live_session(&mut maps, &key) {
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
                if maps.tombstones.contains(&key) {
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
            if !self.live_session(&mut maps, &key) {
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
        assert!(sessions.open_session(Some("keep"), Some("beta")));
        sessions.mark_taint(Some("keep"), Some("beta"), "beta-rule");
        for i in 0..2 {
            assert!(sessions.open_session(Some(&format!("a{i}")), Some("alpha")));
            sessions.mark_taint(Some(&format!("a{i}")), Some("alpha"), "alpha-rule");
        }
        assert!(!sessions.open_session(Some("a7"), Some("alpha")));
        assert!(!sessions.allow_session(Some("a7"), Some("alpha")));
        assert!(!sessions.tainted(Some("keep"), Some("beta"), "alpha-rule"));
        assert!(sessions.tainted(Some("keep"), Some("beta"), "beta-rule"));
    }

    #[test]
    fn overflow_taints_only_the_new_key() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 8, 2);
        assert!(sessions.open_session(Some("a1"), Some("alpha")));
        assert!(sessions.open_session(Some("a2"), Some("alpha")));
        sessions.mark_taint(Some("a1"), Some("alpha"), "rule");
        sessions.mark_taint(Some("a2"), Some("alpha"), "rule");
        assert!(!sessions.open_session(Some("a3"), Some("alpha")));
        assert!(!sessions.allow_session(Some("a3"), Some("alpha")));
        assert!(sessions.tainted(Some("a1"), Some("alpha"), "rule"));
        assert!(sessions.open_session(Some("b1"), Some("beta")));
        sessions.mark_taint(Some("b1"), Some("beta"), "other");
        assert!(sessions.tainted(Some("b1"), Some("beta"), "other"));
        assert!(!sessions.tainted(Some("b1"), Some("beta"), "rule"));
        assert!(!sessions.tainted(Some("a1"), Some("beta"), "rule"));
    }

    #[test]
    fn ttl_releases_a_slot_without_touching_other_clients() {
        let sessions = Sessions::for_test(Duration::from_millis(30), 8, 1);
        assert!(sessions.open_session(Some("keep"), Some("beta")));
        assert!(sessions.open_session(Some("old"), Some("alpha")));
        sessions.mark_taint(Some("keep"), Some("beta"), "beta-rule");
        sessions.mark_taint(Some("old"), Some("alpha"), "alpha-rule");
        assert!(!sessions.open_session(Some("new"), Some("alpha")));
        sessions.advance(Duration::from_millis(40));
        sessions.mark_taint(Some("keep"), Some("beta"), "beta-rule");
        assert!(!sessions.allow_session(Some("old"), Some("alpha")));
        assert!(sessions.tainted(Some("old"), Some("alpha"), "alpha-rule"));
        assert!(sessions.close(Some("old"), Some("alpha")));
        assert!(sessions.open_session(Some("fresh"), Some("alpha")));
        assert!(sessions.tainted(Some("keep"), Some("beta"), "beta-rule"));
    }

    #[test]
    fn overflow_then_free_capacity_still_denies_egress() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 8, 1);
        assert!(sessions.open_session(Some("live"), Some("alpha")));
        assert!(!sessions.open_session(Some("overflowed"), Some("alpha")));
        sessions.close(Some("live"), Some("alpha"));
        assert!(!sessions.allow_session(Some("overflowed"), Some("alpha")));
        assert_eq!(
            sessions
                .label(Some("overflowed"), Some("alpha"))
                .confidentiality,
            crate::ifc::Confidentiality::Secret
        );
    }

    #[test]
    fn ttl_expiry_keeps_taint_until_delete() {
        let sessions = Sessions::for_test(Duration::from_secs(30), 8, 4);
        assert!(sessions.open_session(Some("secret"), Some("alpha")));
        sessions.mark_taint(Some("secret"), Some("alpha"), "no-exfil-after-dotenv");
        sessions.advance(Duration::from_secs(31));
        assert!(!sessions.allow_session(Some("secret"), Some("alpha")));
        assert!(sessions.tainted(Some("secret"), Some("alpha"), "no-exfil-after-dotenv"));
        sessions.close(Some("secret"), Some("alpha"));
        assert_eq!(sessions.tombstone_len(), 0);
        assert!(sessions.open_session(Some("secret"), Some("alpha")));
        assert!(!sessions.tainted(Some("secret"), Some("alpha"), "no-exfil-after-dotenv"));
    }

    #[test]
    fn million_unique_ids_stay_within_the_tombstone_cap() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 4, 2);
        for i in 0..1_000_000 {
            let id = format!("id{i}");
            let _ = sessions.allow_session(Some(&id), Some("alpha"));
        }
        assert_eq!(sessions.live_len(), 0);
        assert_eq!(sessions.tombstone_len(), 0);
    }

    #[test]
    fn poc_tainted_session_survives_full_tombstones_and_ttl() {
        let sessions = Sessions::for_test(Duration::from_secs(30), 4, 4);
        assert!(sessions.open_session(Some("secret"), Some("alpha")));
        sessions.mark_taint(Some("secret"), Some("alpha"), "no-exfil-after-dotenv");
        for i in 0..12 {
            let _ = sessions.open_session(Some(&format!("flood{i}")), Some("alpha"));
        }
        sessions.advance(Duration::from_secs(31));
        assert!(!sessions.allow_session(Some("secret"), Some("alpha")));
        assert!(sessions.tainted(Some("secret"), Some("alpha"), "no-exfil-after-dotenv"));
    }

    #[test]
    fn poc_overflow_with_full_tombstones_stays_denied_after_delete() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 4, 4);
        for i in 0..4 {
            assert!(sessions.open_session(Some(&format!("live{i}")), Some("alpha")));
        }
        assert!(!sessions.can_open(Some("alpha")));
        assert!(!sessions.open_session(Some("victim"), Some("alpha")));
        sessions.close(Some("live0"), Some("alpha"));
        sessions.close(Some("live1"), Some("alpha"));
        assert!(!sessions.allow_session(Some("victim"), Some("alpha")));
        assert_eq!(
            sessions
                .label(Some("victim"), Some("alpha"))
                .confidentiality,
            crate::ifc::Confidentiality::Secret
        );
    }

    #[test]
    fn twenty_idle_sessions_all_expire_into_tombstones() {
        let sessions = Sessions::for_test(Duration::from_secs(30), 32, 32);
        for i in 0..20 {
            assert!(sessions.open_session(Some(&format!("idle{i}")), Some("alpha")));
        }
        sessions.advance(Duration::from_secs(31));
        assert!(sessions.open_session(Some("probe"), Some("beta")));
        assert_eq!(sessions.live_len(), 1);
        assert_eq!(sessions.tombstone_len(), 20);
        for i in 0..20 {
            assert!(!sessions.allow_session(Some(&format!("idle{i}")), Some("alpha")));
        }
    }

    #[test]
    fn session_delete_clears_the_tombstone() {
        let sessions = Sessions::for_test(Duration::from_secs(60), 4, 1);
        assert!(sessions.open_session(Some("one"), Some("alpha")));
        assert!(!sessions.open_session(Some("two"), Some("alpha")));
        assert!(!sessions.close(Some("two"), Some("alpha")));
        assert!(sessions.close(Some("one"), Some("alpha")));
        assert!(sessions.open_session(Some("two"), Some("alpha")));
    }

    #[test]
    fn unknown_id_stays_denied_after_any_delete() {
        let sessions = Sessions::default();
        assert!(sessions.open_session(Some("live0"), Some("alpha")));
        assert!(!sessions.allow_session(Some("victim"), Some("alpha")));
        assert!(sessions.close(Some("live0"), Some("alpha")));
        assert!(!sessions.close(Some("never-existed"), Some("alpha")));
        assert!(!sessions.close(Some("never-existed"), Some("alpha")));
        assert!(!sessions.close(Some("live0"), Some("beta")));
        assert!(!sessions.allow_session(Some("victim"), Some("alpha")));
        assert_eq!(
            sessions
                .label(Some("victim"), Some("alpha"))
                .confidentiality,
            crate::ifc::Confidentiality::Secret
        );
    }

    #[test]
    fn saturated_client_cannot_initialize_while_another_can() {
        let sessions = Sessions::default();
        for i in 0..256 {
            assert!(sessions.open_session(Some(&format!("a{i}")), Some("alpha")));
        }
        assert!(!sessions.can_open(Some("alpha")));
        assert!(sessions.can_open(Some("beta")));
        assert!(sessions.open_session(Some("b0"), Some("beta")));
    }

    #[test]
    fn delete_of_foreign_or_missing_id_changes_nothing() {
        let sessions = Sessions::default();
        assert!(sessions.open_session(Some("keep"), Some("alpha")));
        sessions.mark_taint(Some("keep"), Some("alpha"), "rule");
        assert!(!sessions.close(Some("keep"), Some("beta")));
        assert!(!sessions.close(Some("missing"), Some("alpha")));
        assert!(sessions.allow_session(Some("keep"), Some("alpha")));
        assert!(sessions.tainted(Some("keep"), Some("alpha"), "rule"));
    }

    #[test]
    fn reviewer_poc_victim_stays_denied_after_delete() {
        let sessions = Sessions::default();
        assert!(sessions.open_session(Some("live0"), Some("alpha")));
        assert!(!sessions.allow_session(Some("victim"), Some("alpha")));
        sessions.close(Some("live0"), Some("alpha"));
        assert!(!sessions.allow_session(Some("victim"), Some("alpha")));
        sessions.close(Some("never-existed"), Some("alpha"));
        assert!(!sessions.allow_session(Some("victim"), Some("alpha")));
        assert_eq!(
            sessions
                .label(Some("victim"), Some("alpha"))
                .confidentiality,
            crate::ifc::Confidentiality::Secret
        );
    }

    #[test]
    fn anonymous_client_is_capped_at_a_quarter_of_the_global_table() {
        let sessions = Sessions::default();
        for i in 0..1024 {
            assert!(sessions.open_session(Some(&format!("n{i}")), None));
        }
        assert_eq!(sessions.live_len(), 1024);
        assert!(!sessions.can_open(None));
        assert!(!sessions.open_session(Some("overflow"), None));
        assert!(sessions.can_open(Some("alpha")));
        assert!(sessions.open_session(Some("a0"), Some("alpha")));
    }

    #[test]
    fn max_sessions_four_admits_one_anonymous_and_an_authenticated_client() {
        let sessions = Sessions::with_limits(Duration::from_secs(30), 4, 256, 25);
        assert!(sessions.open_session(Some("anon"), None));
        assert!(!sessions.open_session(Some("anon2"), None));
        assert!(sessions.open_session(Some("auth"), Some("alpha")));
    }

    #[test]
    fn tombstone_failure_returns_and_releases_the_lock() {
        let sessions =
            std::sync::Arc::new(Sessions::with_limits(Duration::from_secs(1), 4, 256, 25));
        assert!(sessions.open_session(Some("idle"), Some("alpha")));
        sessions.mark_taint(Some("idle"), Some("alpha"), "rule");
        sessions.fail_tombstones();
        sessions.advance(Duration::from_secs(2));
        let worker = sessions.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let denied = !worker.allow_session(Some("idle"), Some("alpha"));
            let _ = tx.send(denied);
        });
        assert!(rx
            .recv_timeout(Duration::from_secs(2))
            .expect("expiry must return instead of spinning under the session lock"));
        assert_eq!(sessions.live_len(), 1);
        assert!(sessions.tainted(Some("idle"), Some("alpha"), "rule"));
        assert!(!sessions.allow_session(Some("idle"), Some("alpha")));
    }

    #[test]
    fn ttl_becomes_a_tombstone_and_stays_denied_without_room() {
        let sessions = Sessions::default();
        assert!(sessions.open_session(Some("idle"), Some("alpha")));
        sessions.mark_taint(Some("idle"), Some("alpha"), "rule");
        sessions.advance(Duration::from_secs(1801));
        assert!(!sessions.allow_session(Some("idle"), Some("alpha")));
        assert!(sessions.tainted(Some("idle"), Some("alpha"), "rule"));
        assert_eq!(sessions.tombstone_len(), 1);
    }

    #[test]
    fn million_random_ids_without_initialize_create_no_state() {
        let sessions = Sessions::default();
        for i in 0..1_000_000 {
            let id = format!("r{i}");
            assert!(!sessions.allow_session(Some(&id), Some("alpha")));
        }
        assert_eq!(sessions.live_len(), 0);
        assert_eq!(sessions.tombstone_len(), 0);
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
