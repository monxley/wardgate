use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(60);
const ROLLING_CAP: usize = 64 * 1024;
const MAX_SESSIONS: usize = 4096;

/// Shannon entropy H(X) in bits per byte.
pub fn shannon_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[*b as usize] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .into_iter()
        .filter(|&n| n > 0)
        .map(|n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Concatenate string leaves so JSON punctuation does not dilute entropy.
pub fn concat_arguments(args: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    collect_strings(args, &mut out);
    if out.is_empty() {
        out.extend(args.to_string().into_bytes());
    }
    out
}

fn collect_strings(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::String(s) => out.extend(s.as_bytes()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                out.extend(key.as_bytes());
                collect_strings(item, out);
            }
        }
        Value::Number(n) => out.extend(n.to_string().into_bytes()),
        Value::Bool(v) => out.extend(if *v {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        }),
        Value::Null => {}
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EgressLimits {
    pub max_entropy_bits: Option<f64>,
    pub entropy_min_bytes: usize,
    pub max_egress_bytes_per_min: Option<u64>,
    pub sliding_entropy_bits: Option<f64>,
    pub max_egress_bits_per_min: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EgressTrip {
    pub rule: &'static str,
    pub entropy_bits: f64,
    pub payload_bytes: usize,
    pub window_bytes: u64,
    pub max_entropy_bits: Option<f64>,
    pub max_egress_bytes_per_min: Option<u64>,
}

impl EgressTrip {
    /// Structured reason without raw argument material.
    pub fn audit_detail(&self) -> String {
        format!(
            "rule={} entropy_bits={:.3} payload_bytes={} window_bytes={} max_entropy_bits={:?} max_egress_bytes_per_min={:?}",
            self.rule,
            self.entropy_bits,
            self.payload_bytes,
            self.window_bytes,
            self.max_entropy_bits,
            self.max_egress_bytes_per_min
        )
    }
}

#[derive(Default)]
struct SessionMeter {
    chunks: VecDeque<(Instant, Vec<u8>)>,
    rolling: Vec<u8>,
    bit_budget: u64,
    bit_window_start: Option<Instant>,
}

impl SessionMeter {
    fn prune(&mut self, now: Instant) {
        while self
            .chunks
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > WINDOW)
        {
            self.chunks.pop_front();
        }
        let kept: usize = self.chunks.iter().map(|(_, b)| b.len()).sum();
        if self.rolling.len() > kept {
            let drop = self.rolling.len() - kept.min(ROLLING_CAP);
            if drop > 0 && drop <= self.rolling.len() {
                self.rolling.drain(..drop);
            }
        }
        if self.rolling.len() > ROLLING_CAP {
            let drop = self.rolling.len() - ROLLING_CAP;
            self.rolling.drain(..drop);
        }
        if self
            .bit_window_start
            .is_some_and(|start| now.duration_since(start) > WINDOW)
        {
            self.bit_budget = 0;
            self.bit_window_start = Some(now);
        }
        if self.bit_window_start.is_none() {
            self.bit_window_start = Some(now);
        }
    }

    fn window_bytes(&self) -> u64 {
        self.chunks.iter().map(|(_, b)| b.len() as u64).sum()
    }
}

#[derive(Default)]
pub struct EgressMeter {
    sessions: HashMap<String, SessionMeter>,
}

impl EgressMeter {
    pub fn observe(
        &mut self,
        session: &str,
        payload: &[u8],
        max_entropy_bits: Option<f64>,
        entropy_min_bytes: usize,
        max_egress_bytes_per_min: Option<u64>,
    ) -> Option<EgressTrip> {
        if max_entropy_bits.is_none() && max_egress_bytes_per_min.is_none() {
            return None;
        }
        if self.sessions.len() >= MAX_SESSIONS && !self.sessions.contains_key(session) {
            self.sessions.clear();
        }
        let now = Instant::now();
        let meter = self.sessions.entry(session.to_owned()).or_default();
        meter.prune(now);
        meter.chunks.push_back((now, payload.to_vec()));
        meter.rolling.extend_from_slice(payload);
        if meter.rolling.len() > ROLLING_CAP {
            let drop = meter.rolling.len() - ROLLING_CAP;
            meter.rolling.drain(..drop);
        }
        let window_bytes = meter.window_bytes();
        let entropy_bits = if payload.len() >= entropy_min_bytes {
            shannon_bits(payload)
        } else if meter.rolling.len() >= entropy_min_bytes {
            shannon_bits(&meter.rolling)
        } else {
            0.0
        };
        if let Some(limit) = max_egress_bytes_per_min {
            if window_bytes > limit {
                return Some(EgressTrip {
                    rule: "egress_budget",
                    entropy_bits,
                    payload_bytes: payload.len(),
                    window_bytes,
                    max_entropy_bits,
                    max_egress_bytes_per_min,
                });
            }
        }
        if let Some(limit) = max_entropy_bits {
            let sample = if payload.len() >= entropy_min_bytes {
                payload
            } else {
                meter.rolling.as_slice()
            };
            if sample.len() >= entropy_min_bytes && shannon_bits(sample) > limit {
                return Some(EgressTrip {
                    rule: "egress_entropy",
                    entropy_bits: shannon_bits(sample),
                    payload_bytes: payload.len(),
                    window_bytes,
                    max_entropy_bits,
                    max_egress_bytes_per_min,
                });
            }
        }
        None
    }

    pub fn observe_ex(
        &mut self,
        session: &str,
        payload: &[u8],
        limits: EgressLimits,
    ) -> Option<EgressTrip> {
        let EgressLimits {
            max_entropy_bits,
            entropy_min_bytes,
            max_egress_bytes_per_min,
            sliding_entropy_bits,
            max_egress_bits_per_min,
        } = limits;
        if let Some(trip) = self.observe(
            session,
            payload,
            max_entropy_bits,
            entropy_min_bytes,
            max_egress_bytes_per_min,
        ) {
            return Some(trip);
        }
        if sliding_entropy_bits.is_none() && max_egress_bits_per_min.is_none() {
            return None;
        }
        if let Some(limit) = sliding_entropy_bits {
            if let Some(peak) = sliding_window_entropy(payload) {
                if peak > limit {
                    return Some(EgressTrip {
                        rule: "egress_sliding_entropy",
                        entropy_bits: peak,
                        payload_bytes: payload.len(),
                        window_bytes: payload.len() as u64,
                        max_entropy_bits: Some(limit),
                        max_egress_bytes_per_min,
                    });
                }
            }
            if payload.len() >= 32
                && bigram_compressibility(payload) < 0.35
                && shannon_bits(payload) > 4.5
            {
                return Some(EgressTrip {
                    rule: "egress_compressibility",
                    entropy_bits: shannon_bits(payload),
                    payload_bytes: payload.len(),
                    window_bytes: payload.len() as u64,
                    max_entropy_bits: Some(limit),
                    max_egress_bytes_per_min,
                });
            }
        }
        if let Some(limit) = max_egress_bits_per_min {
            let bits = (payload.len() as f64 * shannon_bits(payload)).round() as u64;
            let meter = self.sessions.entry(session.to_owned()).or_default();
            meter.bit_budget = meter.bit_budget.saturating_add(bits);
            if meter.bit_budget > limit {
                return Some(EgressTrip {
                    rule: "egress_bit_budget",
                    entropy_bits: shannon_bits(payload),
                    payload_bytes: payload.len(),
                    window_bytes: meter.bit_budget,
                    max_entropy_bits,
                    max_egress_bytes_per_min: Some(limit),
                });
            }
        }
        None
    }
}

/// Maximum Shannon entropy across windows of 32..=64 bytes.
pub fn sliding_window_entropy(bytes: &[u8]) -> Option<f64> {
    if bytes.len() < 32 {
        return None;
    }
    let mut peak: f64 = 0.0;
    for width in [32usize, 48, 64] {
        if bytes.len() < width {
            continue;
        }
        for window in bytes.windows(width) {
            peak = peak.max(shannon_bits(window));
        }
    }
    Some(peak)
}

/// Unique-bigram ratio. Low values mean the payload is highly compressible.
pub fn bigram_compressibility(bytes: &[u8]) -> f64 {
    if bytes.len() < 2 {
        return 1.0;
    }
    let mut seen = std::collections::HashSet::new();
    for pair in bytes.windows(2) {
        seen.insert((pair[0], pair[1]));
    }
    seen.len() as f64 / (bytes.len() - 1) as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn prose_is_below_recommended_ceiling() {
        let text = "The quarterly report describes ordinary product work and customer notes.";
        let bits = shannon_bits(text.as_bytes());
        assert!(bits < 5.5, "{bits}");
        assert!(bits > 3.0, "{bits}");
    }

    #[test]
    fn high_entropy_blob_exceeds_ceiling() {
        let blob: String = (0..64)
            .map(|i| char::from(b'A' + ((i * 17 + 31) % 64) as u8))
            .collect();
        // Mix a full alphabet plus digits to push entropy up.
        let mixed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bits = shannon_bits(mixed.as_bytes());
        assert!(bits > 5.5, "{bits} blob={blob}");
    }

    #[test]
    fn concat_arguments_uses_string_leaves() {
        let bytes = concat_arguments(&json!({"text":"hello","n":1}));
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.contains("hello"));
        assert!(s.contains("text"));
    }

    #[test]
    fn meter_trips_entropy_and_budget_without_echoing_payload() {
        let mut meter = EgressMeter::default();
        let prose = b"ordinary lowercase english words for a normal tool argument payload";
        assert!(meter
            .observe("s", prose, Some(5.5), 32, Some(10_000))
            .is_none());
        let blob = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let trip = meter
            .observe("s", blob, Some(5.5), 32, Some(10_000))
            .expect("entropy trip");
        assert_eq!(trip.rule, "egress_entropy");
        let detail = trip.audit_detail();
        assert!(!detail.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
        let mut budget = EgressMeter::default();
        assert!(budget.observe("s", b"12345", None, 32, Some(8)).is_none());
        let trip = budget
            .observe("s", b"67890", None, 32, Some(8))
            .expect("budget trip");
        assert_eq!(trip.rule, "egress_budget");
        assert!(trip.window_bytes > 8);
    }
}
