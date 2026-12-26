use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const CLOCK_SKEW_MS: u64 = 5_000;

pub struct Quota {
    remaining: Option<u64>,
    bucket: Option<Bucket>,
    cusum: Cusum,
}

/// O(1) CUSUM detector: S_k = max(0, S_{k-1} + r(t_{k-1}→t_k) − μ_0).
#[derive(Debug, Clone)]
pub struct Cusum {
    score: f64,
    last: Option<Instant>,
    mu0: f64,
    threshold: f64,
}

impl Default for Cusum {
    fn default() -> Self {
        Self {
            score: 0.0,
            last: None,
            mu0: 1.0,
            threshold: 8.0,
        }
    }
}

impl Cusum {
    pub fn observe(&mut self, now: Instant, weight: f64) -> bool {
        let increment = if let Some(last) = self.last {
            let dt = now.saturating_duration_since(last).as_secs_f64().max(0.001);
            (weight / dt) - self.mu0
        } else {
            weight - self.mu0
        };
        self.score = (self.score + increment).max(0.0);
        self.last = Some(now);
        self.score >= self.threshold
    }

    pub fn score(&self) -> f64 {
        self.score
    }
}
struct Bucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
    last_unix_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BucketSnap {
    pub tokens: f64,
    pub last_unix_ms: u64,
}
impl Quota {
    pub fn new(max_calls: Option<u64>, rate: Option<u32>, burst: Option<u32>) -> Self {
        Self {
            remaining: max_calls,
            cusum: Cusum::default(),
            bucket: rate.map(|r| {
                let capacity = burst.unwrap_or(r) as f64;
                Bucket {
                    rate: r as f64,
                    capacity,
                    tokens: capacity,
                    last: Instant::now(),
                    last_unix_ms: unix_ms(),
                }
            }),
        }
    }
    pub fn remaining(&self) -> Option<u64> {
        self.remaining
    }
    pub fn bucket_snap(&self) -> Option<BucketSnap> {
        self.bucket.as_ref().map(|b| BucketSnap {
            tokens: b.tokens,
            last_unix_ms: b.last_unix_ms,
        })
    }
    pub fn restore_remaining(&mut self, remaining: Option<u64>, max_calls: Option<u64>) {
        self.remaining = match (remaining, max_calls) {
            (Some(left), Some(max)) => Some(left.min(max)),
            (None, max) => max,
            (left, None) => left,
        };
    }
    pub fn restore_bucket(&mut self, snap: Option<&BucketSnap>) {
        let Some(bucket) = &mut self.bucket else {
            return;
        };
        let Some(snap) = snap else {
            return;
        };
        let now = unix_ms();
        // Clock moved backwards or jumped: do not mint tokens from a future stamp.
        let last = if snap.last_unix_ms > now.saturating_add(CLOCK_SKEW_MS) {
            now
        } else {
            snap.last_unix_ms.min(now)
        };
        let elapsed = now.saturating_sub(last) as f64 / 1000.0;
        bucket.tokens = (snap.tokens.max(0.0) + elapsed * bucket.rate).min(bucket.capacity);
        bucket.last = Instant::now();
        bucket.last_unix_ms = now;
    }
    pub fn take(&mut self) -> bool {
        self.take_at(Instant::now())
    }
    fn take_at(&mut self, now: Instant) -> bool {
        if self.remaining == Some(0) {
            return false;
        }
        if let Some(b) = &mut self.bucket {
            b.tokens = (b.tokens + now.saturating_duration_since(b.last).as_secs_f64() * b.rate)
                .min(b.capacity);
            b.last = now;
            b.last_unix_ms = unix_ms();
            if b.tokens < 1.0 {
                return false;
            }
            b.tokens -= 1.0;
        }
        if let Some(count) = &mut self.remaining {
            *count -= 1
        }
        true
    }
    pub fn observe_cusum(&mut self, weight: f64) -> bool {
        self.cusum.observe(Instant::now(), weight)
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Default, Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    schema_version: u8,
    default_remaining: Option<u64>,
    sessions: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_bucket: Option<BucketSnap>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    session_buckets: HashMap<String, BucketSnap>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    clients: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    client_buckets: HashMap<String, BucketSnap>,
}

pub struct LoadedQuota {
    pub default_remaining: Option<u64>,
    pub sessions: HashMap<String, u64>,
    pub default_bucket: Option<BucketSnap>,
    pub session_buckets: HashMap<String, BucketSnap>,
    pub clients: HashMap<String, u64>,
    pub client_buckets: HashMap<String, BucketSnap>,
}

pub struct QuotaStore {
    path: PathBuf,
}

impl QuotaStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }
    pub fn load(&self) -> Result<LoadedQuota> {
        if !self.path.try_exists()? {
            return Ok(LoadedQuota {
                default_remaining: None,
                sessions: HashMap::new(),
                default_bucket: None,
                session_buckets: HashMap::new(),
                clients: HashMap::new(),
                client_buckets: HashMap::new(),
            });
        }
        let bytes = fs::read(&self.path)?;
        let snap: Snapshot = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "invalid quota state {}; refusing to start with a corrupt budget file",
                self.path.display()
            )
        })?;
        if let Some(bucket) = &snap.default_bucket {
            ensure_bucket(bucket)?;
        }
        for bucket in snap
            .session_buckets
            .values()
            .chain(snap.client_buckets.values())
        {
            ensure_bucket(bucket)?;
        }
        Ok(LoadedQuota {
            default_remaining: snap.default_remaining,
            sessions: snap.sessions,
            default_bucket: snap.default_bucket,
            session_buckets: snap.session_buckets,
            clients: snap.clients,
            client_buckets: snap.client_buckets,
        })
    }
    pub fn save(&self, loaded: &LoadedQuota) -> Result<()> {
        let snap = Snapshot {
            schema_version: 2,
            default_remaining: loaded.default_remaining,
            sessions: loaded.sessions.clone(),
            default_bucket: loaded.default_bucket.clone(),
            session_buckets: loaded.session_buckets.clone(),
            clients: loaded.clients.clone(),
            client_buckets: loaded.client_buckets.clone(),
        };
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec(&snap)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path)?;
        Ok(())
    }
}

fn ensure_bucket(bucket: &BucketSnap) -> Result<()> {
    anyhow::ensure!(
        bucket.tokens.is_finite() && bucket.tokens >= 0.0,
        "invalid persisted rate-limit bucket"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn refill_and_session_limit() {
        let mut q = Quota::new(Some(3), Some(2), Some(1));
        let t = Instant::now();
        assert!(q.take_at(t));
        assert!(!q.take_at(t + Duration::from_millis(499)));
        assert!(q.take_at(t + Duration::from_millis(500)));
        assert!(q.take_at(t + Duration::from_secs(10)));
        assert!(!q.take_at(t + Duration::from_secs(20)));
    }
    #[test]
    fn burst_is_capped() {
        let mut q = Quota::new(None, Some(1), Some(2));
        let t = Instant::now() + Duration::from_secs(100);
        assert!(q.take_at(t));
        assert!(q.take_at(t));
        assert!(!q.take_at(t));
    }
    #[test]
    fn persist_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = QuotaStore::open(&tmp.path().join("quota.json")).unwrap();
        let mut sessions = HashMap::new();
        sessions.insert("a".into(), 2);
        store
            .save(&LoadedQuota {
                default_remaining: Some(7),
                sessions,
                default_bucket: Some(BucketSnap {
                    tokens: 0.0,
                    last_unix_ms: unix_ms(),
                }),
                session_buckets: HashMap::new(),
                clients: HashMap::new(),
                client_buckets: HashMap::new(),
            })
            .unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.default_remaining, Some(7));
        assert_eq!(loaded.sessions.get("a"), Some(&2));
        assert_eq!(loaded.default_bucket.as_ref().map(|b| b.tokens), Some(0.0));
    }
    #[test]
    fn corrupt_state_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("quota.json");
        fs::write(&path, b"{not json").unwrap();
        let store = QuotaStore::open(&path).unwrap();
        assert!(store.load().is_err());
    }
    #[test]
    fn future_clock_does_not_mint_tokens() {
        let mut q = Quota::new(None, Some(1), Some(1));
        q.restore_bucket(Some(&BucketSnap {
            tokens: 0.0,
            last_unix_ms: unix_ms() + 60_000,
        }));
        assert!(!q.take());
    }
    #[test]
    fn cusum_trips_on_burst_rate() {
        let mut cusum = Cusum::default();
        let t = Instant::now();
        assert!(!cusum.observe(t, 1.0));
        let mut tripped = false;
        for i in 1..20 {
            if cusum.observe(t + Duration::from_millis(i * 10), 4.0) {
                tripped = true;
                break;
            }
        }
        assert!(tripped, "score={}", cusum.score());
    }
}
