use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

pub struct Quota {
    remaining: Option<u64>,
    bucket: Option<Bucket>,
}
struct Bucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}
impl Quota {
    pub fn new(max_calls: Option<u64>, rate: Option<u32>, burst: Option<u32>) -> Self {
        Self {
            remaining: max_calls,
            bucket: rate.map(|r| {
                let capacity = burst.unwrap_or(r) as f64;
                Bucket {
                    rate: r as f64,
                    capacity,
                    tokens: capacity,
                    last: Instant::now(),
                }
            }),
        }
    }
    pub fn remaining(&self) -> Option<u64> {
        self.remaining
    }
    pub fn restore_remaining(&mut self, remaining: Option<u64>, max_calls: Option<u64>) {
        self.remaining = match (remaining, max_calls) {
            (Some(left), Some(max)) => Some(left.min(max)),
            (None, max) => max,
            (left, None) => left,
        };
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
}

#[derive(Default, Serialize, Deserialize)]
struct Snapshot {
    default_remaining: Option<u64>,
    sessions: HashMap<String, u64>,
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
    pub fn load(&self) -> Result<(Option<u64>, HashMap<String, u64>)> {
        if !self.path.try_exists()? {
            return Ok((None, HashMap::new()));
        }
        let snap: Snapshot = serde_json::from_slice(&fs::read(&self.path)?)
            .with_context(|| format!("invalid quota state {}", self.path.display()))?;
        Ok((snap.default_remaining, snap.sessions))
    }
    pub fn save(
        &self,
        default_remaining: Option<u64>,
        sessions: &HashMap<String, u64>,
    ) -> Result<()> {
        let snap = Snapshot {
            default_remaining,
            sessions: sessions.clone(),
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
        store.save(Some(7), &sessions).unwrap();
        let (remaining, loaded) = store.load().unwrap();
        assert_eq!(remaining, Some(7));
        assert_eq!(loaded.get("a"), Some(&2));
    }
}
