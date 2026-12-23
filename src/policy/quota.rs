use std::time::Instant;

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
}
