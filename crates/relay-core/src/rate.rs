//! Rate limiters with injected time (monotonic ms): a byte token bucket for pipe throughput and a per-key sliding
//! window for "per IP per minute" counts.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Refills `rate_per_s` units per second up to `burst`. `take` returns false when the bucket cannot cover `n`
/// (spec §2: the pipe closes when the bucket floor is empty).
pub struct TokenBucket { rate_per_s: u64, burst: u64, level: u64, last_ms: u64 }
impl TokenBucket {
    pub fn new(rate_per_s: u64, burst: u64, now_ms: u64) -> Self { TokenBucket { rate_per_s, burst, level: burst, last_ms: now_ms } }
    pub fn take(&mut self, now_ms: u64, n: u64) -> bool {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.last_ms = now_ms.max(self.last_ms);
        self.level = self.level.saturating_add(dt.saturating_mul(self.rate_per_s) / 1000).min(self.burst);
        if n > self.level { return false; }
        self.level -= n;
        true
    }
    pub fn level(&self) -> u64 { self.level }
}

/// At most `limit` events per key in any `window_ms` span.
pub struct WindowLimiter<K: Hash + Eq + Clone> { limit: usize, window_ms: u64, hits: HashMap<K, VecDeque<u64>>, max_keys: usize }
impl<K: Hash + Eq + Clone> WindowLimiter<K> {
    pub fn new(limit: usize, window_ms: u64, max_keys: usize) -> Self { WindowLimiter { limit, window_ms, hits: HashMap::new(), max_keys } }
    /// Records the event and returns true if it is within the limit; a refused event is not recorded.
    pub fn allow(&mut self, key: &K, now_ms: u64) -> bool {
        if self.hits.len() >= self.max_keys && !self.hits.contains_key(key) { self.prune(now_ms); if self.hits.len() >= self.max_keys { return false; } }
        let q = self.hits.entry(key.clone()).or_default();
        while q.front().map_or(false, |t| now_ms.saturating_sub(*t) >= self.window_ms) { q.pop_front(); }
        if q.len() >= self.limit { return false; }
        q.push_back(now_ms);
        true
    }
    fn prune(&mut self, now_ms: u64) {
        let w = self.window_ms;
        self.hits.retain(|_, q| { while q.front().map_or(false, |t| now_ms.saturating_sub(*t) >= w) { q.pop_front(); } !q.is_empty() });
    }
    pub fn keys(&self) -> usize { self.hits.len() }
}
