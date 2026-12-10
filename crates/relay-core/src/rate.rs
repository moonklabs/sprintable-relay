//! Rate limiters with injected time (monotonic ms): a byte token bucket for pipe throughput and a per-key sliding
//! window for "per address per minute" counts whose table is bounded, fair between address blocks, and O(1) amortised.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Refills `rate_per_s` units per second up to `burst`. `take` returns false when the bucket cannot cover `n`
/// (spec §2: the pipe closes when the bucket floor is empty). The fractional part of a refill is carried, so calling
/// more often than once per unit never loses refill (a rate below 1000/s still fills exactly at its rate).
pub struct TokenBucket { rate_per_s: u64, burst: u64, level: u64, frac: u64, last_ms: u64 }
impl TokenBucket {
    pub fn new(rate_per_s: u64, burst: u64, now_ms: u64) -> Self { TokenBucket { rate_per_s, burst, level: burst, frac: 0, last_ms: now_ms } }
    pub fn take(&mut self, now_ms: u64, n: u64) -> bool {
        if now_ms > self.last_ms {
            let dt = now_ms - self.last_ms;
            self.last_ms = now_ms;
            if self.level < self.burst {
                // units = (frac + dt*rate) / 1000, remainder carried; u128 so a huge dt or rate cannot overflow
                let acc = self.frac as u128 + dt as u128 * self.rate_per_s as u128;
                let add = (acc / 1000).min(u64::MAX as u128) as u64;
                let room = self.burst - self.level;
                if add >= room { self.level = self.burst; self.frac = 0; } else { self.level += add; self.frac = (acc % 1000) as u64; }
            }
        }
        if n > self.level { return false; }
        self.level -= n;
        true
    }
    pub fn level(&self) -> u64 { self.level }
}

/// Table bounds for [`WindowLimiter`].
#[derive(Clone, Copy, Debug)]
pub struct Caps {
    /// distinct keys in the table
    pub max_keys: usize,
    /// distinct keys per level-1 group (e.g. one /24 or /48): small, so one block cannot take many places
    pub per_group1: usize,
    /// distinct keys per level-2 group (e.g. one /16 or /32): a share of the table
    pub per_group2: usize,
}
impl Caps {
    /// `max_keys` with a level-1 cap of 256 and a level-2 share of `share_pct` % (at least 1).
    pub fn with_share(max_keys: usize, share_pct: usize) -> Caps { Caps { max_keys, per_group1: 256, per_group2: ((max_keys as u128 * share_pct.min(100) as u128 / 100) as usize).max(1) } }
}

/// expired events dropped inline per call; a bigger pass runs when the table is full and housekeeping does the rest
const EXPIRE_PER_CALL: usize = 32;
const EXPIRE_WHEN_FULL: usize = 1024;

struct Entry { hits: VecDeque<u64>, g1: u64, g2: u64 }

/// At most `limit` events per key in any `window_ms` span. Expired events are removed from a time-ordered queue as
/// calls come in, so a call never scans the table; keys are admitted only while the table, the key's level-1 group and
/// its level-2 group all have room, so one address block cannot lock the others out.
pub struct WindowLimiter<K: Hash + Eq + Clone> {
    limit: usize, window_ms: u64, caps: Caps,
    keys: HashMap<K, Entry>,
    order: VecDeque<(u64, K)>,
    g1: HashMap<u64, usize>,
    g2: HashMap<u64, usize>,
    work: u64,
}
impl<K: Hash + Eq + Clone> WindowLimiter<K> {
    pub fn new(limit: usize, window_ms: u64, caps: Caps) -> Self {
        WindowLimiter { limit, window_ms, caps, keys: HashMap::new(), order: VecDeque::new(), g1: HashMap::new(), g2: HashMap::new(), work: 0 }
    }

    /// Drops at most `budget` expired events from the time-ordered queue; returns how many it dropped.
    fn expire(&mut self, now_ms: u64, budget: usize) -> usize {
        let mut done = 0;
        while done < budget {
            let Some((t, _)) = self.order.front() else { break };
            if now_ms.saturating_sub(*t) < self.window_ms { break; }
            self.work += 1; done += 1;
            let (t, k) = self.order.pop_front().unwrap();
            // the key may have trimmed this event itself already (then its front is newer than `t`): only pop a matching one
            let gone = match self.keys.get_mut(&k) {
                Some(e) => { if e.hits.front().map_or(false, |f| *f <= t) { e.hits.pop_front(); } e.hits.is_empty() }
                None => false,
            };
            if gone { let e = self.keys.remove(&k).unwrap(); dec(&mut self.g1, e.g1); dec(&mut self.g2, e.g2); }
        }
        done
    }

    /// Background housekeeping: drop up to `budget` expired events. The caller runs this on a timer with a small budget
    /// so a table that expires all at once drains over several short lock holds instead of inside one request.
    pub fn maintain(&mut self, now_ms: u64, budget: usize) -> usize { self.expire(now_ms, budget) }
    /// events still queued (expired ones included until they are drained)
    pub fn queued(&self) -> usize { self.order.len() }

    fn drop_key(&mut self, key: &K) { if let Some(e) = self.keys.remove(key) { dec(&mut self.g1, e.g1); dec(&mut self.g2, e.g2); } }

    /// Records the event and returns true if it is within the limit; a refused event is not recorded.
    /// `g1` / `g2` are the key's block ids (e.g. its /24 and /16, or /48 and /32 for IPv6).
    pub fn allow(&mut self, key: &K, g1: u64, g2: u64, now_ms: u64) -> bool {
        self.work += 1;
        self.expire(now_ms, EXPIRE_PER_CALL);
        // a key's own expired events are trimmed exactly here (at most `limit` of them), so the count is right even
        // while older events of other keys wait in the queue for the housekeeping pass
        let window = self.window_ms;
        let mut empty = false;
        if let Some(e) = self.keys.get_mut(key) {
            while e.hits.front().map_or(false, |t| now_ms.saturating_sub(*t) >= window) { e.hits.pop_front(); }
            empty = e.hits.is_empty();
        }
        if empty { self.drop_key(key); }
        match self.keys.get_mut(key) {
            Some(e) => {
                if e.hits.len() >= self.limit { return false; }
                e.hits.push_back(now_ms);
            }
            None => {
                if self.keys.len() >= self.caps.max_keys { self.expire(now_ms, EXPIRE_WHEN_FULL); }
                if self.keys.len() >= self.caps.max_keys { return false; }
                if self.g1.get(&g1).copied().unwrap_or(0) >= self.caps.per_group1 { return false; }
                if self.g2.get(&g2).copied().unwrap_or(0) >= self.caps.per_group2 { return false; }
                if self.limit == 0 { return false; }
                *self.g1.entry(g1).or_insert(0) += 1;
                *self.g2.entry(g2).or_insert(0) += 1;
                self.keys.insert(key.clone(), Entry { hits: VecDeque::from([now_ms]), g1, g2 });
            }
        }
        self.order.push_back((now_ms, key.clone()));
        true
    }

    pub fn keys(&self) -> usize { self.keys.len() }
    /// cumulative number of queue/table steps done (a cost sensor for tests: it must not grow with the table size)
    pub fn work(&self) -> u64 { self.work }
}
fn dec(m: &mut HashMap<u64, usize>, k: u64) { if let Some(v) = m.get_mut(&k) { *v -= 1; if *v == 0 { m.remove(&k); } } }

/// Limiter key and block ids for an address: IPv4 exact address with /24 and /16 blocks; IPv6 /64 with /48 and /32 blocks.
pub fn ip_keys(ip: std::net::IpAddr) -> ([u8; 9], u64, u64) {
    let mut k = [0u8; 9];
    match ip {
        std::net::IpAddr::V4(a) => {
            let o = a.octets();
            k[0] = 4; k[1..5].copy_from_slice(&o);
            (k, (4u64 << 56) | u64::from_be_bytes([0, 0, 0, 0, 0, o[0], o[1], o[2]]), (4u64 << 56) | u64::from_be_bytes([0, 0, 0, 0, 0, 0, o[0], o[1]]))
        }
        std::net::IpAddr::V6(a) => {
            let o = a.octets();
            k[0] = 6; k[1..9].copy_from_slice(&o[..8]);
            (k, (6u64 << 56) | u64::from_be_bytes([0, 0, o[0], o[1], o[2], o[3], o[4], o[5]]), (6u64 << 56) | u64::from_be_bytes([0, 0, 0, 0, o[0], o[1], o[2], o[3]]))
        }
    }
}
