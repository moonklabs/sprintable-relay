//! Revocation clock and table rules (spec §5, invariants I1-I4), as a pure state machine.
//! No I/O, no wall-clock reads: every call receives the monotonic reading `t` and the wall
//! reading `wall` (both in milliseconds) and the durable side is behind the `Durable` trait.
//! `model/clock_model.py` is the executable reference; `tests/clock_equiv.rs` replays its traces.

pub mod source;

use std::collections::HashMap;

pub const SEC: i64 = 1000;
pub const MARGIN: i64 = 300 * SEC;
pub const SETTLE_SHORT: i64 = 600 * SEC;
pub const SETTLE_LONG: i64 = (8 * 86_400 + 300) * SEC;
pub const RESTART_GAP: i64 = 86_400 * SEC;
pub const REV_LIFE: i64 = 8 * 86_400 * SEC;
const HOUR: i64 = 3600 * SEC;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { WaitSync, Back, Settling, Normal }
impl State {
    pub fn word(self) -> &'static str {
        match self { State::WaitSync => "WAITSYNC", State::Back => "BACK", State::Settling => "SETTLING", State::Normal => "NORMAL" }
    }
}

/// Durable side: `clock.hwm` and the append-only revocation records (key -> until).
/// Every method that returns means the change is durable (fsync done).
pub trait Durable {
    fn hwm(&self) -> Option<i64>;
    fn set_hwm(&mut self, v: i64);
    fn records(&self) -> Vec<(u64, i64)>;
    fn put(&mut self, key: u64, until: i64);
    fn remove(&mut self, key: u64);
    fn get(&self, key: u64) -> Option<i64>;
}

#[derive(Default)]
pub struct MemDisk { pub hwm: Option<i64>, pub recs: HashMap<u64, i64> }
impl Durable for MemDisk {
    fn hwm(&self) -> Option<i64> { self.hwm }
    fn set_hwm(&mut self, v: i64) { self.hwm = Some(v) }
    fn records(&self) -> Vec<(u64, i64)> { self.recs.iter().map(|(k, v)| (*k, *v)).collect() }
    fn put(&mut self, key: u64, until: i64) { self.recs.insert(key, until); }
    fn remove(&mut self, key: u64) { self.recs.remove(&key); }
    fn get(&self, key: u64) -> Option<i64> { self.recs.get(&key).copied() }
}

pub struct RevClock<D: Durable> {
    pub disk: D,
    mem: HashMap<u64, i64>,
    pub state: State,
    pub push: bool,
    pub reject_new: bool,
    anchor: (i64, i64), // (wall at anchor, monotonic at anchor)
    settle_end: i64,
}

impl<D: Durable> RevClock<D> {
    /// Process start. Loads *every* durable record into memory regardless of expiry (the memory budget is the caller's).
    pub fn start(disk: D, t: i64, wall: i64, synced: bool) -> Self {
        let mem: HashMap<u64, i64> = disk.records().into_iter().collect();
        let anchor = (disk.hwm().unwrap_or(wall), t);
        let mut s = RevClock { disk, mem, state: State::WaitSync, push: false, reject_new: true, anchor, settle_end: 0 };
        if synced { s.begin(t, wall); }
        s
    }
    /// `safe_now` (I4: never moves down; only a restart re-anchors).
    pub fn safe_now(&self, t: i64) -> i64 { self.anchor.0 + (t - self.anchor.1) }
    /// New A2 / host registration / C9 / INCOMING are admitted only once a synced `safe_now` exists (never the wall clock).
    pub fn admission_open(&self) -> bool { self.state != State::WaitSync }
    pub fn hwm(&self) -> Option<i64> { self.disk.hwm() }
    pub fn mem_len(&self) -> usize { self.mem.len() }

    fn begin(&mut self, t: i64, wall: i64) {
        let Some(hwm) = self.disk.hwm() else {
            self.disk.set_hwm(wall);
            self.anchor = (wall, t); self.state = State::Normal; self.push = true; self.reject_new = false;
            return;
        };
        if wall < hwm - MARGIN {
            let keep = hwm.max(self.safe_now(t)); // I4: re-anchoring never lowers safe_now
            self.state = State::Back; self.push = false; self.reject_new = true; self.anchor = (keep, t);
            return;
        }
        self.anchor = (wall.max(hwm).max(self.safe_now(t)), t); // I4
        self.state = State::Settling; self.push = true; self.reject_new = false;
        self.settle_end = t + if wall > hwm + RESTART_GAP { SETTLE_LONG } else { SETTLE_SHORT };
    }

    /// 60-second tick.
    pub fn tick(&mut self, t: i64, wall: i64, synced: bool) {
        match self.state {
            State::WaitSync => { if synced { self.begin(t, wall); } return; }
            State::Back => { if wall >= self.disk.hwm().unwrap() - MARGIN { self.begin(t, wall); } return; }
            _ => {}
        }
        let mut sn = self.safe_now(t);
        let susp = (wall - sn).abs() > MARGIN;
        if self.state == State::Settling {
            if susp {
                // continuous agreement restarts; the anchor is NOT re-set (I4)
                self.settle_end = t + if self.settle_end - t > HOUR { SETTLE_LONG } else { SETTLE_SHORT };
            } else if t >= self.settle_end {
                self.state = State::Normal;
            }
            return;
        }
        if susp {
            // R11-M1: the wall is suspect, so nothing else moves, but the relay's own safe_now high-water is made
            // durable (a restart must not fall back to an older hwm and resurrect an earlier, lower safe_now).
            let h = self.disk.hwm().unwrap();
            self.disk.set_hwm(h.max(sn));
            return;
        }
        sn = self.safe_now(t);
        let h = self.disk.hwm().unwrap();
        self.disk.set_hwm(h.max(sn)); // I3: only from a non-suspect safe_now, only in NORMAL
        let expired: Vec<u64> = self.mem.iter().filter(|(_, u)| **u + MARGIN <= sn).map(|(k, _)| *k).collect();
        for k in expired {
            // I2: hwm >= safe_now is durable BEFORE the record disappears
            let h = self.disk.hwm().unwrap();
            self.disk.set_hwm(h.max(sn));
            self.disk.remove(k);
            self.mem.remove(&k);
        }
    }

    /// New revocation. `None` = refused (503, phone retries). Returns the stored `until` otherwise.
    pub fn revoke(&mut self, t: i64, key: u64) -> Option<i64> {
        if self.reject_new { return None; }
        let sn = self.safe_now(t);
        // spec §5 (R6-M2): a key that is still revoked (stored until > safe_now) is answered at once. Nothing is written
        // (a replay cannot grow the file) and the expiry is not extended.
        if let Some(old) = self.disk.get(key) { if old > sn { return Some(old); } }
        let Some(u) = sn.checked_add(REV_LIFE) else { return None }; // an expiry that does not fit is refused, never wrapped
        self.disk.put(key, u); // durable before the caller answers 204
        self.mem.insert(key, u);
        Some(u)
    }

    /// I1: deliver only when not revoked and `exp > max(safe_now, hwm)`.
    pub fn deliver(&self, t: i64, key: u64, exp: i64) -> bool {
        if !self.push { return false; }
        let sn = self.safe_now(t);
        if let Some(u) = self.mem.get(&key) { if *u > sn { return false; } }
        exp > sn.max(self.disk.hwm().unwrap())
    }
}
