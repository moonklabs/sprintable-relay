//! Mailbox (spec §1.9): one-shot hand-over slots for a sealed blob, keyed by `n_g`. Pure state machine: time is a
//! monotonic millisecond counter passed in by the caller (never wall time) and the caller holds one lock around every
//! call, so each transition is atomic with respect to the others (two concurrent takes: exactly one gets the blob).
//!
//! The blob is bytes: nothing here can open it (no cipher, no HPKE). A slot lives `ttl_ms` from the put, is taken at most
//! once, and counts at most `max_fails` wrong addresses per `n_g` (the sixth try fails even with the right address).
//! A taken / exhausted slot stays as a SPENT marker (no blob) until its put ticket ends, so the same ticket cannot be put
//! again; SPENT markers count against the same table cap.

use std::collections::HashMap;

pub const MAX_FAILS: u8 = 5;
pub const PER_HOST_LIVE: usize = 2;
pub const PER_BLOCK24: usize = 32;
pub const BLOB_MAX: usize = 1024;
/// The largest table size an operator may set (spec B.7: the memory budget is `2.5 KiB × cap + 16 KiB`, 20 MiB at this cap).
pub const MAX_ENTRIES_LIMIT: usize = 8192;
/// The memory budget for a table of `cap` entries (spec B.7).
pub const fn memory_budget(cap: usize) -> usize { cap * 2560 + 16 * 1024 }
/// Allocator granularity assumed for one blob: its length rounded up to 16 plus a 16-byte header (spec B.7; the test with a
/// counting allocator checks that the real allocation is not above this).
pub const fn blob_alloc(len: usize) -> usize { ((len + 15) & !15) + 16 }

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub max_entries: usize,
    pub per_host_live: usize,
    pub per_block24: usize,
    pub per_block16: usize,
    pub ttl_ms: u64,
    pub max_fails: u8,
}
impl Config {
    /// `/16` share = `max(1, floor(max_entries × 5 / 100))` (2048 → 102).
    pub fn new(max_entries: usize) -> Config {
        Config { max_entries, per_host_live: PER_HOST_LIVE, per_block24: PER_BLOCK24,
            per_block16: ((max_entries as u128 * 5 / 100) as usize).max(1), ttl_ms: 120_000, max_fails: MAX_FAILS }
    }
}

/// Why a put was refused. Everything but `Full` is the same `no` outside (spec §1.9 B.2); the word is for the tests.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PutDeny { Replay, HostCap, Block24Cap, Block16Cap, Full, Disabled, TicketEnded }
impl PutDeny {
    pub fn word(self) -> &'static str {
        match self { PutDeny::TicketEnded => "mb_ticket_ended", PutDeny::Replay => "mb_replay", PutDeny::HostCap => "mb_host_cap", PutDeny::Block24Cap | PutDeny::Block16Cap => "mb_prefix_cap",
            PutDeny::Full | PutDeny::Disabled => "mb_full" }
    }
}

/// What a take found. Only `Hit` carries the blob; the other four answer the same `no` outside.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Take { Hit(Vec<u8>), Miss, Wrong, Exhausted }
impl Take {
    pub fn word(&self) -> &'static str {
        match self { Take::Hit(_) => "ok", Take::Miss => "mb_take_miss", Take::Wrong => "mb_take_wrong", Take::Exhausted => "mb_take_exhausted" }
    }
}

struct Entry {
    /// `None` once spent: the blob is dropped the moment the entry is taken, exhausted or discarded
    blob: Option<Box<[u8]>>,
    addr: [u8; 16],
    host: [u8; 32],
    g1: u64,
    g2: u64,
    /// monotonic end of a live entry (put time + ttl)
    end: u64,
    /// monotonic end of the put ticket: a spent marker stays until then (a ticket works once)
    ticket_end: u64,
    fails: u8,
}
impl Entry {
    fn live(&self) -> bool { self.blob.is_some() }
    fn blob_bytes(&self) -> usize { self.blob.as_ref().map_or(0, |b| blob_alloc(b.len())) }
}

pub struct Mailbox {
    cfg: Config,
    map: HashMap<[u8; 16], Entry>,
    host_live: HashMap<[u8; 32], usize>,
    g1_live: HashMap<u64, usize>,
    g2_live: HashMap<u64, usize>,
    /// sum of `blob_alloc` over the live blobs
    blob_bytes: usize,
    /// the four tables' allocation, read once right after they were sized. (`capacity()` is not used later: it counts the free
    /// room and so falls while tombstones sit in the table, though the allocation does not change.)
    table_bytes: usize,
    /// the four tables could not be pre-sized: the mailbox is off (spec B.7: memory is taken whole at start or not at all)
    no_memory: bool,
}

/// hashbrown: `capacity()` is 7/8 of the (power of two) bucket count; a bucket costs its (key, value) plus one control byte.
fn table_bytes<K, V>(cap: usize) -> usize {
    if cap == 0 { return 0; }
    let buckets = if cap < 8 { cap + 1 } else { cap / 7 * 8 };
    buckets * (std::mem::size_of::<(K, V)>() + 1) + 16
}

fn ct_eq(a: &[u8; 16], b: &[u8; 16]) -> bool { let mut d = 0u8; for i in 0..16 { d |= a[i] ^ b[i]; } d == 0 }
fn dec<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: K) { if let Some(v) = m.get_mut(&k) { *v -= 1; if *v == 0 { m.remove(&k); } } }

impl Mailbox {
    /// The four tables are sized once, for `2 × max_entries` keys each, and never grow: a table only rehashes into a bigger
    /// allocation when it has less than half its capacity free of tombstones, and no table ever holds more than
    /// `max_entries` keys (live + spent entries are capped; the per-host / per-block counters have at most one key per live
    /// entry). If the memory cannot be had, the mailbox is off (`memory_off()`).
    pub fn new(cfg: Config) -> Self {
        let mut m = Mailbox { cfg, map: HashMap::new(), host_live: HashMap::new(), g1_live: HashMap::new(), g2_live: HashMap::new(), blob_bytes: 0, table_bytes: 0, no_memory: false };
        let want = cfg.max_entries.saturating_mul(2);
        if want > 0 {
            m.no_memory = m.map.try_reserve(want).is_err() || m.host_live.try_reserve(want).is_err()
                || m.g1_live.try_reserve(want).is_err() || m.g2_live.try_reserve(want).is_err();
            if m.no_memory { m.map = HashMap::new(); m.host_live = HashMap::new(); m.g1_live = HashMap::new(); m.g2_live = HashMap::new(); }
            else {
                m.table_bytes = table_bytes::<[u8; 16], Entry>(m.map.capacity()) + table_bytes::<[u8; 32], usize>(m.host_live.capacity())
                    + table_bytes::<u64, usize>(m.g1_live.capacity()) + table_bytes::<u64, usize>(m.g2_live.capacity());
            }
        }
        m
    }
    pub fn disabled(&self) -> bool { self.cfg.max_entries == 0 || self.no_memory }
    pub fn memory_off(&self) -> bool { self.no_memory }
    /// live + spent markers
    pub fn len(&self) -> usize { self.map.len() }
    pub fn live_len(&self) -> usize { self.map.values().filter(|e| e.live()).count() }
    /// Bytes the mailbox holds: the four tables at their allocated size (not their fill) + the live blobs (spec B.7). This is
    /// what the budget is checked against; a test with a counting allocator checks it against the real allocations.
    pub fn bytes_in_use(&self) -> usize {
        self.table_bytes + self.blob_bytes
    }
    /// how many keys the three limiter tables hold (tests: a zero count leaves no key)
    #[doc(hidden)]
    pub fn key_counts(&self) -> (usize, usize, usize) { (self.host_live.len(), self.g1_live.len(), self.g2_live.len()) }
    pub fn host_live(&self, h: &[u8; 32]) -> usize { self.host_live.get(h).copied().unwrap_or(0) }
    /// the blob a live entry holds, for tests (None when spent or absent)
    #[doc(hidden)]
    pub fn blob_len(&self, n_g: &[u8; 16]) -> Option<usize> { self.map.get(n_g).and_then(|e| e.blob.as_ref().map(|b| b.len())) }
    pub fn fails(&self, n_g: &[u8; 16]) -> Option<u8> { self.map.get(n_g).map(|e| e.fails) }

    fn remove(&mut self, n_g: &[u8; 16]) {
        if let Some(e) = self.map.remove(n_g) {
            self.blob_bytes -= e.blob_bytes();
            if e.live() { self.release(&e); }
        }
    }
    /// give back the per-host / per-block places of an entry that stops being live
    fn release(&mut self, e: &Entry) { dec(&mut self.host_live, e.host); dec(&mut self.g1_live, e.g1); dec(&mut self.g2_live, e.g2); }

    /// An entry is gone for good once both its life and (when spent) its ticket are over.
    fn expired(e: &Entry, now: u64) -> bool { if e.live() { now >= e.end } else { now >= e.ticket_end } }

    /// Put a blob. The caller has already checked shape, time, host registration and the signature; this is the atomic
    /// part: the `n_g` is not in the table (live or spent), the caps hold, the allocation fits. `ticket_end` is the
    /// monotonic end of the ticket (<= `now + ttl`).
    #[allow(clippy::too_many_arguments)]
    pub fn put(&mut self, now: u64, n_g: [u8; 16], addr: [u8; 16], blob: &[u8], host: [u8; 32], ticket_end: u64, g1: u64, g2: u64) -> Result<(), PutDeny> {
        if self.disabled() { return Err(PutDeny::Disabled); }
        if blob.is_empty() || blob.len() > BLOB_MAX { return Err(PutDeny::Replay); }
        // the ticket was checked against the clock before the lock was had; a request that waited may find it over now (codex delta, M1)
        if ticket_end <= now { return Err(PutDeny::TicketEnded); }
        if let Some(e) = self.map.get(&n_g) {
            if Self::expired(e, now) { self.remove(&n_g); } else { return Err(PutDeny::Replay); }
        }
        // only expired entries go here, and an expired entry already answers exactly like an absent one (take / put treat it as gone), so this
        // cleanup changes nothing a caller can see even when the put is refused below; the one-second housekeeping does the same sweep anyway
        if self.map.len() >= self.cfg.max_entries { self.sweep(now); }
        if self.map.len() >= self.cfg.max_entries { return Err(PutDeny::Full); }
        if self.host_live.get(&host).copied().unwrap_or(0) >= self.cfg.per_host_live { return Err(PutDeny::HostCap); }
        if self.g1_live.get(&g1).copied().unwrap_or(0) >= self.cfg.per_block24 { return Err(PutDeny::Block24Cap); }
        if self.g2_live.get(&g2).copied().unwrap_or(0) >= self.cfg.per_block16 { return Err(PutDeny::Block16Cap); }
        // the one allocation that is not pre-sized can fail: then nothing is inserted and the answer is `full` (spec B.7)
        let mut copy = Vec::new();
        if copy.try_reserve_exact(blob.len()).is_err() { return Err(PutDeny::Full); }
        copy.extend_from_slice(blob);
        let e = Entry { blob: Some(copy.into_boxed_slice()), addr, host, g1, g2, end: now + self.cfg.ttl_ms, ticket_end: ticket_end.min(now + self.cfg.ttl_ms), fails: 0 };
        self.blob_bytes += e.blob_bytes();
        *self.host_live.entry(host).or_insert(0) += 1;
        *self.g1_live.entry(g1).or_insert(0) += 1;
        *self.g2_live.entry(g2).or_insert(0) += 1;
        self.map.insert(n_g, e);
        Ok(())
    }

    /// Take. One call, one decision, under the caller's lock.
    pub fn take(&mut self, now: u64, n_g: &[u8; 16], addr: &[u8; 16]) -> Take {
        let Some(e) = self.map.get(n_g) else { return Take::Miss };
        if Self::expired(e, now) { self.remove(n_g); return Take::Miss; }
        if !e.live() { return Take::Miss; }
        if ct_eq(&e.addr, addr) {
            let e = self.map.get_mut(n_g).unwrap();
            let blob = e.blob.take().unwrap();
            let (host, g1, g2) = (e.host, e.g1, e.g2);
            self.blob_bytes -= blob_alloc(blob.len());
            dec(&mut self.host_live, host); dec(&mut self.g1_live, g1); dec(&mut self.g2_live, g2);
            return Take::Hit(blob.into_vec());
        }
        let e = self.map.get_mut(n_g).unwrap();
        e.fails += 1;
        if e.fails >= self.cfg.max_fails {
            let freed = e.blob_bytes();
            e.blob = None;
            let (host, g1, g2) = (e.host, e.g1, e.g2);
            self.blob_bytes -= freed;
            dec(&mut self.host_live, host); dec(&mut self.g1_live, g1); dec(&mut self.g2_live, g2);
            return Take::Exhausted;
        }
        Take::Wrong
    }

    /// Drop every entry whose time is over (the housekeeping pass; also run when the table is full).
    pub fn sweep(&mut self, now: u64) {
        let gone: Vec<[u8; 16]> = self.map.iter().filter(|(_, e)| Self::expired(e, now)).map(|(k, _)| *k).collect();
        for k in gone { self.remove(&k); }
    }
}
