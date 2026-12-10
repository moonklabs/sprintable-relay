//! Pairing-token lease table (spec §1.3, R4-H1): `FREE → RESERVED → ACTIVE → COMMITTED`, plus `EXHAUSTED`.
//! Pure state machine: time is a monotonic millisecond counter passed in by the caller (never wall time), and the caller
//! holds one lock around every call, so each transition is atomic with respect to the others (two concurrent A2s:
//! exactly one `reserve` succeeds). Events that carry a `Lease` are ignored when the lease is stale.

use std::collections::HashMap;
use std::net::IpAddr;

/// Entry (admission) lease: the host data door must claim within this long (spec: 15 s, proposal).
pub const RESERVE_MS: u64 = 15_000;
/// Offer lifetime: `ACTIVE` lasts until the offer ends, never longer than this.
pub const OFFER_TTL_MS: u64 = 300_000;
/// Gap between two admissions of the same token.
pub const MIN_GAP_MS: u64 = 3_000;
pub const MAX_FAILED_ATTEMPTS: u32 = 5;
pub const MAX_ADMISSIONS_PER_TOKEN: u32 = 20;
pub const MAX_PER_PREFIX: u8 = 3;
/// Per-host table size (reserved + committed).
pub const TABLE_MAX: usize = 64;

/// /24 for IPv4, /48 for IPv6, family-tagged.
pub type IpPrefix = [u8; 7];
pub fn ip_prefix(ip: IpAddr) -> IpPrefix {
    let mut p = [0u8; 7];
    match ip {
        IpAddr::V4(a) => { p[0] = 4; p[1..4].copy_from_slice(&a.octets()[..3]); }
        IpAddr::V6(a) => { p[0] = 6; p[1..7].copy_from_slice(&a.octets()[..6]); }
    }
    p
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Deny { Busy, Exhausted, TooSoon, PrefixLimit, TableFull, Expired }

/// Handed back by `reserve`; later events must present it so a stale timer or a late close cannot touch a newer attempt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lease { pub token_ref: [u8; 32], pub serial: u64 }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State { Free, Reserved, Active, Committed, Exhausted }

struct Entry {
    state: State,
    serial: u64,
    /// monotonic deadline of the current Reserved/Active state
    until: u64,
    /// monotonic time the token stops being valid
    token_end: u64,
    /// monotonic end of the offer (Active never outlives it)
    offer_end: u64,
    failed: u32,
    admissions: u32,
    last_admit: Option<u64>,
    prefixes: Vec<(IpPrefix, u8)>,
}

#[derive(Default)]
pub struct PairingTable { map: HashMap<[u8; 32], Entry>, next_serial: u64 }

impl PairingTable {
    pub fn new() -> Self { Self::default() }

    pub fn state(&self, r: &[u8; 32]) -> Option<State> { self.map.get(r).map(|e| e.state) }
    pub fn len(&self) -> usize { self.map.len() }

    /// A2 passed every check: try to take the token. `token_end` / `offer_end` are monotonic deadlines.
    pub fn reserve(&mut self, r: [u8; 32], now: u64, token_end: u64, offer_end: u64, ip: IpPrefix) -> Result<Lease, Deny> {
        // only entry leases (Reserved) lapse on their own here; an Active lease frees only through `tick`, which the
        // host calls after it has closed the pipe that holds it (a token must never be usable while its old pipe is open)
        self.expire_reserved(now);
        if now >= token_end { return Err(Deny::Expired); }
        if !self.map.contains_key(&r) {
            if self.map.len() >= TABLE_MAX { return Err(Deny::TableFull); }
            self.map.insert(r, Entry { state: State::Free, serial: 0, until: 0, token_end, offer_end,
                failed: 0, admissions: 0, last_admit: None, prefixes: Vec::new() });
        }
        let g = self.next_serial + 1;
        let e = self.map.get_mut(&r).unwrap();
        match e.state {
            State::Exhausted => return Err(Deny::Exhausted),
            State::Reserved | State::Active | State::Committed => return Err(Deny::Busy),
            State::Free => {}
        }
        if e.admissions >= MAX_ADMISSIONS_PER_TOKEN || e.failed >= MAX_FAILED_ATTEMPTS { e.state = State::Exhausted; return Err(Deny::Exhausted); }
        if let Some(t) = e.last_admit { if now.saturating_sub(t) < MIN_GAP_MS { return Err(Deny::TooSoon); } }
        let slot = e.prefixes.iter().position(|(p, _)| *p == ip);
        if let Some(i) = slot { if e.prefixes[i].1 >= MAX_PER_PREFIX { return Err(Deny::PrefixLimit); } }
        match slot { Some(i) => e.prefixes[i].1 += 1, None => e.prefixes.push((ip, 1)) }
        e.admissions += 1;
        e.last_admit = Some(now);
        e.state = State::Reserved;
        e.serial = g;
        e.until = now + RESERVE_MS;
        self.next_serial = g;
        Ok(Lease { token_ref: r, serial: g })
    }

    fn live(&mut self, l: &Lease) -> Option<&mut Entry> {
        self.map.get_mut(&l.token_ref).filter(|e| e.serial == l.serial)
    }

    /// The host data door claimed with a valid `cap` / `sigC`: the pipe stands, the lease extends to the offer end.
    pub fn pipe_established(&mut self, l: &Lease, now: u64) -> bool {
        self.expire_reserved(now);
        match self.live(l) {
            Some(e) if e.state == State::Reserved => { e.state = State::Active; e.until = e.offer_end.min(now + OFFER_TTL_MS); true }
            _ => false,
        }
    }

    /// App socket closed (or INCOMING cancelled) before the pipe stood: back to FREE at once, not a failed attempt.
    pub fn closed_before_pipe(&mut self, l: &Lease) {
        if let Some(e) = self.live(l) { if e.state == State::Reserved { e.state = State::Free; } }
    }

    /// The pipe closed without a C10: FREE again, counted as one failed pairing attempt.
    pub fn pipe_closed(&mut self, l: &Lease) {
        if let Some(e) = self.live(l) { if e.state == State::Active { e.state = State::Free; e.failed += 1; } }
    }

    /// Host sent C10 PAIRED for this token: COMMITTED (final).
    pub fn paired(&mut self, l: &Lease) -> bool {
        match self.live(l) { Some(e) if e.state == State::Active => { e.state = State::Committed; true } _ => false }
    }

    /// Leases whose `Active` window has ended but which `tick` has not yet released. The caller closes the pipe that
    /// holds each one *before* calling `tick`, so a token never becomes usable again while its old pipe is still open.
    pub fn overdue_active(&self, now: u64) -> Vec<Lease> {
        self.map.iter().filter(|(_, e)| e.state == State::Active && now >= e.until).map(|(r, e)| Lease { token_ref: *r, serial: e.serial }).collect()
    }

    /// Reserved leases past their 15 s window go back to FREE (no pipe exists yet, so nothing needs closing); entries whose
    /// token ended are dropped unless a lease is still running.
    fn expire_reserved(&mut self, now: u64) {
        for e in self.map.values_mut() { if e.state == State::Reserved && now >= e.until { e.state = State::Free; } }
        self.map.retain(|_, e| now < e.token_end || matches!(e.state, State::Reserved | State::Active));
    }

    /// Timers: Reserved past 15 s → FREE (not counted); Active past its deadline → FREE (one failed attempt);
    /// entries whose token ended are dropped unless a lease is still running.
    pub fn tick(&mut self, now: u64) {
        for e in self.map.values_mut() {
            match e.state {
                State::Reserved if now >= e.until => e.state = State::Free,
                State::Active if now >= e.until => { e.state = State::Free; e.failed += 1; }
                _ => {}
            }
        }
        self.map.retain(|_, e| now < e.token_end || matches!(e.state, State::Reserved | State::Active));
    }
}
