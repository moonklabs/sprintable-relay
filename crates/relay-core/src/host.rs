//! Per-host connection bookkeeping (spec §1.4, §2): admission of an app connection, the waiting INCOMING entries,
//! established pipes, and the quotas that count both. Pure: the caller holds ONE lock per host around every call, so
//! "revocation re-check + INCOMING insertion" (and the pairing reservation) are a single atomic step; time and randomness
//! are passed in.

use crate::ptoken::{Deny, IpPrefix, Lease, PairingTable, State, OFFER_TTL_MS};
use std::collections::{HashMap, VecDeque};

pub const HALF_OPEN_MS: u64 = 15_000;
pub const PER_APP_KEY_PIPES: usize = 2;
pub const NEW_PER_MINUTE: usize = 30;

/// What the host's control connection tells the admission step (implemented by `ControlSession`).
pub trait ControlView {
    fn is_open(&self) -> bool;
    fn is_revoked(&self, app_key_hash: &[u8; 32], now_ms: u64) -> bool;
    /// relay time (ms) of the host's last installed revocation (0 = none)
    fn last_revoked_ms(&self) -> u64 { 0 }
}
impl ControlView for crate::control::ControlSession {
    fn is_open(&self) -> bool { self.phase() == crate::control::Phase::Open }
    fn is_revoked(&self, k: &[u8; 32], now_ms: u64) -> bool { crate::control::ControlSession::is_revoked(self, k, now_ms) }
    fn last_revoked_ms(&self) -> u64 { crate::control::ControlSession::last_revoked_ms(self) }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refuse { NotOpen, Revoked, Rate, HostFull, AppKeyFull, Pairing(Deny) }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind { General, Pairing }

pub struct AdmitReq {
    pub now_ms: u64,
    pub mono_ms: u64,
    /// `app_key_hash` field of the (already verified) token: 0 for a pairing token.
    pub token_app_key_hash: [u8; 32],
    /// hash of the app key that signed A2.
    pub app_key_hash: [u8; 32],
    pub token_exp_ms: u64,
    /// `nbf_ms` of the token: when the host issued it
    pub token_nbf_ms: u64,
    /// SHA-256 of the normalised pairing-token body (used only for pairing tokens).
    pub pairing_ref: [u8; 32],
    pub ip: IpPrefix,
}

#[derive(Debug)]
pub struct Granted { pub conn_id: [u8; 16], pub cap: [u8; 32], pub c4: Vec<u8>, pub kind: Kind }

struct Slot { app_key_hash: [u8; 32], kind: Kind, lease: Option<Lease>, created: u64, token_end: u64, cap: [u8; 32], established: bool }

pub struct HostEntry {
    max_pipes: usize,
    slots: HashMap<[u8; 16], Slot>,
    admitted: VecDeque<u64>,
    pub pairing: PairingTable,
}

impl HostEntry {
    pub fn new(max_pipes: usize) -> Self { HostEntry { max_pipes, slots: HashMap::new(), admitted: VecDeque::new(), pairing: PairingTable::new() } }

    /// Waiting INCOMING entries and established pipes both count against the quotas.
    pub fn slot_count(&self) -> usize { self.slots.len() }
    pub fn waiting(&self) -> usize { self.slots.values().filter(|s| !s.established).count() }

    pub fn admit(&mut self, ctl: &dyn ControlView, rand: &mut dyn FnMut(&mut [u8]), r: &AdmitReq) -> Result<Granted, Refuse> {
        if !ctl.is_open() { return Err(Refuse::NotOpen); }
        let pairing = r.token_app_key_hash == [0u8; 32];
        if !pairing && ctl.is_revoked(&r.app_key_hash, r.now_ms) { return Err(Refuse::Revoked); }
        // a pairing token belongs to no device yet, so the revoked-key list cannot stop it; the TIME can: once the host has cut a device, its unused pairing tokens issued
        // before that are void (a new QR is a new token and passes)
        let last = ctl.last_revoked_ms();
        if pairing && last > 0 && r.token_nbf_ms <= last { return Err(Refuse::Revoked); }
        while self.admitted.front().map_or(false, |t| r.mono_ms.saturating_sub(*t) >= 60_000) { self.admitted.pop_front(); }
        if self.admitted.len() >= NEW_PER_MINUTE { return Err(Refuse::Rate); }
        if self.slots.len() >= self.max_pipes { return Err(Refuse::HostFull); }
        if !pairing && self.slots.values().filter(|s| s.app_key_hash == r.app_key_hash).count() >= PER_APP_KEY_PIPES { return Err(Refuse::AppKeyFull); }
        let token_end = r.mono_ms.saturating_add(r.token_exp_ms.saturating_sub(r.now_ms));
        let lease = if pairing {
            let offer_end = token_end.min(r.mono_ms.saturating_add(OFFER_TTL_MS));
            Some(self.pairing.reserve(r.pairing_ref, r.mono_ms, token_end, offer_end, r.ip).map_err(Refuse::Pairing)?)
        } else { None };
        let mut conn_id = [0u8; 16]; let mut cap = [0u8; 32];
        loop { rand(&mut conn_id); if !self.slots.contains_key(&conn_id) { break; } }
        rand(&mut cap);
        let field = if pairing { r.pairing_ref } else { r.app_key_hash };
        self.admitted.push_back(r.mono_ms);
        self.slots.insert(conn_id, Slot { app_key_hash: if pairing { [0u8; 32] } else { r.app_key_hash },
            kind: if pairing { Kind::Pairing } else { Kind::General }, lease, created: r.mono_ms, token_end, cap, established: false });
        Ok(Granted { conn_id, cap, c4: relay_proto::c4(&conn_id, &cap, &field), kind: if pairing { Kind::Pairing } else { Kind::General } })
    }

    /// The `cap` the host data door must present for this waiting `conn_id` (None once used or unknown).
    pub fn expected_cap(&self, conn_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.slots.get(conn_id).filter(|s| !s.established).map(|s| s.cap)
    }

    /// Host data door presented a valid claim: the pipe stands. Single use: false if already used or unknown.
    /// A slot that has outlived its 15 s half-open window or its token is refused here even if housekeeping has not
    /// reached it yet, and a claim whose pairing lease is no longer current is refused and the slot removed.
    pub fn pipe_established(&mut self, conn_id: &[u8; 16], mono_ms: u64) -> bool {
        let Some(s) = self.slots.get(conn_id) else { return false };
        if s.established { return false; }
        let lease = s.lease;
        if mono_ms.saturating_sub(s.created) >= HALF_OPEN_MS || mono_ms >= s.token_end { self.closed(conn_id); return false; }
        if let Some(l) = lease { if !self.pairing.pipe_established(&l, mono_ms) { self.closed(conn_id); return false; } }
        if let Some(s) = self.slots.get_mut(conn_id) { s.established = true; }
        true
    }

    /// Either side of a slot closed (waiting or established). Returns whether it was known.
    pub fn closed(&mut self, conn_id: &[u8; 16]) -> bool {
        let Some(s) = self.slots.remove(conn_id) else { return false };
        if let Some(l) = s.lease { if s.established { self.pairing.pipe_closed(&l); } else { self.pairing.closed_before_pipe(&l); } }
        true
    }

    /// Host sent C10 PAIRED for this connection.
    pub fn paired(&mut self, conn_id: &[u8; 16]) -> bool {
        match self.slots.get(conn_id).and_then(|s| s.lease) { Some(l) => self.pairing.paired(&l), None => false }
    }

    /// A revocation for this app key took effect: every slot of that key (waiting or established) must close.
    pub fn close_for_app_key(&mut self, k: &[u8; 32]) -> Vec<[u8; 16]> {
        let ids: Vec<_> = self.slots.iter().filter(|(_, s)| s.kind == Kind::General && s.app_key_hash == *k).map(|(c, _)| *c).collect();
        for c in &ids { self.closed(c); }
        ids
    }

    /// Timers. Returns the `conn_id`s whose sockets the caller must close: half-open slots older than 15 s and
    /// pipes whose token ended.
    pub fn tick(&mut self, mono_ms: u64) -> Vec<[u8; 16]> {
        let ids: Vec<_> = self.slots.iter()
            .filter(|(_, s)| (!s.established && mono_ms.saturating_sub(s.created) >= HALF_OPEN_MS) || mono_ms >= s.token_end)
            .map(|(c, _)| *c).collect();
        let mut ids = ids;
        // an established pairing pipe must not outlive its lease: close it (one failed attempt) before the token frees up
        for l in self.pairing.overdue_active(mono_ms) {
            let held: Vec<_> = self.slots.iter().filter(|(_, s)| s.lease == Some(l)).map(|(c, _)| *c).collect();
            for c in held { if !ids.contains(&c) { ids.push(c); } }
        }
        for c in &ids { self.closed(c); }
        self.pairing.tick(mono_ms);
        ids
    }

    pub fn pairing_state(&self, r: &[u8; 32]) -> Option<State> { self.pairing.state(r) }
}
