//! Host control connection (spec §1.2): C1 challenge -> C2 register -> C3 ready -> C8 sync + C6 snapshot
//! -> C9 open -> C4/C5/C10 and live C6. One `ControlSession` per socket.

use relay_proto as p;
use std::collections::HashMap;

/// Hard cap on revocation entries per host (spec §1.2: count > 1024 closes before reading).
pub const MAX_REVOCATIONS: usize = 1024;
/// Pre-auth deadlines (spec: C2 5 s after C1, C8 5 s after C3). The network layer owns the timers.
pub const C2_DEADLINE_MS: u64 = 5_000;
pub const C8_DEADLINE_MS: u64 = 5_000;

/// Capacity decision for a host that already proved key + PoW + signature (spec §1.2 verification order, last step).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Ok,
    /// 1 = relay full (global budget, host total, address-block limits)
    Full { retry_after_s: u16 },
    /// 3 = registration rate limit
    RateLimited { retry_after_s: u16 },
    /// 4 = per-IP control connection limit
    IpLimit { retry_after_s: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase { AwaitC2, /** C2's signature is being verified elsewhere (a bounded pool); nothing else is accepted */ VerifyingC2, AwaitC8, AwaitC6, Open, Closed }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseKind {
    /// close with 1000 immediately, nothing said (bad signature, malformed, protocol violation)
    Silent,
    /// the frames in `send` go out first, then close after the response floor time (spec §3)
    AfterFloor,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// C2 fully verified and admitted; the caller must now take the host-table lock and install this connection
    /// (re-reading the required pow bits under that lock, spec R4-H4) and bump `sync_epoch`.
    Registered { host_id: [u8; 32] },
    /// C8 + all C6 received and the table installed; C9 is in `send`.
    Open { revocations: usize },
    /// live C6: close that key's waiting INCOMING and open pipes atomically.
    Revoke { app_key_hash: [u8; 32] },
    Reject { conn_id: [u8; 16] },
    Paired { conn_id: [u8; 16] },
}

#[derive(Default, Debug)]
pub struct Step {
    pub send: Vec<Vec<u8>>,
    pub close: Option<CloseKind>,
    pub events: Vec<Event>,
}
impl Step {
    fn silent_close() -> Step { Step { close: Some(CloseKind::Silent), ..Default::default() } }
}

pub struct Ctx<'a> {
    /// `safe_now` in ms (never the wall clock)
    pub now_ms: u64,
    /// the pow_bits a registration needs *now* (occupancy step table)
    pub required_pow_bits: u8,
    pub admit: &'a mut dyn FnMut(&[u8; 32]) -> Admit,
}

/// Result of the first half of C2 handling.
pub enum C2Pre { Done(Step), Verify(C2Job) }

/// The signature check of one C2, ready to run anywhere (it owns its inputs).
pub struct C2Job { checked: p::C2Checked, aud: [u8; 32], nonce: [u8; 32], relay_ms: u64 }
impl C2Job {
    pub fn run(self) -> Result<[u8; 65], p::Reject> { self.checked.verify_signature(&self.aud, &self.nonce, self.relay_ms) }
}

pub struct Policy {
    pub max_token_ttl_s: u32,
    pub max_pipes: u16,
}

pub struct ControlSession {
    aud: [u8; 32],
    nonce: [u8; 32],
    relay_ms: u64,
    socket_pow_bits: u8,
    policy: Policy,
    phase: Phase,
    host_id: Option<[u8; 32]>,
    pub_h: Option<[u8; 65]>,
    expected: u16,
    snapshot: HashMap<[u8; 32], u64>,
    /// the installed revocation table (valid once `phase == Open`)
    table: HashMap<[u8; 32], u64>,
    /// the relay time (ms) at which this host last had a revocation installed: a snapshot with at least one live row (at open) or a live C6. 0 = never.
    last_revoked_ms: u64,
}

impl ControlSession {
    /// Create the session and the C1 frame to send. `nonce` must be fresh CSPRNG output for this socket only.
    pub fn new(aud: [u8; 32], nonce: [u8; 32], relay_ms: u64, pow_bits: u8, policy: Policy) -> (Self, Vec<u8>) {
        let c1 = p::c1(&nonce, relay_ms, pow_bits);
        (ControlSession { aud, nonce, relay_ms, socket_pow_bits: pow_bits, policy, phase: Phase::AwaitC2, host_id: None, pub_h: None,
            expected: 0, snapshot: HashMap::new(), table: HashMap::new(), last_revoked_ms: 0 }, c1)
    }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn host_id(&self) -> Option<[u8; 32]> { self.host_id }
    /// the registered host key (valid once registered); the host data door verifies `sigC` with it
    pub fn pub_h(&self) -> Option<[u8; 65]> { self.pub_h }
    /// is `app_key_hash` revoked right now (`now < until`)?
    pub fn is_revoked(&self, k: &[u8; 32], now_ms: u64) -> bool { self.table.get(k).map_or(false, |u| *u > now_ms) }
    pub fn revocation_count(&self) -> usize { self.table.len() }
    /// Relay time (ms) of the last revocation this host installed (0 = none). A pairing token is bound to no device yet, so a revoked-key list cannot stop it: the host's
    /// pairing tokens issued at or before this time are refused instead (story 5243).
    pub fn last_revoked_ms(&self) -> u64 { self.last_revoked_ms }

    fn close(&mut self) -> Step { self.phase = Phase::Closed; Step::silent_close() }

    /// A text frame, an oversize frame, or anything else that is not a binary message of the right size.
    pub fn on_bad_frame(&mut self) -> Step { self.close() }

    /// Synchronous entry point: in `AwaitC2` it verifies the signature on the calling thread. That is for tests and tools;
    /// a server calls `begin_c2` / `finish_c2` instead, so the signature work runs on its bounded pool.
    pub fn on_binary(&mut self, b: &[u8], ctx: &mut Ctx) -> Step {
        match self.phase {
            Phase::Closed | Phase::VerifyingC2 => self.close(),
            Phase::AwaitC2 => match self.begin_c2(b, ctx) {
                C2Pre::Done(step) => step,
                C2Pre::Verify(job) => { let r = job.run(); self.finish_c2(r, ctx) }
            },
            Phase::AwaitC8 => self.on_c8(b, ctx),
            Phase::AwaitC6 => self.on_c6(b, ctx),
            Phase::Open => self.on_open(b, ctx),
        }
    }

    /// First half of C2 handling: everything except the signature (length, version, point, pow bits, pow hash). A C2
    /// that fails here is answered at once and never reaches the signature pool. One that passes comes back as a job.
    pub fn begin_c2(&mut self, b: &[u8], ctx: &mut Ctx) -> C2Pre {
        if self.phase != Phase::AwaitC2 { return C2Pre::Done(self.close()); }
        match p::precheck_c2(b, &self.nonce, p::VER, self.socket_pow_bits, ctx.required_pow_bits) {
            Ok(checked) => { self.phase = Phase::VerifyingC2; C2Pre::Verify(C2Job { checked, aud: self.aud, nonce: self.nonce, relay_ms: self.relay_ms }) }
            // pow mismatch is told to the sender (already public in C1), before any signature work
            Err(p::Reject::PowInvalid) => C2Pre::Done(self.refuse(2, 0)),
            Err(_) => C2Pre::Done(self.close()),
        }
    }

    /// The signature pool had no free slot: refused like a bad signature (silent close), so the refusal says nothing.
    pub fn c2_pool_full(&mut self) -> Step { self.close() }

    /// Second half: the result of `C2Job::run`.
    pub fn finish_c2(&mut self, r: Result<[u8; 65], p::Reject>, ctx: &mut Ctx) -> Step {
        if self.phase != Phase::VerifyingC2 { return self.close(); }
        match r {
            Ok(pub_h) => {
                // the difficulty is read again at submission (R4-H4): the occupancy step may have risen while the signature was out
                if self.socket_pow_bits < ctx.required_pow_bits { return self.refuse(2, 0); }
                let hid = p::host_id(&pub_h);
                match (ctx.admit)(&hid) {
                    Admit::Ok => {
                        self.host_id = Some(hid);
                        self.pub_h = Some(pub_h);
                        self.phase = Phase::AwaitC8;
                        Step { send: vec![p::c3(ctx.now_ms, self.policy.max_token_ttl_s, self.policy.max_pipes)],
                            close: None, events: vec![Event::Registered { host_id: hid }] }
                    }
                    Admit::Full { retry_after_s } => self.refuse(1, retry_after_s),
                    Admit::RateLimited { retry_after_s } => self.refuse(3, retry_after_s),
                    Admit::IpLimit { retry_after_s } => self.refuse(4, retry_after_s),
                }
            }
            // a wrong signature is silent
            Err(_) => self.close(),
        }
    }

    fn refuse(&mut self, reason: u8, retry_after_s: u16) -> Step {
        self.phase = Phase::Closed;
        Step { send: vec![p::c7(reason, retry_after_s)], close: Some(CloseKind::AfterFloor), events: vec![] }
    }

    fn on_c8(&mut self, b: &[u8], ctx: &mut Ctx) -> Step {
        if b.len() != 3 || b[0] != 0x08 { return self.close(); }
        let count = u16::from_be_bytes([b[1], b[2]]);
        if count as usize > MAX_REVOCATIONS { return self.close(); }
        self.expected = count;
        if count == 0 { return self.open(ctx); }
        self.phase = Phase::AwaitC6;
        Step::default()
    }

    /// C6 handling shared by snapshot and live. `Err` = protocol violation (close).
    fn parse_c6(&self, b: &[u8], ctx: &Ctx) -> Result<([u8; 32], u64), ()> {
        if b.len() != 41 || b[0] != 0x06 { return Err(()); }
        let mut k = [0u8; 32]; k.copy_from_slice(&b[1..33]);
        let until = u64::from_be_bytes(b[33..41].try_into().unwrap());
        if !p::c6_until_ok(ctx.now_ms, self.policy.max_token_ttl_s, until) { return Err(()); }
        Ok((k, until))
    }

    fn on_c6(&mut self, b: &[u8], ctx: &mut Ctx) -> Step {
        let Ok((k, until)) = self.parse_c6(b, ctx) else { return self.close() };
        // until <= now is ignored (not stored) but still counts as one of the `count` entries
        if until > ctx.now_ms {
            let e = self.snapshot.entry(k).or_insert(0);
            if until > *e { *e = until; }
        }
        self.expected -= 1;
        if self.expected == 0 { return self.open(ctx); }
        Step::default()
    }

    fn open(&mut self, ctx: &mut Ctx) -> Step {
        self.table = std::mem::take(&mut self.snapshot);
        if !self.table.is_empty() { self.last_revoked_ms = ctx.now_ms; }
        self.phase = Phase::Open;
        Step { send: vec![p::c9()], close: None, events: vec![Event::Open { revocations: self.table.len() }] }
    }

    fn on_open(&mut self, b: &[u8], ctx: &mut Ctx) -> Step {
        match b.first() {
            Some(0x06) => {
                let Ok((k, until)) = self.parse_c6(b, ctx) else { return self.close() };
                if until <= ctx.now_ms { return Step::default(); }
                // prune expired while we hold the lock (R4-M10), then merge to the larger `until`
                self.table.retain(|_, u| *u > ctx.now_ms);
                if !self.table.contains_key(&k) && self.table.len() >= MAX_REVOCATIONS { return self.close(); }
                let e = self.table.entry(k).or_insert(0);
                if until > *e { *e = until; }
                self.last_revoked_ms = ctx.now_ms;
                Step { events: vec![Event::Revoke { app_key_hash: k }], ..Default::default() }
            }
            Some(0x05) if b.len() == 17 => {
                let mut c = [0u8; 16]; c.copy_from_slice(&b[1..17]);
                Step { events: vec![Event::Reject { conn_id: c }], ..Default::default() }
            }
            Some(0x0A) if b.len() == 17 => {
                let mut c = [0u8; 16]; c.copy_from_slice(&b[1..17]);
                Step { events: vec![Event::Paired { conn_id: c }], ..Default::default() }
            }
            _ => self.close(),
        }
    }
}
