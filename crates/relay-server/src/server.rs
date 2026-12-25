use crate::conn::{Conn, Next};
use crate::http::{self, Head};
use relay_core::control::{Admit, C2Pre, CloseKind, ControlSession, Ctx, Event, Policy};
use relay_core::host::{AdmitReq, HostEntry, Refuse};
use relay_core::mailbox::{Config as MbConfig, Mailbox, PutDeny, Take};
use relay_core::preauth::{Kind as PreKind, Limits as PreLimits, Preauth, Ticket};
use relay_core::ptoken::ip_prefix;
use relay_core::rate::{ip_keys, Caps, TokenBucket, WindowLimiter};
use relay_proto as p;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::time::Instant as TInstant;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, Message};
use tokio_tungstenite::WebSocketStream;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
/// Every server-side socket is a `Metered` one: the type makes a connection that skips the read slice impossible to build.
pub type Ws = WebSocketStream<crate::conn::Metered<Box<dyn Io>>>;

pub const MAX_MESSAGE: usize = 65_540;

#[derive(Clone)]
pub struct Config {
    pub aud: [u8; 32],
    pub max_token_ttl_s: u32,
    pub max_pipes: u16,
    pub pow_bits: u8,
    pub max_hosts: usize,
    /// first app message must have one of these exact lengths (M1 / P1)
    pub first_msg_lens: Vec<usize>,
    pub head_wait: Duration,
    pub c2_wait: Duration,
    pub c8_wait: Duration,
    pub a2_wait: Duration,
    pub claim_wait: Duration,
    pub refusal_delay: Duration,
    pub half_open: Duration,
    pub idle: Duration,
    /// an open control connection that has sent nothing at all (no message, no ping) for this long is gone
    pub control_liveness: Duration,
    pub max_pipe_life: Duration,
    pub preauth: PreLimits,
    pub upgrades_per_min: usize,
    /// distinct addresses the per-minute upgrade table may hold (one /32-/16 block may use 5 % of it, one /24-/48 at most 256)
    pub upgrade_table_keys: usize,
    /// how often per-host timers run (token end closes pipes; spec: a pipe ends when its token does)
    pub tick: Duration,
    pub pipe_rate_bytes_per_s: u64,
    pub pipe_burst_bytes: u64,
    /// concurrent signature verifications (spec §2 `VERIFY_POOL`); when none is free the request is refused
    pub verify_pool: usize,
    /// mailbox table size (spec §1.9: live entries + spent markers; 0 = the mailbox is off and every put / take answers `no`)
    pub mailbox_max_entries: usize,
    /// per address per minute (spec §2): puts and takes; a request over the limit is answered 429 before the table is read
    pub mailbox_puts_per_min: usize,
    pub mailbox_takes_per_min: usize,
    /// writing one HTTP answer (and closing after it) ends at this time: a client that does not read it is dropped, the slot comes back
    pub write_wait: Duration,
    /// reading the body of a mailbox request ends at this time
    pub mailbox_body_wait: Duration,
    /// requests handled at once (bodies are <= 1197 bytes: this bounds the buffers)
    pub mailbox_inflight: usize,
    /// test hook: (/24 share, /16 share) of the mailbox instead of the spec values (32, 5 % of the table); `None` = the spec values
    pub mailbox_block_shares: Option<(usize, usize)>,
    /// test hook: live entries per host instead of the spec value 2 (used by the memory measurement, which needs many entries from few hosts)
    pub mailbox_per_host_live: Option<usize>,
    /// test hook: a C2 signature check does not end (and keeps its permit) while this lock is held by the test
    #[doc(hidden)]
    pub c2_verify_gate: Option<Arc<Mutex<()>>>,
}
impl Config {
    pub fn new(aud: [u8; 32]) -> Config {
        Config { aud, max_token_ttl_s: 2_592_000, max_pipes: 8, pow_bits: 0, max_hosts: 100_000, first_msg_lens: p::FIRST_MSG_LENS.to_vec(),
            head_wait: Duration::from_secs(5), c2_wait: Duration::from_secs(5), c8_wait: Duration::from_secs(5), a2_wait: Duration::from_secs(3),
            claim_wait: Duration::from_secs(5), refusal_delay: Duration::from_millis(300), half_open: Duration::from_secs(15),
            idle: Duration::from_secs(60), control_liveness: Duration::from_secs(3600), max_pipe_life: Duration::from_secs(24 * 3600), preauth: PreLimits::default(), upgrades_per_min: 60, upgrade_table_keys: 200_000, tick: Duration::from_secs(1), pipe_rate_bytes_per_s: 2 * 1024 * 1024, pipe_burst_bytes: 8 * 1024 * 1024,
            verify_pool: std::thread::available_parallelism().map_or(2, |n| n.get()), mailbox_max_entries: 2048, mailbox_puts_per_min: 6, mailbox_takes_per_min: 20,
            write_wait: Duration::from_secs(5), mailbox_body_wait: Duration::from_secs(5), mailbox_inflight: 64, mailbox_block_shares: None, mailbox_per_host_live: None, c2_verify_gate: None }
    }
}

struct SlotCtl { close: watch::Sender<bool>, handoff: Option<oneshot::Sender<Ws>> }

struct HostInner {
    control: ControlSession,
    entry: HostEntry,
    ctl_tx: mpsc::UnboundedSender<Vec<u8>>,
    kill: watch::Sender<bool>,
    slots: HashMap<[u8; 16], SlotCtl>,
}

pub struct GrantedConn { pub conn_id: [u8; 16] }
type HostId = [u8; 32];
type ConnId = [u8; 16];

#[derive(Default)]
pub struct Metrics {
    pub control_open: AtomicU64, pub pipes_established: AtomicU64, pub a2_refused: AtomicU64, pub a2_admitted: AtomicU64,
    pub claims_failed: AtomicU64, pub pipes_open: AtomicU64, pub preauth_refused: AtomicU64, pub verify_pool_refused: AtomicU64, pub upgrades_refused: AtomicU64, pub pipes_throttled: AtomicU64,
    pub housekeeping_passes: AtomicU64,
    /// C2 signature checks that ran on the pool (a C2 that fails its pow never counts)
    pub c2_signature_checks: AtomicU64,
    /// mailbox answers by closed word (spec §1.9 B.6): only the outcome is counted, never a value
    pub mb_put_ok: AtomicU64, pub mb_put_no: AtomicU64, pub mb_put_rate: AtomicU64, pub mb_put_full: AtomicU64,
    pub mb_take_ok: AtomicU64, pub mb_take_no: AtomicU64, pub mb_take_rate: AtomicU64,
    /// how many ticket signatures were checked (a put that fails a cheap check never counts: the order is tested)
    pub mb_signature_checks: AtomicU64,
    /// answers that left after their deadline (request complete + refusal_delay): load made them late, never the table
    pub mb_late: AtomicU64,
}

pub struct Relay {
    pub cfg: Config,
    hosts: Mutex<HashMap<HostId, Arc<Mutex<HostInner>>>>,
    conns: Mutex<HashMap<ConnId, HostId>>,
    preauth: Mutex<Preauth>,
    upgrades: Mutex<WindowLimiter<[u8; 9]>>,
    mailbox: Mutex<Mailbox>,
    mb_puts: Mutex<WindowLimiter<[u8; 9]>>,
    mb_takes: Mutex<WindowLimiter<[u8; 9]>>,
    mb_inflight: Arc<Semaphore>,
    /// verification permits; public only so tests can hold them to saturate the pool deterministically
    #[doc(hidden)]
    pub verify: Arc<Semaphore>,
    /// relay time: the wall clock read once at start, then only the monotonic clock that counts sleep (spec §5 `safe_now`)
    clock: relay_clock::source::RelayNow,
    pub metrics: Metrics,
    housekeeping: std::sync::atomic::AtomicBool,
}

/// Holds one pre-auth budget place; returns it when released or dropped (whichever first).
struct PreGuard { relay: Arc<Relay>, t: Option<Ticket> }
impl PreGuard {
    fn release(&mut self) { if let Some(t) = self.t.take() { self.relay.preauth.lock().unwrap().leave(t); } }
}
impl Drop for PreGuard { fn drop(&mut self) { self.release(); } }

fn rand(b: &mut [u8]) { getrandom::fill(b).expect("os randomness"); }

/// The library's default read and write buffers are 128 KiB per connection each (measured, story 5243 AC6: 141 KB of memory per registered host and 273 KB
/// per pipe with the defaults, so a 128 MiB container held about 900 hosts and not the 100 000 `max_hosts` allows). A message is at most `MAX_MESSAGE` bytes and the
/// pipe is rate limited to 2 MiB/s, so a small buffer costs a few more reads, not throughput that anyone has.
pub const WS_BUFFER: usize = 8 * 1024;

pub(crate) fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE)).read_buffer_size(WS_BUFFER).write_buffer_size(WS_BUFFER)
}

fn hex32(s: &str) -> Option<[u8; 32]> { let v = hex::decode(s).ok()?; v.try_into().ok() }
fn hex16(s: &str) -> Option<[u8; 16]> { let v = hex::decode(s).ok()?; v.try_into().ok() }

impl Relay {
    pub fn new(cfg: Config, wall_now_ms: u64) -> Arc<Relay> { Relay::with_clock(cfg, relay_clock::source::RelayNow::start(wall_now_ms)) }
    /// the clock is a parameter so a test can make the machine sleep
    pub fn with_clock(cfg: Config, clock: relay_clock::source::RelayNow) -> Arc<Relay> {
        let r = Arc::new(Relay { verify: Arc::new(Semaphore::new(cfg.verify_pool)), preauth: Mutex::new(Preauth::new(cfg.preauth)), upgrades: Mutex::new(WindowLimiter::new(cfg.upgrades_per_min, 60_000, Caps::with_share(cfg.upgrade_table_keys, 5))),
            mailbox: Mutex::new(Mailbox::new({ let mut c = MbConfig::new(cfg.mailbox_max_entries); if let Some((a, b)) = cfg.mailbox_block_shares { c.per_block24 = a; c.per_block16 = b; } if let Some(n) = cfg.mailbox_per_host_live { c.per_host_live = n; } c })),
            mb_puts: Mutex::new(WindowLimiter::new(cfg.mailbox_puts_per_min, 60_000, Caps::with_share(cfg.upgrade_table_keys, 5))),
            mb_takes: Mutex::new(WindowLimiter::new(cfg.mailbox_takes_per_min, 60_000, Caps::with_share(cfg.upgrade_table_keys, 5))),
            mb_inflight: Arc::new(Semaphore::new(cfg.mailbox_inflight)), cfg, hosts: Mutex::new(HashMap::new()), conns: Mutex::new(HashMap::new()), clock, metrics: Metrics::default(), housekeeping: std::sync::atomic::AtomicBool::new(false) });
        r.ensure_housekeeping();
        r
    }

    /// Starts the background timers once, from the first place that runs inside a Tokio runtime (`new` when it is
    /// called there, otherwise the first connection handled), so a relay built outside a runtime still gets them.
    pub fn ensure_housekeeping(self: &Arc<Self>) {
        if self.housekeeping.load(Ordering::Relaxed) || tokio::runtime::Handle::try_current().is_err() { return; }
        if !self.housekeeping.swap(true, Ordering::AcqRel) { Relay::spawn_housekeeping(self); }
    }

    /// Timers that must not run inside a request: draining the upgrade table in small slices, and per-host expiry
    /// (a pipe closes when its token ends). Holds only a weak reference, so it stops when the relay is dropped.
    fn spawn_housekeeping(r: &Arc<Relay>) {
        let weak = Arc::downgrade(r);
        tokio::spawn(async move {
            let mut last_hosts = Instant::now();
            let mut last_mb = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let Some(me) = weak.upgrade() else { return };
                me.metrics.housekeeping_passes.fetch_add(1, Ordering::Relaxed);
                me.upgrades.lock().unwrap().maintain(me.mono_ms(), 20_000);
                me.mb_puts.lock().unwrap().maintain(me.mono_ms(), 20_000);
                me.mb_takes.lock().unwrap().maintain(me.mono_ms(), 20_000);
                // the sweep never waits for the lock: a busy table is swept at the next tick
                if last_mb.elapsed() >= Duration::from_secs(1) { last_mb = Instant::now(); if let Ok(mut mb) = me.mailbox.try_lock() { mb.sweep(me.mono_ms()); } }
                if last_hosts.elapsed() >= me.cfg.tick {
                    last_hosts = Instant::now();
                    let hosts: Vec<_> = me.hosts.lock().unwrap().values().cloned().collect();
                    for h in hosts {
                        let mut g = h.lock().unwrap();
                        let ids = g.entry.tick(me.mono_ms());
                        Self::signal(&mut g, &ids);
                    }
                }
            }
        });
    }
    /// `relay_now_ms` (spec §5): the wall time read at start plus the monotonic time since, counting time the machine slept.
    /// The durable revocation clock adds its high-water mark on top when push is on.
    pub fn now_ms(&self) -> u64 { self.clock.now_ms() }
    /// `(now_ms, mono_ms)` from one clock reading (see `RelayNow::stamp`)
    pub fn stamp(&self) -> (u64, u64) { self.clock.stamp() }
    /// milliseconds since start on the same sleep-counting clock as `now_ms` (pipe lives, token ends, rate windows)
    pub fn mono_ms(&self) -> u64 { self.clock.elapsed_ms() }
    /// Slots (waiting or established) across all hosts; for tests.
    #[doc(hidden)]
    pub fn slot_count(&self) -> usize { let hs: Vec<_> = self.hosts.lock().unwrap().values().cloned().collect(); hs.iter().map(|h| h.lock().unwrap().entry.slot_count()).sum() }
    pub fn host_count(&self) -> usize { self.hosts.lock().unwrap().len() }

    /// Serve one accepted TCP (or TLS) stream.
    pub async fn handle(self: Arc<Self>, io: Box<dyn Io>, ip: IpAddr) {
        let budget = self.cfg.head_wait;
        self.handle_within(io, ip, budget).await
    }

    /// Like `handle`, with the request-head budget given by the caller (a TLS front passes what is left of its one
    /// deadline after the handshake).
    pub async fn handle_within(self: Arc<Self>, mut io: Box<dyn Io>, ip: IpAddr, head_budget: Duration) {
        self.ensure_housekeeping();
        let head = match http::read_head(&mut io, head_budget).await { Ok(h) => h, Err(_) => { http::send(&mut io, http::NOT_FOUND, false, self.cfg.write_wait).await; return; } };
        self.route(io, head, ip).await;
    }

    async fn route(self: Arc<Self>, mut io: Box<dyn Io>, head: Head, ip: IpAddr) {
        let path = head.path.split('?').next().unwrap_or("").to_string();
        if head.post { return self.mailbox_door(io, head, path, ip).await; }
        let kind = if path == "/r/v1/host" { 0 }
            else if let Some(h) = path.strip_prefix("/r/v1/a/") { if hex32(h).is_some() { 1 } else { 9 } }
            else if let Some(c) = path.strip_prefix("/r/v1/h/") { if hex16(c).is_some() { 2 } else { 9 } }
            else { 9 };
        if kind == 9 {
            let resp = match path.as_str() {
                "/health" => http::ok_text("ok\n", "text/plain"),
                _ => http::NOT_FOUND.to_vec(),
            };
            http::send(&mut io, &resp, true, self.cfg.write_wait).await; return;
        }
        if !head.upgrade_ws { http::send(&mut io, http::NOT_FOUND, false, self.cfg.write_wait).await; return; }
        // the host data door accepts the upgrade only for a conn_id we issued and that is still waiting (spec §1.4)
        let host_conn = if kind == 2 {
            let cid = hex16(path.strip_prefix("/r/v1/h/").unwrap()).unwrap();
            match self.lookup_waiting(&cid) { Some(h) => Some((cid, h)), None => { http::send(&mut io, http::NOT_FOUND, false, self.cfg.write_wait).await; return; } }
        } else { None };
        // per-IP upgrades per minute (IPv4 exact, IPv6 by /64)
        let (ukey, g1, g2) = ip_keys(ip);
        if !self.upgrades.lock().unwrap().allow(&ukey, g1, g2, self.mono_ms()) { self.metrics.upgrades_refused.fetch_add(1, Ordering::Relaxed); http::send(&mut io, http::NOT_FOUND, false, self.cfg.write_wait).await; return; }
        let pk = match kind { 0 => PreKind::C2, 1 => PreKind::A2, _ => PreKind::HostDoor };
        let ticket = self.preauth.lock().unwrap().enter(pk, ip);
        let Ok(ticket) = ticket else { self.metrics.preauth_refused.fetch_add(1, Ordering::Relaxed); http::send(&mut io, http::NOT_FOUND, false, self.cfg.write_wait).await; return; };
        let guard = PreGuard { relay: self.clone(), t: Some(ticket) };
        let accept = derive_accept_key(head.ws_key.as_ref().unwrap().as_bytes());
        if !http::send(&mut io, &http::switching(&accept), false, self.cfg.write_wait).await { return; }
        let ws = WebSocketStream::from_raw_socket(crate::conn::Metered::new(io), Role::Server, Some(ws_config())).await;
        match kind {
            0 => self.control_door(ws, ip, guard).await,
            1 => { let hid = hex32(path.strip_prefix("/r/v1/a/").unwrap()).unwrap(); self.app_door(ws, hid, ip, guard).await }
            _ => { let (cid, h) = host_conn.unwrap(); self.host_door(ws, cid, h, guard).await }
        }
    }

    // ---- mailbox (spec §1.9): two POST routes; every answer leaves at "request complete + refusal_delay" ----------------------
    async fn mailbox_door(self: Arc<Self>, mut io: Box<dyn Io>, head: Head, path: String, ip: IpAddr) {
        let is_put = path == http::MB_PUT_PATH;
        let (ukey, g1, g2) = ip_keys(ip);
        let m = &self.metrics;
        // a request over its address limit, or while too many are being handled, is answered 429 at once: that answer depends only on the
        // address's own count (it is taken per request, whatever the request would find), never on the table
        let rate_ok = {
            let now = self.mono_ms();
            if is_put { self.mb_puts.lock().unwrap().allow(&ukey, g1, g2, now) } else { self.mb_takes.lock().unwrap().allow(&ukey, g1, g2, now) }
        };
        let permit = self.mb_inflight.clone().try_acquire_owned().ok();
        if !rate_ok || permit.is_none() {
            (if is_put { &m.mb_put_rate } else { &m.mb_take_rate }).fetch_add(1, Ordering::Relaxed);
            http::send(&mut io, http::MB_RATE, true, self.cfg.write_wait).await; return;
        }
        let head_done = TInstant::now();
        let want = match head.content_length { Some(n) if is_put && (p::MB_PUT_FIXED + 1..=p::MB_PUT_MAX).contains(&n) => Some(n), Some(n) if !is_put && n == p::MB_TAKE_LEN => Some(n), _ => None };
        // a wrong or missing length is a "shape" fault (it has nothing to do with the table): answered `no` at head time + the floor
        let body = match want {
            Some(n) => http::read_body(&mut io, head.body_start.clone(), n, head_done + self.cfg.mailbox_body_wait).await,
            None => None,
        };
        let done = if body.is_some() { TInstant::now() } else { head_done };
        let deadline = done + self.cfg.refusal_delay;
        let answer: Vec<u8> = match body {
            None => { (if is_put { &m.mb_put_no } else { &m.mb_take_no }).fetch_add(1, Ordering::Relaxed); http::MB_NO.to_vec() }
            Some(b) if is_put => self.mailbox_put(&b, g1, g2, deadline).await,
            Some(b) => self.mailbox_take(&b, deadline).await,
        };
        drop(permit);
        // one floor for every outcome: it ends `refusal_delay` after the request was complete, whatever the work took; an answer
        // that is already late leaves at once (it is not delayed further)
        if TInstant::now() < deadline { tokio::time::sleep_until(deadline).await; }
        http::send(&mut io, &answer, true, self.cfg.write_wait).await;
    }

    /// Order (spec B.3): shape → time → registered host (cheap checks first), then the signature on the pool, then the atomic insert.
    async fn mailbox_put(&self, body: &[u8], g1: u64, g2: u64, deadline: TInstant) -> Vec<u8> {
        let m = &self.metrics;
        let no = |m: &Metrics| { m.mb_put_no.fetch_add(1, Ordering::Relaxed); http::MB_NO.to_vec() };
        if self.cfg.mailbox_max_entries == 0 { return no(m); }
        let Ok(put) = p::parse_mb_put(body) else { return no(m) };
        let (now_ms, now_mono) = self.stamp();
        if !p::mb_ticket_time_ok(now_ms, put.ticket.exp_ms) { return no(m); }
        let host = put.ticket.host_id();
        if !self.hosts.lock().unwrap().contains_key(&host) { return no(m); }
        let Ok(permit) = self.verify.clone().try_acquire_owned() else {
            self.metrics.verify_pool_refused.fetch_add(1, Ordering::Relaxed); m.mb_put_rate.fetch_add(1, Ordering::Relaxed); return http::MB_RATE.to_vec();
        };
        m.mb_signature_checks.fetch_add(1, Ordering::Relaxed);
        // the signature also covers the address and the hash of the blob in THIS request (app contract 15.3-f): a ticket works for that put only
        let (aud, t, addr, blob_sha) = (self.cfg.aud, put.ticket.clone(), put.addr, p::mb_blob_hash(&put.blob));
        let sig_ok = tokio::task::spawn_blocking(move || { let r = p::verify_mb_ticket(&t, &addr, &blob_sha, &aud).is_ok(); drop(permit); r }).await.unwrap_or(false);
        if !sig_ok { return no(m); }
        let ticket_end = now_mono + (put.ticket.exp_ms - now_ms);
        let Some(r) = self.with_mailbox(deadline, |mb| mb.put(self.mono_ms(), put.ticket.n_g, put.addr, &put.blob, host, ticket_end, g1, g2)).await else { return no(m) };
        match r {
            Ok(()) => { m.mb_put_ok.fetch_add(1, Ordering::Relaxed); http::MB_PUT_OK.to_vec() }
            Err(PutDeny::Full) => { m.mb_put_full.fetch_add(1, Ordering::Relaxed); http::MB_FULL.to_vec() }
            Err(_) => no(m),
        }
    }

    /// Runs `f` under the mailbox lock if the lock is had before `deadline`; otherwise `None` and the table is not touched (spec
    /// B.5-4: whether the work is done depends on this and on nothing the table holds). The lock is never held across an await.
    async fn with_mailbox<R>(&self, deadline: TInstant, f: impl FnOnce(&mut Mailbox) -> R) -> Option<R> {
        let mut f = Some(f);
        loop {
            match self.try_mailbox(&mut f, deadline) {
                Some(Some(r)) => return Some(r),
                // the lock came free but the deadline is already past: do nothing, the same as a lock that never came (codex delta, M2)
                Some(None) => { self.metrics.mb_late.fetch_add(1, Ordering::Relaxed); return None; }
                None => {}
            }
            if TInstant::now() >= deadline { self.metrics.mb_late.fetch_add(1, Ordering::Relaxed); return None; }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    /// The lock is taken and given back inside this plain function, so no guard can live across an await.
    /// `None` = the lock is busy; `Some(None)` = had the lock but `deadline` is past (nothing was run); `Some(Some(r))` = ran.
    fn try_mailbox<R, F: FnOnce(&mut Mailbox) -> R>(&self, f: &mut Option<F>, deadline: TInstant) -> Option<Option<R>> {
        match self.mailbox.try_lock() {
            Ok(mut g) => Some(if TInstant::now() >= deadline { None } else { Some((f.take().expect("run once"))(&mut g)) }),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(if TInstant::now() >= deadline { None } else { Some((f.take().expect("run once"))(&mut p.into_inner())) }),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }
    /// For tests: hold the mailbox lock (a stand-in for a stalled holder).
    #[doc(hidden)]
    pub fn hold_mailbox_for_test(&self) -> std::sync::MutexGuard<'_, Mailbox> { self.mailbox.lock().unwrap() }

    async fn mailbox_take(&self, body: &[u8], deadline: TInstant) -> Vec<u8> {
        let m = &self.metrics;
        if self.cfg.mailbox_max_entries == 0 { m.mb_take_no.fetch_add(1, Ordering::Relaxed); return http::MB_NO.to_vec(); }
        let Ok(t) = p::parse_mb_take(body) else { m.mb_take_no.fetch_add(1, Ordering::Relaxed); return http::MB_NO.to_vec() };
        // the time is read INSIDE the lock: a request that waited for the lock must judge expiry by the moment it holds it (codex PR round, M1)
        let Some(r) = self.with_mailbox(deadline, |mb| mb.take(self.mono_ms(), &t.n_g, &t.addr)).await else { m.mb_take_no.fetch_add(1, Ordering::Relaxed); return http::MB_NO.to_vec() };
        match r {
            Take::Hit(blob) => { m.mb_take_ok.fetch_add(1, Ordering::Relaxed); http::mb_blob(&blob) }
            _ => { m.mb_take_no.fetch_add(1, Ordering::Relaxed); http::MB_NO.to_vec() }
        }
    }

    fn lookup_waiting(&self, cid: &ConnId) -> Option<Arc<Mutex<HostInner>>> {
        let hid = *self.conns.lock().unwrap().get(cid)?;
        let h = self.hosts.lock().unwrap().get(&hid)?.clone();
        let ok = h.lock().unwrap().entry.expected_cap(cid).is_some();
        if ok { Some(h) } else { None }
    }

    pub fn render_metrics(&self) -> String {
        let m = &self.metrics;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let (mb_len, mb_mem_off) = { let mb = self.mailbox.lock().unwrap(); (mb.len(), mb.memory_off() as u8) };
        format!("relay_hosts {}\nrelay_pipes_open {}\nrelay_pipes_established_total {}\nrelay_a2_admitted_total {}\nrelay_a2_refused_total {}\nrelay_claims_failed_total {}\nrelay_preauth_refused_total {}\nrelay_upgrades_refused_total {}\nrelay_pipes_throttled_total {}\nrelay_verify_pool_refused_total {}\nrelay_mailbox_entries {}\nrelay_mailbox_total{{op=\"put\",result=\"ok\"}} {}\nrelay_mailbox_total{{op=\"put\",result=\"no\"}} {}\nrelay_mailbox_total{{op=\"put\",result=\"rate\"}} {}\nrelay_mailbox_total{{op=\"put\",result=\"full\"}} {}\nrelay_mailbox_total{{op=\"take\",result=\"ok\"}} {}\nrelay_mailbox_total{{op=\"take\",result=\"no\"}} {}\nrelay_mailbox_total{{op=\"take\",result=\"rate\"}} {}\nrelay_mailbox_rejected_full {}\nrelay_mailbox_late_total {}\nrelay_mailbox_disabled{{reason=\"memory\"}} {}\nrelay_mailbox_disabled{{reason=\"config\"}} {}\n",
            self.host_count(), g(&m.pipes_open), g(&m.pipes_established), g(&m.a2_admitted), g(&m.a2_refused), g(&m.claims_failed), g(&m.preauth_refused), g(&m.upgrades_refused), g(&m.pipes_throttled), g(&m.verify_pool_refused),
            mb_len, g(&m.mb_put_ok), g(&m.mb_put_no), g(&m.mb_put_rate), g(&m.mb_put_full), g(&m.mb_take_ok), g(&m.mb_take_no), g(&m.mb_take_rate), g(&m.mb_put_full), g(&m.mb_late),
            mb_mem_off, (self.cfg.mailbox_max_entries == 0) as u8)
    }

    // ---- host control door ---------------------------------------------------------------------------
    async fn control_door(self: Arc<Self>, ws: Ws, _ip: IpAddr, mut guard: PreGuard) {
        let mut conn = Conn::new(ws, self.cfg.idle);
        let mut nonce = [0u8; 32]; rand(&mut nonce);
        let (session, c1) = ControlSession::new(self.cfg.aud, nonce, self.now_ms(), self.cfg.pow_bits,
            Policy { max_token_ttl_s: self.cfg.max_token_ttl_s, max_pipes: self.cfg.max_pipes });
        let mut local = Some(session);
        let mut shared: Option<Arc<Mutex<HostInner>>> = None;
        // the registration is removed when this task ends by any path, including being dropped at an await point
        let cleanup = ControlCleanup { relay: self.clone(), host: Mutex::new(None) };
        let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (kill_tx, kill_rx) = watch::channel(false);
        conn.set_close(kill_rx);
        let mut ctl_tx = Some(ctl_tx); let mut kill_tx = Some(kill_tx);
        // C2 must come within `c2_wait` of C1; the deadline is one absolute instant, written before C1 goes out
        conn.step(Some(TInstant::now() + self.cfg.c2_wait));
        if !conn.send(Message::binary(c1)).await { conn.close().await; return; }
        loop {
            let bytes = match conn.next(ctl_rx.recv()).await {
                Next::Binary(b) => b,
                // a queued control notification (C4, revocation echo, ...) goes out under the same step deadline
                Next::Other(Some(f)) => { if !conn.send(Message::binary(f)).await { break; } continue; }
                Next::Other(None) | Next::Closed | Next::Expired => break,
            };
            let now = self.now_ms();
            let count = self.host_count();
            let max_hosts = self.cfg.max_hosts;
            let mut replaced: Option<Arc<Mutex<HostInner>>> = None;
            let step = match local.as_mut() {
                // C2: the cheap checks (incl. the pow) first, the signature only on the bounded pool, and only when a slot is free
                Some(s) if s.phase() == relay_core::control::Phase::AwaitC2 => {
                    let pre = {
                        let mut admit = move |_: &[u8; 32]| if count >= max_hosts { Admit::Full { retry_after_s: 60 } } else { Admit::Ok };
                        let mut ctx = Ctx { now_ms: now, required_pow_bits: self.cfg.pow_bits, admit: &mut admit };
                        s.begin_c2(&bytes, &mut ctx)
                    };
                    match pre {
                        C2Pre::Done(step) => step,
                        C2Pre::Verify(job) => match self.verify.clone().try_acquire_owned() {
                            Err(_) => { self.metrics.verify_pool_refused.fetch_add(1, Ordering::Relaxed); s.c2_pool_full() }
                            Ok(permit) => {
                                let me = self.clone();
                                let mut work = tokio::task::spawn_blocking(move || {
                                    me.metrics.c2_signature_checks.fetch_add(1, Ordering::Relaxed);
                                    let r = job.run();
                                    if let Some(g) = &me.cfg.c2_verify_gate { drop(g.lock().unwrap()); } // test hook: the check ends only when the gate is free
                                    drop(permit); r });
                                // while the signature is out the connection is waited on under the C2 step deadline and the close signal; a result that
                                // comes at or after the deadline is dropped (the task still owns its permit, so the slot comes back when it ends)
                                match conn.wait_for(&mut work).await {
                                    Next::Other(Ok(r)) => {
                                        // capacity, the pow step and the insertion happen under the host table lock (no stale count)
                                        let mut hosts = self.hosts.lock().unwrap();
                                        let n = hosts.len();
                                        let mut admit = move |_: &[u8; 32]| if n >= max_hosts { Admit::Full { retry_after_s: 60 } } else { Admit::Ok };
                                        let mut ctx = Ctx { now_ms: self.now_ms(), required_pow_bits: self.cfg.pow_bits, admit: &mut admit };
                                        let step = s.finish_c2(r, &mut ctx);
                                        if let Some(Event::Registered { host_id }) = step.events.first() {
                                            let session = local.take().unwrap();
                                            let inner = Arc::new(Mutex::new(HostInner { control: session, entry: HostEntry::new(self.cfg.max_pipes as usize),
                                                ctl_tx: ctl_tx.take().unwrap(), kill: kill_tx.take().unwrap(), slots: HashMap::new() }));
                                            replaced = hosts.insert(*host_id, inner.clone());
                                            *cleanup.host.lock().unwrap() = Some(inner.clone());
                                            shared = Some(inner);
                                            guard.release();
                                        }
                                        step
                                    }
                                    _ => s.c2_pool_full(),
                                }
                            }
                        },
                    }
                }
                Some(s) => {
                    let mut admit = move |_: &[u8; 32]| if count >= max_hosts { Admit::Full { retry_after_s: 60 } } else { Admit::Ok };
                    let mut ctx = Ctx { now_ms: now, required_pow_bits: self.cfg.pow_bits, admit: &mut admit };
                    s.on_binary(&bytes, &mut ctx)
                }
                None => {
                    let mut admit = move |_: &[u8; 32]| if count >= max_hosts { Admit::Full { retry_after_s: 60 } } else { Admit::Ok };
                    let mut ctx = Ctx { now_ms: now, required_pow_bits: self.cfg.pow_bits, admit: &mut admit };
                    let h = shared.as_ref().unwrap(); h.lock().unwrap().control.on_binary(&bytes, &mut ctx)
                }
            };
            if let Some(old) = replaced { self.shutdown_host(&old); }
            for f in step.send { if !conn.send(Message::binary(f)).await { self.finish_control(&shared); conn.close().await; return; } }
            for ev in step.events {
                match ev {
                    // the host is inserted where C2 finishes, under the table lock (see above)
                    Event::Registered { .. } => {}
                    Event::Open { .. } => { self.metrics.control_open.fetch_add(1, Ordering::Relaxed); }
                    Event::Revoke { app_key_hash } => if let Some(h) = &shared { let mut g = h.lock().unwrap(); let ids = g.entry.close_for_app_key(&app_key_hash); Self::signal(&mut g, &ids); }
                    Event::Reject { conn_id } => if let Some(h) = &shared { let mut g = h.lock().unwrap(); g.entry.closed(&conn_id); Self::signal(&mut g, &[conn_id]); }
                    Event::Paired { conn_id } => if let Some(h) = &shared { h.lock().unwrap().entry.paired(&conn_id); }
                }
            }
            match step.close {
                Some(CloseKind::Silent) => break,
                Some(CloseKind::AfterFloor) => { conn.floor(TInstant::now() + self.cfg.refusal_delay).await; break; }
                None => {}
            }
            // a message that advanced the protocol: the next step gets its own absolute deadline (none once the control channel is open)
            let open = shared.as_ref().map_or(false, |h| h.lock().unwrap().control.phase() == relay_core::control::Phase::Open);
            if open { conn.keepalive(self.cfg.control_liveness); }
            conn.step(if open { conn.deadline() } else if shared.is_some() { Some(TInstant::now() + self.cfg.c8_wait) } else { conn.deadline() });
        }
        self.finish_control(&shared);
        conn.close().await;
    }

    fn signal(g: &mut HostInner, ids: &[ConnId]) { for c in ids { if let Some(s) = g.slots.get(c) { let _ = s.close.send(true); } } }

    /// control connection ended or was replaced: every slot of that host closes, the host leaves the table.
    fn shutdown_host(&self, h: &Arc<Mutex<HostInner>>) {
        let g = h.lock().unwrap();
        for s in g.slots.values() { let _ = s.close.send(true); }
        let _ = g.kill.send(true);
        if let Some(hid) = g.control.host_id() {
            let mut hosts = self.hosts.lock().unwrap();
            if hosts.get(&hid).map_or(false, |cur| Arc::ptr_eq(cur, h)) { hosts.remove(&hid); }
        }
    }
    fn finish_control(&self, shared: &Option<Arc<Mutex<HostInner>>>) { if let Some(h) = shared { self.shutdown_host(h); } }

    // ---- app door ------------------------------------------------------------------------------------
    async fn app_door(self: Arc<Self>, ws: Ws, host_id: HostId, ip: IpAddr, mut guard: PreGuard) {
        let mut conn = Conn::new(ws, self.cfg.idle);
        // A2 (and its verification) must be done within `a2_wait` of A1; the instant is taken at door entry, before any lock
        let a2_by = TInstant::now() + self.cfg.a2_wait;
        let mut nonce = [0u8; 32]; rand(&mut nonce);
        // the host's own signal ends this wait if the host goes before A2 comes (replaced by the slot's signal once admitted)
        // lock order: `hosts` is released before a host is locked (`shutdown_host` takes them the other way round)
        let host = self.hosts.lock().unwrap().get(&host_id).cloned();
        let host_gone = host.map(|h| h.lock().unwrap().kill.subscribe());
        if let Some(rx) = host_gone { conn.set_close(rx); }
        conn.step(Some(a2_by));
        if !conn.send(Message::binary(p::a1(&nonce, self.now_ms()))).await { conn.close().await; return; }
        let a2 = match conn.next(std::future::pending::<()>()).await { Next::Binary(b) => b, _ => { conn.close().await; return; } };
        let t_recv = TInstant::now();
        let verified = match self.start_a2_verify(&a2, nonce, host_id) {
            // the signature check runs on the pool; the deadline and the close signal stay in force meanwhile, the socket is not read
            Some(mut work) => match conn.wait_for(&mut work).await { Next::Other(Ok(r)) => r, _ => Err(()) },
            None => Err(()),
        };
        let granted = match verified { Ok((akh, parsed)) => self.admit_a2(akh, parsed, &host_id, ip, a2_by), Err(()) => Err(()) };
        if granted.is_ok() { guard.release(); }
        let (g, host, close_rx, hand_rx) = match granted {
            Ok(x) => x,
            Err(()) => { self.metrics.a2_refused.fetch_add(1, Ordering::Relaxed); conn.floor(t_recv + self.cfg.refusal_delay).await; conn.close().await; return; }
        };
        // the slot is released on every way out of this task, also when the task is dropped at an await point
        let mut slot = SlotGuard { relay: self.clone(), held: Some((host.clone(), g.conn_id)) };
        self.metrics.a2_admitted.fetch_add(1, Ordering::Relaxed);
        conn.set_close(close_rx.clone());
        // until the host's data socket arrives the pipe is half-open: one absolute deadline from admission; the app may
        // send its first message meanwhile (kept for the pipe), nothing else
        conn.step(Some(TInstant::now() + self.cfg.half_open));
        let mut hand_rx = hand_rx;
        let mut first: Option<(Vec<u8>, TInstant)> = None;
        let host_ws = loop {
            match conn.next(&mut hand_rx).await {
                Next::Other(Ok(h)) => break Some(h),
                Next::Binary(b) if first.is_none() && self.cfg.first_msg_lens.contains(&b.len()) => first = Some((b, TInstant::now())),
                _ => break None,
            }
        };
        let Some(host_ws) = host_ws else { slot.release(); conn.close().await; return; };
        let mut host_conn = Conn::new(host_ws, self.cfg.idle);
        host_conn.set_close(close_rx);
        {
            let _open = PipeGauge::new(&self);
            self.pipe(&mut conn, &mut host_conn, first).await;
        }
        slot.release();
        conn.close().await; host_conn.close().await;
    }

    #[allow(clippy::type_complexity)]
    /// Starts a signature check on the blocking pool behind a bounded number of permits; when none is free the request is
    /// refused (never queued) so a flood cannot build a verification backlog (spec §3). The permit belongs to the task and
    /// returns when it ends, whatever happened to the connection meanwhile.
    fn start_a2_verify(&self, a2b: &[u8], nonce: [u8; 32], host_id: HostId) -> Option<tokio::task::JoinHandle<Result<([u8; 32], p::A2), ()>>> {
        let Ok(permit) = self.verify.clone().try_acquire_owned() else { self.metrics.verify_pool_refused.fetch_add(1, Ordering::Relaxed); return None; };
        let (aud, ttl, now) = (self.cfg.aud, self.cfg.max_token_ttl_s, self.now_ms());
        let a2b = a2b.to_vec();
        Some(tokio::task::spawn_blocking(move || {
            let r = p::verify_a2(&a2b, p::VER, &nonce, &aud, &host_id, now, ttl).map_err(|_| ()).and_then(|akh| p::parse_a2(&a2b).map(|m| (akh, m)).map_err(|_| ()));
            drop(permit); r
        }))
    }
    #[allow(clippy::type_complexity)]
    fn admit_a2(&self, akh: [u8; 32], m: p::A2, host_id: &HostId, ip: IpAddr, by: TInstant)
        -> Result<(GrantedConn, Arc<Mutex<HostInner>>, watch::Receiver<bool>, oneshot::Receiver<Ws>), ()> {
        let host = self.hosts.lock().unwrap().get(host_id).cloned().ok_or(())?;
        let mut g = host.lock().unwrap();
        let (now, mono) = self.stamp(); // one reading, taken after the locks: the token's remaining life becomes a deadline on the same instant
        let req = AdmitReq { now_ms: now, mono_ms: mono, token_app_key_hash: m.token.app_key_hash, app_key_hash: akh,
            token_exp_ms: m.token.exp_ms, token_nbf_ms: m.token.nbf_ms, pairing_ref: m.token.body_hash(), ip: ip_prefix(ip) };
        let inner = &mut *g;
        // the host may have gone between the lookup and this lock: its kill signal is raised under this same lock
        if *inner.kill.borrow() { return Err(()); }
        // waiting for this lock may have run past the step: a verdict that comes after the deadline admits nothing
        if TInstant::now() >= by { return Err(()); }
        let granted = inner.entry.admit(&inner.control, &mut rand, &req).map_err(|e: Refuse| { let _ = e; })?;
        let (close_tx, close_rx) = watch::channel(false);
        let (hand_tx, hand_rx) = oneshot::channel();
        inner.slots.insert(granted.conn_id, SlotCtl { close: close_tx, handoff: Some(hand_tx) });
        self.conns.lock().unwrap().insert(granted.conn_id, *host_id);
        // the last look at the clock, right before anything is announced: taking the table lock may have run past the step
        if TInstant::now() >= by {
            inner.entry.closed(&granted.conn_id); inner.slots.remove(&granted.conn_id); self.conns.lock().unwrap().remove(&granted.conn_id);
            return Err(());
        }
        let _ = inner.ctl_tx.send(granted.c4.clone());
        drop(g);
        Ok((GrantedConn { conn_id: granted.conn_id }, host, close_rx, hand_rx))
    }

    fn drop_slot(&self, host: &Arc<Mutex<HostInner>>, g: &GrantedConn) {
        let mut h = host.lock().unwrap();
        h.entry.closed(&g.conn_id);
        h.slots.remove(&g.conn_id);
        self.conns.lock().unwrap().remove(&g.conn_id);
    }

    // ---- host data door ------------------------------------------------------------------------------
    async fn host_door(self: Arc<Self>, ws: Ws, conn_id: ConnId, host: Arc<Mutex<HostInner>>, mut guard: PreGuard) {
        let mut conn = Conn::new(ws, self.cfg.idle);
        // the claim and its verification must be done within `claim_wait` of the upgrade; taken before any lookup or lock
        let claim_by = TInstant::now() + self.cfg.claim_wait;
        // the slot's close signal (revocation, token end, host gone) ends this wait too
        let close_rx = host.lock().unwrap().slots.get(&conn_id).map(|sl| sl.close.subscribe());
        match close_rx {
            Some(rx) => conn.set_close(rx),
            // the slot went away between the lookup and the upgrade: nobody is waiting for this socket any more
            None => {
                // nobody waits for this socket; the host's own signal still ends the refusal floor early if the host goes meanwhile
                self.metrics.claims_failed.fetch_add(1, Ordering::Relaxed);
                conn.set_close(host.lock().unwrap().kill.subscribe());
                conn.floor(TInstant::now() + self.cfg.refusal_delay).await; conn.close().await; return;
            }
        }
        conn.step(Some(claim_by));
        let frame = match conn.next(std::future::pending::<()>()).await { Next::Binary(b) => b, _ => { self.metrics.claims_failed.fetch_add(1, Ordering::Relaxed); conn.close().await; return; } };
        let t_recv = TInstant::now();
        let (pub_h, cap) = { let g = host.lock().unwrap(); (g.control.pub_h(), g.entry.expected_cap(&conn_id)) };
        let ok = match (pub_h, cap) {
            (Some(k), Some(cap)) => match self.verify.clone().try_acquire_owned() {
                Ok(permit) => {
                    let aud = self.cfg.aud;
                    let mut work = tokio::task::spawn_blocking(move || { let r = p::verify_claim(&frame, &k, &aud, &conn_id, &cap).is_ok(); drop(permit); r });
                    matches!(conn.wait_for(&mut work).await, Next::Other(Ok(true)))
                }
                Err(_) => { self.metrics.verify_pool_refused.fetch_add(1, Ordering::Relaxed); false }
            },
            _ => false,
        };
        let handoff = if ok {
            let mut g = host.lock().unwrap();
            let inner = &mut *g;
            // a host that went between the verification and this lock has already closed every slot: nothing is established
            // ... and a claim that waited for this lock past its deadline establishes nothing
            if !*inner.kill.borrow() && TInstant::now() < claim_by && inner.entry.pipe_established(&conn_id, self.mono_ms()) { inner.slots.get_mut(&conn_id).and_then(|s| s.handoff.take()) }
            else { if let Some(sl) = inner.slots.get(&conn_id) { let _ = sl.close.send(true); } None }
        } else { None };
        if handoff.is_some() { guard.release(); }
        match handoff {
            Some(tx) => {
                self.metrics.pipes_established.fetch_add(1, Ordering::Relaxed);
                // the pipe owns the socket from here and sets its own deadlines
                if let Err(ws) = tx.send(conn.into_ws()) { Conn::new(ws, self.cfg.idle).close().await; }
            }
            None => { self.metrics.claims_failed.fetch_add(1, Ordering::Relaxed); conn.floor(t_recv + self.cfg.refusal_delay).await; conn.close().await; }
        }
    }

    // ---- pipe ----------------------------------------------------------------------------------------
    /// Forwards messages between the app and the host until either side ends, the slot is told to close, the pipe's
    /// life is over, or nothing but pings has crossed for `idle`. The pipe has one absolute deadline: the earlier of
    /// "max life" and "last data + idle"; only data moves the idle part (never a ping).
    async fn pipe(&self, a: &mut Conn, h: &mut Conn, first: Option<(Vec<u8>, TInstant)>) {
        let life_end = TInstant::now() + self.cfg.max_pipe_life;
        let idle = self.cfg.idle;
        let slide = |now: TInstant| (now + idle).min(life_end);
        // the first message (kept while the host was not there yet) is data from the moment it arrived
        let started = first.as_ref().map_or_else(TInstant::now, |(_, at)| *at);
        a.step(Some(slide(started))); h.step(Some(slide(started)));
        let (rate, burst) = (self.cfg.pipe_rate_bytes_per_s, self.cfg.pipe_burst_bytes);
        let mut up = TokenBucket::new(rate, burst, self.mono_ms());
        let mut down = TokenBucket::new(rate, burst, self.mono_ms());
        // the stored first message counts against the upstream bucket like every other message, and is data like any other
        if let Some((f, _)) = first {
            if !up.take(self.mono_ms(), f.len() as u64) { self.metrics.pipes_throttled.fetch_add(1, Ordering::Relaxed); return; }
            if !h.send(Message::binary(f)).await { return; }
        }
        loop {
            let (from_app, r) = tokio::select! {
                r = a.next(std::future::pending::<()>()) => (true, r),
                r = h.next(std::future::pending::<()>()) => (false, r),
            };
            let Next::Binary(b) = r else { return };
            let bucket = if from_app { &mut up } else { &mut down };
            if !bucket.take(self.mono_ms(), b.len() as u64) { self.metrics.pipes_throttled.fetch_add(1, Ordering::Relaxed); return; }
            // data counts from the moment it is accepted, not from the end of its forwarding
            let d = Some(slide(TInstant::now())); a.step(d); h.step(d);
            let to = if from_app { &mut *h } else { &mut *a };
            if !to.send(Message::binary(b)).await { return; }
        }
    }
}

/// Releases an admitted app's slot when its task ends by any path (also when the task is dropped at an await).
struct SlotGuard { relay: Arc<Relay>, held: Option<(Arc<Mutex<HostInner>>, ConnId)> }
impl SlotGuard {
    fn release(&mut self) { if let Some((host, id)) = self.held.take() { self.relay.drop_slot(&host, &GrantedConn { conn_id: id }); } }
}
impl Drop for SlotGuard { fn drop(&mut self) { self.release(); } }

/// Counts an open pipe for as long as it exists.
struct PipeGauge(Arc<Relay>);
impl PipeGauge { fn new(r: &Arc<Relay>) -> Self { r.metrics.pipes_open.fetch_add(1, Ordering::Relaxed); PipeGauge(r.clone()) } }
impl Drop for PipeGauge { fn drop(&mut self) { self.0.metrics.pipes_open.fetch_sub(1, Ordering::Relaxed); } }

/// Removes a control connection's registration when its task ends, however it ends (also when the task is dropped mid-await).
struct ControlCleanup { relay: Arc<Relay>, host: Mutex<Option<Arc<Mutex<HostInner>>>> }
impl Drop for ControlCleanup {
    fn drop(&mut self) { if let Some(h) = self.host.lock().unwrap_or_else(|e| e.into_inner()).take() { self.relay.shutdown_host(&h); } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    const WS_UPGRADE: &[u8] = b"GET /r/v1/host HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    /// Story 5250: an HTTP answer is written within `write_wait` as a whole. A client that sends a request and then never reads (its
    /// receive window stays full: a 8-byte pipe here) must be dropped at that deadline, for every kind of answer the door writes: the
    /// plain answer with close, the 404 without close, the delayed mailbox answer, and the 101 of an upgrade.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_reads_the_answer_is_dropped_at_the_write_deadline() {
        let requests: [(&str, &[u8]); 4] = [
            ("health", b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("not found", b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("mailbox", b"POST /r/v1/mb/put HTTP/1.1\r\nHost: x\r\n\r\n"),
            ("upgrade", WS_UPGRADE),
        ];
        for (what, req) in requests {
            let mut cfg = Config::new([0u8; 32]);
            cfg.write_wait = Duration::from_millis(700);
            let wait = cfg.write_wait;
            let relay = Relay::new(cfg, 0);
            let (mut client, server) = duplex(8);
            let r = relay.clone();
            let h = tokio::spawn(async move { r.handle(Box::new(server), "127.0.0.1".parse().unwrap()).await });
            client.write_all(req).await.unwrap(); // and from here on the client never reads
            let t0 = tokio::time::Instant::now();
            tokio::time::timeout(Duration::from_secs(60), h).await.unwrap_or_else(|_| panic!("{what}: the unread answer held the connection")).unwrap();
            let took = t0.elapsed();
            assert!(took >= wait, "{what}: the connection was dropped before the write deadline: {took:?}");
            assert!(took < wait + Duration::from_secs(1), "{what}: dropped late ({took:?}), the write deadline was not what ended it");
        }
    }

    /// The deadline is a bound, not a cut: a client that does read (slowly, a few bytes at a time) gets the whole answer.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_reads_the_answer_gets_all_of_it() {
        let relay = Relay::new(Config::new([0u8; 32]), 0);
        let (mut client, server) = duplex(8);
        let r = relay.clone();
        let h = tokio::spawn(async move { r.handle(Box::new(server), "127.0.0.1".parse().unwrap()).await });
        client.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        h.await.unwrap();
        assert_eq!(got, http::ok_text("ok\n", "text/plain"));
    }

    #[tokio::test]
    async fn a_control_connection_stuck_in_a_ping_flush_is_dropped_within_the_limit() {
        let mut cfg = Config::new([0u8; 32]);
        cfg.idle = Duration::from_millis(500);
        let relay = Relay::new(cfg, 0);
        let (mut client, server) = duplex(512);
        let r = relay.clone();
        let h = tokio::spawn(async move { r.handle(Box::new(server), "127.0.0.1".parse().unwrap()).await });
        client.write_all(b"GET /r/v1/host HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
        let mut head = Vec::new(); let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") { client.read_exact(&mut b).await.unwrap(); head.push(b[0]); }
        let mut ws = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let _c1 = ws.next().await; // after this the client never reads again
        for _ in 0..2_000 { if tokio::time::timeout(Duration::from_millis(100), ws.send(Message::Ping(Vec::new().into()))).await.map_or(true, |r| r.is_err()) { break; } }
        tokio::time::timeout(Duration::from_secs(10), h).await.expect("the stuck control connection was dropped").unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_app_door_never_holds_the_host_table_while_it_waits_for_a_host_lock() {
        // shutdown_host holds a host and then takes the table; the app door must not hold the table and then wait for a host
        let relay = Relay::new(Config::new([0u8; 32]), 0);
        let (session, _c1) = ControlSession::new([0u8; 32], [1u8; 32], 0, 0, Policy { max_token_ttl_s: 3600, max_pipes: 8 });
        let (ctl_tx, _ctl_rx) = mpsc::unbounded_channel();
        let (kill, _kill_rx) = watch::channel(false);
        let host = Arc::new(Mutex::new(HostInner { control: session, entry: HostEntry::new(8), ctl_tx, kill, slots: HashMap::new() }));
        relay.hosts.lock().unwrap().insert([5u8; 32], host.clone());
        let held = host.lock().unwrap();
        let (_client, server) = duplex(4096);
        let ws = WebSocketStream::from_raw_socket(crate::conn::Metered::new(Box::new(server) as Box<dyn Io>), Role::Server, None).await;
        let guard = PreGuard { relay: relay.clone(), t: None };
        let door = tokio::spawn(relay.clone().app_door(ws, [5u8; 32], "127.0.0.1".parse().unwrap(), guard));
        tokio::time::sleep(Duration::from_millis(300)).await; // the door is now waiting for the host lock
        assert!(relay.hosts.try_lock().is_ok(), "the table is free while the door waits for the host");
        drop(held);
        door.abort();
    }

    static SLEEPY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(10_000);
    #[tokio::test]
    async fn every_deadline_clock_of_the_relay_counts_the_time_the_machine_slept() {
        // a machine that sleeps for an hour: relay time (now_ms) and the clock that pipe lives, token ends and rate windows run on (mono_ms) both move
        use std::sync::atomic::Ordering::SeqCst;
        let r = Relay::with_clock(Config::new([0u8; 32]), relay_clock::source::RelayNow::with_source(1_000_000, || Some(SLEEPY.load(SeqCst))));
        let (n0, m0) = (r.now_ms(), r.mono_ms());
        SLEEPY.fetch_add(3_600_000, SeqCst);
        assert!(r.now_ms() >= n0 + 3_600_000, "now_ms ignored the sleep");
        assert!(r.mono_ms() >= m0 + 3_600_000, "mono_ms ignored the sleep: a pipe would outlive its token");
    }

    #[tokio::test]
    async fn a_refused_data_socket_floor_ends_when_the_host_goes() {
        let mut cfg = Config::new([0u8; 32]);
        cfg.claim_wait = Duration::from_secs(600); cfg.refusal_delay = Duration::from_secs(5);
        let relay = Relay::new(cfg, 0);
        let (session, _c1) = ControlSession::new([0u8; 32], [1u8; 32], 0, 0, Policy { max_token_ttl_s: 3600, max_pipes: 8 });
        let (ctl_tx, _ctl_rx) = mpsc::unbounded_channel();
        let (kill, _kill_rx) = watch::channel(false);
        let host = Arc::new(Mutex::new(HostInner { control: session, entry: HostEntry::new(8), ctl_tx, kill, slots: HashMap::new() }));
        let (_client, server) = duplex(4096);
        let ws = WebSocketStream::from_raw_socket(crate::conn::Metered::new(Box::new(server) as Box<dyn Io>), Role::Server, None).await;
        let guard = PreGuard { relay: relay.clone(), t: None };
        let t = std::time::Instant::now();
        let task = tokio::spawn(relay.clone().host_door(ws, [9u8; 16], host.clone(), guard));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = host.lock().unwrap().kill.send(true); // the host goes while the refusal floor (5 s here) is running
        tokio::time::timeout(Duration::from_secs(3), task).await.expect("the floor ended with the host, not after 5 s").unwrap();
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn a_data_socket_whose_slot_is_already_gone_is_refused_at_once() {
        // the lookup found a waiting slot, then the app dropped it before the upgrade finished: nobody waits for this socket
        let mut cfg = Config::new([0u8; 32]);
        cfg.claim_wait = Duration::from_secs(600); cfg.refusal_delay = Duration::from_millis(50);
        let relay = Relay::new(cfg, 0);
        let (session, _c1) = ControlSession::new([0u8; 32], [1u8; 32], 0, 0, Policy { max_token_ttl_s: 3600, max_pipes: 8 });
        let (ctl_tx, _ctl_rx) = mpsc::unbounded_channel();
        let (kill, _kill_rx) = watch::channel(false);
        let host = Arc::new(Mutex::new(HostInner { control: session, entry: HostEntry::new(8), ctl_tx, kill, slots: HashMap::new() }));
        let (client, server) = duplex(4096);
        let ws = WebSocketStream::from_raw_socket(crate::conn::Metered::new(Box::new(server) as Box<dyn Io>), Role::Server, None).await;
        let guard = PreGuard { relay: relay.clone(), t: None };
        let task = tokio::spawn(relay.clone().host_door(ws, [9u8; 16], host, guard));
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("refused at once, not after the claim wait").unwrap();
        assert_eq!(relay.metrics.claims_failed.load(Ordering::Relaxed), 1);
        drop(client);
    }

    #[test]
    fn a_relay_built_outside_a_runtime_starts_its_timers_with_the_first_connection() {
        let relay = Relay::new(Config::new([0u8; 32]), 0);
        assert_eq!(relay.metrics.housekeeping_passes.load(Ordering::Relaxed), 0);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let (client, server) = duplex(1024);
            drop(client);
            relay.clone().handle(Box::new(server), "127.0.0.1".parse().unwrap()).await;
            let t = std::time::Instant::now();
            while relay.metrics.housekeeping_passes.load(Ordering::Relaxed) == 0 {
                assert!(t.elapsed() < Duration::from_secs(5), "timers never started");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    }
}
