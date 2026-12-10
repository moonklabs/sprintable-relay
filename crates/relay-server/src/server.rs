use crate::http::{self, Head};
use futures_util::{SinkExt, StreamExt};
use relay_core::control::{Admit, CloseKind, ControlSession, Ctx, Event, Policy};
use relay_core::host::{AdmitReq, HostEntry, Refuse};
use relay_core::preauth::{Kind as PreKind, Limits as PreLimits, Preauth, Ticket};
use relay_core::ptoken::ip_prefix;
use relay_core::rate::{ip_keys, Caps, TokenBucket, WindowLimiter};
use relay_proto as p;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, Message};
use tokio_tungstenite::WebSocketStream;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Ws = WebSocketStream<Box<dyn Io>>;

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
}
impl Config {
    pub fn new(aud: [u8; 32]) -> Config {
        Config { aud, max_token_ttl_s: 2_592_000, max_pipes: 8, pow_bits: 0, max_hosts: 100_000, first_msg_lens: vec![125, 51],
            head_wait: Duration::from_secs(5), c2_wait: Duration::from_secs(5), c8_wait: Duration::from_secs(5), a2_wait: Duration::from_secs(3),
            claim_wait: Duration::from_secs(5), refusal_delay: Duration::from_millis(300), half_open: Duration::from_secs(15),
            idle: Duration::from_secs(60), max_pipe_life: Duration::from_secs(24 * 3600), preauth: PreLimits::default(), upgrades_per_min: 60, upgrade_table_keys: 200_000, tick: Duration::from_secs(1), pipe_rate_bytes_per_s: 2 * 1024 * 1024, pipe_burst_bytes: 8 * 1024 * 1024,
            verify_pool: std::thread::available_parallelism().map_or(2, |n| n.get()) }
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
}

pub struct Relay {
    pub cfg: Config,
    hosts: Mutex<HashMap<HostId, Arc<Mutex<HostInner>>>>,
    conns: Mutex<HashMap<ConnId, HostId>>,
    preauth: Mutex<Preauth>,
    upgrades: Mutex<WindowLimiter<[u8; 9]>>,
    /// verification permits; public only so tests can hold them to saturate the pool deterministically
    #[doc(hidden)]
    pub verify: Arc<Semaphore>,
    start: Instant,
    wall0_ms: u64,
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

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE))
}

/// How long a final close frame may take before the socket is simply dropped (a peer that stopped reading must not
/// hold the task, and with it the slot, forever).
const CLOSE_WAIT: Duration = Duration::from_secs(2);

async fn close_normal(ws: &mut Ws) {
    let _ = tokio::time::timeout(CLOSE_WAIT, ws.send(Message::Close(Some(CloseFrame { code: CloseCode::Normal, reason: "".into() })))).await;
}

fn hex32(s: &str) -> Option<[u8; 32]> { let v = hex::decode(s).ok()?; v.try_into().ok() }
fn hex16(s: &str) -> Option<[u8; 16]> { let v = hex::decode(s).ok()?; v.try_into().ok() }

impl Relay {
    pub fn new(cfg: Config, wall_now_ms: u64) -> Arc<Relay> {
        let r = Arc::new(Relay { verify: Arc::new(Semaphore::new(cfg.verify_pool)), preauth: Mutex::new(Preauth::new(cfg.preauth)), upgrades: Mutex::new(WindowLimiter::new(cfg.upgrades_per_min, 60_000, Caps::with_share(cfg.upgrade_table_keys, 5))), cfg, hosts: Mutex::new(HashMap::new()), conns: Mutex::new(HashMap::new()), start: Instant::now(), wall0_ms: wall_now_ms, metrics: Metrics::default(), housekeeping: std::sync::atomic::AtomicBool::new(false) });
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
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let Some(me) = weak.upgrade() else { return };
                me.metrics.housekeeping_passes.fetch_add(1, Ordering::Relaxed);
                me.upgrades.lock().unwrap().maintain(me.mono_ms(), 20_000);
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
    /// stand-in for `safe_now`: wall time at start plus monotonic elapsed (the durable revocation clock replaces this).
    pub fn now_ms(&self) -> u64 { self.wall0_ms + self.start.elapsed().as_millis() as u64 }
    pub fn mono_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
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
        let head = match http::read_head(&mut io, head_budget).await { Ok(h) => h, Err(_) => { let _ = io.write_all(http::NOT_FOUND).await; return; } };
        self.route(io, head, ip).await;
    }

    async fn route(self: Arc<Self>, mut io: Box<dyn Io>, head: Head, ip: IpAddr) {
        let path = head.path.split('?').next().unwrap_or("").to_string();
        let kind = if path == "/r/v1/host" { 0 }
            else if let Some(h) = path.strip_prefix("/r/v1/a/") { if hex32(h).is_some() { 1 } else { 9 } }
            else if let Some(c) = path.strip_prefix("/r/v1/h/") { if hex16(c).is_some() { 2 } else { 9 } }
            else { 9 };
        if kind == 9 {
            let resp = match path.as_str() {
                "/health" => http::ok_text("ok\n", "text/plain"),
                "/ready" => http::ok_text("ready\n", "text/plain"),
                "/metrics" => http::ok_text(&self.render_metrics(), "text/plain; version=0.0.4"),
                _ => http::NOT_FOUND.to_vec(),
            };
            let _ = io.write_all(&resp).await; let _ = io.shutdown().await; return;
        }
        if !head.upgrade_ws { let _ = io.write_all(http::NOT_FOUND).await; return; }
        // the host data door accepts the upgrade only for a conn_id we issued and that is still waiting (spec §1.4)
        let host_conn = if kind == 2 {
            let cid = hex16(path.strip_prefix("/r/v1/h/").unwrap()).unwrap();
            match self.lookup_waiting(&cid) { Some(h) => Some((cid, h)), None => { let _ = io.write_all(http::NOT_FOUND).await; return; } }
        } else { None };
        // per-IP upgrades per minute (IPv4 exact, IPv6 by /64)
        let (ukey, g1, g2) = ip_keys(ip);
        if !self.upgrades.lock().unwrap().allow(&ukey, g1, g2, self.mono_ms()) { self.metrics.upgrades_refused.fetch_add(1, Ordering::Relaxed); let _ = io.write_all(http::NOT_FOUND).await; return; }
        let pk = match kind { 0 => PreKind::C2, 1 => PreKind::A2, _ => PreKind::HostDoor };
        let ticket = self.preauth.lock().unwrap().enter(pk, ip);
        let Ok(ticket) = ticket else { self.metrics.preauth_refused.fetch_add(1, Ordering::Relaxed); let _ = io.write_all(http::NOT_FOUND).await; return; };
        let guard = PreGuard { relay: self.clone(), t: Some(ticket) };
        let accept = derive_accept_key(head.ws_key.as_ref().unwrap().as_bytes());
        if io.write_all(&http::switching(&accept)).await.is_err() { return; }
        let ws = WebSocketStream::from_raw_socket(io, Role::Server, Some(ws_config())).await;
        match kind {
            0 => self.control_door(ws, ip, guard).await,
            1 => { let hid = hex32(path.strip_prefix("/r/v1/a/").unwrap()).unwrap(); self.app_door(ws, hid, ip, guard).await }
            _ => { let (cid, h) = host_conn.unwrap(); self.host_door(ws, cid, h, guard).await }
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
        format!("relay_hosts {}\nrelay_pipes_open {}\nrelay_pipes_established_total {}\nrelay_a2_admitted_total {}\nrelay_a2_refused_total {}\nrelay_claims_failed_total {}\nrelay_preauth_refused_total {}\nrelay_upgrades_refused_total {}\nrelay_pipes_throttled_total {}\nrelay_verify_pool_refused_total {}\n",
            self.host_count(), g(&m.pipes_open), g(&m.pipes_established), g(&m.a2_admitted), g(&m.a2_refused), g(&m.claims_failed), g(&m.preauth_refused), g(&m.upgrades_refused), g(&m.pipes_throttled), g(&m.verify_pool_refused))
    }

    // ---- host control door ---------------------------------------------------------------------------
    async fn control_door(self: Arc<Self>, mut ws: Ws, _ip: IpAddr, mut guard: PreGuard) {
        let mut nonce = [0u8; 32]; rand(&mut nonce);
        let (session, c1) = ControlSession::new(self.cfg.aud, nonce, self.now_ms(), self.cfg.pow_bits,
            Policy { max_token_ttl_s: self.cfg.max_token_ttl_s, max_pipes: self.cfg.max_pipes });
        if ws.send(Message::binary(c1)).await.is_err() { return; }
        let mut local = Some(session);
        let mut shared: Option<Arc<Mutex<HostInner>>> = None;
        let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (kill_tx, mut kill_rx) = watch::channel(false);
        let mut ctl_tx = Some(ctl_tx); let mut kill_tx = Some(kill_tx);
        loop {
            let wait = if shared.is_none() { self.cfg.c2_wait } else if shared.as_ref().map_or(false, |h| h.lock().unwrap().control.phase() == relay_core::control::Phase::Open) { Duration::from_secs(3600) } else { self.cfg.c8_wait };
            let msg = tokio::select! {
                m = tokio::time::timeout(wait, ws.next()) => match m { Ok(Some(Ok(m))) => m, _ => break },
                f = ctl_rx.recv() => { match f { Some(f) => { if !Self::send_or_closed(&mut ws, Message::binary(f), &mut kill_rx, self.cfg.idle).await { break; } continue; } None => break } }
                _ = kill_rx.changed() => break,
            };
            let bytes = match msg {
                Message::Binary(b) => b,
                Message::Ping(_) => { if !Self::flush_or_closed(&mut ws, &mut kill_rx, self.cfg.idle).await { break; } continue; }
                Message::Pong(_) => continue,
                _ => break,
            };
            let now = self.now_ms();
            let count = self.host_count();
            let max_hosts = self.cfg.max_hosts;
            let step = {
                let mut admit = move |_: &[u8; 32]| if count >= max_hosts { Admit::Full { retry_after_s: 60 } } else { Admit::Ok };
                let mut ctx = Ctx { now_ms: now, required_pow_bits: self.cfg.pow_bits, admit: &mut admit };
                if let Some(s) = local.as_mut() { s.on_binary(&bytes, &mut ctx) }
                else { let h = shared.as_ref().unwrap(); h.lock().unwrap().control.on_binary(&bytes, &mut ctx) }
            };
            for f in step.send { if ws.send(Message::binary(f)).await.is_err() { self.finish_control(&shared); return; } }
            for ev in step.events {
                match ev {
                    Event::Registered { host_id } => {
                        let session = local.take().unwrap();
                        let inner = Arc::new(Mutex::new(HostInner { control: session, entry: HostEntry::new(self.cfg.max_pipes as usize),
                            ctl_tx: ctl_tx.take().unwrap(), kill: kill_tx.take().unwrap(), slots: HashMap::new() }));
                        let old = self.hosts.lock().unwrap().insert(host_id, inner.clone());
                        if let Some(old) = old { self.shutdown_host(&old); }
                        shared = Some(inner);
                        guard.release();
                    }
                    Event::Open { .. } => { self.metrics.control_open.fetch_add(1, Ordering::Relaxed); }
                    Event::Revoke { app_key_hash } => if let Some(h) = &shared { let mut g = h.lock().unwrap(); let ids = g.entry.close_for_app_key(&app_key_hash); Self::signal(&mut g, &ids); }
                    Event::Reject { conn_id } => if let Some(h) = &shared { let mut g = h.lock().unwrap(); g.entry.closed(&conn_id); Self::signal(&mut g, &[conn_id]); }
                    Event::Paired { conn_id } => if let Some(h) = &shared { h.lock().unwrap().entry.paired(&conn_id); }
                }
            }
            match step.close {
                Some(CloseKind::Silent) => break,
                Some(CloseKind::AfterFloor) => { tokio::time::sleep(self.cfg.refusal_delay).await; break; }
                None => {}
            }
        }
        self.finish_control(&shared);
        close_normal(&mut ws).await;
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
    async fn app_door(self: Arc<Self>, mut ws: Ws, host_id: HostId, ip: IpAddr, mut guard: PreGuard) {
        let mut nonce = [0u8; 32]; rand(&mut nonce);
        if ws.send(Message::binary(p::a1(&nonce, self.now_ms()))).await.is_err() { return; }
        let a2 = match tokio::time::timeout(self.cfg.a2_wait, ws.next()).await { Ok(Some(Ok(Message::Binary(b)))) => b, _ => { close_normal(&mut ws).await; return; } };
        let t_recv = tokio::time::Instant::now();
        let granted = match self.verify_a2_pooled(&a2, nonce, host_id).await { Ok((akh, parsed)) => self.admit_a2(akh, parsed, &host_id, ip), Err(()) => Err(()) };
        if granted.is_ok() { guard.release(); }
        let (g, host, close_rx, hand_rx) = match granted {
            Ok(x) => x,
            Err(()) => { self.metrics.a2_refused.fetch_add(1, Ordering::Relaxed); tokio::time::sleep_until(t_recv + self.cfg.refusal_delay).await; close_normal(&mut ws).await; return; }
        };
        self.metrics.a2_admitted.fetch_add(1, Ordering::Relaxed);
        let mut close_rx = close_rx; let mut hand_rx = hand_rx;
        let mut first: Option<Vec<u8>> = None;
        let half_open = tokio::time::sleep(self.cfg.half_open);
        tokio::pin!(half_open);
        let host_ws = loop {
            tokio::select! {
                h = &mut hand_rx => match h { Ok(h) => break Some(h), Err(_) => break None },
                _ = &mut half_open => break None,
                _ = close_rx.changed() => break None,
                m = ws.next() => match m {
                    Some(Ok(Message::Binary(b))) if first.is_none() && self.cfg.first_msg_lens.contains(&b.len()) => first = Some(b.to_vec()),
                    Some(Ok(Message::Ping(_))) => {
                        // bounded by the slot's close signal and the half-open deadline like every other wait here
                        tokio::select! {
                            ok = Self::flush_or_closed(&mut ws, &mut close_rx, self.cfg.half_open) => if !ok { break None },
                            _ = &mut half_open => break None,
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    _ => break None,
                },
            }
        };
        let Some(mut host_ws) = host_ws else { self.drop_slot(&host, &g); close_normal(&mut ws).await; return; };
        self.metrics.pipes_open.fetch_add(1, Ordering::Relaxed);
        self.pipe(&mut ws, &mut host_ws, &mut close_rx, first).await;
        self.metrics.pipes_open.fetch_sub(1, Ordering::Relaxed);
        self.drop_slot(&host, &g);
        close_normal(&mut ws).await; close_normal(&mut host_ws).await;
    }

    #[allow(clippy::type_complexity)]
    /// Signature checks run on the blocking pool behind a bounded number of permits; when none is free the request is
    /// refused (never queued) so a flood cannot build a verification backlog (spec §3).
    async fn verify_a2_pooled(&self, a2b: &[u8], nonce: [u8; 32], host_id: HostId) -> Result<([u8; 32], p::A2), ()> {
        let Ok(permit) = self.verify.clone().try_acquire_owned() else { self.metrics.verify_pool_refused.fetch_add(1, Ordering::Relaxed); return Err(()); };
        let (aud, ttl, now) = (self.cfg.aud, self.cfg.max_token_ttl_s, self.now_ms());
        let a2b = a2b.to_vec();
        tokio::task::spawn_blocking(move || {
            let r = p::verify_a2(&a2b, p::VER, &nonce, &aud, &host_id, now, ttl).map_err(|_| ()).and_then(|akh| p::parse_a2(&a2b).map(|m| (akh, m)).map_err(|_| ()));
            drop(permit); r
        }).await.map_err(|_| ())?
    }

    #[allow(clippy::type_complexity)]
    fn admit_a2(&self, akh: [u8; 32], m: p::A2, host_id: &HostId, ip: IpAddr)
        -> Result<(GrantedConn, Arc<Mutex<HostInner>>, watch::Receiver<bool>, oneshot::Receiver<Ws>), ()> {
        let now = self.now_ms();
        let host = self.hosts.lock().unwrap().get(host_id).cloned().ok_or(())?;
        let mut g = host.lock().unwrap();
        let req = AdmitReq { now_ms: now, mono_ms: self.mono_ms(), token_app_key_hash: m.token.app_key_hash, app_key_hash: akh,
            token_exp_ms: m.token.exp_ms, pairing_ref: m.token.body_hash(), ip: ip_prefix(ip) };
        let inner = &mut *g;
        let granted = inner.entry.admit(&inner.control, &mut rand, &req).map_err(|e: Refuse| { let _ = e; })?;
        let (close_tx, close_rx) = watch::channel(false);
        let (hand_tx, hand_rx) = oneshot::channel();
        inner.slots.insert(granted.conn_id, SlotCtl { close: close_tx, handoff: Some(hand_tx) });
        self.conns.lock().unwrap().insert(granted.conn_id, *host_id);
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
    async fn host_door(self: Arc<Self>, mut ws: Ws, conn_id: ConnId, host: Arc<Mutex<HostInner>>, mut guard: PreGuard) {
        let t0 = tokio::time::Instant::now();
        let frame = match tokio::time::timeout(self.cfg.claim_wait, ws.next()).await { Ok(Some(Ok(Message::Binary(b)))) => b, _ => { self.metrics.claims_failed.fetch_add(1, Ordering::Relaxed); close_normal(&mut ws).await; return; } };
        let t_recv = tokio::time::Instant::now().max(t0);
        let (pub_h, cap) = { let g = host.lock().unwrap(); (g.control.pub_h(), g.entry.expected_cap(&conn_id)) };
        let ok = match (pub_h, cap) {
            (Some(k), Some(cap)) => match self.verify.clone().try_acquire_owned() {
                Ok(permit) => {
                    let (aud, frame) = (self.cfg.aud, frame.to_vec());
                    tokio::task::spawn_blocking(move || { let r = p::verify_claim(&frame, &k, &aud, &conn_id, &cap).is_ok(); drop(permit); r }).await.unwrap_or(false)
                }
                Err(_) => { self.metrics.verify_pool_refused.fetch_add(1, Ordering::Relaxed); false }
            },
            _ => false,
        };
        let handoff = if ok {
            let mut g = host.lock().unwrap();
            let inner = &mut *g;
            if inner.entry.pipe_established(&conn_id, self.mono_ms()) { inner.slots.get_mut(&conn_id).and_then(|s| s.handoff.take()) }
            else { if let Some(sl) = inner.slots.get(&conn_id) { let _ = sl.close.send(true); } None }
        } else { None };
        if handoff.is_some() { guard.release(); }
        match handoff {
            Some(tx) => { self.metrics.pipes_established.fetch_add(1, Ordering::Relaxed); if let Err(mut ws) = tx.send(ws) { close_normal(&mut ws).await; } }
            None => { self.metrics.claims_failed.fetch_add(1, Ordering::Relaxed); tokio::time::sleep_until(t_recv + self.cfg.refusal_delay).await; close_normal(&mut ws).await; }
        }
    }

    // ---- pipe ----------------------------------------------------------------------------------------
    async fn pipe(&self, a: &mut Ws, h: &mut Ws, close_rx: &mut watch::Receiver<bool>, first: Option<Vec<u8>>) {
        let last = Arc::new(AtomicU64::new(self.mono_ms()));
        let life = tokio::time::sleep(self.cfg.max_pipe_life);
        tokio::pin!(life);
        let idle = self.cfg.idle;
        let (rate, burst) = (self.cfg.pipe_rate_bytes_per_s, self.cfg.pipe_burst_bytes);
        let mut up = TokenBucket::new(rate, burst, self.mono_ms());
        let mut down = TokenBucket::new(rate, burst, self.mono_ms());
        // the stored first message counts against the upstream bucket like every other message
        if let Some(f) = first {
            if !up.take(self.mono_ms(), f.len() as u64) { self.metrics.pipes_throttled.fetch_add(1, Ordering::Relaxed); return; }
            if !Self::send_or_closed(h, Message::binary(f), close_rx, self.cfg.idle).await { return; }
        }
        loop {
            let deadline = tokio::time::Instant::now() + idle.saturating_sub(Duration::from_millis(self.mono_ms().saturating_sub(last.load(Ordering::Relaxed))));
            tokio::select! {
                _ = Self::wait_closed(close_rx) => return,
                _ = &mut life => return,
                _ = tokio::time::sleep_until(deadline) => { if self.mono_ms().saturating_sub(last.load(Ordering::Relaxed)) >= idle.as_millis() as u64 { return; } }
                m = a.next() => if !Self::forward(m, a, h, &last, self, &mut up, close_rx).await { return },
                m = h.next() => if !Self::forward(m, h, a, &last, self, &mut down, close_rx).await { return },
            }
        }
    }

    /// Resolves once the slot's close signal has been raised (also if it was raised before the call).
    async fn wait_closed(rx: &mut watch::Receiver<bool>) {
        loop { if *rx.borrow_and_update() { return; } if rx.changed().await.is_err() { return; } }
    }

    /// Sends one message; gives up (false) when the peer does not take it within `limit`, or as soon as the slot is
    /// told to close, so revocation and token end are not held up by a peer that stopped reading.
    async fn send_or_closed(to: &mut Ws, m: Message, rx: &mut watch::Receiver<bool>, limit: Duration) -> bool {
        tokio::select! {
            r = tokio::time::timeout(limit, to.send(m)) => r.map_or(false, |r| r.is_ok()),
            _ = Self::wait_closed(rx) => false,
        }
    }

    /// Flushes the queued pong; like a data send it gives up on the close signal or after `limit`.
    async fn flush_or_closed(ws: &mut Ws, rx: &mut watch::Receiver<bool>, limit: Duration) -> bool {
        tokio::select! {
            r = tokio::time::timeout(limit, ws.flush()) => r.map_or(false, |r| r.is_ok()),
            _ = Self::wait_closed(rx) => false,
        }
    }

    async fn forward(m: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>, from: &mut Ws, to: &mut Ws, last: &AtomicU64, me: &Relay, bucket: &mut TokenBucket, close_rx: &mut watch::Receiver<bool>) -> bool {
        match m {
            Some(Ok(Message::Binary(b))) => { if !bucket.take(me.mono_ms(), b.len() as u64) { me.metrics.pipes_throttled.fetch_add(1, Ordering::Relaxed); return false; } last.store(me.mono_ms(), Ordering::Relaxed); Self::send_or_closed(to, Message::Binary(b), close_rx, me.cfg.idle).await }
            Some(Ok(Message::Ping(_))) => Self::flush_or_closed(from, close_rx, me.cfg.idle).await,
            Some(Ok(Message::Pong(_))) => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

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

    async fn ws_pair(cap: usize) -> (Ws, tokio::io::DuplexStream) {
        let (a, b) = duplex(cap);
        (WebSocketStream::from_raw_socket(Box::new(a) as Box<dyn Io>, Role::Server, None).await, b)
    }

    #[tokio::test]
    async fn a_blocked_flush_ends_on_the_close_signal_and_on_its_deadline() {
        let (mut ws, _peer_never_reads) = ws_pair(64).await;
        ws.feed(Message::binary(vec![0u8; 10_000])).await.ok(); // queued, cannot drain into a 64-byte pipe nobody reads
        let (tx, mut rx) = watch::channel(false);
        let t = std::time::Instant::now();
        let h = tokio::spawn(async move { let ok = Relay::flush_or_closed(&mut ws, &mut rx, Duration::from_secs(60)).await; (ok, ws) });
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(true).unwrap();
        let (ok, mut ws) = tokio::time::timeout(Duration::from_secs(5), h).await.expect("the close signal ended the flush").unwrap();
        assert!(!ok && t.elapsed() < Duration::from_secs(3));
        let (_tx2, mut rx2) = watch::channel(false);
        let t = std::time::Instant::now();
        assert!(!Relay::flush_or_closed(&mut ws, &mut rx2, Duration::from_millis(200)).await);
        assert!(t.elapsed() < Duration::from_secs(3), "the deadline ended it");
    }

    #[tokio::test]
    async fn the_final_close_frame_cannot_hold_a_task_forever() {
        let (mut ws, _peer_never_reads) = ws_pair(64).await;
        ws.feed(Message::binary(vec![0u8; 10_000])).await.ok();
        let t = std::time::Instant::now();
        tokio::time::timeout(CLOSE_WAIT + Duration::from_secs(3), close_normal(&mut ws)).await.expect("close_normal is bounded");
        assert!(t.elapsed() < CLOSE_WAIT + Duration::from_secs(2));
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
