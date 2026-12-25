use futures_util::{SinkExt, StreamExt};
use p256::ecdsa::SigningKey;
use relay_proto as p;
use relay_server::{Config, Relay};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

type Cli = WebSocketStream<TcpStream>;
const AUTH: &str = "wss://relay.test";

fn key(tag: &str) -> SigningKey { SigningKey::from_slice(&p::sha256(&[b"e2e key / ", tag.as_bytes()])).unwrap() }

async fn start(tune: impl FnOnce(&mut Config)) -> (Arc<Relay>, SocketAddr) { start_on("127.0.0.1:0", tune).await }

async fn start_on(bind: &str, tune: impl FnOnce(&mut Config)) -> (Arc<Relay>, SocketAddr) {
    let mut cfg = Config::new(p::aud_hash(AUTH));
    cfg.refusal_delay = Duration::from_millis(200); cfg.half_open = Duration::from_millis(600); cfg.a2_wait = Duration::from_millis(800);
    cfg.claim_wait = Duration::from_millis(800); cfg.c2_wait = Duration::from_millis(800); cfg.c8_wait = Duration::from_millis(800);
    tune(&mut cfg);
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind(bind).await.unwrap();
    let addr = l.local_addr().unwrap();
    let r = relay.clone();
    tokio::spawn(async move { loop { let (s, peer) = l.accept().await.unwrap(); let r = r.clone(); tokio::spawn(async move { r.handle(Box::new(s), peer.ip()).await }); } });
    (relay, addr)
}

async fn connect(addr: SocketAddr, path: &str) -> Result<Cli, String> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") { if s.read(&mut b).await.unwrap() == 0 { return Err("eof".into()); } head.push(b[0]); }
    let first = String::from_utf8_lossy(&head).lines().next().unwrap().to_string();
    if !first.contains("101") { return Err(first); }
    Ok(WebSocketStream::from_raw_socket(s, Role::Client, None).await)
}

async fn next_bin(ws: &mut Cli) -> Option<Vec<u8>> {
    loop { match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.ok()?? { Ok(Message::Binary(b)) => return Some(b.to_vec()), Ok(Message::Close(_)) | Err(_) => return None, Ok(_) => continue } }
}
/// true if the peer closed (any way) within `within`
async fn closes_within(ws: &mut Cli, within: Duration) -> Option<Duration> {
    let t = Instant::now();
    loop {
        match tokio::time::timeout(within.saturating_sub(t.elapsed()), ws.next()).await { Err(_) => return None, Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => return Some(t.elapsed()), Ok(Some(Ok(_))) => continue }
    }
}

/// Like `closes_within`, but only a proper close counts: a close frame with code 1000 and an empty reason.
/// EOF, a read error, or any other close is not the uniform refusal.
async fn closes_normal_within(ws: &mut Cli, within: Duration) -> Option<Duration> {
    let t = Instant::now();
    loop {
        match tokio::time::timeout(within.saturating_sub(t.elapsed()), ws.next()).await {
            Ok(Some(Ok(Message::Close(Some(f))))) => return (u16::from(f.code) == 1000 && f.reason.is_empty()).then(|| t.elapsed()),
            Ok(Some(Ok(Message::Close(None)))) | Ok(None) | Ok(Some(Err(_))) | Err(_) => return None,
            Ok(Some(Ok(_))) => continue,
        }
    }
}

struct HostCtl { ws: Cli, sk: SigningKey, relay_ms: u64 }
async fn register(addr: SocketAddr, tag: &str) -> HostCtl {
    let sk = key(tag);
    let mut ws = connect(addr, "/r/v1/host").await.unwrap();
    let c1 = next_bin(&mut ws).await.unwrap();
    assert_eq!(c1.len(), 43);
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap();
    let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let pub_h = p::pub_raw(&sk);
    let aud = p::aud_hash(AUTH);
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud, &nonce, &pub_h, relay_ms));
    ws.send(Message::binary(p::c2(&pub_h, &sig, 0))).await.unwrap();
    let c3 = next_bin(&mut ws).await.unwrap(); assert_eq!(c3[0], 3);
    ws.send(Message::binary(p::c8(0))).await.unwrap();
    assert_eq!(next_bin(&mut ws).await.unwrap(), p::c9());
    HostCtl { ws, sk, relay_ms }
}

struct App { ws: Cli, akh: [u8; 32], sk: SigningKey }
async fn app_connect(addr: SocketAddr, host: &HostCtl, app_tag: &str) -> App {
    let sk_app = key(app_tag);
    let pub_a = p::pub_raw(&sk_app);
    let akh = p::app_key_hash(&pub_a);
    let aud = p::aud_hash(AUTH);
    let host_id = p::host_id(&p::pub_raw(&host.sk));
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await.unwrap();
    let a1 = next_bin(&mut ws).await.unwrap();
    assert_eq!(a1.len(), 42);
    let nonce: [u8; 32] = a1[2..34].try_into().unwrap();
    let now = u64::from_be_bytes(a1[34..42].try_into().unwrap());
    let tok = p::make_token(&host.sk, &akh, now - 1000, now - 1000 + 7_200_000, &aud);
    let tb = tok.encode();
    let sig = p::sign_low_s(&sk_app, &p::app_sign_input(&aud, &nonce, &tb, &host_id));
    ws.send(Message::binary(p::a2(&tb, &pub_a, &sig))).await.unwrap();
    App { ws, akh, sk: sk_app }
}

async fn host_claim(addr: SocketAddr, host: &HostCtl, c4: &[u8]) -> Cli {
    assert_eq!(c4.len(), 81); assert_eq!(c4[0], 4);
    let conn: [u8; 16] = c4[1..17].try_into().unwrap();
    let cap: [u8; 32] = c4[17..49].try_into().unwrap();
    let aud = p::aud_hash(AUTH);
    let sig = p::sign_low_s(&host.sk, &p::claim_sign_input(&aud, &conn, &cap));
    let mut d = connect(addr, &format!("/r/v1/h/{}", hex::encode(conn))).await.unwrap();
    d.send(Message::binary(p::claim_frame(&cap, &sig))).await.unwrap();
    d
}

#[tokio::test]
async fn full_path_first_message_first_then_both_directions() {
    let (_r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    assert_eq!(&c4[49..81], &app.akh);
    // the app's first message may be sent before the host arrives; the relay keeps exactly that one
    let m1 = vec![7u8; 141];
    app.ws.send(Message::binary(m1.clone())).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    assert_eq!(next_bin(&mut data).await.unwrap(), m1, "stored first message arrives first");
    data.send(Message::binary(vec![1u8, 2, 3])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![1, 2, 3]);
    app.ws.send(Message::binary(vec![9u8; 5000])).await.unwrap();
    assert_eq!(next_bin(&mut data).await.unwrap(), vec![9u8; 5000]);
    let _ = (&app.sk, relay_ms_unused(&host));
}
fn relay_ms_unused(h: &HostCtl) -> u64 { h.relay_ms }

#[tokio::test]
async fn every_refusal_looks_the_same_and_waits_for_the_floor() {
    let (_r, addr) = start(|_| {}).await;
    let host = register(addr, "h1").await;
    // (a) no such host
    let nobody = key("ghost");
    let ghost = HostCtl { ws: connect(addr, "/r/v1/host").await.unwrap(), sk: nobody, relay_ms: 0 };
    let mut a = app_connect(addr, &ghost, "a1").await;
    let t_a = closes_normal_within(&mut a.ws, Duration::from_secs(3)).await.expect("closes");
    // (b) real host but a token signed by someone else
    let impostor = HostCtl { ws: connect(addr, "/r/v1/host").await.unwrap(), sk: key("h1-impostor"), relay_ms: 0 };
    let host_id = p::host_id(&p::pub_raw(&host.sk));
    let sk_app = key("a2"); let pub_a = p::pub_raw(&sk_app); let aud = p::aud_hash(AUTH);
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await.unwrap();
    let a1 = next_bin(&mut ws).await.unwrap();
    let nonce: [u8; 32] = a1[2..34].try_into().unwrap(); let now = u64::from_be_bytes(a1[34..42].try_into().unwrap());
    let tok = p::make_token(&impostor.sk, &p::app_key_hash(&pub_a), now - 1000, now + 7_000_000, &aud).encode();
    let sig = p::sign_low_s(&sk_app, &p::app_sign_input(&aud, &nonce, &tok, &host_id));
    ws.send(Message::binary(p::a2(&tok, &pub_a, &sig))).await.unwrap();
    let t_b = closes_normal_within(&mut ws, Duration::from_secs(3)).await.expect("closes");
    // (c) garbage
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await.unwrap();
    let _ = next_bin(&mut ws).await.unwrap();
    ws.send(Message::binary(vec![0u8; 308])).await.unwrap();
    let t_c = closes_normal_within(&mut ws, Duration::from_secs(3)).await.expect("closes");
    for t in [t_a, t_b, t_c] { assert!(t >= Duration::from_millis(180), "closed before the floor: {t:?}"); assert!(t < Duration::from_millis(600), "closed far after the floor: {t:?}"); }
}

#[tokio::test]
async fn host_door_is_404_for_unknown_and_used_conn_ids() {
    let (_r, addr) = start(|_| {}).await;
    assert!(connect(addr, &format!("/r/v1/h/{}", hex::encode([5u8; 16]))).await.err().unwrap().contains("404"));
    assert!(connect(addr, "/r/v1/h/zz").await.err().unwrap().contains("404"));
    let mut host = register(addr, "h1").await;
    let _app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let _d = host_claim(addr, &host, &c4).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let conn = hex::encode(&c4[1..17]);
    assert!(connect(addr, &format!("/r/v1/h/{conn}")).await.err().unwrap().contains("404"), "second host socket for a used conn_id");
}

#[tokio::test]
async fn app_door_always_upgrades_even_for_unknown_host() {
    let (_r, addr) = start(|_| {}).await;
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode([3u8; 32]))).await.unwrap();
    assert_eq!(next_bin(&mut ws).await.unwrap().len(), 42);
    assert!(connect(addr, "/r/v1/a/abcd").await.err().unwrap().contains("404"));
}

#[tokio::test]
async fn unclaimed_incoming_is_cleaned_up_after_half_open() {
    let (r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let _c4 = next_bin(&mut host.ws).await.unwrap();
    let t = closes_within(&mut app.ws, Duration::from_secs(3)).await.expect("closed");
    assert!(t >= Duration::from_millis(500) && t < Duration::from_millis(1500), "{t:?}");
    assert_eq!(r.metrics.pipes_established.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn wrong_length_first_message_closes_the_waiting_app() {
    let (_r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let _c4 = next_bin(&mut host.ws).await.unwrap();
    app.ws.send(Message::binary(vec![0u8; 100])).await.unwrap();
    assert!(closes_within(&mut app.ws, Duration::from_millis(500)).await.is_some());
}

#[tokio::test]
async fn the_old_125_byte_first_message_is_refused_and_141_is_the_general_connection_length() {
    // 125 was M1 while x_id was 16 bytes; M1 is 141 bytes now (x_id 32 bytes)
    for (len, stays_open) in [(125usize, false), (140, false), (142, false), (141, true)] {
        let (_r, addr) = start(|_| {}).await;
        let mut host = register(addr, "h1").await;
        let mut app = app_connect(addr, &host, "a1").await;
        let _c4 = next_bin(&mut host.ws).await.unwrap();
        app.ws.send(Message::binary(vec![7u8; len])).await.unwrap();
        let closed = closes_within(&mut app.ws, Duration::from_millis(500)).await.is_some();
        assert_eq!(closed, !stays_open, "first message of {len} bytes");
    }
}

#[tokio::test]
async fn bad_claim_signature_does_not_open_the_pipe() {
    // a pool of one: a permit leaked by the failed claim would make the valid claim below fail on any machine
    let (_r, addr) = start(|c| c.verify_pool = 1).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let conn: [u8; 16] = c4[1..17].try_into().unwrap(); let cap: [u8; 32] = c4[17..49].try_into().unwrap();
    let aud = p::aud_hash(AUTH);
    let wrong = p::sign_low_s(&key("not-the-host"), &p::claim_sign_input(&aud, &conn, &cap));
    let mut d = connect(addr, &format!("/r/v1/h/{}", hex::encode(conn))).await.unwrap();
    d.send(Message::binary(p::claim_frame(&cap, &wrong))).await.unwrap();
    assert!(closes_within(&mut d, Duration::from_secs(2)).await.is_some());
    // the right claim still works afterwards: a failed try did not burn the cap
    let mut d2 = host_claim(addr, &host, &c4).await;
    d2.send(Message::binary(vec![4u8])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![4]);
}

#[tokio::test]
async fn live_revocation_closes_open_pipe_and_blocks_new_connects() {
    let (_r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    data.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![1]);
    host.ws.send(Message::binary(p::c6(&app.akh, host.relay_ms + 3_600_000))).await.unwrap();
    assert!(closes_within(&mut app.ws, Duration::from_secs(2)).await.is_some(), "app side closed");
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some(), "host side closed");
    let mut again = app_connect(addr, &host, "a1").await;
    assert!(closes_within(&mut again.ws, Duration::from_secs(2)).await.is_some());
    assert!(tokio::time::timeout(Duration::from_millis(300), host.ws.next()).await.is_err(), "no INCOMING for a revoked key");
}

#[tokio::test]
async fn a_new_control_connection_replaces_the_old_one_and_closes_its_pipes() {
    let (r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    data.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![1]);
    let _second = register(addr, "h1").await;
    assert!(closes_within(&mut app.ws, Duration::from_secs(2)).await.is_some());
    assert!(closes_within(&mut host.ws, Duration::from_secs(2)).await.is_some());
    assert_eq!(r.host_count(), 1);
}

#[tokio::test]
async fn health_answers_and_ready_metrics_and_unknown_paths_are_404_on_the_public_listener() {
    let (_r, addr) = start(|_| {}).await;
    for (path, want) in [("/health", "200"), ("/ready", "404"), ("/metrics", "404"), ("/nope", "404"), ("/r/v1/host", "404")] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.starts_with(&format!("HTTP/1.1 {want}")), "{path}: {text}");
    }
}

#[tokio::test]
async fn host_reject_c5_closes_the_waiting_app_and_frees_the_slot() {
    let (_r, addr) = start(|c| c.half_open = Duration::from_secs(30)).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let conn: [u8; 16] = c4[1..17].try_into().unwrap();
    host.ws.send(Message::binary(p::c5(&conn))).await.unwrap();
    assert!(closes_within(&mut app.ws, Duration::from_secs(2)).await.is_some(), "well before the 30 s half-open timer");
    // the conn_id is dead for the host door too
    assert!(connect(addr, &format!("/r/v1/h/{}", hex::encode(conn))).await.err().unwrap().contains("404"));
}

#[tokio::test]
async fn oversized_or_slow_request_heads_get_no_upgrade() {
    let (_r, addr) = start(|c| c.head_wait = Duration::from_millis(300)).await;
    // 9 KiB of header
    let mut s = TcpStream::connect(addr).await.unwrap();
    let junk = "a".repeat(9 * 1024);
    let _ = s.write_all(format!("GET /r/v1/host HTTP/1.1\r\nX: {junk}\r\n\r\n").as_bytes()).await;
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 404"));
    // drip-fed head: the 5 s (here 300 ms) read limit applies to the whole head
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /r/v1/host HT").await.unwrap();
    let t = Instant::now();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(t.elapsed() < Duration::from_millis(1200), "{:?}", t.elapsed());
}

#[tokio::test]
async fn pipe_closes_after_idle_and_after_max_life() {
    let (_r, addr) = start(|c| c.idle = Duration::from_millis(400)).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    data.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![1]);
    let t = closes_within(&mut app.ws, Duration::from_secs(3)).await.expect("idle close");
    assert!(t >= Duration::from_millis(300) && t < Duration::from_millis(1200), "{t:?}");
    let (_r2, addr2) = start(|c| c.max_pipe_life = Duration::from_millis(500)).await;
    let mut host = register(addr2, "h1").await;
    let mut app = app_connect(addr2, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr2, &host, &c4).await;
    for _ in 0..8 { let _ = data.send(Message::binary(vec![1u8])).await; tokio::time::sleep(Duration::from_millis(100)).await; }
    assert!(closes_within(&mut app.ws, Duration::from_secs(2)).await.is_some(), "kept alive by traffic yet closed at max life");
}

#[tokio::test]
async fn pre_auth_budget_refuses_newcomers_with_404_and_never_evicts() {
    let (r, addr) = start(|c| { c.preauth.per_ip = 2; c.a2_wait = Duration::from_millis(1500); }).await;
    let host_id = hex::encode([3u8; 32]);
    let mut a = connect(addr, &format!("/r/v1/a/{host_id}")).await.unwrap();
    let mut b = connect(addr, &format!("/r/v1/a/{host_id}")).await.unwrap();
    assert!(connect(addr, &format!("/r/v1/a/{host_id}")).await.err().unwrap().contains("404"), "third socket from the same address");
    assert!(connect(addr, "/r/v1/host").await.err().unwrap().contains("404"), "the per-address cap spans all door kinds");
    assert_eq!(next_bin(&mut a).await.unwrap().len(), 42, "sockets already in are not evicted");
    assert_eq!(next_bin(&mut b).await.unwrap().len(), 42);
    assert_eq!(r.metrics.preauth_refused.load(std::sync::atomic::Ordering::Relaxed), 2);
    // when they time out the places come back
    assert!(closes_within(&mut a, Duration::from_secs(3)).await.is_some());
    assert!(closes_within(&mut b, Duration::from_secs(3)).await.is_some());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(connect(addr, &format!("/r/v1/a/{host_id}")).await.is_ok());
}

#[tokio::test]
async fn an_admitted_app_stops_counting_as_pre_auth() {
    let (_r, addr) = start(|c| { c.preauth.per_ip = 3; c.half_open = Duration::from_secs(10); }).await;
    let mut host = register(addr, "h1").await; // its control socket left pre-auth at registration
    let mut keep = Vec::new();
    for i in 0..2 { let a = app_connect(addr, &host, &format!("a{i}")).await; let c4 = next_bin(&mut host.ws).await.unwrap(); keep.push((a, c4)); }
    let _data = host_claim(addr, &host, &keep[0].1).await; // a pipe stands too
    tokio::time::sleep(Duration::from_millis(100)).await;
    // two waiting INCOMING sockets, one pipe and the control socket hold no pre-auth places: three newcomers fit, a fourth does not
    let pending: Vec<Cli> = {
        let mut v = Vec::new();
        for _ in 0..3 { v.push(connect(addr, &format!("/r/v1/a/{}", hex::encode([3u8; 32]))).await.expect("pre-auth place free")); }
        v
    };
    assert!(connect(addr, &format!("/r/v1/a/{}", hex::encode([3u8; 32]))).await.err().unwrap().contains("404"));
    drop(pending);
}

#[tokio::test]
async fn upgrades_per_minute_per_address_are_limited_with_404() {
    let (r, addr) = start(|c| c.upgrades_per_min = 3).await;
    let host_id = hex::encode([3u8; 32]);
    for _ in 0..3 { let _ = connect(addr, &format!("/r/v1/a/{host_id}")).await.unwrap(); }
    assert!(connect(addr, &format!("/r/v1/a/{host_id}")).await.err().unwrap().contains("404"));
    assert_eq!(r.metrics.upgrades_refused.load(std::sync::atomic::Ordering::Relaxed), 1);
    // plain HTTP paths are not upgrades and are not counted
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn a_pipe_that_exceeds_its_byte_bucket_is_closed() {
    let (r, addr) = start(|c| { c.pipe_rate_bytes_per_s = 1_000; c.pipe_burst_bytes = 10_000; }).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    data.send(Message::binary(vec![0u8; 9_000])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap().len(), 9_000, "within the burst");
    data.send(Message::binary(vec![0u8; 9_000])).await.unwrap();
    assert!(closes_within(&mut app.ws, Duration::from_secs(2)).await.is_some(), "second 9 kB cannot be covered");
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some());
    assert_eq!(r.metrics.pipes_throttled.load(std::sync::atomic::Ordering::Relaxed), 1);
    // the other direction has its own bucket
    let mut host2 = register(addr, "h2").await;
    let mut app2 = app_connect(addr, &host2, "a2").await;
    let c4 = next_bin(&mut host2.ws).await.unwrap();
    let mut data2 = host_claim(addr, &host2, &c4).await;
    data2.send(Message::binary(vec![0u8; 9_000])).await.unwrap();
    let _ = next_bin(&mut app2.ws).await.unwrap();
    app2.ws.send(Message::binary(vec![0u8; 9_000])).await.unwrap();
    assert_eq!(next_bin(&mut data2).await.unwrap().len(), 9_000, "downstream traffic did not use up the upstream bucket");
}

#[tokio::test]
async fn the_stored_first_message_counts_against_the_byte_bucket() {
    let (r, addr) = start(|c| { c.pipe_rate_bytes_per_s = 1; c.pipe_burst_bytes = 200; }).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    app.ws.send(Message::binary(vec![7u8; 141])).await.unwrap(); // first message, stored until the host arrives
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut data = host_claim(addr, &host, &c4).await;
    assert_eq!(next_bin(&mut data).await.unwrap().len(), 141);
    app.ws.send(Message::binary(vec![0u8; 100])).await.unwrap(); // 141 + 100 > 200: the bucket is empty
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some());
    assert_eq!(r.metrics.pipes_throttled.load(std::sync::atomic::Ordering::Relaxed), 1);
    // and a first message larger than the whole burst never gets through
    let (r2, addr2) = start(|c| { c.pipe_rate_bytes_per_s = 1; c.pipe_burst_bytes = 100; }).await;
    let mut host = register(addr2, "h1").await;
    let mut app = app_connect(addr2, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    app.ws.send(Message::binary(vec![7u8; 141])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut data = host_claim(addr2, &host, &c4).await;
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some());
    assert_eq!(r2.metrics.pipes_throttled.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_pipe_closes_when_its_token_ends() {
    let (_r, addr) = start(|c| c.tick = Duration::from_millis(100)).await;
    let mut host = register(addr, "h1").await;
    let sk_app = key("a1"); let pub_a = p::pub_raw(&sk_app); let akh = p::app_key_hash(&pub_a);
    let aud = p::aud_hash(AUTH); let host_id = p::host_id(&p::pub_raw(&host.sk));
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await.unwrap();
    let a1 = next_bin(&mut ws).await.unwrap();
    let nonce: [u8; 32] = a1[2..34].try_into().unwrap(); let now = u64::from_be_bytes(a1[34..42].try_into().unwrap());
    // valid for the one-hour minimum span, but it ends 700 ms from now
    let tok = p::make_token(&host.sk, &akh, now - 3_600_000, now + 700, &aud).encode();
    let sig = p::sign_low_s(&sk_app, &p::app_sign_input(&aud, &nonce, &tok, &host_id));
    ws.send(Message::binary(p::a2(&tok, &pub_a, &sig))).await.unwrap();
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    data.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut ws).await.unwrap(), vec![1]);
    let t = closes_within(&mut ws, Duration::from_secs(3)).await.expect("closed at token end");
    assert!(t < Duration::from_millis(1500), "{t:?}");
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some());
}

#[tokio::test]
async fn a_claim_that_arrives_after_the_token_ended_does_not_make_a_pipe() {
    // housekeeping effectively off (tick 10 s) and half-open long: only the claim-time check can refuse this
    let (r, addr) = start(|c| { c.tick = Duration::from_secs(10); c.half_open = Duration::from_secs(10); }).await;
    let mut host = register(addr, "h1").await;
    let sk_app = key("a1"); let pub_a = p::pub_raw(&sk_app); let akh = p::app_key_hash(&pub_a);
    let aud = p::aud_hash(AUTH); let host_id = p::host_id(&p::pub_raw(&host.sk));
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await.unwrap();
    let a1 = next_bin(&mut ws).await.unwrap();
    let nonce: [u8; 32] = a1[2..34].try_into().unwrap(); let now = u64::from_be_bytes(a1[34..42].try_into().unwrap());
    let tok = p::make_token(&host.sk, &akh, now - 3_600_000, now + 300, &aud).encode();
    let sig = p::sign_low_s(&sk_app, &p::app_sign_input(&aud, &nonce, &tok, &host_id));
    ws.send(Message::binary(p::a2(&tok, &pub_a, &sig))).await.unwrap();
    let c4 = next_bin(&mut host.ws).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await; // the token has ended, nobody has cleaned up yet
    let mut data = host_claim(addr, &host, &c4).await;
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some(), "host side refused");
    assert!(closes_within(&mut ws, Duration::from_secs(2)).await.is_some(), "app side closed with it");
    assert_eq!(r.metrics.pipes_established.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn revocation_is_not_held_up_by_a_peer_that_stopped_reading() {
    let (_r, addr) = start(|c| { c.idle = Duration::from_secs(60); c.pipe_burst_bytes = 1 << 30; c.pipe_rate_bytes_per_s = 1 << 30; }).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    app.ws.send(Message::binary(vec![7u8; 141])).await.unwrap(); // a valid first message, so what follows is plain pipe traffic
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut data = host_claim(addr, &host, &c4).await;
    assert_eq!(next_bin(&mut data).await.unwrap().len(), 141); // the stored first message arrived: the pipe is running; from here the host reads nothing
    // push until the app's own sends stall: the relay is then blocked inside a send towards the silent host
    let chunk = vec![0u8; 60_000];
    let mut stalled = false;
    for _ in 0..4_000 {
        match tokio::time::timeout(Duration::from_millis(300), app.ws.send(Message::binary(chunk.clone()))).await { Ok(Ok(())) => {}, Ok(Err(e)) => panic!("the relay closed the path before it could stall: {e}"), Err(_) => { stalled = true; break; } }
    }
    assert!(stalled, "could not fill the path to the silent peer");
    tokio::time::sleep(Duration::from_millis(300)).await; // the relay is now parked inside a send towards the silent host
    host.ws.send(Message::binary(p::c6(&app.akh, host.relay_ms + 3_600_000))).await.unwrap();
    let t = std::time::Instant::now();
    // the app side must see the close long before the 60 s send timeout (drain what is in flight first)
    let mut closed = false;
    while t.elapsed() < Duration::from_secs(5) {
        match tokio::time::timeout(Duration::from_millis(500), app.ws.next()).await { Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => { closed = true; break; } _ => {} }
    }
    assert!(closed, "the pipe was held open by a blocked send");
}

#[tokio::test]
async fn when_no_verification_slot_is_free_the_request_is_refused_not_queued() {
    let (r, addr) = start(|c| c.verify_pool = 1).await;
    let mut host = register(addr, "h1").await;
    let _all_permits = r.verify.clone().try_acquire_owned().expect("the only permit is free after registering"); // the pool is now full
    let mut app = app_connect(addr, &host, "a1").await;
    let t = closes_normal_within(&mut app.ws, Duration::from_secs(3)).await.expect("closes with code 1000 and no reason");
    assert!(t >= Duration::from_millis(180) && t < Duration::from_millis(600), "same floor as every other refusal: {t:?}");
    assert!(tokio::time::timeout(Duration::from_millis(300), host.ws.next()).await.is_err(), "no INCOMING was created");
    assert_eq!(r.metrics.verify_pool_refused.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(r.metrics.a2_admitted.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn permits_come_back_after_each_verification() {
    let (r, addr) = start(|c| c.verify_pool = 1).await;
    let mut host = register(addr, "h1").await;
    for i in 0..4 {
        let mut app = app_connect(addr, &host, &format!("a{i}")).await;
        let c4 = next_bin(&mut host.ws).await.unwrap_or_else(|| panic!("INCOMING {i}"));
        let mut d = host_claim(addr, &host, &c4).await;
        d.send(Message::binary(vec![i as u8])).await.unwrap();
        assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![i as u8]);
    }
    assert_eq!(r.metrics.verify_pool_refused.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_host_claim_is_refused_when_no_verification_slot_is_free() {
    let (r, addr) = start(|c| c.verify_pool = 1).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await; // takes the permit for its A2 and gives it back
    let c4 = next_bin(&mut host.ws).await.expect("INCOMING");
    let held = r.verify.clone().try_acquire_owned().expect("the permit is free again"); // now the pool is full
    let mut data = host_claim(addr, &host, &c4).await;
    let t = closes_normal_within(&mut data, Duration::from_secs(3)).await.expect("the claim is refused with the uniform close");
    assert!(t >= Duration::from_millis(180), "refused at the floor, not faster: {t:?}");
    assert_eq!(r.metrics.verify_pool_refused.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(r.metrics.pipes_established.load(std::sync::atomic::Ordering::Relaxed), 0, "no pipe from a refused claim");
    drop(held);
    // and the app side never got a pipe either
    app.ws.send(Message::binary(vec![7u8; 141])).await.ok();
    assert!(closes_within(&mut app.ws, Duration::from_secs(3)).await.is_some());
}

// ---- the same two tests on every door: reads that never wait, and writes that cannot finish ----------------------------

#[derive(Clone, Copy, Debug)]
enum Door { Control, App, HostData }

/// Upgrades `path` over an in-memory pipe of `cap` bytes; returns the client end and the server task.
async fn upgraded_over_pipe(r: &Arc<Relay>, path: &str, cap: usize) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut client, server) = tokio::io::duplex(cap);
    let rr = r.clone();
    let task = tokio::spawn(async move { rr.handle(Box::new(server), "127.0.0.1".parse().unwrap()).await });
    client.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new(); let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") { assert_eq!(client.read(&mut b).await.unwrap(), 1); head.push(b[0]); }
    assert!(String::from_utf8_lossy(&head).contains("101"), "{}", String::from_utf8_lossy(&head));
    (client, task)
}
fn masked_pings(n: usize) -> Vec<u8> { let mut v = Vec::with_capacity(n * 10); for _ in 0..n { v.extend_from_slice(&[0x89, 0x84, 0, 0, 0, 0, 1, 2, 3, 4]); } v }

/// A relay whose step waits (C2, A2, claim) are 300 ms, with a host registered and an app admitted (so the data door has a slot);
/// returns the path of `door` and what must stay alive while the test runs.
async fn relay_for_door(door: Door) -> (Arc<Relay>, String, Vec<Box<dyn std::any::Any>>) {
    let (r, addr) = start(|c| { c.c2_wait = Duration::from_millis(300); c.a2_wait = Duration::from_millis(300); c.claim_wait = Duration::from_millis(300); c.half_open = Duration::from_secs(30); c.idle = Duration::from_secs(60); }).await;
    match door {
        Door::Control => (r, "/r/v1/host".into(), vec![]),
        Door::App => { let host = register(addr, "h1").await; let hid = p::host_id(&p::pub_raw(&host.sk)); (r, format!("/r/v1/a/{}", hex::encode(hid)), vec![Box::new(host)]) }
        Door::HostData => {
            let mut host = register(addr, "h1").await;
            let app = app_connect(addr, &host, "a1").await;
            let c4 = next_bin(&mut host.ws).await.unwrap();
            (r, format!("/r/v1/h/{}", hex::encode(&c4[1..17])), vec![Box::new(host), Box::new(app)])
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_every_door_a_flood_of_ready_pings_cannot_outrun_the_step_deadline() {
    for door in [Door::Control, Door::App, Door::HostData] {
        let (r, path, _alive) = relay_for_door(door).await;
        let (mut client, task) = upgraded_over_pipe(&r, &path, 256 << 20).await;
        let t0 = Instant::now();
        client.write_all(&masked_pings(3_000_000)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), task).await.unwrap_or_else(|_| panic!("{door:?}: the connection did not end")).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(200) && t0.elapsed() < Duration::from_millis(1500), "{door:?}: ended at the deadline (0.3 s), not early and not after chewing the flood: {:?}", t0.elapsed());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_every_door_a_ping_answer_that_cannot_be_written_ends_with_the_step() {
    for door in [Door::Control, Door::App, Door::HostData] {
        let (r, path, _alive) = relay_for_door(door).await;
        let (mut client, task) = upgraded_over_pipe(&r, &path, 4096).await;
        let t0 = Instant::now();
        let w = tokio::spawn(async move { let _ = client.write_all(&masked_pings(200_000)).await; client });
        tokio::time::timeout(Duration::from_secs(10), task).await.unwrap_or_else(|_| panic!("{door:?}: the connection did not end")).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(200) && t0.elapsed() < Duration::from_millis(3500), "{door:?}: {:?}", t0.elapsed());
        w.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_every_door_an_endless_run_of_empty_fragments_cannot_outrun_the_step_deadline() {
    for door in [Door::Control, Door::App, Door::HostData] {
        let (r, path, _alive) = relay_for_door(door).await;
        let (mut client, task) = upgraded_over_pipe(&r, &path, 64 << 10).await;
        let t0 = Instant::now();
        // one non-final binary frame, then continuation frames that add nothing and never end the message, kept coming
        let w = tokio::spawn(async move {
            let (first, more) = ([0x02u8, 0x80, 0, 0, 0, 0], [0x00u8, 0x80, 0, 0, 0, 0]);
            let mut chunk = first.to_vec(); for _ in 0..10_000 { chunk.extend_from_slice(&more); }
            let mut more_chunk = Vec::new(); for _ in 0..10_000 { more_chunk.extend_from_slice(&more); }
            if client.write_all(&chunk).await.is_err() { return; }
            loop { if client.write_all(&more_chunk).await.is_err() { return; } }
        });
        tokio::time::timeout(Duration::from_secs(10), task).await.unwrap_or_else(|_| panic!("{door:?}: the connection did not end")).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(200) && t0.elapsed() < Duration::from_millis(800), "{door:?}: ended at the deadline (0.3 s), not after chewing fragments: {:?}", t0.elapsed());
        w.abort();
    }
}

// ---- handshake steps and registration cleanup (control door) ----------------------------------------------------------

#[tokio::test]
async fn pings_do_not_extend_the_c8_wait_either() {
    let (_r, addr) = start(|c| { c.c2_wait = Duration::from_secs(20); c.c8_wait = Duration::from_millis(500); }).await;
    let sk = key("h1");
    let mut ws = connect(addr, "/r/v1/host").await.unwrap();
    let c1 = next_bin(&mut ws).await.unwrap();
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap(); let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let pub_h = p::pub_raw(&sk); let aud = p::aud_hash(AUTH);
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud, &nonce, &pub_h, relay_ms));
    ws.send(Message::binary(p::c2(&pub_h, &sig, 0))).await.unwrap();
    assert_eq!(next_bin(&mut ws).await.unwrap()[0], 3);
    let t0 = Instant::now();
    let mut closed = false;
    while t0.elapsed() < Duration::from_secs(6) {
        if ws.send(Message::Ping(vec![0u8; 8].into())).await.is_err() { closed = true; break; }
        if let Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) = tokio::time::timeout(Duration::from_millis(50), ws.next()).await { closed = true; break; }
    }
    assert!(closed && t0.elapsed() >= Duration::from_millis(350) && t0.elapsed() < Duration::from_millis(1500), "C8 never came; closed at the C8 deadline (0.5 s), neither early nor late: {:?}", t0.elapsed());
}

#[tokio::test]
async fn an_open_control_connection_is_not_closed_by_a_handshake_deadline() {
    let (_r, addr) = start(|_| {}).await; // handshake waits are 0.8 s in these tests
    let mut host = register(addr, "h1").await;
    tokio::time::sleep(Duration::from_millis(1400)).await;
    host.ws.send(Message::Ping(vec![1u8].into())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), host.ws.next()).await;
    assert!(matches!(got, Ok(Some(Ok(Message::Pong(_))))), "still open and answering: {:?}", got.map(|g| g.map(|r| r.map(|m| m.is_close()))));
}

#[tokio::test]
async fn a_dropped_control_task_takes_its_registration_with_it() {
    // the accept loop here keeps the join handles so the test can abort a connection task, as a runtime shutdown or a caller would
    let mut cfg = Config::new(p::aud_hash(AUTH));
    cfg.c2_wait = Duration::from_secs(20); cfg.c8_wait = Duration::from_secs(20);
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let handles = Arc::new(std::sync::Mutex::new(Vec::new()));
    { let (r, h) = (relay.clone(), handles.clone());
      tokio::spawn(async move { loop { let (sk, peer) = l.accept().await.unwrap(); let r = r.clone(); h.lock().unwrap().push(tokio::spawn(async move { r.handle(Box::new(sk), peer.ip()).await })); } }); }
    let _host = register(addr, "h1").await;
    assert_eq!(relay.host_count(), 1);
    for h in handles.lock().unwrap().iter() { h.abort(); }
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while relay.host_count() != 0 { assert!(tokio::time::Instant::now() < end, "the registration outlived its task"); tokio::time::sleep(Duration::from_millis(20)).await; }
}

#[tokio::test]
async fn pings_do_not_extend_the_c2_deadline() {
    let (_r, addr) = start(|c| { c.c2_wait = Duration::from_millis(1500); }).await;
    let mut ws = connect(addr, "/r/v1/host").await.unwrap();
    let _c1 = next_bin(&mut ws).await.unwrap();
    let t0 = Instant::now();
    let mut closed = false;
    while t0.elapsed() < Duration::from_secs(6) {
        if ws.send(Message::Ping(vec![].into())).await.is_err() { closed = true; break; }
        match tokio::time::timeout(Duration::from_millis(400), ws.next()).await {
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => { closed = true; break; }
            _ => {}
        }
    }
    assert!(closed, "still open after 6 s of pings");
    assert!(t0.elapsed() >= Duration::from_millis(1200) && t0.elapsed() < Duration::from_millis(2600), "closed at the absolute deadline (1.5 s), neither early nor late: {:?}", t0.elapsed());
}

#[tokio::test]
async fn an_app_waiting_for_the_host_gets_its_pings_answered() {
    // before the pipe stands, the app socket's pings are answered through the same module as everywhere else
    let (_r, addr) = start(|c| { c.half_open = Duration::from_secs(30); }).await;
    let host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    app.ws.send(Message::Ping(vec![7u8].into())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), async { loop { match app.ws.next().await { Some(Ok(Message::Pong(p))) => return Some(p), Some(Ok(_)) => continue, _ => return None } } }).await;
    assert_eq!(got.ok().flatten().map(|p| p.to_vec()), Some(vec![7u8]), "the pong came back");
}

#[tokio::test]
async fn data_keeps_a_pipe_alive_past_idle_and_silence_ends_it() {
    // idle 600 ms: a message every 250 ms for 2.5 s keeps it open (data moves the pipe's deadline), then 600 ms of nothing ends it
    let (_r, addr) = start(|c| c.idle = Duration::from_millis(600)).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    for i in 0..10u8 {
        data.send(Message::binary(vec![i])).await.unwrap();
        assert_eq!(next_bin(&mut app.ws).await.expect("still open while data flows"), vec![i]);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let t = closes_within(&mut app.ws, Duration::from_secs(3)).await.expect("idle close after the last message");
    assert!(t < Duration::from_millis(1200), "{t:?}");
}

#[tokio::test]
async fn the_half_open_wait_has_its_own_deadline_not_the_a2_one() {
    // a2_wait is 300 ms, half_open 3 s: an admitted app waiting for the host is still there after 1 s, and answers a ping
    let (_r, addr) = start(|c| { c.a2_wait = Duration::from_millis(300); c.half_open = Duration::from_secs(3); }).await;
    let host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    app.ws.send(Message::Ping(vec![9u8].into())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), async { loop { match app.ws.next().await { Some(Ok(Message::Pong(p))) => return Some(p), Some(Ok(_)) => continue, _ => return None } } }).await;
    assert!(matches!(got, Ok(Some(_))), "still waiting for the host after the A2 time: {:?}", got.is_ok());
    // and the half-open end itself still comes: 3 s after admission (a short one here)
    let (_r2, addr2) = start(|c| { c.a2_wait = Duration::from_secs(10); c.half_open = Duration::from_millis(500); }).await;
    let host2 = register(addr2, "h2").await;
    let mut app2 = app_connect(addr2, &host2, "a2").await;
    let t = closes_within(&mut app2.ws, Duration::from_secs(4)).await.expect("closed at the half-open end");
    assert!(t < Duration::from_millis(1500), "{t:?}");
}

#[tokio::test]
async fn a_host_data_socket_waiting_for_its_claim_ends_when_the_host_goes() {
    let (_r, addr) = start(|c| { c.claim_wait = Duration::from_secs(30); c.half_open = Duration::from_secs(30); }).await;
    let mut host = register(addr, "h1").await;
    let _app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let conn: [u8; 16] = c4[1..17].try_into().unwrap();
    let mut data = connect(addr, &format!("/r/v1/h/{}", hex::encode(conn))).await.unwrap(); // no claim sent
    let _ = host.ws.close(None).await; drop(host);
    assert!(closes_within(&mut data, Duration::from_secs(5)).await.is_some(), "the data socket did not follow the host out");
}

#[tokio::test]
async fn a_refused_claim_s_timing_floor_ends_when_the_host_goes() {
    let (_r, addr) = start(|c| { c.refusal_delay = Duration::from_secs(20); c.claim_wait = Duration::from_secs(30); c.half_open = Duration::from_secs(60); }).await;
    let mut host = register(addr, "h1").await;
    let _app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let conn: [u8; 16] = c4[1..17].try_into().unwrap();
    let mut data = connect(addr, &format!("/r/v1/h/{}", hex::encode(conn))).await.unwrap();
    data.send(Message::binary(vec![0u8; 97])).await.unwrap(); // not a valid claim: refused, but only after the floor
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = host.ws.close(None).await; drop(host);
    assert!(closes_within(&mut data, Duration::from_secs(5)).await.is_some(), "the floor outlived the host");
}

async fn abortable_relay(tune: impl FnOnce(&mut Config)) -> (Arc<Relay>, SocketAddr, Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>) {
    let mut cfg = Config::new(p::aud_hash(AUTH));
    cfg.half_open = Duration::from_secs(60); cfg.c2_wait = Duration::from_secs(20); cfg.c8_wait = Duration::from_secs(20);
    tune(&mut cfg);
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let handles = Arc::new(std::sync::Mutex::new(Vec::new()));
    { let (r, h) = (relay.clone(), handles.clone());
      tokio::spawn(async move { loop { let (sk, peer) = l.accept().await.unwrap(); let r = r.clone(); h.lock().unwrap().push(tokio::spawn(async move { r.handle(Box::new(sk), peer.ip()).await })); } }); }
    (relay, addr, handles)
}
async fn until_true(what: &str, mut f: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while !f() { assert!(tokio::time::Instant::now() < end, "{what}"); tokio::time::sleep(Duration::from_millis(20)).await; }
}

#[tokio::test]
async fn a_dropped_app_task_gives_its_slot_back_and_a_dropped_pipe_task_its_gauge() {
    let (relay, addr, handles) = abortable_relay(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let _app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    until_true("a slot while the app waits", || relay.slot_count() == 1).await;
    // 1) dropped while waiting for the host's data socket
    let before = handles.lock().unwrap().len();
    for h in handles.lock().unwrap().iter().skip(1).take(before) { h.abort(); } // every task except the control door (the first)
    until_true("the slot outlived its app task", || relay.slot_count() == 0).await;
    // 2) dropped while a pipe stands
    let mut app2 = app_connect(addr, &host, "a2").await;
    let c4b = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4b).await;
    data.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut app2.ws).await.unwrap(), vec![1]);
    assert_eq!(relay.metrics.pipes_open.load(std::sync::atomic::Ordering::Relaxed), 1);
    for h in handles.lock().unwrap().iter().skip(1) { h.abort(); }
    until_true("the pipe gauge outlived its task", || relay.metrics.pipes_open.load(std::sync::atomic::Ordering::Relaxed) == 0).await;
    until_true("the slot outlived its pipe task", || relay.slot_count() == 0).await;
    let _ = c4;
}

#[tokio::test]
async fn the_first_message_counts_as_data_from_when_it_arrived_not_from_the_claim() {
    // idle 800 ms: the app's first message comes at t0, the host claims at t0 + 500 ms, the pipe must end near t0 + 800 ms
    let (_r, addr) = start(|c| { c.idle = Duration::from_millis(800); c.half_open = Duration::from_secs(30); }).await;
    let mut host = register(addr, "h1").await;
    let mut app = app_connect(addr, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    app.ws.send(Message::binary(vec![7u8; 141])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut data = host_claim(addr, &host, &c4).await;
    assert_eq!(next_bin(&mut data).await.unwrap().len(), 141, "the stored first message is delivered");
    let claimed = Instant::now();
    assert!(closes_within(&mut app.ws, Duration::from_secs(4)).await.is_some());
    assert!(claimed.elapsed() < Duration::from_millis(650), "idle ran from the first message, not from the claim: {:?}", claimed.elapsed());
}

#[tokio::test]
async fn an_app_waiting_to_send_its_a2_ends_when_the_host_goes() {
    let (_r, addr) = start(|c| { c.a2_wait = Duration::from_secs(30); }).await;
    let mut host = register(addr, "h1").await;
    let hid = p::host_id(&p::pub_raw(&host.sk));
    let mut app = connect(addr, &format!("/r/v1/a/{}", hex::encode(hid))).await.unwrap();
    assert_eq!(next_bin(&mut app).await.unwrap().len(), 42); // A1; no A2 follows
    let _ = host.ws.close(None).await; drop(host);
    assert!(closes_within(&mut app, Duration::from_secs(5)).await.is_some(), "the app waited out the A2 time although the host was gone");
}

#[tokio::test]
async fn an_open_control_connection_that_goes_silent_ends_and_one_that_keeps_pinging_does_not() {
    let (r, addr) = start(|c| { c.control_liveness = Duration::from_millis(900); }).await;
    let mut a = register(addr, "h1").await;
    let mut b = register(addr, "h2").await;
    // b pings every 300 ms for 2.4 s; a says nothing
    let t0 = Instant::now();
    let mut a_closed_at = None;
    while t0.elapsed() < Duration::from_millis(2400) {
        b.ws.send(Message::Ping(vec![1u8].into())).await.unwrap();
        tokio::select! {
            m = b.ws.next() => { assert!(matches!(m, Some(Ok(Message::Pong(_)))), "the pinging host stays open: {:?}", m.map(|m| m.map(|x| x.is_close()))); }
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
        if a_closed_at.is_none() { if let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(1), a.ws.next()).await { if matches!(m, Ok(Message::Close(_)) | Err(_)) { a_closed_at = Some(t0.elapsed()); } } }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let at = a_closed_at.expect("the silent control connection was never ended");
    assert!(at >= Duration::from_millis(700) && at < Duration::from_millis(2000), "ended after about the liveness time: {at:?}");
    assert_eq!(r.host_count(), 1, "only the silent host's registration went");
}

/// Sends C1's pow challenge answer by hand so a test can choose the pow nonce and the signature.
async fn c2_attempt(addr: SocketAddr, tag: &str, pow_ok: bool, sig_ok: bool) -> (Cli, Vec<u8>) {
    let sk = key(tag);
    let mut ws = connect(addr, "/r/v1/host").await.unwrap();
    let c1 = next_bin(&mut ws).await.unwrap();
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap();
    let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let bits = c1[42];
    let pub_h = p::pub_raw(&sk);
    let aud = p::aud_hash(AUTH);
    let mut sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud, &nonce, &pub_h, relay_ms));
    if !sig_ok { sig[5] ^= 0x40; }
    let mut pow = p::solve_reg_pow(&nonce, &pub_h, bits);
    if !pow_ok { while p::leading_zero_bits(&p::reg_pow_hash(&nonce, &pub_h, pow)) >= bits as u32 { pow += 1; } }
    ws.send(Message::binary(p::c2(&pub_h, &sig, pow))).await.unwrap();
    (ws, c1)
}

#[tokio::test]
async fn a_c2_that_fails_its_pow_never_reaches_the_signature_pool() {
    // a pool of zero would refuse silently; a wrong pow must still get its C7 reason 2, which proves the pow is checked first
    let (r, addr) = start(|c| { c.pow_bits = 12; c.verify_pool = 0; }).await;
    let (mut ws, _) = c2_attempt(addr, "h1", false, true).await;
    let c7 = next_bin(&mut ws).await.expect("C7");
    assert_eq!((c7[0], c7[1]), (7, 2), "pow mismatch is told to the sender");
    assert_eq!(r.metrics.c2_signature_checks.load(std::sync::atomic::Ordering::Relaxed), 0, "no signature work for a failed pow");
    assert_eq!(r.metrics.verify_pool_refused.load(std::sync::atomic::Ordering::Relaxed), 0, "and it never asked for a pool slot");
}

#[tokio::test]
async fn a_c2_is_refused_silently_when_the_pool_is_full_and_nothing_registers() {
    let (r, addr) = start(|c| { c.pow_bits = 4; c.verify_pool = 0; }).await;
    let (mut ws, _) = c2_attempt(addr, "h1", true, true).await;
    let t = closes_normal_within(&mut ws, Duration::from_secs(3)).await.expect("closes with 1000 and no reason, no C7");
    assert!(t < Duration::from_millis(500), "closed at once like a bad signature, not left to the 800 ms C2 timer: {t:?}");
    assert_eq!(r.metrics.verify_pool_refused.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(r.metrics.c2_signature_checks.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(r.host_count(), 0, "nothing was registered");
}

#[tokio::test]
async fn c2_signatures_are_checked_on_the_pool_and_give_the_permit_back() {
    let (r, addr) = start(|c| { c.pow_bits = 4; c.verify_pool = 1; }).await;
    let mut kept = Vec::new(); // the control sockets stay open, so the hosts stay registered
    for tag in ["h1", "h2", "h3"] {
        let (mut ws, _) = c2_attempt(addr, tag, true, true).await;
        let c3 = next_bin(&mut ws).await.expect("C3"); assert_eq!(c3[0], 3, "{tag} registered");
        kept.push(ws);
    }
    assert_eq!(r.metrics.c2_signature_checks.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert_eq!(r.host_count(), 3);
    // a wrong signature is silent and also returns the permit
    let (mut ws, _) = c2_attempt(addr, "h4", true, false).await;
    assert!(closes_normal_within(&mut ws, Duration::from_secs(3)).await.is_some());
    let (mut ws, _) = c2_attempt(addr, "h5", true, true).await;
    assert_eq!(next_bin(&mut ws).await.expect("C3")[0], 3, "the permit came back after the bad signature");
}

async fn wait_permits_back(r: &Arc<Relay>, n: usize) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while r.verify.available_permits() != n { assert!(tokio::time::Instant::now() < end, "the verification permits did not come back"); tokio::time::sleep(Duration::from_millis(20)).await; }
}

#[tokio::test]
async fn host_capacity_is_checked_again_under_the_table_lock_after_the_signature() {
    // two C2s both pass the cheap checks while the table is empty, both signatures are out at once; only one may register
    let gate = Arc::new(std::sync::Mutex::new(()));
    let g2 = gate.clone();
    let (r, addr) = start(move |c| { c.pow_bits = 4; c.verify_pool = 4; c.max_hosts = 1; c.c2_wait = Duration::from_secs(20); c.c2_verify_gate = Some(g2); }).await;
    let held = gate.lock().unwrap();
    let (mut a, _) = c2_attempt(addr, "h1", true, true).await;
    let (mut b, _) = c2_attempt(addr, "h2", true, true).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while r.verify.available_permits() != 2 { assert!(tokio::time::Instant::now() < end, "both signature checks should be out"); tokio::time::sleep(Duration::from_millis(10)).await; }
    drop(held);
    let ma = next_bin(&mut a).await.expect("first answer"); let mb = next_bin(&mut b).await.expect("second answer");
    let kinds = { let mut k = [ma[0], mb[0]]; k.sort(); k };
    assert_eq!(kinds, [3, 7], "one C3 and one C7: {:?} {:?}", ma, mb);
    assert_eq!(r.host_count(), 1, "capacity held although both started with an empty table");
}

#[tokio::test]
async fn a_c2_whose_signature_is_still_out_at_the_deadline_is_closed_and_its_result_dropped() {
    let gate = Arc::new(std::sync::Mutex::new(()));
    let g2 = gate.clone();
    let (r, addr) = start(move |c| { c.pow_bits = 4; c.verify_pool = 1; c.c2_wait = Duration::from_millis(300); c.c2_verify_gate = Some(g2); }).await;
    let held = gate.lock().unwrap();
    let (mut ws, _) = c2_attempt(addr, "h1", true, true).await;
    assert!(closes_normal_within(&mut ws, Duration::from_secs(5)).await.is_some(), "closed at the C2 deadline although the signature is still out");
    assert_eq!(r.verify.available_permits(), 0, "the running check still owns its permit");
    drop(held);
    wait_permits_back(&r, 1).await;
    assert_eq!(r.host_count(), 0, "the late result registered nothing");
}

#[tokio::test]
async fn a_frame_sent_while_the_signature_is_out_is_not_lost_and_ends_the_socket_once_the_check_is_done() {
    // the connection is waited on without being read while the check is out: the junk frame stays in the socket and is judged once C3 has gone out
    let gate = Arc::new(std::sync::Mutex::new(()));
    let g2 = gate.clone();
    let (r, addr) = start(move |c| { c.pow_bits = 4; c.verify_pool = 1; c.c2_wait = Duration::from_secs(60); c.c2_verify_gate = Some(g2); }).await;
    let held = gate.lock().unwrap();
    let (mut ws, _) = c2_attempt(addr, "h1", true, true).await;
    ws.send(Message::binary(vec![1u8, 2, 3])).await.unwrap();
    // the check is really out (the blocking job has started and is parked on the gate) before anything is judged: without this a slow
    // server task could still be waiting for C2, and the window below would pass for the wrong reason
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while r.metrics.c2_signature_checks.load(std::sync::atomic::Ordering::Relaxed) != 1 { assert!(tokio::time::Instant::now() < end, "the signature check never started"); tokio::time::sleep(Duration::from_millis(10)).await; }
    assert_eq!(r.host_count(), 0, "nothing registers while the check is out");
    // the frame was NOT read and answered with a close while the check is out (the old behaviour closed at once): nothing arrives in this window.
    // A slow machine can only make this pass more easily, never fail it - the window is a bound on a negative, not a budget for a result.
    assert!(tokio::time::timeout(Duration::from_millis(500), ws.next()).await.is_err(), "no close and no frame while the check is out");
    drop(held);
    assert!(closes_normal_within(&mut ws, Duration::from_secs(5)).await.is_some(), "the junk frame ends the socket once the check is done");
    wait_permits_back(&r, 1).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while r.host_count() != 0 { assert!(tokio::time::Instant::now() < end, "the registration must go with the socket"); tokio::time::sleep(Duration::from_millis(20)).await; }
}


// ---------------------------------------------------------------------------------------------------------------------
// Story 5243 AC1: what a device that was cut on the phone (its app key hash is in the host's revocation list) can still do at
// the relay, in three situations: the host's control connection is open / closed / the relay was restarted. One test per
// situation; each prints one line per thing it measured (`CUT <situation> | <thing> | <result>`) and pins the result.

/// the app side of a connect attempt: `true` = the relay kept it (admitted), `false` = refused (no upgrade, or closed within the floor)
async fn attempt(addr: SocketAddr, host_sk: &SigningKey, app_tag: &str) -> (bool, Option<Cli>) {
    let sk_app = key(app_tag);
    let pub_a = p::pub_raw(&sk_app);
    let akh = p::app_key_hash(&pub_a);
    let aud = p::aud_hash(AUTH);
    let host_id = p::host_id(&p::pub_raw(host_sk));
    let Ok(mut ws) = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await else { return (false, None) };
    let Some(a1) = next_bin(&mut ws).await else { return (false, None) };
    let nonce: [u8; 32] = a1[2..34].try_into().unwrap();
    let now = u64::from_be_bytes(a1[34..42].try_into().unwrap());
    let tb = p::make_token(host_sk, &akh, now - 1000, now - 1000 + 7_200_000, &aud).encode();
    let sig = p::sign_low_s(&sk_app, &p::app_sign_input(&aud, &nonce, &tb, &host_id));
    if ws.send(Message::binary(p::a2(&tb, &pub_a, &sig))).await.is_err() { return (false, None); }
    // a refusal is a uniform close at the 200 ms floor; a kept connection stays open until the half-open timer (600 ms in these tests)
    if closes_within(&mut ws, Duration::from_millis(450)).await.is_some() { (false, None) } else { (true, Some(ws)) }
}

/// register a host whose revocation list (`cut`) is sent whole right after READY-less registration, the way the real host does on every
/// registration (desktop-host control-session.ts: C8 SYNC with the count, then one C6 per row). `hold_last` withholds the last C6.
async fn register_with_list(addr: SocketAddr, tag: &str, cut: &[[u8; 32]], hold_last: bool) -> (HostCtl, Vec<Vec<u8>>) {
    let sk = key(tag);
    let mut ws = connect(addr, "/r/v1/host").await.unwrap();
    let c1 = next_bin(&mut ws).await.unwrap();
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap();
    let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let pub_h = p::pub_raw(&sk);
    let aud = p::aud_hash(AUTH);
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud, &nonce, &pub_h, relay_ms));
    ws.send(Message::binary(p::c2(&pub_h, &sig, 0))).await.unwrap();
    let c3 = next_bin(&mut ws).await.unwrap(); assert_eq!(c3[0], 3);
    ws.send(Message::binary(p::c8(cut.len() as u16))).await.unwrap();
    let mut held = Vec::new();
    for (i, k) in cut.iter().enumerate() {
        let frame = p::c6(k, relay_ms + 3_600_000);
        if hold_last && i + 1 == cut.len() { held.push(frame); } else { ws.send(Message::binary(frame)).await.unwrap(); }
    }
    if !hold_last { assert_eq!(next_bin(&mut ws).await.unwrap(), p::c9()); }
    (HostCtl { ws, sk, relay_ms }, held)
}

async fn http_post(addr: SocketAddr, path: &str, body: &[u8]) -> u16 {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut all = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}
/// mailbox put with a ticket of this host; `true` = 204
async fn mb_put(relay: &Arc<Relay>, addr: SocketAddr, host_sk: &SigningKey, n: u8) -> bool {
    let (a, blob) = ([n; 16], b"sealed".to_vec());
    let t = p::make_mb_ticket(host_sk, &[n; 16], &a, &blob, relay.now_ms() + 60_000, &p::aud_hash(AUTH));
    http_post(addr, "/r/v1/mb/put", &p::mb_put_body(&a, &t, &blob)).await == 204
}
/// mailbox take by n_g + address (no app key anywhere in the request); `true` = the blob came back (200)
async fn mb_take(addr: SocketAddr, n: u8) -> bool { http_post(addr, "/r/v1/mb/take", &p::mb_take_body(&[n; 16], &[n; 16])).await == 200 }

fn row(situation: &str, what: &str, result: &str) { println!("CUT {situation} | {what} | {result}"); }
fn yn(b: bool) -> &'static str { if b { "ALLOWED" } else { "refused" } }

#[tokio::test]
async fn cut_device_1_host_control_connection_open() {
    let (r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    // X (to be cut) and Y (kept) both hold an established pipe; Z is a third entry waiting for the host to claim it
    let mut x = app_connect(addr, &host, "cut-x").await;
    let c4x = next_bin(&mut host.ws).await.unwrap();
    let mut xd = host_claim(addr, &host, &c4x).await;
    xd.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut x.ws).await.unwrap(), vec![1]);
    let mut y = app_connect(addr, &host, "keep-y").await;
    let c4y = next_bin(&mut host.ws).await.unwrap();
    let mut yd = host_claim(addr, &host, &c4y).await;
    let mut xw = app_connect(addr, &host, "cut-x").await; // X's second connection, still waiting for the host
    let _c4xw = next_bin(&mut host.ws).await.unwrap();
    let mb_before = mb_put(&r, addr, &host.sk, 1).await;
    // ---- the phone cuts X: the host sends C6 for X's app key hash
    host.ws.send(Message::binary(p::c6(&x.akh, host.relay_ms + 3_600_000))).await.unwrap();
    let pipe_closed = closes_within(&mut x.ws, Duration::from_secs(2)).await.is_some() && closes_within(&mut xd, Duration::from_secs(2)).await.is_some();
    let waiting_closed = closes_within(&mut xw.ws, Duration::from_secs(2)).await.is_some();
    let (new_admitted, _w) = attempt(addr, &host.sk, "cut-x").await;
    // a refused entry must not have asked the host to claim anything
    let host_got_incoming = tokio::time::timeout(Duration::from_millis(300), host.ws.next()).await.is_ok();
    yd.send(Message::binary(vec![5u8])).await.unwrap();
    let y_pipe_alive = next_bin(&mut y.ws).await == Some(vec![5]);
    let (y_new, _wy) = attempt(addr, &host.sk, "keep-y").await;
    let mb_after_put = mb_put(&r, addr, &host.sk, 2).await;
    let mb_take_ok = mb_take(addr, 1).await;
    row("1 control open", "X's established pipe", if pipe_closed { "closed at once" } else { "STILL OPEN" });
    row("1 control open", "X's connection waiting for the host", if waiting_closed { "closed at once" } else { "STILL OPEN" });
    row("1 control open", "X new connection (token still valid for 2 h)", yn(new_admitted));
    row("1 control open", "host asked to claim an X connection", yn(host_got_incoming));
    row("1 control open", "Y (not cut) pipe / new connection", &format!("{} / {}", if y_pipe_alive { "alive" } else { "DEAD" }, yn(y_new)));
    row("1 control open", "mailbox: put (host ticket) before / after the cut; take by n_g+addr", &format!("{} / {}; {}", yn(mb_before), yn(mb_after_put), yn(mb_take_ok)));
    assert!(pipe_closed && waiting_closed && !new_admitted && !host_got_incoming && y_pipe_alive && y_new);
    assert!(mb_before && mb_after_put && mb_take_ok, "the mailbox does not know app keys at all");
}

#[tokio::test]
async fn cut_device_2_host_control_connection_closed() {
    let (r, addr) = start(|_| {}).await;
    let mut host = register(addr, "h1").await;
    let mut x = app_connect(addr, &host, "cut-x").await;
    let c4x = next_bin(&mut host.ws).await.unwrap();
    let mut xd = host_claim(addr, &host, &c4x).await;
    xd.send(Message::binary(vec![1u8])).await.unwrap();
    assert_eq!(next_bin(&mut x.ws).await.unwrap(), vec![1]);
    host.ws.send(Message::binary(p::c6(&x.akh, host.relay_ms + 3_600_000))).await.unwrap();
    assert!(closes_within(&mut x.ws, Duration::from_secs(2)).await.is_some());
    assert!(mb_put(&r, addr, &host.sk, 1).await);
    let hsk = host.sk.clone();
    let _ = host.ws.close(None).await; drop(host);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (x_new, _a) = attempt(addr, &hsk, "cut-x").await;
    let (y_new, _b) = attempt(addr, &hsk, "keep-y").await;
    let put_now = mb_put(&r, addr, &hsk, 2).await;
    let take_old = mb_take(addr, 1).await;
    row("2 control closed", "X new connection", yn(x_new));
    row("2 control closed", "Y (not cut) new connection", yn(y_new));
    row("2 control closed", "mailbox put with this host's ticket / take of an entry put before", &format!("{} / {}", yn(put_now), yn(take_old)));
    assert!(!x_new && !y_new, "with no open control connection nobody is let in");
    assert!(!put_now, "the ticket's host is not registered any more");
    assert!(take_old, "an entry that is already in the box is taken by n_g + address whatever the host does");
}

#[tokio::test]
async fn cut_device_3_after_a_relay_restart() {
    // the first relay: X is cut, then the relay goes away (a new Relay is the same as a restart: nothing is carried over in memory)
    let cut_x = p::app_key_hash(&p::pub_raw(&key("cut-x")));
    let (_r2, addr2) = start(|_| {}).await;
    let hsk = key("h1");
    // (a) the relay is up, the host has not come back yet
    let (x_a, _a) = attempt(addr2, &hsk, "cut-x").await;
    let (y_a, _b) = attempt(addr2, &hsk, "keep-y").await;
    // (b) the host connects and has sent C8 but the last C6 is still on its way: control is not open yet
    let (host_b, held) = register_with_list(addr2, "h1", &[cut_x], true).await;
    let (x_b, _c) = attempt(addr2, &hsk, "cut-x").await;
    let (y_b, _d) = attempt(addr2, &hsk, "keep-y").await;
    // (c) the last C6 arrives: control opens with X revoked
    let mut host_b = host_b;
    host_b.ws.send(Message::binary(held[0].clone())).await.unwrap();
    assert_eq!(next_bin(&mut host_b.ws).await.unwrap(), p::c9());
    let (x_c, _e) = attempt(addr2, &hsk, "cut-x").await;
    let (y_c, _f) = attempt(addr2, &hsk, "keep-y").await;
    // (d) the host registers again but with an EMPTY list (a host that lost its list): the relay cannot know
    drop(host_b);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (_host_d, _) = register_with_list(addr2, "h1", &[], false).await;
    let (x_d, _g) = attempt(addr2, &hsk, "cut-x").await;
    row("3 after restart", "(a) host not back yet: X / Y", &format!("{} / {}", yn(x_a), yn(y_a)));
    row("3 after restart", "(b) host registered, list half sent: X / Y", &format!("{} / {}", yn(x_b), yn(y_b)));
    row("3 after restart", "(c) host sent the whole list: X / Y", &format!("{} / {}", yn(x_c), yn(y_c)));
    row("3 after restart", "(d) host registered with an empty list: X", yn(x_d));
    assert!(!x_a && !y_a && !x_b && !y_b, "closed until the whole list is in");
    assert!(!x_c && y_c);
    assert!(x_d, "the relay keeps no list of its own: it only knows what the host sent on this registration");
}

/// The relay reached over IPv6 (story 5243 AC4): a host registers, an app connects, the host claims, bytes go both ways, and the
/// per-address limits see the IPv6 peer (one /64 = one limiter key; that grouping is unit-tested in relay-core's rate tests).
#[tokio::test]
async fn the_whole_path_works_over_ipv6() {
    if tokio::net::TcpListener::bind("[::1]:0").await.is_err() { eprintln!("SKIP: no IPv6 loopback on this machine"); return; }
    let (_r, addr) = start_on("[::1]:0", |_| {}).await;
    assert!(addr.is_ipv6());
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    let mut host = register(addr, "h6").await;
    let mut app = app_connect(addr, &host, "a6").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    let mut data = host_claim(addr, &host, &c4).await;
    data.send(Message::binary(vec![6u8])).await.unwrap();
    assert_eq!(next_bin(&mut app.ws).await.unwrap(), vec![6]);
    app.ws.send(Message::binary(vec![7u8])).await.unwrap();
    assert_eq!(next_bin(&mut data).await.unwrap(), vec![7]);
}
