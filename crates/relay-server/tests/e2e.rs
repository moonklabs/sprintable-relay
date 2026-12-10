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

async fn start(tune: impl FnOnce(&mut Config)) -> (Arc<Relay>, SocketAddr) {
    let mut cfg = Config::new(p::aud_hash(AUTH));
    cfg.refusal_delay = Duration::from_millis(200); cfg.half_open = Duration::from_millis(600); cfg.a2_wait = Duration::from_millis(800);
    cfg.claim_wait = Duration::from_millis(800); cfg.c2_wait = Duration::from_millis(800); cfg.c8_wait = Duration::from_millis(800);
    tune(&mut cfg);
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
    let m1 = vec![7u8; 125];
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
async fn health_ready_metrics_and_unknown_paths() {
    let (_r, addr) = start(|_| {}).await;
    for (path, want) in [("/health", "200"), ("/ready", "200"), ("/metrics", "200"), ("/nope", "404"), ("/r/v1/host", "404")] {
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
    app.ws.send(Message::binary(vec![7u8; 125])).await.unwrap(); // first message, stored until the host arrives
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut data = host_claim(addr, &host, &c4).await;
    assert_eq!(next_bin(&mut data).await.unwrap().len(), 125);
    app.ws.send(Message::binary(vec![0u8; 100])).await.unwrap(); // 125 + 100 > 200: the bucket is empty
    assert!(closes_within(&mut data, Duration::from_secs(2)).await.is_some());
    assert_eq!(r.metrics.pipes_throttled.load(std::sync::atomic::Ordering::Relaxed), 1);
    // and a first message larger than the whole burst never gets through
    let (r2, addr2) = start(|c| { c.pipe_rate_bytes_per_s = 1; c.pipe_burst_bytes = 100; }).await;
    let mut host = register(addr2, "h1").await;
    let mut app = app_connect(addr2, &host, "a1").await;
    let c4 = next_bin(&mut host.ws).await.unwrap();
    app.ws.send(Message::binary(vec![7u8; 125])).await.unwrap();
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
    app.ws.send(Message::binary(vec![7u8; 125])).await.unwrap(); // a valid first message, so what follows is plain pipe traffic
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut data = host_claim(addr, &host, &c4).await;
    assert_eq!(next_bin(&mut data).await.unwrap().len(), 125); // the stored first message arrived: the pipe is running; from here the host reads nothing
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
    let (r, addr) = start(|c| c.verify_pool = 0).await;
    let mut host = register(addr, "h1").await;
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
    app.ws.send(Message::binary(vec![7u8; 125])).await.ok();
    assert!(closes_within(&mut app.ws, Duration::from_secs(3)).await.is_some());
}
