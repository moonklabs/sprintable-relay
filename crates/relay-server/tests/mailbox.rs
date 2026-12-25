//! Mailbox over HTTP (spec §1.9 / §8-21): a registered host's ticket puts a blob, the address takes it, and every refusal looks the same.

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

const AUTH: &str = "wss://relay.test";
fn key(tag: &str) -> SigningKey { SigningKey::from_slice(&p::sha256(&[b"mb key / ", tag.as_bytes()])).unwrap() }
fn aud() -> [u8; 32] { p::aud_hash(AUTH) }

async fn start(tune: impl FnOnce(&mut Config)) -> (Arc<Relay>, SocketAddr) {
    let mut cfg = Config::new(aud());
    cfg.refusal_delay = Duration::from_millis(200);
    cfg.mailbox_puts_per_min = 1000; cfg.mailbox_takes_per_min = 1000;
    tune(&mut cfg);
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let r = relay.clone();
    tokio::spawn(async move { loop { let (s, peer) = l.accept().await.unwrap(); let r = r.clone(); tokio::spawn(async move { r.handle(Box::new(s), peer.ip()).await }); } });
    (relay, addr)
}

/// A host registered on the relay (its control connection stays open while the value lives).
struct Host { _ws: WebSocketStream<TcpStream>, sk: SigningKey }
async fn register(addr: SocketAddr, tag: &str) -> Host {
    let sk = key(tag);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /r/v1/host HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
    let mut head = Vec::new(); let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") { assert!(s.read(&mut b).await.unwrap() > 0); head.push(b[0]); }
    let mut ws = WebSocketStream::from_raw_socket(s, Role::Client, None).await;
    let c1 = loop { match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap() { Message::Binary(b) => break b.to_vec(), _ => continue } };
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap();
    let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let pub_h = p::pub_raw(&sk);
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&aud(), &nonce, &pub_h, relay_ms));
    ws.send(Message::binary(p::c2(&pub_h, &sig, 0))).await.unwrap();
    let c3 = loop { match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap() { Message::Binary(b) => break b.to_vec(), _ => continue } };
    assert_eq!(c3[0], 3);
    ws.send(Message::binary(p::c8(0))).await.unwrap();
    let c9 = loop { match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap() { Message::Binary(b) => break b.to_vec(), _ => continue } };
    assert_eq!(c9, p::c9());
    Host { _ws: ws, sk }
}

struct Reply { status: u16, head: String, body: Vec<u8>, took: Duration }
async fn post(addr: SocketAddr, path: &str, body: &[u8]) -> Reply { post_with(addr, path, &format!("Content-Length: {}\r\n", body.len()), body).await }
async fn post_with(addr: SocketAddr, path: &str, headers: &str, body: &[u8]) -> Reply {
    let t = Instant::now();
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("POST {path} HTTP/1.1\r\nHost: x\r\n{headers}\r\n").as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut all = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(8), s.read_to_end(&mut all)).await;
    let split = all.windows(4).position(|w| w == b"\r\n\r\n").map_or(all.len(), |i| i + 4);
    let head = String::from_utf8_lossy(&all[..split]).to_string();
    let status = head.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    Reply { status, head, body: all[split..].to_vec(), took: t.elapsed() }
}

/// a ticket for exactly this address and this blob (the signature covers both)
fn ticket(h: &Host, n_g: [u8; 16], addr: [u8; 16], blob: &[u8], relay: &Arc<Relay>, ahead_ms: u64) -> p::MbTicket { p::make_mb_ticket(&h.sk, &n_g, &addr, blob, relay.now_ms() + ahead_ms, &aud()) }
fn put_for(h: &Host, n_g: [u8; 16], addr: [u8; 16], blob: &[u8], relay: &Arc<Relay>, ahead_ms: u64) -> Vec<u8> { put_body(&ticket(h, n_g, addr, blob, relay, ahead_ms), addr, blob) }
fn put_body(t: &p::MbTicket, addr: [u8; 16], blob: &[u8]) -> Vec<u8> { p::mb_put_body(&addr, t, blob) }
const NO: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn a_registered_hosts_ticket_puts_and_the_address_takes_once() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let (n_g, a) = ([1u8; 16], [2u8; 16]);
    let blob = vec![0xAB; 560];
    let put = post(addr, "/r/v1/mb/put", &put_for(&h, n_g, a, &blob, &relay, 60_000)).await;
    assert_eq!(put.status, 204, "{}", put.head);
    assert_eq!(put.head, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let got = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &a)).await;
    assert_eq!(got.status, 200);
    assert_eq!(got.body, blob);
    let again = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &a)).await;
    assert_eq!((again.status, again.head.as_str(), again.body.len()), (404, NO, 0));
}

#[tokio::test]
async fn no_answer_is_the_same_bytes_for_every_reason_and_leaves_at_the_floor() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let other = Host { _ws: register(addr, "h2").await._ws, sk: key("not registered") }; // an open control connection, but a different key signs
    let (n_g, a) = ([1u8; 16], [2u8; 16]);
    post(addr, "/r/v1/mb/put", &put_for(&h, n_g, a, b"sealed", &relay, 60_000)).await;
    // (1) put refusals: unregistered host key · expired · too far ahead · wrong relay · same n_g again
    let expired = p::make_mb_ticket(&h.sk, &[3; 16], &a, b"x", relay.now_ms().saturating_sub(1), &aud());
    let far = p::make_mb_ticket(&h.sk, &[4; 16], &a, b"x", relay.now_ms() + 600_000, &aud());
    let wrong_relay = p::make_mb_ticket(&h.sk, &[5; 16], &a, b"x", relay.now_ms() + 60_000, &p::aud_hash("wss://other.test"));
    let mut bad_sig = ticket(&h, [6; 16], a, b"x", &relay, 60_000); bad_sig.sig[10] ^= 1;
    let puts = [
        put_for(&other, [7; 16], a, b"x", &relay, 60_000), put_body(&expired, a, b"x"), put_body(&far, a, b"x"),
        put_body(&wrong_relay, a, b"x"), put_body(&bad_sig, a, b"x"), put_for(&h, n_g, [9; 16], b"y", &relay, 60_000),
    ];
    for b in &puts { let r = post(addr, "/r/v1/mb/put", b).await; assert_eq!((r.status, r.head.as_str(), r.body.len()), (404, NO, 0)); assert!(r.took >= Duration::from_millis(190), "{:?}", r.took); }
    // (2) take refusals: unknown n_g · wrong address · (below: spent · expired are in the unit tests) — same bytes, same floor
    for (n, ad) in [([9u8; 16], a), (n_g, [0u8; 16])] {
        let r = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n, &ad)).await;
        assert_eq!((r.status, r.head.as_str(), r.body.len()), (404, NO, 0)); assert!(r.took >= Duration::from_millis(190), "{:?}", r.took);
    }
    // the right address still works after those (a put with another address did not overwrite)
    let ok = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &a)).await;
    assert_eq!((ok.status, ok.body.as_slice()), (200, &b"sealed"[..]));
    assert!(ok.took >= Duration::from_millis(190), "success leaves at the same floor: {:?}", ok.took);
}

#[tokio::test]
async fn five_wrong_addresses_discard_the_offer_and_the_sixth_try_fails_even_with_the_right_one() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let (n_g, a) = ([1u8; 16], [2u8; 16]);
    post(addr, "/r/v1/mb/put", &put_for(&h, n_g, a, b"sealed", &relay, 60_000)).await;
    for i in 0..5u8 { let r = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &[0x40 + i; 16])).await; assert_eq!(r.status, 404); }
    let r = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &a)).await;
    assert_eq!((r.status, r.body.len()), (404, 0));
}

#[tokio::test]
async fn the_signature_is_checked_after_the_cheap_checks_never_before() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let a = [2u8; 16];
    let before = relay.metrics.mb_signature_checks.load(std::sync::atomic::Ordering::Relaxed);
    // wrong shape · expired · unregistered key: none of them reaches the signature check
    let unregistered = p::make_mb_ticket(&key("nobody"), &[1; 16], &a, b"x", relay.now_ms() + 60_000, &aud());
    let expired = p::make_mb_ticket(&h.sk, &[2; 16], &a, b"x", relay.now_ms().saturating_sub(5), &aud());
    let mut short = put_for(&h, [3; 16], a, b"x", &relay, 60_000); short.pop();
    for b in [put_body(&unregistered, a, b"x"), put_body(&expired, a, b"x"), short] { assert_eq!(post(addr, "/r/v1/mb/put", &b).await.status, 404); }
    assert_eq!(relay.metrics.mb_signature_checks.load(std::sync::atomic::Ordering::Relaxed), before);
    // a good one does check it
    assert_eq!(post(addr, "/r/v1/mb/put", &put_for(&h, [4; 16], a, b"x", &relay, 60_000)).await.status, 204);
    assert_eq!(relay.metrics.mb_signature_checks.load(std::sync::atomic::Ordering::Relaxed), before + 1);
}

#[tokio::test]
async fn framing_faults_are_the_same_no_and_do_not_touch_the_table() {
    let (relay, addr) = start(|c| c.mailbox_body_wait = Duration::from_millis(600)).await;
    let h = register(addr, "h1").await;
    let good = put_for(&h, [1; 16], [2; 16], b"x", &relay, 60_000);
    // no Content-Length · chunked · too long for the route · longer than declared · shorter than declared (the peer stops) · declared twice
    // (the cases the relay stops reading at send no body: closing a socket with unread bytes may reset it before the client reads the answer)
    for (headers, body) in [
        (String::new(), Vec::new()),
        ("Transfer-Encoding: chunked\r\n".to_string(), Vec::new()),
        (format!("Content-Length: {}\r\n", good.len() + 1), good.clone()),
        (format!("Content-Length: {}\r\n", good.len() - 1), good.clone()),
        (format!("Content-Length: {}\r\nContent-Length: {}\r\n", good.len(), good.len()), good.clone()),
        ("Content-Length: 5000\r\n".to_string(), Vec::new()),
    ] {
        let r = post_with(addr, "/r/v1/mb/put", &headers, &body).await;
        assert_eq!((r.status, r.head.as_str(), r.body.len()), (404, NO, 0), "{headers:?}");
    }
    // nothing of that was put: a take finds nothing
    assert_eq!(post(addr, "/r/v1/mb/take", &p::mb_take_body(&[1; 16], &[2; 16])).await.status, 404);
    // other methods and paths are what they were
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /r/v1/mb/put HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); s.read_to_end(&mut out).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out), NO);
    assert_eq!(post(addr, "/r/v1/mb/other", b"x").await.status, 404);
}

#[tokio::test]
async fn an_address_over_its_limit_gets_429_before_the_table_is_read_whatever_the_request_would_find() {
    let (relay, addr) = start(|c| { c.mailbox_takes_per_min = 3; }).await;
    let h = register(addr, "h1").await;
    post(addr, "/r/v1/mb/put", &put_for(&h, [1; 16], [2; 16], b"x", &relay, 60_000)).await;
    // three takes (right, wrong, unknown) use the three places; the fourth is 429 whatever it asks for
    for (n, a) in [([1u8; 16], [9u8; 16]), ([8; 16], [9; 16]), ([1; 16], [9; 16])] { assert_eq!(post(addr, "/r/v1/mb/take", &p::mb_take_body(&n, &a)).await.status, 404); }
    for (n, a) in [([1u8; 16], [2u8; 16]), ([7; 16], [7; 16])] {
        let r = post(addr, "/r/v1/mb/take", &p::mb_take_body(&n, &a)).await;
        assert_eq!((r.status, r.body.len()), (429, 0), "{}", r.head);
    }
}

#[tokio::test]
async fn a_full_table_answers_503_to_new_puts_only_and_off_means_no_for_everything() {
    let (relay, addr) = start(|c| { c.mailbox_max_entries = 2; c.mailbox_block_shares = Some((100, 100)); }).await;
    let (h1, h2, h3) = (register(addr, "h1").await, register(addr, "h2").await, register(addr, "h3").await);
    assert_eq!(post(addr, "/r/v1/mb/put", &put_for(&h1, [1; 16], [1; 16], b"a", &relay, 60_000)).await.status, 204);
    assert_eq!(post(addr, "/r/v1/mb/put", &put_for(&h2, [2; 16], [2; 16], b"b", &relay, 60_000)).await.status, 204);
    let full = post(addr, "/r/v1/mb/put", &put_for(&h3, [3; 16], [3; 16], b"c", &relay, 60_000)).await;
    assert_eq!((full.status, full.head.as_str()), (503, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
    assert_eq!(post(addr, "/r/v1/mb/take", &p::mb_take_body(&[1; 16], &[1; 16])).await.body, b"a"); // what was there is untouched
    let (relay0, addr0) = start(|c| c.mailbox_max_entries = 0).await;
    let h = register(addr0, "h1").await;
    let r = post(addr0, "/r/v1/mb/put", &put_for(&h, [1; 16], [1; 16], b"a", &relay0, 60_000)).await;
    assert_eq!((r.status, r.head.as_str()), (404, NO));
    assert_eq!(post(addr0, "/r/v1/mb/take", &p::mb_take_body(&[1; 16], &[1; 16])).await.status, 404);
}

#[tokio::test]
async fn a_host_has_two_live_entries_and_the_third_is_a_plain_no() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    for i in 1..=2u8 { assert_eq!(post(addr, "/r/v1/mb/put", &put_for(&h, [i; 16], [i; 16], b"x", &relay, 60_000)).await.status, 204); }
    let third = post(addr, "/r/v1/mb/put", &put_for(&h, [3; 16], [3; 16], b"x", &relay, 60_000)).await;
    assert_eq!((third.status, third.head.as_str()), (404, NO));
}

#[tokio::test]
async fn nothing_of_the_blob_or_the_address_shows_up_in_the_metrics() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let blob = b"SECRETBLOBMARKER-0123456789".to_vec();
    post(addr, "/r/v1/mb/put", &put_for(&h, [0x11; 16], [0x22; 16], &blob, &relay, 60_000)).await;
    let m = relay.render_metrics();
    assert!(m.contains("relay_mailbox_entries 1"), "{m}");
    assert!(!m.contains("SECRETBLOBMARKER") && !m.contains("1111") && !m.contains("2222"), "{m}");
}

#[tokio::test]
async fn a_request_that_cannot_get_the_lock_by_its_deadline_gets_the_same_no_and_changes_nothing() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let (n_g, a) = ([1u8; 16], [2u8; 16]);
    post(addr, "/r/v1/mb/put", &put_for(&h, n_g, a, b"sealed", &relay, 60_000)).await;
    let late = || relay.metrics.mb_late.load(std::sync::atomic::Ordering::Relaxed);
    let before = late();
    let held = relay.hold_mailbox_for_test();
    // live entry + right address · live entry + wrong address · unknown n_g · (a put too): every one is the same 404 and none touches the table
    let mut out = Vec::new();
    for (n, ad) in [(n_g, a), (n_g, [9u8; 16]), ([7u8; 16], [7u8; 16])] { out.push(post(addr, "/r/v1/mb/take", &p::mb_take_body(&n, &ad)).await); }
    out.push(post(addr, "/r/v1/mb/put", &put_for(&h, [3; 16], [3; 16], b"y", &relay, 60_000)).await);
    for r in &out { assert_eq!((r.status, r.head.as_str(), r.body.len()), (404, NO, 0)); }
    assert_eq!(late(), before + 4);
    drop(held);
    // nothing moved: no wrong try was counted, nothing was taken, the second put did not land
    assert_eq!(post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &a)).await.body, b"sealed");
    assert_eq!(post(addr, "/r/v1/mb/take", &p::mb_take_body(&[3; 16], &[3; 16])).await.status, 404);
}

#[tokio::test]
async fn a_request_with_a_complete_body_is_closed_with_fin_after_the_answer() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let body = p::mb_take_body(&[1; 16], &[2; 16]);
    s.write_all(format!("POST /r/v1/mb/take HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
    s.write_all(&body).await.unwrap();
    let mut all = Vec::new();
    // read_to_end returns Ok only on a clean EOF (FIN); a reset would be an Err
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut all)).await.unwrap().expect("closed with FIN, not RST");
    assert_eq!(String::from_utf8_lossy(&all), NO);
    let _ = (relay, h);
}

/// Measurement for the PR (spec B.7), not a pass/fail rule: the process memory before and after a full table. Run on purpose with
/// `cargo test -p relay-server --test mailbox -- --ignored --nocapture mailbox_memory_when_full`. The relay runs in this process, so the
/// numbers include this test's own client buffers (small: one 1.2 KB body per request, 64 at a time).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn mailbox_memory_when_full() {
    fn rss_kb() -> u64 {
        let out = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    }
    let (relay, addr) = start(|c| {
        c.refusal_delay = Duration::from_millis(5); c.mailbox_puts_per_min = 1_000_000; c.mailbox_inflight = 64;
        c.mailbox_block_shares = Some((100_000, 100_000)); c.mailbox_per_host_live = Some(1_000);
    }).await;
    let hosts: Vec<Host> = { let mut v = Vec::new(); for i in 0..4 { v.push(register(addr, &format!("m{i}")).await); } v };
    let (before, blob) = (rss_kb(), vec![0x5Au8; 1024]);
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let mut tasks = Vec::new();
    for i in 0..2048u32 {
        let sk = hosts[(i % 4) as usize].sk.clone();
        let (sem, blob, relay) = (sem.clone(), blob.clone(), relay.clone());
        tasks.push(tokio::spawn(async move {
            let _p = sem.acquire_owned().await.unwrap();
            // the request body is made only when its turn comes: at most 4 are alive at once (the signature pool is small: more would be answered 429 by design) (no 2048-body pile in this process)
            let mut n_g = [0u8; 16]; n_g[..4].copy_from_slice(&i.to_be_bytes());
            let body = put_body(&p::make_mb_ticket(&sk, &n_g, &[7; 16], &blob, relay.now_ms() + 100_000, &aud()), [7; 16], &blob);
            post(addr, "/r/v1/mb/put", &body).await.status
        }));
    }
    let mut ok = 0; for t in tasks { if t.await.unwrap() == 204 { ok += 1; } }
    let after = rss_kb();
    let entries = relay.render_metrics().lines().find(|l| l.starts_with("relay_mailbox_entries")).unwrap().to_string();
    println!("MEASURED mailbox_full: puts_ok={ok} {entries} rss_before_kb={before} rss_after_kb={after} delta_kb={}", after as i64 - before as i64);
    assert_eq!(ok, 2048);
    // a loose bound (4x the 5 MiB budget; RSS is noisy) so a regression that blows the memory up cannot pass quietly
    assert!(after as i64 - (before as i64) < 20 * 1024, "RSS grew by {} KiB", after as i64 - before as i64);
    drop(hosts);
}

static FAKE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000_000);
fn fake_clock() -> Option<u64> { Some(FAKE_MS.load(std::sync::atomic::Ordering::SeqCst)) }

/// codex PR round, M1: a take that waits for the lock must judge expiry by the time it HAS the lock, not by the time it arrived.
#[tokio::test]
async fn a_take_that_waited_for_the_lock_past_the_entry_end_gets_no_blob() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut cfg = Config::new(aud());
    cfg.refusal_delay = Duration::from_millis(400);
    cfg.mailbox_puts_per_min = 1000; cfg.mailbox_takes_per_min = 1000;
    let relay = Relay::with_clock(cfg, relay_clock::source::RelayNow::with_source(5_000_000, fake_clock));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let r = relay.clone();
    tokio::spawn(async move { loop { let (s, peer) = l.accept().await.unwrap(); let r = r.clone(); tokio::spawn(async move { r.handle(Box::new(s), peer.ip()).await }); } });
    let h = register(addr, "h1").await;
    let (n_g, a) = ([1u8; 16], [2u8; 16]);
    assert_eq!(post(addr, "/r/v1/mb/put", &put_for(&h, n_g, a, b"sealed", &relay, 60_000)).await.status, 204);
    FAKE_MS.fetch_add(119_900, SeqCst); // 100 ms before the entry's end
    let held = relay.hold_mailbox_for_test();
    let body = p::mb_take_body(&n_g, &a);
    let (reply, _) = tokio::join!(
        post(addr, "/r/v1/mb/take", &body),
        async move { tokio::time::sleep(Duration::from_millis(100)).await; FAKE_MS.fetch_add(200, SeqCst); drop(held); }
    );
    assert_eq!((reply.status, reply.head.as_str(), reply.body.len()), (404, NO, 0), "a blob was handed out after its 120 s");
}

/// App contract 15.3-f (PO 12-25): the ticket is signed over the address and the blob hash, so whoever holds a ticket cannot put another
/// address or another blob under it. A refused put leaves the n_g free: the right put with the same ticket still works.
#[tokio::test]
async fn a_ticket_works_only_for_the_address_and_the_blob_it_was_signed_over() {
    let (relay, addr) = start(|_| {}).await;
    let h = register(addr, "h1").await;
    let (n_g, a, blob) = ([1u8; 16], [2u8; 16], b"sealed-by-the-phone".to_vec());
    let t = ticket(&h, n_g, a, &blob, &relay, 60_000);
    let other_addr = post(addr, "/r/v1/mb/put", &p::mb_put_body(&[9; 16], &t, &blob)).await;
    let other_blob = post(addr, "/r/v1/mb/put", &p::mb_put_body(&a, &t, b"a blob somebody else sealed")).await;
    let one_byte = { let mut b2 = blob.clone(); b2[0] ^= 1; post(addr, "/r/v1/mb/put", &p::mb_put_body(&a, &t, &b2)).await };
    for r in [&other_addr, &other_blob, &one_byte] { assert_eq!((r.status, r.head.as_str(), r.body.len()), (404, NO, 0)); }
    assert_eq!(relay.render_metrics().lines().find(|l| l.starts_with("relay_mailbox_entries")).unwrap(), "relay_mailbox_entries 0");
    // the same ticket with its own address and blob still puts, and the address takes that blob once
    assert_eq!(post(addr, "/r/v1/mb/put", &p::mb_put_body(&a, &t, &blob)).await.status, 204);
    assert_eq!(post(addr, "/r/v1/mb/take", &p::mb_take_body(&n_g, &a)).await.body, blob);
}

/// codex delta, M2: a request whose deadline is already past when it gets the lock does nothing, whether or not the lock was busy.
#[tokio::test]
async fn a_request_that_gets_a_free_lock_after_its_deadline_changes_nothing() {
    // refusal_delay 0: the deadline is the moment the request is complete, so it is always past by the time the lock is tried
    let (relay, addr) = start(|c| c.refusal_delay = Duration::from_millis(0)).await;
    let h = register(addr, "h1").await;
    let late = || relay.metrics.mb_late.load(std::sync::atomic::Ordering::Relaxed);
    let before = late();
    let r = post(addr, "/r/v1/mb/put", &put_for(&h, [1; 16], [2; 16], b"sealed", &relay, 60_000)).await;
    assert_eq!((r.status, r.head.as_str(), r.body.len()), (404, NO, 0));
    assert_eq!(late(), before + 1);
    assert_eq!(relay.render_metrics().lines().find(|l| l.starts_with("relay_mailbox_entries")).unwrap(), "relay_mailbox_entries 0");
}
