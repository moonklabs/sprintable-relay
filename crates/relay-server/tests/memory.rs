//! Memory of many registered hosts and open pipes (story 5243 AC6). This is its own test binary on purpose: it reads the RSS of the test process, so no other test
//! may run in the same process at the same time (in `e2e.rs` the parallel tests made the number meaningless).
//!
//! - `a_registered_host_costs_little_memory` is a rule: with the library's default 128 KiB websocket buffers a registered host cost 141 KB (measured); now about 20 KB. The
//!   bound (64 KB per host) is loose so noise cannot fail it and the old default cannot pass it.
//! - `memory_of_hosts_and_pipes` is a measurement (ignored): `cargo test --release -p relay-server --test memory -- --ignored --nocapture`. The relay runs in this
//!   process; the clients use 2 KiB buffers so the number is mostly the relay's (an upper bound for it).
use futures_util::{SinkExt, StreamExt};
use p256::ecdsa::SigningKey;
use relay_proto as p;
use relay_server::{Config, Relay};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

type Cli = WebSocketStream<TcpStream>;
const AUTH: &str = "wss://relay.test";
const CLIENT_BUF: usize = 2048;

fn key(tag: &str) -> SigningKey { SigningKey::from_slice(&p::sha256(&[b"memory key / ", tag.as_bytes()])).unwrap() }

async fn start() -> (Arc<Relay>, SocketAddr) {
    let mut cfg = Config::new(p::aud_hash(AUTH));
    cfg.upgrades_per_min = 10_000_000; cfg.refusal_delay = Duration::from_millis(5); cfg.idle = Duration::from_secs(600);
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let relay = Relay::new(cfg, wall);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let r = relay.clone();
    tokio::spawn(async move { loop { let (s, peer) = l.accept().await.unwrap(); let r = r.clone(); tokio::spawn(async move { r.handle(Box::new(s), peer.ip()).await }); } });
    (relay, addr)
}

async fn connect(addr: SocketAddr, path: &str) -> Cli {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new(); let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") { assert!(s.read(&mut b).await.unwrap() > 0, "eof"); head.push(b[0]); }
    assert!(String::from_utf8_lossy(&head).lines().next().unwrap().contains("101"));
    let cfg = WebSocketConfig::default().read_buffer_size(CLIENT_BUF).write_buffer_size(CLIENT_BUF);
    WebSocketStream::from_raw_socket(s, Role::Client, Some(cfg)).await
}
async fn next_bin(ws: &mut Cli) -> Vec<u8> {
    loop { match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap() { Message::Binary(b) => return b.to_vec(), _ => continue } }
}

struct Host { ws: Cli, sk: SigningKey }
async fn register(addr: SocketAddr, tag: &str) -> Host {
    let sk = key(tag);
    let mut ws = connect(addr, "/r/v1/host").await;
    let c1 = next_bin(&mut ws).await;
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap(); let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let pub_h = p::pub_raw(&sk);
    let sig = p::sign_low_s(&sk, &p::reg_sign_input(&p::aud_hash(AUTH), &nonce, &pub_h, relay_ms));
    ws.send(Message::binary(p::c2(&pub_h, &sig, 0))).await.unwrap();
    assert_eq!(next_bin(&mut ws).await[0], 3);
    ws.send(Message::binary(p::c8(0))).await.unwrap();
    assert_eq!(next_bin(&mut ws).await, p::c9());
    Host { ws, sk }
}
async fn app_connect(addr: SocketAddr, host: &Host, tag: &str) -> Cli {
    let sk_app = key(tag); let pub_a = p::pub_raw(&sk_app); let akh = p::app_key_hash(&pub_a); let aud = p::aud_hash(AUTH);
    let host_id = p::host_id(&p::pub_raw(&host.sk));
    let mut ws = connect(addr, &format!("/r/v1/a/{}", hex::encode(host_id))).await;
    let a1 = next_bin(&mut ws).await;
    let nonce: [u8; 32] = a1[2..34].try_into().unwrap(); let now = u64::from_be_bytes(a1[34..42].try_into().unwrap());
    let tb = p::make_token(&host.sk, &akh, now - 1000, now - 1000 + 7_200_000, &aud).encode();
    let sig = p::sign_low_s(&sk_app, &p::app_sign_input(&aud, &nonce, &tb, &host_id));
    ws.send(Message::binary(p::a2(&tb, &pub_a, &sig))).await.unwrap();
    ws
}
async fn host_claim(addr: SocketAddr, host: &Host, c4: &[u8]) -> Cli {
    let conn: [u8; 16] = c4[1..17].try_into().unwrap(); let cap: [u8; 32] = c4[17..49].try_into().unwrap();
    let sig = p::sign_low_s(&host.sk, &p::claim_sign_input(&p::aud_hash(AUTH), &conn, &cap));
    let mut d = connect(addr, &format!("/r/v1/h/{}", hex::encode(conn))).await;
    d.send(Message::binary(p::claim_frame(&cap, &sig))).await.unwrap();
    d
}

fn rss_kb() -> u64 {
    let out = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registered_host_costs_little_memory() {
    const HOSTS: usize = 400;
    let (r, addr) = start().await;
    let _warm = register(addr, "warm").await; // (the first connection pays for one-time allocations)
    let before = rss_kb();
    let mut hosts = Vec::new();
    for i in 0..HOSTS { hosts.push(register(addr, &format!("pm{i}")).await); }
    let per_host = (rss_kb() as f64 - before as f64) / HOSTS as f64;
    assert_eq!(r.host_count(), HOSTS + 1);
    assert!(per_host < 64.0, "a registered host cost {per_host:.1} KB of process memory (the library's default buffers: ~141 KB; now ~20 KB)");
    drop(hosts);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn memory_of_hosts_and_pipes() {
    const HOSTS: usize = 2000; const PIPES: usize = 500;
    let (r, addr) = start().await;
    let base = rss_kb();
    let mut hosts = Vec::new();
    for i in 0..HOSTS { hosts.push(register(addr, &format!("mh{i}")).await); }
    let after_hosts = rss_kb();
    let mut pipes = Vec::new();
    for i in 0..PIPES {
        let mut app = app_connect(addr, &hosts[i], &format!("ma{i}")).await;
        let c4 = next_bin(&mut hosts[i].ws).await;
        let mut data = host_claim(addr, &hosts[i], &c4).await;
        data.send(Message::binary(vec![1u8])).await.unwrap();
        assert_eq!(next_bin(&mut app).await, vec![1]);
        pipes.push((app, data));
    }
    let after_pipes = rss_kb();
    println!("MEASURED hosts={} slots={} rss_base_kb={base} rss_after_hosts_kb={after_hosts} per_host_kb={:.1} | pipes={PIPES} rss_after_pipes_kb={after_pipes} per_pipe_kb={:.1}",
        r.host_count(), r.slot_count(), (after_hosts as f64 - base as f64) / HOSTS as f64, (after_pipes as f64 - after_hosts as f64) / PIPES as f64);
    assert_eq!(r.host_count(), HOSTS);
    drop(pipes); drop(hosts);
}
