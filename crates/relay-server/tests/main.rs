//! The `relay` binary's start-up checks, run as a real process: a bad configuration must stop the start with exit code 2
//! and must never come up half-configured (for example in plain text when TLS was meant).
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn relay() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_relay"));
    c.env_clear().env("RELAY_LISTEN_ADDR", "127.0.0.1:0").env("RELAY_ADMIN_ADDR", "127.0.0.1:0").stdout(Stdio::null()).stderr(Stdio::piped());
    c
}

/// (exit code, stderr); a process that is still running after 5 s counts as started (None) and is killed.
fn run(mut c: Command) -> (Option<i32>, String) {
    let mut child = c.spawn().unwrap();
    let t = Instant::now();
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err).unwrap();
            return (st.code(), err);
        }
        if t.elapsed() > Duration::from_secs(5) { let _ = child.kill(); let _ = child.wait(); return (None, String::new()); }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn tmp(name: &str, body: &[u8]) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("relay-main-test-{}-{name}", std::process::id()));
    std::fs::write(&p, body).unwrap();
    p
}

#[test]
fn a_missing_authority_stops_the_start() {
    let (code, err) = run(relay());
    assert_eq!(code, Some(2)); assert!(err.contains("RELAY_PUBLIC_AUTHORITY"), "{err}");
}

/// Story 5250: the names of before (`RELAY_LISTEN`, `RELAY_AUTHORITY`) are not read; a setting under one of them must not be ignored
/// without a word, so the start is refused and the message names the name to use (an empty value counts as set).
#[test]
fn the_old_setting_names_stop_the_start_and_the_message_names_the_new_one() {
    for (old, new, val) in [("RELAY_LISTEN", "RELAY_LISTEN_ADDR", "127.0.0.1:0"), ("RELAY_AUTHORITY", "RELAY_PUBLIC_AUTHORITY", "wss://relay.example"),
                            ("RELAY_LISTEN", "RELAY_LISTEN_ADDR", ""), ("RELAY_AUTHORITY", "RELAY_PUBLIC_AUTHORITY", "")] {
        let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env(old, val);
        let (code, err) = run(c);
        assert_eq!(code, Some(2), "{old}={val:?}: {err}");
        assert!(err.contains(&format!("{old} is not read any more: rename it to {new}")), "{old}={val:?}: {err}");
    }
}

#[test]
fn a_non_canonical_authority_stops_the_start() {
    for a in ["https://relay.example", "wss://relay.example:443", "wss://Relay.example", "wss://relay.example/"] {
        let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", a);
        let (code, err) = run(c);
        assert_eq!(code, Some(2), "{a}: {err}");
    }
}

#[test]
fn half_configured_tls_stops_the_start() {
    let cert = tmp("cert-only", b"x");
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", &cert);
    let (code, err) = run(c);
    assert_eq!(code, Some(2)); assert!(err.contains("together"), "{err}");
}

#[test]
fn a_bad_key_stops_the_start_and_is_not_echoed() {
    let ck = rcgen::generate_simple_self_signed(vec!["relay.example".to_string()]).unwrap();
    let cert = tmp("cert", ck.cert.pem().as_bytes());
    let key = tmp("key", b"-----BEGIN SECRETMARKER-12345 broken\n");
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", &cert).env("RELAY_TLS_KEY", &key);
    let (code, err) = run(c);
    assert_eq!(code, Some(2));
    assert!(err.contains("its contents are not shown"), "{err}");
    assert!(!err.contains("SECRETMARKER") && !err.contains("illegal section"), "{err}");
}

#[test]
fn an_unreadable_env_value_is_not_taken_for_unset() {
    // both TLS variables hold invalid UTF-8: this must not start the relay in plain text
    let bad = std::ffi::OsStr::from_bytes(&[0xff, 0xfe, b'x']);
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", bad).env("RELAY_TLS_KEY", bad);
    let (code, err) = run(c);
    assert_eq!(code, Some(2), "started instead of stopping: {err}"); assert!(err.contains("UTF-8"), "{err}");
}

#[test]
fn a_bad_connection_cap_stops_the_start() {
    for v in ["0", "-1", "many", "18446744073709551615", "2305843009213693952"] {
        let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_MAX_CONNS", v);
        let (code, _) = run(c);
        assert_eq!(code, Some(2), "RELAY_MAX_CONNS={v}");
    }
}

#[test]
fn a_good_plain_configuration_starts_and_keeps_running() {
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example");
    let (code, _) = run(c);
    assert_eq!(code, None, "a valid configuration must keep running");
}

struct Kill(std::process::Child);
impl Drop for Kill { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

#[tokio::test]
async fn a_valid_tls_configuration_serves_tls_and_not_plain_text() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let ck = rcgen::generate_simple_self_signed(vec!["relay.example".to_string()]).unwrap();
    let cert = tmp("good-cert", ck.cert.pem().as_bytes());
    let key = tmp("good-key", ck.key_pair.serialize_pem().as_bytes());
    // the relay binds port 0 itself and says which port it got: nothing is probed first, so no other process can take it
    let mut c = relay();
    c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", &cert).env("RELAY_TLS_KEY", &key);
    let mut child = Kill(c.spawn().unwrap());
    let port = {
        use std::io::BufRead;
        let stderr = child.0.stderr.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || { for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) { if tx.send(line).is_err() { break; } } });
        let mut port = None;
        // a line that is not the listening line (or none at all) fails the test with what the relay said
        let mut said = Vec::new();
        while let Ok(line) = rx.recv_timeout(Duration::from_secs(20)) {
            if let Some(rest) = line.split(" listening on ").nth(1) { port = rest.split(' ').next().and_then(|a| a.rsplit(':').next()).and_then(|p| p.parse::<u16>().ok()); break; }
            said.push(line);
        }
        port.unwrap_or_else(|| panic!("the relay never said where it listens; it said: {said:?}"))
    };
    assert_ne!(port, 0, "the relay printed the configured port 0, not the bound one");
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ck.cert.der().to_vec())).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    let conn = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = conn.connect(ServerName::try_from("relay.example").unwrap(), tcp).await.expect("the configured certificate is served");
    tls.write_all(b"GET /health HTTP/1.1\r\nHost: relay.example\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&out));
    // and plain text on the same port gets no answer
    let mut plain = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    plain.write_all(b"GET /health HTTP/1.1\r\nHost: relay.example\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut out)).await;
    assert!(!String::from_utf8_lossy(&out).starts_with("HTTP/"), "plain text was answered: {}", String::from_utf8_lossy(&out));
}

// ---- what is exposed where, and what a public relay refuses to start without (story 5243 · spec section 7) ----

#[test]
fn an_admin_address_that_is_not_loopback_needs_a_token() {
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_ADMIN_ADDR", "0.0.0.0:0");
    let (code, err) = run(c);
    assert_eq!(code, Some(2), "{err}"); assert!(err.contains("RELAY_ADMIN_TOKEN"), "{err}");
}

#[test]
fn a_public_relay_stops_the_start_unless_every_condition_holds() {
    let good = [("RELAY_PUBLIC_AUTHORITY", "wss://relay.example"), ("RELAY_PUBLIC", "1"), ("RELAY_REGISTER_POW_BITS", "12"), ("RELAY_ADMIN_TOKEN", "0123456789abcdef0123"), ("RELAY_MAX_HOSTS", "4000")];
    for (name, bad_value) in [("RELAY_REGISTER_POW_BITS", None), ("RELAY_REGISTER_POW_BITS", Some("0")), ("RELAY_REGISTER_POW_BITS", Some("41")), ("RELAY_ADMIN_TOKEN", None), ("RELAY_ADMIN_TOKEN", Some("short")), ("RELAY_MAX_HOSTS", None), ("RELAY_MAX_HOSTS", Some("0"))] {
        let mut c = relay();
        for (k, v) in good { if k != name { c.env(k, v); } }
        if let Some(v) = bad_value { c.env(name, v); }
        let (code, err) = run(c);
        assert_eq!(code, Some(2), "{name}={bad_value:?} started instead of stopping: {err}"); assert!(err.contains(name), "{name}={bad_value:?}: {err}");
    }
    // a plain listener on an address that is not loopback (no TLS in this process)
    let mut c = relay(); for (k, v) in good { c.env(k, v); } c.env("RELAY_LISTEN_ADDR", "0.0.0.0:0");
    let (code, err) = run(c);
    assert_eq!(code, Some(2), "{err}"); assert!(err.contains("TLS"), "{err}");
    // a listener that is not loopback must answer RELAY_PUBLIC (0 or 1): not said = refused, whatever else is set; RELAY_PUBLIC=0 starts (private network)
    for listen in ["0.0.0.0:0", "[::]:0"] {
        let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_LISTEN_ADDR", listen);
        let (code, err) = run(c);
        assert_eq!(code, Some(2), "{listen}: {err}"); assert!(err.contains("RELAY_PUBLIC"), "{listen}: {err}");
    }
    // RELAY_PUBLIC is 0 or 1
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_PUBLIC", "yes");
    let (code, err) = run(c);
    assert_eq!(code, Some(2), "{err}"); assert!(err.contains("RELAY_PUBLIC"), "{err}");
}

/// starts the relay and returns (guard, public port, admin port) as the process printed them
fn start_proc(mut c: Command) -> (Kill, u16, u16) {
    use std::io::BufRead;
    let mut child = Kill(c.spawn().unwrap());
    let stderr = child.0.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || { for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) { if tx.send(line).is_err() { break; } } });
    let (mut public, mut admin) = (None, None); let mut said = Vec::new();
    while public.is_none() || admin.is_none() {
        let Ok(line) = rx.recv_timeout(Duration::from_secs(20)) else { break };
        let port = line.split(" listening on ").nth(1).and_then(|r| r.split(' ').next()).and_then(|a| a.rsplit(':').next()).and_then(|p| p.parse::<u16>().ok());
        if line.starts_with("admin ") { admin = port; } else if line.starts_with("relay ") { public = port; }
        said.push(line);
    }
    match (public, admin) { (Some(a), Some(b)) => (child, a, b), _ => panic!("the relay did not say where it listens; it said: {said:?}") }
}

async fn http_get(port: u16, path: &str, auth: Option<&str>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let a = auth.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n{a}\r\n").as_bytes()).await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).to_string()
}

#[tokio::test]
async fn the_shipped_binary_serves_ready_and_metrics_on_the_admin_address_only() {
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example");
    let (_child, public, admin) = start_proc(c);
    assert_ne!(public, admin);
    // public address: /health only; the numbers and readiness are a 404 there (also with a query or a slash)
    assert!(http_get(public, "/health", None).await.starts_with("HTTP/1.1 200"));
    for path in ["/ready", "/metrics", "/metrics?x=1", "/metrics/", "//metrics"] {
        let r = http_get(public, path, None).await;
        assert!(r.starts_with("HTTP/1.1 404"), "{path} on the public address: {r}");
        assert!(!r.contains("relay_hosts"), "{path} leaked numbers on the public address");
    }
    // admin address (loopback, no token configured): /ready and /metrics answer; the counter lines are there
    assert!(http_get(admin, "/ready", None).await.starts_with("HTTP/1.1 200"));
    let m = http_get(admin, "/metrics", None).await;
    assert!(m.starts_with("HTTP/1.1 200") && m.contains("relay_hosts 0"), "{m}");
    // and the admin address is not a second public door: no mailbox, no relay path
    assert!(http_get(admin, "/r/v1/host", None).await.starts_with("HTTP/1.1 404"));
}

#[tokio::test]
async fn a_configured_admin_token_is_asked_on_every_admin_path() {
    let tok = "0123456789abcdef0123";
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_ADMIN_TOKEN", tok);
    let (_child, _public, admin) = start_proc(c);
    for path in ["/metrics", "/ready", "/health", "/nope"] {
        assert!(http_get(admin, path, None).await.starts_with("HTTP/1.1 401"), "{path} without a token");
        assert!(http_get(admin, path, Some("0123456789abcdef0124")).await.starts_with("HTTP/1.1 401"), "{path} with a wrong token");
        assert!(http_get(admin, path, Some("0123456789abcdef012")).await.starts_with("HTTP/1.1 401"), "{path} with a short token");
    }
    let m = http_get(admin, "/metrics", Some(tok)).await;
    assert!(m.starts_with("HTTP/1.1 200") && m.contains("relay_hosts 0"), "{m}");
    assert!(http_get(admin, "/nope", Some(tok)).await.starts_with("HTTP/1.1 404"));
}

#[tokio::test]
async fn a_public_start_asks_hosts_for_the_configured_proof_of_work() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut c = relay(); // loopback plain listener is allowed even with RELAY_PUBLIC=1 (development)
    c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_PUBLIC", "1").env("RELAY_REGISTER_POW_BITS", "13").env("RELAY_ADMIN_TOKEN", "0123456789abcdef0123").env("RELAY_MAX_HOSTS", "4000");
    let (_child, public, _admin) = start_proc(c);
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", public)).await.unwrap();
    s.write_all(b"GET /r/v1/host HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    // the 101 head, then one unmasked binary frame: 0x82, 43, then C1 = type ver nonce(32) relay_ms(8) pow_bits(1)
    let mut buf = Vec::new(); let mut chunk = [0u8; 256];
    let frame = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk)).await.expect("C1 never came").unwrap();
        assert!(n > 0, "closed before C1");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") { if buf.len() >= i + 4 + 2 + 43 { break buf[i + 4..].to_vec(); } }
    };
    assert_eq!(&frame[..2], &[0x82, 43]); assert_eq!(frame[2], 1, "C1 type");
    assert_eq!(frame[2 + 42], 13, "the proof of work the host is asked for is the configured one");
}

type HostWs = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// registers one host at the shipped binary's door; returns the first byte of the answer to C2 (3 = READY, 7 = refused with a reason) and the open control connection
async fn register_answer(port: u16, tag: &str) -> (u8, HostWs) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://127.0.0.1:{port}/r/v1/host"), tcp).await.unwrap();
    let c1 = match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() { Some(Ok(Message::Binary(b))) => b.to_vec(), other => panic!("C1: {other:?}") };
    let nonce: [u8; 32] = c1[2..34].try_into().unwrap(); let relay_ms = u64::from_be_bytes(c1[34..42].try_into().unwrap());
    let sk = p256::ecdsa::SigningKey::from_slice(&relay_proto::sha256(&[b"main test host / ", tag.as_bytes()])).unwrap();
    let pub_h = relay_proto::pub_raw(&sk);
    let sig = relay_proto::sign_low_s(&sk, &relay_proto::reg_sign_input(&relay_proto::aud_hash("wss://relay.example"), &nonce, &pub_h, relay_ms));
    ws.send(Message::binary(relay_proto::c2(&pub_h, &sig, 0))).await.unwrap();
    let a = match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() { Some(Ok(Message::Binary(b))) => b.to_vec(), other => panic!("answer to C2: {other:?}") };
    (a[0], ws)
}

#[tokio::test]
async fn the_configured_host_cap_is_the_one_the_relay_enforces() {
    let mut c = relay(); c.env("RELAY_PUBLIC_AUTHORITY", "wss://relay.example").env("RELAY_MAX_HOSTS", "1");
    let (_child, public, _admin) = start_proc(c);
    let (first, _held) = register_answer(public, "one").await;
    assert_eq!(first, 3, "the first host is accepted");
    let (second, _) = register_answer(public, "two").await;
    assert_eq!(second, 7, "the second host is refused (C7): the table holds the one host RELAY_MAX_HOSTS allows");
}
