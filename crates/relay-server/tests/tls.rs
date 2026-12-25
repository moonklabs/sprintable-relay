use relay_proto as p;
use relay_server::{tls, Config, Relay};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

fn cert() -> (String, String, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["relay.test".to_string()]).unwrap();
    (ck.cert.pem(), ck.key_pair.serialize_pem(), ck.cert.der().to_vec())
}
fn wall() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }

async fn start_tls(cert_pem: &str, key_pem: &str, tune: impl FnOnce(&mut Config)) -> std::net::SocketAddr {
    let mut cfg = Config::new(p::aud_hash("wss://relay.test"));
    tune(&mut cfg);
    let relay = Relay::new(cfg, wall());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acc = tls::acceptor_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
    tokio::spawn(tls::serve(relay, l, Some(acc), 1_000));
    addr
}

fn connector(der: Vec<u8>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der)).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn health_is_served_over_tls_with_the_configured_certificate() {
    let (c, k, der) = cert();
    let addr = start_tls(&c, &k, |_| {}).await;
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut s = connector(der).connect(ServerName::try_from("relay.test").unwrap(), tcp).await.expect("handshake with the configured cert");
    s.write_all(b"GET /health HTTP/1.1\r\nHost: relay.test\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn an_untrusting_client_cannot_connect_and_plain_http_gets_no_answer() {
    let (c, k, _der) = cert();
    let (_c2, _k2, other_der) = cert();
    let addr = start_tls(&c, &k, |_| {}).await;
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(connector(other_der).connect(ServerName::try_from("relay.test").unwrap(), tcp).await.is_err());
    let mut plain = tokio::net::TcpStream::connect(addr).await.unwrap();
    plain.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut out)).await;
    assert!(!String::from_utf8_lossy(&out).contains("200 OK"), "no plaintext answer on the TLS port");
}

#[test]
fn bad_pem_is_rejected_with_an_error() {
    assert!(tls::acceptor_from_pem(b"", b"").is_err());
    let (c, _k, _) = cert();
    assert!(tls::acceptor_from_pem(c.as_bytes(), b"not a key").is_err());
}

#[tokio::test]
async fn a_stalled_tls_handshake_is_dropped_after_the_head_budget() {
    let (c, k, _) = cert();
    let addr = start_tls(&c, &k, |cfg| cfg.head_wait = Duration::from_millis(300)).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
    let t = std::time::Instant::now();
    let mut b = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await.expect("server closed it");
    assert!(matches!(r, Ok(0) | Err(_)));
    assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
}

#[tokio::test]
async fn a_flood_of_half_open_connections_is_capped_and_the_cap_frees_up() {
    let (c, k, der) = cert();
    let mut cfg = Config::new(p::aud_hash("wss://relay.test"));
    cfg.head_wait = Duration::from_millis(400);
    let relay = Relay::new(cfg, wall());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(tls::serve(relay, l, Some(tls::acceptor_from_pem(c.as_bytes(), k.as_bytes()).unwrap()), 2));
    let mut held: Vec<tokio::net::TcpStream> = Vec::new();
    for _ in 0..2 { held.push(tokio::net::TcpStream::connect(addr).await.unwrap()); }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut b = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_millis(250), third.read(&mut b)).await.expect("the third socket is closed at once, not held");
    assert!(matches!(r, Ok(0) | Err(_)));
    // the two held ones are still being waited on, and are dropped by the head budget, which frees the cap
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut fourth = tokio::net::TcpStream::connect(addr).await.unwrap();
    fourth.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
    let r = tokio::time::timeout(Duration::from_millis(1500), fourth.read(&mut b)).await.expect("a socket is accepted again and then dropped by the budget");
    assert!(matches!(r, Ok(0) | Err(_)));
    drop(held);
    // a released permit means a full TLS request is served; a leaked one would keep the cap at zero and refuse it
    tokio::time::sleep(Duration::from_millis(500)).await;
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut s = connector(der).connect(ServerName::try_from("relay.test").unwrap(), tcp).await.expect("handshake after the cap freed up");
    s.write_all(b"GET /health HTTP/1.1\r\nHost: relay.test\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
}

struct Failing(std::sync::atomic::AtomicU64);
impl tls::Accept for Failing {
    async fn accept(&self) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(std::io::Error::other("out of descriptors"))
    }
}

#[tokio::test]
async fn a_failing_accept_backs_off_instead_of_spinning() {
    let relay = Relay::new(Config::new(p::aud_hash("wss://relay.test")), wall());
    let f = Arc::new(Failing(std::sync::atomic::AtomicU64::new(0)));
    struct Shared(Arc<Failing>);
    impl tls::Accept for Shared { async fn accept(&self) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> { self.0.accept().await } }
    let h = tokio::spawn(tls::serve(relay, Shared(f.clone()), None, 10));
    tokio::time::sleep(Duration::from_millis(500)).await;
    h.abort();
    let n = f.0.load(std::sync::atomic::Ordering::Relaxed);
    assert!(n >= 3 && n <= 40, "accept was retried {n} times in 500 ms");
    assert_eq!(tls::next_backoff(Duration::ZERO), Duration::from_millis(10));
    assert_eq!(tls::next_backoff(Duration::from_millis(600)), Duration::from_secs(1), "capped");
}

#[tokio::test]
async fn the_handshake_and_the_request_head_share_one_deadline() {
    let (c, k, der) = cert();
    let addr = start_tls(&c, &k, |cfg| cfg.head_wait = Duration::from_millis(800)).await;
    let t = std::time::Instant::now();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await; // a slow handshake: most of the budget is spent before it even starts
    let mut s = connector(der).connect(ServerName::try_from("relay.test").unwrap(), tcp).await.expect("handshake still inside the budget");
    // then no request head at all: the server must give up at ~800 ms after accept, not 800 ms after the handshake
    let mut b = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_millis(1500), s.read(&mut b)).await.expect("closed");
    assert!(matches!(r, Ok(_) | Err(_)));
    assert!(t.elapsed() < Duration::from_millis(1150), "took {:?}: the head got a fresh budget after the handshake", t.elapsed());
}

#[test]
fn key_and_certificate_errors_are_fixed_texts_that_never_quote_the_file() {
    // the parser quotes a malformed section-start line (as a byte list), so «does not contain the text» would prove nothing:
    // the errors must be exactly these constant texts
    let (c, _k, _) = cert();
    let bad_key = "-----BEGIN SECRETMARKER-12345 broken\n";
    let e = tls::acceptor_from_pem(c.as_bytes(), bad_key.as_bytes()).err().expect("rejected");
    assert_eq!(e, "private key file is not a readable PEM private key (its contents are not shown)");
    let e = tls::acceptor_from_pem(b"-----BEGIN CERTIFICATE-----\nCERTMARKER!!\n-----END CERTIFICATE-----\n", b"").err().expect("rejected");
    assert_eq!(e, "certificate file is not a readable PEM certificate chain");
}

/// Accepts one real connection, then blocks the (single) runtime thread before the loop can start the connection's task,
/// the way a starved worker would.
struct SlowStart { real: tokio::net::TcpListener, calls: std::sync::atomic::AtomicU32, delay: Duration }
impl tls::Accept for SlowStart {
    async fn accept(&self) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 { return self.real.accept().await; }
        std::thread::sleep(self.delay);
        std::future::pending().await
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_deadline_starts_at_accept_not_when_the_task_gets_to_run() {
    let (c, k, _) = cert();
    let mut cfg = Config::new(p::aud_hash("wss://relay.test"));
    cfg.head_wait = Duration::from_millis(800);
    let relay = Relay::new(cfg, wall());
    let real = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = real.local_addr().unwrap();
    let acc = tls::acceptor_from_pem(c.as_bytes(), k.as_bytes()).unwrap();
    tokio::spawn(tls::serve(relay, SlowStart { real, calls: 0.into(), delay: Duration::from_millis(700) }, Some(acc), 10));
    let t = std::time::Instant::now();
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut b = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_millis(2000), s.read(&mut b)).await.expect("the server gave up");
    assert!(matches!(r, Ok(0) | Err(_)));
    assert!(t.elapsed() < Duration::from_millis(1250), "took {:?}: the budget restarted when the task first ran", t.elapsed());
}

#[tokio::test]
async fn an_absurd_connection_cap_given_to_the_library_is_clamped_not_a_panic() {
    let relay = Relay::new(Config::new(p::aud_hash("wss://relay.test")), wall());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(tls::serve(relay, l, None, usize::MAX));
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut out = Vec::new(); let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"), "the accept loop died: {}", String::from_utf8_lossy(&out));
    assert!(!h.is_finished());
}

/// Spec 1.9 B.5-6: a mailbox request whose body was read in full ends with `close_notify`, then FIN. The rustls client turns a
/// close without `close_notify` into an error, so `read_to_end` returning Ok is the check.
#[tokio::test]
async fn a_mailbox_answer_over_tls_ends_with_close_notify() {
    let (c, k, der) = cert();
    let addr = start_tls(&c, &k, |cfg| cfg.refusal_delay = Duration::from_millis(50)).await;
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut s = connector(der).connect(ServerName::try_from("relay.test").unwrap(), tcp).await.unwrap();
    let body = p::mb_take_body(&[1; 16], &[2; 16]);
    s.write_all(format!("POST /r/v1/mb/take HTTP/1.1\r\nHost: relay.test\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
    s.write_all(&body).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await.expect("answered").expect("closed with close_notify, not cut");
    assert_eq!(String::from_utf8_lossy(&out), "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}
