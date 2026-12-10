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
    tokio::spawn(tls::serve(relay, l, Some(acc)));
    addr
}

fn connector(der: Vec<u8>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der)).unwrap();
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
