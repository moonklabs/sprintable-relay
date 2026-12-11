//! The `relay` binary's start-up checks, run as a real process: a bad configuration must stop the start with exit code 2
//! and must never come up half-configured (for example in plain text when TLS was meant).
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn relay() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_relay"));
    c.env_clear().env("RELAY_LISTEN", "127.0.0.1:0").stdout(Stdio::null()).stderr(Stdio::piped());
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
    assert_eq!(code, Some(2)); assert!(err.contains("RELAY_AUTHORITY"), "{err}");
}

#[test]
fn a_non_canonical_authority_stops_the_start() {
    for a in ["https://relay.example", "wss://relay.example:443", "wss://Relay.example", "wss://relay.example/"] {
        let mut c = relay(); c.env("RELAY_AUTHORITY", a);
        let (code, err) = run(c);
        assert_eq!(code, Some(2), "{a}: {err}");
    }
}

#[test]
fn half_configured_tls_stops_the_start() {
    let cert = tmp("cert-only", b"x");
    let mut c = relay(); c.env("RELAY_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", &cert);
    let (code, err) = run(c);
    assert_eq!(code, Some(2)); assert!(err.contains("together"), "{err}");
}

#[test]
fn a_bad_key_stops_the_start_and_is_not_echoed() {
    let ck = rcgen::generate_simple_self_signed(vec!["relay.example".to_string()]).unwrap();
    let cert = tmp("cert", ck.cert.pem().as_bytes());
    let key = tmp("key", b"-----BEGIN SECRETMARKER-12345 broken\n");
    let mut c = relay(); c.env("RELAY_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", &cert).env("RELAY_TLS_KEY", &key);
    let (code, err) = run(c);
    assert_eq!(code, Some(2));
    assert!(err.contains("its contents are not shown"), "{err}");
    assert!(!err.contains("SECRETMARKER") && !err.contains("illegal section"), "{err}");
}

#[test]
fn an_unreadable_env_value_is_not_taken_for_unset() {
    // both TLS variables hold invalid UTF-8: this must not start the relay in plain text
    let bad = std::ffi::OsStr::from_bytes(&[0xff, 0xfe, b'x']);
    let mut c = relay(); c.env("RELAY_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", bad).env("RELAY_TLS_KEY", bad);
    let (code, err) = run(c);
    assert_eq!(code, Some(2), "started instead of stopping: {err}"); assert!(err.contains("UTF-8"), "{err}");
}

#[test]
fn a_bad_connection_cap_stops_the_start() {
    for v in ["0", "-1", "many", "18446744073709551615", "2305843009213693952"] {
        let mut c = relay(); c.env("RELAY_AUTHORITY", "wss://relay.example").env("RELAY_MAX_CONNS", v);
        let (code, _) = run(c);
        assert_eq!(code, Some(2), "RELAY_MAX_CONNS={v}");
    }
}

#[test]
fn a_good_plain_configuration_starts_and_keeps_running() {
    let mut c = relay(); c.env("RELAY_AUTHORITY", "wss://relay.example");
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
    c.env("RELAY_AUTHORITY", "wss://relay.example").env("RELAY_TLS_CERT", &cert).env("RELAY_TLS_KEY", &key);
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
