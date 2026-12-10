//! TLS front: terminates TLS 1.2/1.3 in-process (the public relay runs without a proxy, spec §7) and hands accepted
//! connections to `Relay::handle_within`. One deadline (the request-head budget) covers the handshake *and* the head,
//! so a stalled handshake cannot hold a slot longer than any other stalled connection.

use crate::server::{Io, Relay};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// Never echoes key material: parser errors can quote the offending PEM line, so the key errors are constant strings.
pub fn acceptor_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem).collect::<Result<_, _>>().map_err(|_| "certificate file is not a readable PEM certificate chain".to_string())?;
    if certs.is_empty() { return Err("no certificate in the PEM file".into()); }
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(key_pem).map_err(|_| "private key file is not a readable PEM private key (its contents are not shown)".to_string())?;
    // `ring` is deprecated upstream because it has no post-quantum key exchange; it is kept on purpose to avoid a C toolchain
    // in the build. Pipe contents are end-to-end encrypted inside the TLS, so TLS here protects metadata and the handshake.
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .with_no_client_auth().with_single_cert(certs, key).map_err(|_| "certificate and private key do not match or the key type is unsupported".to_string())?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// What the accept loop needs from a listener (a trait so a failing listener can be simulated in tests).
pub trait Accept: Send + Sync + 'static {
    fn accept(&self) -> impl Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send;
}
impl Accept for TcpListener {
    fn accept(&self) -> impl Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send { TcpListener::accept(self) }
}

const BACKOFF_MIN: Duration = Duration::from_millis(10);
const BACKOFF_MAX: Duration = Duration::from_secs(1);
pub fn next_backoff(prev: Duration) -> Duration { (prev * 2).clamp(BACKOFF_MIN, BACKOFF_MAX) }

/// Accept loop. `max_conns` connections may be in flight at once (handshake, head, and pipes all count); beyond that a new
/// socket is closed at once, so a flood of half-open handshakes cannot exhaust tasks, memory or descriptors before the
/// pre-auth budgets apply. A failing `accept` (for example out of descriptors) backs off instead of spinning.
/// With `tls = None` the socket is served as plain TCP (self-hosting behind a TLS-terminating proxy the operator trusts).
pub async fn serve<L: Accept>(relay: Arc<Relay>, listener: L, tls: Option<TlsAcceptor>, max_conns: usize) {
    let slots = Arc::new(Semaphore::new(max_conns.clamp(1, Semaphore::MAX_PERMITS)));
    let mut backoff = Duration::ZERO;
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => { backoff = Duration::ZERO; x }
            Err(_) => { backoff = next_backoff(backoff); tokio::time::sleep(backoff).await; continue; }
        };
        // the deadline starts here, at accept, not when the task below is first scheduled
        let accepted = tokio::time::Instant::now();
        let Ok(permit) = slots.clone().try_acquire_owned() else { drop(sock); continue };
        let relay = relay.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let ip = peer.ip();
            let _ = sock.set_nodelay(true);
            let budget = relay.cfg.head_wait;
            match tls {
                None => relay.handle_within(Box::new(sock) as Box<dyn Io>, ip, budget.saturating_sub(accepted.elapsed())).await,
                Some(acc) => if let Ok(Ok(s)) = tokio::time::timeout_at(accepted + budget, acc.accept(sock)).await {
                    relay.handle_within(Box::new(s) as Box<dyn Io>, ip, budget.saturating_sub(accepted.elapsed())).await
                },
            }
        });
    }
}
