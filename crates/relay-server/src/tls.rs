//! TLS front: terminates TLS 1.2/1.3 in-process (the public relay runs without a proxy, spec §7) and hands accepted
//! connections to `Relay::handle`. The handshake shares the request-head time budget so a stalled handshake cannot hold a slot.

use crate::server::{Io, Relay};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

pub fn acceptor_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem).collect::<Result<_, _>>().map_err(|e| format!("certificate: {e}"))?;
    if certs.is_empty() { return Err("no certificate in the PEM file".into()); }
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("private key: {e}"))?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .with_no_client_auth().with_single_cert(certs, key).map_err(|e| format!("certificate/key: {e}"))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Accept loop. With `tls = None` the socket is served as plain TCP (self-hosting behind a TLS-terminating proxy the operator trusts).
pub async fn serve(relay: Arc<Relay>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    loop {
        let Ok((sock, peer)) = listener.accept().await else { continue };
        let relay = relay.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let ip = peer.ip();
            let _ = sock.set_nodelay(true);
            match tls {
                None => relay.handle(Box::new(sock) as Box<dyn Io>, ip).await,
                Some(acc) => if let Ok(Ok(s)) = tokio::time::timeout(relay.cfg.head_wait, acc.accept(sock)).await { relay.handle(Box::new(s) as Box<dyn Io>, ip).await },
            }
        });
    }
}
