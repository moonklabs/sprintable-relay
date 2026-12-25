//! The admin listener (spec §7): `/ready` and `/metrics` are served here and nowhere else. The public listener answers `/health` only,
//! so the numbers about the relay (host count, closes by reason, memory-relevant counters) are never one URL away for anybody who can
//! reach the relay's public address. The admin address defaults to loopback; a non-loopback bind needs a token (`settings.rs` refuses
//! to start without one), which is sent as `Authorization: Bearer <token>` and compared in constant time.

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::{http, server::Relay};

/// admin requests handled at once (an operator and a scraper: this is not a door for the public)
pub const ADMIN_MAX_CONNS: usize = 16;
const ADMIN_HEAD_WAIT: Duration = Duration::from_secs(5);
const UNAUTHORIZED: &[u8] = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// `true` when no token is configured (loopback only: `settings.rs` guarantees that) or the header carries exactly `Bearer <token>`.
pub fn authorized(token: Option<&str>, header: Option<&str>) -> bool {
    let Some(want) = token else { return true };
    let Some(h) = header else { return false };
    let Some(got) = h.strip_prefix("Bearer ") else { return false };
    ct_eq(got.trim().as_bytes(), want.as_bytes())
}

/// equal-length compare without an early exit on the first different byte (a length difference is not a secret here)
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub async fn serve_admin(relay: Arc<Relay>, listener: TcpListener, token: Option<String>) {
    let slots = Arc::new(Semaphore::new(ADMIN_MAX_CONNS));
    let token: Option<Arc<str>> = token.map(Arc::from);
    loop {
        let (sock, _peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => { tokio::time::sleep(Duration::from_millis(100)).await; continue; }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else { drop(sock); continue };
        let relay = relay.clone(); let token = token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_admin(&relay, sock, token.as_deref()).await;
        });
    }
}

pub async fn handle_admin<S: AsyncRead + AsyncWrite + Unpin>(relay: &Relay, mut io: S, token: Option<&str>) {
    let head = match http::read_head(&mut io, ADMIN_HEAD_WAIT).await { Ok(h) => h, Err(_) => { let _ = io.write_all(http::NOT_FOUND).await; return; } };
    // the token is asked before the path: an unauthorized caller learns nothing about which paths exist
    if !authorized(token, head.authorization.as_deref()) { let _ = io.write_all(UNAUTHORIZED).await; let _ = io.shutdown().await; return; }
    let path = head.path.split('?').next().unwrap_or("");
    let resp = if head.post || head.upgrade_ws { http::NOT_FOUND.to_vec() } else {
        match path {
            "/health" => http::ok_text("ok\n", "text/plain"),
            "/ready" => http::ok_text("ready\n", "text/plain"),
            "/metrics" => http::ok_text(&relay.render_metrics(), "text/plain; version=0.0.4"),
            _ => http::NOT_FOUND.to_vec(),
        }
    };
    let _ = io.write_all(&resp).await; let _ = io.shutdown().await;
}
