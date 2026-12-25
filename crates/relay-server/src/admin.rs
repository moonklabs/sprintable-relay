//! The admin listener (spec §7): `/ready` and `/metrics` are served here and nowhere else. The public listener answers `/health` only,
//! so the numbers about the relay (host count, closes by reason, memory-relevant counters) are never one URL away for anybody who can
//! reach the relay's public address. The admin address defaults to loopback; a non-loopback bind needs a token (`settings.rs` refuses
//! to start without one), which is sent as `Authorization: Bearer <token>` and compared in constant time.

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::{http, server::Relay};

/// admin requests handled at once (an operator and a scraper: this is not a door for the public)
pub const ADMIN_MAX_CONNS: usize = 16;
const ADMIN_HEAD_WAIT: Duration = Duration::from_secs(5);
/// writing the answer (and closing) ends at this time: an admin client that does not read it is dropped
pub const ADMIN_WRITE_WAIT: Duration = Duration::from_secs(5);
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
    let head = match http::read_head(&mut io, ADMIN_HEAD_WAIT).await { Ok(h) => h, Err(_) => { http::send(&mut io, http::NOT_FOUND, false, ADMIN_WRITE_WAIT).await; return; } };
    // the token is asked before the path: an unauthorized caller learns nothing about which paths exist
    if !authorized(token, head.authorization.as_deref()) { http::send(&mut io, UNAUTHORIZED, true, ADMIN_WRITE_WAIT).await; return; }
    let path = head.path.split('?').next().unwrap_or("");
    let resp = if head.post || head.upgrade_ws { http::NOT_FOUND.to_vec() } else {
        match path {
            "/health" => http::ok_text("ok\n", "text/plain"),
            "/ready" => http::ok_text("ready\n", "text/plain"),
            "/metrics" => http::ok_text(&relay.render_metrics(), "text/plain; version=0.0.4"),
            _ => http::NOT_FOUND.to_vec(),
        }
    };
    http::send(&mut io, &resp, true, ADMIN_WRITE_WAIT).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use tokio::io::{duplex, AsyncWriteExt};

    /// Story 5250: the admin answer has the same write deadline as the public door: a client that asks and never reads is dropped.
    #[tokio::test(start_paused = true)]
    async fn an_admin_client_that_never_reads_is_dropped_at_the_write_deadline() {
        for req in ["GET /health HTTP/1.1\r\nHost: x\r\n\r\n", "GET /health HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\n\r\n"] {
            let relay = Relay::new(Config::new([0u8; 32]), 0);
            let token = if req.contains("Authorization") { Some("right") } else { None };
            let (mut client, server) = duplex(8);
            let h = tokio::spawn(async move { handle_admin(&relay, server, token).await });
            client.write_all(req.as_bytes()).await.unwrap(); // and never reads
            let t0 = tokio::time::Instant::now();
            tokio::time::timeout(Duration::from_secs(60), h).await.expect("the unread admin answer held the connection").unwrap();
            let took = t0.elapsed();
            assert!(took >= ADMIN_WRITE_WAIT && took < ADMIN_WRITE_WAIT + Duration::from_secs(1), "{took:?}");
        }
    }
}
