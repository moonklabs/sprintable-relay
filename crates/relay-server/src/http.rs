//! Minimal HTTP/1.1 request-head reader: bounded (8 KiB), bounded in time (5 s), nothing leaks on error. A `GET` has no body. The two
//! mailbox `POST` paths (spec §1.9) may carry a body whose length is declared by `Content-Length` (no chunked encoding): the head reader
//! returns the declared length and the body bytes that arrived with the head; `read_body` reads the rest.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MB_PUT_PATH: &str = "/r/v1/mb/put";
pub const MB_TAKE_PATH: &str = "/r/v1/mb/take";

pub const MAX_HEAD: usize = 8 * 1024;

#[derive(Debug)]
pub struct Head {
    pub path: String, pub upgrade_ws: bool, pub ws_key: Option<String>,
    /// `POST` on one of the mailbox paths (every other `POST` is refused as malformed, as before)
    pub post: bool,
    /// the one `Content-Length` of a mailbox POST; `None` when absent, repeated, not a plain number, or sent with `Transfer-Encoding`
    pub content_length: Option<usize>,
    /// body bytes that arrived in the same read as the head
    pub body_start: Vec<u8>,
    /// the `Authorization` header as sent (only the admin listener reads it)
    pub authorization: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HeadError { Timeout, TooLarge, Malformed, TrailingBytes, Closed }

pub async fn read_head<R: AsyncRead + Unpin>(r: &mut R, limit: Duration) -> Result<Head, HeadError> {
    let deadline = tokio::time::Instant::now() + limit;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = tokio::time::timeout_at(deadline, r.read(&mut chunk)).await.map_err(|_| HeadError::Timeout)?.map_err(|_| HeadError::Closed)?;
        if n == 0 { return Err(HeadError::Closed); }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEAD { return Err(HeadError::TooLarge); }
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(end)) => {
                let path = req.path.ok_or(HeadError::Malformed)?.to_string();
                let is_post = req.method == Some("POST") && { let p = path.split('?').next().unwrap_or(""); p == MB_PUT_PATH || p == MB_TAKE_PATH };
                if !is_post && end != buf.len() { return Err(HeadError::TrailingBytes); }
                if req.method != Some("GET") && !is_post { return Err(HeadError::Malformed); }
                let get = |name: &str| req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).and_then(|h| std::str::from_utf8(h.value).ok()).map(|s| s.trim().to_string());
                let upgrade = get("upgrade").map_or(false, |v| v.eq_ignore_ascii_case("websocket"));
                let conn_up = get("connection").map_or(false, |v| v.to_ascii_lowercase().split(',').any(|t| t.trim() == "upgrade"));
                let version_ok = get("sec-websocket-version").map_or(false, |v| v == "13");
                let key = get("sec-websocket-key");
                let mut cl = req.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("content-length"));
                let first = cl.next();
                let content_length = if is_post && cl.next().is_none() && get("transfer-encoding").is_none() {
                    first.and_then(|h| std::str::from_utf8(h.value).ok()).map(str::trim).filter(|v| !v.is_empty() && v.len() <= 6 && v.bytes().all(|b| b.is_ascii_digit())).and_then(|v| v.parse().ok())
                } else { None };
                let body_start = if is_post { buf[end..].to_vec() } else { Vec::new() };
                return Ok(Head { path, upgrade_ws: upgrade && conn_up && version_ok && key.is_some(), ws_key: key, post: is_post, content_length, body_start, authorization: get("authorization") });
            }
            Ok(httparse::Status::Partial) => continue,
            Err(_) => return Err(HeadError::Malformed),
        }
    }
}

/// Writes one HTTP answer (and, when `close`, shuts the write side) within `wait` as a whole. A client that stops reading
/// (its receive window full) would otherwise hold the write, and with it the connection slot, for ever: past `wait` the write is
/// dropped and `false` comes back, and the caller returns, which closes the connection. `true` = all of it was written.
pub async fn send<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8], close: bool, wait: Duration) -> bool {
    let put = async { w.write_all(bytes).await?; if close { w.shutdown().await } else { Ok(()) } };
    matches!(tokio::time::timeout(wait, put).await, Ok(Ok(())))
}

pub const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

pub fn switching(accept: &str) -> Vec<u8> {
    format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes()
}

pub fn ok_text(body: &str, ctype: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

/// Reads the rest of a body of `want` bytes (some may already be in `have`) before `deadline`. `None` when the peer closes, the
/// time ends, or more than `want` bytes arrive (a body longer than it declared).
pub async fn read_body<R: AsyncRead + Unpin>(r: &mut R, mut have: Vec<u8>, want: usize, deadline: tokio::time::Instant) -> Option<Vec<u8>> {
    let mut chunk = [0u8; 1024];
    while have.len() < want {
        let n = tokio::time::timeout_at(deadline, r.read(&mut chunk)).await.ok()?.ok()?;
        if n == 0 { return None; }
        have.extend_from_slice(&chunk[..n]);
    }
    if have.len() == want { Some(have) } else { None }
}

/// The canonical failure answer of the mailbox (spec §1.9 B.5): the same bytes for every `no`.
pub const MB_NO: &[u8] = NOT_FOUND;
pub const MB_PUT_OK: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const MB_RATE: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub const MB_FULL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
pub fn mb_blob(blob: &[u8]) -> Vec<u8> {
    let mut v = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", blob.len()).into_bytes();
    v.extend_from_slice(blob);
    v
}
