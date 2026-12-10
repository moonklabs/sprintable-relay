//! Minimal HTTP/1.1 request-head reader: bounded (8 KiB), bounded in time (5 s), no body support, nothing leaks on error.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const MAX_HEAD: usize = 8 * 1024;

#[derive(Debug)]
pub struct Head { pub path: String, pub upgrade_ws: bool, pub ws_key: Option<String> }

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
                if end != buf.len() { return Err(HeadError::TrailingBytes); }
                if req.method != Some("GET") { return Err(HeadError::Malformed); }
                let path = req.path.ok_or(HeadError::Malformed)?.to_string();
                let get = |name: &str| req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).and_then(|h| std::str::from_utf8(h.value).ok()).map(|s| s.trim().to_string());
                let upgrade = get("upgrade").map_or(false, |v| v.eq_ignore_ascii_case("websocket"));
                let conn_up = get("connection").map_or(false, |v| v.to_ascii_lowercase().split(',').any(|t| t.trim() == "upgrade"));
                let version_ok = get("sec-websocket-version").map_or(false, |v| v == "13");
                let key = get("sec-websocket-key");
                return Ok(Head { path, upgrade_ws: upgrade && conn_up && version_ok && key.is_some(), ws_key: key });
            }
            Ok(httparse::Status::Partial) => continue,
            Err(_) => return Err(HeadError::Malformed),
        }
    }
}

pub const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

pub fn switching(accept: &str) -> Vec<u8> {
    format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes()
}

pub fn ok_text(body: &str, ctype: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}
