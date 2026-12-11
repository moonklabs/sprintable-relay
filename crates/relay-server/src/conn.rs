//! The one place that touches a WebSocket after the upgrade.
//!
//! Every door (host control, app, host data) and the pipe read and write only through a [`Conn`]. A `Conn` carries one
//! absolute deadline for the step the connection is in:
//!
//! * the deadline is checked explicitly before every read, so a socket that always has a frame ready cannot outrun it;
//! * pings are answered here, and the answer is bounded by the same deadline (and by the I/O limit and the close signal);
//! * every write is bounded the same way, so a peer that stopped reading cannot hold a task;
//! * only the door moves the deadline (`step`), and only when a message that advances the protocol arrived — never a
//!   ping, a pong, or time passing;
//! * a close signal (slot revoked, host gone, token ended) ends any wait at once.
//!
//! Nothing outside this module calls `next`, `send` or `flush` on a socket.

use crate::server::Ws;
use futures_util::{SinkExt, StreamExt};
use std::future::Future;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};
use tokio_tungstenite::tungstenite::Message;

/// How much one connection may read before it gives the worker back (see [`Metered`]).
pub const READ_SLICE: usize = 32 << 10;

/// A socket that reads at most [`READ_SLICE`] bytes and then yields once. The WebSocket library parses everything that is
/// buffered in one poll: a flood of tiny frames (empty fragments that never complete a message, say) would keep one poll
/// busy for as long as the sender refills the buffer, and the timer that ends the step is only looked at between polls.
/// With this slice a poll does a bounded amount of work, whatever the frames look like.
pub struct Metered<T> { inner: T, since_yield: usize }
impl<T> Metered<T> { pub fn new(inner: T) -> Metered<T> { Metered { inner, since_yield: 0 } } }
impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Metered<T> {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.since_yield >= READ_SLICE { self.since_yield = 0; cx.waker().wake_by_ref(); return std::task::Poll::Pending; }
        // the socket is offered no more room than what is left of the slice, whatever size the caller's buffer is
        let room = (READ_SLICE - self.since_yield).min(buf.remaining());
        buf.initialize_unfilled_to(room);
        let mut sub = buf.take(room);
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut sub);
        let got = sub.filled().len();
        buf.advance(got);
        if r.is_ready() { self.since_yield += got; }
        r
    }
}
impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Metered<T> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<std::io::Result<usize>> { std::pin::Pin::new(&mut self.inner).poll_write(cx, b) }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> { std::pin::Pin::new(&mut self.inner).poll_flush(cx) }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> { std::pin::Pin::new(&mut self.inner).poll_shutdown(cx) }
}

/// A best-effort close frame never waits longer than this.
pub const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// What a wait on a connection ended with.
#[derive(Debug, PartialEq, Eq)]
pub enum Next<T> {
    /// A binary message (the only kind that can advance a protocol).
    Binary(Vec<u8>),
    /// The caller's own future finished (a result, a hand-off, a queued frame).
    Other(T),
    /// The peer closed, sent something that is not allowed, a write failed, or the close signal was raised.
    Closed,
    /// The step's deadline passed (also when something arrived exactly at the end: late is late).
    Expired,
}

pub struct Conn {
    ws: Ws,
    deadline: Option<Instant>,
    io_limit: Duration,
    close: Option<watch::Receiver<bool>>,
    /// a write was given up on (timeout, close signal): the socket may hold half a message, so no more is written to it
    broken: bool,
    /// a ping was read and its pong is queued in the socket but not yet known to be written. The flag lives here, not in a
    /// future: `next` can be dropped at any await (the pipe races two of them), and the next call finishes the flush first.
    pong_pending: bool,
    /// liveness mode (an open control connection): any frame received moves the deadline to now + this. A peer that is
    /// silent that long is gone; a peer that keeps sending proves it is there. Everywhere else frames never move it.
    keepalive: Option<Duration>,
}

enum Ev<T> { Expired, Closed, Extra(T), Msg(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>) }

impl Conn {
    /// `io_limit`: the longest any single write (or ping answer) may wait for the peer.
    pub fn new(ws: Ws, io_limit: Duration) -> Conn { Conn { ws, deadline: None, io_limit, close: None, broken: false, pong_pending: false, keepalive: None } }

    /// The close signal of the slot or host this connection belongs to.
    pub fn set_close(&mut self, rx: watch::Receiver<bool>) { self.close = Some(rx); }

    /// Moves the step deadline. The door calls this when a message that advances the protocol has been handled.
    pub fn step(&mut self, deadline: Option<Instant>) { self.deadline = deadline; }

    pub fn deadline(&self) -> Option<Instant> { self.deadline }

    /// Switches to liveness mode: the deadline is now + `d` and moves forward on every frame received.
    pub fn keepalive(&mut self, d: Duration) { self.keepalive = Some(d); self.deadline = Some(Instant::now() + d); }

    fn expired(&self) -> bool { self.deadline.map_or(false, |d| Instant::now() >= d) }

    /// The close signal has been raised (also when it was raised before this call).
    /// A dropped sender counts as the signal: slot and host records are removed without always sending `true` first.
    fn closed_now(&self) -> bool { self.close.as_ref().map_or(false, |r| *r.borrow() || r.has_changed().is_err()) }

    /// The longest a write may take now: the I/O limit, cut to what is left of the step.
    fn write_limit(&self) -> Duration {
        self.deadline.map_or(self.io_limit, |d| d.saturating_duration_since(Instant::now()).min(self.io_limit))
    }

    async fn closed(rx: &mut Option<watch::Receiver<bool>>) {
        match rx {
            None => std::future::pending::<()>().await,
            Some(rx) => loop { if *rx.borrow_and_update() { return; } if rx.changed().await.is_err() { return; } },
        }
    }

    /// Waits for the next binary message, the caller's `extra` future, the end of the step, or the close signal.
    /// Pings are answered inside (bounded by the step); pongs are ignored; anything else closes.
    pub async fn next<T>(&mut self, extra: impl Future<Output = T>) -> Next<T> {
        tokio::pin!(extra);
        loop {
            // checked before every poll: a read that is always ready must still meet the deadline
            if self.expired() { return Next::Expired; }
            if self.closed_now() { return Next::Closed; }
            if self.pong_pending {
                // push out the queued pong under the I/O limit, the step deadline and the close signal. Dropping this future
                // part-way is harmless: the flag stays set and the next call resumes the flush. Any exit that is not a clean
                // finish may have left half a frame in the socket, so the connection is marked broken (nothing more is written)
                let (limit, dl) = (self.io_limit, self.deadline);
                let sleep = async move { match dl { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } };
                // the caller's own future is raced here too: a stuck pong must not hold back what the caller waits for
                let end = tokio::select! {
                    r = tokio::time::timeout(limit, self.ws.flush()) => if r.map_or(false, |r| r.is_ok()) { None } else { Some((Next::Closed, true)) },
                    _ = sleep => Some((Next::Expired, true)),
                    _ = Self::closed(&mut self.close) => Some((Next::Closed, true)),
                    v = &mut extra => Some((Next::Other(v), false)),
                };
                match end {
                    Some((Next::Other(v), _)) => return if self.expired() { Next::Expired } else if self.closed_now() { Next::Closed } else { Next::Other(v) },
                    Some((n, _)) => { self.broken = true; return n; }
                    None => {
                        self.pong_pending = false;
                        if self.expired() { self.broken = true; return Next::Expired; }
                        if self.closed_now() { self.broken = true; return Next::Closed; }
                    }
                }
            }
            let dl = self.deadline;
            let ev = {
                let sleep = async move { match dl { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } };
                tokio::select! {
                    _ = sleep => Ev::Expired,
                    _ = Self::closed(&mut self.close) => Ev::Closed,
                    v = &mut extra => Ev::Extra(v),
                    m = self.ws.next() => Ev::Msg(m),
                }
            };
            // a frame that comes after the deadline was already due proves nothing: late is late, and it is not refreshed
            if let (Ev::Msg(Some(Ok(_))), Some(d)) = (&ev, self.keepalive) { if !self.expired() { self.deadline = Some(Instant::now() + d); } }
            match ev {
                Ev::Expired => return Next::Expired,
                Ev::Closed => return Next::Closed,
                Ev::Extra(v) => return if self.expired() { Next::Expired } else if self.closed_now() { Next::Closed } else { Next::Other(v) },
                Ev::Msg(m) => match m {
                    Some(Ok(Message::Binary(b))) => return if self.expired() { Next::Expired } else if self.closed_now() { Next::Closed } else { Next::Binary(b.to_vec()) },
                    // the library queued the pong; the loop top pushes it out (see `pong_pending`)
                    Some(Ok(Message::Ping(_))) => { self.pong_pending = true; tokio::task::yield_now().await; }
                    Some(Ok(Message::Pong(_))) => { tokio::task::yield_now().await; }
                    _ => return Next::Closed,
                },
            }
        }
    }

    /// Waits for the caller's `extra` future without reading the socket: used while a signature check is out. Frames the
    /// peer sends meanwhile stay in the socket's buffer for the next `next` (a peer may send its first data right after
    /// its claim); the step deadline and the close signal still end the wait, and a result that comes at or after the
    /// deadline is dropped.
    pub async fn wait_for<T>(&mut self, extra: impl Future<Output = T>) -> Next<T> {
        if self.expired() { return Next::Expired; }
        if self.closed_now() { return Next::Closed; }
        let dl = self.deadline;
        let sleep = async move { match dl { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } };
        let ev = tokio::select! {
            _ = sleep => Ev::<T>::Expired,
            _ = Self::closed(&mut self.close) => Ev::Closed,
            v = extra => Ev::Extra(v),
        };
        match ev {
            Ev::Expired => Next::Expired,
            Ev::Closed => Next::Closed,
            Ev::Extra(v) => if self.expired() { Next::Expired } else if self.closed_now() { Next::Closed } else { Next::Other(v) },
            Ev::Msg(_) => unreachable!(),
        }
    }

    /// Sends one message. False when the peer did not take it in time, the write failed, the step ended or the close
    /// signal was raised (before, or while it was written: a write that finishes after either is a failed connection).
    pub async fn send(&mut self, m: Message) -> bool {
        // a write never starts after the step ended or the close signal was raised (a timeout of zero can still finish a ready write)
        if self.broken || self.expired() || self.closed_now() { return false; }
        let limit = self.write_limit();
        let ok = tokio::select! {
            r = tokio::time::timeout(limit, self.ws.send(m)) => r.map_or(false, |r| r.is_ok()),
            _ = Self::closed(&mut self.close) => false,
        };
        let ok = ok && !self.expired() && !self.closed_now();
        if !ok { self.broken = true; }
        // a successful write is a flush: a pong that was queued went out with it
        else { self.pong_pending = false; }
        ok
    }

    /// Holds the connection until `until` (a refusal's timing floor): ends early when the close signal is raised, and does
    /// not read the socket. The step deadline does not apply: the floor is shorter than any step and must still be kept.
    pub async fn floor(&mut self, until: Instant) {
        self.deadline = None;
        let _ = self.wait_for(tokio::time::sleep_until(until)).await;
    }

    /// Best-effort normal close (code 1000, no reason), never longer than [`CLOSE_WAIT`]. A socket whose last write was
    /// given up on is just dropped: a close frame behind half a message would only wait for a peer that is not reading.
    pub async fn close(mut self) {
        // a pong still owed at the end is dropped with the socket: it must not be written after the deadline or the close signal
        if self.broken || self.pong_pending { return; }
        let _ = tokio::time::timeout(CLOSE_WAIT, self.ws.send(Message::Close(Some(CloseFrame { code: CloseCode::Normal, reason: "".into() })))).await;
    }

    /// Hands the socket to another task (the host data socket goes to the app's pipe). The deadline stays behind.
    pub fn into_ws(self) -> Ws { self.ws }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::protocol::Role;
    use tokio_tungstenite::WebSocketStream;

    async fn pair(cap: usize) -> (Conn, tokio::io::DuplexStream) {
        let (a, b) = duplex(cap);
        let ws = WebSocketStream::from_raw_socket(Metered::new(Box::new(a) as Box<dyn crate::server::Io>), Role::Server, Some(crate::server::ws_config())).await;
        (Conn::new(ws, Duration::from_secs(60)), b)
    }
    fn masked_pings(n: usize) -> Vec<u8> { let mut v = Vec::with_capacity(n * 10); for _ in 0..n { v.extend_from_slice(&[0x89, 0x84, 0, 0, 0, 0, 1, 2, 3, 4]); } v }
    fn masked_binary(payload: &[u8]) -> Vec<u8> { let mut v = vec![0x82, 0x80 | payload.len() as u8, 0, 0, 0, 0]; v.extend_from_slice(payload); v }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn buffered_pings_never_outrun_the_deadline() {
        let (mut c, mut peer) = pair(256 << 20).await;
        c.step(Some(Instant::now() + Duration::from_millis(200)));
        peer.write_all(&masked_pings(3_000_000)).await.unwrap();
        let t = std::time::Instant::now();
        // nothing is awaited for a ping, so the only thing that can end this wait is the deadline
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired);
        assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn a_blocked_ping_answer_is_bounded_by_the_step() {
        let (mut c, mut peer) = pair(64).await;
        c.step(Some(Instant::now() + Duration::from_millis(200)));
        let w = tokio::spawn(async move { let _ = peer.write_all(&masked_pings(100_000)).await; peer });
        let t = std::time::Instant::now();
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired, "a pong that cannot be written is waited for inside the read, under the deadline");
        assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
        w.abort();
    }

    #[tokio::test]
    async fn only_the_door_moves_the_deadline_and_a_binary_message_does_not() {
        let (mut c, mut peer) = pair(4096).await;
        c.step(Some(Instant::now() + Duration::from_millis(300)));
        let d0 = c.deadline();
        peer.write_all(&masked_binary(&[1, 2, 3])).await.unwrap();
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Binary(vec![1, 2, 3]));
        assert_eq!(c.deadline(), d0, "receiving moves nothing by itself");
    }

    #[tokio::test]
    async fn nothing_is_written_after_the_step_ended_or_the_close_signal_was_raised() {
        let (mut c, _peer) = pair(1 << 20).await;
        c.step(Some(Instant::now() - Duration::from_millis(1)));
        assert!(!c.send(Message::binary(vec![1u8])).await, "a ready write must not slip out after the deadline");
        c.step(None);
        assert!(c.send(Message::binary(vec![1u8])).await);
        let (tx, rx) = watch::channel(false); c.set_close(rx); tx.send(true).unwrap();
        assert!(!c.send(Message::binary(vec![2u8])).await, "nor after the close signal");
    }

    #[tokio::test]
    async fn a_dropped_close_sender_is_the_signal_too() {
        // the select picks among ready branches at random, so the frame-beats-signal order must be given many chances
        for _ in 0..40 {
            let (mut c, mut peer) = pair(4096).await;
            let (tx, rx) = watch::channel(false); c.set_close(rx);
            peer.write_all(&masked_binary(&[1])).await.unwrap();
            drop(tx);
            assert_eq!(c.next(std::future::pending::<()>()).await, Next::Closed);
            assert!(!c.send(Message::binary(vec![1u8])).await);
        }
    }

    #[tokio::test]
    async fn after_a_write_was_given_up_the_socket_is_dropped_not_closed_politely() {
        let (mut c, _peer_never_reads) = pair(64).await;
        c.step(Some(Instant::now() + Duration::from_millis(150)));
        assert!(!c.send(Message::binary(vec![0u8; 10_000])).await);
        let t = std::time::Instant::now();
        c.close().await;
        assert!(t.elapsed() < Duration::from_millis(500), "no close frame queued behind half a message: {:?}", t.elapsed());
    }

    #[tokio::test]
    async fn a_raised_close_signal_beats_a_frame_or_a_result_that_is_already_there() {
        let (mut c, mut peer) = pair(4096).await;
        let (tx, rx) = watch::channel(false); c.set_close(rx);
        peer.write_all(&masked_binary(&[1])).await.unwrap();
        tx.send(true).unwrap();
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Closed, "the buffered frame is not delivered");
        assert_eq!(c.wait_for(async { 5u8 }).await, Next::Closed, "nor a finished result");
    }

    #[tokio::test]
    async fn a_floor_is_kept_but_ends_when_the_close_signal_comes() {
        let (mut c, _peer) = pair(4096).await;
        c.step(Some(Instant::now() - Duration::from_millis(1))); // the step is over; the floor still counts
        let t = std::time::Instant::now();
        c.floor(Instant::now() + Duration::from_millis(250)).await;
        assert!(t.elapsed() >= Duration::from_millis(240), "the floor was kept: {:?}", t.elapsed());
        let (tx, rx) = watch::channel(false); c.set_close(rx);
        let h = tokio::spawn(async move { c.floor(Instant::now() + Duration::from_secs(30)).await; });
        tokio::time::sleep(Duration::from_millis(100)).await; tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), h).await.expect("the close signal ended the floor").unwrap();
    }

    #[tokio::test]
    async fn a_pong_flush_dropped_part_way_is_finished_by_the_next_call_and_nothing_is_lost() {
        use tokio::io::AsyncReadExt;
        let (mut c, mut peer) = pair(64).await;
        // fill most of the pipe so the 30-byte pong cannot be written yet
        assert!(c.send(Message::binary(vec![7u8; 40])).await);
        let mut ping = vec![0x89, 0x80 | 30, 0, 0, 0, 0]; ping.extend_from_slice(&[9u8; 30]);
        peer.write_all(&ping).await.unwrap();
        // the other future wins while the pong is stuck: this call is dropped inside the flush
        let r = c.next(async { tokio::time::sleep(Duration::from_millis(150)).await; 5u8 }).await;
        assert_eq!(r, Next::Other(5));
        assert!(c.pong_pending && !c.broken, "the pong is still owed, and the socket is intact");
        // the peer now reads: the next call completes the flush before reading anything else
        let rd = tokio::spawn(async move { let mut got = vec![0u8; 42 + 32]; peer.read_exact(&mut got).await.unwrap(); (got, peer) });
        let r = c.next(async { tokio::time::sleep(Duration::from_millis(400)).await; 6u8 }).await;
        assert_eq!(r, Next::Other(6));
        assert!(!c.pong_pending);
        let (got, _peer) = tokio::time::timeout(Duration::from_secs(5), rd).await.unwrap().unwrap();
        assert_eq!(&got[42..44], &[0x8A, 30], "a whole pong frame follows the data frame");
        assert_eq!(&got[44..], &[9u8; 30]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_endless_run_of_empty_fragments_cannot_outrun_the_deadline() {
        // a socket holds a bounded amount: the sender keeps the pipe full (64 KiB, a socket buffer's size) for as long as the
        // reader reads. Fragments that add nothing and never complete a message must still meet the deadline. How long one
        // poll runs depends on how fast the sender refills the pipe, so a slow poll gets three chances to show.
        for _ in 0..3 {
            let (mut c, mut peer) = pair(64 << 10).await;
            c.step(Some(Instant::now() + Duration::from_millis(300)));
            let w = tokio::spawn(async move {
                let (first, more) = ([0x02u8, 0x80, 0, 0, 0, 0], [0x00u8, 0x80, 0, 0, 0, 0]); // continuation frames, never final
                let mut chunk = first.to_vec();
                for _ in 0..10_000 { chunk.extend_from_slice(&more); }
                let mut more_chunk = Vec::new(); for _ in 0..10_000 { more_chunk.extend_from_slice(&more); }
                if peer.write_all(&chunk).await.is_err() { return; }
                loop { if peer.write_all(&more_chunk).await.is_err() { return; } }
            });
            let t = std::time::Instant::now();
            let r = tokio::time::timeout(Duration::from_secs(20), c.next(std::future::pending::<()>())).await.expect("the wait itself must end");
            assert_eq!(r, Next::Expired);
            assert!(t.elapsed() < Duration::from_millis(600), "ended at the deadline, not after chewing the fragments: {:?}", t.elapsed());
            w.abort();
        }
    }

    #[tokio::test]
    async fn the_read_slice_caps_what_the_socket_is_offered_not_only_what_it_returns() {
        use tokio::io::AsyncReadExt;
        // a reader that fills whatever room it is given
        struct Greedy;
        impl tokio::io::AsyncRead for Greedy {
            fn poll_read(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
                let n = buf.remaining(); buf.put_slice(&vec![7u8; n]); std::task::Poll::Ready(Ok(()))
            }
        }
        let mut m = Metered::new(Greedy);
        let mut big = vec![0u8; 128 << 10];
        let n = m.read(&mut big).await.unwrap();
        assert_eq!(n, READ_SLICE, "one read is at most the slice, although the caller offered 128 KiB");
        assert!(big[..n].iter().all(|b| *b == 7));
        // the slice is used up: the next poll yields once instead of reading, then reads again
        let n2 = tokio::time::timeout(Duration::from_secs(2), m.read(&mut big)).await.expect("it yields, it does not hang").unwrap();
        assert_eq!(n2, READ_SLICE);
    }

    #[tokio::test]
    async fn a_frame_that_comes_after_the_liveness_deadline_does_not_refresh_it() {
        let (mut c, mut peer) = pair(4096).await;
        c.keepalive(Duration::from_millis(100));
        // first the deadline passes with nothing read, then a ping is already buffered when the wait starts again
        tokio::time::sleep(Duration::from_millis(250)).await;
        peer.write_all(&[0x89, 0x80, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired);
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired, "and it stays expired");
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_that_arrives_exactly_at_the_liveness_deadline_is_late_not_a_refresh() {
        for _ in 0..60 {
            let (mut c, mut peer) = pair(4096).await;
            c.keepalive(Duration::from_millis(100));
            let d = c.deadline().unwrap();
            let w = tokio::spawn(async move { tokio::time::sleep_until(d).await; peer.write_all(&[0x89, 0x80, 0, 0, 0, 0]).await.unwrap(); peer });
            tokio::task::yield_now().await;
            let rd = tokio::spawn(async move { let r = c.next(std::future::pending::<()>()).await; (r, c) });
            let (r, _c) = rd.await.unwrap();
            assert_eq!(r, Next::Expired);
            assert!(Instant::now() < d + Duration::from_millis(50), "ended at the deadline, not a liveness time later");
            let _ = w.await;
        }
    }

    #[tokio::test]
    async fn in_liveness_mode_any_frame_moves_the_deadline_and_silence_ends_it() {
        let (mut c, mut peer) = pair(4096).await;
        c.keepalive(Duration::from_millis(400));
        let w = tokio::spawn(async move { for _ in 0..8 { tokio::time::sleep(Duration::from_millis(150)).await; let _ = peer.write_all(&[0x89, 0x80, 0, 0, 0, 0]).await; } peer });
        let t = std::time::Instant::now();
        // eight pings 150 ms apart: alive for more than the 400 ms a silent peer gets
        let r = c.next(std::future::pending::<()>()).await;
        assert_eq!(r, Next::Expired);
        let peer = w.await.unwrap();
        assert!(t.elapsed() >= Duration::from_millis(1400) && t.elapsed() < Duration::from_millis(2500), "ended 400 ms after the last frame: {:?}", t.elapsed());
        drop(peer);
    }

    #[tokio::test]
    async fn a_successful_send_pays_the_pong_that_was_owed() {
        use tokio::io::AsyncReadExt;
        let (mut c, mut peer) = pair(64).await;
        assert!(c.send(Message::binary(vec![7u8; 40])).await);
        let mut ping = vec![0x89, 0x80 | 30, 0, 0, 0, 0]; ping.extend_from_slice(&[9u8; 30]);
        peer.write_all(&ping).await.unwrap();
        assert_eq!(c.next(async { tokio::time::sleep(Duration::from_millis(100)).await; 1u8 }).await, Next::Other(1));
        assert!(c.pong_pending);
        let rd = tokio::spawn(async move { let mut sink = vec![0u8; 42 + 32 + 4]; peer.read_exact(&mut sink).await.unwrap(); (sink, peer) });
        assert!(c.send(Message::binary(vec![1u8, 2])).await, "the peer reads, so the write goes through");
        assert!(!c.pong_pending, "the write flushed the queued pong");
        let (_got, mut peer) = tokio::time::timeout(Duration::from_secs(5), rd).await.unwrap().unwrap();
        // and the normal close is written afterwards, not skipped
        c.close().await;
        let mut tail = vec![0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut tail)).await.expect("a close frame follows").unwrap();
        assert!(n >= 2 && tail[0] == 0x88, "close frame: {:?}", &tail[..n]);
    }

    #[tokio::test]
    async fn a_pong_still_owed_when_the_step_ends_is_never_written_afterwards() {
        use tokio::io::AsyncReadExt;
        let (mut c, mut peer) = pair(64).await;
        assert!(c.send(Message::binary(vec![7u8; 40])).await);
        let mut ping = vec![0x89, 0x80 | 30, 0, 0, 0, 0]; ping.extend_from_slice(&[9u8; 30]);
        peer.write_all(&ping).await.unwrap();
        assert_eq!(c.next(async { tokio::time::sleep(Duration::from_millis(100)).await; 1u8 }).await, Next::Other(1));
        assert!(c.pong_pending);
        c.step(Some(Instant::now() - Duration::from_millis(1)));
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired);
        let t = std::time::Instant::now();
        c.close().await;
        assert!(t.elapsed() < Duration::from_millis(500));
        // the pipe holds the data frame and the part of the pong that fitted before the step ended; after the peer has read that,
        // nothing more arrives (a polite close would have waited behind the full pipe: the time bound above)
        let mut all = vec![0u8; 200];
        let mut total = 0;
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(300), peer.read(&mut all)).await { total += n; if n == 0 { break; } }
        assert!(total >= 42 && total <= 64, "only what fitted in the 64-byte pipe was ever written: {total}");
    }

    #[tokio::test]
    async fn a_pong_flush_that_ends_by_deadline_or_close_leaves_the_socket_marked_broken() {
        let (mut c, mut peer) = pair(64).await;
        assert!(c.send(Message::binary(vec![7u8; 40])).await);
        let mut ping = vec![0x89, 0x80 | 30, 0, 0, 0, 0]; ping.extend_from_slice(&[9u8; 30]);
        peer.write_all(&ping).await.unwrap();
        c.step(Some(Instant::now() + Duration::from_millis(150)));
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired);
        assert!(c.broken, "a pong write was cut: no close frame is queued behind it");
    }

    #[tokio::test]
    async fn a_pong_that_cannot_be_written_ends_at_the_io_limit_even_with_no_step_deadline() {
        let (a, b) = duplex(64);
        let ws = WebSocketStream::from_raw_socket(Metered::new(Box::new(a) as Box<dyn crate::server::Io>), Role::Server, None).await;
        let mut c = Conn::new(ws, Duration::from_millis(300)); // an open control connection: no step deadline
        let mut peer = b;
        let w = tokio::spawn(async move { let _ = peer.write_all(&masked_pings(100_000)).await; peer });
        let t = std::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(10), c.next(std::future::pending::<()>())).await.expect("the wait ended");
        assert_eq!(r, Next::Closed);
        assert!(t.elapsed() >= Duration::from_millis(250) && t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        w.abort();
    }

    // ---- two things becoming ready at the same instant, made exact with paused time -------------------------------------
    // With the clock paused, a timer and the thing it races fire in the same step. The select then picks either at random,
    // so each case runs many times; the checks after the select must make the answer the same whichever it picked.

    #[tokio::test(start_paused = true)]
    async fn a_result_that_is_ready_exactly_at_the_deadline_is_expired() {
        for _ in 0..60 {
            let (mut c, _peer) = pair(4096).await;
            let d = Instant::now() + Duration::from_millis(100);
            c.step(Some(d));
            assert_eq!(c.next(async move { tokio::time::sleep_until(d).await; 1u8 }).await, Next::Expired, "next");
            c.step(Some(Instant::now() + Duration::from_millis(100)));
            let d = c.deadline().unwrap();
            assert_eq!(c.wait_for(async move { tokio::time::sleep_until(d).await; 1u8 }).await, Next::Expired, "wait_for");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_that_arrives_exactly_at_the_deadline_is_expired() {
        for _ in 0..60 {
            let (mut c, mut peer) = pair(4096).await;
            let d = Instant::now() + Duration::from_millis(100);
            c.step(Some(d));
            let w = tokio::spawn(async move { tokio::time::sleep_until(d).await; peer.write_all(&masked_binary(&[1])).await.unwrap(); peer });
            tokio::task::yield_now().await; // the writer's timer is registered first, the reader's second
            let rd = tokio::spawn(async move { let r = c.next(std::future::pending::<()>()).await; (r, c) });
            let (r, _c) = rd.await.unwrap();
            assert_eq!(r, Next::Expired);
            let _ = w.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_that_finishes_exactly_at_the_deadline_is_a_failed_connection() {
        for _ in 0..60 {
            let (mut c, mut peer) = pair(4096).await; // room for most of the message: one read at the deadline lets the rest through
            let d = Instant::now() + Duration::from_millis(100);
            c.step(Some(d));
            let r = tokio::spawn(async move { tokio::time::sleep_until(d).await; let mut sink = vec![0u8; 20_000]; let _ = tokio::io::AsyncReadExt::read(&mut peer, &mut sink).await; peer });
            tokio::task::yield_now().await; // the reader's timer is registered first, the writer's second
            let wr = tokio::spawn(async move { let ok = c.send(Message::binary(vec![0u8; 5_000])).await; (ok, c) });
            let (ok, _c) = wr.await.unwrap();
            assert!(!ok, "the write finished at the deadline: late is late");
            r.abort();
        }
    }

    #[tokio::test]
    async fn a_ping_is_answered_with_a_pong_and_moves_nothing() {
        let (mut c, mut peer) = pair(4096).await;
        c.step(Some(Instant::now() + Duration::from_secs(5)));
        let d0 = c.deadline();
        peer.write_all(&[0x89, 0x81, 0, 0, 0, 0, 42]).await.unwrap();
        peer.write_all(&masked_binary(&[1])).await.unwrap();
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Binary(vec![1]));
        let mut got = [0u8; 3]; tokio::io::AsyncReadExt::read_exact(&mut peer, &mut got).await.unwrap();
        assert_eq!(got, [0x8a, 0x01, 42], "pong with the same payload");
        assert_eq!(c.deadline(), d0);
    }

    #[tokio::test]
    async fn waiting_for_a_result_does_not_read_the_socket_and_keeps_the_frames() {
        let (mut c, mut peer) = pair(4096).await;
        c.step(Some(Instant::now() + Duration::from_secs(5)));
        peer.write_all(&masked_binary(&[5, 6])).await.unwrap();
        assert_eq!(c.wait_for(async { tokio::time::sleep(Duration::from_millis(50)).await; 3u8 }).await, Next::Other(3));
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Binary(vec![5, 6]), "the frame sent meanwhile was kept");
        c.step(Some(Instant::now() + Duration::from_millis(50)));
        assert_eq!(c.wait_for(async { tokio::time::sleep(Duration::from_millis(400)).await; 1u8 }).await, Next::Expired);
        let (tx, rx) = watch::channel(false); c.set_close(rx); c.step(None); tx.send(true).unwrap();
        assert_eq!(c.wait_for(std::future::pending::<()>()).await, Next::Closed);
    }

    #[tokio::test]
    async fn a_message_that_arrives_after_the_deadline_is_expired_not_delivered() {
        let (mut c, mut peer) = pair(4096).await;
        c.step(Some(Instant::now() - Duration::from_millis(1)));
        peer.write_all(&masked_binary(&[9])).await.unwrap();
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Expired);
    }

    #[tokio::test]
    async fn the_callers_future_wins_when_it_is_first_and_late_results_expire() {
        let (mut c, _peer) = pair(4096).await;
        c.step(Some(Instant::now() + Duration::from_secs(5)));
        assert_eq!(c.next(async { 7u8 }).await, Next::Other(7));
        c.step(Some(Instant::now() + Duration::from_millis(50)));
        assert_eq!(c.next(async { tokio::time::sleep(Duration::from_millis(400)).await; 1u8 }).await, Next::Expired);
    }

    #[tokio::test]
    async fn the_close_signal_ends_a_wait_and_a_blocked_write() {
        let (mut c, _peer_never_reads) = pair(64).await;
        let (tx, rx) = watch::channel(false);
        c.set_close(rx);
        let h = tokio::spawn(async move { let ok = c.send(Message::binary(vec![0u8; 10_000])).await; (ok, c) });
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(true).unwrap();
        let (ok, mut c) = tokio::time::timeout(Duration::from_secs(5), h).await.expect("the write ended on the signal").unwrap();
        assert!(!ok);
        assert_eq!(c.next(std::future::pending::<()>()).await, Next::Closed, "an already raised signal ends a read at once");
    }

    #[tokio::test]
    async fn a_write_to_a_peer_that_stopped_reading_ends_at_the_step_deadline() {
        let (mut c, _peer_never_reads) = pair(64).await;
        c.step(Some(Instant::now() + Duration::from_millis(200)));
        let t = std::time::Instant::now();
        assert!(!c.send(Message::binary(vec![0u8; 10_000])).await);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn the_final_close_frame_cannot_hold_a_task_forever() {
        let (mut c, _peer_never_reads) = pair(64).await;
        c.ws.feed(Message::binary(vec![0u8; 10_000])).await.ok();
        let t = std::time::Instant::now();
        tokio::time::timeout(CLOSE_WAIT + Duration::from_secs(3), c.close()).await.expect("close is bounded");
        assert!(t.elapsed() < CLOSE_WAIT + Duration::from_secs(2));
    }
}
