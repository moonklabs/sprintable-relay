//! Mailbox memory (spec §1.9 B.7): the real allocations, not the model's own count. A counting global allocator measures
//! what the process holds; the model (`bytes_in_use`) must not be below it, and an allocation that fails must make a put answer
//! `full` with the table untouched. This file is its own test binary, so the allocator only sees these tests (run one at a time).

use relay_core::mailbox::{Config, Mailbox, PutDeny, Take};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Mutex;

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);
thread_local! {
    /// allocations of a size above this fail on THIS thread while it is set (0 = off): an injected "out of memory". Per thread, so the
    /// test harness's own allocations on other threads are never refused.
    static FAIL_ABOVE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
fn fail_above(n: usize) { FAIL_ABOVE.with(|f| f.set(n)); }
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = FAIL_ABOVE.with(|f| f.get());
        if f != 0 && l.size() > f { return std::ptr::null_mut(); }
        let p = unsafe { System.alloc(l) };
        if !p.is_null() { LIVE.fetch_add(l.size() as isize, Ordering::Relaxed); }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { System.dealloc(p, l) }; LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed); }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let f = FAIL_ABOVE.with(|f| f.get());
        if f != 0 && new > f { return std::ptr::null_mut(); }
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() { LIVE.fetch_add(new as isize - l.size() as isize, Ordering::Relaxed); }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const T0: u64 = 1_000_000;
fn live() -> isize { LIVE.load(Ordering::Relaxed) }
fn key(i: u32) -> ([u8; 16], [u8; 32]) { let mut n = [0u8; 16]; n[..4].copy_from_slice(&i.to_be_bytes()); let mut h = [0u8; 32]; h[..4].copy_from_slice(&(i / 2).to_be_bytes()); (n, h) }

#[test]
fn what_the_process_holds_is_within_the_model_and_the_model_within_the_budget() {
    let _g = ONE_AT_A_TIME.lock().unwrap();
    let before = live();
    let mut m = Mailbox::new(Config::new(2048));
    let big = vec![7u8; 1024];
    for round in 0..4u32 {
        let now = T0 + 120_000 * round as u64;
        m.sweep(now);
        for i in 0..2048u32 {
            let (n, h) = key(i + 10_000 * round);
            m.put(now, n, [1; 16], &big, h, now + 120_000, 1_000 + i as u64, 100_000 + (i / 50) as u64).unwrap();
        }
        let held = (live() - before) as usize;
        assert!(held <= m.bytes_in_use(), "round {round}: the process holds {held} bytes, the model says {}", m.bytes_in_use());
        // the model is also not wildly above the truth (it is a bound, not a guess): within 10 %
        assert!(m.bytes_in_use() as f64 <= held as f64 * 1.10 + 4096.0, "model {} vs real {held}", m.bytes_in_use());
        assert!(m.bytes_in_use() <= 5 * 1024 * 1024, "{} bytes", m.bytes_in_use());
        eprintln!("round {round}: real {held} B · model {} B", m.bytes_in_use());
    }
    // a taken blob gives its memory back
    let (n, _) = key(2047 + 30_000);
    assert!(matches!(m.take(T0 + 120_000 * 3 + 1, &n, &[1; 16]), Take::Hit(_)));
    drop(m);
    drop(big);
    // the 1.6 MiB of tables and every blob are back (a few hundred bytes of the harness's own buffers may have appeared)
    assert!((live() - before).abs() < 2048, "everything is given back: {}", live() - before);
}

#[test]
fn a_failed_blob_allocation_answers_full_and_leaves_the_table_alone() {
    let _g = ONE_AT_A_TIME.lock().unwrap();
    let mut m = Mailbox::new(Config::new(64));
    let (n1, h1) = key(1);
    m.put(T0, n1, [1; 16], b"kept", h1, T0 + 120_000, 1, 1).unwrap();
    let (bytes, len) = (m.bytes_in_use(), m.len());
    let (n2, h2) = key(2);
    let blob = vec![9u8; 1024]; // made before the injection: only the mailbox's own copy may fail
    fail_above(100); // the next 1024-byte copy cannot be had
    let r = m.put(T0, n2, [2; 16], &blob, h2, T0 + 120_000, 2, 2);
    fail_above(0);
    assert_eq!(r, Err(PutDeny::Full));
    assert_eq!((m.len(), m.bytes_in_use()), (len, bytes));
    assert_eq!(m.take(T0 + 1, &n1, &[1; 16]), Take::Hit(b"kept".to_vec()));
    assert_eq!(m.take(T0 + 1, &n2, &[2; 16]), Take::Miss, "nothing of the failed put is in the table");
    // and the same put works once memory is back
    m.put(T0, n2, [2; 16], &blob, h2, T0 + 120_000, 2, 2).unwrap();
}

#[test]
fn tables_that_cannot_be_sized_at_start_turn_the_mailbox_off_instead_of_aborting() {
    let _g = ONE_AT_A_TIME.lock().unwrap();
    fail_above(1000); // none of the four tables can be had
    let mut m = Mailbox::new(Config::new(2048));
    fail_above(0);
    assert!(m.memory_off() && m.disabled());
    let (n, h) = key(1);
    assert_eq!(m.put(T0, n, [1; 16], b"x", h, T0 + 120_000, 1, 1), Err(PutDeny::Disabled));
    assert_eq!(m.len(), 0);
}
