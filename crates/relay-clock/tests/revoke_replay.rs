//! Spec §5 (R6-M2): replaying a revocation for a key that is still revoked writes nothing and does not extend it; a key
//! whose revocation has ended is written again (one live and at most one ended record per key).
use relay_clock::*;
use std::cell::Cell;
use std::rc::Rc;

struct Counting { inner: MemDisk, puts: Rc<Cell<u32>> }
impl Durable for Counting {
    fn hwm(&self) -> Option<i64> { self.inner.hwm() }
    fn set_hwm(&mut self, v: i64) { self.inner.set_hwm(v) }
    fn records(&self) -> Vec<(u128, i64)> { self.inner.records() }
    fn put_plain(&mut self, k: u128, u: i64) { self.puts.set(self.puts.get() + 1); self.inner.put_plain(k, u) }
    fn remove(&mut self, k: u128) { self.inner.remove(k) }
    fn get(&self, k: u128) -> Option<i64> { self.inner.get(k) }
}

fn started(puts: Rc<Cell<u32>>) -> RevClock<Counting> {
    let t0 = 1_000_000 * SEC;
    RevClock::start(Counting { inner: MemDisk::default(), puts }, 0, t0, true)
}

#[test]
fn a_replayed_revocation_writes_nothing_and_does_not_move_the_expiry() {
    let puts = Rc::new(Cell::new(0));
    let mut c = started(puts.clone());
    let first = c.revoke(10 * SEC, 7).expect("accepted");
    assert_eq!(puts.get(), 1);
    for i in 1..=50 { assert_eq!(c.revoke((10 + i * 3600) * SEC, 7), Some(first), "answered with the stored expiry"); }
    assert_eq!(puts.get(), 1, "fifty replays, still one record written");
    assert_eq!(c.disk.get(7), Some(first), "the expiry did not move");
}

#[test]
fn a_key_whose_revocation_has_ended_is_written_again() {
    let puts = Rc::new(Cell::new(0));
    let mut c = started(puts.clone());
    let first = c.revoke(10 * SEC, 7).unwrap();
    let later = (first / SEC + 10) * SEC - 0; // after the stored expiry, on the relay's own clock
    let again = c.revoke(later, 7).unwrap();
    assert!(again > first);
    assert_eq!(puts.get(), 2);
}

#[test]
fn an_expiry_that_does_not_fit_is_refused_not_wrapped() {
    use relay_clock::{RevClock, REV_LIFE};
    let mut c = RevClock::start(MemDisk::default(), 0, i64::MAX - REV_LIFE + 1, true);
    assert_eq!(c.revoke(0, 1), None);
    let mut ok = RevClock::start(MemDisk::default(), 0, i64::MAX - REV_LIFE, true);
    assert_eq!(ok.revoke(0, 1), Some(i64::MAX));
}

#[test]
fn a_record_whose_grace_end_does_not_fit_is_kept_not_wrapped_and_not_deleted() {
    use relay_clock::{RevClock, REV_LIFE};
    // until = i64::MAX: until + MARGIN does not fit. A debug build used to panic in tick; a release build wrapped, deleted the live record
    // and let a revoked grant through.
    let wall = i64::MAX - REV_LIFE;
    let mut c = RevClock::start(MemDisk::default(), 0, wall, true);
    assert_eq!(c.revoke(0, 7), Some(i64::MAX));
    c.tick(60 * SEC, wall + 60 * SEC, true);
    c.tick(3600 * SEC, wall + 3600 * SEC, true);
    assert!(!c.deliver(3600 * SEC, 7, i64::MAX), "the revoked key must stay refused after ticks");
}
