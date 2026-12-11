//! The file-backed revocation store (spec §5): format, recovery, fail-closed, size cap, whole-file deletion order.
#![cfg(unix)]
use relay_clock::file_disk::{day_name, FileDisk, OpenError, Step, HEADER, REC};
use relay_clock::{Durable, RevClock, MARGIN, REV_LIFE, SEC};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

static N: AtomicU32 = AtomicU32::new(0);
struct Dir(PathBuf);
impl Dir {
    fn new() -> Dir {
        let p = std::env::temp_dir().join(format!("relay-fd-{}-{}", std::process::id(), N.fetch_add(1, SeqCst)));
        let _ = std::fs::remove_dir_all(&p);
        Dir(p)
    }
}
impl Drop for Dir { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

const DAY: i64 = 86_400_000;
const T0: i64 = 1_800_000_000_000; // a Tuesday in 2027, UTC midnight + some
fn open(d: &Dir) -> FileDisk { FileDisk::open(&d.0, 80_000_000).unwrap() }
fn files(d: &Dir) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(&d.0).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().into_string().unwrap()).filter(|n| n.starts_with("revoke-")).collect();
    v.sort(); v
}

#[test]
fn day_files_are_named_for_the_utc_day() {
    assert_eq!(day_name(0), "19700101");
    assert_eq!(day_name(1_700_000_000_000), "20231114");
    assert_eq!(day_name(951_782_400_000), "20000229"); // a leap day
    assert_eq!(day_name(951_782_400_000 + DAY - 1), "20000229");
    assert_eq!(day_name(951_782_400_000 + DAY), "20000301");
    assert_eq!(day_name(-1), "19691231");
}

#[test]
fn what_was_put_and_synced_is_there_after_a_reopen_and_the_file_has_the_spec_layout() {
    let d = Dir::new();
    { let mut f = open(&d); f.set_hwm(T0); assert!(f.put(7, T0 + REV_LIFE, T0)); assert!(f.put(u128::MAX, T0 + 5, T0 + DAY)); }
    let f = open(&d);
    assert_eq!(f.get(7), Some(T0 + REV_LIFE));
    assert_eq!(f.get(u128::MAX), Some(T0 + 5));
    assert_eq!(f.hwm(), Some(T0));
    assert_eq!(files(&d), vec![format!("revoke-{}.bin", day_name(T0)), format!("revoke-{}.bin", day_name(T0 + DAY))]);
    let b = std::fs::read(d.0.join(&files(&d)[0])).unwrap();
    assert_eq!(&b[..8], &HEADER); assert_eq!(b.len(), 8 + REC);
    assert_eq!(&b[8..24], &7u128.to_be_bytes()); assert_eq!(&b[24..32], &((T0 + REV_LIFE) as u64).to_be_bytes());
}

#[test]
fn the_directory_has_one_owner() {
    let d = Dir::new(); let _a = open(&d);
    assert!(matches!(FileDisk::open(&d.0, 1 << 20), Err(OpenError::Locked)));
}

fn seeded(d: &Dir, n: u128) { let mut f = open(d); f.set_hwm(T0); for k in 0..n { assert!(f.put(k + 1, T0 + REV_LIFE + k as i64, T0)); } }

#[test]
fn a_torn_tail_and_trailing_zero_records_are_cut_off_and_nothing_acknowledged_is_lost() {
    for tail in [vec![1u8; 5], vec![9u8; 31], vec![0u8; 32], vec![0u8; 64], { let mut v = vec![0u8; 32]; v.extend([3u8; 7]); v }] {
        let d = Dir::new(); seeded(&d, 3);
        let p = d.0.join(&files(&d)[0]);
        let mut b = std::fs::read(&p).unwrap(); b.extend(&tail); std::fs::write(&p, &b).unwrap();
        let mut f = open(&d);
        for k in 0..3u128 { assert_eq!(f.get(k + 1), Some(T0 + REV_LIFE + k as i64), "tail {tail:?}"); }
        assert_eq!(std::fs::metadata(&p).unwrap().len(), (8 + 3 * REC) as u64, "tail {tail:?} not cut");
        assert!(f.put(99, T0 + REV_LIFE, T0)); // appending again lands on a record boundary
        drop(f);
        assert_eq!(open(&d).get(99), Some(T0 + REV_LIFE));
    }
}

#[test]
fn an_empty_or_header_only_file_is_an_empty_file() {
    for head in [0usize, 3, 8] {
        let d = Dir::new(); seeded(&d, 1);
        let p = d.0.join(format!("revoke-{}.bin", day_name(T0 + DAY)));
        std::fs::write(&p, &HEADER[..head]).unwrap();
        let f = open(&d);
        assert_eq!(f.records().len(), 1, "head {head}");
        assert_eq!(std::fs::read(&p).unwrap(), HEADER.to_vec(), "head {head}");
    }
}

#[test]
fn damage_that_could_hide_an_acknowledged_revocation_refuses_to_start() {
    // wrong header
    let d = Dir::new(); seeded(&d, 2); let p = d.0.join(&files(&d)[0]);
    let good = std::fs::read(&p).unwrap();
    let mut b = good.clone(); b[0] ^= 1; std::fs::write(&p, &b).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 1 << 20), Err(OpenError::BadHeader(_))));
    // a flipped byte in the first (middle) record
    let mut b = good.clone(); b[8 + 3] ^= 1; std::fs::write(&p, &b).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 1 << 20), Err(OpenError::BadRecord { index: 0, .. })));
    // a damaged last record that is not all zero (a full-length irregular tail)
    let mut b = good.clone(); let n = b.len(); b[n - 1] ^= 1; std::fs::write(&p, &b).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 1 << 20), Err(OpenError::BadRecord { index: 1, .. })));
    std::fs::write(&p, &good).unwrap();
    // hwm file damaged or missing next to existing record files
    let h = d.0.join("clock.hwm"); let hb = std::fs::read(&h).unwrap();
    let mut x = hb.clone(); x[10] ^= 1; std::fs::write(&h, &x).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 1 << 20), Err(OpenError::BadHwm(_))));
    std::fs::remove_file(&h).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 1 << 20), Err(OpenError::MissingHwm)));
    std::fs::write(&h, &hb).unwrap();
    assert!(FileDisk::open(&d.0, 1 << 20).is_ok());
}

#[test]
fn every_failing_step_fails_closed_and_never_loses_an_acknowledged_record() {
    for step in [Step::Create, Step::HeaderWrite, Step::HeaderSync, Step::DirSync, Step::AppendWrite, Step::AppendSync] {
        for torn in [None, Some(11usize)] {
            if torn.is_some() && step != Step::AppendWrite { continue; }
            let d = Dir::new(); let mut f = open(&d); f.set_hwm(T0);
            assert!(f.put(1, T0 + REV_LIFE, T0), "{step:?}"); // an acknowledged record on today's file
            // the failing put goes to a NEW day for the file-creating steps and to today's file for the append steps
            let now = if matches!(step, Step::AppendWrite | Step::AppendSync) { T0 } else { T0 + DAY };
            match torn { Some(n) => f.inject_torn_append(n), None => f.inject(step, 0) }
            assert!(!f.put(2, T0 + REV_LIFE, now), "{step:?} said stored after failing");
            assert!(f.failed().is_some(), "{step:?} did not fail closed");
            assert!(!f.put(3, T0 + REV_LIFE, now), "{step:?}: a failed disk accepted a record");
            f.retry();
            assert!(f.failed().is_none(), "{step:?}: retry did not recover");
            assert!(f.put(4, T0 + REV_LIFE, now), "{step:?}");
            drop(f);
            let g = open(&d);
            assert_eq!(g.get(1), Some(T0 + REV_LIFE), "{step:?} lost an acknowledged record");
            assert_eq!(g.get(4), Some(T0 + REV_LIFE), "{step:?}");
            assert_eq!(g.get(3), None, "{step:?}");
            assert!(g.get(2).is_none() || g.get(2) == Some(T0 + REV_LIFE)); // never acknowledged: may or may not have reached the disk
        }
    }
}

#[test]
fn a_full_directory_refuses_the_new_revocation_without_failing_the_disk() {
    let d = Dir::new(); let mut f = FileDisk::open(&d.0, (8 + 2 * REC) as u64).unwrap();
    assert!(f.put(1, T0 + REV_LIFE, T0)); assert!(f.put(2, T0 + REV_LIFE, T0));
    assert!(!f.put(3, T0 + REV_LIFE, T0)); assert!(f.failed().is_none());
    assert!(!f.put(4, T0 + REV_LIFE, T0 + DAY), "a new day file needs its header too");
    assert_eq!(f.total_bytes(), (8 + 2 * REC) as u64);
}

#[test]
fn a_file_is_deleted_whole_only_after_its_latest_expiry_plus_the_margin_and_a_durable_hwm() {
    let d = Dir::new(); let mut f = open(&d);
    // one file; the LATER record expires first, the earlier-written one last (T0+5000): the file may go only after the latest
    assert!(f.put(2, T0 + 5000, T0)); assert!(f.put(1, T0 + 1000, T0));
    let end = T0 + 5000 + MARGIN;
    f.set_hwm(end); // the hwm is already past everything: only the expiry + margin rule can keep the file now
    f.collect(T0 + 1000 + MARGIN); assert_eq!(files(&d).len(), 1, "deleted at the expiry of the earliest-expiring record");
    f.collect(end - 1); assert_eq!(files(&d).len(), 1, "deleted before the latest expiry + margin");
    let d2 = Dir::new(); let mut g = open(&d2); assert!(g.put(1, T0 + 5000, T0)); g.set_hwm(T0);
    g.collect(end); assert_eq!(files(&d2).len(), 1, "deleted although the durable hwm is behind safe_now");
    f.collect(end);
    assert!(files(&d).is_empty()); assert_eq!(f.total_bytes(), 0);
    // a failing unlink fails closed and the file stays
    let d = Dir::new(); let mut f = open(&d); assert!(f.put(1, T0 + 1000, T0)); f.set_hwm(T0 + 1000 + MARGIN);
    f.inject(Step::Unlink, 0); f.collect(T0 + 1000 + MARGIN);
    assert_eq!(f.failed(), Some("unlink")); assert_eq!(files(&d).len(), 1);
}

#[test]
fn an_hwm_that_cannot_be_written_fails_closed_and_the_old_value_stays() {
    for step in [Step::HwmWrite, Step::HwmSync, Step::HwmRename] {
        let d = Dir::new(); let mut f = open(&d); f.set_hwm(T0);
        f.inject(step, 0); f.set_hwm(T0 + 60_000);
        assert!(f.failed().is_some(), "{step:?}"); assert_eq!(f.hwm(), Some(T0), "{step:?}: memory ran ahead of the disk");
        // the file on disk is still a whole, valid hwm file (the replacement is atomic: a failed one never leaves a torn file)
        assert_eq!(std::fs::read(d.0.join("clock.hwm")).unwrap().len(), 24, "{step:?}: clock.hwm is torn");
        // the retry writes the mark that was meant (a rename may already have happened), never the older one
        f.retry(); assert!(f.failed().is_none(), "{step:?}"); assert_eq!(f.hwm(), Some(T0 + 60_000), "{step:?}");
        drop(f); assert_eq!(open(&d).hwm(), Some(T0 + 60_000), "{step:?}");
    }
}

#[test]
fn the_clock_answers_204_only_for_a_stored_record_and_goes_dark_while_the_disk_has_failed() {
    let d = Dir::new();
    let mut c = RevClock::start(open(&d), 0, T0, true);
    let u = c.revoke(1000, 42).expect("a healthy disk stores it");
    assert!(!c.deliver(1000, 42, u + 1), "a revoked key is not delivered");
    let ok_exp = T0 + 10 * 60 * SEC;
    assert!(c.deliver(1000, 7, ok_exp), "an unrevoked key is");
    // the next append fails at fsync: no 204 · no push at all · every later revocation is refused
    c.disk_mut().inject(Step::AppendSync, 0);
    assert_eq!(c.revoke(2000, 43), None);
    assert!(c.disk_mut().failed().is_some());
    assert!(!c.deliver(2000, 7, ok_exp), "push stays off while the disk has failed");
    assert_eq!(c.revoke(2500, 44), None);
    // one new attempt per 30 s: not before, then it recovers
    c.tick(2000 + 29 * SEC, T0 + 2000 + 29 * SEC, true);
    assert!(c.disk_mut().failed().is_none() == false, "retried before 30 s");
    c.tick(2000 + 31 * SEC, T0 + 2000 + 31 * SEC, true);
    assert!(c.disk_mut().failed().is_none(), "no retry after 30 s");
    assert!(c.deliver(40 * SEC, 7, ok_exp));
    let u2 = c.revoke(40 * SEC, 45).expect("stored again");
    // restart: the acknowledged ones are there, the refused ones were never answered 204
    drop(c);
    let c = RevClock::start(open(&d), 0, T0 + 50 * SEC, true);
    let mut c = c;
    assert_eq!(c.revoke(50 * SEC, 42), Some(u));
    assert_eq!(c.revoke(50 * SEC, 45), Some(u2));
}

// A disk that says "failed" but still accepts writes: the clock's own gates must hold on their own (two layers, each tested alone).
struct Liar { inner: relay_clock::MemDisk, bad: std::rc::Rc<std::cell::Cell<bool>>, hwm_write_fails: std::rc::Rc<std::cell::Cell<bool>> }
impl Durable for Liar {
    fn hwm(&self) -> Option<i64> { self.inner.hwm() }
    fn set_hwm(&mut self, v: i64) { if self.hwm_write_fails.get() { self.bad.set(true); } else { self.inner.set_hwm(v) } }
    fn records(&self) -> Vec<(u128, i64)> { self.inner.records() }
    fn put_plain(&mut self, k: u128, u: i64) { self.inner.put_plain(k, u) }
    fn remove(&mut self, k: u128) { self.inner.remove(k) }
    fn get(&self, k: u128) -> Option<i64> { self.inner.get(k) }
    fn failed(&self) -> Option<&'static str> { self.bad.get().then_some("test") }
}
fn liar() -> (Liar, std::rc::Rc<std::cell::Cell<bool>>) { let (l, bad, _) = liar3(); (l, bad) }
fn liar3() -> (Liar, std::rc::Rc<std::cell::Cell<bool>>, std::rc::Rc<std::cell::Cell<bool>>) {
    let bad = std::rc::Rc::new(std::cell::Cell::new(false)); let h = std::rc::Rc::new(std::cell::Cell::new(false));
    (Liar { inner: Default::default(), bad: bad.clone(), hwm_write_fails: h.clone() }, bad, h)
}

#[test]
fn the_clock_refuses_new_revocations_while_the_disk_reports_failure_even_if_the_disk_would_accept() {
    let (disk, bad) = liar();
    let mut c = RevClock::start(disk, 0, T0, true);
    assert!(c.revoke(1000, 1).is_some());
    bad.set(true);
    assert_eq!(c.revoke(2000, 2), None);
    assert_eq!(c.disk_mut().get(2), None, "the refused key must not have been written");
}

#[test]
fn nothing_is_removed_while_the_disk_reports_failure() {
    let (disk, bad) = liar();
    let mut c = RevClock::start(disk, 0, T0, true);
    c.tick(60 * SEC, T0 + 60 * SEC, true);
    let u = c.revoke(61 * SEC, 1).unwrap();
    let due = (u - T0) + MARGIN; // from here on a healthy tick removes the record
    let mut t = 120 * SEC;
    while t < due - 6 * 3_600_000 { c.tick(t, T0 + t, true); t += 6 * 3_600_000; }
    assert!(c.disk_mut().get(1).is_some(), "setup: not due yet");
    bad.set(true);
    c.tick(due + 1000, T0 + due + 1000, true);
    assert!(c.disk_mut().get(1).is_some(), "a record was removed while the disk reported failure");
    bad.set(false);
    c.tick(due + 2000, T0 + due + 2000, true);
    assert!(c.disk_mut().get(1).is_none(), "setup: a healthy tick removes it");
}

#[test]
fn a_record_is_not_removed_when_the_hwm_write_that_must_come_first_fails() {
    let (disk, _bad, hwm_fails) = liar3();
    let mut c = RevClock::start(disk, 0, T0, true);
    c.tick(60 * SEC, T0 + 60 * SEC, true);
    let u = c.revoke(61 * SEC, 1).unwrap();
    let due = (u - T0) + MARGIN;
    let mut t = 120 * SEC;
    while t < due - 6 * 3_600_000 { c.tick(t, T0 + t, true); t += 6 * 3_600_000; }
    hwm_fails.set(true); // the durable hwm cannot be advanced: the record that is due must stay (I2)
    c.tick(due + 1000, T0 + due + 1000, true);
    assert!(c.disk_mut().get(1).is_some(), "removed although hwm >= safe_now is not durable");
}

// The spec's core property: a revocation is on the disk BEFORE the caller answers 204. `put` may only return true after the record was
// written and then synced, in that order; the clock mark is written, synced, renamed, and the directory synced, in that order. The disk
// code records every step it reaches, so a change that drops or reorders a step shows here. (That the step really ends in `fdatasync`
// is checked on Linux with strace in the whole-code review, not here: it is not observable in-process.)
#[test]
fn a_put_that_returns_true_wrote_the_record_and_then_synced_it_and_a_new_file_got_its_header_and_directory_synced_first() {
    let d = Dir::new();
    let mut f = open(&d);
    f.clear_trace();
    assert!(f.put(1, T0 + REV_LIFE, T0)); // first record of a new day file
    assert_eq!(f.trace(), &[Step::Create, Step::HeaderWrite, Step::HeaderSync, Step::DirSync, Step::AppendWrite, Step::AppendSync]);
    f.clear_trace();
    assert!(f.put(2, T0 + REV_LIFE, T0 + 1)); // the same day file
    assert_eq!(f.trace(), &[Step::AppendWrite, Step::AppendSync]);
    f.clear_trace();
    assert!(f.put(3, T0 + REV_LIFE, T0 + DAY)); // the next day: a new file again
    assert_eq!(f.trace(), &[Step::Create, Step::HeaderWrite, Step::HeaderSync, Step::DirSync, Step::AppendWrite, Step::AppendSync]);
}

#[test]
fn the_clock_mark_is_written_synced_renamed_and_the_directory_synced_in_that_order() {
    let d = Dir::new();
    let mut f = open(&d);
    f.clear_trace();
    f.set_hwm(T0);
    assert_eq!(f.trace(), &[Step::HwmWrite, Step::HwmSync, Step::HwmRename, Step::DirSync]);
}

#[test]
fn a_put_whose_sync_failed_answers_false_and_the_trace_stops_at_the_sync() {
    let d = Dir::new();
    let mut f = open(&d);
    assert!(f.put(1, T0 + REV_LIFE, T0));
    f.clear_trace();
    f.inject(Step::AppendSync, 0);
    assert!(!f.put(2, T0 + REV_LIFE, T0 + 1));
    assert_eq!(f.trace(), &[Step::AppendWrite, Step::AppendSync]);
}

// ---- codex round 1 on this PR ------------------------------------------------------------------------------------------------------

#[test]
fn a_first_clock_mark_that_cannot_be_written_keeps_the_relay_closed_and_nothing_panics() {
    // HIGH: begin() went NORMAL with no mark on the disk; the next tick unwrapped the missing mark.
    let d = Dir::new();
    let mut disk = open(&d);
    disk.inject(Step::HwmWrite, 0);
    let mut c = RevClock::start(disk, 0, T0, true);
    assert!(!c.push && c.reject_new, "closed while the first mark is not durable");
    assert_eq!(c.revoke(1000, 1), None);
    assert!(!c.deliver(1000, 2, T0 + 3600 * SEC), "nothing is delivered without a durable mark");
    c.tick(60 * SEC, T0 + 60 * SEC, true); // must not panic
    c.tick(120 * SEC, T0 + 120 * SEC, true);
    c.tick(180 * SEC, T0 + 180 * SEC, true);
    assert!(c.hwm().is_some(), "the retry wrote the mark");
    assert!(c.admission_open());
    let u = c.revoke(190 * SEC, 1).expect("after the disk came back");
    assert!(!c.deliver(190 * SEC, 1, u + 1));
}

#[test]
fn a_time_whose_year_has_not_four_digits_is_refused_not_written_under_a_name_that_cannot_be_read_back() {
    // HIGH: `revoke-100000101.bin` was ignored after a restart, reviving the key.
    use relay_clock::file_disk::day_name_checked;
    let d = Dir::new(); let mut f = open(&d);
    assert_eq!(day_name_checked(253_402_300_799_999).as_deref(), Some("99991231"));
    assert_eq!(day_name_checked(253_402_300_800_000), None); // 10000-01-01
    assert_eq!(day_name_checked(-62_135_596_800_000).as_deref(), Some("00010101"));
    assert_eq!(day_name_checked(-62_135_596_800_001).as_deref(), Some("00001231")); // year 0 is a valid four-digit year
    assert_eq!(day_name_checked(-62_167_219_200_000).as_deref(), Some("00000101"));
    assert_eq!(day_name_checked(-62_167_219_200_001), None); // year -1
    f.set_hwm(T0);
    assert!(!f.put(5, 1, 253_402_300_800_000), "refused");
    assert!(f.failed().is_none(), "a time that cannot be named is a refusal, not a failed disk");
    assert!(f.put(6, 1, 253_402_300_799_999));
    drop(f);
    assert_eq!(open(&d).get(6), Some(1), "what was written reads back");
    assert!(files(&d).iter().all(|n| n.len() == "revoke-YYYYMMDD.bin".len()));
}

#[test]
fn the_clock_does_not_panic_or_run_backwards_near_the_ends_of_the_time_range() {
    // HIGH: unchecked i64 arithmetic in safe_now, the margins and the deadlines.
    use relay_clock::MemDisk;
    let big = i64::MAX - REV_LIFE;
    for (wall0, mono0) in [(big, 0), (i64::MAX, 0), (i64::MAX - 10, i64::MAX - 5), (i64::MIN + 10, 0), (0, i64::MIN + 10)] {
        let mut c = RevClock::start(MemDisk::default(), mono0, wall0, true);
        let mut last = c.safe_now(mono0);
        for (i, step) in [1i64, 60 * SEC, REV_LIFE + 1, REV_LIFE, i64::MAX / 2].iter().enumerate() {
            let t = mono0.saturating_add(step.saturating_mul(i as i64 + 1));
            let wall = wall0.saturating_add(*step);
            c.tick(t, wall, true);
            let sn = c.safe_now(t);
            assert!(sn >= last, "safe_now went down ({wall0}, {mono0}, step {step})");
            last = sn;
            let _ = c.revoke(t, i as u128);
            let _ = c.deliver(t, 99, i64::MAX);
        }
    }
}

#[test]
fn the_restart_rules_and_the_wall_comparison_do_not_overflow_at_the_ends_of_the_range() {
    use relay_clock::MemDisk;
    // a stored mark at the far low end: `hwm - MARGIN` and `hwm + RESTART_GAP` are computed at start
    for hwm in [i64::MIN, i64::MIN + 10, i64::MAX - 10, i64::MAX] {
        for wall in [i64::MIN, 0, i64::MAX] {
            let mut c = RevClock::start(MemDisk { hwm: Some(hwm), recs: Default::default() }, 0, wall, true);
            for k in 1..=3i64 { c.tick(k * 60 * SEC, wall.saturating_add(k * 60 * SEC), true); }
        }
    }
    // a wall clock at the far high end against a safe_now at the far low end: `wall - safe_now`
    let mut c = RevClock::start(MemDisk::default(), 0, i64::MIN + 10, true);
    c.tick(60 * SEC, i64::MAX, true);
    c.tick(120 * SEC, i64::MAX, true);
}

#[test]
fn a_store_directory_that_others_can_change_or_that_is_not_ours_is_refused_and_a_linked_day_file_too() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new();
    std::fs::create_dir_all(&d.0).unwrap();
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 80_000_000), Err(OpenError::UnsafeDir(_))), "world-writable");
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 80_000_000), Err(OpenError::UnsafeDir(_))), "group-writable");
    std::fs::set_permissions(&d.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    { let mut f = FileDisk::open(&d.0, 80_000_000).unwrap(); f.set_hwm(T0); }
    // a day file that is a link
    std::fs::write(d.0.join("elsewhere"), b"x").unwrap();
    std::os::unix::fs::symlink(d.0.join("elsewhere"), d.0.join("revoke-20270101.bin")).unwrap();
    assert!(matches!(FileDisk::open(&d.0, 80_000_000), Err(OpenError::NotRegular(_))));
}

#[test]
fn a_failure_inside_a_tick_is_retried_thirty_seconds_later_not_a_whole_tick_later() {
    // MEDIUM: the retry clock started at the start of the next tick, up to 120 s after the failure.
    let d = Dir::new();
    let mut c = RevClock::start(open(&d), 0, T0, true);
    c.tick(60 * SEC, T0 + 60 * SEC, true);
    c.disk_mut().inject(Step::HwmWrite, 0);
    c.tick(120 * SEC, T0 + 120 * SEC, true); // the mark write fails inside this tick
    assert!(c.disk.failed().is_some());
    c.retry_if_due(149 * SEC); assert!(c.disk.failed().is_some(), "not yet: 30 s after the failure at 120 s");
    c.retry_if_due(150 * SEC); assert!(c.disk.failed().is_none(), "retried at 150 s");
}

#[test]
fn a_new_day_file_whose_directory_sync_failed_still_counts_its_header_against_the_cap() {
    // MEDIUM: two records were accepted after the retry although the file then held 72 bytes of a 64-byte cap.
    let d = Dir::new();
    let mut f = FileDisk::open(&d.0, 64).unwrap(); f.set_hwm(T0);
    f.inject(Step::DirSync, 0);
    assert!(!f.put(1, T0 + REV_LIFE, T0));
    assert_eq!(f.total_bytes(), HEADER.len() as u64);
    f.retry(); assert!(f.failed().is_none());
    assert!(f.put(1, T0 + REV_LIFE, T0));
    assert!(!f.put(2, T0 + REV_LIFE, T0), "8 + 2 * 32 = 72 > 64: the second record does not fit");
    assert!(f.failed().is_none(), "full is a refusal, not a failure");
}

#[test]
fn the_table_limit_refuses_a_new_key_keeps_the_old_ones_and_a_store_over_the_limit_does_not_start() {
    // MEDIUM: no bound on the number of entries held in memory.
    let d = Dir::new();
    let mut f = FileDisk::open_with_limits(&d.0, 80_000_000, 3).unwrap(); f.set_hwm(T0);
    for k in 1..=3u128 { assert!(f.put(k, T0 + REV_LIFE, T0)); }
    assert!(!f.put(4, T0 + REV_LIFE, T0), "a fourth distinct key is refused");
    assert!(f.failed().is_none());
    assert!(f.put(2, T0 + REV_LIFE + 5, T0), "a key that is already in the table can be written again");
    assert_eq!(f.get(1), Some(T0 + REV_LIFE));
    drop(f);
    assert!(matches!(FileDisk::open_with_limits(&d.0, 80_000_000, 2), Err(OpenError::TooManyEntries(3))));
    assert!(FileDisk::open_with_limits(&d.0, 80_000_000, 3).is_ok());
}

#[test]
fn a_full_store_drops_what_has_expired_before_it_refuses_a_new_revocation() {
    // MEDIUM: a full store answered 503 until the next tick although a whole file was already removable.
    let d = Dir::new();
    let mut c = RevClock::start(FileDisk::open(&d.0, 8 + 2 * 32).unwrap(), 0, T0, true);
    assert!(c.revoke(1000, 1).is_some() && c.revoke(2000, 2).is_some());
    assert_eq!(c.revoke(3000, 3), None, "full while the first two are live");
    let late = REV_LIFE + MARGIN + 10 * SEC; // everything written at t ~ 0 has expired and its grace is over
    assert!(c.revoke(late, 3).is_some(), "the expired records are dropped first, then the new one fits");
    assert_eq!(c.disk.get(1), None);
}

#[test]
fn a_clock_mark_whose_rename_went_through_but_whose_directory_sync_failed_is_not_rewritten_lower_by_the_retry() {
    // MEDIUM: the retry wrote the older in-memory mark over the newer file.
    let d = Dir::new(); let mut f = open(&d);
    f.set_hwm(T0);
    f.inject(Step::DirSync, 0);
    f.set_hwm(T0 + 120_000);
    assert!(f.failed().is_some());
    f.retry(); assert!(f.failed().is_none());
    drop(f);
    assert_eq!(open(&d).hwm(), Some(T0 + 120_000));
}

#[test]
fn a_folder_entry_that_cannot_be_read_stops_the_open_it_is_not_skipped() {
    // HIGH 2 of round 1: a revocation file the listing failed on must not be treated as "no such file" (its keys would be delivered again).
    use relay_clock::file_disk::Limits;
    let d = Dir::new();
    { let mut f = open(&d); f.set_hwm(T0); assert!(f.put(7, T0 + REV_LIFE, T0)); }
    for n in [0u32, 1, 2] {
        let r = FileDisk::open_with(&d.0, Limits { fault: Some((Step::ReadDirEntry, n)), ..Limits::new(80_000_000) });
        assert!(matches!(r, Err(OpenError::Io(_))), "the {n}th entry failed to read and the open went on");
    }
    let f = FileDisk::open_with(&d.0, Limits::new(80_000_000)).unwrap();
    assert_eq!(f.get(7), Some(T0 + REV_LIFE));
}

#[test]
fn a_folder_owned_by_someone_else_is_refused() {
    use relay_clock::file_disk::Limits;
    use std::os::unix::fs::MetadataExt;
    let d = Dir::new();
    { let _ = open(&d); }
    let mine = std::fs::metadata(&d.0).unwrap().uid();
    let r = FileDisk::open_with(&d.0, Limits { owner_uid: Some(mine.wrapping_add(1)), ..Limits::new(80_000_000) });
    assert!(matches!(r, Err(OpenError::UnsafeDir(_))), "a folder owned by another user was accepted");
    assert!(FileDisk::open_with(&d.0, Limits { owner_uid: Some(mine), ..Limits::new(80_000_000) }).is_ok());
}

#[test]
fn a_file_that_looks_like_a_revocation_file_but_has_a_name_that_cannot_be_read_back_stops_the_open() {
    // round 2 HIGH: `revoke-100000101.bin` (written by an earlier build for a year after 9999) was ignored and its keys came back.
    let d = Dir::new();
    { let mut f = open(&d); f.set_hwm(T0); assert!(f.put(7, T0 + REV_LIFE, T0)); }
    for bad in ["revoke-100000101.bin", "revoke-2027011.bin", "revoke-20270101.bin.old", "revoke-abcdefgh.bin"] {
        std::fs::write(d.0.join(bad), b"x").unwrap();
        assert!(matches!(FileDisk::open(&d.0, 80_000_000), Err(OpenError::BadName(_))), "{bad} was skipped");
        std::fs::remove_file(d.0.join(bad)).unwrap();
    }
    assert!(FileDisk::open(&d.0, 80_000_000).is_ok());
}

#[test]
fn a_failed_retry_waits_another_thirty_seconds_before_the_next_attempt() {
    // the spec says one new attempt every 30 s, not one per call
    let d = Dir::new();
    let mut c = RevClock::start(open(&d), 0, T0, true);
    c.tick(60 * SEC, T0 + 60 * SEC, true);
    c.disk_mut().inject(Step::HwmWrite, 0);
    c.tick(120 * SEC, T0 + 120 * SEC, true); // fails inside the tick; first retry due at 150 s
    assert!(c.disk.failed().is_some());
    c.disk_mut().inject(Step::HwmWrite, 0); // the retry at 150 s fails too
    c.disk_mut().clear_trace();
    c.retry_if_due(150 * SEC);
    assert!(c.disk.failed().is_some());
    assert!(c.disk.trace().contains(&Step::HwmWrite), "the retry at 150 s was attempted");
    c.disk_mut().clear_trace();
    for t in [151, 160, 170, 179] { c.retry_if_due(t * SEC); }
    assert!(c.disk.trace().is_empty(), "no attempt before 180 s, got {:?}", c.disk.trace());
    c.retry_if_due(180 * SEC);
    assert!(c.disk.trace().contains(&Step::HwmWrite), "the next attempt at 180 s");
    assert!(c.disk.failed().is_none());
}
