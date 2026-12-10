//! R11-M1: a backward wall step leaves safe_now ahead of the wall. The relay keeps working on safe_now,
//! but a crash/restart in that window must not fall back to an older high-water mark and then accept
//! grants that really expired (invariant I4 across processes).
use relay_clock::*;

const H: i64 = 3600 * SEC;

#[test]
fn restart_during_backward_step_does_not_resurrect_expired_grants() {
    let w0 = 1_000_000 * SEC;
    let mut t = 0;
    let mut c = RevClock::start(MemDisk::default(), t, w0, true);
    // run 1 h normally, then the wall steps back by 1 h and stays there for another hour
    while t < H { t += 60 * SEC; c.tick(t, w0 + t, true); }
    while t < 2 * H { t += 60 * SEC; c.tick(t, w0 + t - H, true); }
    let true_now = w0 + t;
    assert_eq!(c.state, State::Normal);
    assert!(c.safe_now(t) >= true_now - SEC, "safe_now follows real elapsed time");
    // crash and restart while the stepped-back wall is still wrong (wall = true - 1 h)
    let disk = c.disk;
    let t2 = t + 60 * SEC;
    let c2 = RevClock::start(disk, t2, w0 + t2 - H, true);
    // a grant that expired 30 minutes ago in real time
    let expired = true_now - H / 2;
    assert!(!c2.deliver(t2, 7, expired), "an expired grant must not be delivered after the restart");
    assert_eq!(c2.state, State::Back, "wall is behind the durable high-water mark: fail closed");
}
