//! I2 pin: a record may disappear from disk only after a hwm >= safe_now is durable.
//! The disk below records every durable step; "crashing" after any prefix must never leave a state
//! where a record is gone while the durable hwm is below the moment it expired.
use relay_clock::*;
use std::collections::HashMap;

#[derive(Default)]
struct LogDisk { hwm: Option<i64>, recs: HashMap<u128, i64>, steps: Vec<(String, i64)> }
impl Durable for LogDisk {
    fn hwm(&self) -> Option<i64> { self.hwm }
    fn set_hwm(&mut self, v: i64) { self.hwm = Some(v); self.steps.push(("hwm".into(), v)); }
    fn records(&self) -> Vec<(u128, i64)> { self.recs.iter().map(|(k, v)| (*k, *v)).collect() }
    fn put_plain(&mut self, k: u128, u: i64) { self.recs.insert(k, u); self.steps.push(("put".into(), k as i64)); }
    fn remove(&mut self, k: u128) {
        let h = self.hwm.unwrap_or(i64::MIN);
        let until = self.recs.remove(&k).unwrap();
        // at the instant of removal the durable hwm must already cover the record's expiry
        assert!(h >= until, "record {k} removed with hwm {h} < until {until}");
        self.steps.push(("rm".into(), k as i64));
    }
    fn get(&self, k: u128) -> Option<i64> { self.recs.get(&k).copied() }
}

#[test]
fn record_never_removed_before_hwm_covers_it() {
    let (mut t, wall) = (0i64, 1_000_000_000i64);
    let mut c = RevClock::start(LogDisk::default(), t, wall, true);
    for i in 0..5u128 { c.revoke(t + i as i64 * 1000, i).unwrap(); }
    // run well past the 8-day life + margin in 60 s ticks
    let end = (8 * 86_400 + 2 * 3600) * SEC;
    while t < end { t += 60 * SEC; c.tick(t, wall + t, true); }
    assert_eq!(c.mem_len(), 0, "all expired records must be pruned");
    assert!(c.disk.steps.iter().any(|s| s.0 == "rm"));
}
