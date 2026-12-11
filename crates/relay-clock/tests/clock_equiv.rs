//! Replays traces exported by `model/clock_model.py export` and requires the Rust state machine to
//! give the same answers at every step (state, push, reject_new, hwm, revoke result, deliver result).
//! TRACE_DIR must point at a directory of `*.json` traces (see ci/clock_equiv.sh); no traces = failure.
//! Ignored in a plain `cargo test`; ci/clock_equiv.sh runs it with `--ignored`.

use relay_clock::*;
use serde_json::Value;

fn snap_eq(c: &RevClock<MemDisk>, want: &Value, ctx: &str) {
    let w = want.as_array().unwrap();
    assert_eq!(c.state.word(), w[0].as_str().unwrap(), "{ctx}: state");
    assert_eq!(c.push, w[1].as_bool().unwrap(), "{ctx}: push");
    assert_eq!(c.reject_new, w[2].as_bool().unwrap(), "{ctx}: reject_new");
    let wh = w[3].as_i64().map(|v| v * SEC);
    assert_eq!(c.hwm(), wh, "{ctx}: hwm");
}

fn replay(path: &std::path::Path) -> (usize, i64) {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let ops = v["ops"].as_array().unwrap();
    let mut clock: Option<RevClock<MemDisk>> = None;
    let mut carried = MemDisk::default();
    let mut delivered_wrong = 0i64;
    let mut prev_sn: Option<i64> = None;
    for (i, op) in ops.iter().enumerate() {
        let o = op.as_array().unwrap();
        let ctx = format!("{} op#{} {}", path.display(), i, o[0]);
        match o[0].as_str().unwrap() {
            "start" => {
                // a restart keeps the durable side
                if let Some(c) = clock.take() { carried = c.disk; }
                let (t, wall, synced) = (o[1].as_i64().unwrap() * SEC, o[2].as_i64().unwrap() * SEC, o[3].as_bool().unwrap());
                prev_sn = None;
                let c = RevClock::start(std::mem::take(&mut carried), t, wall, synced);
                snap_eq(&c, &o[4], &ctx);
                clock = Some(c);
            }
            "ticks" => {
                let (t0, n, off, synced) = (o[1].as_i64().unwrap(), o[2].as_i64().unwrap(), o[3].as_i64().unwrap(), o[4].as_bool().unwrap());
                let c = clock.as_mut().unwrap();
                for k in 0..n {
                    let t = t0 + 60 * k; c.tick(t * SEC, (t + off) * SEC, synced);
                    // I4: safe_now never decreases inside one process
                    let sn = c.safe_now(t * SEC);
                    if let Some(p) = prev_sn { assert!(sn >= p, "{ctx}: safe_now decreased {p} -> {sn}"); }
                    prev_sn = Some(sn);
                    assert_eq!(c.admission_open(), c.state != State::WaitSync, "{ctx}: admission");
                }
                snap_eq(c, &o[5], &ctx);
            }
            "revoke" => {
                let c = clock.as_mut().unwrap();
                let got = c.revoke(o[1].as_i64().unwrap() * SEC, o[2].as_u64().unwrap() as u128);
                assert_eq!(got.map(|u| u / SEC), o[3].as_i64(), "{ctx}: until");
                snap_eq(c, &o[4], &ctx);
            }
            "deliver" => {
                let c = clock.as_ref().unwrap();
                let (t, key, exp) = (o[1].as_i64().unwrap(), o[2].as_u64().unwrap() as u128, o[3].as_i64().unwrap());
                let got = c.deliver(t * SEC, key, exp * SEC);
                assert_eq!(got, o[4].as_bool().unwrap(), "{ctx}: deliver");
                snap_eq(c, &o[5], &ctx);
                let _ = (&mut delivered_wrong, t, exp);
            }
            other => panic!("unknown op {other}"),
        }
    }
    (ops.len(), v["violations"].as_i64().unwrap())
}

#[test]
#[ignore = "needs TRACE_DIR: run ci/clock_equiv.sh"]
fn rust_matches_python_model_on_every_trace() {
    let dir = std::env::var("TRACE_DIR").expect("TRACE_DIR not set: run ci/clock_equiv.sh");
    let mut n = 0; let mut ops = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().map_or(false, |x| x == "json") {
            let (k, viol) = replay(&p);
            assert_eq!(viol, 0, "model reports revived grants in {}", p.display());
            n += 1; ops += k;
        }
    }
    assert!(n > 0, "no traces found");
    eprintln!("replayed {n} traces, {ops} ops");
}
