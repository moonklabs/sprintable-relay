//! Real clock sources for the revocation clock (spec §5 `safe_now`).
//!
//! * `boot_ms()` — a monotonic clock that **counts time the machine was asleep** (Linux `CLOCK_BOOTTIME`, macOS
//!   `CLOCK_MONOTONIC` = `mach_continuous_time`). Clocks that stop during sleep (`CLOCK_MONOTONIC` on Linux, `Instant`,
//!   macOS `CLOCK_UPTIME_RAW`) are never used for `safe_now`: a relay that slept for a day would otherwise think it was
//!   asleep for no time and keep a revocation or a grant alive for a day too long. A platform without such a source
//!   returns `None`; the relay then cannot turn push on (`push_disabled{reason=clock_source}`) and its plain `now_ms`
//!   falls back to `Instant` (the same formula, without the sleep time).
//! * `kernel_sync()` — whether the kernel says the wall clock is disciplined by a time service (Linux `adjtimex`,
//!   `STA_UNSYNC` clear). Other platforms cannot tell: the operator declares it with `RELAY_CLOCK_SYNC_ASSERTED=1`.

/// Monotonic milliseconds that include time spent asleep, or `None` when this platform has no such source here.
pub fn boot_ms() -> Option<u64> { imp::boot_ms() }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelSync { Synced, Unsynced, Unknown }

/// What the kernel says about the wall clock.
pub fn kernel_sync() -> KernelSync { imp::kernel_sync() }

/// Whether push may start its clock: the kernel says synced, or it cannot tell and the operator declared it.
pub fn synced(kernel: KernelSync, operator_asserted: bool) -> bool {
    match kernel { KernelSync::Synced => true, KernelSync::Unsynced => false, KernelSync::Unknown => operator_asserted }
}

/// `safe_now` before push is on: the wall time at start plus the monotonic time since (no high-water mark yet).
/// Every reading is `anchor_wall + (reading − anchor_reading)` and never goes down.
#[derive(Debug)]
pub struct RelayNow {
    wall0_ms: u64, boot0: Option<u64>, start: std::time::Instant, src: fn() -> Option<u64>,
    /// (elapsed at the last good reading, when it was read, the highest value handed out)
    last: std::sync::Mutex<(u64, std::time::Instant, u64)>,
    degraded: std::sync::atomic::AtomicBool,
}
impl RelayNow {
    pub fn start(wall0_ms: u64) -> RelayNow { RelayNow::with_source(wall0_ms, boot_ms) }
    /// the source is a parameter so a test can make the machine "sleep"
    pub fn with_source(wall0_ms: u64, src: fn() -> Option<u64>) -> RelayNow {
        let now = std::time::Instant::now();
        RelayNow { wall0_ms, boot0: src(), start: now, src, last: std::sync::Mutex::new((0, now, 0)), degraded: false.into() }
    }
    /// `true` when the sleep-counting source is in use (push may be turned on).
    pub fn counts_sleep(&self) -> bool { self.boot0.is_some() }
    /// `true` once the source failed after it had worked: relay time then goes on by the process clock from the last good
    /// reading (it never goes down and never jumps), but it no longer counts sleep. A metric, and a reason to restart.
    pub fn degraded(&self) -> bool { self.degraded.load(std::sync::atomic::Ordering::Relaxed) }
    pub fn now_ms(&self) -> u64 { self.wall0_ms.saturating_add(self.elapsed_ms()) }
    /// `(now_ms, elapsed_ms)` from ONE reading: a decision that needs both (a token's remaining life turned into a deadline)
    /// must not let the machine sleep between two separate readings.
    pub fn stamp(&self) -> (u64, u64) { let e = self.elapsed_ms(); (self.wall0_ms.saturating_add(e), e) }
    /// Milliseconds since start on the same clock as `now_ms` (the clock every deadline in the relay runs on).
    pub fn elapsed_ms(&self) -> u64 {
        let Some(b0) = self.boot0 else { return self.start.elapsed().as_millis() as u64 };
        let mut last = self.last.lock().unwrap();
        let candidate = match (self.src)() {
            Some(b) => { let e = b.saturating_sub(b0).max(last.0); last.0 = e; last.1 = std::time::Instant::now(); e }
            None => { self.degraded.store(true, std::sync::atomic::Ordering::Relaxed); last.0.saturating_add(last.1.elapsed().as_millis() as u64) }
        };
        last.2 = last.2.max(candidate);
        last.2
    }
}

#[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
mod imp {
    use super::KernelSync;
    /// the clock id is a constant so a test can pin it: `CLOCK_MONOTONIC` would not count suspend
    pub const BOOT_CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    pub fn boot_ms() -> Option<u64> { clock(BOOT_CLOCK) }
    fn clock(id: libc::clockid_t) -> Option<u64> {
        // SAFETY: timespec is plain integers; all-zero is valid. (A struct literal does not compile where it has private padding fields,
        // for example 32-bit Linux with 64-bit time.)
        let mut ts: libc::timespec = unsafe { core::mem::zeroed() };
        // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
        if unsafe { libc::clock_gettime(id, &mut ts) } != 0 { return None; }
        Some((ts.tv_sec as u64).checked_mul(1000)?.checked_add(ts.tv_nsec as u64 / 1_000_000)?)
    }
    pub fn kernel_sync() -> KernelSync {
        // SAFETY: a zeroed `timex` with `modes = 0` only reads the kernel's clock state.
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::adjtimex(&mut tx) };
        if rc < 0 { return KernelSync::Unknown; }
        if rc == libc::TIME_ERROR || (tx.status & libc::STA_UNSYNC) != 0 { KernelSync::Unsynced } else { KernelSync::Synced }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::KernelSync;
    // `CLOCK_MONOTONIC` on macOS is `mach_continuous_time`: it keeps counting while the machine sleeps
    // (`CLOCK_UPTIME_RAW` is the one that stops).
    pub const BOOT_CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    pub fn boot_ms() -> Option<u64> {
        // SAFETY: timespec is plain integers; all-zero is valid. (A struct literal does not compile where it has private padding fields,
        // for example 32-bit Linux with 64-bit time.)
        let mut ts: libc::timespec = unsafe { core::mem::zeroed() };
        // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
        if unsafe { libc::clock_gettime(BOOT_CLOCK, &mut ts) } != 0 { return None; }
        Some((ts.tv_sec as u64).checked_mul(1000)?.checked_add(ts.tv_nsec as u64 / 1_000_000)?)
    }
    pub fn kernel_sync() -> KernelSync { KernelSync::Unknown }
}

#[cfg(not(any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "macos")))]
mod imp {
    use super::KernelSync;
    pub fn boot_ms() -> Option<u64> { None }
    pub fn kernel_sync() -> KernelSync { KernelSync::Unknown }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "macos")))]
    #[test]
    fn a_platform_without_a_sleep_counting_source_says_so() { assert_eq!(boot_ms(), None); assert!(!RelayNow::start(0).counts_sleep()); }
    #[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
    #[test]
    fn linux_reads_the_clock_that_counts_suspend() { assert_eq!(imp::BOOT_CLOCK, libc::CLOCK_BOOTTIME); assert_ne!(imp::BOOT_CLOCK, libc::CLOCK_MONOTONIC); }
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_reads_the_clock_that_counts_sleep() { assert_eq!(imp::BOOT_CLOCK, libc::CLOCK_MONOTONIC); assert_ne!(imp::BOOT_CLOCK, libc::CLOCK_UPTIME_RAW); }
    #[cfg(any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "macos"))]
    #[test]
    fn the_boot_clock_exists_here_and_never_goes_down() {
        let a = boot_ms().expect("this platform counts sleep time");
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = boot_ms().unwrap();
        assert!(b >= a + 15, "{a} {b}");
    }
    #[cfg(any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "macos"))]
    #[test]
    fn relay_now_is_wall_at_start_plus_monotonic_elapsed() {
        let r = RelayNow::start(1_000_000);
        let a = r.now_ms();
        assert!((1_000_000..1_000_000 + 1000).contains(&a), "{a}");
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(r.now_ms() >= a + 25);
        assert!(r.counts_sleep());
    }
    static FAKE_BOOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(5_000);
    fn fake() -> Option<u64> { Some(FAKE_BOOT.load(std::sync::atomic::Ordering::SeqCst)) }
    #[test]
    fn time_the_machine_slept_is_counted_and_a_missing_source_falls_back_to_the_process_clock() {
        use std::sync::atomic::Ordering::SeqCst;
        let r = RelayNow::with_source(10_000, fake);
        assert_eq!(r.now_ms(), 10_000);
        FAKE_BOOT.fetch_add(3_600_000, SeqCst); // one hour asleep: the process clock saw almost nothing
        assert_eq!(r.now_ms(), 10_000 + 3_600_000, "the sleep is part of relay time");
        let none = RelayNow::with_source(10_000, || None);
        assert!(!none.counts_sleep());
        assert!(none.now_ms() < 10_000 + 1000, "without a source it is the process clock");
    }
    static FLAKY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000);
    static FLAKY_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
    fn flaky() -> Option<u64> { FLAKY_OK.load(std::sync::atomic::Ordering::SeqCst).then(|| FLAKY.load(std::sync::atomic::Ordering::SeqCst)) }
    #[test]
    fn a_source_that_fails_after_it_worked_never_makes_relay_time_go_down() {
        use std::sync::atomic::Ordering::SeqCst;
        let r = RelayNow::with_source(5_000, flaky);
        FLAKY.fetch_add(7_200_000, SeqCst); // two hours, asleep included
        let before = r.now_ms();
        assert_eq!(before, 5_000 + 7_200_000);
        FLAKY_OK.store(false, SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let during = r.now_ms();
        assert!(during >= before + 15, "stood still or went down: {before} -> {during} (the process clock carries it on)");
        assert!(during < before + 5_000, "jumped: {before} -> {during}");
        assert!(r.degraded());
        // the source comes back with a reading that is (impossibly) behind what was handed out meanwhile: relay time still never goes down
        FLAKY_OK.store(true, SeqCst);
        assert!(r.now_ms() >= during, "went down when the source came back");
        FLAKY.fetch_add(60_000, SeqCst);
        assert!(r.now_ms() >= during + 60_000 - 5_000);
    }
    #[test]
    fn a_stamp_is_one_reading_both_numbers_agree() {
        use std::sync::atomic::Ordering::SeqCst;
        static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // every call of the source moves it on: two separate readings would disagree, one stamp cannot
        fn moving() -> Option<u64> { Some(TICK.fetch_add(1_000, SeqCst)) }
        let r = RelayNow::with_source(10_000, moving);
        let (now, mono) = r.stamp();
        assert_eq!(now, 10_000 + mono, "now and mono come from different readings");
    }
    #[test]
    fn a_wall_time_near_the_top_of_the_range_saturates_instead_of_wrapping() {
        use std::sync::atomic::Ordering::SeqCst;
        static TOP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let r = RelayNow::with_source(u64::MAX - 10, || Some(TOP.load(SeqCst)));
        TOP.fetch_add(1_000, SeqCst);
        assert_eq!(r.now_ms(), u64::MAX);
    }
    #[test]
    fn sync_needs_the_kernel_or_the_operator_but_the_operator_cannot_override_the_kernel() {
        assert!(synced(KernelSync::Synced, false));
        assert!(!synced(KernelSync::Unsynced, true), "a kernel that says unsynced wins over the declaration");
        assert!(!synced(KernelSync::Unknown, false));
        assert!(synced(KernelSync::Unknown, true));
    }
}
