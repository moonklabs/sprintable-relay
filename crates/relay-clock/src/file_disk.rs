//! The durable side of the revocation clock on a real directory (spec §5, "디스크 — 하루 단위 파일 · 덧붙이기만").
//!
//! * `revoke-YYYYMMDD.bin` (UTC day of `safe_now` when the record was written): an 8-byte header (`SPRV` + u32 version 1) and
//!   32-byte records = key (16, big endian) + until (u64) + integrity (first 8 bytes of
//!   SHA-256("sprintable/relay/v1/revfile" 0x00 key until)). Files are only ever appended to; nothing rewrites or renames
//!   them, so a revocation that was answered 204 cannot disappear in a clean-up. A file is deleted only whole, when its
//!   latest expiry + 5 minutes has passed and `hwm >= safe_now` is already durable.
//! * `clock.hwm`: the high-water mark of `safe_now` (24 bytes: `SPHW` + u32 version, i64, integrity), replaced atomically
//!   (temp file, fsync, rename, directory fsync).
//! * One process owns the directory (an exclusive `flock` on `.lock`).
//!
//! Every write is `fsync`ed before `put` says `true`. Any failure (append, fsync, create, directory fsync, hwm, unlink) sets
//! `failed()`: the clock then delivers no push and refuses new revocations until `retry()` (every 30 s) succeeds. A full
//! directory (`max_bytes`) refuses the new revocation without failing the disk.
//!
//! Opening recovers a normal crash: a file shorter than the header whose bytes are a header prefix is made empty; a tail shorter
//! than a record and trailing all-zero records (length grown, content never written) are cut off. Anything else that does not
//! check out (a header that is wrong, a record whose integrity is wrong, an unreadable or missing `clock.hwm` next to existing
//! files) refuses to open — silently dropping what may have been acknowledged is the one thing this store must not do.


use crate::{Durable, Key, MARGIN, REV_LIFE, SEC};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub const HEADER: [u8; 8] = *b"SPRV\0\0\0\x01";
pub const REC: usize = 32;
const HWM_MAGIC: [u8; 8] = *b"SPHW\0\0\0\x01";
const HWM_LEN: usize = 24;
const DAY_MS: i64 = 86_400_000;
/// The table limit of spec section 5: at this many distinct keys new revocations are refused (503); existing ones stay.
pub const MAX_ENTRIES: usize = 1_000_000;

/// What `FileDisk::open_with` is told: the size and table limits and who must own the folder (`None` = the user running this process).
pub struct Limits {
    pub max_bytes: u64,
    pub max_entries: usize,
    pub owner_uid: Option<u32>,
    /// Test hook: the `n`-th time `step` is reached while opening it fails (0 = the first).
    #[doc(hidden)]
    pub fault: Option<(Step, u32)>,
}
impl Limits {
    pub fn new(max_bytes: u64) -> Limits { Limits { max_bytes, max_entries: MAX_ENTRIES, owner_uid: None, fault: None } }
}

#[derive(Debug)]
pub enum OpenError {
    Io(io::Error),
    /// another process holds the directory
    Locked,
    BadHeader(String),
    BadRecord { file: String, index: usize },
    BadHwm(String),
    /// revocation files exist but `clock.hwm` does not: the clock cannot be trusted
    MissingHwm,
    /// the directory can be changed by someone else (group/other writable, or owned by another user)
    UnsafeDir(String),
    /// a revocation file is not a plain file (a link, a folder)
    NotRegular(String),
    /// a file named like a revocation file (`revoke-…`) whose name is not `revoke-YYYYMMDD.bin`: it may hold acknowledged revocations
    BadName(String),
    /// more distinct keys on disk than the table limit: starting would exceed the memory budget
    TooManyEntries(usize),
}
impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(e) => write!(f, "revocation directory: {e}"),
            OpenError::Locked => write!(f, "revocation directory is in use by another process"),
            OpenError::BadHeader(n) => write!(f, "revocation file {n}: wrong header"),
            OpenError::BadRecord { file, index } => write!(f, "revocation file {file}: record {index} fails its integrity check"),
            OpenError::BadHwm(m) => write!(f, "clock.hwm: {m}"),
            OpenError::MissingHwm => write!(f, "revocation files exist but clock.hwm is missing"),
            OpenError::UnsafeDir(m) => write!(f, "revocation directory is not private: {m}"),
            OpenError::BadName(n) => write!(f, "file {n} looks like a revocation file but its name is not revoke-YYYYMMDD.bin"),
            OpenError::NotRegular(n) => write!(f, "revocation file {n} is not a plain file"),
            OpenError::TooManyEntries(n) => write!(f, "{n} revoked keys on disk, more than the table limit {MAX_ENTRIES}"),
        }
    }
}
impl std::error::Error for OpenError {}
impl From<io::Error> for OpenError { fn from(e: io::Error) -> Self { OpenError::Io(e) } }

/// The places a write can fail (for tests: `FileDisk::inject`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step { ReadDirEntry, Create, HeaderWrite, HeaderSync, DirSync, AppendWrite, AppendSync, HwmWrite, HwmSync, HwmRename, Unlink, Truncate }
impl Step {
    fn reason(self) -> &'static str {
        match self {
            Step::ReadDirEntry => "readdir", Step::Create => "create", Step::HeaderWrite | Step::AppendWrite => "append", Step::HeaderSync | Step::AppendSync => "fsync",
            Step::DirSync => "dir_fsync", Step::HwmWrite | Step::HwmSync | Step::HwmRename => "hwm", Step::Unlink => "unlink", Step::Truncate => "truncate",
        }
    }
}

/// Fault injection and the record of every step the disk code reached. A write, a sync and a directory sync are only ever done through
/// the three helpers below, so the step marker and the real system call cannot drift apart.
#[derive(Default)]
struct Faults { at: Option<(Step, u32)>, torn: Option<usize>, trace: Vec<Step> }
impl Faults {
    fn write(&mut self, s: Step, f: &mut File, buf: &[u8]) -> io::Result<()> { self.hit(s)?; f.write_all(buf) }
    fn sync(&mut self, s: Step, f: &File, data_only: bool) -> io::Result<()> { self.hit(s)?; if data_only { f.sync_data() } else { f.sync_all() } }
    fn sync_dir(&mut self, s: Step, dir: &Path) -> io::Result<()> { self.hit(s)?; sync_dir(dir) }
    fn hit(&mut self, s: Step) -> io::Result<()> {
        self.trace.push(s);
        match self.at {
            Some((st, n)) if st == s => {
                if n == 0 { self.at = None; Err(io::Error::other("injected")) } else { self.at = Some((st, n - 1)); Ok(()) }
            }
            _ => Ok(()),
        }
    }
}

struct FileState { len: u64, max_until: i64, dirty: bool }

pub struct FileDisk {
    dir: PathBuf,
    _lock: File,
    files: BTreeMap<String, FileState>,
    idx: HashMap<Key, i64>,
    hwm: Option<i64>,
    /// the newest mark we meant to write; a retry writes this, never an older value
    want_hwm: Option<i64>,
    failed: Option<&'static str>,
    max_bytes: u64,
    max_entries: usize,
    total: u64,
    faults: Faults,
}

fn integrity(parts: &[&[u8]], label: &str) -> [u8; 8] {
    let mut h = Sha256::new(); h.update(label.as_bytes()); h.update([0u8]);
    for p in parts { h.update(p); }
    h.finalize()[..8].try_into().unwrap()
}
fn encode(key: Key, until: i64) -> [u8; REC] {
    let k = key.to_be_bytes(); let u = (until as u64).to_be_bytes();
    let mut r = [0u8; REC]; r[..16].copy_from_slice(&k); r[16..24].copy_from_slice(&u);
    r[24..].copy_from_slice(&integrity(&[&k, &u], "sprintable/relay/v1/revfile")); r
}
fn decode(r: &[u8]) -> Option<(Key, i64)> {
    let (k, u) = (&r[..16], &r[16..24]);
    if integrity(&[k, u], "sprintable/relay/v1/revfile") != r[24..32] { return None; }
    Some((u128::from_be_bytes(k.try_into().unwrap()), u64::from_be_bytes(u.try_into().unwrap()) as i64))
}
fn encode_hwm(v: i64) -> [u8; HWM_LEN] {
    let b = v.to_be_bytes(); let mut o = [0u8; HWM_LEN];
    o[..8].copy_from_slice(&HWM_MAGIC); o[8..16].copy_from_slice(&b); o[16..].copy_from_slice(&integrity(&[&b], "sprintable/relay/v1/hwmfile")); o
}
fn decode_hwm(b: &[u8]) -> Result<i64, String> {
    if b.len() != HWM_LEN { return Err(format!("length {} (want {HWM_LEN})", b.len())); }
    if b[..8] != HWM_MAGIC { return Err("wrong header".into()); }
    if integrity(&[&b[8..16]], "sprintable/relay/v1/hwmfile") != b[16..] { return Err("integrity check fails".into()); }
    Ok(i64::from_be_bytes(b[8..16].try_into().unwrap()))
}

/// (year, month, day) of the UTC day that contains `ms` (days-from-civil inverse; no calendar crate).
fn civil(ms: i64) -> (i64, i64, i64) {
    let z = ms.div_euclid(DAY_MS) + 719_468;
    let era = z.div_euclid(146_097); let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}
/// `YYYYMMDD` of the UTC day that contains `ms`.
pub fn day_name(ms: i64) -> String { let (y, m, d) = civil(ms); format!("{y:04}{m:02}{d:02}") }
/// The same, but only when the year has four digits (0001..=9999): a file name must be exactly eight digits to be read back after a
/// restart, so a later time cannot be written at all.
pub fn day_name_checked(ms: i64) -> Option<String> { let (y, _, _) = civil(ms); (0..=9999).contains(&y).then(|| day_name(ms)) }
/// milliseconds at the end of the day named `YYYYMMDD`
fn day_end_ms(name: &str) -> Option<i64> {
    let (y, m, d): (i64, i64, i64) = (name.get(..4)?.parse().ok()?, name.get(4..6)?.parse().ok()?, name.get(6..8)?.parse().ok()?);
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400); let yoe = y2.rem_euclid(400);
    let doy = (153 * m2 + 2) / 5 + d - 1; let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(((era * 146_097 + doe - 719_468) + 1) * DAY_MS)
}
fn file_name(day: &str) -> String { format!("revoke-{day}.bin") }
fn day_of(file: &str) -> Option<&str> {
    let d = file.strip_prefix("revoke-")?.strip_suffix(".bin")?;
    (d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit())).then_some(d)
}

fn sync_dir(dir: &Path) -> io::Result<()> { File::open(dir)?.sync_all() }

impl FileDisk {
    /// Opens (and recovers) the directory; creates it (mode 0700) when it does not exist.
    pub fn open(dir: &Path, max_bytes: u64) -> Result<FileDisk, OpenError> { Self::open_with(dir, Limits::new(max_bytes)) }

    /// `open` with the table limit given (tests use a small one).
    pub fn open_with_limits(dir: &Path, max_bytes: u64, max_entries: usize) -> Result<FileDisk, OpenError> {
        Self::open_with(dir, Limits { max_entries, ..Limits::new(max_bytes) })
    }

    /// `open` with every knob: the byte and table limits, the user that must own the folder, and (tests) a fault at a step of opening.
    pub fn open_with(dir: &Path, limits: Limits) -> Result<FileDisk, OpenError> {
        let Limits { max_bytes, max_entries, owner_uid, fault } = limits;
        let mut faults = Faults { at: fault, ..Faults::default() };
        if !dir.exists() { fs::create_dir_all(dir)?; fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?; }
        // Anyone who can add or delete files here can make a revoked key deliverable again after a restart: the folder must be ours alone.
        let md = fs::metadata(dir)?;
        if !md.is_dir() { return Err(OpenError::UnsafeDir("not a directory".into())); }
        if md.mode() & 0o022 != 0 { return Err(OpenError::UnsafeDir(format!("mode {:o} lets group or others change it", md.mode() & 0o777))); }
        // SAFETY: geteuid has no arguments and cannot fail.
        if md.uid() != owner_uid.unwrap_or(unsafe { libc::geteuid() }) { return Err(OpenError::UnsafeDir("owned by another user".into())); }
        let lock = OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(dir.join(".lock"))?;
        // SAFETY: a valid open file descriptor and a plain flock request.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::WouldBlock { OpenError::Locked } else { OpenError::Io(e) });
        }
        let _ = fs::remove_file(dir.join("clock.hwm.tmp"));
        let hwm = match fs::read(dir.join("clock.hwm")) {
            Ok(b) => Some(decode_hwm(&b).map_err(OpenError::BadHwm)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(OpenError::BadHwm(format!("unreadable: {e}"))),
        };
        // an entry that cannot be listed is an error, not "no file": a skipped revocation file would revive its keys
        let mut names: Vec<String> = Vec::new();
        for e in fs::read_dir(dir)? {
            let e = faults.hit(Step::ReadDirEntry).and_then(|_| e)?;
            let n = e.file_name().into_string().map_err(|o| OpenError::BadName(o.to_string_lossy().into_owned()))?;
            {
                // a name that starts like ours but is not exactly `revoke-YYYYMMDD.bin` is never skipped: its records would be forgotten
                if n.starts_with("revoke-") && day_of(&n).is_none() { return Err(OpenError::BadName(n)); }
                if day_of(&n).is_some() {
                    if !fs::symlink_metadata(e.path())?.file_type().is_file() { return Err(OpenError::NotRegular(n)); }
                    names.push(n);
                }
            }
        }
        names.sort();
        if hwm.is_none() && !names.is_empty() { return Err(OpenError::MissingHwm); }
        let (mut files, mut idx, mut total) = (BTreeMap::new(), HashMap::new(), 0u64);
        for n in names {
            let path = dir.join(&n);
            let mut b = Vec::new(); File::open(&path)?.read_to_end(&mut b)?;
            if b.len() < HEADER.len() {
                if !HEADER.starts_with(&b) { return Err(OpenError::BadHeader(n)); }
                // the header never reached the disk: an empty file
                let mut f = OpenOptions::new().write(true).truncate(true).open(&path)?; f.write_all(&HEADER)?; f.sync_all()?; sync_dir(dir)?;
                b = HEADER.to_vec();
            } else if b[..8] != HEADER { return Err(OpenError::BadHeader(n)); }
            let body = &b[8..];
            let mut good = body.len() / REC;
            while good > 0 && body[(good - 1) * REC..good * REC].iter().all(|&x| x == 0) { good -= 1; }
            let mut max_until = i64::MIN;
            for i in 0..good {
                let (k, u) = decode(&body[i * REC..(i + 1) * REC]).ok_or_else(|| OpenError::BadRecord { file: n.clone(), index: i })?;
                let e = idx.entry(k).or_insert(u); if u > *e { *e = u; }
                max_until = max_until.max(u);
            }
            let new_len = (8 + good * REC) as u64;
            if new_len != b.len() as u64 { let f = OpenOptions::new().write(true).open(&path)?; f.set_len(new_len)?; f.sync_all()?; }
            if max_until == i64::MIN { max_until = day_of(&n).and_then(day_end_ms).unwrap_or(i64::MAX).saturating_add(REV_LIFE); }
            total += new_len;
            files.insert(day_of(&n).unwrap().to_string(), FileState { len: new_len, max_until, dirty: false });
        }
        if idx.len() > max_entries { return Err(OpenError::TooManyEntries(idx.len())); }
        Ok(FileDisk { dir: dir.to_path_buf(), _lock: lock, files, idx, hwm, want_hwm: hwm, failed: None, max_bytes, max_entries, total, faults })
    }

    pub fn total_bytes(&self) -> u64 { self.total }
    pub fn file_days(&self) -> Vec<String> { self.files.keys().cloned().collect() }

    /// Test hook: the `n`-th next time `step` is reached it fails (0 = the next one).
    #[doc(hidden)]
    pub fn inject(&mut self, step: Step, n: u32) { self.faults.at = Some((step, n)); }
    /// Test hook: the next append writes only `bytes` of its record and then fails.
    /// Test hook: every disk step reached since the last `clear_trace`, in order.
    #[doc(hidden)]
    pub fn trace(&self) -> &[Step] { &self.faults.trace }
    #[doc(hidden)]
    pub fn clear_trace(&mut self) { self.faults.trace.clear(); }
    #[doc(hidden)]
    pub fn inject_torn_append(&mut self, bytes: usize) { self.faults.torn = Some(bytes); self.faults.at = Some((Step::AppendWrite, 0)); }

    fn fail(&mut self, s: Step) -> bool { self.failed = Some(s.reason()); false }

    fn append(&mut self, day: &str, rec: &[u8; REC]) -> Result<(), Step> {
        let path = self.dir.join(file_name(day));
        if !self.files.contains_key(day) {
            self.faults.hit(Step::Create).map_err(|_| Step::Create)?;
            let mut f = OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).map_err(|_| Step::Create)?;
            let r = self.faults.write(Step::HeaderWrite, &mut f, &HEADER);
            if r.is_err() { self.files.insert(day.to_string(), FileState { len: 0, max_until: i64::MIN, dirty: true }); return Err(Step::HeaderWrite); }
            self.faults.sync(Step::HeaderSync, &f, false).map_err(|_| { self.files.insert(day.to_string(), FileState { len: 0, max_until: i64::MIN, dirty: true }); Step::HeaderSync })?;
            if self.faults.sync_dir(Step::DirSync, &self.dir).is_err() {
                // the file and its header exist (only the directory entry is not known to be durable): it counts against the cap
                self.total += HEADER.len() as u64;
                self.files.insert(day.to_string(), FileState { len: 8, max_until: i64::MIN, dirty: false });
                return Err(Step::DirSync);
            }
            self.total += HEADER.len() as u64;
            self.files.insert(day.to_string(), FileState { len: 8, max_until: i64::MIN, dirty: false });
        }
        if self.files[day].len < HEADER.len() as u64 { return Err(Step::HeaderWrite); } // a header that never fully reached the disk: `retry` repairs it first
        let want = self.files[day].len;
        let mut f = OpenOptions::new().append(true).open(&path).map_err(|_| Step::AppendWrite)?;
        if self.files[day].dirty { // an earlier failed append may have left bytes behind: cut back to the last good length first
            self.faults.hit(Step::Truncate).and_then(|_| f.set_len(want)).map_err(|_| Step::Truncate)?;
            self.files.get_mut(day).unwrap().dirty = false;
        }
        let torn = self.faults.torn.take();
        let w = self.faults.write(Step::AppendWrite, &mut f, rec);
        if w.is_err() {
            if let Some(n) = torn { let _ = f.write_all(&rec[..n]); }
            self.files.get_mut(day).unwrap().dirty = true;
            return Err(Step::AppendWrite);
        }
        if self.faults.sync(Step::AppendSync, &f, true).is_err() { self.files.get_mut(day).unwrap().dirty = true; return Err(Step::AppendSync); }
        let st = self.files.get_mut(day).unwrap(); st.len += REC as u64;
        self.total += REC as u64;
        Ok(())
    }

    fn write_hwm(&mut self, v: i64) -> Result<(), Step> {
        let tmp = self.dir.join("clock.hwm.tmp"); let fin = self.dir.join("clock.hwm");
        let mut f = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp).map_err(|_| Step::HwmWrite)?;
        self.faults.write(Step::HwmWrite, &mut f, &encode_hwm(v)).map_err(|_| Step::HwmWrite)?;
        self.faults.sync(Step::HwmSync, &f, false).map_err(|_| Step::HwmSync)?;
        self.faults.hit(Step::HwmRename).and_then(|_| fs::rename(&tmp, &fin)).map_err(|_| Step::HwmRename)?;
        self.faults.sync_dir(Step::DirSync, &self.dir).map_err(|_| Step::DirSync)?;
        Ok(())
    }
}

impl Durable for FileDisk {
    fn hwm(&self) -> Option<i64> { self.hwm }
    fn set_hwm(&mut self, v: i64) {
        let v = self.want_hwm.map_or(v, |w| w.max(v)); // the mark never goes down, not even through a retry
        self.want_hwm = Some(v);
        if self.failed.is_some() || self.hwm == Some(v) { return; }
        match self.write_hwm(v) { Ok(()) => self.hwm = Some(v), Err(s) => { self.fail(s); } }
    }
    fn records(&self) -> Vec<(Key, i64)> { self.idx.iter().map(|(k, u)| (*k, *u)).collect() }
    fn put(&mut self, key: Key, until: i64, now: i64) -> bool {
        if self.failed.is_some() { return false; }
        let Some(day) = day_name_checked(now) else { return false }; // a year outside 0000..9999 cannot be named: refuse, the disk has not failed
        if self.idx.len() >= self.max_entries && !self.idx.contains_key(&key) { return false; } // table full: new revocation refused, existing stay
        let need = REC as u64 + if self.files.contains_key(&day) { 0 } else { HEADER.len() as u64 };
        if self.total + need > self.max_bytes { return false; } // full: the new revocation is refused, the disk has not failed
        match self.append(&day, &encode(key, until)) {
            Ok(()) => {
                let e = self.idx.entry(key).or_insert(until); if until > *e { *e = until; }
                let st = self.files.get_mut(&day).unwrap(); st.max_until = st.max_until.max(until);
                true
            }
            Err(s) => self.fail(s),
        }
    }
    fn put_plain(&mut self, key: Key, until: i64) { let _ = self.put(key, until, until.saturating_sub(REV_LIFE)); }
    /// The record leaves the memory index only: files are deleted whole by `collect`.
    fn remove(&mut self, key: Key) { self.idx.remove(&key); }
    fn get(&self, key: Key) -> Option<i64> { self.idx.get(&key).copied() }
    fn collect(&mut self, now: i64) {
        if self.failed.is_some() || self.hwm.is_none_or(|h| h < now) { return; } // I2: hwm >= safe_now is durable first
        let gone: Vec<String> = self.files.iter().filter(|(_, st)| !st.dirty && st.max_until.saturating_add(MARGIN) <= now).map(|(d, _)| d.clone()).collect();
        let mut any = false;
        for d in gone {
            if self.faults.hit(Step::Unlink).and_then(|_| fs::remove_file(self.dir.join(file_name(&d)))).is_err() { self.fail(Step::Unlink); return; }
            let st = self.files.remove(&d).unwrap(); self.total -= st.len; any = true;
        }
        if any && self.faults.sync_dir(Step::DirSync, &self.dir).is_err() { self.fail(Step::DirSync); }
    }
    fn failed(&self) -> Option<&'static str> { self.failed }
    fn retry(&mut self) {
        if self.failed.is_none() { return; }
        let days: Vec<String> = self.files.keys().cloned().collect();
        for d in days {
            let path = self.dir.join(file_name(&d));
            let st = &self.files[&d];
            let r = (|| -> io::Result<()> {
                let f = OpenOptions::new().write(true).open(&path)?;
                if st.len < HEADER.len() as u64 { f.set_len(0)?; (&f).write_all(&HEADER)?; } else if st.dirty { f.set_len(st.len)?; }
                f.sync_all()
            })();
            if r.is_err() { return; }
            let st = self.files.get_mut(&d).unwrap();
            if st.len < HEADER.len() as u64 { st.len = HEADER.len() as u64; self.total += st.len; }
            st.dirty = false;
        }
        if sync_dir(&self.dir).is_err() { return; }
        if let Some(h) = self.want_hwm {
            // the mark we meant to write (a rename may have gone through while its directory sync failed): write that, never the old one
            if self.write_hwm(h).is_err() { return; }
            self.hwm = Some(h);
        }
        self.failed = None;
    }
}

#[allow(dead_code)]
const _: i64 = SEC;
