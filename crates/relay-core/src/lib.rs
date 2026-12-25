//! Relay core: protocol state machines with no I/O and no clock reads.
//! The network layer feeds frames in and performs the returned steps; time (`now_ms` = `safe_now`) and
//! capacity decisions are passed in, so every rule is testable with injected values.

pub mod control;
pub mod mailbox;
pub mod ptoken;
pub mod host;
pub mod preauth;
pub mod rate;
