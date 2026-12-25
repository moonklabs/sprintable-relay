//! Network layer of the relay: HTTP front, the three WebSocket doors (host control, app, host data) and the pipe.
//! All protocol rules live in `relay-proto` / `relay-core`; this file only does I/O, timers and wiring.

pub mod admin;
pub mod conn;
pub mod http;
pub mod settings;
pub mod server;
pub use server::{Config, Relay};
pub mod tls;
