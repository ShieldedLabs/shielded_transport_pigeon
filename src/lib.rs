//! Encrypted, caller-driven UDP message transport with forward error correction.
//!
//! Construct a [`pump::Pump`] and a [`pump::LockfreeEndpoint`] with [`stp::new_pump`] or [`stp::new`]. The application
//! drives the pump; the library creates no threads. The endpoint exchanges messages and lifecycle events through isolated bounded
//! SPSC send lanes and control/receive rings. Accepted sends do not guarantee delivery.
//!
//! See the repository's `PROTOCOL.md` for the wire specification and `docs/rings-api.html` for the application guide.
#![allow(non_snake_case, non_upper_case_globals)]
#![allow(
    dead_code,
    unused_variables,
    unused_mut,
    unused_imports,
    unused_assignments,
    unused_unsafe
)]
#![allow(deprecated)]
mod crypto;
mod pq3;
mod wirehair;
pub mod wirehair3;
#[doc(hidden)]
pub mod fec_pq;
#[cfg(test)]
mod fec_pq_rx_bench;
#[doc(hidden)]
pub mod blake3 {
    pub use ::blake3::*;
}
#[path = "fec.rs"]
mod fec_modules;
#[path = "lockfree.rs"]
mod lockfree_modules;
pub mod native_sockets;
pub mod netwatch;
mod pq_wire;
pub mod stp;
mod wire;
pub use crypto::helpers;
#[doc(hidden)]
pub use crypto::random;
pub use fec_modules::{fec, fec_adapt, target_validation};
pub use lockfree_modules::{lockfree, port, pump};
use lockfree_modules::ring;
use native_sockets::platform;
use stp::congestion::{ship, startup};
pub use wire::{ack, receive_memory, sequence};
use wire::{encoding, mtu_recovery};
