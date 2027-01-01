#![forbid(unsafe_code)]

//! The Operator's program (`btc-policy-operator-rs`): the ceremony, the proof of its backups, `status` and `watch`,
//! the escape wallet's end of an exported Escape, a vault's deposit address and coins, the Recovery of a vault, and the
//! rotation from one vault to the next.
//!
//! The dust thresholds are Lean's, through `policy-ffi`.

#[cfg(test)]
#[path = "../../policy-crypto/src/copies.rs"]
mod copies;
pub mod backup;
pub mod delivery;
pub mod escape_wallet;
pub mod funding;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod fixture;
mod guardian;
mod independence;
mod notice;
mod poll;
mod record;
pub mod recover;
pub mod refresh;
pub mod retire;
pub mod rev5;
pub mod rotate;
pub mod setup;
pub mod sign;
pub mod spend;
pub mod status;
pub mod submit;
mod terminal;
pub mod timelock;
pub mod watch;
