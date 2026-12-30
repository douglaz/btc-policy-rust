#![forbid(unsafe_code)]

//! The Operator's program (`btc-policy-operator-rs`): the ceremony, the proof of its backups, `status` and `watch`,
//! the escape wallet's end of an exported Escape, a vault's deposit address and coins, and the Recovery of a vault.
//!
//! The dust thresholds are Lean's, through `policy-ffi`.

#[cfg(test)]
#[path = "../../policy-crypto/src/copies.rs"]
mod copies;
pub mod backup;
pub mod delivery;
pub mod escape_wallet;
pub mod funding;
mod guardian;
mod independence;
mod notice;
mod poll;
mod record;
pub mod recover;
pub mod refresh;
pub mod rev5;
pub mod sign;
pub mod spend;
pub mod status;
pub mod submit;
mod terminal;
pub mod timelock;
pub mod watch;
