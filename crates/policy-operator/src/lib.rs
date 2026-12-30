#![forbid(unsafe_code)]

//! The Operator's program (`btc-policy-operator-rs`): the ceremony, the proof of its backups, `status` and `watch`,
//! planning for an Escape child, a vault's deposit address and coins, and the Recovery of a vault.
//!
//! The dust thresholds are Lean's, through `policy-ffi`.

#[cfg(test)]
#[path = "../../policy-crypto/src/copies.rs"]
mod copies;
pub mod backup;
pub mod delivery;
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
pub mod workflow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorError {
    InvalidCeremony(String),
}

impl std::fmt::Display for OperatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for OperatorError {}
