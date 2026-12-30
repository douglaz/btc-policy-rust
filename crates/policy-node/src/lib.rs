#![forbid(unsafe_code)]

//! The vault guardian (`btc-policy-node-rs --v2`).

#[cfg(test)]
#[path = "../../policy-crypto/src/copies.rs"]
mod copies;
pub mod rev5;
