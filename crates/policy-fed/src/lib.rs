#![forbid(unsafe_code)]

//! The federation's sealed files, wire formats and certificates.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub peer_id: u32,
    pub host_port: String,
}

pub mod rev5;
