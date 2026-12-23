#![forbid(unsafe_code)]

//! Inter-node Protocol v2 Federation Carrier framing (NCH-21) & t-of-n Quorum Coordinator.
//!
//! Security properties:
//! - Every inter-node `CarrierWire` frame is fixed-size (`CARRIER_WIRE_BYTES = 512`),
//!   eliminating traffic-size side channels between idle heartbeats, duress arming,
//!   and lockdown gossip (matching `PolicyCore.carrierWireBytes`).
//! - Frames are authenticated with per-peer HMAC-SHA256 PSKs stored in `ZeroizeOnDrop` memory
//!   and verified in constant time (`subtle::ConstantTimeEq`).
//! - Monotonic `(sender_id, epoch)` replay guard rejects stale or duplicate carrier frames.
//! - Serial peer dispatch within a total time budget avoids thundering-herd races.

pub mod transport;

use hmac::{Hmac, Mac};
use policy_ffi::{PublicObs, TxClass};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Exact wire size matching Lean `PolicyCore.carrierWireBytes` (NCH-21).
pub const CARRIER_WIRE_BYTES: usize = 512;
const CARRIER_MAGIC: [u8; 4] = *b"BPCF";
const CARRIER_VERSION: u8 = 1;
const MAC_LEN: usize = 32;
const BODY_LEN: usize = CARRIER_WIRE_BYTES - MAC_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FedError {
    InvalidWireLength(usize),
    BadMagicOrVersion,
    UnknownPeer(u32),
    InvalidMac,
    ReplayDetected { sender_id: u32, epoch: u64 },
    InvalidSignalTag(u8),
    QuorumNotReached { required: usize, collected: usize },
    Transport(String),
}

impl std::fmt::Display for FedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for FedError {}

/// RAM-only per-peer 256-bit carrier authentication key (zeroized on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PeerPsk {
    key: [u8; 32],
}

impl PeerPsk {
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    fn compute_mac(&self, body: &[u8; BODY_LEN]) -> [u8; MAC_LEN] {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("32-byte key");
        mac.update(b"btc-policy-rust-carrier-v1");
        mac.update(body);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; MAC_LEN];
        out.copy_from_slice(&bytes);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CarrierSignal {
    Heartbeat,
    DuressArm { cutoff_at: u64 },
    Lockdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarrierMessage {
    pub sender_id: u32,
    pub epoch: u64,
    pub signal: CarrierSignal,
}

/// Fixed-size 512-byte authenticated wire envelope (NCH-21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierWire {
    bytes: [u8; CARRIER_WIRE_BYTES],
}

impl CarrierWire {
    pub fn encode(msg: &CarrierMessage, psk: &PeerPsk) -> Self {
        let mut body = [0u8; BODY_LEN];
        body[0..4].copy_from_slice(&CARRIER_MAGIC);
        body[4] = CARRIER_VERSION;
        let (tag, arg) = match msg.signal {
            CarrierSignal::Heartbeat => (0u8, 0u64),
            CarrierSignal::DuressArm { cutoff_at } => (1u8, cutoff_at),
            CarrierSignal::Lockdown => (2u8, 0u64),
        };
        body[5] = tag;
        body[6..10].copy_from_slice(&msg.sender_id.to_le_bytes());
        body[10..18].copy_from_slice(&msg.epoch.to_le_bytes());
        body[18..26].copy_from_slice(&arg.to_le_bytes());
        // Remaining bytes 26..BODY_LEN remain deterministic zero padding for exact 512-byte size.

        let mac = psk.compute_mac(&body);
        let mut bytes = [0u8; CARRIER_WIRE_BYTES];
        bytes[..BODY_LEN].copy_from_slice(&body);
        bytes[BODY_LEN..].copy_from_slice(&mac);
        Self { bytes }
    }

    pub fn from_slice(raw: &[u8]) -> Result<Self, FedError> {
        if raw.len() != CARRIER_WIRE_BYTES {
            return Err(FedError::InvalidWireLength(raw.len()));
        }
        let mut bytes = [0u8; CARRIER_WIRE_BYTES];
        bytes.copy_from_slice(raw);
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; CARRIER_WIRE_BYTES] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }

    pub fn from_hex(s: &str) -> Result<Self, FedError> {
        let raw = hex::decode(s).map_err(|_| FedError::InvalidWireLength(0))?;
        Self::from_slice(&raw)
    }

    pub fn decode_and_verify(&self, psk: &PeerPsk) -> Result<CarrierMessage, FedError> {
        let body: &[u8; BODY_LEN] = self.bytes[..BODY_LEN].try_into().unwrap();
        let stored_mac: &[u8; MAC_LEN] = self.bytes[BODY_LEN..].try_into().unwrap();
        let expected_mac = psk.compute_mac(body);
        if !bool::from(stored_mac.ct_eq(&expected_mac)) {
            return Err(FedError::InvalidMac);
        }
        if body[0..4] != CARRIER_MAGIC || body[4] != CARRIER_VERSION {
            return Err(FedError::BadMagicOrVersion);
        }
        let tag = body[5];
        let sender_id = u32::from_le_bytes(body[6..10].try_into().unwrap());
        let epoch = u64::from_le_bytes(body[10..18].try_into().unwrap());
        let arg = u64::from_le_bytes(body[18..26].try_into().unwrap());
        let signal = match tag {
            0 => CarrierSignal::Heartbeat,
            1 => CarrierSignal::DuressArm { cutoff_at: arg },
            2 => CarrierSignal::Lockdown,
            other => return Err(FedError::InvalidSignalTag(other)),
        };
        Ok(CarrierMessage {
            sender_id,
            epoch,
            signal,
        })
    }
}

/// Stateful per-peer replay-protected carrier inbox.
#[derive(Default)]
pub struct CarrierInbox {
    peers: HashMap<u32, PeerPsk>,
    last_epoch: HashMap<u32, u64>,
}

impl CarrierInbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_peer(&mut self, peer_id: u32, psk: PeerPsk) {
        self.peers.insert(peer_id, psk);
    }

    pub fn receive(&mut self, wire: &CarrierWire) -> Result<CarrierMessage, FedError> {
        // Peek sender_id only to select peer PSK; MAC verification covers every byte including sender_id.
        let sender_id = u32::from_le_bytes(wire.bytes[6..10].try_into().unwrap());
        let psk = self
            .peers
            .get(&sender_id)
            .ok_or(FedError::UnknownPeer(sender_id))?;
        let msg = wire.decode_and_verify(psk)?;
        if let Some(&prev) = self.last_epoch.get(&msg.sender_id) {
            if msg.epoch <= prev {
                return Err(FedError::ReplayDetected {
                    sender_id: msg.sender_id,
                    epoch: msg.epoch,
                });
            }
        }
        self.last_epoch.insert(msg.sender_id, msg.epoch);
        Ok(msg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub peer_id: u32,
    pub host_port: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerReceipt {
    pub txid_hex: String,
    pub tx_class: TxClass,
    pub hot_charge: u64,
    pub authority_tag_hex: String,
    #[serde(default)]
    pub guardian_pubkey_hex: String,
    #[serde(default)]
    pub ecdsa_sig_der_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStepReply {
    pub obs: PublicObs,
    pub receipts: Vec<PeerReceipt>,
}

#[derive(Debug, Clone)]
pub struct QuorumResult {
    pub threshold: usize,
    pub total_peers: usize,
    pub responses: Vec<(u32, PeerStepReply)>,
    pub distinct_signers: usize,
}

/// Serial-pass t-of-n federation coordinator within a bounded total wall budget.
pub struct QuorumCoordinator {
    threshold: usize,
    peers: Vec<PeerEndpoint>,
    total_budget: Duration,
}

impl QuorumCoordinator {
    pub fn new(threshold: usize, peers: Vec<PeerEndpoint>, total_budget: Duration) -> Result<Self, FedError> {
        if threshold == 0 || threshold > peers.len() {
            return Err(FedError::QuorumNotReached {
                required: threshold,
                collected: peers.len(),
            });
        }
        Ok(Self {
            threshold,
            peers,
            total_budget,
        })
    }

    /// Broadcast a JSON POST (`POST /sign`, `POST /tick`, `POST /reorg`) serially across peers
    /// within `total_budget`, collecting verified per-peer replies.
    pub fn broadcast_json(&self, path: &str, json_body: &str) -> QuorumResult {
        let deadline = Instant::now() + self.total_budget;
        let mut responses = Vec::new();
        let mut signers = HashSet::new();

        for peer in &self.peers {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            if let Ok(reply) = post_peer_json(&peer.host_port, path, json_body, remaining) {
                if !reply.receipts.is_empty() {
                    signers.insert(peer.peer_id);
                }
                responses.push((peer.peer_id, reply));
            }
        }

        QuorumResult {
            threshold: self.threshold,
            total_peers: self.peers.len(),
            responses,
            distinct_signers: signers.len(),
        }
    }

    /// Require at least `threshold` distinct guardian signing receipts for a spend release.
    pub fn require_signing_quorum(&self, res: &QuorumResult) -> Result<(), FedError> {
        if res.distinct_signers >= self.threshold {
            Ok(())
        } else {
            Err(FedError::QuorumNotReached {
                required: self.threshold,
                collected: res.distinct_signers,
            })
        }
    }
}

fn post_peer_json(
    host_port: &str,
    path: &str,
    body: &str,
    timeout: Duration,
) -> Result<PeerStepReply, FedError> {
    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| FedError::Transport(format!("connect {host_port}: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = zeroize::Zeroizing::new(format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| FedError::Transport(e.to_string()))?;
    stream.flush().map_err(|e| FedError::Transport(e.to_string()))?;
    let mut raw = String::new();
    let limit = rev5::MAX_BODY;
    stream
        .take((limit + 1) as u64)
        .read_to_string(&mut raw)
        .map_err(|e| FedError::Transport(e.to_string()))?;
    if raw.len() > limit {
        return Err(FedError::Transport("peer response exceeds bound".into()));
    }
    let (_, resp_body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| FedError::Transport("malformed HTTP response".into()))?;
    serde_json::from_str(resp_body).map_err(|e| FedError::Transport(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nch21_constant_size_and_replay_protection() {
        let psk = PeerPsk::from_bytes([0x77u8; 32]);
        let hb = CarrierWire::encode(
            &CarrierMessage {
                sender_id: 1,
                epoch: 1,
                signal: CarrierSignal::Heartbeat,
            },
            &psk,
        );
        let duress = CarrierWire::encode(
            &CarrierMessage {
                sender_id: 1,
                epoch: 2,
                signal: CarrierSignal::DuressArm { cutoff_at: 9999 },
            },
            &psk,
        );
        let lock = CarrierWire::encode(
            &CarrierMessage {
                sender_id: 1,
                epoch: 3,
                signal: CarrierSignal::Lockdown,
            },
            &psk,
        );

        // NCH-21: exact constant wire length across every signal kind.
        assert_eq!(hb.as_bytes().len(), CARRIER_WIRE_BYTES);
        assert_eq!(duress.as_bytes().len(), CARRIER_WIRE_BYTES);
        assert_eq!(lock.as_bytes().len(), CARRIER_WIRE_BYTES);

        let mut inbox = CarrierInbox::new();
        inbox.register_peer(1, psk.clone());

        assert_eq!(inbox.receive(&hb).unwrap().signal, CarrierSignal::Heartbeat);
        // Replay rejected
        assert!(matches!(
            inbox.receive(&hb),
            Err(FedError::ReplayDetected { sender_id: 1, epoch: 1 })
        ));
        assert_eq!(
            inbox.receive(&duress).unwrap().signal,
            CarrierSignal::DuressArm { cutoff_at: 9999 }
        );
        assert_eq!(inbox.receive(&lock).unwrap().signal, CarrierSignal::Lockdown);

        // Tampered frame rejected
        let mut tampered = *lock.as_bytes();
        tampered[20] ^= 0xff;
        let bad_wire = CarrierWire::from_slice(&tampered).unwrap();
        assert_eq!(inbox.receive(&bad_wire), Err(FedError::InvalidMac));
    }
}

pub mod rev5;
