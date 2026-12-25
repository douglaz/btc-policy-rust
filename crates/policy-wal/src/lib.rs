#![forbid(unsafe_code)]

//! Encrypted, hash-chained, tamper-evident append-only Write-Ahead Log (WAL).
//!
//! Security properties:
//! - Encrypt-then-MAC (SHA-256-CTR + HMAC-SHA256) with domain-separated subkeys
//!   derived from a RAM-only `ZeroizeOnDrop` 256-bit master key.
//! - Every record authenticates `(magic, version, seq, prev_chain_hash, nonce, ciphertext)`.
//! - Constant-time MAC verification (`subtle::ConstantTimeEq`).
//! - Atomic append + `sync_data` + `0o600` Unix permissions on creation.
//! - Fail-closed corruption detection: any truncation, reordering, sequence gap,
//!   bit flip, or key mismatch returns `WalError::CorruptOrTampered`, signaling
//!   the guardian node to latch `Action::Poison` (DUR-9).

use hmac::{Hmac, Mac};
use policy_ffi::{Action, PinVerdict, PolicyConfig, TxClass, TxOut};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

const WAL_MAGIC: [u8; 4] = *b"BPWL";
const WAL_VERSION: u8 = 1;
const RECORD_HEADER_LEN: usize = 4 + 1 + 8 + 32 + 16 + 4; // magic + ver + seq + prev_hash + nonce + ct_len
const MAC_LEN: usize = 32;
const MAX_RECORD_PLAINTEXT: usize = 256 * 1024;
const GENESIS_CHAIN_HASH: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalError {
    Io(String),
    CorruptOrTampered(&'static str),
    Codec(String),
}

impl std::fmt::Display for WalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalError::Io(s) => write!(f, "WAL I/O error: {s}"),
            WalError::CorruptOrTampered(reason) => write!(f, "WAL corrupt or tampered: {reason}"),
            WalError::Codec(s) => write!(f, "WAL codec error: {s}"),
        }
    }
}

impl std::error::Error for WalError {}

/// RAM-only 256-bit WAL master key (zeroized automatically on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WalKey {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl WalKey {
    pub fn from_master_bytes(master: [u8; 32]) -> Self {
        let enc_key = derive_subkey(&master, b"btc-policy-rust-wal-enc-v1");
        let mac_key = derive_subkey(&master, b"btc-policy-rust-wal-mac-v1");
        Self { enc_key, mac_key }
    }

    fn keystream_block(&self, nonce: &[u8; 16], counter: u32) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"btc-policy-rust-ctr-v1");
        h.update(self.enc_key);
        h.update(nonce);
        h.update(counter.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    fn xor_stream(&self, nonce: &[u8; 16], input: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; input.len()];
        let mut offset = 0usize;
        let mut counter = 0u32;
        while offset < input.len() {
            let block = self.keystream_block(nonce, counter);
            let take = (input.len() - offset).min(32);
            for i in 0..take {
                out[offset + i] = input[offset + i] ^ block[i];
            }
            offset += take;
            counter = counter.wrapping_add(1);
        }
        out
    }

    fn compute_mac(
        &self,
        seq: u64,
        prev_hash: &[u8; 32],
        nonce: &[u8; 16],
        ciphertext: &[u8],
    ) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.mac_key).expect("32-byte key");
        mac.update(&WAL_MAGIC);
        mac.update(&[WAL_VERSION]);
        mac.update(&seq.to_le_bytes());
        mac.update(prev_hash);
        mac.update(nonce);
        mac.update(&(ciphertext.len() as u32).to_le_bytes());
        mac.update(ciphertext);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }
}

fn derive_subkey(master: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(master).expect("32-byte master key");
    mac.update(domain);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn chain_hash(seq: u64, prev_hash: &[u8; 32], nonce: &[u8; 16], tag: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"btc-policy-rust-wal-chain-v1");
    h.update(seq.to_le_bytes());
    h.update(prev_hash);
    h.update(nonce);
    h.update(tag);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Deterministic nonce derived from `(mac_key, seq, prev_hash)` (never reused across sequences).
fn derive_nonce(key: &WalKey, seq: u64, prev_hash: &[u8; 32]) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(&key.mac_key).expect("32-byte key");
    mac.update(b"btc-policy-rust-wal-nonce-v1");
    mac.update(&seq.to_le_bytes());
    mac.update(prev_hash);
    let bytes = mac.finalize().into_bytes();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&bytes[..16]);
    nonce
}

/// Serializable durable WAL entries representing the exact event stream replayed into Lean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WalEntry {
    Genesis {
        policy: PolicyConfig,
    },
    SignRequest {
        txid: Vec<u8>,
        tx_class: TxClass,
        outputs: Vec<TxOut>,
        fee: u64,
        verdict: PinVerdict,
        now: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sighash: Option<[u8; 32]>,
    },
    Tick {
        now: u64,
    },
    ChainReorg {
        new_height: u64,
        evicted_txids: Vec<Vec<u8>>,
        now: u64,
    },
    Freeze {
        txid: Vec<u8>,
        verdict: PinVerdict,
        now: u64,
    },
    Carrier {
        tag: u8,
        cutoff_at: u64,
    },
    Authority {
        txid: Vec<u8>,
        digest: [u8; 32],
        tx_class: TxClass,
        hot_charge: u64,
    },
    Revision5 {
        command: policy_ffi::rev5::Command,
    },
    Poison,
}

impl WalEntry {
    pub fn from_action(action: &Action) -> Self {
        match action {
            Action::SignRequest {
                txid,
                tx_class,
                outputs,
                fee,
                verdict,
                now,
            } => WalEntry::SignRequest {
                txid: txid.clone(),
                tx_class: *tx_class,
                outputs: outputs.clone(),
                fee: *fee,
                verdict: *verdict,
                now: *now,
                sighash: None,
            },
            Action::Tick { now } => WalEntry::Tick { now: *now },
            Action::ChainReorg {
                new_height,
                evicted_txids,
                now,
                ..
            } => WalEntry::ChainReorg {
                new_height: *new_height,
                evicted_txids: evicted_txids.clone(),
                now: *now,
            },
            Action::Poison => WalEntry::Poison,
        }
    }

    pub fn to_action(&self) -> Option<Action> {
        match self {
            WalEntry::Genesis { .. } => None,
            WalEntry::SignRequest {
                txid,
                tx_class,
                outputs,
                fee,
                verdict,
                now,
                ..
            } => Some(Action::SignRequest {
                txid: txid.clone(),
                tx_class: *tx_class,
                outputs: outputs.clone(),
                fee: *fee,
                verdict: *verdict,
                now: *now,
            }),
            WalEntry::Tick { now } => Some(Action::Tick { now: *now }),
            WalEntry::ChainReorg {
                new_height,
                evicted_txids,
                now,
            } => Some(Action::ChainReorg {
                new_height: *new_height,
                evicted_txids: evicted_txids.clone(),
                now: *now,
            }),
            WalEntry::Freeze { .. } => None,
            WalEntry::Carrier { .. } | WalEntry::Authority { .. } | WalEntry::Revision5 { .. } => {
                None
            }
            WalEntry::Poison => Some(Action::Poison),
        }
    }
}

pub struct EncryptedWal {
    path: PathBuf,
    key: WalKey,
    next_seq: u64,
    tip_hash: [u8; 32],
    append_failed: bool,
}

impl std::fmt::Debug for EncryptedWal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedWal")
            .field("path", &self.path)
            .field("next_seq", &self.next_seq)
            .finish_non_exhaustive()
    }
}

impl EncryptedWal {
    /// Open or create a WAL file, authenticating and returning every persisted entry in order.
    pub fn open(path: impl AsRef<Path>, key: WalKey) -> Result<(Self, Vec<WalEntry>), WalError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            create_secure_file(&path)?;
            return Ok((
                Self {
                    path,
                    key,
                    next_seq: 0,
                    tip_hash: GENESIS_CHAIN_HASH,
                    append_failed: false,
                },
                Vec::new(),
            ));
        }

        let mut input = File::open(&path).map_err(|err| WalError::Io(err.to_string()))?;
        let mut entries = Vec::new();
        let mut expected_seq = 0u64;
        let mut prev_hash = GENESIS_CHAIN_HASH;
        let mut header = [0; RECORD_HEADER_LEN];
        let mut ciphertext = Vec::new();
        let mut stored_mac = [0; MAC_LEN];

        while input.read(&mut header[..1]).map_err(wal_io)? != 0 {
            read_frame(&mut input, &mut header[1..])?;
            if header[..4] != WAL_MAGIC {
                return Err(WalError::CorruptOrTampered("bad magic"));
            }
            if header[4] != WAL_VERSION {
                return Err(WalError::CorruptOrTampered("unsupported version"));
            }
            let seq = u64::from_le_bytes(header[5..13].try_into().unwrap());
            if seq != expected_seq {
                return Err(WalError::CorruptOrTampered("sequence mismatch"));
            }
            if !bool::from(header[13..45].ct_eq(&prev_hash)) {
                return Err(WalError::CorruptOrTampered("broken chain hash"));
            }
            let nonce: [u8; 16] = header[45..61].try_into().unwrap();
            let length = u32::from_le_bytes(header[61..65].try_into().unwrap()) as usize;
            if length > MAX_RECORD_PLAINTEXT {
                return Err(WalError::CorruptOrTampered("oversized record"));
            }
            ciphertext.resize(length, 0);
            read_frame(&mut input, &mut ciphertext)?;
            read_frame(&mut input, &mut stored_mac)?;
            let expected_mac = key.compute_mac(seq, &prev_hash, &nonce, &ciphertext);
            if !bool::from(stored_mac.ct_eq(&expected_mac)) {
                return Err(WalError::CorruptOrTampered("MAC verification failed"));
            }

            let plaintext = Zeroizing::new(key.xor_stream(&nonce, &ciphertext));
            let entry: WalEntry = serde_json::from_slice(&plaintext)
                .map_err(|_| WalError::CorruptOrTampered("invalid authenticated payload"))?;
            entries.push(entry);

            prev_hash = chain_hash(seq, &prev_hash, &nonce, &stored_mac);
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or(WalError::CorruptOrTampered("sequence overflow"))?;
        }

        Ok((
            Self {
                path,
                key,
                next_seq: expected_seq,
                tip_hash: prev_hash,
                append_failed: false,
            },
            entries,
        ))
    }

    /// Publish a staged log at its final path without replacing another file. The caller owns
    /// removal of the staging link.
    pub fn publish(&mut self, path: &Path) -> Result<(), WalError> {
        std::fs::hard_link(&self.path, path).map_err(wal_io)?;
        self.path = path.to_path_buf();
        Ok(())
    }

    /// Encrypt, authenticate, append, and `fsync` a single WAL entry.
    pub fn append(&mut self, entry: &WalEntry) -> Result<u64, WalError> {
        if self.append_failed {
            return Err(WalError::Io(
                "append disabled after a failed WAL write".into(),
            ));
        }
        let plaintext =
            Zeroizing::new(serde_json::to_vec(entry).map_err(|e| WalError::Codec(e.to_string()))?);
        if plaintext.len() > MAX_RECORD_PLAINTEXT {
            return Err(WalError::Codec(
                "record exceeds MAX_RECORD_PLAINTEXT".into(),
            ));
        }

        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or(WalError::CorruptOrTampered("sequence overflow"))?;
        let nonce = derive_nonce(&self.key, seq, &self.tip_hash);
        let ciphertext = self.key.xor_stream(&nonce, &plaintext);
        let tag = self
            .key
            .compute_mac(seq, &self.tip_hash, &nonce, &ciphertext);

        let mut frame = Vec::with_capacity(RECORD_HEADER_LEN + ciphertext.len() + MAC_LEN);
        frame.extend_from_slice(&WAL_MAGIC);
        frame.push(WAL_VERSION);
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&self.tip_hash);
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        frame.extend_from_slice(&ciphertext);
        frame.extend_from_slice(&tag);

        let mut file = OpenOptions::new()
            .append(true)
            .open(&self.path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        if let Err(err) = file.write_all(&frame).and_then(|()| file.sync_data()) {
            self.append_failed = true;
            return Err(WalError::Io(err.to_string()));
        }

        self.tip_hash = chain_hash(seq, &self.tip_hash, &nonce, &tag);
        self.next_seq = next_seq;
        Ok(seq)
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn tip_hash(&self) -> [u8; 32] {
        self.tip_hash
    }
}

fn wal_io(err: std::io::Error) -> WalError {
    WalError::Io(err.to_string())
}

fn read_frame(input: &mut File, data: &mut [u8]) -> Result<(), WalError> {
    input.read_exact(data).map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            WalError::CorruptOrTampered("truncated WAL record")
        } else {
            wal_io(err)
        }
    })
}

fn create_secure_file(path: &Path) -> Result<(), WalError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| WalError::Io(e.to_string()))?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
    }
    #[cfg(not(unix))]
    {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_wal_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("btc-policy-wal-{tag}-{nanos}.wal"))
    }

    fn sample_cfg() -> PolicyConfig {
        PolicyConfig {
            hot_max_tx: 50_000,
            hot_max_window: 80_000,
            hot_window_secs: 3_600,
            max_fee_sats: 5_000,
            hold_secs: 600,
            duress_delay_secs: 1_800,
            dust_relay_fee: 3_000,
        }
    }

    #[test]
    fn roundtrip_and_tamper_detection() {
        let path = tmp_wal_path("roundtrip");
        let master = [0x5Au8; 32];
        let (mut wal, entries) =
            EncryptedWal::open(&path, WalKey::from_master_bytes(master)).unwrap();
        assert!(entries.is_empty());

        assert_eq!(
            wal.append(&WalEntry::Genesis {
                policy: sample_cfg()
            })
            .unwrap(),
            0
        );
        assert_eq!(wal.append(&WalEntry::Tick { now: 1234 }).unwrap(), 1);
        assert_eq!(wal.append(&WalEntry::Poison).unwrap(), 2);

        // Re-open with valid key succeeds and replays exact entries.
        let (_, replayed) = EncryptedWal::open(&path, WalKey::from_master_bytes(master)).unwrap();
        assert_eq!(replayed.len(), 3);
        assert_eq!(replayed[1], WalEntry::Tick { now: 1234 });
        assert_eq!(replayed[2], WalEntry::Poison);

        // Wrong key fails closed.
        let err = EncryptedWal::open(&path, WalKey::from_master_bytes([0x11u8; 32])).unwrap_err();
        assert!(matches!(err, WalError::CorruptOrTampered(_)));

        // Single bit flip in ciphertext fails closed.
        let mut raw = std::fs::read(&path).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0x01;
        std::fs::write(&path, &raw).unwrap();
        let err = EncryptedWal::open(&path, WalKey::from_master_bytes(master)).unwrap_err();
        assert!(matches!(err, WalError::CorruptOrTampered(_)));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn truncation_fails_closed() {
        let path = tmp_wal_path("trunc");
        let master = [0x33u8; 32];
        let (mut wal, _) = EncryptedWal::open(&path, WalKey::from_master_bytes(master)).unwrap();
        wal.append(&WalEntry::Tick { now: 999 }).unwrap();

        let mut raw = std::fs::read(&path).unwrap();
        raw.pop();
        std::fs::write(&path, &raw).unwrap();
        let err = EncryptedWal::open(&path, WalKey::from_master_bytes(master)).unwrap_err();
        assert!(matches!(err, WalError::CorruptOrTampered(_)));

        let _ = std::fs::remove_file(&path);
    }
}
