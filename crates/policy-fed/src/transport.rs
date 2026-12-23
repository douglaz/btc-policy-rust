#![forbid(unsafe_code)]

//! Mutually-authenticated, encrypted, peer-pinned constant-size channel for federation & Escape
//! endpoints (zero external TLS crate dependencies; SHA-256-CTR + Encrypt-then-MAC HMAC-SHA256
//! bound to both peers' compressed pubkey fingerprints and monotonic sequence numbers).

use crate::{FedError, PeerPsk};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Fixed encrypted transport packet size (`NCH-21` traffic-size concealment).
pub const ENCRYPTED_FRAME_BYTES: usize = 1024;
const MAGIC: [u8; 4] = *b"BPET";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 8 + 16; // magic + ver + sender + recipient + seq + nonce = 37
const MAC_LEN: usize = 32;
const PAYLOAD_CAPACITY: usize = ENCRYPTED_FRAME_BYTES - HEADER_LEN - MAC_LEN; // 955 bytes (2-byte len + 953 max data)

/// 32-byte pinned peer identity digest (`SHA256(compressed_pubkey)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPin(pub [u8; 32]);

impl PeerPin {
    pub fn from_pubkey(compressed_pk: &[u8; 33]) -> Self {
        let d = Sha256::digest(compressed_pk);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        Self(out)
    }
}

/// Connection key material derived from a peer PSK bound to both pinned peer identities.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PinnedChannel {
    #[zeroize(skip)]
    local_id: u32,
    #[zeroize(skip)]
    remote_id: u32,
    enc_key: [u8; 32],
    mac_key: [u8; 32],
    send_seq: u64,
    recv_seq: u64,
}

impl PinnedChannel {
    pub fn new(
        local_id: u32,
        local_pin: PeerPin,
        remote_id: u32,
        remote_pin: PeerPin,
        psk: &PeerPsk,
    ) -> Self {
        // Canonical symmetric binding over sorted `(id, pin)` pairs so both endpoints derive identical keys.
        let (first_id, first_pin, second_id, second_pin) = if local_id <= remote_id {
            (local_id, local_pin.0, remote_id, remote_pin.0)
        } else {
            (remote_id, remote_pin.0, local_id, local_pin.0)
        };
        let mut h_ctx = Sha256::new();
        h_ctx.update(b"btc-policy-rust-pinned-channel-v1");
        h_ctx.update(first_id.to_le_bytes());
        h_ctx.update(first_pin);
        h_ctx.update(second_id.to_le_bytes());
        h_ctx.update(second_pin);
        let ctx = h_ctx.finalize();

        let enc_key = derive_channel_key(psk, b"enc", &ctx);
        let mac_key = derive_channel_key(psk, b"mac", &ctx);
        Self {
            local_id,
            remote_id,
            enc_key,
            mac_key,
            send_seq: 1,
            recv_seq: 0,
        }
    }

    /// Seal a plaintext payload into an exact 1024-byte encrypted & authenticated frame.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<[u8; ENCRYPTED_FRAME_BYTES], FedError> {
        if plaintext.len() > PAYLOAD_CAPACITY - 2 {
            return Err(FedError::InvalidWireLength(plaintext.len()));
        }
        let seq = self.send_seq;
        self.send_seq = self.send_seq.wrapping_add(1);

        let nonce = derive_nonce(&self.mac_key, self.local_id, self.remote_id, seq);

        let mut padded = Zeroizing::new([0u8; PAYLOAD_CAPACITY]);
        padded[0..2].copy_from_slice(&(plaintext.len() as u16).to_le_bytes());
        padded[2..2 + plaintext.len()].copy_from_slice(plaintext);

        let ct = xor_keystream(&self.enc_key, &nonce, &*padded);

        let mut frame = [0u8; ENCRYPTED_FRAME_BYTES];
        frame[0..4].copy_from_slice(&MAGIC);
        frame[4] = VERSION;
        frame[5..9].copy_from_slice(&self.local_id.to_le_bytes());
        frame[9..13].copy_from_slice(&self.remote_id.to_le_bytes());
        frame[13..21].copy_from_slice(&seq.to_le_bytes());
        frame[21..37].copy_from_slice(&nonce);
        frame[37..37 + PAYLOAD_CAPACITY].copy_from_slice(&ct);

        let mac = compute_frame_mac(&self.mac_key, &frame[..ENCRYPTED_FRAME_BYTES - MAC_LEN]);
        frame[ENCRYPTED_FRAME_BYTES - MAC_LEN..].copy_from_slice(&mac);
        Ok(frame)
    }

    /// Open, authenticate, replay-check, and unpad an exact 1024-byte encrypted frame.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, FedError> {
        if frame.len() != ENCRYPTED_FRAME_BYTES {
            return Err(FedError::InvalidWireLength(frame.len()));
        }
        let body = &frame[..ENCRYPTED_FRAME_BYTES - MAC_LEN];
        let stored_mac = &frame[ENCRYPTED_FRAME_BYTES - MAC_LEN..];
        let expected_mac = compute_frame_mac(&self.mac_key, body);
        if !bool::from(stored_mac.ct_eq(&expected_mac)) {
            return Err(FedError::InvalidMac);
        }
        if body[0..4] != MAGIC || body[4] != VERSION {
            return Err(FedError::BadMagicOrVersion);
        }
        let sender = u32::from_le_bytes(body[5..9].try_into().unwrap());
        let recipient = u32::from_le_bytes(body[9..13].try_into().unwrap());
        if sender != self.remote_id || recipient != self.local_id {
            return Err(FedError::UnknownPeer(sender));
        }
        let seq = u64::from_le_bytes(body[13..21].try_into().unwrap());
        if seq <= self.recv_seq {
            return Err(FedError::ReplayDetected {
                sender_id: sender,
                epoch: seq,
            });
        }
        let nonce: [u8; 16] = body[21..37].try_into().unwrap();
        let ct = &body[37..37 + PAYLOAD_CAPACITY];
        let pt = Zeroizing::new(xor_keystream(&self.enc_key, &nonce, ct));
        let len = u16::from_le_bytes([pt[0], pt[1]]) as usize;
        if len > PAYLOAD_CAPACITY - 2 {
            return Err(FedError::InvalidWireLength(len));
        }
        self.recv_seq = seq;
        Ok(pt[2..2 + len].to_vec())
    }
}

fn derive_channel_key(psk: &PeerPsk, label: &[u8], ctx: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(psk.as_bytes()).expect("32-byte key");
    mac.update(b"btc-policy-rust-chan-kdf-v1");
    mac.update(label);
    mac.update(ctx);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

fn derive_nonce(mac_key: &[u8; 32], sender: u32, recipient: u32, seq: u64) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("32-byte key");
    mac.update(b"btc-policy-rust-chan-nonce-v1");
    mac.update(&sender.to_le_bytes());
    mac.update(&recipient.to_le_bytes());
    mac.update(&seq.to_le_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[..16]);
    out
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut offset = 0usize;
    let mut counter = 0u32;
    while offset < data.len() {
        let mut h = Sha256::new();
        h.update(b"btc-policy-rust-chan-ctr-v1");
        h.update(enc_key);
        h.update(nonce);
        h.update(counter.to_le_bytes());
        let block = h.finalize();
        let take = (data.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = data[offset + i] ^ block[i];
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

fn compute_frame_mac(mac_key: &[u8; 32], body: &[u8]) -> [u8; MAC_LEN] {
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("32-byte key");
    mac.update(b"btc-policy-rust-chan-mac-v1");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_channel_encrypts_authenticates_and_rejects_wrong_pin_or_replay() {
        let psk = PeerPsk::from_bytes([0xABu8; 32]);
        let pin_a = PeerPin::from_pubkey(&[0x02u8; 33]);
        let pin_b = PeerPin::from_pubkey(&[0x03u8; 33]);
        let wrong_pin = PeerPin::from_pubkey(&[0x04u8; 33]);

        let mut ch_a = PinnedChannel::new(1, pin_a, 2, pin_b, &psk);
        let mut ch_b = PinnedChannel::new(2, pin_b, 1, pin_a, &psk);
        let mut ch_impostor = PinnedChannel::new(2, wrong_pin, 1, pin_a, &psk);

        let frame = ch_a.seal(b"escape-authorization-payload").unwrap();
        assert_eq!(frame.len(), ENCRYPTED_FRAME_BYTES);

        // Wrong peer pin fails MAC authentication
        assert_eq!(ch_impostor.open(&frame), Err(FedError::InvalidMac));

        // Valid pinned peer decrypts exact plaintext
        assert_eq!(ch_b.open(&frame).unwrap(), b"escape-authorization-payload");

        // Replay of the exact same frame is rejected
        assert_eq!(
            ch_b.open(&frame),
            Err(FedError::ReplayDetected {
                sender_id: 1,
                epoch: 1
            })
        );
    }
}
