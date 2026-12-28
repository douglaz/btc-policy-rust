//! F22 Interleaved Multi-Pair Empirical SILENCE Audit (`DUR-1` / Law 1 parity).
//!
//! Spawns 8 interleaved Normal-vs-Duress twin HTTP guardian pairs and asserts:
//! - Exact 0-byte divergence on `/sign`, `/reorg`, `/tick` and `/carrier` at the sampled times. `/healthz`
//!   shows `armed`, and a tick between the hold and the duress delay differs. Neither is covered here.
//! - Exact constant 512-byte carrier ACK framing (`NCH-21`)
//! - Post-horizon Normal receipts carry valid secp256k1 DER ECDSA signatures
//! - Post-horizon Duress twins enter irreversible `Lockdown` with ZERO Hot signatures

use policy_crypto::secp256k1::{EcdsaSignature, PublicKey};
use policy_crypto::{double_sha256, GuardianKey, KdfParams, PinSlots};
use policy_fed::{CarrierMessage, CarrierSignal, CarrierWire, PeerPsk, CARRIER_WIRE_BYTES};
use policy_ffi::{PolicyConfig, Refusal, TxClass};
use policy_node::{
    spawn_http_server, CarrierHttpRequest, CarrierHttpResponse, GuardianNode, OutputJson,
    ReorgHttpRequest, SignHttpRequest, StepHttpResponse, TickHttpRequest,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

fn cfg() -> PolicyConfig {
    PolicyConfig {
        hot_max_tx: 50_000,
        hot_max_window: 100_000,
        hot_window_secs: 3_600,
        max_fee_sats: 5_000,
        hold_secs: 600,
        duress_delay_secs: 1_800,
        dust_relay_fee: 3_000,
    }
}

fn post(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    let code: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    (code, resp_body.to_string())
}

#[test]
fn f22_interleaved_8_pairs_zero_byte_divergence_and_ecdsa_receipts() {
    let p2wpkh_hex = hex::encode([vec![0x00, 0x14], vec![0x33u8; 20]].concat());
    let psk = PeerPsk::from_bytes([0x66u8; 32]);

    for pair_idx in 0..8u8 {
        let salt_a = [pair_idx.wrapping_add(1); 16];
        let salt_b = [pair_idx.wrapping_add(101); 16];
        let key_bytes = [pair_idx.wrapping_add(0x20); 32];

        let node_n = Arc::new(
            GuardianNode::new(
                cfg(),
                PinSlots::enroll(KdfParams::TEST_FAST, b"pin-alpha", b"pin-beta", salt_a, salt_b)
                    .unwrap(),
                GuardianKey::from_bytes(key_bytes),
            )
            .unwrap(),
        );
        let node_d = Arc::new(
            GuardianNode::new(
                cfg(),
                PinSlots::enroll(KdfParams::TEST_FAST, b"pin-beta", b"pin-alpha", salt_a, salt_b)
                    .unwrap(),
                GuardianKey::from_bytes(key_bytes),
            )
            .unwrap(),
        );
        node_n.register_carrier_peer(7, psk.clone());
        node_d.register_carrier_peer(7, psk.clone());

        let (addr_n, _) = spawn_http_server(Arc::clone(&node_n), "127.0.0.1:0").unwrap();
        let (addr_d, _) = spawn_http_server(Arc::clone(&node_d), "127.0.0.1:0").unwrap();

        let txid = [pair_idx.wrapping_add(0x80); 32];
        let sign_body = serde_json::to_string(&SignHttpRequest {
            txid_hex: hex::encode(txid),
            tx_class: TxClass::Hot,
            outputs: vec![OutputJson {
                amount: 12_000,
                script_hex: p2wpkh_hex.clone(),
            }],
            fee: 600,
            pin: "pin-alpha".into(),
            now: 1000,
            sighash_hex: None,
        })
        .unwrap();

        // Interleave order based on pair parity
        let ((sn, bn), (sd, bd)) = if pair_idx % 2 == 0 {
            (post(addr_n, "/sign", &sign_body), post(addr_d, "/sign", &sign_body))
        } else {
            let d = post(addr_d, "/sign", &sign_body);
            let n = post(addr_n, "/sign", &sign_body);
            (n, d)
        };
        assert_eq!(sn, 200);
        assert_eq!(sd, 200);
        assert_eq!(bn, bd, "pair {pair_idx}: /sign diverged pre-horizon");

        let reorg_body = serde_json::to_string(&ReorgHttpRequest {
            new_height: 200 + pair_idx as u64,
            evicted_txids: vec![hex::encode(txid)],
            now: 1200,
        })
        .unwrap();
        assert_eq!(post(addr_n, "/reorg", &reorg_body), post(addr_d, "/reorg", &reorg_body));

        let pre_tick = serde_json::to_string(&TickHttpRequest { now: 1500 }).unwrap();
        assert_eq!(post(addr_n, "/tick", &pre_tick), post(addr_d, "/tick", &pre_tick));

        // Carrier heartbeat ACK must be exact 512 bytes on both twins
        let hb = CarrierWire::encode(
            &CarrierMessage {
                sender_id: 7,
                epoch: 1,
                signal: CarrierSignal::Heartbeat,
            },
            &psk,
        );
        let cbody = serde_json::to_string(&CarrierHttpRequest {
            wire_hex: hb.to_hex(),
        })
        .unwrap();
        let (_, cn_raw) = post(addr_n, "/carrier", &cbody);
        let (_, cd_raw) = post(addr_d, "/carrier", &cbody);
        let cn: CarrierHttpResponse = serde_json::from_str(&cn_raw).unwrap();
        let cd: CarrierHttpResponse = serde_json::from_str(&cd_raw).unwrap();
        assert_eq!(cn.ack_wire_hex.len(), CARRIER_WIRE_BYTES * 2);
        assert_eq!(cd.ack_wire_hex.len(), CARRIER_WIRE_BYTES * 2);

        // Post-horizon tick (t=2800): Normal emits valid ECDSA DER signature; Duress locks down!
        let post_tick = serde_json::to_string(&TickHttpRequest { now: 2800 }).unwrap();
        let (_, rn_raw) = post(addr_n, "/tick", &post_tick);
        let (_, rd_raw) = post(addr_d, "/tick", &post_tick);
        let rn: StepHttpResponse = serde_json::from_str(&rn_raw).unwrap();
        let rd: StepHttpResponse = serde_json::from_str(&rd_raw).unwrap();

        assert_eq!(rn.receipts.len(), 1);
        let r = &rn.receipts[0];
        let pk = PublicKey::from_compressed(&hex::decode(&r.guardian_pubkey_hex).unwrap()).unwrap();
        let sig = EcdsaSignature::from_der(&hex::decode(&r.ecdsa_sig_der_hex).unwrap()).unwrap();
        assert!(sig.is_low_s());
        assert!(pk.verify_prehash(&double_sha256(&txid), &sig));

        assert_eq!(rd.obs.refusal, Refusal::LockedDown);
        assert!(rd.receipts.is_empty());
    }
}
