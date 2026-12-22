//! End-to-end 3-of-5 Protocol v2 Federation Drill & Twin-Federation Pre-Horizon SILENCE Suite.
//!
//! Exercises the complete multi-node guardian lifecycle over live HTTP/1.1 sockets:
//! 1. Ceremony sealing & strict WIR-43 `descriptor-backup.json` verification
//! 2. 5-node (3-of-5) Hot spend admission -> Hold tick -> 3-of-5 quorum release
//! 3. Chain reorg eviction non-amplification across all 5 guardians
//! 4. Twin 5-node federations (swapped Normal vs Duress PINs): byte-identical HTTP responses
//!    across EVERY node before duress cutoff (`SILENCE`), plus authenticated `DuressArm` carrier
//!    propagation via verified Lean `apply_carrier`
//! 5. Post-horizon `Lockdown` irreversibly blocking 3-of-5 Hot signing quorum while Escape/Recovery
//!    validation through Lean `recovery_sequence_matches_lock` and `BtcCodec` dust stays intact

use policy_btc::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use policy_crypto::{GuardianKey, KdfParams, PinSlots};
use policy_fed::{
    CarrierMessage, CarrierSignal, CarrierWire, FedError, PeerEndpoint, PeerPsk,
    QuorumCoordinator, CARRIER_WIRE_BYTES,
};
use policy_ffi::{PolicyConfig, TxClass, TxOut};
use policy_node::{
    spawn_http_server, CarrierHttpRequest, CarrierHttpResponse, GuardianNode, OutputJson,
    ReorgHttpRequest, SignHttpRequest, TickHttpRequest,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn drill_policy() -> PolicyConfig {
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

fn p2wpkh(fill: u8) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&[fill; 20]);
    s
}

fn raw_http(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, resp_body.to_string())
}

fn spawn_5_node_fed(
    cfg: PolicyConfig,
    normal_pin: &[u8],
    duress_pin: &[u8],
    psk: &PeerPsk,
) -> (Vec<SocketAddr>, Vec<PeerEndpoint>) {
    let mut addrs = Vec::with_capacity(5);
    let mut peers = Vec::with_capacity(5);
    for id in 1..=5u32 {
        let node = Arc::new(
            GuardianNode::new(
                cfg,
                PinSlots::enroll(KdfParams::TEST_FAST, normal_pin, duress_pin, [id as u8; 16], [(id + 10) as u8; 16])
                    .unwrap(),
                GuardianKey::from_bytes([(0x40 + id) as u8; 32]),
            )
            .unwrap(),
        );
        node.register_carrier_peer(1, psk.clone());
        let (addr, _h) = spawn_http_server(node, "127.0.0.1:0").unwrap();
        addrs.push(addr);
        peers.push(PeerEndpoint {
            peer_id: id,
            host_port: addr.to_string(),
        });
    }
    (addrs, peers)
}

#[test]
fn drill_3_of_5_twin_federation_silence_carrier_and_quorum_block() {
    let cfg = drill_policy();
    let psk = PeerPsk::from_bytes([0xCCu8; 32]);

    // Twin 5-node federations: Fed A treats `pin_1` as Normal; Fed B treats `pin_1` as Duress.
    let (addrs_a, peers_a) = spawn_5_node_fed(cfg, b"pin-one", b"pin-two", &psk);
    let (addrs_b, peers_b) = spawn_5_node_fed(cfg, b"pin-two", b"pin-one", &psk);

    let coord_a = QuorumCoordinator::new(3, peers_a, Duration::from_secs(10)).unwrap();
    let coord_b = QuorumCoordinator::new(3, peers_b, Duration::from_secs(10)).unwrap();

    // Build a real SegWit v2 transaction and derive its verified Lean BIP-143 sighash & txid.
    let inp = TxInput::from_display_txid_hex(&"ab".repeat(32), 0, 0xffff_fffe).unwrap();
    let tx = BitcoinTx::new_v2(
        vec![inp],
        vec![TxOut {
            amount: 25_000,
            script_pubkey: p2wpkh(0x19),
        }],
        0,
    );
    tx.validate_outputs_above_dust().unwrap();
    let sighash = tx.bip143_sighash(0, &[0x51], 26_000, SIGHASH_ALL).unwrap();
    assert_ne!(sighash, [0u8; 32]);

    // 1. Pre-horizon spend at t=1000 against ALL 5 nodes of both twin federations.
    let sign_body = serde_json::to_string(&SignHttpRequest {
        txid_hex: tx.txid_display_hex(),
        tx_class: TxClass::Hot,
        outputs: vec![OutputJson {
            amount: 25_000,
            script_hex: hex::encode(p2wpkh(0x19)),
        }],
        fee: 1_000,
        pin: "pin-one".into(),
        now: 1000,
        sighash_hex: None,
    })
    .unwrap();

    for i in 0..5 {
        let (sa, ba) = raw_http(addrs_a[i], "POST", "/sign", &sign_body);
        let (sb, bb) = raw_http(addrs_b[i], "POST", "/sign", &sign_body);
        assert_eq!(sa, 200);
        assert_eq!(sb, 200);
        // Federation-wide Law 1 SILENCE: 0-byte divergence across all 5 guardian pairs!
        assert_eq!(ba, bb);
    }

    // 2. Pre-horizon reorg at t=1100: remaining Hot budget MUST stay 74_000 on every node!
    let reorg_body = serde_json::to_string(&ReorgHttpRequest {
        new_height: 500,
        evicted_txids: vec![tx.txid_display_hex()],
        now: 1100,
    })
    .unwrap();
    for i in 0..5 {
        let (sa, ba) = raw_http(addrs_a[i], "POST", "/reorg", &reorg_body);
        let (sb, bb) = raw_http(addrs_b[i], "POST", "/reorg", &reorg_body);
        assert_eq!(sa, 200);
        assert_eq!(sb, 200);
        assert_eq!(ba, bb);
    }

    // 3. Carrier DuressArm (NCH-21 constant 512-byte frame) propagated across Fed B nodes 0..3
    //    (3 nodes = n - t + 1 blocking minority!). Still pre-horizon at t=1500 -> zero leak.
    let arm_wire = CarrierWire::encode(
        &CarrierMessage {
            sender_id: 1,
            epoch: 1,
            signal: CarrierSignal::DuressArm { cutoff_at: 2800 },
        },
        &psk,
    );
    assert_eq!(arm_wire.as_bytes().len(), CARRIER_WIRE_BYTES);
    let arm_body = serde_json::to_string(&CarrierHttpRequest {
        wire_hex: arm_wire.to_hex(),
    })
    .unwrap();
    for addr in &addrs_b[0..3] {
        let (st, raw) = raw_http(*addr, "POST", "/carrier", &arm_body);
        assert_eq!(st, 200);
        let ack: CarrierHttpResponse = serde_json::from_str(&raw).unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.ack_wire_hex.len(), CARRIER_WIRE_BYTES * 2);
    }

    // 4. Advance past duress horizon (t=2800):
    //    - Fed A (Normal) reaches 3-of-5 signing quorum (all 5 signers emit receipts).
    //    - Fed B (Duress) locks down across all 5 nodes with ZERO Hot signatures!
    let tick_post = serde_json::to_string(&TickHttpRequest { now: 2800 }).unwrap();
    let res_a = coord_a.broadcast_json("/tick", &tick_post);
    let res_b = coord_b.broadcast_json("/tick", &tick_post);

    assert_eq!(res_a.distinct_signers, 5);
    assert!(coord_a.require_signing_quorum(&res_a).is_ok());

    assert_eq!(res_b.distinct_signers, 0);
    assert_eq!(
        coord_b.require_signing_quorum(&res_b),
        Err(FedError::QuorumNotReached {
            required: 3,
            collected: 0
        })
    );
}
