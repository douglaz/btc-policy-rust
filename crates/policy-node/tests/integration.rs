use policy_crypto::{GuardianKey, KdfParams, PinSlots};
use policy_ffi::{
    bip143_digest, dust_threshold, Action, Effect, PinVerdict, PolicyConfig, PolicyEngine, Refusal,
    TxClass, TxOut,
};
use policy_node::{
    spawn_http_server, GuardianNode, OutputJson, ReorgHttpRequest, SignHttpRequest,
    StepHttpResponse, TickHttpRequest, MAX_BODY_BYTES,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

fn test_config() -> PolicyConfig {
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

fn p2wpkh_script() -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&[0x11u8; 20]);
    s
}

fn p2wsh_script() -> Vec<u8> {
    let mut s = vec![0x00, 0x20];
    s.extend_from_slice(&[0x22u8; 32]);
    s
}

fn p2tr_script() -> Vec<u8> {
    let mut s = vec![0x51, 0x20];
    s.extend_from_slice(&[0x33u8; 32]);
    s
}

fn p2sh_script() -> Vec<u8> {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(&[0x44u8; 20]);
    s.push(0x87);
    s
}

fn p2pkh_script() -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&[0x55u8; 20]);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn op_return_script() -> Vec<u8> {
    vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef]
}

fn http_request(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to test guardian");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let (head, resp_body) = raw.split_once("\r\n\r\n").expect("valid HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    (status, resp_body.to_string())
}

#[test]
fn chn19_script_specific_dust_thresholds() {
    assert_eq!(dust_threshold(&p2wpkh_script()).unwrap(), 294);
    assert_eq!(dust_threshold(&p2wsh_script()).unwrap(), 330);
    assert_eq!(dust_threshold(&p2tr_script()).unwrap(), 330);
    assert_eq!(dust_threshold(&p2sh_script()).unwrap(), 540);
    assert_eq!(dust_threshold(&p2pkh_script()).unwrap(), 546);
    assert_eq!(dust_threshold(&op_return_script()).unwrap(), 0);

    // Verify PolicyEngine enforces exact script-specific dust boundaries via Lean BtcCodec.
    let engine = PolicyEngine::new(test_config()).unwrap();

    // P2WPKH at 293 sats -> DustOutput
    let r_low = engine
        .speculative_step(&Action::SignRequest {
            txid: vec![0x01; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 293,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert!(!r_low.obs.accepted);
    assert_eq!(r_low.obs.refusal, Refusal::DustOutput);

    // P2WPKH at 294 sats -> accepted (proves not flat 330!)
    let r_ok = engine
        .speculative_step(&Action::SignRequest {
            txid: vec![0x02; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 294,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert!(r_ok.obs.accepted);
    assert_eq!(r_ok.obs.refusal, Refusal::None);

    // P2PKH at 545 sats -> DustOutput; at 546 sats -> accepted
    let r_p2pkh_low = engine
        .speculative_step(&Action::SignRequest {
            txid: vec![0x03; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 545,
                script_pubkey: p2pkh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert_eq!(r_p2pkh_low.obs.refusal, Refusal::DustOutput);

    let r_p2pkh_ok = engine
        .speculative_step(&Action::SignRequest {
            txid: vec![0x04; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 546,
                script_pubkey: p2pkh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert!(r_p2pkh_ok.obs.accepted);
}

#[test]
fn bip143_golden_vectors_via_lean_ffi() {
    // Official BIP-143 P2WPKH vector
    let p2wpkh_tx = hex::decode(
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
    )
    .unwrap();
    let p2wpkh_script_code =
        hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
    let got_p2wpkh = bip143_digest(&p2wpkh_tx, 1, &p2wpkh_script_code, 600_000_000, 1).unwrap();
    assert_eq!(
        hex::encode(got_p2wpkh),
        "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    );

    // Official BIP-143 P2WSH vector (SIGHASH_SINGLE)
    let p2wsh_tx = hex::decode(
        "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000",
    )
    .unwrap();
    let p2wsh_script_code = hex::decode(
        "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac",
    )
    .unwrap();
    let got_p2wsh = bip143_digest(&p2wsh_tx, 1, &p2wsh_script_code, 4_900_000_000, 3).unwrap();
    assert_eq!(
        hex::encode(got_p2wsh),
        "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391"
    );
}

#[test]
fn spn26_fee_before_dust_and_hot_caps_and_refresh_subordination() {
    let engine = PolicyEngine::new(test_config()).unwrap();

    // Dual-fault (fee > 5000 AND dust output 100 sats): SPN-26 requires FeeCapExceeded first.
    let dual = engine
        .step(&Action::SignRequest {
            txid: vec![0x10; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 100,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 5_001,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert!(!dual.obs.accepted);
    assert_eq!(dual.obs.refusal, Refusal::FeeCapExceeded);

    // Fee-inclusive per-tx Hot cap (49_000 + 2_000 = 51_000 > 50_000) -> HotPerTxExceeded
    let over_tx = engine
        .step(&Action::SignRequest {
            txid: vec![0x11; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 49_000,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 2_000,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert_eq!(over_tx.obs.refusal, Refusal::HotPerTxExceeded);

    // Accept 45_000 + 1_000 = 46_000 (remainingHotBudget = 34_000)
    let first = engine
        .step(&Action::SignRequest {
            txid: vec![0x12; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 45_000,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 1_000,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert!(first.obs.accepted);
    assert_eq!(first.obs.remaining_hot_budget, 34_000);

    // Refresh while pending -> RefreshSubordinated
    let refresh = engine
        .step(&Action::SignRequest {
            txid: vec![0x13; 32],
            tx_class: TxClass::Refresh,
            outputs: vec![TxOut {
                amount: 10_000,
                script_pubkey: p2wsh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 1010,
        })
        .unwrap();
    assert_eq!(refresh.obs.refusal, Refusal::RefreshSubordinated);

    // Second Hot spend exceeding remaining rolling window (34_000 + 500 > 34_000) -> HotWindowExceeded
    let over_win = engine
        .step(&Action::SignRequest {
            txid: vec![0x14; 32],
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 34_000,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 1020,
        })
        .unwrap();
    assert_eq!(over_win.obs.refusal, Refusal::HotWindowExceeded);
}

#[test]
fn reorg_non_amplification_and_speculative_rollback() {
    let engine = PolicyEngine::new(test_config()).unwrap();
    let txid = vec![0xaa; 32];

    // Speculative step does NOT mutate committed Lean state.
    let spec = engine
        .speculative_step(&Action::SignRequest {
            txid: txid.clone(),
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 40_000,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 1_000,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert!(spec.obs.accepted);
    assert_eq!(spec.obs.remaining_hot_budget, 39_000);
    let summary_before = engine.summary(1000).unwrap();
    assert_eq!(summary_before.pending_count, 0);
    assert_eq!(summary_before.remaining_hot_budget, 80_000);

    // Commit the same spend, then evict it via ChainReorg: budget MUST NOT increase!
    let committed = engine
        .step(&Action::SignRequest {
            txid: txid.clone(),
            tx_class: TxClass::Hot,
            outputs: vec![TxOut {
                amount: 40_000,
                script_pubkey: p2wpkh_script(),
            }],
            fee: 1_000,
            verdict: PinVerdict::Normal,
            now: 1000,
        })
        .unwrap();
    assert_eq!(committed.obs.remaining_hot_budget, 39_000);

    let reorg = engine
        .step(&Action::ChainReorg {
            new_height: 99,
            evicted_txids: vec![txid],
            now: 1050,
        })
        .unwrap();
    assert!(reorg.obs.accepted);
    assert_eq!(reorg.obs.remaining_hot_budget, 39_000);
}

#[test]
fn law1_live_twin_node_http_silence_and_law2_post_horizon_lockdown() {
    let cfg = test_config();
    let pin_a = b"alpha-normal-pin";
    let pin_b = b"beta-duress-pin";
    let salt_n = [0x11u8; 16];
    let salt_d = [0x22u8; 16];

    // Twin A treats pin_a as Normal; Twin B treats pin_a as Duress.
    let node_normal = Arc::new(
        GuardianNode::new(
            cfg,
            PinSlots::enroll(KdfParams::TEST_FAST, pin_a, pin_b, salt_n, salt_d).unwrap(),
            GuardianKey::from_bytes([0x42u8; 32]),
        )
        .unwrap(),
    );
    let node_duress = Arc::new(
        GuardianNode::new(
            cfg,
            PinSlots::enroll(KdfParams::TEST_FAST, pin_b, pin_a, salt_n, salt_d).unwrap(),
            GuardianKey::from_bytes([0x42u8; 32]),
        )
        .unwrap(),
    );

    let (addr_n, _h1) = spawn_http_server(Arc::clone(&node_normal), "127.0.0.1:0").unwrap();
    let (addr_d, _h2) = spawn_http_server(Arc::clone(&node_duress), "127.0.0.1:0").unwrap();

    // 1. Pre-horizon Hot spend at t=1000 (hold_secs=600 -> releaseAt=1600, duress_delay_secs=1800 -> cutoffAt=2800)
    let sign_req = SignHttpRequest {
        txid_hex: hex::encode([0x55u8; 32]),
        tx_class: TxClass::Hot,
        outputs: vec![OutputJson {
            amount: 10_000,
            script_hex: hex::encode(p2wpkh_script()),
        }],
        fee: 500,
        pin: String::from_utf8(pin_a.to_vec()).unwrap(),
        now: 1000,
        sighash_hex: None,
    };
    let sign_body = serde_json::to_string(&sign_req).unwrap();
    let (st_n1, body_n1) = http_request(addr_n, "POST", "/sign", &sign_body);
    let (st_d1, body_d1) = http_request(addr_d, "POST", "/sign", &sign_body);
    assert_eq!(st_n1, 200);
    assert_eq!(st_d1, 200);
    // Law 1 SILENCE: byte-for-byte identical HTTP JSON response!
    assert_eq!(body_n1, body_d1);

    // 2. Pre-horizon reorg at t=1200 -> byte-for-byte identical response!
    let reorg_body = serde_json::to_string(&ReorgHttpRequest {
        new_height: 105,
        evicted_txids: vec![hex::encode([0x55u8; 32])],
        now: 1200,
    })
    .unwrap();
    let (st_n2, body_n2) = http_request(addr_n, "POST", "/reorg", &reorg_body);
    let (st_d2, body_d2) = http_request(addr_d, "POST", "/reorg", &reorg_body);
    assert_eq!(st_n2, 200);
    assert_eq!(st_d2, 200);
    assert_eq!(body_n2, body_d2);

    // 3. Pre-horizon tick at t=1500 (before releaseAt=1600 and cutoffAt=2800) -> byte-for-byte identical!
    let tick_pre = serde_json::to_string(&TickHttpRequest { now: 1500 }).unwrap();
    let (st_n3, body_n3) = http_request(addr_n, "POST", "/tick", &tick_pre);
    let (st_d3, body_d3) = http_request(addr_d, "POST", "/tick", &tick_pre);
    assert_eq!(st_n3, 200);
    assert_eq!(st_d3, 200);
    assert_eq!(body_n3, body_d3);

    // 4. Advance past duress horizon (t=2800):
    //    - Normal node releases its matured Hot spend with a real signed receipt.
    //    - Duress node enters irreversible Lockdown with ZERO Hot signatures!
    let tick_post = serde_json::to_string(&TickHttpRequest { now: 2800 }).unwrap();
    let (st_n4, body_n4) = http_request(addr_n, "POST", "/tick", &tick_post);
    let (st_d4, body_d4) = http_request(addr_d, "POST", "/tick", &tick_post);
    assert_eq!(st_n4, 200);
    assert_eq!(st_d4, 200);

    let resp_n4: StepHttpResponse = serde_json::from_str(&body_n4).unwrap();
    let resp_d4: StepHttpResponse = serde_json::from_str(&body_d4).unwrap();

    assert!(resp_n4.obs.accepted);
    assert_eq!(resp_n4.obs.emitted_signatures, 1);
    assert_eq!(resp_n4.receipts.len(), 1);

    assert!(!resp_d4.obs.accepted);
    assert_eq!(resp_d4.obs.refusal, Refusal::LockedDown);
    assert_eq!(resp_d4.obs.status_tag, 3);
    assert_eq!(resp_d4.obs.emitted_signatures, 0);
    assert!(resp_d4.receipts.is_empty());

    // 5. Subsequent spend against locked-down Duress node is permanently refused with LockedDown.
    let after_lock = SignHttpRequest {
        txid_hex: hex::encode([0x66u8; 32]),
        tx_class: TxClass::Hot,
        outputs: vec![OutputJson {
            amount: 5_000,
            script_hex: hex::encode(p2wpkh_script()),
        }],
        fee: 500,
        pin: String::from_utf8(pin_b.to_vec()).unwrap(),
        now: 2900,
        sighash_hex: None,
    };
    let (st_d5, body_d5) = http_request(
        addr_d,
        "POST",
        "/sign",
        &serde_json::to_string(&after_lock).unwrap(),
    );
    assert_eq!(st_d5, 200);
    let resp_d5: StepHttpResponse = serde_json::from_str(&body_d5).unwrap();
    assert!(!resp_d5.obs.accepted);
    assert_eq!(resp_d5.obs.refusal, Refusal::LockedDown);
    assert!(resp_d5.receipts.is_empty());
}

#[test]
fn api5_bounded_body_spn16_double_match_and_poison_fail_closed() {
    // SPN-16: identical Normal & Duress PIN slots MUST classify as Duress (never Normal).
    let same_pin = b"collision-pin";
    let slots = PinSlots::enroll(
        KdfParams::TEST_FAST,
        same_pin,
        same_pin,
        [0x01u8; 16],
        [0x02u8; 16],
    )
    .unwrap();
    assert_eq!(slots.evaluate(same_pin), PinVerdict::Duress);
    assert_eq!(slots.evaluate(b"wrong-pin"), PinVerdict::Invalid);

    // API-5: HTTP body exceeding MAX_BODY_BYTES returns 413 Payload Too Large.
    let node = Arc::new(
        GuardianNode::new(
            test_config(),
            slots,
            GuardianKey::from_bytes([0x99u8; 32]),
        )
        .unwrap(),
    );
    let (addr, _h) = spawn_http_server(Arc::clone(&node), "127.0.0.1:0").unwrap();
    let mut stream = TcpStream::connect(addr).expect("connect for 413 test");
    let hdr = format!(
        "POST /sign HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    stream.write_all(hdr.as_bytes()).expect("write 413 headers");
    stream.flush().expect("flush 413 headers");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read 413 response");
    let status: u16 = raw
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16");
    assert_eq!(status, 413);

    // Poison fail-closed: once poisoned, all subsequent actions return Poisoned with zero effects.
    let engine = PolicyEngine::new(test_config()).unwrap();
    let p = engine.step(&Action::Poison).unwrap();
    assert!(!p.obs.accepted);
    assert_eq!(p.obs.refusal, Refusal::Poisoned);
    assert!(p.effects.is_empty());

    let after = engine
        .step(&Action::SignRequest {
            txid: vec![0x77; 32],
            tx_class: TxClass::Escape,
            outputs: vec![TxOut {
                amount: 100_000,
                script_pubkey: p2wsh_script(),
            }],
            fee: 500,
            verdict: PinVerdict::Normal,
            now: 5000,
        })
        .unwrap();
    assert!(!after.obs.accepted);
    assert_eq!(after.obs.refusal, Refusal::Poisoned);
    assert!(after.effects.is_empty());
    assert!(engine.summary(5000).unwrap().poisoned);
    // Double-check no AuthorizeSign effect escaped.
    assert!(!after
        .effects
        .iter()
        .any(|e| matches!(e, Effect::AuthorizeSign { .. })));
}

#[test]
fn wal_restart_replay_and_dur9_tamper_poison() {
    use policy_fed::PeerPsk;
    use policy_wal::WalKey;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let wal_path = std::env::temp_dir().join(format!("btc-policy-node-wal-{nanos}.wal"));
    let master = [0x44u8; 32];
    let cfg = test_config();

    {
        let node = GuardianNode::open_with_wal(
            1,
            cfg,
            PinSlots::enroll(KdfParams::TEST_FAST, b"pin-n", b"pin-d", [1u8; 16], [2u8; 16])
                .unwrap(),
            GuardianKey::from_bytes([0x11u8; 32]),
            &wal_path,
            WalKey::from_master_bytes(master),
            PeerPsk::from_bytes([0x22u8; 32]),
        )
        .unwrap();

        let resp = node
            .handle_sign(&SignHttpRequest {
                txid_hex: hex::encode([0x88u8; 32]),
                tx_class: TxClass::Hot,
                outputs: vec![OutputJson {
                    amount: 20_000,
                    script_hex: hex::encode(p2wpkh_script()),
                }],
                fee: 1_000,
                pin: "pin-n".into(),
                now: 1000,
                sighash_hex: Some(hex::encode([0x31; 32])),
            })
            .unwrap();
        assert!(resp.obs.accepted);
        assert_eq!(resp.obs.pending_count, 1);
        assert_eq!(resp.obs.remaining_hot_budget, 59_000);
    }

    // Reopen from encrypted WAL: pending spend and reduced Hot budget MUST survive restart.
    {
        let reopened = GuardianNode::open_with_wal(
            1,
            cfg,
            PinSlots::enroll(KdfParams::TEST_FAST, b"pin-n", b"pin-d", [1u8; 16], [2u8; 16])
                .unwrap(),
            GuardianKey::from_bytes([0x11u8; 32]),
            &wal_path,
            WalKey::from_master_bytes(master),
            PeerPsk::from_bytes([0x22u8; 32]),
        )
        .unwrap();
        let summary = reopened.healthz(1000).unwrap();
        assert_eq!(summary.pending_count, 1);
        assert_eq!(summary.remaining_hot_budget, 59_000);
        assert!(!summary.poisoned);
        let receipt = reopened.handle_tick(1600).unwrap().receipts.pop().unwrap();
        let signature = hex::decode(receipt.ecdsa_sig_der_hex).unwrap();
        let pubkey = hex::decode(receipt.guardian_pubkey_hex).unwrap();
        assert!(policy_crypto::rev5::verify(&pubkey, &[0x31; 32], &signature));
    }

    // Tamper 1 byte in encrypted WAL -> DUR-9 fail-closed latches permanent Poison in Lean!
    let mut raw = std::fs::read(&wal_path).unwrap();
    let idx = raw.len() / 2;
    raw[idx] ^= 0x80;
    std::fs::write(&wal_path, &raw).unwrap();

    let poisoned_node = GuardianNode::open_or_poison_on_tamper(
        1,
        cfg,
        PinSlots::enroll(KdfParams::TEST_FAST, b"pin-n", b"pin-d", [1u8; 16], [2u8; 16]).unwrap(),
        GuardianKey::from_bytes([0x11u8; 32]),
        &wal_path,
        WalKey::from_master_bytes(master),
        PeerPsk::from_bytes([0x22u8; 32]),
    )
    .unwrap();
    let s = poisoned_node.healthz(1050).unwrap();
    assert!(s.poisoned);
    assert!(s.locked_down);

    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn federation_2_of_3_quorum_and_carrier_lockdown_propagation() {
    use policy_fed::{
        CarrierMessage, CarrierSignal, CarrierWire, FedError, PeerEndpoint, PeerPsk,
        QuorumCoordinator, CARRIER_WIRE_BYTES,
    };
    use policy_node::{CarrierHttpRequest, CarrierHttpResponse};
    use std::time::Duration;

    let cfg = test_config();
    let psk = PeerPsk::from_bytes([0x7Au8; 32]);
    let mut peers = Vec::new();
    let mut handles = Vec::new();
    let mut addrs = Vec::new();

    for peer_id in 1..=3u32 {
        let node = Arc::new(
            GuardianNode::new(
                cfg,
                PinSlots::enroll(KdfParams::TEST_FAST, b"fed-pin", b"fed-dur", [3u8; 16], [4u8; 16])
                    .unwrap(),
                GuardianKey::from_bytes([peer_id as u8; 32]),
            )
            .unwrap(),
        );
        node.register_carrier_peer(99, psk.clone());
        let (addr, h) = spawn_http_server(Arc::clone(&node), "127.0.0.1:0").unwrap();
        peers.push(PeerEndpoint {
            peer_id,
            host_port: addr.to_string(),
        });
        addrs.push(addr);
        handles.push(h);
    }

    let coord = QuorumCoordinator::new(2, peers, Duration::from_secs(5)).unwrap();

    // 1. Broadcast Hot spend + advance past hold_secs -> reaches 2-of-3 quorum (3 distinct signers).
    let sign_body = serde_json::to_string(&SignHttpRequest {
        txid_hex: hex::encode([0x31u8; 32]),
        tx_class: TxClass::Hot,
        outputs: vec![OutputJson {
            amount: 5_000,
            script_hex: hex::encode(p2wpkh_script()),
        }],
        fee: 500,
        pin: "fed-pin".into(),
        now: 1000,
        sighash_hex: None,
    })
    .unwrap();
    let admit = coord.broadcast_json("/sign", &sign_body);
    assert_eq!(admit.responses.len(), 3);

    let tick_body = serde_json::to_string(&TickHttpRequest { now: 1600 }).unwrap();
    let rel = coord.broadcast_json("/tick", &tick_body);
    assert_eq!(rel.distinct_signers, 3);
    assert!(coord.require_signing_quorum(&rel).is_ok());

    // 2. Send fixed-size 512-byte authenticated Lockdown carrier (NCH-21) to peers 1 and 2.
    let lock_wire = CarrierWire::encode(
        &CarrierMessage {
            sender_id: 99,
            epoch: 1,
            signal: CarrierSignal::Lockdown,
        },
        &psk,
    );
    assert_eq!(lock_wire.as_bytes().len(), CARRIER_WIRE_BYTES);
    let carrier_body = serde_json::to_string(&CarrierHttpRequest {
        wire_hex: lock_wire.to_hex(),
    })
    .unwrap();
    for addr in &addrs[0..2] {
        let (st, resp_raw) = http_request(*addr, "POST", "/carrier", &carrier_body);
        assert_eq!(st, 200);
        let resp: CarrierHttpResponse = serde_json::from_str(&resp_raw).unwrap();
        assert!(resp.accepted);
        // NCH-21: ACK frame is exact 512 bytes (1024 hex chars).
        assert_eq!(resp.ack_wire_hex.len(), CARRIER_WIRE_BYTES * 2);
    }

    // Replaying the same carrier frame MUST be rejected (HTTP 400).
    let (st_replay, _) = http_request(addrs[0], "POST", "/carrier", &carrier_body);
    assert_eq!(st_replay, 400);

    // 3. Subsequent Hot spend can now get at most 1 signer (< 2) -> quorum permanently blocked!
    let sign2 = serde_json::to_string(&SignHttpRequest {
        txid_hex: hex::encode([0x32u8; 32]),
        tx_class: TxClass::Hot,
        outputs: vec![OutputJson {
            amount: 5_000,
            script_hex: hex::encode(p2wpkh_script()),
        }],
        fee: 500,
        pin: "fed-pin".into(),
        now: 2000,
        sighash_hex: None,
    })
    .unwrap();
    let _ = coord.broadcast_json("/sign", &sign2);
    let rel2 = coord.broadcast_json(
        "/tick",
        &serde_json::to_string(&TickHttpRequest { now: 2600 }).unwrap(),
    );
    assert_eq!(rel2.distinct_signers, 1);
    assert_eq!(
        coord.require_signing_quorum(&rel2),
        Err(FedError::QuorumNotReached {
            required: 2,
            collected: 1
        })
    );
}
