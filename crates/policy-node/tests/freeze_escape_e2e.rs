//! Live HTTP end-to-end verification of `POST /freeze` and `POST /escape`:
//! 1. Twin nodes executing `/sign` then `/freeze` with swapped Normal/Duress PINs emit
//!    byte-for-byte identical HTTP JSON responses (Law 1 `SILENCE`), and neither refunds Hot budget.
//! 2. After duress horizon (`Lockdown`), `POST /sign` Hot is refused (`LockedDown`), while
//!    `POST /escape` paying the committed `escape_script` emits a valid ECDSA DER Escape receipt,
//!    and `POST /escape` paying any other script is refused (`InvalidShape`)!
//! 3. After `POST /poison`, even `POST /escape` is permanently refused (`Poisoned`, zero receipts).

use policy_crypto::secp256k1::{EcdsaSignature, PublicKey};
use policy_crypto::{double_sha256, GuardianKey, KdfParams, PinSlots};
use policy_ffi::{PolicyConfig, Refusal, TxClass};
use policy_node::{
    spawn_http_server, EscapeHttpRequest, FreezeHttpRequest, GuardianNode, OutputJson,
    SignHttpRequest, StepHttpResponse, TickHttpRequest,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

fn cfg() -> PolicyConfig {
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
fn freeze_silence_non_refund_and_lockdown_escape_exclusivity() {
    let p2wpkh_hot = [vec![0x00, 0x14], vec![0x11u8; 20]].concat();
    let p2wsh_escape = [vec![0x00, 0x20], vec![0x22u8; 32]].concat();

    let node_n = Arc::new(
        GuardianNode::new(
            cfg(),
            PinSlots::enroll(KdfParams::TEST_FAST, b"p-norm", b"p-dur", [1u8; 16], [2u8; 16]).unwrap(),
            GuardianKey::from_bytes([0x51u8; 32]),
        )
        .unwrap(),
    );
    let node_d = Arc::new(
        GuardianNode::new(
            cfg(),
            PinSlots::enroll(KdfParams::TEST_FAST, b"p-dur", b"p-norm", [1u8; 16], [2u8; 16]).unwrap(),
            GuardianKey::from_bytes([0x51u8; 32]),
        )
        .unwrap(),
    );
    node_n.set_escape_script(p2wsh_escape.clone());
    node_d.set_escape_script(p2wsh_escape.clone());

    let (addr_n, _) = spawn_http_server(Arc::clone(&node_n), "127.0.0.1:0").unwrap();
    let (addr_d, _) = spawn_http_server(Arc::clone(&node_d), "127.0.0.1:0").unwrap();

    // 1. Admit a Hot spend of 20_000 + 500 = 20_500 (remaining_hot_budget = 59_500)
    let txid = [0x91u8; 32];
    let sign_body = serde_json::to_string(&SignHttpRequest {
        txid_hex: hex::encode(txid),
        tx_class: TxClass::Hot,
        outputs: vec![OutputJson {
            amount: 20_000,
            script_hex: hex::encode(&p2wpkh_hot),
        }],
        fee: 500,
        pin: "p-norm".into(),
        now: 1000,
        sighash_hex: None,
    })
    .unwrap();
    assert_eq!(post(addr_n, "/sign", &sign_body), post(addr_d, "/sign", &sign_body));

    // 2. Freeze that held spend at t=1100: byte-identical SILENCE + pending_count=0 + budget STILL 59_500!
    let freeze_body = serde_json::to_string(&FreezeHttpRequest {
        txid_hex: hex::encode(txid),
        pin: "p-norm".into(),
        now: 1100,
    })
    .unwrap();
    let (sn, bn) = post(addr_n, "/freeze", &freeze_body);
    let (sd, bd) = post(addr_d, "/freeze", &freeze_body);
    assert_eq!(sn, 200);
    assert_eq!(sd, 200);
    assert_eq!(bn, bd);
    let fr: StepHttpResponse = serde_json::from_str(&bn).unwrap();
    assert!(fr.obs.accepted);
    assert_eq!(fr.obs.pending_count, 0);
    assert_eq!(fr.obs.remaining_hot_budget, 59_500);
    assert!(fr.receipts.is_empty());

    // 3. Advance Duress node past cutoff (t=2800) -> enters Lockdown
    let tick_post = serde_json::to_string(&TickHttpRequest { now: 2800 }).unwrap();
    let (_, lock_raw) = post(addr_d, "/tick", &tick_post);
    let lock_resp: StepHttpResponse = serde_json::from_str(&lock_raw).unwrap();
    assert_eq!(lock_resp.obs.refusal, Refusal::LockedDown);

    // 4. Under Lockdown, Escape to wrong script is REFUSED!
    let bad_esc = serde_json::to_string(&EscapeHttpRequest {
        txid_hex: hex::encode([0x92u8; 32]),
        outputs: vec![OutputJson {
            amount: 50_000,
            script_hex: hex::encode(&p2wpkh_hot),
        }],
        fee: 500,
        now: 2850,
        sighash_hex: None,
    })
    .unwrap();
    let (_, bad_raw) = post(addr_d, "/escape", &bad_esc);
    let bad_resp: StepHttpResponse = serde_json::from_str(&bad_raw).unwrap();
    assert!(!bad_resp.obs.accepted);
    assert_eq!(bad_resp.obs.refusal, Refusal::InvalidShape);
    assert!(bad_resp.receipts.is_empty());

    // 5. Under Lockdown, Escape to committed `p2wsh_escape` SUCCEEDS with valid ECDSA DER receipt!
    let esc_txid = [0x93u8; 32];
    let ok_esc = serde_json::to_string(&EscapeHttpRequest {
        txid_hex: hex::encode(esc_txid),
        outputs: vec![OutputJson {
            amount: 50_000,
            script_hex: hex::encode(&p2wsh_escape),
        }],
        fee: 500,
        now: 2860,
        sighash_hex: None,
    })
    .unwrap();
    let (_, ok_raw) = post(addr_d, "/escape", &ok_esc);
    let ok_resp: StepHttpResponse = serde_json::from_str(&ok_raw).unwrap();
    assert!(ok_resp.obs.accepted);
    assert_eq!(ok_resp.receipts.len(), 1);
    let r = &ok_resp.receipts[0];
    let pk = PublicKey::from_compressed(&hex::decode(&r.guardian_pubkey_hex).unwrap()).unwrap();
    let sig = EcdsaSignature::from_der(&hex::decode(&r.ecdsa_sig_der_hex).unwrap()).unwrap();
    assert!(pk.verify_prehash(&double_sha256(&esc_txid), &sig));

    // 6. After POST /poison, even committed Escape is permanently refused (`Poisoned`, zero receipts)!
    let _ = post(addr_d, "/poison", "{}");
    let (_, p_raw) = post(addr_d, "/escape", &ok_esc);
    let p_resp: StepHttpResponse = serde_json::from_str(&p_raw).unwrap();
    assert!(!p_resp.obs.accepted);
    assert_eq!(p_resp.obs.refusal, Refusal::Poisoned);
    assert!(p_resp.receipts.is_empty());
}
