//! Live Bitcoin Core (`bitcoind -regtest`) consensus end-to-end settlement test.
//!
//! When `BTC_POLICY_REGTEST_BITCOIND=1` is set (and `bitcoind` is in `PATH`), this test:
//! 1. Launches an isolated ephemeral `bitcoind -regtest` daemon.
//! 2. Seals a 2-of-3 Protocol v2 ceremony (`assemble_and_seal_from_offers`), derives the real
//!    `bcrt1q...` P2WSH VaultScript deposit address, and funds it on-chain via `sendtoaddress`.
//! 3. Spawns 3 live `GuardianNode` HTTP servers and executes a full cooperative Hot spend
//!    (`execute_cooperative_spend`) with verified Lean 4 BIP-143 sighash + real secp256k1 low-S
//!    DER signatures + BIP-141 P2WSH cooperative witness stack -> `sendrawtransaction` -> confirms!
//! 4. Funds a second vault UTXO, mines 144 blocks, and executes a real BIP-68 CSV Recovery spend
//!    (`execute_recovery_broadcast`, ELSE branch) -> `sendrawtransaction` -> confirms on-chain!

use policy_btc::BitcoinRpcClient;
use policy_crypto::ceremony::create_enrollment_offer;
use policy_crypto::custody::NodeMasterSeed;
use policy_crypto::secp256k1::SecretKey;
use policy_crypto::{KdfParams, PinSlots};
use policy_fed::PeerEndpoint;
use policy_ffi::{PolicyConfig, TxClass, TxOut};
use policy_node::{spawn_http_server, GuardianNode};
use policy_operator::ceremony_ops::assemble_and_seal_from_offers;
use policy_operator::workflow::{
    execute_cooperative_spend, execute_recovery_broadcast, SpendInputRef,
};
use serde_json::json;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct BitcoindGuard {
    child: Child,
    datadir: PathBuf,
}

impl Drop for BitcoindGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn sk_from_u8(v: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = v;
    SecretKey::from_bytes(&b).unwrap()
}

#[test]
fn live_bitcoind_regtest_cooperative_and_csv_recovery_settlement() {
    if std::env::var("BTC_POLICY_REGTEST_BITCOIND").ok().as_deref() != Some("1") {
        return;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let datadir = std::env::temp_dir().join(format!("btc-policy-rust-regtest-{nanos}"));
    std::fs::create_dir_all(&datadir).unwrap();
    let rpc_port = free_port();
    let p2p_port = free_port();
    let bitcoind = std::env::var("BITCOIND_BIN").unwrap_or_else(|_| "bitcoind".to_string());

    let child = Command::new(&bitcoind)
        .args([
            "-regtest",
            "-server=1",
            "-listen=0",
            "-txindex=1",
            "-fallbackfee=0.0001",
            &format!("-rpcport={rpc_port}"),
            &format!("-port={p2p_port}"),
            &format!("-datadir={}", datadir.display()),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bitcoind -regtest");

    let guard = BitcoindGuard { child, datadir };
    let cookie = guard.datadir.join("regtest/.cookie");
    let host_port = format!("127.0.0.1:{rpc_port}");

    // Wait for bitcoind RPC readiness
    let rpc = (0..60)
        .find_map(|_| {
            if let Ok(rpc) = BitcoinRpcClient::from_cookie_file(&host_port, &cookie, None) {
                if rpc.get_blockchain_info().is_ok() {
                    return Some(rpc);
                }
            }
            thread::sleep(Duration::from_millis(250));
            None
        })
        .expect("bitcoind regtest RPC ready");

    // Create miner wallet and mine 101 mature coinbase blocks
    let _ = rpc
        .call("createwallet", json!(["miner"]))
        .expect("create miner wallet");
    let miner_rpc =
        BitcoinRpcClient::from_cookie_file(&host_port, &cookie, Some("miner")).unwrap();
    let miner_addr = miner_rpc
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let _ = miner_rpc
        .call("generatetoaddress", json!([101, miner_addr]))
        .unwrap();

    // 1. Ceremony PoP enrollment & seal for 2-of-3 vault (CSV = 144 blocks)
    let user_sk = sk_from_u8(31);
    let seed = NodeMasterSeed::from_bytes([0x91u8; 32]);
    let mut offers = Vec::new();
    let mut peers = Vec::new();
    let policy = PolicyConfig {
        hot_max_tx: 500_000,
        hot_max_window: 1_000_000,
        hot_window_secs: 3_600,
        max_fee_sats: 10_000,
        hold_secs: 600,
        duress_delay_secs: 1_800,
        dust_relay_fee: 3_000,
    };

    for id in 1..=3u32 {
        let gkey = seed.derive_guardian_key(id);
        let psk = seed.derive_peer_psk_bytes(id, 0);
        offers.push(create_enrollment_offer(id, gkey.secret_key(), &psk).unwrap());

        let node = Arc::new(
            GuardianNode::new(
                policy,
                PinSlots::enroll(
                    KdfParams::TEST_FAST,
                    b"live-normal",
                    b"live-duress",
                    [id as u8; 16],
                    [(id + 20) as u8; 16],
                )
                .unwrap(),
                gkey,
            )
            .unwrap(),
        );
        let (addr, _) = spawn_http_server(node, "127.0.0.1:0").unwrap();
        peers.push(PeerEndpoint {
            peer_id: id,
            host_port: addr.to_string(),
        });
    }

    let pkg = assemble_and_seal_from_offers(
        "regtest",
        2,
        &hex::encode(user_sk.public_key().to_compressed()),
        &offers,
        144,
        policy,
    )
    .unwrap();

    // 2. Fund vault P2WSH deposit address with 0.002 BTC (200_000 sats) and confirm
    let fund_txid = miner_rpc
        .call("sendtoaddress", json!([pkg.vault_address, 0.002]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let _ = miner_rpc
        .call("generatetoaddress", json!([1, miner_addr]))
        .unwrap();

    // Find exact vout paying our P2WSH scriptPubKey
    let decoded = miner_rpc
        .call("getrawtransaction", json!([fund_txid, true]))
        .unwrap();
    let vout = decoded["vout"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["scriptPubKey"]["hex"].as_str() == Some(pkg.script_pubkey_hex.as_str()))
        .expect("vault output found")["n"]
        .as_u64()
        .unwrap() as u32;

    // 3. Execute live 2-of-3 cooperative Hot spend -> Bitcoin Core consensus accepts & mines it!
    let dest_addr = miner_rpc
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let dest_spk_hex = miner_rpc
        .call("getaddressinfo", json!([dest_addr]))
        .unwrap()["scriptPubKey"]
        .as_str()
        .unwrap()
        .to_string();
    let dest_spk = hex::decode(&dest_spk_hex).unwrap();

    let hot_res = execute_cooperative_spend(
        &pkg,
        &user_sk,
        peers,
        &SpendInputRef {
            txid_display_hex: fund_txid,
            vout,
            amount_sats: 200_000,
        },
        vec![TxOut {
            amount: 198_000,
            script_pubkey: dest_spk.clone(),
        }],
        TxClass::Hot,
        "live-normal",
        1000,
        1600,
        Duration::from_secs(10),
        Some(&rpc),
    )
    .expect("cooperative P2WSH spend must pass Bitcoin Core consensus");
    assert_eq!(hot_res.distinct_signers, 3);
    assert!(hot_res.broadcast_txid.is_some());
    let _ = miner_rpc
        .call("generatetoaddress", json!([1, miner_addr]))
        .unwrap();

    // 4. Fund second vault UTXO, mine 144 blocks, and execute live BIP-68 CSV Recovery (ELSE branch)!
    let fund2_txid = miner_rpc
        .call("sendtoaddress", json!([pkg.vault_address, 0.001]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let _ = miner_rpc
        .call("generatetoaddress", json!([144, miner_addr]))
        .unwrap();
    let decoded2 = miner_rpc
        .call("getrawtransaction", json!([fund2_txid, true]))
        .unwrap();
    let vout2 = decoded2["vout"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["scriptPubKey"]["hex"].as_str() == Some(pkg.script_pubkey_hex.as_str()))
        .expect("second vault output found")["n"]
        .as_u64()
        .unwrap() as u32;

    let (_rec_tx, rec_broadcast) = execute_recovery_broadcast(
        &pkg,
        &user_sk,
        &SpendInputRef {
            txid_display_hex: fund2_txid,
            vout: vout2,
            amount_sats: 100_000,
        },
        144,
        vec![TxOut {
            amount: 98_500,
            script_pubkey: dest_spk,
        }],
        5_000,
        Some(&rpc),
    )
    .expect("BIP-68 CSV recovery spend must pass Bitcoin Core consensus");
    assert!(rec_broadcast.is_some());
    let _ = miner_rpc
        .call("generatetoaddress", json!([1, miner_addr]))
        .unwrap();
}
