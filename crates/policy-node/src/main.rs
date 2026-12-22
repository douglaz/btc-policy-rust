#![forbid(unsafe_code)]

use policy_crypto::ceremony::{create_echo_restore, create_enrollment_offer, EndorsementBundle};
use policy_crypto::{GuardianKey, KdfParams, PinSlots};
use policy_fed::PeerPsk;
use policy_ffi::PolicyConfig;
use policy_node::{spawn_http_server, GuardianNode};
use policy_wal::WalKey;
use std::path::PathBuf;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode = "serve".to_string();
    let mut bind = "127.0.0.1:8787".to_string();
    let mut wal_path: Option<String> = None;
    let mut bundle_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut hook_path: Option<PathBuf> = None;
    let mut network = "regtest".to_string();
    let mut node_id: u32 = 1;
    let mut cfg = PolicyConfig {
        hot_max_tx: 50_000,
        hot_max_window: 100_000,
        hot_window_secs: 3_600,
        max_fee_sats: 10_000,
        hold_secs: 600,
        duress_delay_secs: 3_600,
        dust_relay_fee: 3_000,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--enroll" => {
                mode = "enroll".to_string();
                i += 1;
            }
            "--endorse" => {
                mode = "endorse".to_string();
                i += 1;
            }
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 2;
            }
            "--wal" if i + 1 < args.len() => {
                wal_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--bundle" if i + 1 < args.len() => {
                bundle_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--hook" if i + 1 < args.len() => {
                hook_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--network" if i + 1 < args.len() => {
                network = args[i + 1].clone();
                i += 2;
            }
            "--node-id" if i + 1 < args.len() => {
                node_id = args[i + 1].parse()?;
                i += 2;
            }
            "--hot-max-tx" if i + 1 < args.len() => {
                cfg.hot_max_tx = args[i + 1].parse()?;
                i += 2;
            }
            "--hot-max-window" if i + 1 < args.len() => {
                cfg.hot_max_window = args[i + 1].parse()?;
                i += 2;
            }
            "--hold-secs" if i + 1 < args.len() => {
                cfg.hold_secs = args[i + 1].parse()?;
                i += 2;
            }
            "--duress-delay-secs" if i + 1 < args.len() => {
                cfg.duress_delay_secs = args[i + 1].parse()?;
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "Usage:\n  \
                     btc-policy-node-rs --enroll --node-id N [--out offer.json]\n  \
                     btc-policy-node-rs --endorse --node-id N --bundle endorsement.json [--out echo.json]\n  \
                     btc-policy-node-rs [--bind ADDR] [--wal PATH] [--hook BIN] [--network regtest|signet|testnet4] [--node-id N]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    // V9 mainnet refusal gate (matching Protocol v2 pilot safety rules).
    if network.eq_ignore_ascii_case("mainnet") || network.eq_ignore_ascii_case("bitcoin") {
        return Err("refusing to run on mainnet: experimental node supports regtest/signet/testnet4 only".into());
    }

    let mut key_seed = [0x42u8; 32];
    key_seed[0] = (node_id & 0xff) as u8;
    let key = GuardianKey::from_bytes(key_seed);
    let psk_bytes = [0x77u8; 32];

    match mode.as_str() {
        "enroll" => {
            let offer = create_enrollment_offer(node_id, key.secret_key(), &psk_bytes)?;
            let json = serde_json::to_string_pretty(&offer)?;
            if let Some(out) = out_path {
                std::fs::write(&out, &json)?;
                println!("wrote enrollment offer to {out}");
            } else {
                println!("{json}");
            }
            Ok(())
        }
        "endorse" => {
            let bp = bundle_path.ok_or("--endorse requires --bundle <endorsement.json>")?;
            let bundle: EndorsementBundle = serde_json::from_str(&std::fs::read_to_string(bp)?)?;
            let att = create_echo_restore(&bundle, key.secret_key())?;
            let json = serde_json::to_string_pretty(&att)?;
            if let Some(out) = out_path {
                std::fs::write(&out, &json)?;
                println!("wrote echo-restore attestation to {out}");
            } else {
                println!("{json}");
            }
            Ok(())
        }
        _ => {
            let pins = PinSlots::enroll(
                KdfParams::TEST_FAST,
                b"demo-normal-pin",
                b"demo-duress-pin",
                [0x11u8; 16],
                [0x22u8; 16],
            )
            .map_err(|e| e.to_string())?;
            let node = if let Some(path) = wal_path {
                Arc::new(
                    GuardianNode::open_or_poison_on_tamper(
                        node_id,
                        cfg,
                        pins,
                        key,
                        path,
                        WalKey::from_master_bytes([0x55u8; 32]),
                        PeerPsk::from_bytes(psk_bytes),
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                Arc::new(GuardianNode::new(cfg, pins, key).map_err(|e| e.to_string())?)
            };
            if let Some(hook) = hook_path {
                node.set_alert_hook(hook);
            }
            let (addr, handle) = spawn_http_server(node, &bind)?;
            println!(
                "btc-policy-node-rs listening on http://{addr} (network={network}, node_id={node_id})"
            );
            handle.join().expect("server thread panicked");
            Ok(())
        }
    }
}
