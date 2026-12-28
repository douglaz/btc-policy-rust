#![forbid(unsafe_code)]

use policy_btc::BitcoinRpcClient;
use policy_crypto::ceremony::{create_echo_restore, create_enrollment_offer, EndorsementBundle};
use policy_crypto::custody::NodeMasterSeed;
use policy_crypto::{KdfParams, PinSlots};
use policy_fed::{PeerEndpoint, PeerPsk};
use policy_ffi::PolicyConfig;
use policy_node::config::GuardianConfigFile;
use policy_node::runtime::{GuardianRuntime, RuntimeConfig};
use policy_node::{spawn_http_server, GuardianNode};
use policy_wal::WalKey;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEMO_WARNING: &str = "WARNING: INSECURE DEMONSTRATION. This guardian does not protect a vault. \
    A caller chooses the class, the digest and the time of what it signs. Its health report and its \
    signatures show that the Duress PIN was used. Without --seed-file its keys are public, and \
    without --config its PINs are. The vault guardian is --v2. See SECURITY.md.";

fn parse_peers(spec: &str) -> Vec<PeerEndpoint> {
    spec.split(',')
        .filter(|s| !s.trim().is_empty())
        .enumerate()
        .map(|(i, hp)| PeerEndpoint {
            peer_id: (i + 1) as u32,
            host_port: hp.trim().to_string(),
        })
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut invocation = std::env::args().skip(1);
    if invocation.next().as_deref() == Some("--v2") {
        std::env::set_var("LEAN_ABORT_ON_PANIC", "1");
        std::process::exit(i32::from(policy_node::rev5::main(&invocation.collect::<Vec<_>>())));
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode = "serve".to_string();
    let mut insecure_demo = false;
    let mut config_file: Option<String> = None;
    let mut bind = "127.0.0.1:8787".to_string();
    let mut wal_path: Option<String> = None;
    let mut seed_file: Option<String> = None;
    let mut bundle_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut hook_path: Option<PathBuf> = None;
    let mut rpc_host: Option<String> = None;
    let mut rpc_cookie: Option<String> = None;
    let mut peers_spec = String::new();
    let mut tick_secs: u64 = 5;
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
            "--config" if i + 1 < args.len() => {
                config_file = Some(args[i + 1].clone());
                i += 2;
            }
            "--insecure-demo" => {
                insecure_demo = true;
                i += 1;
            }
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
            "--seed-file" if i + 1 < args.len() => {
                seed_file = Some(args[i + 1].clone());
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
            "--rpc-host" if i + 1 < args.len() => {
                rpc_host = Some(args[i + 1].clone());
                i += 2;
            }
            "--rpc-cookie" if i + 1 < args.len() => {
                rpc_cookie = Some(args[i + 1].clone());
                i += 2;
            }
            "--peers" if i + 1 < args.len() => {
                peers_spec = args[i + 1].clone();
                i += 2;
            }
            "--tick-secs" if i + 1 < args.len() => {
                tick_secs = args[i + 1].parse()?;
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
            "--version" | "-V" => {
                println!("btc-policy-node-rs {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "{}\n\nInsecure demonstration, which protects no vault:\n  \
                     btc-policy-node-rs --insecure-demo --enroll --node-id N [--seed-file FILE] [--out offer.json]\n  \
                     btc-policy-node-rs --insecure-demo --endorse --node-id N [--seed-file FILE] --bundle endorsement.json [--out echo.json]\n  \
                     btc-policy-node-rs --insecure-demo [--config FILE] [--bind ADDR] [--wal PATH] [--seed-file FILE] [--hook BIN] [--rpc-host HOST:PORT --rpc-cookie FILE] [--peers h1:p1,h2:p2] [--tick-secs N] [--network regtest|signet|testnet4] [--node-id N]",
                    policy_node::rev5::USAGE
                );
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    if !insecure_demo {
        return Err(
            "without --v2 this program is an insecure demonstration that protects no vault: \
                    use --v2, or accept that with --insecure-demo"
                .into(),
        );
    }
    eprintln!("{DEMO_WARNING}");

    if let Some(ref cfg_path) = config_file {
        let fcfg = GuardianConfigFile::load(cfg_path).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        let (seed, pins) = fcfg.load_custody_secrets().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        let key = seed.derive_guardian_key(fcfg.node_id);
        let wal_master = seed.derive_wal_master_bytes(fcfg.node_id);
        let ack_psk = seed.derive_peer_psk_bytes(fcfg.node_id, 0);
        let node = if let Some(ref wp) = fcfg.wal_path {
            Arc::new(
                GuardianNode::open_or_poison_on_tamper(
                    fcfg.node_id,
                    fcfg.policy,
                    pins,
                    key,
                    wp,
                    WalKey::from_master_bytes(*wal_master),
                    PeerPsk::from_bytes(*ack_psk),
                )
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
            )
        } else {
            Arc::new(
                GuardianNode::new(fcfg.policy, pins, key)
                    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?,
            )
        };
        if let Some(ref hook) = fcfg.hook_binary {
            node.set_alert_hook(hook.clone());
        }
        if let Some(ref esc_hex) = fcfg.escape_script_hex {
            node.set_escape_script(hex::decode(esc_hex)?);
        }
        if !fcfg.allowlist_scripts_hex.is_empty() {
            let mut al = Vec::with_capacity(fcfg.allowlist_scripts_hex.len());
            for s in &fcfg.allowlist_scripts_hex {
                al.push(hex::decode(s)?);
            }
            node.set_allowlist(al);
        }
        for p in &fcfg.peers {
            let psk = seed.derive_peer_psk_bytes(fcfg.node_id, p.peer_id);
            node.register_carrier_peer(p.peer_id, PeerPsk::from_bytes(*psk));
        }
        let rpc = match (&fcfg.rpc_host, &fcfg.rpc_cookie) {
            (Some(host), Some(cookie)) => {
                Some(Arc::new(BitcoinRpcClient::from_cookie_file(host, cookie, None)?))
            }
            _ => None,
        };
        let _rt = GuardianRuntime::spawn(
            Arc::clone(&node),
            rpc,
            RuntimeConfig {
                node_id: fcfg.node_id,
                tick_interval: Duration::from_secs(fcfg.tick_secs),
                reorg_poll_interval: Duration::from_secs(fcfg.tick_secs),
                peers: fcfg.peers.clone(),
                peer_psk: PeerPsk::from_bytes(*ack_psk),
            },
        );
        let (addr, handle) = spawn_http_server(node, &fcfg.bind)?;
        println!(
            "btc-policy-node-rs listening on http://{addr} (config={cfg_path}, network={}, node_id={})",
            fcfg.network, fcfg.node_id
        );
        handle.join().expect("server thread panicked");
        return Ok(());
    }

    // V9 mainnet refusal gate
    if network.eq_ignore_ascii_case("mainnet") || network.eq_ignore_ascii_case("bitcoin") {
        return Err("refusing to run on mainnet: experimental node supports regtest/signet/testnet4 only".into());
    }

    let seed = if let Some(ref path) = seed_file {
        NodeMasterSeed::load_hex_file(path)?
    } else {
        let mut demo = [0x42u8; 32];
        demo[0] = (node_id & 0xff) as u8;
        NodeMasterSeed::from_bytes(demo)
    };
    let key = seed.derive_guardian_key(node_id);
    let wal_master = seed.derive_wal_master_bytes(node_id);
    let ack_psk_bytes = seed.derive_peer_psk_bytes(node_id, 0);

    match mode.as_str() {
        "enroll" => {
            let offer = create_enrollment_offer(node_id, key.secret_key(), &ack_psk_bytes)?;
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
                        WalKey::from_master_bytes(*wal_master),
                        PeerPsk::from_bytes(*ack_psk_bytes),
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                Arc::new(GuardianNode::new(cfg, pins, key).map_err(|e| e.to_string())?)
            };
            if let Some(hook) = hook_path {
                node.set_alert_hook(hook);
            }

            let peers = parse_peers(&peers_spec);
            for p in &peers {
                let psk = seed.derive_peer_psk_bytes(node_id, p.peer_id);
                node.register_carrier_peer(p.peer_id, PeerPsk::from_bytes(*psk));
            }

            let rpc = match (rpc_host, rpc_cookie) {
                (Some(host), Some(cookie)) => {
                    Some(Arc::new(BitcoinRpcClient::from_cookie_file(host, cookie, None)?))
                }
                _ => None,
            };

            let _runtime = GuardianRuntime::spawn(
                Arc::clone(&node),
                rpc,
                RuntimeConfig {
                    node_id,
                    tick_interval: Duration::from_secs(tick_secs.max(1)),
                    reorg_poll_interval: Duration::from_secs(tick_secs.max(1)),
                    peers,
                    peer_psk: PeerPsk::from_bytes(*ack_psk_bytes),
                },
            );

            let (addr, handle) = spawn_http_server(node, &bind)?;
            println!(
                "btc-policy-node-rs listening on http://{addr} (network={network}, node_id={node_id})"
            );
            handle.join().expect("server thread panicked");
            Ok(())
        }
    }
}
