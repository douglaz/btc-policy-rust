#![forbid(unsafe_code)]

use policy_btc::psbt::PsbtV0;
use policy_btc::BitcoinRpcClient;
use policy_crypto::ceremony::EnrollmentOffer;
use policy_crypto::custody::{load_strict_secret_file, NodeMasterSeed};
use policy_fed::{PeerEndpoint, QuorumCoordinator};
use policy_ffi::{PolicyConfig, TxClass, TxOut};
use policy_operator::ceremony_ops::{assemble_and_seal_from_offers, CeremonyPackage};
use policy_operator::test_sign::dry_run_test_sign;
use policy_operator::watch::snapshot_vault;
use policy_operator::workflow::{
    execute_cooperative_spend, execute_recovery_broadcast, plan_escape_with_optional_cpfp,
    SpendInputRef,
};
use policy_operator::{
    federation_status, plan_recovery, retire_federation, seal_ceremony,
    verify_descriptor_backup_file, CeremonySpec,
};
use serde_json::json;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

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

/// An interrupted `watch` exits 1 and says what it leaves behind (`OPR-50`).
fn exit_on_interrupt(scanning: Arc<AtomicBool>) -> std::io::Result<()> {
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            eprintln!("interrupted: the vault's coins were not read, nothing was written or sent");
            if scanning.load(Ordering::Acquire) {
                eprintln!(
                    "Bitcoin Core may still be finishing this program's full scan. Its result is \
                     lost. A later run waits for it to end, then starts its own."
                );
            }
            std::process::exit(1);
        }
    });
    Ok(())
}

fn load_pin_file(path: &str) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let raw = load_strict_secret_file(path)?;
    Ok(Zeroizing::new(
        String::from_utf8_lossy(&raw).trim().to_string(),
    ))
}

fn print_usage() {
    println!(
        "Usage: btc-policy-operator-rs <command> [args...]\n\
         Commands:\n  \
           key new --out FILE\n  \
           ceremony assemble --spec FILE --out DIR\n  \
           ceremony seal --assembly DIR\n  \
           backup-verify-v2 DIR\n  \
           ceremony-assemble <network> <threshold> <user_pk_hex> <csv_blocks> <offers.json> <out_pkg.json>\n  \
           ceremony-seal <spec.json>\n  \
           backup-verify <descriptor-backup.json>\n  \
           test-sign <policy.json> <hot|escape|refresh> <dest_script_hex> <amount_sats> <fee_sats>\n  \
           spend <pkg.json> <user_seed_0600.hex> <peers> <prev_txid> <prev_vout> <prev_sats> <dest_script_hex> <amount_sats> <pin_0600.txt> <admit_now> <release_now> [rpc_host rpc_cookie]\n  \
           refresh <pkg.json> <user_seed_0600.hex> <peers> <prev_txid> <prev_vout> <prev_sats> <vault_script_hex> <amount_sats> <pin_0600.txt> <admit_now> <release_now> [rpc_host rpc_cookie]\n  \
           escape-cpfp <prev_txid> <prev_vout> <prev_sats> <cold_script_hex> <parent_fee> <max_parent_fee> <child_fee> <max_child_fee>\n  \
           freeze <peers> <txid_hex> <pin_0600.txt> <now>\n  \
           recover-plan <descriptor-backup.json> <csv_blocks> <nsequence> <dest_script_hex> <amount_sats> <fee_sats> <max_child_fee>\n  \
           recover-finalize <pkg.json> <user_seed_0600.hex> <prev_txid> <prev_vout> <prev_sats> <nsequence> <dest_script_hex> <amount_sats> <max_child_fee> [rpc_host rpc_cookie]\n  \
           psbt-inspect <psbt_hex_file>\n  \
           watch <threshold> <peers> <descriptor-backup.json> [rpc_host rpc_cookie]\n  \
           status <peers>\n  \
           retire <peers>"
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return Ok(());
    }
    use std::path::Path;
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["key", "new", "--out", path] => return Ok(policy_operator::rev5::key_new(Path::new(path))?),
        ["ceremony", "assemble", "--spec", spec, "--out", path] => {
            return Ok(policy_operator::rev5::assemble(Path::new(spec), Path::new(path))?);
        }
        ["ceremony", "seal", "--assembly", path] => return Ok(policy_operator::rev5::seal(Path::new(path))?),
        ["backup-verify-v2", path] => {
            let manifest = policy_operator::rev5::check_backup(Path::new(path))?;
            println!("ok: sealed descriptor backup for {} on {}", manifest.manifest_hash, manifest.network);
            return Ok(());
        }
        _ => {}
    }
    match args[0].as_str() {
        "ceremony-assemble" if args.len() == 7 => {
            let network = &args[1];
            let threshold: usize = args[2].parse()?;
            let user_pk_hex = &args[3];
            let csv_blocks: u32 = args[4].parse()?;
            let offers: Vec<EnrollmentOffer> =
                serde_json::from_str(&std::fs::read_to_string(&args[5])?)?;
            let policy = PolicyConfig {
                hot_max_tx: 50_000,
                hot_max_window: 100_000,
                hot_window_secs: 3_600,
                max_fee_sats: 10_000,
                hold_secs: 600,
                duress_delay_secs: 3_600,
                dust_relay_fee: 3_000,
            };
            let pkg = assemble_and_seal_from_offers(
                network,
                threshold,
                user_pk_hex,
                &offers,
                csv_blocks,
                policy,
            )?;
            let out_json = serde_json::to_string_pretty(&pkg)?;
            std::fs::write(&args[6], &out_json)?;
            println!(
                "sealed ceremony written to {} (vault_address={})",
                args[6], pkg.vault_address
            );
            Ok(())
        }
        "ceremony-seal" if args.len() == 2 => {
            let raw = std::fs::read_to_string(&args[1])?;
            let spec: CeremonySpec = serde_json::from_str(&raw)?;
            let sealed = seal_ceremony(&spec)?;
            println!("{}", serde_json::to_string_pretty(&sealed)?);
            Ok(())
        }
        "backup-verify" if args.len() == 2 => {
            let backup = verify_descriptor_backup_file(&args[1])?;
            println!("{}", serde_json::to_string_pretty(&backup)?);
            Ok(())
        }
        "test-sign" if args.len() == 6 => {
            let policy: PolicyConfig = serde_json::from_str(&std::fs::read_to_string(&args[1])?)?;
            let tx_class = match args[2].to_ascii_lowercase().as_str() {
                "hot" => TxClass::Hot,
                "escape" => TxClass::Escape,
                "refresh" => TxClass::Refresh,
                other => return Err(format!("invalid tx_class: {other}").into()),
            };
            let script = hex::decode(&args[3])?;
            let amount: u64 = args[4].parse()?;
            let fee: u64 = args[5].parse()?;
            let report = dry_run_test_sign(
                &policy,
                vec![0x01u8; 32],
                tx_class,
                vec![TxOut {
                    amount,
                    script_pubkey: script,
                }],
                fee,
                1000,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.would_accept {
                std::process::exit(1);
            }
            Ok(())
        }
        cmd @ ("spend" | "refresh") if args.len() == 12 || args.len() == 14 => {
            let pkg: CeremonyPackage = serde_json::from_str(&std::fs::read_to_string(&args[1])?)?;
            let seed = NodeMasterSeed::load_hex_file(&args[2])?;
            let user_key = seed.derive_guardian_key(0);
            let peers = parse_peers(&args[3]);
            let input = SpendInputRef {
                txid_display_hex: args[4].clone(),
                vout: args[5].parse()?,
                amount_sats: args[6].parse()?,
            };
            let dest_script = hex::decode(&args[7])?;
            let amount_sats: u64 = args[8].parse()?;
            let pin = load_pin_file(&args[9])?;
            let admit_now: u64 = args[10].parse()?;
            let release_now: u64 = args[11].parse()?;
            let rpc = if args.len() == 14 {
                Some(BitcoinRpcClient::from_cookie_file(&args[12], &args[13], None)?)
            } else {
                None
            };
            let cls = if cmd == "refresh" {
                TxClass::Refresh
            } else {
                TxClass::Hot
            };
            let res = execute_cooperative_spend(
                &pkg,
                user_key.secret_key(),
                peers,
                &input,
                vec![TxOut {
                    amount: amount_sats,
                    script_pubkey: dest_script,
                }],
                cls,
                pin.as_str(),
                admit_now,
                release_now,
                Duration::from_secs(15),
                rpc.as_ref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&res.finalized)?);
            if let Some(txid) = res.broadcast_txid {
                println!("broadcast_txid={txid}");
            }
            Ok(())
        }
        "escape-cpfp" if args.len() == 9 => {
            let input = SpendInputRef {
                txid_display_hex: args[1].clone(),
                vout: args[2].parse()?,
                amount_sats: args[3].parse()?,
            };
            let cold_script = hex::decode(&args[4])?;
            let parent_fee: u64 = args[5].parse()?;
            let max_parent_fee: u64 = args[6].parse()?;
            let child_fee: u64 = args[7].parse()?;
            let max_child_fee: u64 = args[8].parse()?;
            let (parent, child) = plan_escape_with_optional_cpfp(
                &input,
                cold_script,
                parent_fee,
                max_parent_fee,
                Some(child_fee),
                max_child_fee,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "parent_txid": parent.txid_display_hex(),
                    "child_txid": child.map(|c| c.txid_display_hex()),
                }))?
            );
            Ok(())
        }
        "freeze" if args.len() == 5 => {
            let peers = parse_peers(&args[1]);
            let txid_hex = &args[2];
            let pin = load_pin_file(&args[3])?;
            let now: u64 = args[4].parse()?;
            let coord = QuorumCoordinator::new(1, peers, Duration::from_secs(10))?;
            let body = json!({
                "txid_hex": txid_hex,
                "pin": pin.as_str(),
                "now": now,
            })
            .to_string();
            let res = coord.broadcast_json("/freeze", &body);
            println!("freeze acknowledged by {}/{} guardians", res.responses.len(), res.total_peers);
            Ok(())
        }
        "recover-plan" if args.len() == 8 => {
            let backup = verify_descriptor_backup_file(&args[1])?;
            let csv_blocks: u32 = args[2].parse()?;
            let n_seq: u32 = args[3].parse()?;
            let script = hex::decode(&args[4])?;
            let amount: u64 = args[5].parse()?;
            let fee: u64 = args[6].parse()?;
            let max_child_fee: u64 = args[7].parse()?;
            let plan = plan_recovery(
                &backup,
                csv_blocks,
                n_seq,
                &[TxOut {
                    amount,
                    script_pubkey: script,
                }],
                fee,
                max_child_fee,
            )?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
            Ok(())
        }
        "recover-finalize" if args.len() == 10 || args.len() == 12 => {
            let pkg: CeremonyPackage = serde_json::from_str(&std::fs::read_to_string(&args[1])?)?;
            let seed = NodeMasterSeed::load_hex_file(&args[2])?;
            let user_key = seed.derive_guardian_key(0);
            let input = SpendInputRef {
                txid_display_hex: args[3].clone(),
                vout: args[4].parse()?,
                amount_sats: args[5].parse()?,
            };
            let n_seq: u32 = args[6].parse()?;
            let script = hex::decode(&args[7])?;
            let amount: u64 = args[8].parse()?;
            let max_child_fee: u64 = args[9].parse()?;
            let rpc = if args.len() == 12 {
                Some(BitcoinRpcClient::from_cookie_file(&args[10], &args[11], None)?)
            } else {
                None
            };
            let (finalized, broadcast_txid) = execute_recovery_broadcast(
                &pkg,
                user_key.secret_key(),
                &input,
                n_seq,
                vec![TxOut {
                    amount,
                    script_pubkey: script,
                }],
                max_child_fee,
                rpc.as_ref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&finalized)?);
            if let Some(txid) = broadcast_txid {
                println!("broadcast_txid={txid}");
            }
            Ok(())
        }
        "psbt-inspect" if args.len() == 2 => {
            let raw_hex = std::fs::read_to_string(&args[1])?;
            let bytes = hex::decode(raw_hex.trim())?;
            let psbt = PsbtV0::deserialize(&bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "inputs": psbt.inputs.len(),
                    "outputs": psbt.output_count,
                    "partial_sig_counts": psbt.inputs.iter().map(|i| i.partial_sigs.len()).collect::<Vec<_>>(),
                    "finalized_inputs": psbt.inputs.iter().filter(|i| i.final_script_witness.is_some()).count(),
                }))?
            );
            Ok(())
        }
        "watch" if args.len() == 4 || args.len() == 6 => {
            let threshold: usize = args[1].parse()?;
            let peers = parse_peers(&args[2]);
            let backup = verify_descriptor_backup_file(&args[3])?;
            let rpc = match args.get(4..6) {
                Some([host, cookie]) => Some(BitcoinRpcClient::from_cookie_file(host, cookie, None)?),
                _ => None,
            };
            let scanning = Arc::new(AtomicBool::new(false));
            exit_on_interrupt(Arc::clone(&scanning))?;
            let snap = snapshot_vault(
                threshold,
                &peers,
                &backup,
                rpc.as_ref(),
                Duration::from_secs(5),
                &scanning,
            );
            println!("{}", serde_json::to_string_pretty(&snap)?);
            // Coins that were asked for and not read are a refusal (`OPR-82`).
            if !snap.quorum_healthy || rpc.is_some() != snap.utxo_count.is_some() {
                std::process::exit(1);
            }
            Ok(())
        }
        "status" if args.len() == 2 => {
            let peers = parse_peers(&args[1]);
            let statuses = federation_status(&peers, Duration::from_secs(5));
            for (id, res) in statuses {
                match res {
                    Ok(s) => {
                        println!("peer {id}: {}", serde_json::to_string(&s)?);
                        if let Some(warning) = s.escape_warning() {
                            eprintln!("WARN: peer {id}: {warning}");
                        }
                    }
                    Err(e) => println!("peer {id}: ERROR {e}"),
                }
            }
            Ok(())
        }
        "retire" if args.len() == 2 => {
            let peers = parse_peers(&args[1]);
            let res = retire_federation(peers, Duration::from_secs(10))?;
            println!(
                "retired {}/{} guardian peers",
                res.responses.len(),
                res.total_peers
            );
            Ok(())
        }
        other => Err(format!("unknown command or wrong arguments: {other}").into()),
    }
}
