#![forbid(unsafe_code)]

use policy_btc::psbt::PsbtV0;
use policy_btc::BitcoinRpcClient;
use policy_fed::PeerEndpoint;
use policy_ffi::TxOut;
use policy_operator::recover::{self, At};
use policy_operator::watch::snapshot_vault;
use policy_operator::workflow::{plan_escape_with_optional_cpfp, SpendInputRef};
use policy_operator::{escape_warning, federation_status, plan_recovery, verify_descriptor_backup_file};
use serde_json::json;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

/// An interrupted `watch` or `recover` exits 1 and says what it leaves behind (`OPR-50`).
fn exit_on_interrupt(at: Arc<Mutex<At>>) -> std::io::Result<()> {
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            let at = *at.lock().expect("the command's place");
            eprintln!(
                "interrupted: {}",
                match at {
                    At::Writing =>
                        "the file of --out may exist, and a broadcast that was asked for may have been sent",
                    _ => "the vault's coins were not read, nothing was written or sent",
                }
            );
            if at == At::Scanning {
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

fn print_usage() {
    println!(
        "Usage: btc-policy-operator-rs <command> [args...]\n\
         Commands:\n  \
           key new --out FILE\n  \
           ceremony assemble --spec FILE --out DIR\n  \
           ceremony seal --assembly DIR\n  \
           backup-verify-v2 DIR\n  \
           backup-verify <descriptor-backup.json>\n  \
           escape-cpfp <prev_txid> <prev_vout> <prev_sats> <cold_script_hex> <parent_fee> <max_parent_fee> <child_fee> <max_child_fee>\n  \
           recover-plan <descriptor-backup.json> <csv_blocks> <nsequence> <dest_script_hex> <amount_sats> <fee_sats> <max_child_fee>\n  \
           psbt-inspect <psbt_hex_file>\n  \
           watch <threshold> <peers> <descriptor-backup.json> [rpc_host rpc_cookie]\n  \
           status <peers>"
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    if raw.first().is_some_and(|name| name == "recover") {
        // The dust check needs it, and nobody should have to know that in an emergency.
        std::env::set_var("LEAN_ABORT_ON_PANIC", "1");
        let at = Arc::new(Mutex::new(At::Reading));
        exit_on_interrupt(Arc::clone(&at))?;
        let status = recover::run(&raw[1..], &mut std::io::stdout(), &mut std::io::stderr(), &|now| {
            *at.lock().expect("the command's place") = now;
        });
        std::process::exit(status.into());
    }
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
        "backup-verify" if args.len() == 2 => {
            let backup = verify_descriptor_backup_file(&args[1])?;
            println!("{}", serde_json::to_string_pretty(&backup)?);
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
            let at = Arc::new(Mutex::new(At::Reading));
            exit_on_interrupt(Arc::clone(&at))?;
            let snap = snapshot_vault(
                threshold,
                &peers,
                &backup,
                rpc.as_ref(),
                Duration::from_secs(5),
                &|now| *at.lock().expect("the command's place") = now,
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
                        if let Some(warning) = escape_warning(&s) {
                            eprintln!("WARN: peer {id}: {warning}");
                        }
                    }
                    Err(e) => println!("peer {id}: ERROR {e}"),
                }
            }
            Ok(())
        }
        other => Err(format!("unknown command or wrong arguments: {other}").into()),
    }
}
