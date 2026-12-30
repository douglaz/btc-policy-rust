#![forbid(unsafe_code)]

use policy_btc::psbt::PsbtV0;
use policy_btc::BitcoinRpcClient;
use policy_fed::PeerEndpoint;
use policy_operator::delivery::Monotonic;
use policy_operator::funding;
use policy_operator::recover::{self, At};
use policy_operator::refresh;
use policy_operator::sign;
use policy_operator::spend;
use policy_operator::submit::Io;
use policy_operator::timelock::Timelock;
use policy_operator::watch::snapshot_vault;
use policy_operator::workflow::{plan_escape_with_optional_cpfp, SpendInputRef};
use policy_operator::{escape_warning, federation_status, verify_descriptor_backup_file};
use serde_json::json;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::fs::File;
use std::os::fd::AsFd;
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

/// An interrupted command that reads the chain exits 1 and says what it leaves behind (`OPR-50`).
/// `written` is what can be there once the chain is read.
fn exit_on_interrupt(at: Arc<Mutex<At>>, written: &'static str) -> std::io::Result<()> {
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            let at = *at.lock().expect("the command's place");
            eprintln!(
                "interrupted: {}",
                match at {
                    At::Writing => written,
                    _ => "the command did not finish, nothing was written or sent",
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

fn usage() -> String {
    String::from(
        "Usage: btc-policy-operator-rs <command> [args...]\n\
         Commands:\n  \
           key new --out FILE\n  \
           ceremony assemble --spec FILE --out DIR [--allow-shared-parent]\n  \
           ceremony seal --assembly DIR [--allow-shared-parent]\n  \
           backup-verify-v2 DIR\n  \
           backup-verify <descriptor-backup.json>\n  \
           escape-cpfp <prev_txid> <prev_vout> <prev_sats> <cold_script_hex> <parent_fee> <max_parent_fee> <child_fee> <max_child_fee>\n  \
           receive --sealed DIR (see receive --help)\n  \
           balance (--sealed DIR | --backup FILE) --core IP:PORT --core-auth FILE (see balance --help)\n  \
           recover plan | recover finalize (see recover --help)\n  \
           spend plan | spend submit (see spend --help)\n  \
           freeze (see freeze --help)\n  \
           refresh plan | refresh submit (see refresh --help)\n  \
           test-sign (see test-sign --help)\n  \
           psbt-inspect <psbt_hex_file>\n  \
           watch <threshold> <peers> <descriptor-backup.json> [rpc_host rpc_cookie]\n  \
           status <peers>\n",
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    let name = raw.first().and_then(|name| name.to_str()).unwrap_or_default();
    if ["receive", "balance", "recover", "spend", "freeze", "refresh", "test-sign"].contains(&name) {
        // The dust check needs it, and nobody should have to know that in an emergency.
        std::env::set_var("LEAN_ABORT_ON_PANIC", "1");
        let at = Arc::new(Mutex::new(At::Reading));
        // Nobody may take the end of a command that submits for a statement about the request, so it has
        // no handler (`OPR-51`). What the others of these hold is a key.
        let holds = ["freeze", "test-sign"].contains(&name) || raw.get(1).is_some_and(|arg| arg == "submit");
        if holds {
            // The PIN and the credential stay out of a dump, and out of reach of a debugger.
            use rustix::process::{set_dumpable_behavior, DumpableBehavior};
            set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        } else {
            let written = match name {
                "recover" => {
                    "the file of --out may exist, and a broadcast that was asked for may have been sent"
                }
                _ => "the folder of --out may exist and may be unfinished, and nothing was sent",
            };
            exit_on_interrupt(Arc::clone(&at), written)?;
        }
        let (args, now) = (&raw[1..], |now: At| *at.lock().expect("the command's place") = now);
        // `Stdout` and `Stderr` call a write to a descriptor that takes none a success. A plain file does not.
        let mut out = File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
        let mut err = File::from(std::io::stderr().as_fd().try_clone_to_owned()?);
        let (out, err) = (&mut out, &mut err);
        let status = match name {
            "receive" => funding::receive(args, out, err),
            "balance" => funding::balance(args, out, err, &now),
            "recover" => recover::run(args, out, err, &now),
            _ => {
                let stdin = std::io::stdin();
                let mut io = Io {
                    input: stdin.as_fd(),
                    out,
                    err,
                    at: &now,
                    clock: &Monotonic,
                };
                match name {
                    "spend" => spend::spend(args, &mut io),
                    "refresh" => refresh::refresh(args, &mut io),
                    "test-sign" => sign::test_sign(args, &mut io),
                    _ => spend::freeze(args, &mut io),
                }
            }
        };
        std::process::exit(status.into());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprint!("{}", usage());
        std::process::exit(2);
    }
    if args[0] == "--help" || args[0] == "-h" {
        print!("{}", usage());
        return Ok(());
    }
    use std::path::Path;
    // The flag may stand anywhere, once.
    let mut words: Vec<&str> = args.iter().map(String::as_str).collect();
    let flag = words.iter().position(|word| *word == "--allow-shared-parent");
    let shared = flag.filter(|_| words[0] == "ceremony").map(|at| words.remove(at)).is_some();
    match words.as_slice() {
        ["key", "new", "--out", path] => return Ok(policy_operator::rev5::key_new(Path::new(path))?),
        ["ceremony", "assemble", "--spec", spec, "--out", path] => {
            let (input, mut err) = (std::io::stdin(), File::from(std::io::stderr().as_fd().try_clone_to_owned()?));
            let ask = |lock: &Timelock| lock.ask(input.as_fd(), &mut err);
            return Ok(policy_operator::rev5::assemble(Path::new(spec), Path::new(path), shared, ask)?);
        }
        ["ceremony", "seal", "--assembly", path] => {
            return Ok(policy_operator::rev5::seal(Path::new(path), shared)?);
        }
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
                Some([host, cookie]) => Some(BitcoinRpcClient::from_cookie_file(host, cookie)?),
                _ => None,
            };
            let at = Arc::new(Mutex::new(At::Reading));
            exit_on_interrupt(Arc::clone(&at), "nothing was sent")?;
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
        _ => {
            // The name is not repeated: it may hold anything.
            eprint!("unknown command or wrong arguments\n{}", usage());
            std::process::exit(2);
        }
    }
}
