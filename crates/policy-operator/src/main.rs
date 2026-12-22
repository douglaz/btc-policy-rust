#![forbid(unsafe_code)]

use policy_crypto::ceremony::EnrollmentOffer;
use policy_fed::PeerEndpoint;
use policy_ffi::{PolicyConfig, TxOut};
use policy_operator::ceremony_ops::assemble_and_seal_from_offers;
use policy_operator::{
    federation_status, plan_recovery, retire_federation, seal_ceremony,
    verify_descriptor_backup_file, CeremonySpec,
};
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

fn print_usage() {
    println!(
        "Usage: btc-policy-operator-rs <command> [args...]\n\
         Commands:\n  \
           ceremony-assemble <network> <threshold> <user_pk_hex> <csv_blocks> <offers.json> <out_pkg.json>\n  \
           ceremony-seal <spec.json>\n  \
           backup-verify <descriptor-backup.json>\n  \
           recover-plan <descriptor-backup.json> <csv_blocks> <nsequence> <dest_script_hex> <amount_sats> <fee_sats> <max_child_fee>\n  \
           status <host1:port,host2:port,...>\n  \
           retire <host1:port,host2:port,...>"
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return Ok(());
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
            println!("sealed ceremony written to {} (vault_address={})", args[6], pkg.vault_address);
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
        "status" if args.len() == 2 => {
            let peers = parse_peers(&args[1]);
            let statuses = federation_status(&peers, Duration::from_secs(5));
            for (id, res) in statuses {
                match res {
                    Ok(s) => println!("peer {id}: {}", serde_json::to_string(&s)?),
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
