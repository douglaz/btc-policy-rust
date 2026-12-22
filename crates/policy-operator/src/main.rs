#![forbid(unsafe_code)]

use policy_fed::PeerEndpoint;
use policy_operator::{
    federation_status, retire_federation, seal_ceremony, verify_descriptor_backup_file,
    CeremonySpec,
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!(
            "Usage:\n  btc-policy-operator-rs ceremony-seal <spec.json>\n  btc-policy-operator-rs backup-verify <descriptor-backup.json>\n  btc-policy-operator-rs status <host1:port,host2:port,...>\n  btc-policy-operator-rs retire <host1:port,host2:port,...>"
        );
        return Ok(());
    }
    match args[0].as_str() {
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
