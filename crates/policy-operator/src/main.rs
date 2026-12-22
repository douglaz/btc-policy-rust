#![forbid(unsafe_code)]

use policy_operator::{seal_ceremony, verify_descriptor_backup_file, CeremonySpec};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!(
            "Usage:\n  btc-policy-operator-rs ceremony-seal <spec.json>\n  btc-policy-operator-rs backup-verify <descriptor-backup.json>"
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
        other => Err(format!("unknown command or wrong arguments: {other}").into()),
    }
}
