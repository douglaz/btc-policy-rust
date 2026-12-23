#![forbid(unsafe_code)]

use policy_verify::{
    load_ceremony_dir, validate_signing_request, verify_ceremony_bundle, OfflineSignRequest,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!(
            "Usage:\n  \
             btc-policy-verify-rs ceremony <ceremony-dir>\n  \
             btc-policy-verify-rs ceremony-v2 <sealed-dir>\n  \
             btc-policy-verify-rs manifest-v2 <manifest.json>\n  \
             btc-policy-verify-rs request <ceremony-dir> <request.json>"
        );
        return Ok(());
    }
    match args[0].as_str() {
        mode @ ("ceremony-v2" | "manifest-v2") if args.len() == 2 => {
            let path = std::path::Path::new(&args[1]);
            let manifest = if mode == "ceremony-v2" {
                policy_fed::rev5::read_ceremony(path)?
            } else {
                policy_fed::rev5::read_manifest(path)?
            };
            println!("ok: revision {} {}-of-{} vault {}", manifest.protocol_version, manifest.t, manifest.n,
                manifest.manifest_hash);
            Ok(())
        }
        "ceremony" if args.len() == 2 => {
            let bundle = load_ceremony_dir(&args[1])?;
            let report = verify_ceremony_bundle(&bundle);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                std::process::exit(1);
            }
            Ok(())
        }
        "request" if args.len() == 3 => {
            let bundle = load_ceremony_dir(&args[1])?;
            let text = policy_fed::rev5::read_public_file(
                std::path::Path::new(&args[2]),
                policy_fed::rev5::MAX_BODY,
            )?;
            let req: OfflineSignRequest = serde_json::from_str(&text)?;
            let report = validate_signing_request(&bundle, &req);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                std::process::exit(1);
            }
            Ok(())
        }
        other => Err(format!("unknown subcommand or arguments: {other}").into()),
    }
}
