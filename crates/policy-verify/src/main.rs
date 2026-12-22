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
             btc-policy-verify-rs request <ceremony-dir> <request.json>"
        );
        return Ok(());
    }
    match args[0].as_str() {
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
            let req: OfflineSignRequest = serde_json::from_str(&std::fs::read_to_string(&args[2])?)?;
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
