#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!(
            "Usage:\n  \
             btc-policy-verify-rs ceremony-v2 <sealed-dir>\n  \
             btc-policy-verify-rs manifest-v2 <manifest.json>"
        );
        return Ok(());
    }
    match args[0].as_str() {
        mode @ ("ceremony-v2" | "manifest-v2") if args.len() == 2 => {
            let path = std::path::Path::new(&args[1]);
            let manifest = if mode == "ceremony-v2" {
                let manifest = policy_fed::rev5::read_ceremony(path)?;
                policy_fed::rev5::verify_policy(path, &manifest)?;
                manifest
            } else {
                policy_fed::rev5::read_manifest(path)?
            };
            println!("ok: revision {} {}-of-{} vault {}", manifest.protocol_version, manifest.t, manifest.n,
                manifest.manifest_hash);
            Ok(())
        }
        other => Err(format!("unknown subcommand or arguments: {other}").into()),
    }
}
