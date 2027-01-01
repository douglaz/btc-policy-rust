#![forbid(unsafe_code)]

use std::io::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!(
            "Usage:\n  \
             btc-policy-verify-rs ceremony-v2 <sealed-dir>\n  \
             btc-policy-verify-rs manifest-v2 <manifest.json>\n  \
             btc-policy-verify-rs validate <sealed-dir> <request.json>\n\n\
             validate checks the whole request of `spend plan` or `refresh plan` and shows it, before a device\n\
             signs its first file. Run it on a machine that is not the coordinator's, with that machine's own\n\
             copy of the sealed folder."
        );
        return Ok(());
    }
    match args[0].as_str() {
        mode @ ("ceremony-v2" | "manifest-v2") if args.len() == 2 => {
            let path = std::path::Path::new(&args[1]);
            let manifest = if mode == "ceremony-v2" {
                let manifest = policy_fed::rev5::read_ceremony(path)?;
                let config = policy_fed::rev5::read_artifact(path, "configuration.toml")?;
                policy_fed::rev5::check_configuration(&config, &manifest, true)
                    .map_err(|reason| format!("configuration.toml: {reason}"))?;
                policy_fed::rev5::verify_policy(path, &manifest)?;
                manifest
            } else {
                policy_fed::rev5::read_manifest(path)?
            };
            println!("ok: revision {} {}-of-{} vault {}", manifest.protocol_version, manifest.t, manifest.n,
                manifest.manifest_hash);
            Ok(())
        }
        "validate" if args.len() == 3 => {
            // The policy core starts only with it, and judges every transaction.
            std::env::set_var("LEAN_ABORT_ON_PANIC", "1");
            let [sealed, request] = [&args[1], &args[2]].map(std::path::Path::new);
            let display = policy_fed::rev5::validate_request(sealed, request)?;
            let mut out = std::io::stdout();
            out.write_all(display.as_bytes()).and_then(|()| out.flush())?;
            Ok(())
        }
        other => Err(format!("unknown subcommand or arguments: {other}").into()),
    }
}
