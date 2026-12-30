//! The program itself, in an environment with nothing in it, on a vault of throwaway regtest keys.

use std::process::Command;

/// `OPR-20`: the validator before a device passes what `spend plan` wrote, and refuses another request.
#[test]
fn the_validator_runs_without_an_environment() {
    let data = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    let validate = |request: &str| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_btc-policy-verify-rs"));
        run.args(["validate", data, request]).env_clear().output().unwrap()
    };
    let passed = validate(&format!("{data}/request.json"));
    let shown = String::from_utf8(passed.stdout).unwrap();
    assert!(passed.status.success(), "{}", String::from_utf8_lossy(&passed.stderr));
    assert!(shown.contains("10000000 sat leaving the vault") && shown.contains("escape-destination"), "{shown}");
    let refused = validate(&format!("{data}/manifest.json"));
    assert!(!refused.status.success() && refused.stdout.is_empty());
}
