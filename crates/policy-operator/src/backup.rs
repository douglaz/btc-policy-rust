//! `backup challenge` and `backup verify` (`OPR-92`): whether the copy of the sealed set, the recovery keys and
//! the escape wallet can be used, before the vault holds anything and again later.
//!
//! No key enters this program. The holders sign the challenge elsewhere, and the escape wallet is asked and
//! never told anything.

use crate::recover::{refuse_used_path, say, status, Args, At, Stop};
use crate::rev5::{check_backup, create_file};
use crate::status::positive;
use crate::submit::{read_psbt, Io, Live};
use policy_btc::address::address_of;
use policy_btc::rev5::hex_bytes;
use policy_crypto::rev5::random;
use policy_fed::rev5::{CheckedManifest, WALLET_POLICY};
use serde_json::json;
use std::ffi::OsString;
use std::path::Path;

/// How far the clock of the machine that made a challenge may be ahead, in seconds.
const AHEAD: u64 = 300;
/// The oldest challenge without `--max-age-secs`.
const DAY: u64 = 86_400;

const USAGE: &str = "\
Usage:
  btc-policy-operator-rs backup challenge --sealed <DIR> --out <NEW_PATH>
  btc-policy-operator-rs backup verify <DIR> [--expect-generation <MANIFEST_HASH>]
    [--cold-proof <PSBT> [--max-age-secs <SECONDS>]]
    [--escape-wallet <NAME> --core <IP:PORT> --core-auth <PATH>]
";

const HELP: &str = "
Proves that the backups of a vault can be used. Do it before the first deposit, and again as your custody plan
says.

`challenge` writes a PSBT that looks like a Recovery and spends nothing: its input is a random number and no
coin, and its lock time is the time now. Two holders of recovery keys sign it, each on their own machine. Before
signing, each holder asks their own Bitcoin Core for that input with `gettxout`. The answer must be empty.

`verify` checks a copy of the sealed folder without a network. It names the file and the fix at the first
failure, and says whether the set has a wallet policy file. Two more proofs are up to you:

--cold-proof     the signed challenge. It shows that two recovery keys of this vault can still sign. It may be
                 --max-age-secs old. Default: 86400
--escape-wallet  the name of the escape wallet in the Bitcoin Core of --core, which is the escape wallet's own
                 and not the coordinator's. It must hold private keys and own every escape address that a
                 guardian admits. It does not show who else holds a copy of those keys

--expect-generation  the manifest_hash of the vault that you use. Another vault's backup is refused

It signs nothing and sends nothing to a guardian.

Exit status: 0 for `backup: verified`, which needs both proofs, or for a challenge that was written, 1 if
something failed, 2 if the arguments are wrong, 3 if everything that ran passed and a proof was not given.
";

/// The arguments after `backup`. Returns the exit status.
pub fn backup(args: &[OsString], io: &mut Io<'_>) -> u8 {
    match command(args, io) {
        Ok(true) => 0,
        Ok(false) => 3,
        Err(stop) => status(Err(stop), USAGE, io.err),
    }
}

/// Whether the command proved all that it can prove.
fn command(args: &[OsString], io: &mut Io<'_>) -> Result<bool, Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{USAGE}{HELP}")).map(|()| true);
    }
    let words = args.split_first().map(|(name, rest)| (name.to_str(), rest));
    match words {
        Some((Some("challenge"), rest)) => challenge(rest, io).map(|()| true),
        Some((Some("verify"), rest)) => verify(rest, io),
        _ => Err(Stop::Usage("backup is `backup challenge` or `backup verify`".into())),
    }
}

fn challenge(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let args = Args::read(args, &["--sealed", "--out"], "")?;
    let (sealed, out) = (Path::new(args.need("--sealed")?), Path::new(args.need("--out")?));
    let live = Live::read(sealed)?;
    let signers = live.recovery_signers()?;
    refuse_used_path("--out", out)?;
    let now = u32::try_from(io.clock.wall()).map_err(|_| "the clock of this machine is wrong")?;
    let (psbt, tx) = live.checked.vault.challenge(random()?, now, &signers)?;
    (io.at)(At::Writing);
    create_file(out, &(psbt.to_base64() + "\n")).map_err(|error| format!("--out cannot be written: {error}"))?;
    say(
        io.out,
        &format!(
            "challenge {} made at {now}\nTwo recovery-key holders sign it. Then run backup verify with --cold-proof.\n",
            tx.txid_display_hex()
        ),
    )
}

fn verify(args: &[OsString], io: &mut Io<'_>) -> Result<bool, Stop> {
    let usage = |reason: &str| Stop::Usage(reason.into());
    let folder = args.split_first().filter(|(folder, _)| !folder.as_encoded_bytes().starts_with(b"--"));
    let (folder, rest) = folder.ok_or_else(|| usage("backup verify needs the folder first"))?;
    let own = [
        "--expect-generation", "--cold-proof", "--max-age-secs", "--escape-wallet", "--core", "--core-auth",
    ];
    let args = Args::read(rest, &own, "")?;
    let generation = args.all("--expect-generation").next().map(|text| {
        let text = text.to_str().filter(|text| hex_bytes::<32>(text).is_ok());
        text.ok_or_else(|| usage("--expect-generation is a manifest_hash"))
    });
    let generation = generation.transpose()?;
    let proof = args.path("--cold-proof");
    let oldest = positive(&args, "--max-age-secs")?;
    if oldest.is_some() && proof.is_none() {
        return Err(usage("--max-age-secs goes with --cold-proof"));
    }
    let wallet = match args.all("--escape-wallet").next() {
        Some(name) => {
            let name = name.to_str().ok_or_else(|| usage("--escape-wallet is not text"))?;
            Some((name, args.core()?.client().at_wallet(name)))
        }
        None if ["--core", "--core-auth"].iter().any(|name| args.all(name).next().is_some()) => {
            return Err(usage("--core and --core-auth go with --escape-wallet"));
        }
        None => None,
    };

    let folder = Path::new(folder);
    let manifest = check_backup(folder, generation)?;
    let checked = manifest.validate(true)?;
    // The set is closed, so the file is there if and only if the index has it.
    let policy = if folder.join(WALLET_POLICY).exists() {
        "yes, and it is this vault's"
    } else {
        "none. If the ceremony took wallet_policy, this copy has lost the file"
    };
    let (hash, network) = (&manifest.manifest_hash, &manifest.network);
    let set = format!(
        "ok: the sealed set of generation {hash}, a {}-of-{} vault on {network}\nwallet policy file: {policy}\n",
        manifest.t, manifest.n
    );
    say(io.out, &set)?;

    let cold = match &proof {
        None => "NOT CHECKED: the recovery keys (backup challenge, two signatures, then --cold-proof)\n".into(),
        Some(path) => {
            let named = |reason: String| format!("{}: {reason}", path.display());
            cold_proof(&checked, path, io.clock.wall(), oldest.unwrap_or(DAY)).map_err(named)?
        }
    };
    say(io.out, &cold)?;
    let escape = match &wallet {
        None => "NOT CHECKED: the escape wallet (--escape-wallet, --core and --core-auth)\n".into(),
        Some((name, client)) => {
            let named = |reason: String| format!("escape wallet {name:?}: {reason}");
            escape_wallet(&checked, network, client).map_err(named)?
        }
    };
    say(io.out, &escape)?;
    let whole = proof.is_some() && wallet.is_some();
    let end = if whole {
        "backup: verified\n"
    } else {
        "backup: INCOMPLETE. The sealed set is good, and nobody has checked what is marked NOT CHECKED\n"
    };
    say(io.out, end)?;
    Ok(whole)
}

/// Whether enough recovery keys signed a challenge of this vault that is not too old.
fn cold_proof(checked: &CheckedManifest, path: &Path, now: u64, oldest: u64) -> Result<String, String> {
    let again = "Fix: make a new one with backup challenge and have it signed";
    let vault = &checked.vault;
    let (psbt, tx, _) = vault
        .read_challenge(&read_psbt("--cold-proof", path)?)
        .map_err(|reason| format!("{reason}. {again}"))?;
    let made = u64::from(tx.locktime);
    if made > now.saturating_add(AHEAD) {
        return Err(format!("the challenge is from the future. Fix: set the clocks right. {again}"));
    }
    let age = now.saturating_sub(made);
    if age > oldest {
        return Err(format!("the challenge is {age} s old, and {oldest} s is the most. {again}"));
    }
    let places = vault.challenged(&psbt, &tx)?;
    if places.len() < 2 {
        return Err(format!(
            "{} of the vault's three recovery keys signed the challenge, and Recovery needs 2. Fix: get the missing \
             signature. If a holder did sign, that key is not this vault's: find the right one before you rely on it",
            places.len()
        ));
    }
    let places: Vec<_> = places.iter().map(usize::to_string).collect();
    Ok(format!("ok: the recovery keys {} signed a challenge that is {age} s old\n", places.join(" and ")))
}

/// Whether this wallet can spend what an Escape pays, at every address that a guardian admits.
fn escape_wallet(
    checked: &CheckedManifest,
    network: &str,
    wallet: &policy_btc::BitcoinRpcClient,
) -> Result<String, String> {
    let ask = |method: &str, params| wallet.call(method, params).map_err(|error| format!("{method}: {error}"));
    // A wallet without private keys owns the addresses as well.
    if ask("getwalletinfo", json!([]))?["private_keys_enabled"] != true {
        return Err("it holds no private keys. Fix: name the wallet that does".into());
    }
    for script in &checked.escape {
        let address = address_of(script, network).ok_or("an escape script has no address")?;
        let info = ask("getaddressinfo", json!([address]))?;
        if info["ismine"] != true || info["scriptPubKey"] != hex::encode(script) {
            return Err(format!(
                "it does not own the escape address {address}. Fix: import the private keys of the sealed escape \
                 descriptor for every index up to max_derivation_index, or name the wallet that has them"
            ));
        }
    }
    Ok(format!("ok: the escape wallet holds private keys and owns all {} escape addresses\n", checked.escape.len()))
}

#[cfg(test)]
mod tests;
