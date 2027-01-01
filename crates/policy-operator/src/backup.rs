//! `backup challenge` and `backup verify` (`OPR-92`): whether the copy of the sealed set, the recovery keys and
//! the escape keys can be used, before the vault holds anything and again later.
//!
//! No key enters this program. The holders sign the challenges elsewhere, each on their own device.

use crate::recover::{refuse_used_path, say, status, Args, At, Stop};
use crate::rev5::{check_backup, create_file};
use crate::status::positive;
use crate::submit::{read_psbt, Io, Live};
use policy_btc::escape_proof::EscapeWallet;
use policy_btc::rev5::hex_bytes;
use policy_btc::tx::BitcoinTx;
use policy_crypto::rev5::random;
use policy_fed::rev5::{CheckedManifest, Manifest, WALLET_POLICY};
use std::ffi::OsString;
use std::path::Path;

/// How far the clock of the machine that made a challenge may be ahead, in seconds.
const AHEAD: u64 = 300;
/// The oldest challenge without `--max-age-secs`.
const DAY: u64 = 86_400;

const USAGE: &str = "\
Usage:
  btc-policy-operator-rs backup challenge --sealed <DIR> --out <NEW_PATH> [--escape-out <NEW_PATH>]
  btc-policy-operator-rs backup verify <DIR> [--expect-generation <MANIFEST_HASH>]
    [--cold-proof <PSBT>] [--escape-proof <PSBT>] [--max-age-secs <SECONDS>]
";

const HELP: &str = "
Proves that the backups of a vault can be used. Do it before the first deposit, and again as your custody plan
says.

`challenge` writes a PSBT that looks like a Recovery and spends nothing: its input is a random number and no
coin, and its lock time is the time now. Two holders of recovery keys sign it, each on their own machine.
--escape-out writes a second challenge, which looks like a spend of the escape wallet. Escape keys sign it on their
own devices, as many as it takes to spend.

Before signing either one, each holder sees on a machine of their own that its one input is output 0 of its
transaction, is worth 1000 sat and has no previous transaction with it (`non_witness_utxo`), and that its one output
is 546 sat, and asks their own Bitcoin Core for the input: `gettxout TXID 0 false`. The answer must be empty. An
empty answer alone is not enough: a transaction that is not sent yet is not there either.

`verify` checks a copy of the sealed folder without a network. It names the file and the fix at the first
failure, and says whether the set has a wallet policy file. Two more proofs are up to you:

--cold-proof     the signed challenge for the recovery keys. It shows that two recovery keys of this vault can still
                 sign
--escape-proof   the signed challenge for the escape wallet. It shows that the keys that signed can together spend
                 what an Escape pays, once the lock of the escape wallet has passed. It does not show where the keys
                 are kept, or that the other keys still exist
--max-age-secs   how old a challenge may be. Default: 86400

--expect-generation  the manifest_hash of the vault that you use. Another vault's backup is refused

Compare each proof's transaction id with the one printed when its challenge was written.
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
    let args = Args::read(args, &["--sealed", "--out", "--escape-out"], "")?;
    let (sealed, out) = (Path::new(args.need("--sealed")?), Path::new(args.need("--out")?));
    let live = Live::read(sealed)?;
    let signers = live.recovery_signers()?;
    refuse_used_path("--out", out)?;
    let second = match args.path("--escape-out") {
        Some(path) => {
            if path == out {
                return Err(Stop::Usage("--out and --escape-out name one file".into()));
            }
            refuse_used_path("--escape-out", &path)?;
            let wallet = escape_wallet(&live.manifest)?;
            Some((path, wallet.ok_or("--escape-out: the escape descriptor is not wsh, and there is no challenge for it")?))
        }
        None => None,
    };
    let now = u32::try_from(io.clock.wall()).map_err(|_| "the clock of this machine is wrong")?;
    let (psbt, tx) = live.checked.vault.challenge(random()?, now, &signers)?;
    let second = second.map(|(path, wallet)| Ok::<_, String>((path, wallet.challenge(random()?, now)?))).transpose()?;
    (io.at)(At::Writing);
    create_file(out, &(psbt.to_base64() + "\n")).map_err(|error| format!("--out cannot be written: {error}"))?;
    let escape = match second {
        Some((path, psbt)) => {
            let written = create_file(&path, &(psbt.to_base64() + "\n"));
            written.map_err(|error| format!("--escape-out cannot be written: {error}"))?;
            let txid = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes)
                .map_err(|error| error.to_string())?.txid_display_hex();
            format!("escape challenge {txid} made at {now}\nEscape keys sign it. Give the proof to --escape-proof.\n")
        }
        None => String::new(),
    };
    say(
        io.out,
        &format!(
            "challenge {} made at {now}\nTwo recovery-key holders sign it. Then run backup verify with --cold-proof.\n{escape}",
            tx.txid_display_hex()
        ),
    )
}

fn verify(args: &[OsString], io: &mut Io<'_>) -> Result<bool, Stop> {
    let usage = |reason: &str| Stop::Usage(reason.into());
    let folder = args.split_first().filter(|(folder, _)| !folder.as_encoded_bytes().starts_with(b"--"));
    let (folder, rest) = folder.ok_or_else(|| usage("backup verify needs the folder first"))?;
    let own = [
        "--expect-generation", "--cold-proof", "--escape-proof", "--max-age-secs",
    ];
    let args = Args::read(rest, &own, "")?;
    let generation = args.all("--expect-generation").next().map(|text| {
        let text = text.to_str().filter(|text| hex_bytes::<32>(text).is_ok());
        text.ok_or_else(|| usage("--expect-generation is a manifest_hash"))
    });
    let generation = generation.transpose()?;
    let proof = args.path("--cold-proof");
    let escape = args.path("--escape-proof");
    let oldest = positive(&args, "--max-age-secs")?;
    if oldest.is_some() && proof.is_none() && escape.is_none() {
        return Err(usage("--max-age-secs goes with --cold-proof or --escape-proof"));
    }
    let (now, oldest) = (io.clock.wall(), oldest.unwrap_or(DAY));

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
            cold_proof(&checked, path, now, oldest).map_err(named)?
        }
    };
    say(io.out, &cold)?;
    let wallet = escape_wallet(&manifest)?;
    let shown = match (&escape, &wallet) {
        (None, Some(_)) => {
            "NOT CHECKED: the escape keys (backup challenge --escape-out, enough signatures, then --escape-proof)\n".into()
        }
        (None, None) => "NOT CHECKED: the escape keys. The escape descriptor is not wsh, and no challenge exists for it\n".into(),
        (Some(_), None) => return Err(Stop::Refused("--escape-proof: the escape descriptor is not wsh. Fix: leave it out".into())),
        (Some(path), Some(wallet)) => {
            let named = |reason: String| format!("{}: {reason}", path.display());
            escape_proof(wallet, path, now, oldest).map_err(named)?
        }
    };
    say(io.out, &shown)?;
    if proof.is_some() || escape.is_some() {
        say(io.out, "Compare each proof transaction id with its challenge transaction id.\n")?;
    }
    let whole = proof.is_some() && escape.is_some();
    let end = if whole {
        "backup: verified\n"
    } else {
        "backup: INCOMPLETE. The sealed set is good, and nobody has checked what is marked NOT CHECKED\n"
    };
    say(io.out, end)?;
    Ok(whole)
}

fn escape_wallet(manifest: &Manifest) -> Result<Option<EscapeWallet>, String> {
    EscapeWallet::read(&manifest.escape_descriptor, manifest.network == "bitcoin", manifest.max_derivation_index)
}

/// Whether enough recovery keys signed a challenge of this vault that is not too old.
fn cold_proof(checked: &CheckedManifest, path: &Path, now: u64, oldest: u64) -> Result<String, String> {
    let again = "Fix: make a new one with backup challenge and have it signed";
    let vault = &checked.vault;
    let (psbt, tx, _) = vault
        .read_challenge(&read_psbt("--cold-proof", path)?)
        .map_err(|reason| format!("{reason}. {again}"))?;
    let age = age(tx.locktime.into(), now, oldest, again)?;
    let places = vault.challenged(&psbt, &tx)?;
    if places.len() < 2 {
        return Err(format!(
            "{} of the vault's three recovery keys signed the challenge, and Recovery needs 2. Fix: get the missing \
             signature. If a holder did sign, that key is not this vault's: find the right one before you rely on it",
            places.len()
        ));
    }
    let places: Vec<_> = places.iter().map(usize::to_string).collect();
    Ok(format!("ok: the recovery keys {} signed a challenge that is {age} s old\ncold proof {}\n", places.join(" and "), tx.txid_display_hex()))
}

/// Whether the keys that signed an escape challenge of this vault can spend what an Escape pays.
fn escape_proof(wallet: &EscapeWallet, path: &Path, now: u64, oldest: u64) -> Result<String, String> {
    let again = "Fix: make a new one with backup challenge --escape-out and have it signed";
    let proof = wallet.prove(&read_psbt("--escape-proof", path)?).map_err(|reason| format!("{reason}. {again}"))?;
    let age = age(proof.made, now, oldest, again)?;
    let names = proof.signers.join(" and ");
    if !proof.enough {
        let names = if names.is_empty() { "no key" } else { &names };
        return Err(format!(
            "{names} of the escape wallet signed the challenge, and that is not enough to spend from it. Fix: get the \
             missing signature. If a key did sign, it is not one of the sealed escape descriptor: find the right one \
             before you rely on it"
        ));
    }
    Ok(format!("ok: the escape keys {names} signed a challenge that is {age} s old, and together they can spend\nescape proof {}\n", proof.txid))
}

/// How old a challenge is, if it is not too old.
fn age(made: u64, now: u64, oldest: u64, again: &str) -> Result<u64, String> {
    if made > now.saturating_add(AHEAD) {
        return Err(format!("the challenge is from the future. Fix: set the clocks right. {again}"));
    }
    let age = now.saturating_sub(made);
    if age > oldest {
        return Err(format!("the challenge is {age} s old, and {oldest} s is the most. {again}"));
    }
    Ok(age)
}

#[cfg(test)]
mod tests;
