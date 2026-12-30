//! `test-sign`, the signer for vaults on test networks (`OPR-30`). It opens no network connection and
//! never the coordinator's key (`OPR-19`).

use crate::recover::{say, status, Args, Stop};
use crate::rev5::create_file;
use crate::submit::{read_psbt, Io, Live, KEY_FILE};
use policy_btc::psbt::PsbtV0;
use policy_btc::secret::read_secret;
use policy_btc::signer::{describe, heading, sign, Group, Stage};
use policy_btc::tx::BitcoinTx;
use policy_crypto::rev5::{random, Key};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const TEST_SIGN: &str = "\
Usage:
  btc-policy-operator-rs test-sign --sealed <DIR> --key <PATH> --psbt <PSBT> [--psbt <PSBT> ...]
";

const TEST_SIGN_HELP: &str = "
Signs with a key in a file. It is for rehearsals: a vault on mainnet is refused, and no setting changes that.

Give the two files of one payment, one batch of a refresh, or files of `recover plan` or `backup challenge`. The
command checks them against the sealed folder and shows them. Only then it opens --key, which is the user key for
a payment or a refresh, and one of the recovery keys for a Recovery or a challenge. Each file is rewritten with its signatures once all of
them are signed.

It asks no Bitcoin Core. Before you sign a Recovery, check there that each coin is a coin of the vault, and
compare the address with the one that you were told in another way. Before you sign a challenge, check there that
its input is unknown.

--key is a file with 64 hexadecimal digits that only you can read, as `key new` makes it.

Exit status: 0 if every file was signed and written, 1 if the command refused, 2 if the arguments are wrong.
";

/// The arguments after `test-sign`. Returns the exit status.
pub fn test_sign(args: &[OsString], io: &mut Io<'_>) -> u8 {
    let result = command(args, io);
    status(result, TEST_SIGN, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{TEST_SIGN}{TEST_SIGN_HELP}"));
    }
    let args = Args::read(args, &["--sealed", "--key", "--psbt"], "--psbt")?;
    let (sealed, key) = (Path::new(args.need("--sealed")?), Path::new(args.need("--key")?));
    args.need("--psbt")?;
    let mut paths: Vec<PathBuf> = args.all("--psbt").map(PathBuf::from).collect();
    let live = Live::read(sealed)?;
    if live.manifest.network == "bitcoin" {
        return Err("this is a test signer, and the vault is on mainnet. Its own signer signs for it".into());
    }
    let files: Result<Vec<_>, _> = paths.iter().map(|path| read_psbt("--psbt", path)).collect();
    let files = files?;
    let vault = &live.checked.vault;
    let (mut artifacts, display, cold) = if recovers(&live, &files) {
        cold(&live, &files)?
    } else {
        let group = match &files[..] {
            [one] => Group::refresh(one, &live.policy(), Stage::Unsigned)?,
            [one, two] => match Group::spend(one, two, &live.policy(), Stage::Unsigned) {
                Ok(group) => group,
                Err(reason) => {
                    let turned = Group::spend(two, one, &live.policy(), Stage::Unsigned);
                    paths.reverse();
                    turned.map_err(|_| reason)?
                }
            },
            _ => return Err("a payment has two files, and a refresh is signed one batch at a time".into()),
        };
        let display = group.display(&live.checked.wallet, &vault.script, &live.manifest.network);
        (group.0.into_iter().map(|member| member.psbt).collect(), display, false)
    };
    say(io.out, &display)?;

    let text = read_secret("the test key", key, KEY_FILE).map_err(|error| error.to_string())?;
    let key = Key::from_hex(&text).map_err(|reason| format!("the test key: {reason}"))?;
    drop(text);
    let point = key.public_key();
    if cold && !vault.recovery_keys.contains(&point) {
        return Err("the key is not one of this vault's recovery keys, which sign a Recovery or a challenge".into());
    }
    if !cold && point != vault.script.user_pubkey {
        return Err("the key is not this vault's user key, which signs a payment or a refresh".into());
    }
    sign(&mut artifacts, &vault.script, &key)?;
    drop(key);
    replace(&paths, &artifacts)?;
    say(io.out, &format!("signed {} file(s)\n", paths.len()))
}

/// Whether the first file says that it is a Recovery or a backup challenge: its first input has the sealed
/// lock, which no Spend and no Refresh has.
fn recovers(live: &Live, files: &[Vec<u8>]) -> bool {
    let lock = live.checked.vault.recovery_lock;
    transaction(&files[0]).is_some_and(|tx| tx.inputs.first().is_some_and(|input| input.sequence == lock))
}

/// What an artifact would sign, before any check.
fn transaction(file: &[u8]) -> Option<BitcoinTx> {
    let psbt = PsbtV0::read_artifact(file).ok()?;
    BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).ok()
}

/// The artifacts of `recover plan` and `backup challenge` after the checks that need no chain (`OPR-73`).
fn cold(live: &Live, files: &[Vec<u8>]) -> Result<(Vec<PsbtV0>, String, bool), Stop> {
    let vault = &live.checked.vault;
    let mut display = heading(&live.checked.wallet);
    let mut artifacts = Vec::new();
    for file in files {
        // A Recovery has no lock time. That of a challenge says when it was made.
        let (label, psbt, tx, fee) = if transaction(file).is_some_and(|tx| tx.locktime != 0) {
            let (psbt, tx, fee) = vault.read_challenge(file)?;
            ("backup challenge, whose input is to be a random number and no coin", psbt, tx, fee)
        } else {
            let (psbt, read) = vault.read_recovery(file)?;
            ("recovery transaction", psbt, read.tx, read.payment.fee)
        };
        display += &describe(label, &tx, fee, &vault.script, &live.manifest.network);
        artifacts.push(psbt);
    }
    Ok((artifacts, display, true))
}

/// Give each file its signed text. Every new text is on the disk before the first file is replaced.
fn replace(paths: &[PathBuf], artifacts: &[PsbtV0]) -> Result<(), Stop> {
    let mut made: Vec<(PathBuf, &PathBuf)> = Vec::new();
    let mut write = || -> Result<(), String> {
        for (path, artifact) in paths.iter().zip(artifacts) {
            let mut name = path.as_os_str().to_owned();
            name.push(format!(".signing-{}", hex::encode(random::<8>()?)));
            create_file(Path::new(&name), &(artifact.to_base64() + "\n"))?;
            made.push((name.into(), path));
        }
        Ok(())
    };
    let written = write();
    if let Err(reason) = written {
        for (new, _) in made {
            let _ = std::fs::remove_file(new);
        }
        return Err(format!("the signed files cannot be written: {reason}. No file was changed").into());
    }
    for (new, path) in made {
        let lost = |error| format!("{} cannot be replaced: {error}. Its signed text is in {}", path.display(), new.display());
        std::fs::rename(&new, path).map_err(lost)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
