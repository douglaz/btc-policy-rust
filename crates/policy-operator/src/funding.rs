//! `receive` (`OPR-56`) and `balance` (`OPR-58`): where a vault takes deposits, and what it holds.
//! Neither asks a guardian or takes a key.

use crate::recover::{read_chain, say, status, Args, At, Chain, Cold, Core, Source, Stop, CHAIN};
use policy_btc::address::address_of;
use policy_btc::rev5::Vault;
use policy_fed::rev5::{read_ceremony, Manifest};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

const RECEIVE: &str = "\
Usage:
  btc-policy-operator-rs receive --sealed <DIR>
";

const RECEIVE_HELP: &str = "
Prints the deposit address of a vault, from its sealed folder alone. It uses no network, no guardian
and no key.

A vault has one address. There is no index and no fresh address: every deposit reuses it, and whoever
knows it sees every deposit.

Before the first deposit, compare the address with the one that an offline Bitcoin Core derives from
descriptor.txt. The operator guide has the steps. For a vault on mainnet this is required.

The folder does not say whether the vault is in Lockdown or retired. A coin that is sent to a vault in
Lockdown leaves only by Recovery. This program keeps no record of a retired vault: stop using its
address yourself.
";

const BALANCE: &str = "\
Usage:
  btc-policy-operator-rs balance (--sealed <DIR> | --backup <descriptor-backup.json>)
    --core <IP:PORT> --core-auth <PATH>
";

const BALANCE_HELP: &str = "
Lists the vault's coins on the confirmed chain, each with its height and the chain time until two
recovery keys can spend it, and their total. It asks your own Bitcoin Core and no guardian.

The total is a confirmed-chain total, not what you can spend now. A deposit counts once it is
confirmed. A confirmed coin whose spend is in the mempool keeps counting until that spend confirms.

A warning comes when a coin is past 2/3 of the vault's timelock, and another past 5/6. It helps only if you run
this command from time to time, and it stops nobody who holds two recovery keys.

--sealed takes a vault of this revision only. --backup also takes one of an older revision.

--core-auth is a file with one user:password line, such as Bitcoin Core's .cookie, that only you can
read. The scan of a public chain can take long. You can stop it at any time.
";

/// The arguments after `receive`. Returns the exit status.
pub fn receive(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let result = show_address(args, out, err);
    status(result, RECEIVE, err)
}

/// The arguments after `balance`. Returns the exit status.
pub fn balance(
    args: &[OsString],
    out: &mut dyn Write,
    err: &mut dyn Write,
    at: &dyn Fn(At),
) -> u8 {
    let result = show_coins(args, out, err, at);
    status(result, BALANCE, err)
}

/// The one address of a sealed vault (`CHN-3`).
pub fn deposit_address(manifest: &Manifest) -> Result<String, String> {
    let vault = Vault::parse(&manifest.vault_descriptor)?;
    address_of(&vault.script.script_pubkey, &manifest.network)
        .ok_or_else(|| "the network is not bitcoin, signet or regtest".into())
}

fn show_address(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(out, &format!("{RECEIVE}{RECEIVE_HELP}"));
    }
    let args = Args::read(args, &["--sealed"], "")?;
    let manifest = read_ceremony(Path::new(args.need("--sealed")?))?;
    let address = deposit_address(&manifest)?;
    // Standard output holds the address alone, so that it can be compared byte for byte.
    let note = format!(
        "The one deposit address of vault {} on {}. Every deposit reuses it.\n\
         Before the first deposit, compare it with the address that an offline Bitcoin Core derives.\n",
        manifest.wallet_id, manifest.network
    );
    say(err, &note)?;
    say(out, &format!("{address}\n"))
}

/// What a read of the confirmed chain needs of a sealed vault.
pub(crate) fn cold(manifest: &Manifest) -> Result<Cold, String> {
    Ok(Cold {
        vault: Vault::parse(&manifest.vault_descriptor)?,
        network: manifest.network.clone(),
        warning: String::new(),
    })
}

/// The vault's coins on the confirmed chain (`OPR-58`).
pub(crate) fn confirmed(cold: &Cold, core: &Core, err: &mut dyn Write, at: &dyn Fn(At)) -> Result<Chain, Stop> {
    let read = read_chain(&core.client(), cold, err, at, |reader| {
        reader.prove(&|_| false).map(|found| (found, ()))
    });
    read.map(|(chain, ())| chain)
}

fn show_coins(
    args: &[OsString],
    out: &mut dyn Write,
    err: &mut dyn Write,
    at: &dyn Fn(At),
) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(out, &format!("{BALANCE}{BALANCE_HELP}"));
    }
    let args = Args::read(args, &CHAIN, "")?;
    let (source, core) = (args.source()?, args.core()?);
    let cold = match source {
        // Only Recovery may leave out a check of a live vault (`OPR-12`, `OPR-13`).
        Source::Sealed(folder) => {
            cold(&read_ceremony(&folder)?)?
        }
        backup => backup.read()?,
    };
    let chain = confirmed(&cold, &core, err, at)?;
    let coins = &chain.inventory.coins;
    let total: u64 = coins.values().map(|coin| coin.amount).sum();
    let report = chain.report(&BTreeSet::new(), None);
    let count = coins.len();
    say(
        out,
        &format!("{report}confirmed-chain total: {total} sat in {count} coin(s), not an amount available to spend\n"),
    )?;
    chain.nag().map_or(Ok(()), |nag| say(err, &nag))
}
