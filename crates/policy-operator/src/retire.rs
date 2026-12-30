//! `retire plan` (`OPR-93`): the ways out of a vault with their limits, and the check of the vault that comes
//! after it. `rotate` states the same routes and makes the same check.

use crate::recover::{duration, refuse_used_path, say, status, Args, At, Stop};
use crate::rev5::{check_backup, create_file};
use crate::submit::{Io, Live};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::Path;

const USAGE: &str = "\
Usage:
  btc-policy-operator-rs retire plan --sealed <DIR> [--balance <U64>] [--successor <DIR>]
    [--record <NEW_PATH>]
";

const HELP: &str = "
Plans the end of a vault from its sealed folder alone. It asks no guardian and no Bitcoin Core, takes no key and
moves nothing.

It prints the three ways out of the vault, each with its limits. No way moves the whole vault and leaves it in use.

--balance    the vault's coins in satoshis, as `balance` shows them. Hot spends are then estimated
--successor  the sealed folder of the next vault. It is refused on another network, with a shorter recovery
             timelock, with fewer guardians or a lower threshold, and with any key that this vault uses
--record     a new file that gets the plan and the check, for your audit

`rotate` moves the coins.

Exit status: 0 if the plan was written, 1 if the command refused, 2 if the arguments are wrong.
";

/// The arguments after `retire`. Returns the exit status.
pub fn retire(args: &[OsString], io: &mut Io<'_>) -> u8 {
    status(command(args, io), USAGE, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{USAGE}{HELP}"));
    }
    match args.split_first() {
        Some((name, rest)) if name == "plan" => plan(rest, io),
        _ => Err(Stop::Usage("retire is `retire plan`".into())),
    }
}

/// How an audit record names a vault, so that it can be read without the vault's folder.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) wallet_id: String,
    pub(crate) manifest_hash: String,
    network: String,
    vault_descriptor: String,
}

impl Named {
    pub(crate) fn of(live: &Live) -> Self {
        let manifest = &live.manifest;
        Self {
            wallet_id: manifest.wallet_id.clone(),
            manifest_hash: manifest.manifest_hash.clone(),
            network: manifest.network.clone(),
            vault_descriptor: manifest.vault_descriptor.clone(),
        }
    }
}

#[derive(Serialize)]
struct Record<'a> {
    record: &'a str,
    time: u64,
    predecessor: Named,
    successor: Option<Named>,
    successor_check: Option<&'a str>,
    balance: Option<u64>,
    guardians: u8,
    threshold: u8,
    hot_max_per_tx: u64,
    hot_max_per_window: u64,
    hot_window_secs: u64,
    recovery_wait_secs: u64,
    routes: &'a str,
}

fn plan(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let args = Args::read(args, &["--sealed", "--balance", "--successor", "--record"], "")?;
    let sealed = Path::new(args.need("--sealed")?);
    let balance = args.number("--balance")?;
    let record = args.path("--record");
    if let Some(path) = &record {
        refuse_used_path("--record", path)?;
    }
    let live = Live::read(sealed)?;
    let next = args.path("--successor").map(|path| successor(&live, &path)).transpose()?;
    let routes = routes(&live, balance);
    let check = match &next {
        Some((_, check)) => check.as_str(),
        None => "successor: not given. --successor checks one before any coin moves\n",
    };
    let vault = Named::of(&live);
    say(io.out, &format!("vault {} on {}\n{routes}{check}", vault.wallet_id, vault.network))?;
    let Some(path) = record else { return Ok(()) };
    let manifest = &live.manifest;
    let text = serde_json::to_string_pretty(&Record {
        record: "retire-plan",
        time: io.clock.wall(),
        predecessor: vault,
        successor: next.as_ref().map(|(named, _)| named.clone()),
        successor_check: next.as_ref().map(|(_, check)| check.trim_end()),
        balance,
        guardians: manifest.n,
        threshold: manifest.t,
        hot_max_per_tx: manifest.hot_max_per_tx,
        hot_max_per_window: manifest.hot_max_per_window,
        hot_window_secs: manifest.hot_window_secs,
        recovery_wait_secs: live.checked.vault.recovery_wait(),
        routes: &routes,
    });
    let text = text.map_err(|error| error.to_string())? + "\n";
    (io.at)(At::Writing);
    create_file(&path, &text).map_err(|error| format!("--record cannot be written: {error}"))?;
    say(io.out, "wrote the plan to --record\n")
}

/// The routes of `OPS-30` with their limits. No other one exists (`F71`).
pub(crate) fn routes(live: &Live, balance: Option<u64>) -> String {
    let manifest = &live.manifest;
    let (t, n) = (manifest.t, manifest.n);
    let (each, window, span) = (manifest.hot_max_per_tx, manifest.hot_max_per_window, manifest.hot_window_secs);
    let estimate = match balance {
        None => "   The number of spends and windows follows from the balance.\n".into(),
        Some(balance) => {
            // Each guardian that takes a spend books it, and all of them do as a rule.
            let (spends, windows) = (balance.div_ceil(each.max(1)), balance.div_ceil(window.max(1)));
            let time = windows.saturating_sub(1).saturating_mul(span);
            format!(
                "   {balance} sat needs {spends} spend(s) or more in {windows} window(s) or more, so {} or more, and \
                 the fees and the waiting time of each spend besides.\n",
                duration(time)
            )
        }
    };
    format!(
        "Three ways lead out of this {t}-of-{n} vault, and there is no other:\n\
         1. Hot spends. The vault stays in use. Each needs the user key, the first PIN and {t} guardians that are not \
         locked down. Each pays a sealed hot address, and takes {each} sat with its fee at most. Every guardian \
         allows {window} sat in {span} s.\n{estimate}\
         2. The sweep: the Escape of a spend under the second PIN. It needs the user key and {t} such guardians, and \
         pays the sealed escape wallet at least {}% of what the vault holds. It ends the vault: the guardians lock \
         down for good, and nothing takes it back. It moves only the coins that its spend names.\n\
         3. Recovery with two of the three recovery keys, without any guardian. Each coin has to wait {} of chain \
         time after its confirmation. Everybody can see on the chain that it was a Recovery.\n\
         No way moves the whole vault and leaves it in use. With fewer than {t} guardians that sign, only Recovery \
         is left for a new transaction.\n",
        manifest.escape_coverage_pct,
        duration(live.checked.vault.recovery_wait()),
    )
}

/// Every key of a vault with its name.
pub(crate) fn keys(live: &Live) -> Vec<(String, [u8; 33])> {
    let checked = &live.checked;
    let several = |name: &str, keys: &[[u8; 33]]| {
        let named = keys.iter().enumerate().map(|(index, key)| (format!("{name} {index}"), *key));
        named.collect::<Vec<_>>()
    };
    let mut all = vec![
        ("user key".to_owned(), checked.vault.script.user_pubkey),
        ("coordinator key".to_owned(), checked.coordinator),
    ];
    all.extend(several("recovery key", &checked.vault.recovery_keys));
    all.extend(several("signing key of guardian", &checked.signing_keys));
    all.extend(several("channel key of guardian", &checked.channel_keys));
    all
}

/// Check the vault that comes after this one (`OPS-59` steps 1 and 4). Returns its name and what was checked.
pub(crate) fn successor(old: &Live, folder: &Path) -> Result<(Named, String), String> {
    let refused = |reason: String| format!("--successor: {reason}");
    check_backup(folder, None).map_err(refused)?;
    let new = Live::read(folder).map_err(refused)?;
    let (was, is) = (&old.manifest, &new.manifest);
    if is.network != was.network {
        return Err(refused("it is on another network than this vault".into()));
    }
    if is.wallet_id == was.wallet_id {
        return Err(refused("it is this vault itself".into()));
    }
    let waits = [old, &new].map(|live| live.checked.vault.recovery_wait());
    if waits[1] < waits[0] {
        let waits = waits.map(duration);
        return Err(refused(format!("its recovery timelock is {}, and this vault's is {}", waits[1], waits[0])));
    }
    if is.n < was.n || is.t < was.t {
        return Err(refused(format!("it is a {}-of-{} vault, and this one is {}-of-{}", is.t, is.n, was.t, was.n)));
    }
    let (used, fresh) = (keys(old), keys(&new));
    for (name, key) in &fresh {
        if let Some((before, _)) = used.iter().find(|(_, known)| known == key) {
            return Err(refused(format!("its {name} is the {before} of this vault. A new vault takes new keys alone")));
        }
    }
    let check = format!(
        "successor: vault {}, {}-of-{}, recovery timelock {}. None of its {} keys belongs to this vault. The keys of \
         its escape and hot wallets are not compared\n",
        is.wallet_id,
        is.t,
        is.n,
        duration(waits[1]),
        fresh.len()
    );
    Ok((Named::of(&new), check))
}

#[cfg(test)]
pub(crate) mod tests;
