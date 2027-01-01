//! `recover plan` and `recover finalize` (`OPR-72` to `OPR-76`): the way out of a vault with two of
//! its three recovery keys and a Bitcoin Core, when every guardian and the coordinator are gone.
//!
//! No private key enters this program. The holders sign the artifact of `plan` elsewhere, and
//! `finalize` checks what comes back against the descriptor and the chain. It never asks a guardian.

use crate::rev5::{create_file, Backup};
use policy_btc::account::Account;
use policy_btc::address::{address_of, script_of};
use policy_btc::inventory::{ask, split_outpoint, Evidence, Fees, Inventory, Reader, Stage, RETAINED};
use policy_btc::recovery::{Funds, Payment, Price, LARGEST};
use policy_btc::rev5::{sats, Vault};
use policy_btc::scan::Limits;
use policy_btc::tx::BitcoinTx;
use policy_btc::{BitcoinRpcClient, BtcError};
use policy_crypto::sha256;
use policy_ffi::TxOut;
use policy_fed::rev5::{
    artifact_json, check_policy, read_policy, read_public_bytes, read_public_file, size_limit, trimmed, MAX_BODY,
    REVISION, WALLET_POLICY,
};
use serde_json::{json, Map, Value};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The largest PSBT file: 64 MiB of previous transactions in base64, with room for the rest.
pub(crate) const PSBT_LIMIT: usize = 96 << 20;
/// The confirmations that a coinbase output needs before a block can spend it.
const COINBASE_MATURITY: u64 = 100;

pub const USAGE: &str = "\
Usage:
  btc-policy-operator-rs recover plan (--sealed <DIR> | --backup <descriptor-backup.json>
    [--wallet-policy <wallet-policy.json>]) --core <IP:PORT> --core-auth <PATH> --to <ADDRESS>
    --out <NEW_PATH> [--coin <TXID:VOUT> ...] [--fee <U64>]
  btc-policy-operator-rs recover finalize (--sealed <DIR> | --backup <descriptor-backup.json>)
    --core <IP:PORT> --core-auth <PATH> --psbt <PATH> --out <NEW_PATH> [--broadcast yes]
";

const HELP: &str = "
Recovery moves a vault's coins with two of its three recovery keys. It needs the descriptor backup,
those keys and your own Bitcoin Core: no guardian, no coordinator and no PIN.

`plan` reads the vault's confirmed coins, reports when each one matures, and writes one payment of
them to --to as an unsigned PSBT. It refuses if a coin that it would spend is immature. --coin names
the coins to spend. Without it, `plan` spends all of them. If it cannot, the refusal ends with the
--coin arguments of coins that one Recovery can move now, or says that there are none.

The fee is what your Bitcoin Core asks for now, or the whole fee in satoshis that you give with --fee.
The report shows the fee, its rate and its share of the coins. A low fee can keep the transaction
waiting, and a high one is lost to you. Check it before anybody signs.

A device that signs through a wallet policy needs its key named in the PSBT. `plan` names the three
recovery keys if the sealed folder has wallet-policy.json, or if you give that file with --wallet-policy
beside --backup. A damaged file is refused. Then use --backup alone, which writes the same payment without
those names, for signers that need none.

Two recovery-key holders sign the PSBT, each on their own machine. This program takes no key. Before
signing, each holder checks with their own descriptor backup and their own Bitcoin Core that every
input is a coin of the vault, that the payment goes to the address you told them by another way, and
that there is no other payment.

`finalize` checks that the PSBT is exactly a Recovery of this vault's unspent coins, writes the final
transaction to --out as hexadecimal, and asks Bitcoin Core whether its mempool would take it. It sends
the transaction only with --broadcast yes.

--core-auth is a file with one user:password line, such as Bitcoin Core's .cookie, that only you can
read. The scan of a public chain can take long. You can stop it at any time.

A vault that this program's live commands cannot operate, such as one of an older revision, also
leaves this way as each coin matures. It cannot be rotated.
";

/// The end of the help of every incident command (`OPR-76`).
pub(crate) const COERCED: &str = "
If you were coerced, follow this order (OPS-11 to OPS-16). First cut the power of the coordinator.
Do nothing while you may still be captive. Once you are safe, verify Lockdown with /healthz of every
guardian and with nothing else. Do not send anything through a relay that may be hostile.
";

/// Why a command stops. The two kinds have their own exit statuses (`OPR-4`).
#[derive(Debug)]
pub enum Stop {
    Usage(String),
    Refused(String),
    /// The command has said why, or could not.
    Told,
}

impl From<String> for Stop {
    fn from(reason: String) -> Self {
        Self::Refused(reason)
    }
}

impl From<&str> for Stop {
    fn from(reason: &str) -> Self {
        Self::Refused(reason.into())
    }
}

/// Where a command is, for the message of an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Reading,
    Scanning,
    /// The chain is read. From here on a file can exist and a transaction can be sent.
    Writing,
    /// Setup has validated the staged files and is about to publish the sealed set.
    Publishing,
    /// A request can be sent from here on, and an interrupt says nothing about it (`OPR-51`).
    Sending,
}

impl From<Stage> for At {
    fn from(stage: Stage) -> Self {
        match stage {
            Stage::Scanning => Self::Scanning,
            Stage::Reading => Self::Reading,
        }
    }
}

/// The arguments after `recover`. Returns the exit status.
pub fn run(
    args: &[OsString],
    out: &mut dyn Write,
    err: &mut dyn Write,
    at: &dyn Fn(At),
) -> u8 {
    let result = command(args, out, err, at);
    status(result, USAGE, err)
}

/// The exit status of a command (`OPR-4`). It says why the command stopped.
pub(crate) fn status(result: Result<(), Stop>, usage: &str, err: &mut dyn Write) -> u8 {
    let written = match result {
        Ok(()) => return 0,
        Err(Stop::Usage(reason)) => (2, write!(err, "{reason}\n{usage}")),
        Err(Stop::Refused(reason)) => (1, writeln!(err, "refused: {reason}")),
        Err(Stop::Told) => return 1,
    };
    // There is nowhere left to report that standard error is closed.
    let _ = written.1.and_then(|()| err.flush());
    written.0
}

fn command(
    args: &[OsString],
    out: &mut dyn Write,
    err: &mut dyn Write,
    at: &dyn Fn(At),
) -> Result<(), Stop> {
    let usage = |reason: &str| Stop::Usage(reason.into());
    let (name, rest) = args
        .split_first()
        .ok_or_else(|| usage("recover needs plan or finalize"))?;
    if name == "--help" || rest.iter().any(|arg| arg == "--help") {
        return say(out, &format!("{USAGE}{HELP}{COERCED}"));
    }
    let plan = match name.to_str() {
        Some("plan") => true,
        Some("finalize") => false,
        _ => return Err(usage("recover is `recover plan` or `recover finalize`")),
    };
    let own: &[&str] = if plan {
        &["--out", "--to", "--coin", "--fee", "--wallet-policy"]
    } else {
        &["--out", "--psbt", "--broadcast"]
    };
    let args = Args::read(rest, &[&CHAIN[..], own].concat(), "--coin")?;
    let shared = Shared {
        source: args.source()?,
        core: args.core()?,
        file: args.need("--out")?.into(),
    };
    if plan {
        let to = args.need("--to")?;
        let to = to.to_str().ok_or_else(|| usage("--to is an address"))?;
        let mut chosen = BTreeSet::new();
        for coin in args.all("--coin") {
            let coin = coin.to_str().and_then(outpoint);
            let coin = coin.ok_or_else(|| usage("--coin is TXID:VOUT"))?;
            if !chosen.insert(coin) {
                return Err(usage("--coin names one coin twice"));
            }
        }
        let fee = match args.all("--fee").next() {
            None => None,
            Some(fee) => Some(number(fee).ok_or_else(|| usage("--fee is a whole number of satoshis"))?),
        };
        let wallet_policy = args.path("--wallet-policy");
        if wallet_policy.is_some() && matches!(shared.source, Source::Sealed(_)) {
            return Err(usage("--wallet-policy goes with --backup. A sealed folder has its own file"));
        }
        shared.plan(to, &chosen, fee, wallet_policy.as_deref(), out, err, at)
    } else {
        let send = match args.all("--broadcast").next() {
            None => false,
            Some(value) if value == "yes" => true,
            Some(_) => return Err(usage("--broadcast takes only yes")),
        };
        shared.finalize(Path::new(args.need("--psbt")?), send, out, err, at)
    }
}

/// Decimal digits and nothing else.
pub(crate) fn number(text: &OsString) -> Option<u64> {
    let text = text.to_str()?;
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    text.parse().ok().filter(|_| digits)
}

/// The outpoint in Bitcoin Core's spelling.
fn outpoint(text: &str) -> Option<String> {
    let (txid, vout) = split_outpoint(text)?;
    let hexadecimal = txid.len() == 64 && txid.bytes().all(|byte| byte.is_ascii_hexdigit());
    hexadecimal.then(|| format!("{}:{vout}", txid.to_ascii_lowercase()))
}

/// The arguments of a command that reads a vault's coins.
pub(crate) const CHAIN: [&str; 4] = ["--sealed", "--backup", "--core", "--core-auth"];

pub(crate) struct Args<'a>(Vec<(&'static str, &'a OsString)>);

impl<'a> Args<'a> {
    /// Each argument once, except the one that `repeats`.
    pub(crate) fn read(
        args: &'a [OsString],
        known: &[&'static str],
        repeats: &str,
    ) -> Result<Self, Stop> {
        Self::read_with(args, known, repeats, &[])
    }

    /// The same with `flags`, which take no value.
    pub(crate) fn read_with(
        args: &'a [OsString],
        known: &[&'static str],
        repeats: &str,
        flags: &[&'static str],
    ) -> Result<Self, Stop> {
        let mut read: Vec<(&str, &OsString)> = Vec::new();
        let mut rest = args.iter();
        while let Some(given) = rest.next() {
            let name = known.iter().chain(flags).find(|name| given == **name);
            // The argument is not repeated: it may hold any bytes.
            let name = *name.ok_or_else(|| Stop::Usage("unknown argument".into()))?;
            let value = if flags.contains(&name) { Some(given) } else { rest.next() };
            let value = value.ok_or_else(|| Stop::Usage(format!("{name} needs a value")))?;
            if name != repeats && read.iter().any(|(seen, _)| *seen == name) {
                return Err(Stop::Usage(format!("{name} is given twice")));
            }
            read.push((name, value));
        }
        Ok(Self(read))
    }

    pub(crate) fn all(&self, name: &'a str) -> impl Iterator<Item = &'a OsString> + '_ {
        let rows = self.0.iter();
        rows.filter(move |(given, _)| *given == name)
            .map(|(_, value)| *value)
    }

    pub(crate) fn need(&self, name: &'static str) -> Result<&'a OsString, Stop> {
        let missing = || Stop::Usage(format!("{name} is missing"));
        self.all(name).next().ok_or_else(missing)
    }

    pub(crate) fn path(&self, name: &'static str) -> Option<PathBuf> {
        self.all(name).next().map(PathBuf::from)
    }

    pub(crate) fn number(&self, name: &'static str) -> Result<Option<u64>, Stop> {
        let whole = |text| number(text).ok_or_else(|| Stop::Usage(format!("{name} is a whole number")));
        self.all(name).next().map(whole).transpose()
    }

    pub(crate) fn source(&self) -> Result<Source, Stop> {
        match (self.path("--sealed"), self.path("--backup")) {
            (Some(folder), None) => Ok(Source::Sealed(folder)),
            (None, Some(file)) => Ok(Source::Backup(file)),
            _ => Err(Stop::Usage("give either --sealed or --backup".into())),
        }
    }

    pub(crate) fn core(&self) -> Result<Core, Stop> {
        let address = self.need("--core")?.to_str();
        let address = address
            .and_then(|text| text.parse::<SocketAddr>().ok())
            .filter(|address| address.port() != 0)
            .ok_or_else(|| Stop::Usage("--core is IP:PORT, or [IP]:PORT for IPv6".into()))?;
        let cookie = self.need("--core-auth")?.into();
        Ok(Core { address, cookie })
    }
}

/// Write to one of the command's streams. A lost line is a failure (`OPR-4`).
pub(crate) fn say(stream: &mut dyn Write, text: &str) -> Result<(), Stop> {
    let written = stream.write_all(text.as_bytes());
    let written = written.and_then(|()| stream.flush());
    written.map_err(|err| Stop::Refused(format!("the output cannot be written: {err}")))
}

pub(crate) enum Source {
    Sealed(PathBuf),
    Backup(PathBuf),
}

/// What Recovery needs from the cold artifacts.
pub(crate) struct Cold {
    pub(crate) vault: Vault,
    pub(crate) network: String,
    /// What is wrong with the artifacts and does not stand in the way.
    pub(crate) warning: String,
}

impl Source {
    pub(crate) fn read(&self) -> Result<Cold, String> {
        let (descriptor, network, warning) = match self {
            Self::Backup(file) => {
                let backup = read_backup(file)?;
                (backup.vault_descriptor, backup.network, String::new())
            }
            Self::Sealed(folder) => sealed(folder)?,
        };
        if !["bitcoin", "signet", "regtest"].contains(&network.as_str()) {
            return Err("the network is not bitcoin, signet or regtest".into());
        }
        let vault = Vault::parse_cold(&descriptor)?;
        Ok(Cold {
            vault,
            network,
            warning,
        })
    }
}

impl Source {
    /// The accounts of the three recovery keys, if there is a wallet policy file: the sealed set's own, or the
    /// one that was given beside the backup (`OPR-94`).
    fn signers(&self, cold: &Cold, given: Option<&Path>) -> Result<Vec<Account>, String> {
        let mainnet = cold.network == "bitcoin";
        let accounts = match (self, given) {
            (Self::Sealed(folder), _) => read_policy(folder, &cold.vault, mainnet, true)?,
            (Self::Backup(_), None) => None,
            (Self::Backup(_), Some(file)) => {
                let limit = size_limit(WALLET_POLICY).unwrap_or(MAX_BODY);
                let checked = read_public_file(file, limit).and_then(|text| check_policy(&text, &cold.vault, mainnet));
                Some(checked.map_err(|reason| format!("{}: {reason}", file.display()))?)
            }
        };
        let first = 1 + cold.vault.script.guardian_pubkeys.len();
        Ok(accounts.map_or(vec![], |accounts| accounts[first..].to_vec()))
    }
}

fn read_backup(file: &Path) -> Result<Backup, String> {
    let name = file.display();
    let text = read_public_file(file, MAX_BODY).map_err(|err| format!("{name}: {err}"))?;
    artifact_json(&text).map_err(|err| format!("{name}: {err}"))
}

/// The descriptor and the network of a sealed set of revision 4 or 5 (`OPR-12`), and a warning. Every
/// copy of either that the set holds must agree. A rule that Recovery does not need is not applied, so
/// that no such rule can close the last way out.
fn sealed(folder: &Path) -> Result<(String, String, String), String> {
    let read = |name: &str| {
        let text = read_public_file(&folder.join(name), MAX_BODY);
        text.map_err(|err| format!("{name}: {err}"))
    };
    let manifest: Map<String, Value> = serde_json::from_str(&read("manifest.json")?)
        .map_err(|_| "manifest.json is not a JSON object")?;
    match manifest.get("protocol_version").and_then(Value::as_u64) {
        Some(revision) if (4..=u64::from(REVISION)).contains(&revision) => {}
        Some(1..=3) => return Err("no vault was sealed at manifest revision 1, 2 or 3".into()),
        _ => return Err("manifest.json has no revision that this program knows".into()),
    }
    let descriptor = trimmed(&read("descriptor.txt")?).to_owned();
    let wallet = hex::encode(sha256(descriptor.as_bytes()));
    if trimmed(&read("wallet-id.txt")?) != wallet {
        return Err("wallet-id.txt is not the identity of descriptor.txt".into());
    }
    let mut networks = BTreeSet::new();
    let mut agrees = true;
    for (name, own) in [("vault_descriptor", &descriptor), ("wallet_id", &wallet)] {
        agrees &= manifest.get(name).is_none_or(|value| value == own);
    }
    if let Some(network) = manifest.get("network") {
        networks.insert(network.as_str().unwrap_or_default().to_owned());
    }
    let mut warning = String::new();
    let backup = folder.join("descriptor-backup.json");
    match backup.symlink_metadata() {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        _ => match read_backup(&backup) {
            Ok(backup) => {
                agrees &= backup.vault_descriptor == descriptor;
                networks.insert(backup.network);
            }
            // The manifest states both facts too, and it is compared above and below.
            Err(reason) if manifest.contains_key("vault_descriptor") && !networks.is_empty() => {
                warning = format!(
                    "warning: {reason}. This file is damaged. The manifest and descriptor.txt agree and \
                     are used. Replace it from another copy\n"
                );
            }
            Err(reason) => return Err(reason),
        },
    }
    let lock = manifest.get("recovery_timelock");
    let vault = Vault::parse_cold(&descriptor)?;
    agrees &= lock.is_none_or(|lock| *lock == vault.recovery_lock);
    let network = networks.pop_first().ok_or("the sealed set names no network")?;
    if !agrees || !networks.is_empty() {
        return Err("the files of the sealed set name different vaults or networks".into());
    }
    Ok((descriptor, network, warning))
}

/// When a coin can be spent by a Recovery, from the evidence of one accepted tip.
struct Maturity {
    due: u64,
    wait: u64,
    /// Blocks that a coinbase output still needs.
    blocks: u64,
}

impl Maturity {
    fn ready(&self) -> bool {
        self.wait == 0 && self.blocks == 0
    }
}

pub(crate) struct Chain {
    pub(crate) inventory: Inventory,
    evidence: Evidence,
    /// How long the vault's lock lasts, in seconds.
    lasts: u64,
}

impl Chain {
    /// `OPR-62`: the lock of a coin counts from the median time past of the block before its own.
    fn maturity(&self, point: &str) -> Maturity {
        let proof = &self.evidence.proofs[point];
        let due = proof.since + self.lasts;
        let confirmations = self.inventory.anchor.height + 1 - self.inventory.coins[point].height;
        Maturity {
            due,
            wait: due.saturating_sub(self.evidence.time),
            blocks: if proof.coinbase {
                COINBASE_MATURITY.saturating_sub(confirmations)
            } else {
                0
            },
        }
    }

    /// One line for each coin of the vault, and the earliest maturity of them all. `cost` is that of
    /// one input, if it is known.
    pub(crate) fn report(&self, spent: &BTreeSet<String>, cost: Option<u64>) -> String {
        let mut text = format!(
            "tip: height {}, median time past {}\n",
            self.inventory.anchor.height, self.evidence.time
        );
        for (point, coin) in &self.inventory.coins {
            let maturity = self.maturity(point);
            let state = if maturity.wait > 0 && maturity.blocks > 0 {
                let wait = duration(maturity.wait);
                format!("matures in {wait}, but a coinbase output also needs {} more blocks", maturity.blocks)
            } else if maturity.wait > 0 {
                format!("matures in {}", duration(maturity.wait))
            } else if maturity.blocks > 0 {
                format!("a coinbase output, {} blocks too young", maturity.blocks)
            } else {
                "mature".into()
            };
            let mark = if spent.contains(point) {
                ", spent here"
            } else {
                ""
            };
            let loss = match cost {
                Some(cost) if coin.amount <= cost => {
                    format!(", not worth the {cost} sat that spending it costs")
                }
                _ => String::new(),
            };
            text += &format!(
                "coin {point}: {} sat, height {}, due at median time past {}: {state}{loss}{mark}\n",
                coin.amount, coin.height, maturity.due
            );
        }
        let coins = self.inventory.coins.keys().map(|point| self.maturity(point));
        // By time alone (`OPR-62`). What a coinbase output waits for besides stands beside it.
        if let Some(first) = coins.min_by_key(|coin| (coin.due, coin.blocks)) {
            let mut when = match first.wait {
                0 => "reached".into(),
                wait => format!("in {}", duration(wait)),
            };
            if first.blocks > 0 {
                when += &format!(", but a coinbase output also needs {} more blocks", first.blocks);
            }
            text += &format!("earliest maturity: median time past {}, {when}\n", first.due);
        }
        text
    }

    /// The two thresholds of `OPR-63`, as fractions of this vault's own lock, by the coin that is nearest to its
    /// maturity.
    pub(crate) fn nag(&self) -> Option<String> {
        let wait = self.inventory.coins.keys().map(|point| self.maturity(point).wait).min()?;
        let (past, lasts) = (u128::from(self.lasts.saturating_sub(wait)), u128::from(self.lasts));
        let share = match () {
            () if 6 * past >= 5 * lasts => "5/6",
            () if 3 * past >= 2 * lasts => "2/3",
            () => return None,
        };
        Some(format!(
            "WARNING: a coin is past {share} of the vault's timelock. Once the lock has run out, two recovery keys \
             can spend it. Refresh the vault\n"
        ))
    }

    /// Why the network would reject the attempt as premature, if it would (`OPR-72`).
    fn immature(&self, spent: &BTreeSet<String>) -> Option<String> {
        let waiting: Vec<_> = spent
            .iter()
            .map(|point| self.maturity(point))
            .filter(|maturity| !maturity.ready())
            .collect();
        let last = waiting.iter().map(|maturity| maturity.wait).max()?;
        let when = if last > 0 {
            format!("the last of them matures in {} of chain time", duration(last))
        } else {
            "a coinbase output needs 100 confirmations".into()
        };
        Some(format!(
            "{} of the {} coins to spend are immature, and {when}",
            waiting.len(),
            spent.len()
        ))
    }

    /// Why these coins cannot leave in one Recovery, if they cannot. `whole` says that nobody named
    /// them, and then a coin that is not worth its own input at the fee rate is a reason too.
    fn obstacle(
        &self,
        spent: &BTreeSet<String>,
        whole: bool,
        terms: &Terms<'_>,
    ) -> Option<String> {
        let cost = terms.cost(spent.len()).unwrap_or(0);
        let coins = &self.inventory.coins;
        let losing = spent.iter().filter(|point| !terms.worth(coins[*point].amount, spent.len())).count();
        let size = terms.vault.recovery_size(spent.len(), terms.to);
        let bytes: usize = spent.iter().map(|point| self.evidence.proofs[point].size).sum();
        let count = spent.len();
        self.immature(spent).or_else(|| {
            if whole && losing > 0 {
                Some(format!(
                    "{losing} of the {count} coins are not worth the {cost} sat that spending each one costs"
                ))
            } else if size > LARGEST {
                Some(format!(
                    "a Recovery of {count} coins can take {size} vB, and the network relays {LARGEST} at most"
                ))
            } else if bytes > RETAINED {
                Some(format!(
                    "the creating transactions of the {count} coins take {bytes} bytes in the PSBT, and \
                     {RETAINED} is the most"
                ))
            } else {
                None
            }
        })
    }

    /// The coins that one Recovery can move now, the largest first: mature, within the limits of
    /// `obstacle` and, at a fee rate, worth more than their own inputs cost. Each set is judged as a
    /// whole, because a whole fee does not grow with the inputs. More coins thin its rate, so this is
    /// the largest set that the mempool is known to take, or else the smallest one. Also whether a coin
    /// was left out for the bytes of its creating transaction.
    fn movable(&self, terms: &Terms<'_>) -> (Vec<&str>, bool) {
        let coins = self.inventory.coins.iter();
        let mut coins: Vec<_> = coins.filter(|(point, _)| self.maturity(point).ready()).collect();
        coins.sort_by_key(|(_, coin)| Reverse(coin.amount));
        let (mut chosen, mut smallest, mut relayed) = (Vec::new(), None, None);
        let (mut funds, mut bytes, mut left) = (0u64, 0, false);
        for (point, coin) in coins {
            let size = self.evidence.proofs[point].size;
            if bytes + size > RETAINED {
                left = true;
                continue;
            }
            chosen.push(point.as_str());
            (funds, bytes) = (funds.saturating_add(coin.amount), bytes + size);
            let count = chosen.len();
            if terms.vault.recovery_size(count, terms.to) > LARGEST {
                break;
            }
            let payment = terms.vault.recovery_payment(count, funds, terms.to, terms.price);
            if let Some(payment) = payment.ok().filter(|_| terms.worth(coin.amount, count)) {
                smallest = smallest.or(Some(count));
                if terms.relays(&payment) == Some(true) {
                    relayed = Some(count);
                }
            }
        }
        chosen.truncate(relayed.or(smallest).unwrap_or(0));
        (chosen, left)
    }

    /// The end of a refusal to spend every coin. It only names what the owner can choose.
    fn way_out(&self, terms: &Terms<'_>) -> String {
        let (movable, left) = self.movable(terms);
        if movable.is_empty() {
            if !self.inventory.coins.keys().any(|point| self.maturity(point).ready()) {
                return "No coin can move now. Wait".into();
            }
            let none = if left { "This program found" } else { "There is" };
            return format!(
                "{none} no set of mature coins that pays this fee and leaves a payment above dust. --fee \
                 takes another whole fee"
            );
        }
        let sum: u64 = movable.iter().map(|point| self.inventory.coins[*point].amount).sum();
        let mut text = format!(
            "One Recovery at this fee can spend the {} of the {} coins that are named here. They hold {sum} \
             sat. To spend only them, add these arguments:\n",
            movable.len(),
            self.inventory.coins.len()
        );
        let payment = terms.vault.recovery_payment(movable.len(), sum, terms.to, terms.price);
        if payment.is_ok_and(|payment| terms.relays(&payment) == Some(false)) {
            text.insert_str(0, "The fee is below the floor of Bitcoin Core's mempool, which would not relay it now. ");
        }
        let arguments: Vec<_> = movable.iter().map(|point| format!("--coin {point}")).collect();
        text += &arguments.join(" ");
        text
    }
}

/// Where a Recovery pays, and what for.
struct Terms<'a> {
    vault: &'a Vault,
    to: &'a [u8],
    price: Price,
    /// The backend's quotes. Only a whole fee can do without them.
    fees: Option<Fees>,
}

impl Terms<'_> {
    /// What each of so many inputs costs at a fee rate. A whole fee does not grow with the inputs, so
    /// no coin is measured alone against it (`OPR-72`).
    fn cost(&self, coins: usize) -> Option<u64> {
        matches!(self.price, Price::Rate(_))
            .then(|| self.vault.recovery_input_cost(coins, self.to, self.price))
    }

    fn worth(&self, amount: u64, coins: usize) -> bool {
        self.cost(coins).is_none_or(|cost| amount > cost)
    }

    /// Whether the backend's mempool takes this payment now, if its floors are known.
    fn relays(&self, payment: &Payment) -> Option<bool> {
        self.fees.map(|fees| !fees.refuse(payment.size, payment.fee))
    }

    /// Where the rate comes from.
    fn origin(&self) -> String {
        let Some(fees) = self.fees else {
            return "  fee from --fee\n".into();
        };
        let Fees {
            estimate, floor, ..
        } = fees;
        let source = match estimate {
            Some(estimate) if estimate >= floor => "its six-block estimate",
            Some(_) => "its mempool's floor, which is above its six-block estimate",
            None => "its mempool's floor only, because it has no estimate",
        };
        let now = fees.rate();
        match self.price {
            Price::Rate(_) => format!("  rate from Bitcoin Core: {now} sat/vB, {source}\n"),
            Price::Whole(_) => {
                format!("  fee from --fee. Bitcoin Core asks for {now} sat/vB now: {source}\n")
            }
        }
    }

    fn warnings(&self, payment: &Payment) -> String {
        let mut text = large_fee(payment).to_owned();
        if self.relays(payment) == Some(false) {
            text += "warning: the rate is below the floor of Bitcoin Core's mempool. It would not relay \
                     this transaction now. --fee takes a higher whole fee\n";
        }
        text
    }
}

fn large_fee(payment: &Payment) -> &'static str {
    if payment.fee > payment.funds / 10 {
        "warning: the fee is more than a tenth of what the coins hold\n"
    } else {
        ""
    }
}

/// A fraction with two decimal places, rounded down.
pub(crate) fn hundredths(part: u64, whole: u64) -> String {
    let value = u128::from(part) * 100 / u128::from(whole.max(1));
    format!("{}.{:02}", value / 100, value % 100)
}

pub(crate) fn duration(secs: u64) -> String {
    let (days, hours, minutes) = (secs / 86_400, secs / 3_600 % 24, secs / 60 % 60);
    format!("{secs} s ({days} d {hours} h {minutes} min)")
}

/// The lines of the report for a payment.
fn describe(tx: &BitcoinTx, payment: &Payment, cold: &Cold) -> String {
    let Payment {
        output,
        funds,
        fee,
        size,
    } = payment;
    let to = address_of(&output.script_pubkey, &cold.network)
        .unwrap_or_else(|| format!("script {}", hex::encode(&output.script_pubkey)));
    format!(
        "recovery {}: {} input(s), version {}, sequence {}\n  pays {} sat to {to}\n  \
         fee {fee} sat: {} sat/vB for at most {size} vB, {} % of the {funds} sat that the coins hold\n",
        tx.txid_display_hex(),
        tx.inputs.len(),
        tx.version,
        cold.vault.recovery_lock,
        output.amount,
        hundredths(*fee, *size),
        hundredths(fee.saturating_mul(100), *funds),
    )
}

/// The Operator's own Bitcoin Core.
pub(crate) struct Core {
    address: SocketAddr,
    cookie: PathBuf,
}

impl Core {
    /// A command that authorizes takes its view from this machine alone (`OPR-42`).
    pub(crate) fn local(&self) -> Result<(), Stop> {
        if self.address.ip().is_loopback() {
            return Ok(());
        }
        Err("--core is not an address of this machine, which this command needs".into())
    }

    pub(crate) fn client(&self) -> BitcoinRpcClient {
        BitcoinRpcClient::with_cookie_file(self.address, &self.cookie)
    }
}

struct Shared {
    source: Source,
    core: Core,
    file: PathBuf,
}

/// Refuse a used path before a scan that can take hours. It is still created exclusively.
pub(crate) fn refuse_used_path(name: &str, path: &Path) -> Result<(), Stop> {
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty());
    if !parent.unwrap_or(Path::new(".")).is_dir() {
        return Err(format!("the folder of {name} does not exist").into());
    }
    if path.symlink_metadata().is_ok() {
        return Err(format!("{name} exists already, and this program replaces no file").into());
    }
    Ok(())
}

impl Shared {
    fn write(&self, text: &str) -> Result<(), Stop> {
        create_file(&self.file, text)
            .map_err(|err| Stop::Refused(format!("--out cannot be written: {err}")))
    }

    fn plan(
        &self,
        to: &str,
        chosen: &BTreeSet<String>,
        fee: Option<u64>,
        wallet_policy: Option<&Path>,
        out: &mut dyn Write,
        err: &mut dyn Write,
        at: &dyn Fn(At),
    ) -> Result<(), Stop> {
        let cold = self.source.read()?;
        say(err, &cold.warning)?;
        let signers = self.source.signers(&cold, wallet_policy)?;
        let script = script_of(to, &cold.network)?;
        refuse_used_path("--out", &self.file)?;
        let (chain, fees) = read_chain(&self.core.client(), &cold, err, at, |reader| {
            let keep = |point: &str| chosen.is_empty() || chosen.contains(point);
            let found = reader.prove(&keep)?;
            Ok((found, reader.fees()))
        })?;
        let spent: BTreeSet<String> = if chosen.is_empty() {
            chain.inventory.coins.keys().cloned().collect()
        } else {
            chosen.clone()
        };
        // The report comes before anything that can refuse the composition.
        let price = match (fee, &fees) {
            (Some(fee), _) => Price::Whole(fee),
            (None, Ok(fees)) => Price::Rate(fees.rate()),
            (None, Err(error)) => {
                say(out, &chain.report(&spent, None))?;
                return Err(Stop::Refused(format!(
                    "the fee quotes: {error}. --fee takes a whole fee and needs none"
                )));
            }
        };
        let unknown = fees.as_ref().err().map(|error| {
            format!(
                "warning: the fee quotes: {error}. The floors of Bitcoin Core's mempool are unknown, so it \
                 may not relay this transaction\n"
            )
        });
        let terms = Terms {
            vault: &cold.vault,
            to: &script,
            price,
            fees: fees.ok(),
        };
        say(out, &chain.report(&spent, terms.cost(spent.len())))?;
        say(err, &unknown.unwrap_or_default())?;
        if spent.is_empty() {
            return Err("the vault holds no confirmed coin".into());
        }
        if let Some(point) = spent
            .iter()
            .find(|point| !chain.inventory.coins.contains_key(*point))
        {
            return Err(Stop::Refused(format!(
                "--coin {point} is not an unspent confirmed coin of this vault"
            )));
        }
        let whole = chosen.is_empty();
        if let Some(reason) = chain.obstacle(&spent, whole, &terms) {
            let next = if whole {
                chain.way_out(&terms)
            } else {
                "Name other coins of the report above with --coin".into()
            };
            return Err(Stop::Refused(format!("{reason}. Nothing was written. {next}")));
        }
        let mut coins: Vec<_> = spent
            .iter()
            .map(|point| {
                let (txid, _) = split_outpoint(point).expect("a proved coin");
                Funds {
                    point: point.clone(),
                    amount: chain.inventory.coins[point].amount,
                    parent: Rc::clone(&chain.evidence.parents[txid]),
                }
            })
            .collect();
        // Canonical order: by transaction, then by the number of the output.
        coins.sort_by(|a, b| split_outpoint(&a.point).cmp(&split_outpoint(&b.point)));
        let composed = cold.vault.compose_recovery(&coins, &script, terms.price, &signers);
        let (psbt, tx, payment) = composed.map_err(|reason| {
            let next = if whole { format!(". {}", chain.way_out(&terms)) } else { String::new() };
            Stop::Refused(reason + &next)
        })?;
        at(At::Writing);
        self.write(&(psbt.to_base64() + "\n"))?;
        say(
            out,
            &format!(
                "{}{}wrote the unsigned PSBT. Two recovery-key holders sign it, then run recover finalize.\n\
                 Tell each holder the address by another way than this file.\n",
                describe(&tx, &payment, &cold),
                terms.origin()
            ),
        )?;
        say(err, &terms.warnings(&payment))
    }

    fn finalize(
        &self,
        psbt: &Path,
        send: bool,
        out: &mut dyn Write,
        err: &mut dyn Write,
        at: &dyn Fn(At),
    ) -> Result<(), Stop> {
        let cold = self.source.read()?;
        say(err, &cold.warning)?;
        refuse_used_path("--out", &self.file)?;
        // The artifact alone is judged first, so that a bad one costs no scan.
        let bytes = read_public_bytes(psbt, PSBT_LIMIT).map_err(|err| format!("--psbt: {err}"))?;
        let signed = cold
            .vault
            .finalize_recovery(&bytes)
            .map_err(|reason| format!("the PSBT is not a signed Recovery of this vault: {reason}"))?;
        let chain = read_chain(&self.core.client(), &cold, err, at, |reader| {
            reader.prove(&|_| false).map(|found| (found, ()))
        })?
        .0;
        let sender = Sender(self.core.client());
        let txid = signed.tx.txid_display_hex();
        let raw = hex::encode(signed.tx.serialize_wire());
        let report = describe(&signed.tx, &signed.payment, &cold);
        // Once this transaction is confirmed, its coins are gone from the vault.
        if let Some(blocks) = sender.known(&txid, &signed.payment.output, err)? {
            say(out, &chain.report(&BTreeSet::new(), None))?;
            at(At::Writing);
            self.write(&format!("{raw}\n"))?;
            say(out, &format!("{report}wrote the final transaction.\n"))?;
            return say(out, &already(blocks));
        }
        let coins: BTreeMap<_, _> = signed.coins.iter().cloned().collect();
        for (index, (point, amount)) in signed.coins.iter().enumerate() {
            match chain.inventory.coins.get(point) {
                Some(coin) if coin.amount == *amount => {}
                _ => {
                    return Err(Stop::Refused(format!(
                        "input {index} is not an unspent confirmed coin of this vault"
                    )))
                }
            }
        }
        let spent = coins.into_keys().collect();
        say(out, &chain.report(&spent, None))?;
        if let Some(reason) = chain.immature(&spent) {
            return Err(Stop::Refused(format!("{reason}. Nothing was written")));
        }
        at(At::Writing);
        // On disk first, so that the exact bytes outlive a broadcast whose answer is lost.
        self.write(&format!("{raw}\n"))?;
        say(out, &format!("{report}wrote the final transaction.\n"))?;
        say(err, large_fee(&signed.payment))?;
        if !sender.test(&txid, &raw)? {
            return say(out, &already(0));
        }
        if !send {
            return say(
                out,
                "Bitcoin Core would take it. Nothing was sent: that needs --broadcast yes.\n",
            );
        }
        sender.send(&txid, &raw)?;
        say(out, "sent: Bitcoin Core took the transaction into its mempool.\n")
    }
}

/// The end of a run whose transaction Bitcoin Core has already.
fn already(blocks: u64) -> String {
    match blocks {
        0 => "sent already: Bitcoin Core has this transaction in its mempool. This run sent nothing.\n".into(),
        _ => format!("confirmed already, {blocks} confirmation(s). This run sent nothing.\n"),
    }
}

/// Read the chain for the vault with this script. The reader's reports go to `err`.
pub(crate) fn with_reader<T>(
    client: &BitcoinRpcClient,
    script: &[u8],
    network: &str,
    err: &mut dyn Write,
    at: &dyn Fn(At),
    read: impl FnOnce(&mut Reader<'_, BitcoinRpcClient>) -> T,
) -> Result<T, Stop> {
    let mut lost = None;
    let result = read(&mut Reader {
        backend: client,
        script,
        network,
        limits: Limits::FIXED,
        say: &mut |line| lost = say(err, &format!("{line}\n")).err().or(lost.take()),
        stage: &|stage| at(stage.into()),
        meter: None,
    });
    lost.map_or(Ok(result), Err)
}

/// Read the vault's coins with their evidence, and what else belongs to the same run.
pub(crate) fn read_chain<T>(
    client: &BitcoinRpcClient,
    cold: &Cold,
    err: &mut dyn Write,
    at: &dyn Fn(At),
    read: impl FnOnce(
        &mut Reader<'_, BitcoinRpcClient>,
    ) -> Result<((Inventory, Evidence), T), BtcError>,
) -> Result<(Chain, T), Stop> {
    let script = &cold.vault.script.script_pubkey;
    let result = with_reader(client, script, &cold.network, err, at, read)?;
    let ((inventory, evidence), more) = result.map_err(|error| error.to_string())?;
    let chain = Chain {
        inventory,
        evidence,
        lasts: cold.vault.recovery_wait(),
    };
    Ok((chain, more))
}

/// The one client that can change anything (`OPR-75`). The chain reader has another, and never
/// tests or sends a transaction.
struct Sender(BitcoinRpcClient);

impl Sender {
    /// The confirmations of a transaction whose payment nobody has spent, and 0 for one in the mempool.
    /// Nothing if Bitcoin Core does not show it. That proves nothing, so it never ends the command.
    fn known(
        &self,
        txid: &str,
        payment: &TxOut,
        err: &mut dyn Write,
    ) -> Result<Option<u64>, Stop> {
        let mut lost = None;
        let mut warn = |line| lost = say(err, &format!("{line}\n")).err().or(lost.take());
        let coin = ask(&self.0, Limits::FIXED, &mut warn, "gettxout", json!([txid, 0, true]));
        let coin = coin.unwrap_or_else(|error| {
            warn(format!("warning: the search for this transaction failed: {error}. Going on without it"));
            Value::Null
        });
        if let Some(stop) = lost {
            return Err(stop);
        }
        let same = sats(&coin["value"]) == Some(payment.amount)
            && coin["scriptPubKey"]["hex"] == hex::encode(&payment.script_pubkey);
        Ok(coin["confirmations"].as_u64().filter(|_| same))
    }

    /// Whether the mempool would take the transaction. False if it holds it already.
    fn test(&self, txid: &str, raw: &str) -> Result<bool, Stop> {
        let kept = "The final transaction is in --out and nothing was sent";
        let reply = self.0.call("testmempoolaccept", json!([[raw]]));
        let reply = reply.map_err(|error| format!("the mempool test failed: {error}. {kept}"))?;
        let row = &reply[0];
        if reply.as_array().map(Vec::len) != Some(1) || row["txid"] != txid {
            return Err(format!("the mempool test answered for another transaction. {kept}").into());
        }
        if row["allowed"] == true {
            return Ok(true);
        }
        // Bitcoin Core's reason is never printed, only compared (`OPR-8`).
        let reason = match row["reject-reason"].as_str().unwrap_or_default() {
            "txn-already-in-mempool" | "txn-same-nonwitness-data-in-mempool" => return Ok(false),
            "min relay fee not met" | "mempool min fee not met" => {
                "the fee is below what it relays now"
            }
            "insufficient fee" | "txn-mempool-conflict" => {
                "an unconfirmed transaction spends one of these coins already"
            }
            "missing-inputs" | "bad-txns-inputs-missingorspent" => {
                "one of these coins is spent or unknown"
            }
            "non-BIP68-final" => "a coin is immature",
            "max-fee-exceeded" => "the fee is above its safety limit",
            _ => "its reason is not one that this program knows",
        };
        Err(format!("Bitcoin Core does not take the transaction: {reason}. {kept}").into())
    }

    fn send(&self, txid: &str, raw: &str) -> Result<(), Stop> {
        let unknown = "The transaction may have been sent. It is in --out, and sending the same bytes \
                       again is safe. Look for it before anything else";
        match self.0.call("sendrawtransaction", json!([raw])) {
            Ok(reply) if reply == txid => Ok(()),
            Ok(_) => Err(format!("Bitcoin Core answered for another transaction. {unknown}").into()),
            Err(error @ BtcError::Rpc { .. }) if !error.unanswered() => Err(format!(
                "Bitcoin Core refused the broadcast: {error}. The final transaction is in --out"
            )
            .into()),
            Err(error) => Err(format!("no complete answer to the broadcast: {error}. {unknown}").into()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
