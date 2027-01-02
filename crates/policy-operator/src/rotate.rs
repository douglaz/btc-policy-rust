//! `rotate` (`OPR-66`, `OPS-30`, `OPS-59`): the move from one vault to the next, in the order that its cause asks
//! for. It has three steps, and an audit record of its own carries each to the next.
//!
//! After duress or a compromise the coins go first, and what was kept of the old guardians is deleted once the
//! confirmed chain shows that the swept coins are gone. Otherwise the next vault is checked first.

use crate::funding::{cold, confirmed};
use crate::record::{self, same_file};
use crate::recover::{refuse_used_path, say, status, Args, At, Stop, COERCED};
use crate::retire::{keys, routes, successor, wallet_keys, Named};
use crate::rev5::publish;
use crate::spend::{compose_pair, files, review};
use crate::submit::{approve, deliver, read_psbt, settle, Expiry, Io, Live, Outcome, Reports, Route, ROUTE};
use crate::terminal;
use crate::watch::Place;
use policy_btc::inventory::{Inventory, Signed};
use policy_btc::rev5::{display_prev, first_script};
use policy_btc::signer::{heading, Group, Stage};
use policy_btc::{BitcoinRpcClient, BtcError};
use policy_ffi::dust_threshold;
use serde_json::{json, Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

/// The outputs of an Escape that are looked at one by one. The blocks show the Escape too.
const OUTPUTS: u32 = 100;
/// How far the median time past of a sweep's block can lie before the time that its record has.
const BEFORE: u64 = 24 * 3_600;

const USAGE: &str = "\
Usage:
  btc-policy-operator-rs rotate plan --sealed <DIR> --trigger <TRIGGER> --record <PATH>
    --core <IP:PORT> --core-auth <PATH> [--successor <DIR>] [--sweep <NEW_DIR>]
  btc-policy-operator-rs rotate sweep --sealed <DIR> --record <PATH> --key <PATH> --hot <PSBT>
    --escape <PSBT> --core <IP:PORT> --core-auth <PATH> --journal <PATH>
    --valid-secs <POSITIVE_U64> --watch-grace-secs <POSITIVE_U64> [--node <INDEX>]
  btc-policy-operator-rs rotate complete --sealed <DIR> --record <PATH> --core <IP:PORT>
    --core-auth <PATH> [--journal <PATH>] [--request <COMMITMENT_ID>] [--successor <DIR>]
Triggers: duress, compromise, patch, dead-node, key-change, forgotten-pin, lost-recovery-key, full-history
";

const HELP: &str = "
Moves you from one vault to the next. --sealed is the old vault in every step.

After `duress` or `compromise` the coins are swept first and the next vault is made afterwards. A lost key that
somebody else may have is a compromise, and so is a guardian release that is known to be compromised. After any
other trigger the next vault has to be there first, and --successor is needed.

`plan` lists the coins, says what each way out can move, and starts the audit record. With --sweep it writes a
pair of transactions for the sweep into a new folder. Your signer signs both.

`sweep` sends the signed pair. IT ENDS THE OLD VAULT. It asks you to type SPEND and then the PIN, which has to be
the second one. With the first PIN the guardians send the small payment of the pair and nothing else. The other
arguments are those of `spend submit`. Hot spends within the budget can stand in for it, but they never empty the
vault: each leaves change, and the last change leaves only through Recovery, after its wait.

`complete` looks at the confirmed chain. Once every coin of a sweep is gone from it, a rotation after `duress` or
`compromise` deletes what the watch kept of the old guardians beside --journal. A coin counts as gone only if an
earlier step saw it there, or if the chain shows the Escape. It looks for the Escape and for the payment of the pair in
the blocks since the sweep. A payment there means that nothing was swept, and then it refuses: the PIN was the first
one, or a freeze came after guardians had released that payment. A watch that still runs with that file stops it: end
the watch first. Other rotations delete nothing. If `freeze` or `spend submit` sent the sweep, --request names it by the
commitment id that the command printed. --successor checks a vault that was made after the sweep.

--record is an audit file that each step adds to. Only you may be able to read it, and it names your coins.

Exit status: 0 if the step did its whole work, 1 if it refused or did not see what it waited for, 2 if the
arguments are wrong. `complete` also ends with 1 if the coins of the sweep are gone and neither the chain nor an
earlier run shows the Escape. What it deleted and recorded stands then, and its report is on standard error. It ends with 0 if only the next
vault is missing.
";

/// The arguments after `rotate`. Returns the exit status.
pub fn rotate(args: &[OsString], io: &mut Io<'_>) -> u8 {
    status(command(args, io), USAGE, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{USAGE}{HELP}{COERCED}"));
    }
    match args.split_first().map(|(name, rest)| (name.to_str(), rest)) {
        Some((Some("plan"), rest)) => plan(rest, io),
        Some((Some("sweep"), rest)) => sweep(rest, io),
        Some((Some("complete"), rest)) => complete(rest, io),
        _ => Err(Stop::Usage("rotate is `rotate plan`, `rotate sweep` or `rotate complete`".into())),
    }
}

/// Coins by their outpoint, with their satoshis.
type Coins = BTreeMap<String, u64>;

/// One line of the audit record. It is on the disk before what it tells of happens.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "step", rename_all = "lowercase")]
enum Step {
    Plan {
        time: u64,
        predecessor: Named,
        trigger: String,
        /// The sweep comes before the next vault.
        sweep_first: bool,
        successor: Option<Named>,
        height: u64,
        coins: Coins,
    },
    Sweep {
        time: u64,
        manifest_hash: String,
        payment_txid: String,
        escape_txid: String,
        coins: Coins,
        /// What the vault held on the confirmed chain before the sweep was sent.
        vault: Coins,
    },
    /// What `rotate complete` saw on the confirmed chain, also when it refused.
    Look {
        time: u64,
        manifest_hash: String,
        height: u64,
        coins: Coins,
    },
    Complete {
        time: u64,
        manifest_hash: String,
        height: u64,
        /// The Escape of the sweep, if this run or an earlier one saw it on the confirmed chain.
        escape_txid: Option<String>,
        /// The coins of the sweep, which are all spent.
        swept: BTreeSet<String>,
        left: Coins,
        /// Every key of the old vault, by its name. None may be used again.
        burned: BTreeMap<String, String>,
        /// The keys of its Hot and escape wallets, as their descriptors write them.
        wallets: BTreeMap<String, Vec<String>>,
        successor: Option<Named>,
        watch_file_deleted: bool,
    },
}

/// A pair that was sent under the second PIN.
struct Sweep {
    /// When it was recorded.
    time: u64,
    /// The payment of the pair. It goes out only if the PIN was the first one.
    payment_txid: String,
    escape_txid: String,
    coins: BTreeSet<String>,
}

/// A Spend in the authorization record.
#[derive(Deserialize)]
struct Sent {
    time: u64,
    commitment_id: String,
    txids: [String; 2],
    display: String,
    outpoints_v1: Vec<String>,
}

impl Sweep {
    /// The request with this commitment id, if it was a Spend of this vault. One record can serve several.
    fn sent(journal: &Path, id: &str, wallet: &[u8; 32]) -> Result<Self, String> {
        let sent: Vec<Sent> = record::lines(journal).map_err(|error| format!("--journal cannot be read: {error}"))?;
        let own = |sent: &Sent| sent.commitment_id == id && sent.display.starts_with(&heading(wallet));
        let sent = sent.into_iter().find(own).ok_or("--journal has no Spend of this vault with the id of --request")?;
        let coins = sent.outpoints_v1.iter().map(|point| {
            let bytes: [u8; 36] = hex::decode(point).ok()?.try_into().ok()?;
            let (txid, vout) = bytes.split_at(32);
            let txid: Vec<u8> = txid.iter().rev().copied().collect();
            Some(format!("{}:{}", hex::encode(txid), u32::from_le_bytes(vout.try_into().ok()?)))
        });
        let coins = coins.collect::<Option<BTreeSet<_>>>().filter(|coins| !coins.is_empty());
        let [payment_txid, escape_txid] = sent.txids;
        Ok(Self {
            time: sent.time,
            payment_txid,
            escape_txid,
            coins: coins.ok_or("--journal has no readable coins for the id of --request")?,
        })
    }
}

/// What a record says of one vault.
struct Story {
    sweep_first: bool,
    successor: Option<Named>,
    sweeps: Vec<Sweep>,
    /// Every coin that a step saw on the confirmed chain.
    seen: BTreeSet<String>,
    /// Every Escape that an earlier `rotate complete` saw there.
    shown: BTreeSet<String>,
}

impl Story {
    /// The last plan of this vault, every sweep, and every coin.
    fn read(path: &Path, live: &Live) -> Result<Self, String> {
        let hash = &live.manifest.manifest_hash;
        let (mut last, mut sweeps, mut seen, mut shown) = (None, Vec::new(), BTreeSet::new(), BTreeSet::new());
        for step in record::lines(path).map_err(|error| format!("--record cannot be read: {error}"))? {
            match step {
                Step::Plan {
                    predecessor,
                    sweep_first,
                    successor,
                    coins,
                    ..
                } if predecessor.manifest_hash == *hash => {
                    last = Some((sweep_first, successor));
                    seen.extend(coins.into_keys());
                }
                Step::Sweep {
                    time,
                    manifest_hash,
                    payment_txid,
                    escape_txid,
                    coins,
                    vault,
                } if manifest_hash == *hash => {
                    seen.extend(vault.into_keys());
                    sweeps.push(Sweep {
                        time,
                        payment_txid,
                        escape_txid,
                        coins: coins.into_keys().collect(),
                    });
                }
                Step::Look { manifest_hash, coins, .. } if manifest_hash == *hash => seen.extend(coins.into_keys()),
                Step::Complete {
                    manifest_hash,
                    escape_txid,
                    ..
                } if manifest_hash == *hash => shown.extend(escape_txid),
                _ => {}
            }
        }
        let (sweep_first, successor) = last.ok_or("--record has no `rotate plan` of this vault")?;
        Ok(Self {
            sweep_first,
            successor,
            sweeps,
            seen,
            shown,
        })
    }

    /// The sweeps whose coins are all gone from the confirmed chain, the last one first.
    fn gone(&self, left: &Coins) -> Vec<&Sweep> {
        let gone = |sweep: &&Sweep| !sweep.coins.iter().any(|point| left.contains_key(point));
        self.sweeps.iter().rev().filter(gone).collect()
    }
}

/// What the confirmed chain shows of the sweeps whose coins are gone.
#[derive(Default)]
struct Trace {
    /// Those of their transactions that are in a block.
    found: BTreeSet<String>,
    /// The height of a block that could not be read. Whether an earlier one has the others is then unknown.
    cut: Option<u64>,
}

impl Trace {
    fn read(client: &BitcoinRpcClient, story: &Story, chain: &Inventory, io: &mut Io<'_>) -> Result<Self, Stop> {
        let (left, mut trace) = (amounts(chain), Self::default());
        let gone = story.gone(&left);
        for Sweep { escape_txid, .. } in &gone {
            let mut shown = false;
            for vout in 0..OUTPUTS {
                if shown {
                    break;
                }
                // An unconfirmed spend hides the output here. Its block does not.
                let output = client.call("gettxout", json!([escape_txid, vout, true]));
                let output =
                    output.map_err(|error| format!("Bitcoin Core failed at gettxout: {error}. Nothing was deleted"))?;
                shown = output["confirmations"].as_u64().is_some_and(|deep| deep > 0);
            }
            if shown {
                trace.found.insert(escape_txid.clone());
                return Ok(trace);
            }
        }
        let Some(since) = gone.iter().map(|sweep| sweep.time).min() else { return Ok(trace) };
        // The change of a payment is a coin of the vault only once the payment is in a block.
        let paid = |txid: &&String| left.keys().any(|point| point.split(':').next() == Some(txid.as_str()));
        trace.found.extend(gone.iter().map(|sweep| &sweep.payment_txid).filter(paid).cloned());
        let (mut height, mut hash) = (chain.anchor.height, chain.anchor.hash.clone());
        say(io.err, &format!("reading the confirmed blocks back from height {height} for the transactions of the sweep\n"))?;
        loop {
            // Only calls of `OPR-32`: whether this block has the transaction, and not what else it has.
            let header = client.call("getblockheader", json!([hash, true])).unwrap_or_default();
            let active = header["hash"] == *hash && header["height"] == height;
            let active = active && header["confirmations"].as_i64() > Some(0);
            let time = header["mediantime"].as_u64().filter(|_| active);
            let mut whole = true;
            for txid in gone.iter().flat_map(|sweep| [&sweep.escape_txid, &sweep.payment_txid]).filter(|_| active) {
                match client.call("getrawtransaction", json!([txid, false, hash])) {
                    Ok(raw) if read_txid(&raw).as_ref() == Some(txid) => trace.found.extend([txid.clone()]),
                    // The block is there and does not have it.
                    Err(BtcError::Rpc { code: -5, .. }) => {}
                    _ => whole = false,
                }
            }
            let shown = gone.iter().any(|sweep| trace.found.contains(&sweep.escape_txid));
            if shown {
                return Ok(trace);
            }
            let Some(time) = time.filter(|_| whole) else {
                trace.cut = Some(height);
                return Ok(trace);
            };
            if height == 0 || time.saturating_add(BEFORE) < since {
                return Ok(trace);
            }
            height -= 1;
            hash = header["previousblockhash"].as_str().unwrap_or_default().to_owned();
        }
    }
}

/// The id of a transaction from the bytes that Bitcoin Core gave.
fn read_txid(raw: &Value) -> Option<String> {
    Some(Signed::read(&hex::decode(raw.as_str()?).ok()?)?.txid)
}

fn amounts(inventory: &Inventory) -> Coins {
    inventory.coins.iter().map(|(point, coin)| (point.clone(), coin.amount)).collect()
}

fn sum(coins: &Coins) -> u64 {
    coins.values().sum()
}

/// The coins that a sweep of these leaves where they are. The vault had `coins` at this height.
fn left_out(coins: &Coins, height: u64, swept: &BTreeSet<String>) -> String {
    let left = coins.iter().filter(|(point, _)| !swept.contains(*point));
    let left: String = left.map(|(point, amount)| format!("  {point} {amount} sat\n")).collect();
    match left.as_str() {
        "" => format!("It names every coin that is confirmed at height {height}.\n"),
        _ => format!(
            "It leaves these coins where they are, and afterwards only Recovery moves them. An unconfirmed payment \
             can have spent one of them already:\n{left}"
        ),
    }
}

/// The order that a cause asks for (`OPS-30`).
fn sweeps_first(trigger: &str) -> Option<bool> {
    match trigger {
        "duress" | "compromise" => Some(true),
        "patch" | "dead-node" | "key-change" | "forgotten-pin" | "lost-recovery-key" | "full-history" => Some(false),
        _ => None,
    }
}

/// The audit record. A file with the name of one of the watch's could be deleted as that.
fn record_path<'a>(args: &Args<'a>) -> Result<&'a Path, Stop> {
    let file = Path::new(args.need("--record")?);
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    if [".watch", ".watch.lock", ".watch.new"].iter().any(|ending| name.ends_with(ending)) {
        return Err("--record has the name of a file of the watch".into());
    }
    Ok(file)
}

/// Refuse a path for the audit record that belongs to something else. The other steps read a plan in it first, and
/// so they need no such check.
fn free_for_a_record(file: &Path) -> Result<(), Stop> {
    record::check(file)?;
    if file.exists() {
        let steps: Vec<Step> = record::lines(file).map_err(|error| format!("--record cannot be read: {error}"))?;
        if steps.is_empty() {
            return Err("--record is there already and has no step of a rotation. Name a new file, or the one of an \
                        earlier rotation"
                .into());
        }
    }
    Ok(())
}

fn plan(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = ["--sealed", "--trigger", "--record", "--core", "--core-auth", "--successor", "--sweep"];
    let args = Args::read(args, &known, "")?;
    let sealed = Path::new(args.need("--sealed")?);
    let trigger = args.need("--trigger")?.to_str().unwrap_or_default();
    let sweep_first = sweeps_first(trigger).ok_or_else(|| Stop::Usage("--trigger is none of the triggers".into()))?;
    let file = record_path(&args)?;
    let (core, out) = (args.core()?, args.path("--sweep"));
    core.local()?;
    free_for_a_record(file)?;
    if let Some(out) = &out {
        refuse_used_path("--sweep", out)?;
        if file.ancestors().any(|path| same_file(out, path)) {
            return Err("--record is --sweep or lies inside it".into());
        }
    }
    let live = Live::read(sealed)?;
    let next = args.path("--successor").map(|path| successor(&live, &path)).transpose()?;
    if !sweep_first && next.is_none() {
        return Err("this trigger needs the next vault before any coin moves: give its sealed folder with --successor. \
                    If somebody else may have a key or a PIN, the trigger is `compromise`"
            .into());
    }

    let payments = live.manifest.hot_allowlist.iter().map(|wallet| {
        let destination = first_script(wallet, live.manifest.network == "bitcoin")?;
        Ok((dust_threshold(&destination).map_err(|error| error.to_string())?, destination))
    });
    let payments = payments.collect::<Result<Vec<_>, String>>()?;
    // The payment of the pair goes out only under the first PIN, and it is small: its fee grows with its script, and
    // above 24 sat/vB that is more than any difference between two dust limits.
    let composed = match payments.into_iter().min_by_key(|(amount, script)| (script.len(), *amount)) {
        Some((amount, destination)) => {
            compose_pair(&live, &core, &destination, amount, io)?.map_err(|refusal| refusal.to_string())
        }
        // `POL-17` allows this vault.
        None => Err("the Hot allowlist is empty, and an Escape goes only with a Hot payment".into()),
    };
    let (inventory, pair) = match composed {
        Ok((view, fees, pair)) => {
            say(io.err, fees.unestimated())?;
            (view.inventory, pair.map_err(|refusal| refusal.to_string()))
        }
        // An unconfirmed spend that somebody else made must not hold the plan.
        Err(refusal) => (confirmed(&cold(&live.manifest)?, &core, io.err, io.at)?.inventory, Err(refusal)),
    };
    let coins = amounts(&inventory);
    let hot = !live.manifest.hot_allowlist.is_empty();
    let (order, next_step) = match (sweep_first, hot) {
        (true, true) => ("First the sweep, then the next vault.\n", "make the next vault"),
        (true, false) => ("First the coins, by Recovery, then the next vault.\n", ""),
        (false, true) => ("The next vault is there. The coins can move now.\n", "fund the next vault"),
        (false, false) => ("The next vault is there. Recovery moves each coin once it has matured.\n", ""),
    };
    let (vault, height) = (&live.manifest.wallet_id, inventory.anchor.height);
    let mut text = format!(
        "rotation of vault {vault} after `{trigger}`\n{order}{}{}{} sat in {} coin(s) at height {height}\n",
        next.as_ref().map_or("", |(_, check)| check),
        routes(&live, Some(sum(&coins))),
        sum(&coins),
        coins.len(),
    );
    text += &match &pair {
        Ok(pair) => {
            let swept: BTreeSet<_> = points(&pair.group).into_iter().collect();
            let shown = out.as_ref().map(|_| review(&live, pair)).unwrap_or_default();
            format!("A sweep can be composed now.\n{}{shown}", left_out(&coins, height, &swept))
        }
        Err(refusal) => format!("NO SWEEP CAN BE COMPOSED NOW: {refusal}\n"),
    };
    say(io.out, &text)?;
    let sweep = out.map(|out| pair.map(|pair| (out, pair))).transpose();
    let sweep = sweep.map_err(|_| "no sweep can be composed. Nothing was written")?;
    (io.at)(At::Writing);
    let step = Step::Plan {
        time: io.clock.wall(),
        predecessor: Named::of(&live),
        trigger: trigger.into(),
        sweep_first,
        successor: next.map(|(named, _)| named),
        height,
        coins,
    };
    record::append(file, &step).map_err(|error| format!("--record cannot be written: {error}"))?;
    // `rotate sweep` needs the plan, so a pair is never there without it.
    let next = match sweep {
        Some((out, pair)) => {
            publish(&out, files(&live, pair)).map_err(|error| {
                format!(
                    "--sweep cannot be written: {error}. The plan is in --record. Use nothing that is in the folder: the \
                     same command with a new one makes the sweep"
                )
            })?;
            format!(
                "wrote hot.psbt and escape.psbt of the sweep. Your signer signs both, then run rotate sweep, and then \
                 {next_step}\n"
            )
        }
        None if hot => "wrote no sweep: --sweep makes one\n".into(),
        None => "wrote no sweep: this vault has none. Move each coin with recover once it has matured\n".into(),
    };
    say(io.out, &format!("the plan is in --record\n{next}"))
}

/// The coins that a pair spends.
fn points(group: &Group) -> Vec<String> {
    let inputs = group.0[1].spend.tx.inputs.iter();
    inputs.map(|input| format!("{}:{}", display_prev(input), input.prev_vout)).collect()
}

fn sweep(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = [&ROUTE[..], &["--hot", "--escape", "--valid-secs", "--record"]].concat();
    let args = Args::read(args, &known, "")?;
    let route = Route::parse(&args)?;
    let (hot, escape) = (Path::new(args.need("--hot")?), Path::new(args.need("--escape")?));
    args.need("--valid-secs")?;
    let lasts = args.number("--valid-secs")?.unwrap_or(0);
    let file = record_path(&args)?;
    if same_file(file, &route.journal) {
        return Err("--record and --journal name the same file. Nothing was sent".into());
    }
    let live = route.open(Some(lasts), io)?;
    Story::read(file, &live)?;
    let (hot, escape) = (read_psbt("--hot", hot)?, read_psbt("--escape", escape)?);
    let group = Group::spend(&hot, &escape, &live.policy(), Stage::Signed)?;
    drop((hot, escape));
    let named = points(&group);
    // A deposit can have confirmed since the plan (`OPS-59` step 2).
    let chain = confirmed(&cold(&live.manifest)?, &route.core, io.err, io.at)?.inventory;
    (io.at)(At::Sending);
    let (vault, height) = (amounts(&chain), chain.anchor.height);
    // The signatures cover the amounts.
    let values = group.0[1].psbt.inputs.iter().filter_map(|input| Some(input.witness_utxo.as_ref()?.amount));
    let coins: Coins = named.iter().cloned().zip(values).collect();
    let [payment_txid, escape_txid] = [0, 1].map(|member: usize| group.0[member].spend.tx.txid_display_hex());
    let t = live.manifest.t;
    say(
        io.out,
        &format!(
            "THIS SWEEP ENDS THE VAULT {}. Under the second PIN the guardians lock down for good, and the coins of \
             this pair go to the sealed escape wallet. Nothing takes it back, and no other way moves the whole vault. \
             It needs {t} guardians that are not locked down. With fewer, only Recovery is left.\n\
             It moves {} coin(s) of {} sat, less the fee. {}",
            live.manifest.wallet_id,
            coins.len(),
            sum(&coins),
            left_out(&vault, height, &named.into_iter().collect()),
        ),
    )?;
    let approved = approve(&live, group, io)?.for_its_escape();
    let pin = terminal::pin(io.input, io.err)?;
    let step = Step::Sweep {
        time: io.clock.wall(),
        manifest_hash: live.manifest.manifest_hash.clone(),
        payment_txid,
        escape_txid,
        coins,
        vault,
    };
    let unsent = |error| Stop::Refused(format!("--record cannot be written: {error}. Nothing was sent"));
    let mut keep = |_| record::append(file, &step).map_err(unsent);
    let offered = deliver(&live, &route, &approved, Some(pin), Expiry::After(lasts), &mut keep, io)?;
    let mut reports = Reports::default();
    let undelivered = " Nothing was swept.";
    let outcome = settle(&route, &approved, offered, "", undelivered, &mut reports, io);
    let next = match outcome {
        Outcome::Observed => "Keep the watch of the old vault running. Run rotate complete once the sweep has confirmed\n",
        Outcome::Inconclusive => {
            "A sweep that the escape wallet had to pay for can look like this. Look at status and at the escape \
             wallet. rotate complete finds out from the chain whether the coins are gone\n"
        }
        _ => "",
    };
    reports.tell(io.err, next);
    match outcome {
        Outcome::Observed if !reports.lost => Ok(()),
        _ => Err(Stop::Told),
    }
}

/// A sweep whose coins are all spent.
struct Settled<'a> {
    sweep: &'a Sweep,
    /// Whether the confirmed chain shows its Escape, or showed it to an earlier run and has a block that cannot be read.
    shown: bool,
}

/// What to do about a refusal that a later run can lift.
const LATER: &str = "Keep the watch running and run this again later";

/// The sweep that settled, or what is missing and what to do. `left` is what the vault holds on the confirmed chain.
fn judge<'a>(story: &'a Story, left: &Coins, trace: &Trace) -> Result<Settled<'a>, (String, &'static str)> {
    // What an earlier run saw counts only where a block cannot be read, and not when a payment took one of the coins:
    // a reorganisation can have undone it.
    let paid = |sweep: &Sweep| {
        let took = |other: &Sweep| trace.found.contains(&other.payment_txid) && !other.coins.is_disjoint(&sweep.coins);
        story.sweeps.iter().any(took)
    };
    let earlier = |sweep: &Sweep| trace.cut.is_some() && story.shown.contains(&sweep.escape_txid) && !paid(sweep);
    let shown = |sweep: &&Sweep| trace.found.contains(&sweep.escape_txid) || earlier(sweep);
    // An earlier sweep can have been the one that went out. Only its Escape says so.
    if let Some(sweep) = story.gone(left).into_iter().find(shown) {
        return Ok(Settled { sweep, shown: true });
    }
    let sweep = story.sweeps.last().ok_or_else(|| {
        let next = "Keep the watch running. If freeze or spend submit sent the sweep, name it with --request";
        ("--record has no sweep of this vault, and --request names none".to_owned(), next)
    })?;
    let waiting = sweep.coins.iter().filter(|point| left.contains_key(*point)).count();
    let unseen = sweep.coins.difference(&story.seen).count();
    match waiting {
        0 if trace.found.contains(&sweep.payment_txid) => Err((
            "the chain has the payment of the pair, so nothing was swept. THE VAULT CAN STILL BE OPEN".into(),
            "Keep the watch running. A sweep of what is left begins with rotate plan, unless the vault \
             is locked down: then only Recovery moves it",
        )),
        // It can be the change of a payment that is still in the mempool, and so can the sweep.
        0 if unseen > 0 => {
            let unseen = format!("{unseen} coin(s) of the last sweep were never seen on the confirmed chain");
            Err(match trace.cut {
                None => (
                    format!("{unseen}, and no block since the sweep has the Escape"),
                    "Keep the watch running and run this again later. If the transaction that makes them can no longer \
                     confirm, begin again with rotate plan",
                ),
                Some(cut) => (
                    format!(
                        "{unseen}. Whether the chain has the Escape is unknown, because this Bitcoin Core did not give \
                         the block at height {cut}"
                    ),
                    "Keep the watch running. A Bitcoin Core that still has the blocks since the sweep can answer",
                ),
            })
        }
        0 => Ok(Settled { sweep, shown: false }),
        waiting => Err((format!("{waiting} coin(s) of the last sweep are not spent on the confirmed chain"), LATER)),
    }
}

fn complete(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = ["--sealed", "--record", "--core", "--core-auth", "--journal", "--request", "--successor"];
    let args = Args::read(args, &known, "")?;
    let sealed = Path::new(args.need("--sealed")?);
    let (file, core, journal) = (record_path(&args)?, args.core()?, args.path("--journal"));
    core.local()?;
    let live = Live::read(sealed)?;
    let mut story = Story::read(file, &live)?;
    if story.sweep_first && journal.is_none() {
        return Err("this rotation deletes what the watch kept beside the record of your requests: name that record \
                    with --journal"
            .into());
    }
    if let Some(journal) = &journal {
        if same_file(file, journal) {
            return Err("--record and --journal name the same file".into());
        }
        // A wrong name would leave the watch's file where it is.
        record::read(journal)?;
    }
    if let Some(id) = args.all("--request").next() {
        let journal = journal.as_deref().ok_or_else(|| Stop::Usage("--request needs --journal".into()))?;
        let named = Sweep::sent(journal, &id.to_string_lossy(), &live.checked.wallet)?;
        // It is the last one now. The payment of another pair can still have taken its coins.
        story.sweeps.retain(|sweep| sweep.escape_txid != named.escape_txid);
        story.sweeps.push(named);
    }
    let next = args.path("--successor").map(|path| successor(&live, &path)).transpose()?;

    // What a guardian reports, and what the mempool holds, proves nothing here.
    let chain = confirmed(&cold(&live.manifest)?, &core, io.err, io.at)?;
    let (left, height) = (amounts(&chain.inventory), chain.inventory.anchor.height);
    (io.at)(At::Writing);
    let hash = &live.manifest.manifest_hash;
    let look = Step::Look {
        time: io.clock.wall(),
        manifest_hash: hash.clone(),
        height,
        coins: left.clone(),
    };
    record::append(file, &look).map_err(|error| format!("--record cannot be written: {error}. Nothing was deleted"))?;
    let trace = Trace::read(&core.client(), &story, &chain.inventory, io)?;
    let swept = match judge(&story, &left, &trace) {
        Ok(swept) => Some(swept),
        Err(_) if !story.sweep_first && story.sweeps.is_empty() && left.is_empty() => None,
        Err((reason, next)) => {
            let (reason, next) = if story.sweep_first || !story.sweeps.is_empty() {
                (reason, next)
            } else {
                (format!("the vault still holds {} coin(s)", left.len()), LATER)
            };
            return Err(format!(
                "at height {height} {reason}. The rotation is not complete, and nothing was deleted. {next}"
            )
            .into());
        }
    };

    let mut watched = "The watch of the old vault goes on for as long as it can still get coins.\n".to_owned();
    let deletes = journal.filter(|_| story.sweep_first);
    let mut deleted = false;
    // Until this command ends, no watch can start and write the file again.
    let _held;
    if let Some(journal) = &deletes {
        let place = Place::new(journal, &live.checked.hash, live.manifest.nodes.len());
        _held = place.lock().map_err(|reason| {
            format!("{reason}. End that watch and run this again. The rotation is not complete, and nothing was deleted")
        })?;
        deleted = place.delete().map_err(|reason| format!("{reason}. The rotation is not complete"))?;
        watched = if deleted {
            "Deleted what the watch kept of the old guardians beside --journal.\n"
        } else {
            "NO FILE OF A WATCH WAS BESIDE --journal, AND NOTHING WAS DELETED. Unless an earlier run of this step \
             deleted it or you moved it away, the watch of the old vault used another --journal or none, or never ran. Run this again with \
             the --journal that the watch was given, by the same name.\n"
        }
        .into();
        watched += "THIS PROGRAM CANNOT FIND a watch on another machine, one with another --journal or with none, or a \
                    timer that starts one later. End them all, and delete the .watch file beside every other record, \
                    the --log files of the watch and what your own programs kept of its alarms.\n";
    }
    (io.at)(At::Writing);
    let successor = next.as_ref().map(|(named, _)| named.clone()).or(story.successor.clone());
    let missing = successor.is_none();
    let step = Step::Complete {
        time: io.clock.wall(),
        manifest_hash: hash.clone(),
        height,
        escape_txid: swept.as_ref().filter(|swept| swept.shown).map(|swept| swept.sweep.escape_txid.clone()),
        swept: swept.as_ref().map(|swept| swept.sweep.coins.clone()).unwrap_or_default(),
        left,
        burned: keys(&live).into_iter().map(|(name, key)| (name, hex::encode(key))).collect(),
        wallets: wallet_keys(&live)?,
        successor,
        watch_file_deleted: deleted,
    };
    record::append(file, &step).map_err(|error| {
        let gone = if deleted { ". The watch file is deleted already, and the next run finds none" } else { "" };
        format!("--record cannot be written: {error}{gone}. Run this again")
    })?;

    let mut text = match &swept {
        Some(Settled { sweep, shown: true }) => format!(
            "At height {height} all {} coin(s) of the sweep are spent on the confirmed chain. {} Look in the escape \
             wallet for what arrived\n",
            sweep.coins.len(),
            match trace.cut {
                None => format!("Its Escape {} is confirmed.", sweep.escape_txid),
                Some(cut) => format!(
                    "An earlier run saw its Escape {} confirmed. This run did not see it, because this Bitcoin Core did \
                     not give the block at height {cut}.",
                    sweep.escape_txid
                ),
            }
        ),
        Some(Settled { sweep, shown: false }) => format!(
            "At height {height} all {} coin(s) of the last sweep are spent on the confirmed chain. {} THE VAULT CAN \
             STILL BE OPEN. Look in the escape wallet, and ask every guardian's /healthz for the Lockdown with \
             `status`, before you end the watch for good\n",
            sweep.coins.len(),
            match trace.cut {
                None => format!(
                    "THE CHAIN DOES NOT SHOW THE ESCAPE {}. No block since the sweep has it or the payment of the pair, \
                     so another transaction took the coins.",
                    sweep.escape_txid
                ),
                Some(cut) => format!(
                    "WHETHER THE CHAIN HAS THE ESCAPE {} IS UNKNOWN, and so it is with the payment of the pair: this \
                     Bitcoin Core did not give the block at height {cut}. One that still has the blocks since the \
                     sweep can answer: run this again with it.",
                    sweep.escape_txid
                ),
            }
        ),
        None => format!("At height {height} the vault holds no coin on the confirmed chain\n"),
    };
    text += &watched;
    text += next.as_ref().map_or("", |(_, check)| check);
    if !chain.inventory.coins.is_empty() {
        text += "The old vault still holds coins. If it is locked down, only Recovery moves them:\n";
        text += &chain.report(&BTreeSet::new(), None);
    }
    text += DUTIES;
    text += if missing {
        "This step is done and in --record. THE ROTATION IS NOT COMPLETE before the next vault exists. Make it, then \
         run this again with --successor.\n"
    } else {
        "The rotation is in --record. This program did not look whether the next vault holds coins: see `balance`.\n"
    };
    if swept.is_some_and(|swept| !swept.shown) {
        // Whether the vault has ended is open, and so this is no success (`OPR-4`).
        say(io.err, &text)?;
        return Err(Stop::Told);
    }
    say(io.out, &text)
}

/// What stays with the Operator (`OPS-30`, `OPS-59`, `OPR-66`).
const DUTIES: &str = "\
What is yours to do:
- Pay nothing to the old address any more, and tell everybody who has it. This program does not mark it.
- Keep the old sealed folder and at least two of its recovery keys. A late deposit still arrives there. `balance`
  shows it, and `recover` moves it once it has matured.
- Never use a key of the old vault again. --record lists them.
- Choose both PINs of the next vault anew. Neither may be one of the old PINs, not even with the two swapped, and
  neither may belong to any other vault. No program checks this.
";

#[cfg(test)]
mod tests;
