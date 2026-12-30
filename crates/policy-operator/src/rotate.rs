//! `rotate` (`OPR-66`, `OPS-30`, `OPS-59`): the move from one vault to the next, in the order that its cause asks
//! for. It has three steps, and an audit record of its own carries each to the next.
//!
//! After duress or a compromise the coins go first, and what was kept of the old guardians is deleted once the
//! confirmed chain shows that the swept coins are gone. Otherwise the next vault is checked first.

use crate::funding::{cold, confirmed};
use crate::record::{self, same_file};
use crate::recover::{refuse_used_path, say, status, Args, At, Stop};
use crate::retire::{keys, routes, successor, Named};
use crate::rev5::publish;
use crate::spend::{compose_pair, files, review};
use crate::submit::{approve, deliver, read_psbt, settle, Expiry, Io, Live, Outcome, Reports, Route, ROUTE};
use crate::terminal;
use crate::watch::Place;
use policy_btc::inventory::Inventory;
use policy_btc::rev5::{display_prev, first_script};
use policy_btc::signer::{heading, Group, Stage};
use policy_ffi::dust_threshold;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const USAGE: &str = "\
Usage:
  btc-policy-operator-rs rotate plan --sealed <DIR> --trigger <TRIGGER> --record <PATH>
    --core <IP:PORT> --core-auth <PATH> [--successor <DIR>] [--sweep <NEW_DIR>]
  btc-policy-operator-rs rotate sweep --sealed <DIR> --record <PATH> --key <PATH> --hot <PSBT>
    --escape <PSBT> --core <IP:PORT> --core-auth <PATH> --journal <PATH>
    --valid-secs <POSITIVE_U64> --watch-grace-secs <POSITIVE_U64> [--node <INDEX>]
  btc-policy-operator-rs rotate complete --sealed <DIR> --record <PATH> --core <IP:PORT>
    --core-auth <PATH> [--journal <PATH>] [--request <COMMITMENT_ID>] [--successor <DIR>]
Triggers: duress, compromise, patch, dead-node, key-change, forgotten-pin, lost-recovery-key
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
arguments are those of `spend submit`. You need no sweep if Hot spends within the budget are enough.

`complete` looks at the confirmed chain. Once every coin of a sweep is gone from it, a rotation after `duress` or
`compromise` deletes what the watch kept of the old guardians beside --journal. A watch that still runs with that
file stops it: end the watch first. Other rotations delete nothing. If `freeze` or `spend submit` sent the sweep,
--request names it by the commitment id that the command printed. --successor checks a vault that was made after the
sweep.

--record is an audit file that each step adds to. Only you may be able to read it, and it names your coins.

Exit status: 0 if the step did its whole work, 1 if it refused or did not see what it waited for, 2 if the
arguments are wrong.
";

/// The arguments after `rotate`. Returns the exit status.
pub fn rotate(args: &[OsString], io: &mut Io<'_>) -> u8 {
    status(command(args, io), USAGE, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{USAGE}{HELP}"));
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
    },
    Complete {
        time: u64,
        manifest_hash: String,
        height: u64,
        /// The Escape of the sweep, and its coins, which are all spent.
        escape_txid: Option<String>,
        swept: BTreeSet<String>,
        left: Coins,
        /// Every key of the old vault, by its name. None may be used again.
        burned: BTreeMap<String, String>,
        successor: Option<Named>,
        watch_file_deleted: bool,
    },
}

/// A pair that was sent under the second PIN.
struct Sweep {
    /// The payment of the pair. It goes out only if the PIN was the first one.
    payment_txid: String,
    escape_txid: String,
    coins: BTreeSet<String>,
}

/// A Spend in the authorization record.
#[derive(Deserialize)]
struct Sent {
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
    coins: Coins,
    sweeps: Vec<Sweep>,
}

impl Story {
    /// The last plan of this vault, and every sweep.
    fn read(path: &Path, live: &Live) -> Result<Self, String> {
        let hash = &live.manifest.manifest_hash;
        let (mut last, mut sweeps) = (None, Vec::new());
        for step in record::lines(path).map_err(|error| format!("--record cannot be read: {error}"))? {
            match step {
                Step::Plan {
                    predecessor,
                    sweep_first,
                    successor,
                    coins,
                    ..
                } if predecessor.manifest_hash == *hash => last = Some((sweep_first, successor, coins)),
                Step::Sweep {
                    manifest_hash,
                    payment_txid,
                    escape_txid,
                    coins,
                    ..
                } if manifest_hash == *hash => sweeps.push(Sweep {
                    payment_txid,
                    escape_txid,
                    coins: coins.into_keys().collect(),
                }),
                _ => {}
            }
        }
        let (sweep_first, successor, coins) = last.ok_or("--record has no `rotate plan` of this vault")?;
        Ok(Self {
            sweep_first,
            successor,
            coins,
            sweeps,
        })
    }
}

fn amounts(inventory: &Inventory) -> Coins {
    inventory.coins.iter().map(|(point, coin)| (point.clone(), coin.amount)).collect()
}

fn sum(coins: &Coins) -> u64 {
    coins.values().sum()
}

/// The coins that a sweep of these leaves where they are.
fn left_out(coins: &Coins, swept: &BTreeSet<String>) -> String {
    let left = coins.iter().filter(|(point, _)| !swept.contains(*point));
    let left: String = left.map(|(point, amount)| format!("  {point} {amount} sat\n")).collect();
    match left.as_str() {
        "" => "It names every coin that was confirmed at the plan.\n".into(),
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
        "patch" | "dead-node" | "key-change" | "forgotten-pin" | "lost-recovery-key" => Some(false),
        _ => None,
    }
}

fn plan(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = ["--sealed", "--trigger", "--record", "--core", "--core-auth", "--successor", "--sweep"];
    let args = Args::read(args, &known, "")?;
    let sealed = Path::new(args.need("--sealed")?);
    let trigger = args.need("--trigger")?.to_str().unwrap_or_default();
    let sweep_first = sweeps_first(trigger).ok_or_else(|| Stop::Usage("--trigger is none of the triggers".into()))?;
    let file: PathBuf = args.need("--record")?.into();
    let (core, out) = (args.core()?, args.path("--sweep"));
    core.local()?;
    record::check(&file)?;
    if let Some(out) = &out {
        refuse_used_path("--sweep", out)?;
        if same_file(out, &file) {
            return Err("--sweep and --record name the same path".into());
        }
    }
    let live = Live::read(sealed)?;
    let next = args.path("--successor").map(|path| successor(&live, &path)).transpose()?;
    if !sweep_first && next.is_none() {
        return Err("this trigger needs the next vault before any coin moves: give its sealed folder with --successor. \
                    If somebody else may have a key or a PIN, the trigger is `compromise`"
            .into());
    }

    // The payment of the pair is as small as it can be. It goes out only under the first PIN.
    let destination = first_script(&live.manifest.hot_allowlist[0], live.manifest.network == "bitcoin")?;
    let amount = dust_threshold(&destination).map_err(|error| error.to_string())?;
    let (inventory, pair) = match compose_pair(&live, &core, &destination, amount, io)? {
        Ok((view, fees, pair)) => {
            say(io.err, fees.unestimated())?;
            (view.inventory, pair)
        }
        // An unconfirmed spend that somebody else made must not hold the plan.
        Err(refusal) => (confirmed(&cold(&live.manifest)?, &core, io.err, io.at)?.inventory, Err(refusal)),
    };
    let coins = amounts(&inventory);
    let (order, next_step) = if sweep_first {
        ("First the sweep, then the next vault.\n", "make the next vault")
    } else {
        ("The next vault is there. The coins can move now.\n", "fund the next vault")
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
            format!("A sweep can be composed now.\n{}{shown}", left_out(&coins, &swept))
        }
        Err(refusal) => format!("NO SWEEP CAN BE COMPOSED NOW: {refusal}\n"),
    };
    say(io.out, &text)?;
    if let Some(out) = &out {
        let pair = pair.map_err(|_| "no sweep can be composed. Nothing was written")?;
        (io.at)(At::Writing);
        publish(out, files(&live, pair)).map_err(|error| format!("--sweep cannot be written: {error}"))?;
    }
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
    record::append(&file, &step).map_err(|error| format!("--record cannot be written: {error}"))?;
    let next = match out {
        Some(_) => format!(
            "wrote hot.psbt and escape.psbt of the sweep. Your signer signs both, then run rotate sweep, and then \
             {next_step}\n"
        ),
        None => "wrote no sweep: --sweep makes one\n".into(),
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
    let file = Path::new(args.need("--record")?);
    if same_file(file, &route.journal) {
        return Err("--record and --journal name the same file. Nothing was sent".into());
    }
    let live = route.open(Some(lasts), io)?;
    let story = Story::read(file, &live)?;
    let (hot, escape) = (read_psbt("--hot", hot)?, read_psbt("--escape", escape)?);
    let group = Group::spend(&hot, &escape, &live.policy(), Stage::Signed)?;
    drop((hot, escape));
    let named = points(&group);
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
            left_out(&story.coins, &named.into_iter().collect()),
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

fn complete(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = ["--sealed", "--record", "--core", "--core-auth", "--journal", "--request", "--successor"];
    let args = Args::read(args, &known, "")?;
    let sealed = Path::new(args.need("--sealed")?);
    let (file, core, journal) = (Path::new(args.need("--record")?), args.core()?, args.path("--journal"));
    core.local()?;
    let live = Live::read(sealed)?;
    let mut story = Story::read(file, &live)?;
    if story.sweep_first && journal.is_none() {
        return Err("this rotation deletes what the watch kept beside the record of your requests: name that record \
                    with --journal"
            .into());
    }
    if let Some(id) = args.all("--request").next() {
        let journal = journal.as_deref().ok_or_else(|| Stop::Usage("--request needs --journal".into()))?;
        story.sweeps = vec![Sweep::sent(journal, &id.to_string_lossy(), &live.checked.wallet)?];
    }
    let next = args.path("--successor").map(|path| successor(&live, &path)).transpose()?;

    // What a guardian reports, and what the mempool holds, proves nothing here.
    let chain = confirmed(&cold(&live.manifest)?, &core, io.err, io.at)?;
    let (left, height) = (amounts(&chain.inventory), chain.inventory.anchor.height);
    // The first PIN sends the payment of a pair, and its change is a coin of a vault that is still open.
    let paid = |sweep: &Sweep| left.contains_key(&format!("{}:1", sweep.payment_txid));
    let gone = |sweep: &&Sweep| !paid(sweep) && sweep.coins.iter().all(|point| !left.contains_key(point));
    let swept = story.sweeps.iter().rev().find(gone);
    if swept.is_none() && (story.sweep_first || !left.is_empty()) {
        let reason = match story.sweeps.last() {
            None if story.sweep_first => "--record has no sweep of this vault, and --request names none".to_owned(),
            None => format!("the vault still holds {} coin(s)", left.len()),
            Some(sweep) if paid(sweep) => {
                "the chain has the payment of the pair and not its Escape: that was the first PIN, and the vault is \
                 not swept"
                    .to_owned()
            }
            Some(sweep) => {
                let waiting = sweep.coins.iter().filter(|point| left.contains_key(*point)).count();
                format!("{waiting} coin(s) of the last sweep are not spent on the confirmed chain")
            }
        };
        return Err(format!(
            "at height {height} {reason}. The rotation is not complete, and nothing was deleted. Keep the watch \
             running and run this again later"
        )
        .into());
    }

    let mut watched = "The watch of the old vault goes on for as long as it can still get coins.\n".to_owned();
    let deletes = journal.filter(|_| story.sweep_first);
    if let Some(journal) = &deletes {
        (io.at)(At::Writing);
        let place = Place::new(journal, &live.checked.hash, live.manifest.nodes.len());
        let _held = place.lock().map_err(|reason| {
            format!("{reason}. End that watch and run this again. The rotation is not complete, and nothing was deleted")
        })?;
        place.delete().map_err(|reason| format!("{reason}. The rotation is not complete"))?;
        watched = "Deleted what the watch kept of the old guardians beside --journal.\n\
                   THIS PROGRAM CANNOT FIND a watch on another machine, one with another --journal or with none, or a \
                   timer that starts one later. End them all, and delete the .watch file beside every other record, \
                   the --log files of the watch and what your own programs kept of its alarms.\n"
            .into();
    }
    (io.at)(At::Writing);
    let successor = next.as_ref().map(|(named, _)| named.clone()).or(story.successor);
    let missing = successor.is_none();
    let step = Step::Complete {
        time: io.clock.wall(),
        manifest_hash: live.manifest.manifest_hash.clone(),
        height,
        escape_txid: swept.map(|sweep| sweep.escape_txid.clone()),
        swept: swept.map(|sweep| sweep.coins.clone()).unwrap_or_default(),
        left,
        burned: keys(&live).into_iter().map(|(name, key)| (name, hex::encode(key))).collect(),
        successor,
        watch_file_deleted: deletes.is_some(),
    };
    record::append(file, &step).map_err(|error| format!("--record cannot be written: {error}. Run this again"))?;

    let mut text = match swept {
        Some(sweep) => format!(
            "At height {height} all {} coin(s) of the sweep are spent on the confirmed chain. Its Escape is {}. \
             Look in the escape wallet for what arrived\n",
            sweep.coins.len(),
            sweep.escape_txid
        ),
        None => format!("At height {height} the vault holds no coin on the confirmed chain\n"),
    };
    text += &watched;
    text += next.as_ref().map_or("", |(_, check)| check);
    if missing {
        text += "The next vault is not in --record. Make it, then run this again with --successor.\n";
    }
    if !chain.inventory.coins.is_empty() {
        text += "The old vault still holds coins. If it is locked down, only Recovery moves them:\n";
        text += &chain.report(&BTreeSet::new(), None);
    }
    text += DUTIES;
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
the rotation is complete and is in --record
";

#[cfg(test)]
mod tests;
