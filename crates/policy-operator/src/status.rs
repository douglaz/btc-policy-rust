//! `status` and `pending`: one poll of every guardian, for a person to read (`OPR-52`, `OPR-53`).
//! Whatever a guardian says of itself can be a lie, and none of its own words are repeated.

use crate::poll::{journal, Kind, Poller, Row, Unread, READS};
use crate::record::{self, Held};
use crate::recover::{say, status as failed, Args, Stop};
use crate::submit::Io;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;

/// The largest number that a guardian's answer can put into a report. A larger one could spell a PIN.
const SHOWN: usize = 512;
/// The oldest heartbeat of a live guardian, in seconds, without `--stale-secs`.
pub(crate) const STALE: u64 = 60;

/// `OPR-55`, for the help and for the report.
const UNKNOWN: &str = "\
A pending id that this record does not hold cannot tell you which coins it spends. Do not guess, and do not
send another spend to find out. If you did not send it, freeze the vault with the second PIN (`freeze`). The
freeze needs no knowledge of the coins, and it is final.
";

const STATUS: &str = "\
Usage:
  btc-policy-operator-rs status --sealed <DIR> [--key <PATH>] [--bearers <PATH>] [--journal <PATH>]
      [--stale-secs <SECONDS>]
";

const STATUS_HELP: &str = "
Asks every guardian for its health, its pending requests and its alerts, and writes one line for each. The last
line is `status: ok` or `status: ATTENTION`. It never says that an Escape will succeed: a guardian reports only
whether its own chain view is ready for one.

--key         the coordinator credential. On a network the guardians answer its owner
--bearers     a file that only you can read, with one line for each guardian: its index, a space and the
              bearer_hex of its configuration. It is the other way to read guardians on a network
--journal     the authorization record. Without it every pending request counts as unknown
--stale-secs  the oldest heartbeat of a live guardian. Default: 60

A guardian whose chain view is behind is asked again for at most 15 seconds.

Exit status: 0 if every guardian is well, 1 if the command refused, 2 if the arguments are wrong, 3 for
`status: ATTENTION`.
";

const PENDING: &str = "\
Usage:
  btc-policy-operator-rs pending --sealed <DIR> --journal <PATH> [--key <PATH>] [--bearers <PATH>]
";

const PENDING_HELP: &str = "
Shows the pending requests of each guardian and compares them with the other guardians and with the
authorization record. An id is written only if the record holds it. Another id is called `unrecognized 1`,
`unrecognized 2` and so on, by one name at every guardian. A name means nothing in another run.

--key and --bearers are those of `status`.

Exit status: 0 if the command ran to its end, whatever it found, 1 if it refused, 2 if the arguments are wrong.

";

/// The arguments after `status`. Returns the exit status.
pub fn status(args: &[OsString], io: &mut Io<'_>) -> u8 {
    match report(args, io) {
        Ok(true) => 0,
        Ok(false) => 3,
        Err(stop) => failed(Err(stop), STATUS, io.err),
    }
}

/// The arguments after `pending`. Returns the exit status.
pub fn pending(args: &[OsString], io: &mut Io<'_>) -> u8 {
    failed(compare(args, io), PENDING, io.err)
}

/// A count of pending ids as `OPR-52` allows it.
fn count(ids: usize) -> String {
    match ids {
        0..=SHOWN => ids.to_string(),
        _ => format!("more than {SHOWN}"),
    }
}

/// A positive number of seconds or of anything else.
pub(crate) fn positive(args: &Args<'_>, name: &'static str) -> Result<Option<u64>, Stop> {
    match args.number(name)? {
        Some(0) => Err(Stop::Usage(format!("{name} is at least 1"))),
        given => Ok(given),
    }
}

fn report(args: &[OsString], io: &mut Io<'_>) -> Result<bool, Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{STATUS}{STATUS_HELP}")).map(|()| true);
    }
    let args = Args::read(args, &[&READS[..], &["--stale-secs"]].concat(), "")?;
    let stale = positive(&args, "--stale-secs")?.unwrap_or(STALE);
    let poller = Poller::open(&args, io.clock)?;
    let journal = journal(&args)?;
    let rows = poller.poll();
    let held = journal.as_deref().map(record::read).transpose()?;
    let (text, well) = describe(&rows, held.as_ref(), stale, usize::from(poller.live.manifest.t));
    say(io.out, &text)?;
    Ok(well)
}

fn describe(rows: &[Row], held: Option<&Held>, stale: u64, needed: usize) -> (String, bool) {
    let mut text = String::new();
    let mut well = true;
    for (node, row) in rows.iter().enumerate() {
        let (line, good) = guardian(row, held, stale);
        text += &format!("node {node}: {line}\n");
        well &= good;
    }
    let live = rows.iter().filter(|row| row.down(stale).is_none());
    let room = live.clone().filter(|row| {
        row.health.as_ref().is_ok_and(|health| !health.locked_down && health.history.below_warning)
    }).count();
    let (live, locked) = (live.clone().count(), live.filter(|row| locked(row)).count());
    let nodes = rows.len();
    text += &format!("federation: {live} of {nodes} guardians are live, and {needed} have to sign");
    if live < needed {
        text += ". THE QUORUM IS LOST: only Recovery moves the coins until more guardians are back";
    }
    if locked > 0 {
        text += &format!(". {locked} of the live ones are locked down and sign only the Escape");
    }
    let strangers = rows.iter().filter_map(|row| row.pending.as_ref().ok()).flatten();
    let strangers: BTreeSet<_> = strangers.filter(|id| !known(held, id)).collect();
    if !strangers.is_empty() {
        text += &format!(". {} pending requests are not in the record. See `pending`", count(strangers.len()));
    }
    if room < needed && rows.iter().any(|row| {
        row.health.as_ref().is_ok_and(|health| health.history.nearly_full)
    }) {
        text += "\nThe vault needs a successor soon.";
    }
    text += if well { "\nstatus: ok\n" } else { "\nstatus: ATTENTION\n" };
    (text, well)
}

fn locked(row: &Row) -> bool {
    row.health.as_ref().is_ok_and(|health| health.locked_down)
}

fn known(held: Option<&Held>, id: &str) -> bool {
    held.is_some_and(|held| held.ids.contains(id))
}

/// One guardian in this program's own words, and whether it is well.
fn guardian(row: &Row, held: Option<&Held>, stale: u64) -> (String, bool) {
    // Each part with whether it is as it should be.
    let mut parts: Vec<(bool, String)> = Vec::new();
    let mut tell = |good: bool, part: &str| parts.push((good, part.to_owned()));
    match &row.health {
        Err(Unread::Unreachable) => tell(false, "UNREACHABLE"),
        Err(unread) => tell(false, &format!("UNREACHABLE ({unread})")),
        Ok(health) => {
            tell(health.serving, if health.serving { "serving" } else { "NOT SERVING" });
            tell(!health.locked_down, if health.locked_down { "LOCKED DOWN" } else { "not locked down" });
            match row.age() {
                None => tell(false, "NO HEARTBEAT"),
                Some(age) if age > stale => tell(false, &format!("HEARTBEAT OLDER THAN {stale} s")),
                Some(age) if age > SHOWN as u64 => tell(true, &format!("heartbeat older than {SHOWN} s")),
                Some(age) => tell(true, &format!("heartbeat {age} s ago")),
            }
            tell(health.wallet, if health.wallet { "vault wallet serving" } else { "VAULT WALLET NOT SERVING" });
            match health.chain.as_ref().map(|sync| sync.warning()) {
                None => tell(false, "AUTOMATIC ESCAPE: chain readiness not reported"),
                Some(Some(warning)) => tell(false, &warning),
                Some(None) => tell(true, "chain view ready for Automatic Escape"),
            }
            let used = if health.history.below_warning || health.history.nearly_full { " used" } else { "" };
            tell(health.history.below_warning, &format!("history: {}{used}", health.history.level));
            let failing = health.links.iter().filter(|(_, failing)| **failing);
            let failing: Vec<_> = failing.map(|(peer, _)| peer.to_string()).collect();
            if !failing.is_empty() {
                tell(false, &format!("DELIVERY FAILING to node {}", failing.join(", ")));
            }
        }
    }
    let silent = matches!(row.health, Err(Unread::Unreachable));
    match &row.pending {
        Err(Unread::Unreachable) if silent => {}
        Err(Unread::Status(500)) => tell(false, "POISONED: it refuses to show its pending requests"),
        Err(unread) => tell(false, &format!("PENDING NOT READ ({unread})")),
        Ok(ids) => {
            tell(true, &format!("pending {}", count(ids.len())));
            let strangers = ids.iter().filter(|id| !known(held, id)).count();
            if strangers > 0 {
                let record = if held.is_some() { "NOT IN THE RECORD" } else { "UNKNOWN WITHOUT --journal" };
                tell(false, &format!("{} OF THEM {record}", count(strangers)));
            }
        }
    }
    match &row.events {
        Err(Unread::Unreachable) if silent => {}
        Err(unread) => tell(false, &format!("ALERTS NOT READ ({unread})")),
        Ok(queue) => {
            let spends = [Kind::Recovery, Kind::Unrecognized].into_iter();
            let spends = spends.filter(|kind| queue.spends.iter().any(|spend| spend.kind == *kind));
            let mut kinds: Vec<_> = spends.map(Kind::name).collect();
            kinds.extend((!queue.rejects.is_empty()).then_some("CHANNEL_FRESHNESS_REJECT"));
            match kinds.is_empty() {
                true => tell(true, "no alerts"),
                false => tell(false, &format!("ALERTS: {}", kinds.join(", "))),
            }
        }
    }
    let line: Vec<_> = parts.iter().map(|(_, part)| part.as_str()).collect();
    (line.join(", "), parts.iter().all(|(good, _)| *good))
}

fn compare(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{PENDING}{PENDING_HELP}{UNKNOWN}"));
    }
    let args = Args::read(args, &READS, "")?;
    args.need("--journal")?;
    let poller = Poller::open(&args, io.clock)?;
    let journal = journal(&args)?.expect("the argument is there");
    let lists = poller.pending();
    // A request of this coordinator is in the record before it is sent, so also before it is in a list.
    let held = record::read(&journal)?;
    say(io.out, &diff(&lists, &held))
}

fn diff(lists: &[Result<BTreeSet<String>, Unread>], held: &Held) -> String {
    let read = || lists.iter().filter_map(|list| list.as_ref().ok());
    let known: BTreeSet<_> = read().flatten().filter(|id| held.ids.contains(*id)).collect();
    // One guardian with a long list names nothing, and hides nothing that a shorter list has.
    let short = read().filter(|list| list.len() <= SHOWN).flatten();
    let strangers: BTreeSet<_> = short.filter(|id| !held.ids.contains(*id)).collect();
    let strangers = strangers.into_iter().take(SHOWN).zip(1..);
    let mut names: BTreeMap<&String, String> = strangers.map(|(id, n)| (id, format!("unrecognized {n}"))).collect();
    let order: Vec<_> = known.iter().copied().chain(names.keys().copied()).collect();
    names.extend(known.iter().map(|id| (*id, (*id).clone())));

    let mut text = String::new();
    for (node, list) in lists.iter().enumerate() {
        match list {
            Err(unread) => text += &format!("node {node}: PENDING NOT READ ({unread})\n"),
            Ok(ids) => {
                text += &format!("node {node}: pending {}\n", count(ids.len()));
                order.iter().filter(|id| ids.contains(**id)).for_each(|id| text += &format!("  {}\n", names[*id]));
                if ids.iter().any(|id| !names.contains_key(id)) {
                    text += "  and more that are not in the record and are not shown\n";
                }
            }
        }
    }
    let at = |test: &dyn Fn(&Result<BTreeSet<String>, Unread>) -> bool| {
        let nodes = lists.iter().enumerate().filter(|(_, list)| test(list));
        nodes.map(|(node, _)| node.to_string()).collect::<Vec<_>>().join(", ")
    };
    let unread = at(&|list| list.is_err());
    for id in order {
        text += &format!("{}: ", names[id]);
        if lists.iter().all(|list| list.as_ref().is_ok_and(|ids| ids.contains(id))) {
            text += &format!("agreed across all {} guardians", lists.len());
        } else {
            let without = at(&|list| list.as_ref().is_ok_and(|ids| !ids.contains(id)));
            text += if without.is_empty() { "NOT AGREED" } else { "DIVERGENT" };
            text += &format!(": at node {}", at(&|list| list.as_ref().is_ok_and(|ids| ids.contains(id))));
            for (nodes, what) in [(&without, "not at node"), (&unread, "not read at node")] {
                if !nodes.is_empty() {
                    text += &format!(", {what} {nodes}");
                }
            }
        }
        text += if held.ids.contains(id) { "\n" } else { ". UNRECOGNIZED: not in the record\n" };
    }
    if read().flatten().any(|id| !held.ids.contains(id)) {
        text += UNKNOWN;
    } else if read().flatten().next().is_none() {
        text += if unread.is_empty() { "No guardian holds a pending request.\n" } else { "No list that was read has a pending request.\n" };
    }
    text
}

#[cfg(test)]
pub(crate) mod tests;
