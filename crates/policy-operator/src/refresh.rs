//! `refresh plan` and `refresh submit` (`OPR-65`): the vault pays itself, in batches of its oldest coins.

use crate::recover::{duration, refuse_used_path, say, status, with_reader, Args, At, Core, Stop};
use crate::rev5::publish;
use crate::submit::{
    approve, deliver, read_psbt, settle, Expiry, Io, Live, Outcome, Reports, Route, ROUTE,
};
use policy_btc::compose::{self, Batch};
use policy_btc::inventory::RETAINED;
use policy_btc::signer::{Group, Stage};
use policy_btc::view::Refusal;
use policy_fed::rev5::{object, quote};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const REFRESH: &str = "\
Usage:
  btc-policy-operator-rs refresh plan --sealed <DIR> --core <IP:PORT> --core-auth <PATH> --out <NEW_DIR>
  btc-policy-operator-rs refresh submit --sealed <DIR> --key <PATH> --psbt <PSBT> [--psbt <PSBT> ...]
    --core <IP:PORT> --core-auth <PATH> --journal <PATH>
    --valid-secs <POSITIVE_U64> --watch-grace-secs <POSITIVE_U64> [--node <INDEX>]
";

const REFRESH_HELP: &str = "
A refresh pays coins of the vault back to the vault, so that the time lock of the recovery keys starts again.
It has no PIN and no Escape. It is two commands with your signer between them.

`plan` takes the coins that are older than the sealed refresh_min_interval_secs and a margin, the oldest
first and 24 in a batch, and writes batch-1/refresh.psbt with its request.json and so on into the new
folder --out. It takes no key and asks no guardian. A batch that no guardian could release, because its fee
is too large for its coins, is set aside: it gets no file, and its coins stay as they are. If no coin is old
enough, that is no error, and no folder is made. A plan with a batch warns when the sealed refresh_max_feerate is
below the floor of your Bitcoin Core's mempool: that one may take no batch of the plan until the floor falls.

`submit` takes the signed batches in the order of their numbers. Each is a request of its own, and the next
one is sent only when your own Bitcoin Core has shown the one before. The first that it does not show ends
the run. Then plan again only after you have checked the chain in another way, unless the output says
DEFINITE NO DELIVERY.

--valid-secs and --watch-grace-secs count for each batch. They, --node, --journal and the other arguments are
those of `spend submit`. See spend --help. The offer of a batch goes on for --valid-secs at most, and a slow
endpoint early in the order can use up the time of those after it.

Exit status: 0 if `plan` wrote a batch or found no coin old enough, or if Bitcoin Core showed every batch of
`submit`. 1 if the command refused, set every batch aside, or left a batch unseen. 2 if the arguments are
wrong.
";

/// The arguments after `refresh`. Returns the exit status.
pub fn refresh(args: &[OsString], io: &mut Io<'_>) -> u8 {
    let result = command(args, io);
    status(result, REFRESH, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let usage = |reason: &str| Stop::Usage(reason.into());
    let (name, rest) = args.split_first().ok_or_else(|| usage("refresh needs plan or submit"))?;
    if name == "--help" || rest.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{REFRESH}{REFRESH_HELP}"));
    }
    match name.to_str() {
        Some("plan") => plan(rest, io),
        Some("submit") => submit(rest, io),
        _ => Err(usage("refresh is `refresh plan` or `refresh submit`")),
    }
}

fn plan(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let args = Args::read(args, &["--sealed", "--core", "--core-auth", "--out"], "")?;
    let sealed = Path::new(args.need("--sealed")?);
    let core: Core = args.core()?;
    let out: PathBuf = args.need("--out")?.into();
    core.local()?;
    let live = Live::read(sealed)?;
    refuse_used_path("--out", &out)?;
    let signer = live.signer()?;

    let (policy, network) = (live.policy(), &live.manifest.network);
    let vault = policy.rules.vault;
    let (interval, most) = (live.manifest.refresh_min_interval_secs, policy.refresh_max_feerate);
    let found = with_reader(&core.client(), &vault.script_pubkey, network, io.err, io.at, |reader| {
        let view = reader.settled(vault)?;
        let (coins, evidence) = (&view.inventory, &view.evidence);
        let fees = reader.fees()?;
        let (batches, held) = compose::batches(coins, evidence, fees, vault, interval, most)?;
        let written = || batches.iter().filter(|batch| !batch.aside);
        let bytes: usize = written().flat_map(|batch| &batch.coins).map(|point| evidence.proofs[point].size).sum();
        if bytes > RETAINED {
            return Err(Refusal::Other(format!(
                "the creating transactions of the coins take {bytes} bytes in the PSBTs, and {RETAINED} is the most"
            )));
        }
        let spent: BTreeSet<&String> = written().flat_map(|batch| &batch.coins).collect();
        let parents = reader.parents(evidence.proofs.iter().filter(|(point, _)| spent.contains(point)))?;
        let artifacts: Result<Vec<_>, _> = batches
            .iter()
            .map(|batch| {
                let artifact = || compose::refresh(batch, coins, &parents, &policy, signer.as_ref()).map(|(text, _)| text);
                (!batch.aside).then(artifact).transpose()
            })
            .collect();
        Ok((batches, artifacts?, held, fees, (coins.anchor.height, evidence.time)))
    })?;
    let (batches, artifacts, held, fees, (height, time)) =
        found.map_err(|refusal: Refusal| format!("{refusal}. Nothing was written"))?;

    say(io.err, fees.unestimated())?;
    if batches.is_empty() {
        return say(io.out, &format!("nothing is eligible for a refresh: {held} coin(s) held back\n"));
    }
    let lasts = live.checked.vault.recovery_wait();
    let mut text = format!("tip: height {height}, median time past {time}\n");
    let mut late = String::new();
    let mut files = Vec::new();
    for (number, (batch, artifact)) in (1..).zip(batches.iter().zip(artifacts)) {
        let name = format!("batch-{number}");
        let Some(artifact) = artifact else {
            text += &aside(&name, batch, time, lasts);
            // The second threshold of `OPR-63`.
            if 6 * u128::from(time.saturating_sub(batch.since)) >= 5 * u128::from(lasts) {
                late += &format!(
                    "WARNING: {name} has a coin that is past 5/6 of the vault's timelock, and this plan does not \
                     move it. The vault is not refreshed until the coins of that batch have moved, in a refresh \
                     at a lower fee rate or in a payment\n"
                );
            }
            continue;
        };
        let group = Group::refresh(artifact.as_bytes(), &policy, Stage::Unsigned)?;
        let display = group.display(&live.checked.wallet, vault, network);
        text += &format!("{name}/refresh.psbt\n{display}");
        let members = [("wallet_id", &live.manifest.wallet_id[..]), ("refresh", &artifact)];
        let request = object(&members.map(|(name, text)| (name, quote(text))), "  ");
        let request = object(&[("refresh", request)], "") + "\n";
        files.push((name, vec![("refresh.psbt".into(), artifact + "\n"), ("request.json".into(), request)]));
    }
    text += &format!("{held} coin(s) held back\n");
    say(io.out, &text)?;
    say(io.err, &late)?;
    if files.is_empty() {
        return Err("every batch was set aside. Nothing was written".into());
    }
    if u128::from(most) * 1_000 < fees.floor.into() {
        let warning = format!(
            "WARNING: refresh_max_feerate {most} sat/vB is below this Bitcoin Core's floor of {} sat/vB: this backend may \
             take no batch of the plan until the floor falls\n",
            fees.floor.div_ceil(1_000)
        );
        say(io.err, &warning)?;
    }
    (io.at)(At::Writing);
    let written = publish(&out, Vec::new()).and_then(|folder| {
        for (name, files) in files {
            publish(&out.join(name), files)?;
        }
        folder.sync_all().map_err(|error| error.to_string())
    });
    written.map_err(|error| format!("--out cannot be written: {error}"))?;
    say(
        io.out,
        "wrote refresh.psbt and request.json for each batch that is not set aside. Your signer signs each \
         PSBT, then run refresh submit with them in this order.\n\
         Compare what the signer shows with the display above.\n",
    )
}

/// What is said of a batch that gets no file. It names no coin.
fn aside(name: &str, batch: &Batch, time: u64, lasts: u64) -> String {
    let due = batch.since.saturating_add(lasts);
    let when = match due.saturating_sub(time) {
        0 => "reached".into(),
        wait => format!("in {}", duration(wait)),
    };
    let (count, sum, fee) = (batch.coins.len(), batch.sum, batch.fee);
    format!(
        "{name} is set aside, because no guardian could release it at a fee of {fee} sat: {count} coin(s), \
         {sum} sat, earliest maturity: median time past {due}, {when}\n"
    )
}

fn submit(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = [&ROUTE[..], &["--psbt", "--valid-secs"]].concat();
    let args = Args::read(args, &known, "--psbt")?;
    let route = Route::parse(&args)?;
    args.need("--psbt")?;
    let batches: Vec<&Path> = args.all("--psbt").map(Path::new).collect();
    args.need("--valid-secs")?;
    let lasts = args.number("--valid-secs")?.unwrap_or(0);
    let live = route.open(Some(lasts), io)?;

    let mut reports = Reports::default();
    let mut going = true;
    for (number, path) in (1..).zip(&batches) {
        let label = format!("batch {number} of {}: ", batches.len());
        if !going {
            reports.tell(io.err, &format!("{label}unsent\n"));
            continue;
        }
        let outcome = send(&live, &route, path, lasts, &label, &mut reports, io);
        going = outcome.unwrap_or_else(|stop| {
            let reason = match stop {
                Stop::Usage(reason) | Stop::Refused(reason) => reason,
                Stop::Told => String::new(),
            };
            reports.tell(io.err, &format!("{label}locally refused: {reason}\n"));
            false
        });
    }
    if going && !reports.lost {
        return Ok(());
    }
    Err(Stop::Told)
}

/// One batch from its file to the end of its watch, and whether it was observed. An error means that
/// nothing of it was sent.
fn send(
    live: &Live,
    route: &Route,
    path: &Path,
    lasts: u64,
    label: &str,
    reports: &mut Reports,
    io: &mut Io<'_>,
) -> Result<bool, Stop> {
    let group = Group::refresh(&read_psbt("--psbt", path)?, &live.policy(), Stage::Signed)?;
    let approved = approve(live, group, io)?;
    let offered = deliver(live, route, &approved, None, Expiry::After(lasts), &mut |_| Ok(()), io)?;
    let outcome = settle(route, &approved, offered, label, "", reports, io);
    Ok(outcome == Outcome::Observed)
}

#[cfg(test)]
mod tests;
