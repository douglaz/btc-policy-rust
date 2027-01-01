//! `spend plan` and `spend submit` (`OPR-42`, `OPR-43`), and `freeze` (`OPR-90`).

use crate::notice::{help, notice};
use crate::record::same_file;
use crate::recover::{refuse_used_path, say, status, with_reader, Args, At, Core, Stop, COERCED};
use crate::rev5::publish;
use crate::submit::{
    approve, deliver, read_psbt, settle, Approved, Expiry, Io, Live, Outcome, Reports, Route,
    ROUTE,
};
use crate::terminal;
use policy_btc::address::script_of;
use policy_btc::compose::{self, Pair, Payment};
use policy_btc::inventory::Fees;
use policy_btc::rev5::first_script;
use policy_btc::signer::{Group, Stage};
use policy_btc::view::{Refusal, View};
use policy_fed::rev5::{artifact_json, object, quote, read_public_file};
use serde::Deserialize;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The most bytes of a saved pair. A guardian takes no request of this size.
const SAVED: usize = 4 << 20;

const SPEND: &str = "\
Usage:
  btc-policy-operator-rs spend plan --sealed <DIR> --core <IP:PORT> --core-auth <PATH>
    --destination <ADDRESS> --amount <U64> --out <NEW_DIR>
  btc-policy-operator-rs spend submit --sealed <DIR> --key <PATH> --hot <PSBT> --escape <PSBT>
    --core <IP:PORT> --core-auth <PATH> --journal <PATH>
    --valid-secs <POSITIVE_U64> --watch-grace-secs <POSITIVE_U64> [--node <INDEX>]
    [--save <NEW_PATH>]
";

const SPEND_HELP: &str = "
A Spend pays one sealed hot address, and the vault gets the change. It is two commands with your signer
between them. Each payment comes with an Escape, a second transaction that moves the same coins to the
sealed escape wallet if the vault is attacked. Your signer signs both.

`plan` chooses the coins and writes hot.psbt, escape.psbt and request.json into the new folder --out.
It takes no key and no PIN, and it asks no guardian. Read what it prints before anybody signs, and
compare it with what the signer shows. --amount is in satoshis.

`submit` takes the two signed files, checks them again, shows them, and asks you to type SPEND and
then the PIN. It sends one request to the guardians in turn until one accepts it, and then looks in
your own Bitcoin Core once a minute for the payment. It never opens the user key.

--valid-secs is how long the request lives. The guardians hold a payment for the sealed waiting time
first, so it must be longer than that. --watch-grace-secs is how long the watch goes on after that. It
must be at least the longest combine_slack_secs of your guardians and 60 seconds more. Keep the command
running until the watch ends. You can end it at any time, but that takes nothing back.

The offer goes on for --valid-secs at most, and for 60 seconds at one endpoint. With a short
--valid-secs, a slow endpoint early in the order can use up the time of those after it. --node starts
the offer at another guardian, by its index in the manifest.

--save keeps the signed pair in a new file for `freeze`. The file has no PIN.

--journal is your own record of what you authorized. Each command adds its request to it before it
sends anything. It helps you find a request that somebody else made with a stolen user key and PIN.
Only you may be able to read it, and it is no file that another argument names.
Nothing protects it from somebody who controls this machine.

--core must be an address of this machine. --core-auth is a file with one user:password line, such as
Bitcoin Core's .cookie, and --key is the coordinator's key file. Only you may be able to read them.

Exit status: 0 if your Bitcoin Core showed the payment, or `plan` wrote its files. 1 if the command
refused, sent nothing or saw nothing. 2 if the arguments are wrong. After a possible delivery, 1 does
not mean that the payment failed: never authorize it again before you have checked the chain in
another way.

If the terminal shows nothing that you type after the program was killed at the PIN, type reset.

What the display of a payment cannot show:
";

const FREEZE: &str = "\
Usage:
  btc-policy-operator-rs freeze --sealed <DIR> --key <PATH> --request <PATH> --core <IP:PORT>
    --core-auth <PATH> --journal <PATH> --watch-grace-secs <POSITIVE_U64> [--node <INDEX>]
";

const FREEZE_HELP: &str = "
Sends a pair that `spend submit --save` kept once more, with its own expiry, under the PIN that you type
now. It shows the pair again and asks you to type SPEND first. The PIN decides what the guardians do.
This program behaves in the same way for each PIN and cannot tell which one you typed.

Do it before the saved expiry. A file whose expiry is over or missing is refused. The payment can have gone
out by then, so make no new request before you have checked the chain in another way. A freeze then needs a
fresh pair: make it with `spend plan`, sign it with the current user key, and give it to `spend submit` under
the PIN that you would type here.

An acceptance ends the offer, and a guardian that took the pair before can take it again. If some of the
guardians are locked down afterwards and others are not, start the next freeze at one that is not, with
--node and its index in the manifest.

The other arguments, the watch and the exit status are those of `spend submit`. The watch looks for the
payment of the pair and not for its Escape, so a freeze that works usually ends inconclusive, with exit
status 1. Ask each guardian's /healthz for the Lockdown. The offer goes on until the saved expiry at
most, and a slow endpoint early in the order can use up the time of those after it.
";

/// `freeze` after the saved expiry (`OPR-51`, and the second form of `OPS-74`).
const EXPIRED: &str = "the saved pair has expired, and nothing was sent now. Its payment can have gone out \
    already: make no new request before you have checked the chain in another way. A freeze then needs a \
    fresh pair, from spend plan, signed with the current user key, and spend submit under the PIN of the freeze";

/// The arguments after `spend`. Returns the exit status.
pub fn spend(args: &[OsString], io: &mut Io<'_>) -> u8 {
    let result = command(args, io);
    status(result, SPEND, io.err)
}

/// The arguments after `freeze`. Returns the exit status.
pub fn freeze(args: &[OsString], io: &mut Io<'_>) -> u8 {
    let result = resend(args, io);
    status(result, FREEZE, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let usage = |reason: &str| Stop::Usage(reason.into());
    let (name, rest) = args.split_first().ok_or_else(|| usage("spend needs plan or submit"))?;
    if name == "--help" || rest.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{SPEND}{SPEND_HELP}{}", help()));
    }
    match name.to_str() {
        Some("plan") => plan(rest, io),
        Some("submit") => submit(rest, io),
        _ => Err(usage("spend is `spend plan` or `spend submit`")),
    }
}

/// The request as the offline verifier reads it and as `freeze` gets it back.
fn pair(live: &Live, hot: &str, escape: &str) -> String {
    let members = [("wallet_id", &live.manifest.wallet_id[..]), ("spend", hot), ("escape", escape)];
    object(&members.map(|(name, text)| (name, quote(text))), "  ")
}

fn plan(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = ["--sealed", "--core", "--core-auth", "--destination", "--amount", "--out"];
    let args = Args::read(args, &known, "")?;
    let sealed: PathBuf = args.need("--sealed")?.into();
    let core: Core = args.core()?;
    let to = args.need("--destination")?;
    let to = to.to_str().ok_or_else(|| Stop::Usage("--destination is an address".into()))?;
    args.need("--amount")?;
    let amount = args.number("--amount")?.unwrap_or(0);
    let out: PathBuf = args.need("--out")?.into();
    if amount == 0 {
        return Err("--amount must be above zero".into());
    }
    core.local()?;
    let live = Live::read(&sealed)?;
    let network = &live.manifest.network;
    let destination = script_of(to, network)?;
    if !live.checked.hot.contains(&destination) {
        return Err("--destination is not one of this vault's sealed hot addresses".into());
    }
    if amount > live.manifest.hot_max_per_tx {
        let most = live.manifest.hot_max_per_tx;
        return Err(format!("--amount is above hot_max_per_tx, which is {most} sat").into());
    }
    refuse_used_path("--out", &out)?;
    let none = |refusal: Refusal| format!("{refusal}. Nothing was written");
    let (_, fees, composed) = compose_pair(&live, &core, &destination, amount, io)?.map_err(none)?;
    let composed = composed.map_err(none)?;
    say(io.err, fees.unestimated())?;
    say(io.out, &review(&live, &composed))?;
    (io.at)(At::Writing);
    publish(&out, files(&live, composed)).map_err(|error| format!("--out cannot be written: {error}"))?;
    say(
        io.out,
        "wrote hot.psbt, escape.psbt and request.json. Your signer signs the two PSBTs, then run spend submit.\n\
         Compare what the signer shows with the display above.\n",
    )
}

/// What was read, and the pair or why there is none.
type Composed = (View, Fees, Result<Pair, Refusal>);

/// Read the vault's coins and compose a payment with its Escape. The inner error means that they could not be read.
pub(crate) fn compose_pair(
    live: &Live,
    core: &Core,
    destination: &[u8],
    amount: u64,
    io: &mut Io<'_>,
) -> Result<Result<Composed, Refusal>, Stop> {
    let network = &live.manifest.network;
    let (signer, policy) = (live.signer()?, live.policy());
    let payment = Payment {
        network,
        policy: &policy,
        destination,
        amount,
        escape: &first_script(&live.manifest.escape_descriptor, network == "bitcoin")?,
        escape_feerate_floor: live.manifest.escape_feerate_floor,
        escape_coverage_pct: live.manifest.escape_coverage_pct,
        fits: &|hot, escape| live.fits(hot, Some(escape)),
        signer: signer.as_ref(),
    };
    let vault = &live.checked.vault.script;
    with_reader(&core.client(), &vault.script_pubkey, network, io.err, io.at, |reader| {
        let view = reader.view(vault)?;
        let fees = reader.fees()?;
        let composed = compose::spend(&view, fees, &payment);
        Ok((view, fees, composed))
    })
}

/// The display of a pair that nobody has signed yet, with its notice.
pub(crate) fn review(live: &Live, composed: &Pair) -> String {
    let display = composed.group.display(&live.checked.wallet, &live.checked.vault.script, &live.manifest.network);
    display + &notice(&composed.facts)
}

/// The files of a pair.
pub(crate) fn files(live: &Live, composed: Pair) -> Vec<(String, String)> {
    let request = pair(live, &composed.hot, &composed.escape);
    let request = object(&[("spend", request)], "") + "\n";
    vec![
        ("hot.psbt".to_owned(), composed.hot + "\n"),
        ("escape.psbt".to_owned(), composed.escape + "\n"),
        ("request.json".to_owned(), request),
    ]
}

/// The file of `--save`. It goes away again when nothing was offered.
struct Saved {
    path: PathBuf,
    file: File,
}

impl Saved {
    fn new(path: &Path, live: &Live, approved: &Approved) -> Result<Self, Stop> {
        let refused = |error| Stop::Refused(format!("--save cannot be written: {error}. Nothing was sent"));
        let made = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
        let mut saved = Self {
            path: path.to_owned(),
            file: made.map_err(refused)?,
        };
        let text = pair(live, &approved.wire[0], &approved.wire[1]);
        match saved.add(&format!("{{\n  \"spend\": {text},\n")) {
            Ok(()) => Ok(saved),
            Err(error) => Err(saved.withdraw(refused(error))),
        }
    }

    fn add(&mut self, text: &str) -> std::io::Result<()> {
        self.file.write_all(text.as_bytes())?;
        self.file.sync_all()
    }

    /// Nothing was sent, so the same command must be able to run again.
    fn withdraw(self, stop: Stop) -> Stop {
        match (std::fs::remove_file(&self.path), stop) {
            (Err(error), Stop::Refused(reason)) => {
                Stop::Refused(format!("{reason}. The unfinished file of --save is left: {error}"))
            }
            (_, stop) => stop,
        }
    }
}

fn submit(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let known = [&ROUTE[..], &["--hot", "--escape", "--valid-secs", "--save"]].concat();
    let args = Args::read(args, &known, "")?;
    let route = Route::parse(&args)?;
    let (hot, escape) = (Path::new(args.need("--hot")?), Path::new(args.need("--escape")?));
    args.need("--valid-secs")?;
    let lasts = args.number("--valid-secs")?.unwrap_or(0);
    let save = args.path("--save");
    if let Some(path) = &save {
        refuse_used_path("--save", path)?;
        if same_file(path, &route.journal) {
            return Err("--save and --journal name the same file. Nothing was sent".into());
        }
    }
    let live = route.open(Some(lasts), io)?;
    let (hot, escape) = (read_psbt("--hot", hot)?, read_psbt("--escape", escape)?);
    let group = Group::spend(&hot, &escape, &live.policy(), Stage::Signed)?;
    drop((hot, escape));
    let approved = approve(&live, group, io)?;
    let mut saved = save.map(|path| Saved::new(&path, &live, &approved)).transpose()?;
    let sent = send(&live, &route, &approved, Expiry::After(lasts), &mut saved, "", io);
    match (sent, saved) {
        (Err(stop), Some(saved)) => Err(saved.withdraw(stop)),
        (Err(stop), None) => Err(stop),
        (Ok(sent), _) => sent,
    }
}

/// From the PIN to the end of the watch. The outer error means that nothing was offered.
fn send(
    live: &Live,
    route: &Route,
    approved: &Approved,
    expiry: Expiry,
    saved: &mut Option<Saved>,
    undelivered: &str,
    io: &mut Io<'_>,
) -> Result<Result<(), Stop>, Stop> {
    let pin = terminal::pin(io.input, io.err)?;
    let mut keep = |expiry: u64| match saved {
        None => Ok(()),
        Some(saved) => saved
            .add(&format!("  \"expiry\": {expiry}\n}}\n"))
            .map_err(|error| Stop::Refused(format!("--save cannot be written: {error}. Nothing was sent"))),
    };
    let offered = deliver(live, route, approved, Some(pin), expiry, &mut keep, io)?;
    let mut reports = Reports::default();
    let outcome = settle(route, approved, offered, "", undelivered, &mut reports, io);
    let observed = outcome == Outcome::Observed && !reports.lost;
    Ok(if observed { Ok(()) } else { Err(Stop::Told) })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedPair {
    spend: Members,
    expiry: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Members {
    wallet_id: String,
    spend: String,
    escape: String,
}

fn resend(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{FREEZE}{FREEZE_HELP}{COERCED}"));
    }
    let args = Args::read(args, &[&ROUTE[..], &["--request"]].concat(), "")?;
    let route = Route::parse(&args)?;
    let request = Path::new(args.need("--request")?);
    if same_file(request, &route.journal) {
        return Err("--request and --journal name the same file. Nothing was sent".into());
    }
    let live = route.open(None, io)?;
    let text = read_public_file(request, SAVED).map_err(|error| format!("--request: {error}"))?;
    let saved: SavedPair = artifact_json(&text)
        .map_err(|_| "--request is not a finished file of spend submit --save. Nothing was sent")?;
    if saved.spend.wallet_id != live.manifest.wallet_id {
        return Err("--request is a pair of another vault. Nothing was sent".into());
    }
    if saved.expiry <= io.clock.wall() {
        return Err(EXPIRED.into());
    }
    let pair = (saved.spend.spend.as_bytes(), saved.spend.escape.as_bytes());
    let group = Group::spend(pair.0, pair.1, &live.policy(), Stage::Signed)?;
    let approved = approve(&live, group, io)?;
    let undelivered = " Nothing was frozen: the saved payment can still go out. Send the freeze again.";
    send(&live, &route, &approved, Expiry::At(saved.expiry), &mut None, undelivered, io)?
}
