//! What every submitting command does with signed transactions (`OPR-43` to `OPR-54`): check and show
//! them, authenticate one request, offer it, and watch for its effect.
//!
//! The PIN and the coordinator credential live here for one short time each. The credential is gone
//! before the first byte of the request, and the request before anything is reported or watched.

use crate::delivery::{offer, watch, Clock, Delivery, Look, NO_DELIVERY, WARNING};
use crate::guardian::{Call, Guardians};
use crate::record;
use crate::recover::{say, Args, At, Core, Stop, PSBT_LIMIT};
use crate::terminal::{self, Pin};
use policy_btc::rev5::{backend_output, Spend};
use policy_btc::secret::read_secret;
use policy_btc::signer::{Group, Policy};
use policy_crypto::rev5::Key;
use policy_fed::rev5::wire::Request;
use policy_fed::rev5::{
    check_template, read_artifact, read_ceremony, read_policy, read_public_bytes, CheckedManifest, GuardianConfig,
    Manifest, OperatorLink,
};
use policy_btc::account::Account;
use policy_ffi::TxOut;
use serde_json::{json, Value};
use std::io::Write;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The most bytes of a reply to `/sign`.
const REPLY: usize = 64 << 10;
/// The most bytes of a key file.
pub(crate) const KEY_FILE: usize = 256;

/// The streams and the clock of one command.
pub struct Io<'a> {
    pub input: BorrowedFd<'a>,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    pub at: &'a dyn Fn(At),
    pub clock: &'a dyn Clock,
}

/// The one vault that a command authorizes against (`OPR-10` to `OPR-15`).
pub(crate) struct Live {
    folder: PathBuf,
    pub(crate) manifest: Manifest,
    pub(crate) checked: CheckedManifest,
}

impl Live {
    pub(crate) fn read(folder: &Path) -> Result<Self, String> {
        let manifest = read_ceremony(folder)?;
        let checked = manifest.validate(true)?;
        Ok(Self {
            folder: folder.to_owned(),
            manifest,
            checked,
        })
    }

    pub(crate) fn policy(&self) -> Policy<'_> {
        self.manifest.policy(&self.checked)
    }

    /// The accounts of the keys for their devices, in the order of the descriptor, if the set has a wallet policy
    /// file. Only a command that writes a PSBT reads it, and a file that fails its check ends that command
    /// (`OPR-94`).
    fn accounts(&self) -> Result<Option<Vec<Account>>, String> {
        read_policy(&self.folder, &self.checked.vault, self.manifest.network == "bitcoin", false)
    }

    pub(crate) fn signer(&self) -> Result<Option<Account>, String> {
        Ok(self.accounts()?.map(|mut accounts| accounts.swap_remove(0)))
    }

    /// Those of the three recovery keys, and none without the file.
    pub(crate) fn recovery_signers(&self) -> Result<Vec<Account>, String> {
        Ok(self.accounts()?.map_or(vec![], |mut accounts| accounts.split_off(1 + self.manifest.nodes.len())))
    }

    /// Whether the largest request with members of these lengths fits a guardian (`OPR-46`).
    pub(crate) fn fits(&self, primary: usize, escape: Option<usize>) -> bool {
        let Manifest {
            policy_version,
            max_msg_bytes,
            ..
        } = self.manifest;
        Request::largest_fits(primary, escape, policy_version, max_msg_bytes)
    }

    fn template(&self, index: usize) -> Result<String, String> {
        read_artifact(&self.folder, &format!("node-{index}.toml"))
    }

    /// The link to the escape wallet that every sealed template provisions, under the wallet's own credential
    /// (`MAN-42`, `OPR-91`).
    pub(crate) fn operator(&self, credential: &Zeroizing<[u8; 32]>) -> Result<OperatorLink, String> {
        let links = (0..self.manifest.nodes.len()).map(|index| {
            let named = |reason: &str| format!("node-{index}.toml: {reason}");
            let text = self.template(index)?;
            check_template(&text, &self.manifest, index as u16).map_err(|reason| named(&reason))?;
            let link = GuardianConfig::parse(&text)?.operator_template(credential.clone());
            link.map_err(named)?.ok_or_else(|| named("it provisions no escape operator"))
        });
        let mut links = links.collect::<Result<Vec<_>, String>>()?;
        let link = links.swap_remove(0);
        let same = |other: &OperatorLink| {
            (other.recipient, &other.endpoint, other.tls_key) == (link.recipient, &link.endpoint, link.tls_key)
        };
        if !links.iter().all(same) {
            return Err("the sealed templates do not agree on the escape operator".into());
        }
        Ok(link)
    }

    /// What `OPR-47` has to say of a short watch grace. A guardian can be configured in another way than
    /// its sealed template, so this refuses nothing.
    pub(crate) fn short_grace(&self, grace: u64) -> Option<String> {
        let slack = (0..self.manifest.nodes.len()).filter_map(|index| {
            let text = self.template(index).ok()?;
            GuardianConfig::parse(&text).ok().map(|config| config.combine_slack())
        });
        let longest = slack.max()?;
        let least = longest.saturating_add(60);
        (grace < least).then(|| {
            format!(
                "WARNING: --watch-grace-secs {grace} is below {least}: the longest combine_slack_secs of the \
                 sealed templates ({longest}) and the 60 s between two looks. The watch can end before a late \
                 broadcast\n"
            )
        })
    }

    /// The credential of this vault's coordinator (`OPR-14`).
    pub(crate) fn credential(&self, path: &Path) -> Result<Key, String> {
        let text = read_secret("the coordinator credential", path, KEY_FILE);
        let text = text.map_err(|error| error.to_string())?;
        let named = |reason: &str| format!("the coordinator credential {}: {reason}", path.display());
        let key = Key::from_hex(&text).map_err(|reason| named(&reason))?;
        if key.public_key() != self.checked.coordinator {
            return Err(named("it is not the coordinator key of this vault"));
        }
        Ok(key)
    }
}

/// The arguments that every submitting command has.
pub(crate) const ROUTE: [&str; 7] = [
    "--sealed",
    "--key",
    "--core",
    "--core-auth",
    "--journal",
    "--watch-grace-secs",
    "--node",
];

/// Where a request goes and how its effect is seen.
pub(crate) struct Route {
    pub(crate) sealed: PathBuf,
    key: PathBuf,
    pub(crate) core: Core,
    pub(crate) journal: PathBuf,
    first: usize,
    grace: u64,
}

impl Route {
    pub(crate) fn parse(args: &Args<'_>) -> Result<Self, Stop> {
        let first = args.number("--node")?.unwrap_or(0);
        args.need("--watch-grace-secs")?;
        Ok(Self {
            sealed: args.need("--sealed")?.into(),
            key: args.need("--key")?.into(),
            core: args.core()?,
            journal: args.need("--journal")?.into(),
            first: usize::try_from(first).unwrap_or(usize::MAX),
            grace: args.number("--watch-grace-secs")?.unwrap_or(0),
        })
    }

    /// Everything that can be refused before a file is read, and then the vault (`OPR-42`). `lasts` is the
    /// life of a new request.
    pub(crate) fn open(&self, lasts: Option<u64>, io: &mut Io<'_>) -> Result<Live, Stop> {
        if self.grace == 0 || lasts == Some(0) {
            return Err("--valid-secs and --watch-grace-secs must be above zero".into());
        }
        let whole = lasts.unwrap_or(0).checked_add(self.grace);
        let ends = whole.and_then(|whole| {
            io.clock.wall().checked_add(whole)?;
            io.clock.now().checked_add(Duration::from_secs(whole))
        });
        if ends.is_none() {
            return Err("--valid-secs and --watch-grace-secs are too long".into());
        }
        self.core.local()?;
        record::check(&self.journal)?;
        let live = Live::read(&self.sealed)?;
        if self.first >= live.manifest.nodes.len() {
            return Err("--node is no index of this vault's guardians".into());
        }
        say(io.err, &live.short_grace(self.grace).unwrap_or_default())?;
        Ok(live)
    }
}

pub(crate) fn read_psbt(name: &str, path: &Path) -> Result<Vec<u8>, String> {
    read_public_bytes(path, PSBT_LIMIT).map_err(|error| format!("{name}: {error}"))
}

/// Transactions that were checked, shown and, for a Spend, confirmed. Every later step uses these alone.
pub(crate) struct Approved {
    primary: Spend,
    /// The members as a guardian takes them.
    pub(crate) wire: Vec<String>,
    display: String,
    txids: Vec<String>,
    /// The output that the watch looks for. It pays the vault.
    seen: Seen,
    /// The output of a Spend's Escape that pays the escape wallet, and its place.
    escape: Option<(u32, TxOut)>,
}

/// An output of one of the transactions.
struct Seen {
    member: usize,
    vout: u32,
    output: TxOut,
    pays: &'static str,
}

impl Approved {
    /// Watch for the Escape and not for the payment: this Spend is a sweep (`OPR-66`).
    pub(crate) fn for_its_escape(mut self) -> Self {
        if let Some((vout, output)) = self.escape.take() {
            self.seen = Seen {
                member: 1,
                vout,
                output,
                pays: "to the sealed escape wallet",
            };
        }
        self
    }
}

/// `OPR-44` to `OPR-46`: show the checked group, ask for the word if it is a Spend, and give the
/// transactions their one wire form.
pub(crate) fn approve(live: &Live, group: Group, io: &mut Io<'_>) -> Result<Approved, Stop> {
    let vault = &live.checked.vault.script;
    let display = group.display(&live.checked.wallet, vault, &live.manifest.network);
    let txids = group.0.iter().map(|member| member.spend.tx.txid_display_hex()).collect();
    let vout = u32::from(group.0.len() == 2);
    let outputs = &group.0[0].spend.tx.outputs;
    // An Escape can also pay the vault, in any order (`CHN-30`).
    let pays = |(_, output): &(u32, &TxOut)| live.checked.escape.contains(&output.script_pubkey);
    let escape = group.0.get(1).and_then(|escape| (0..).zip(&escape.spend.tx.outputs).find(pays));
    let escape = escape.map(|(vout, output)| (vout, output.clone()));
    let output = outputs
        .get(vout as usize)
        .filter(|output| output.script_pubkey == vault.script_pubkey)
        .cloned()
        .ok_or("the output that the watch would look for does not pay the vault")?;
    say(io.out, &display)?;
    if vout == 1 {
        terminal::confirm(io.input, io.err)?;
    }
    // The previous transactions go here, with the artifacts that held them.
    let mut wire = Vec::new();
    let mut primary = None;
    for member in group.0 {
        wire.push(member.wire(vault).to_base64());
        primary = primary.or(Some(member.spend));
    }
    if !live.fits(wire[0].len(), wire.get(1).map(String::len)) {
        return Err("the request would be larger than a guardian takes".into());
    }
    Ok(Approved {
        primary: primary.expect("a group has a member"),
        wire,
        display,
        txids,
        seen: Seen {
            member: 0,
            vout,
            output,
            pays: "back to the vault",
        },
        escape,
    })
}

/// When a request ends.
#[derive(Clone, Copy)]
pub(crate) enum Expiry {
    After(u64),
    At(u64),
}

/// A request that was offered. Nothing of the request itself is left in it.
pub(crate) struct Offered {
    id: String,
    delivery: Delivery,
    /// The end of the watch.
    until: Instant,
}

/// `OPR-43` from the credential to the last attempt. An error means that nothing was sent. `keep` gets
/// the expiry before anything leaves.
pub(crate) fn deliver(
    live: &Live,
    route: &Route,
    approved: &Approved,
    pin: Option<Pin>,
    expiry: Expiry,
    keep: &mut dyn FnMut(u64) -> Result<(), Stop>,
    io: &mut Io<'_>,
) -> Result<Offered, Stop> {
    let credential = live.credential(&route.key)?;
    // One reading of both clocks, with nothing between them (`OPR-47`).
    let (now, started) = (io.clock.wall(), io.clock.now());
    let expiry = match expiry {
        Expiry::After(lasts) => now.checked_add(lasts).ok_or("the expiry is out of range")?,
        Expiry::At(expiry) => expiry,
    };
    let left = expiry.checked_sub(now).filter(|left| *left > 0);
    let left = left.ok_or("the request has expired. Nothing was sent")?;
    let deadline = started.checked_add(Duration::from_secs(left));
    let until = deadline.and_then(|deadline| deadline.checked_add(Duration::from_secs(route.grace)));
    let (deadline, until) = deadline.zip(until).ok_or("the watch would end out of range")?;

    let policy_version = live.manifest.policy_version;
    let primary = approved.wire[0].clone();
    let request = match (approved.wire.get(1), &pin) {
        (Some(escape), Some(pin)) => {
            let pin = Zeroizing::new(pin.text().to_owned());
            Request::spend(primary, escape.clone(), pin, expiry, policy_version)
        }
        _ => Request::refresh(primary, expiry, policy_version),
    };
    drop(pin);
    let request = request.authenticate(&live.checked.wallet, &credential)?;
    let guardians = Guardians::new(&live.manifest, &live.checked, Some(&credential), vec![])?;
    drop(credential);
    let id = hex::encode(approved.primary.commitment(&live.checked.wallet, expiry, policy_version));
    let body = request.body(live.manifest.max_msg_bytes)?;
    drop(request);
    keep(expiry)?;
    let points = approved.primary.tx.inputs.iter().map(|input| {
        hex::encode([&input.prev_txid_le[..], &input.prev_vout.to_le_bytes()].concat())
    });
    let points: Vec<String> = points.collect();
    record::add(
        &route.journal,
        &record::Entry {
            v: 1,
            commitment_id: &id,
            txids: &approved.txids,
            display: &approved.display,
            time: now,
            outpoints_v1: (approved.wire.len() == 2).then_some(&points),
        },
    )?;
    say(io.err, &format!("{WARNING}\n"))?;

    let call = Call {
        line: "POST /sign",
        body: &body,
        cap: REPLY,
    };
    let delivery = offer(
        &guardians.endpoints(),
        route.first,
        &id,
        deadline,
        io.clock,
        &mut |node, endpoint, end| guardians.exchange(node, endpoint, &call, end),
    );
    Ok(Offered {
        id,
        delivery,
        until,
    })
}

/// What came of one request, in the words of `OPR-65`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Observed,
    Refused,
    NoDelivery,
    Inconclusive,
}

/// Writes that go on after a failure. Once a request may have been delivered, a lost report must not
/// end the watch, and it makes the exit status 1 (`OPR-51`).
#[derive(Default)]
pub(crate) struct Reports {
    pub(crate) lost: bool,
}

impl Reports {
    pub(crate) fn tell(&mut self, stream: &mut dyn Write, text: &str) {
        self.lost |= say(stream, text).is_err();
    }
}

/// Report the offer and watch for the transaction (`OPR-51`). `label` names the batch, and `undelivered`
/// is what else to say if nothing was sent.
pub(crate) fn settle(
    route: &Route,
    approved: &Approved,
    offered: Offered,
    label: &str,
    undelivered: &str,
    reports: &mut Reports,
    io: &mut Io<'_>,
) -> Outcome {
    let Offered {
        id,
        delivery,
        until,
    } = offered;
    let report = delivery.report();
    if !delivery.possible {
        reports.tell(io.err, &format!("{NO_DELIVERY}\n"));
        let more = format!(
            "{label}{report}A new command may be started once the guardians can be reached again, or with \
             more time where none was left.{undelivered}\n"
        );
        reports.tell(io.err, &more);
        return Outcome::NoDelivery;
    }
    let taken = match delivery.accepted {
        Some(node) => format!("node {node} accepted the request"),
        None => "no guardian accepted the request, and it may have been delivered".into(),
    };
    let watching = "watching this machine's Bitcoin Core for the transaction, once a minute";
    reports.tell(io.err, &format!("{label}{report}{taken}\ncommitment id {id}\n"));
    reports.tell(io.err, &format!("{WARNING}\n{watching}\n"));
    let client = route.core.client();
    let Seen {
        member,
        vout,
        output,
        pays,
    } = &approved.seen;
    let mut look = || {
        let coin = client.call("gettxout", json!([approved.txids[*member], vout, true]));
        match coin {
            Ok(Value::Null) => Look::Absent,
            Ok(coin) if backend_output(&coin).as_ref() == Ok(output) => Look::There,
            Ok(_) => Look::Absent,
            Err(_) => Look::Failed,
        }
    };
    let mut tell = |seen| {
        let text = match seen {
            Look::Failed => "watch: Bitcoin Core gave no usable answer. Looking again\n",
            _ => "watch: Bitcoin Core does not show the transaction. Looking again\n",
        };
        reports.tell(io.err, text);
    };
    if watch(until, io.clock, &mut look, &mut tell) {
        let text = format!(
            "{label}observed: Bitcoin Core has the transaction, and its output {vout} pays {} sat {pays}. \
             It was broadcast, which is no confirmation\n",
            output.amount
        );
        reports.tell(io.out, &text);
        return Outcome::Observed;
    }
    let (outcome, word) = if delivery.refused() {
        (Outcome::Refused, "refused")
    } else {
        (Outcome::Inconclusive, "inconclusive")
    };
    let text = format!("{label}{word}: the watch ended, and Bitcoin Core never showed the transaction\n{WARNING}\n");
    reports.tell(io.err, &text);
    outcome
}

#[cfg(test)]
pub(crate) mod tests;
