//! `escape-wallet init` and `escape-wallet serve` (`OPR-86`, `OPR-91`): the other end of a guardian's
//! escape-operator session. It takes the Escape that is below the relay fee, and a child that pays for both.
//!
//! These commands run beside the escape wallet and never on the coordinator's machine. The keys of the child
//! stay in the wallet of Bitcoin Core.

use crate::recover::{refuse_used_path, say, status, Args, At, Stop, COERCED};
use crate::rev5::{create_secret, publish};
use crate::status::positive;
use crate::submit::{Io, Live, KEY_FILE};
use policy_btc::inventory::Signed;
use policy_btc::rev5::{always_locked, incremental_rate, sats, standalone_rate};
use policy_btc::secret::read_secret;
use policy_btc::tx::{BitcoinTx, TxInput};
use policy_btc::{content_length, BitcoinRpcClient, BtcError};
use policy_crypto::rev5::random;
use policy_fed::rev5::operator::{Parent, Session};
use policy_fed::rev5::socket::{DeadlineSocket, NET_TIMEOUT};
use policy_fed::rev5::tls::{self, Caller};
use policy_fed::rev5::{OperatorLink, MAX_BODY};
use policy_ffi::TxOut;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use socket2::SockRef;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The most bytes of a request's headers, and of a session request.
const HEAD: usize = 8 << 10;
/// How long a guardian has for its export after the session. It asks its own backend once more before it.
const EXPORT: Duration = Duration::from_secs(10);
/// The most connections at once. A guardian needs one, and asks again when it finds no place.
const CONNECTIONS: usize = 512;
/// The heaviest package that Bitcoin Core takes, in weight units (`OPR-86` step 3).
const PACKAGE_WEIGHT: u64 = 404_000;
/// How often a child is signed again because it came out larger than it pays for.
const ROUNDS: usize = 16;

const USAGE: &str = "\
Usage:
  btc-policy-operator-rs escape-wallet init --out <NEW_DIR>
  btc-policy-operator-rs escape-wallet serve --sealed <DIR> --credential <PATH> --core <IP:PORT>
    --core-auth <PATH> --wallet <NAME> --package-feerate <SAT_PER_VB> --max-child-fee <SAT>
    [--tls-seed <PATH>] [--listen <SOCKET>] [--connections <POSITIVE_U64>]
";

const HELP: &str = "
The escape wallet's part in an Escape that pays less than the relay fee. A guardian cannot send such an Escape. It
gives it to this program, which adds a second transaction, the child, that pays for both. Run it on the escape
wallet's own machine, never on the coordinator's.

`init` makes the two secrets in a new folder: `credential.hex` goes into the [escape_operator] table of every
guardian, and `tls-seed.hex` never leaves this machine. It prints the tls_pubkey_hex for the ceremony, which a
vault with an escape endpoint on a network needs.

`serve` waits for the guardians at the endpoint that the sealed set names, until you stop it.

--core             the escape wallet's own Bitcoin Core
--wallet           its wallet there that holds the private keys of the escape descriptor, unlocked
--package-feerate  what the Escape and its child pay together at least, in sat/vB. When that Bitcoin Core asks
                   for more at the time of an export, the child pays more
--max-child-fee    the most that a child may pay, in satoshis. An Escape that needs more is refused, so leave
                   room for a day with high fees
--tls-seed         the file `tls-seed.hex`, for an endpoint on a network
--listen           where to listen, if it is not the sealed endpoint itself
--connections      end after so many connections

It writes one line of JSON for each event: `serving` once, `session` for a guardian that asked and exported
nothing, `package` for an Escape and a child that Bitcoin Core took, `unavailable` for an export that could not be
packaged, and `refused` for any other caller. `package` does not say that anything confirmed.

An escape wallet whose every key waits for a time lock cannot be served, because no child can wait.

Exit status: 0 when init wrote both files, or serve ended after --connections, 1 if something failed, 2 if the
arguments are wrong.
";

/// The arguments after `escape-wallet`. Returns the exit status.
pub fn escape_wallet(args: &[OsString], io: &mut Io<'_>) -> u8 {
    status(command(args, io), USAGE, io.err)
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{USAGE}{HELP}{COERCED}"));
    }
    let words = args.split_first().map(|(name, rest)| (name.to_str(), rest));
    match words {
        Some((Some("init"), rest)) => init(rest, io),
        Some((Some("serve"), rest)) => serve(rest, io),
        _ => Err(Stop::Usage(
            "escape-wallet is `escape-wallet init` or `escape-wallet serve`".into(),
        )),
    }
}

fn init(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let args = Args::read(args, &["--out"], "")?;
    let out = Path::new(args.need("--out")?);
    refuse_used_path("--out", out)?;
    let [credential, seed] = [random()?, random()?].map(Zeroizing::new);
    let public = tls::public_key(&seed)?;
    (io.at)(At::Writing);
    let folder = publish(out, vec![]).map_err(|reason| format!("--out cannot be made: {reason}"))?;
    let write = |name: &str, secret| create_secret(&out.join(name), secret).map_err(|reason| format!("{name}: {reason}"));
    write("credential.hex", &credential)
        .and_then(|()| write("tls-seed.hex", &seed))
        .and_then(|()| folder.sync_all().map_err(|error| error.to_string()))
        .map_err(|reason| format!("{reason}. The folder of --out is unfinished: remove it"))?;
    say(
        io.out,
        &format!(
            "tls_pubkey_hex {}\ncredential.hex goes to each guardian over a private channel. tls-seed.hex stays on this \
             machine\n",
            hex::encode(public)
        ),
    )
}

/// 32 bytes in hexadecimal from a file that only this user can read.
fn secret(what: &str, path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let text = read_secret(what, path, KEY_FILE).map_err(|error| error.to_string())?;
    let mut bytes = Zeroizing::new([0; 32]);
    hex::decode_to_slice(text.trim_ascii(), bytes.as_mut_slice())
        .map_err(|_| format!("{what} {} is not 32 bytes in hexadecimal", path.display()))?;
    Ok(bytes)
}

fn serve(args: &[OsString], io: &mut Io<'_>) -> Result<(), Stop> {
    let own = [
        "--sealed", "--credential", "--core", "--core-auth", "--wallet", "--package-feerate", "--max-child-fee",
        "--tls-seed", "--listen", "--connections",
    ];
    let args = Args::read(args, &own, "")?;
    let usage = |reason: &str| Stop::Usage(reason.into());
    let (sealed, credential) = (Path::new(args.need("--sealed")?), Path::new(args.need("--credential")?));
    let name = args.need("--wallet")?.to_str().ok_or_else(|| usage("--wallet is not text"))?;
    let core = args.core()?.client().at_wallet(name);
    let limit = |name| {
        args.need(name)?;
        positive(&args, name).map(Option::unwrap_or_default)
    };
    let (rate, most) = (limit("--package-feerate")?, limit("--max-child-fee")?);
    let connections = positive(&args, "--connections")?;
    let listen = args.all("--listen").next().map(|text| {
        let address = text.to_str().and_then(|text| text.parse::<SocketAddr>().ok());
        address.ok_or_else(|| usage("--listen is IP:PORT, or [IP]:PORT for IPv6"))
    });
    let listen = listen.transpose()?;

    let live = Live::read(sealed)?;
    if always_locked(&live.manifest.escape_descriptor, live.manifest.network == "bitcoin")? {
        return Err("every way to spend from the sealed escape wallet needs a time lock, and a child cannot wait for one"
            .into());
    }
    let link = live.operator(&secret("the session credential", credential)?)?;
    let tls = match link.tls_key {
        None => None,
        Some(pinned) => {
            let path = args.path("--tls-seed").ok_or("the sealed endpoint is on a network and needs --tls-seed")?;
            let seed = secret("the TLS seed", &path)?;
            if tls::public_key(&seed)? != pinned {
                return Err("the TLS seed does not give the key that the sealed configuration pins".into());
            }
            Some(tls::escape_wallet(&seed)?)
        }
    };
    if tls.is_none() && listen.is_some_and(|address| !address.ip().is_loopback()) {
        return Err("the sealed endpoint has no TLS, so --listen must be an address of this machine alone".into());
    }
    core.call("getwalletinfo", json!([])).map_err(|error| format!("the escape wallet: {error}"))?;
    let address = listen.map_or_else(|| link.endpoint.clone(), |address| address.to_string());
    let listener = TcpListener::bind(address).map_err(|error| format!("the endpoint cannot be opened: {error}"))?;
    let bound = listener.local_addr().map_err(|error| error.to_string())?;
    let serving = json!({"event": "serving", "endpoint": bound.to_string(), "tls": tls.is_some(),
        "recipient": link.recipient, "at": io.clock.wall()});
    say(io.out, &format!("{serving}\n"))?;

    let own = listener.try_clone().map_err(|error| error.to_string())?;
    let wallet = Arc::new(Wallet {
        live,
        link,
        tls,
        core,
        rate,
        most,
        packages: Mutex::default(),
        over: AtomicBool::new(false),
    });
    let (tell, events) = mpsc::channel();
    let taking = Arc::clone(&wallet);
    std::thread::Builder::new()
        .spawn(move || accept(&taking, &listener, &tell))
        .map_err(|error| error.to_string())?;
    let ended = record(&events, connections, io);
    wallet.over.store(true, Ordering::SeqCst);
    let _ = SockRef::from(&own).shutdown(Shutdown::Both);
    ended
}

/// What the thread of one connection tells the one that writes.
enum Event {
    /// A guardian proved its export, and is owed an answer.
    Owed,
    Ended(Ended),
}

#[derive(Default)]
struct Ended {
    row: Value,
    /// The caller got as far as a request.
    served: bool,
    owed: bool,
}

/// Write one line for each event, until the last connection that was asked for has ended and no guardian is owed
/// an answer. A line that cannot be written ends the command at once (`OPR-4`).
fn record(events: &mpsc::Receiver<Event>, connections: Option<u64>, io: &mut Io<'_>) -> Result<(), Stop> {
    let (mut served, mut owed) = (0, 0);
    while owed > 0 || connections.is_none_or(|most| served < most) {
        match events.recv().map_err(|_| "the listener ended")? {
            Event::Owed => owed += 1,
            Event::Ended(mut ended) => {
                owed -= u64::from(ended.owed);
                served += u64::from(ended.served);
                ended.row["at"] = json!(io.clock.wall());
                say(io.out, &format!("{}\n", ended.row))?;
            }
        }
    }
    Ok(())
}

/// Each connection has its own thread, so a caller which stalls costs its own place alone, until its deadline.
/// On a network anybody can take a place, because it is given before the handshake. Strangers who hold all of
/// them keep the guardians out for as long as they go on. A guardian that finds no place asks again.
fn accept(wallet: &Arc<Wallet>, listener: &TcpListener, tell: &mpsc::Sender<Event>) {
    let places = Arc::new(());
    loop {
        let arrival = listener.accept();
        if wallet.over.load(Ordering::SeqCst) {
            return;
        }
        let Ok((stream, _)) = arrival else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let deadline = Instant::now() + NET_TIMEOUT;
        if Arc::strong_count(&places) > CONNECTIONS {
            continue;
        }
        let (wallet, tell, place) = (Arc::clone(wallet), tell.clone(), Arc::clone(&places));
        // A guardian that gets no thread asks again.
        let _ = std::thread::Builder::new().spawn(move || {
            let _place = place;
            let ended = Ended {
                row: refused("the connection failed"),
                ..Ended::default()
            };
            let mut open = Open { tell, ended };
            if let Err(reason) = wallet.exchange(stream, deadline, &mut open) {
                open.ended.row = refused(&reason);
            }
        });
    }
}

fn refused(reason: &str) -> Value {
    json!({"event": "refused", "reason": reason})
}

/// One open connection. It is recorded when it goes, whatever ended it.
struct Open {
    tell: mpsc::Sender<Event>,
    ended: Ended,
}

impl Drop for Open {
    fn drop(&mut self) {
        let _ = self.tell.send(Event::Ended(std::mem::take(&mut self.ended)));
    }
}

/// A connection to one caller, plain or under TLS.
enum Link {
    Plain(DeadlineSocket),
    Sealed(Box<StreamOwned<ServerConnection, DeadlineSocket>>),
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

impl Link {
    fn stream(&mut self) -> &mut dyn Stream {
        match self {
            Self::Plain(stream) => stream,
            Self::Sealed(stream) => stream.as_mut(),
        }
    }

    fn within(&mut self, time: Duration) {
        let socket = match self {
            Self::Plain(socket) => socket,
            Self::Sealed(stream) => &mut stream.sock,
        };
        socket.set_deadline(Instant::now() + time);
    }

    /// The path and the body of one `POST` (`WIR-41`). Nothing if it is malformed, larger than `most`, late, or
    /// did not come.
    fn receive(&mut self, most: usize) -> Option<(String, Zeroizing<Vec<u8>>)> {
        let stream = self.stream();
        let mut read = Zeroizing::new(vec![0; HEAD]);
        let mut end = 0;
        let head = loop {
            if let Some(head) = read[..end].windows(4).position(|part| part == b"\r\n\r\n") {
                break head;
            }
            match stream.read(&mut read[end..]) {
                Ok(count @ 1..) => end += count,
                _ => return None,
            }
        };
        let size = content_length(&read[..head]).ok()??;
        let line = std::str::from_utf8(&read[..head]).ok()?.split("\r\n").next()?;
        let path = line.strip_prefix("POST ")?.strip_suffix(" HTTP/1.1")?.to_owned();
        let early = &read[head + 4..end];
        // The caller waits for an answer before it sends more.
        if size > most || early.len() > size {
            return None;
        }
        let mut body = Zeroizing::new(vec![0; size]);
        body[..early.len()].copy_from_slice(early);
        stream.read_exact(&mut body[early.len()..]).ok()?;
        Some((path, body))
    }

    fn answer(&mut self, status: u16, body: &str) -> bool {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            _ => "Service Unavailable",
        };
        let size = body.len();
        let reply = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {size}\r\n\r\n{body}"
        );
        let stream = self.stream();
        stream.write_all(reply.as_bytes()).and_then(|()| stream.flush()).is_ok()
    }
}

/// A child that Bitcoin Core took with its parent.
#[derive(Clone)]
struct Package {
    child: Child,
    /// What the parent pays by itself, as Bitcoin Core said it.
    paid: Option<u64>,
}

#[derive(Clone)]
struct Child {
    tx: Signed,
    hex: String,
    fee: u64,
}

struct Wallet {
    live: Live,
    link: OperatorLink,
    tls: Option<Arc<ServerConfig>>,
    core: BitcoinRpcClient,
    /// The least that a parent and its child pay together, in sat/vB.
    rate: u64,
    /// The most that a child pays, in satoshis.
    most: u64,
    /// The last package of each parent. It is held for a whole export, so that two guardians which export one
    /// parent get one child.
    packages: Mutex<BTreeMap<String, Package>>,
    /// The command has ended.
    over: AtomicBool,
}

impl Wallet {
    /// On a network only a guardian of this vault gets any further than the handshake (`WIR-41`).
    fn admit(&self, stream: TcpStream, deadline: Instant) -> Option<Link> {
        let mut socket = DeadlineSocket::new(stream, deadline).ok()?;
        let Some(tls) = &self.tls else {
            return Some(Link::Plain(socket));
        };
        let mut session = ServerConnection::new(Arc::clone(tls)).ok()?;
        session.complete_io(&mut socket).ok()?;
        let shown = session.peer_certificates()?.first()?;
        let checked = &self.live.checked;
        let caller = tls::classify(shown, &checked.hash, &checked.channel_keys, &checked.coordinator);
        let member = matches!(caller, Caller::Member(_)) && !session.is_handshaking();
        member.then(|| Link::Sealed(Box::new(StreamOwned::new(session, socket))))
    }

    /// One session and at most one export. The error is this program's own text.
    fn exchange(&self, stream: TcpStream, deadline: Instant, open: &mut Open) -> Result<(), String> {
        let mut link = self.admit(stream, deadline).ok_or("the caller did not prove to be a guardian of this vault")?;
        open.ended.served = true;
        let Some((path, body)) = link.receive(HEAD) else {
            link.answer(400, "{}");
            return Err("not a session request".into());
        };
        let session = Session::accept(&self.link, &self.live.manifest.wallet_id, &body)?;
        let Some(session) = session.filter(|_| path == "/session") else {
            link.answer(401, "{}");
            return Err("a session for another vault or recipient, or a malformed one".into());
        };
        link.within(EXPORT);
        link.answer(200, &session.answered());
        // A guardian opens a session on every pass, and exports only when it still has to. The parent has no proof
        // yet, so nothing of it is shown.
        let Some((path, body)) = link.receive(MAX_BODY) else {
            open.ended.row = json!({"event": "session", "exported": false});
            return Ok(());
        };
        let export = session.received(&body).filter(|_| path == "/export");
        let Some((txid, parent, receipt)) = export else {
            link.answer(401, "{}");
            return Err("an export without a proof over its session".into());
        };
        open.ended.owed = open.tell.send(Event::Owed).is_ok();
        let raw = hex::decode(&parent.hex).unwrap_or_default();
        let packaged = match Signed::read(&raw).filter(|tx| tx.txid == txid) {
            None => Err("the exported bytes are not the parent of the session".into()),
            Some(tx) => {
                // The id is now the one of the bytes.
                open.ended.row = json!({"event": "unavailable", "parent": txid});
                self.package(&tx, &hex::encode(raw), &parent)
            }
        };
        link.within(NET_TIMEOUT);
        let row = &mut open.ended.row;
        match packaged {
            Ok(child) => {
                let told = link.answer(200, &receipt);
                *row = json!({"event": "package", "parent": txid, "child": child, "receipt": told});
            }
            Err(reason) => {
                link.answer(503, "{}");
                (row["event"], row["reason"]) = (json!("unavailable"), json!(reason));
            }
        }
        Ok(())
    }

    /// Put an exported parent and a child into the wallet's own Bitcoin Core (`OPR-86`). Returns the child's txid.
    fn package(&self, parent: &Signed, raw: &str, export: &Parent) -> Result<String, String> {
        if parent.vsize() != export.vsize {
            return Err("the stated size is not the parent's".into());
        }
        let escape = &self.live.checked.escape;
        let mut named = BTreeSet::new();
        for (index, amount) in &export.outputs {
            let output = parent.outputs.get(*index).filter(|output| output.amount == *amount);
            let output = output.ok_or("a named output is not the parent's")?;
            if !escape.contains(&output.script_pubkey) {
                return Err("a named output does not pay the escape wallet".into());
            }
            if !named.insert(*index) {
                return Err("an output is named twice".into());
            }
        }
        if named.is_empty() {
            return Err("the export names no output".into());
        }
        // All of them, whichever the export names: so two children of one parent never confirm both.
        let coins = (0u32..).zip(&parent.outputs).filter(|(_, output)| escape.contains(&output.script_pubkey));
        let coins: BTreeMap<_, _> = coins.collect();

        let mut packages = self.packages.lock().unwrap_or_else(PoisonError::into_inner);
        // Fees may have risen since the command started, and an Escape is exported because they did.
        let floor = standalone_rate(&self.core).map_err(|error| format!("getmempoolinfo: {error}"))?;
        let rate = self.rate.max(floor.div_ceil(1_000));
        let mut known = packages.get(&parent.txid).cloned();
        let mut paid = known.as_ref().and_then(|known| known.paid).unwrap_or(export.fee);
        // A guardian can state any fee, and Bitcoin Core tells the true one once it has the package. If that is
        // lower, the second round pays for it.
        for _ in 0..2 {
            let owed = |child: &Child, paid| due(parent, paid, rate, child.tx.vsize());
            let enough = |child: &Child, paid| owed(child, paid).is_some_and(|due| due <= child.fee);
            let child = match &known {
                Some(known) if enough(&known.child, paid) => known.child.clone(),
                _ => self.child(parent, paid, &coins, rate, known.as_ref().map(|known| &known.child))?,
            };
            let base = self.submit(parent, raw, &child)?;
            let package = Package {
                child,
                paid: base.or(known.and_then(|known| known.paid)),
            };
            packages.insert(parent.txid.clone(), package.clone());
            paid = base.unwrap_or(paid);
            if enough(&package.child, paid) {
                return Ok(package.child.tx.txid);
            }
            known = Some(package);
        }
        Err("Bitcoin Core states another fee of the Escape each time".into())
    }

    /// A signed child that spends these outputs back to the escape wallet, at the least fee that lifts both
    /// transactions to the rate. It takes the place of the child `before`, if that one is still in the mempool.
    fn child(
        &self,
        parent: &Signed,
        paid: u64,
        coins: &BTreeMap<u32, &TxOut>,
        rate: u64,
        before: Option<&Child>,
    ) -> Result<Child, String> {
        let before = match before.map(|child| (child.fee, self.core.call("getmempoolentry", json!([child.tx.txid])))) {
            None | Some((_, Err(BtcError::Rpc { code: -5, .. }))) => None,
            Some((fee, found)) => found.map(|_| Some(fee)).map_err(|error| format!("getmempoolentry: {error}"))?,
        };
        let first = coins.values().next().ok_or("the Escape pays the escape wallet nothing")?;
        let total = coins.values().try_fold(0u64, |sum, coin| sum.checked_add(coin.amount));
        let total = total.ok_or("the outputs hold too much")?;
        let inputs = coins.keys().map(|vout| TxInput::from_display_txid_hex(&parent.txid, *vout, 0xffff_fffd));
        let inputs = inputs.collect::<Result<_, BtcError>>().map_err(|error| error.to_string())?;
        let back = TxOut {
            amount: total,
            script_pubkey: first.script_pubkey.clone(),
        };
        let mut plan = BitcoinTx::new_v2(inputs, vec![back], 0);
        // A replacement has to pay for its own relay on top of what it replaces.
        let relay = match before {
            Some(_) => incremental_rate(&self.core).map_err(|error| format!("getnetworkinfo: {error}"))?,
            None => 0,
        };
        let least = |size: u64| {
            let more = relay.checked_mul(size)?.div_ceil(1_000);
            let fee = due(parent, paid, rate, size)?.max(before.unwrap_or(0).checked_add(more)?);
            (fee <= self.most).then_some(fee)
        };
        let short = || {
            format!("a package at {rate} sat/vB needs a child fee above --max-child-fee {}", self.most)
        };
        // Only a signed child tells its size, and one signature can be longer than the last.
        let mut fee = least(plan.serialize_legacy().len() as u64).ok_or_else(short)?;
        for _ in 0..ROUNDS {
            plan.outputs[0].amount = total.checked_sub(fee).ok_or("the outputs cannot pay for a child")?;
            plan.validate_outputs_above_dust()
                .map_err(|_| "the child would leave less than the dust limit")?;
            let (tx, hex) = self.sign(&plan, &parent.txid, coins)?;
            if parent.weight + tx.weight > PACKAGE_WEIGHT {
                return Err(format!("the package is heavier than {PACKAGE_WEIGHT} weight units"));
            }
            let needed = least(tx.vsize()).ok_or_else(short)?;
            if needed <= fee {
                return Ok(Child { tx, hex, fee });
            }
            fee = needed;
        }
        Err("each signed child was larger than the one before".into())
    }

    /// The child as the wallet signs it, with nothing else changed.
    fn sign(&self, plan: &BitcoinTx, txid: &str, coins: &BTreeMap<u32, &TxOut>) -> Result<(Signed, String), String> {
        let known: Vec<_> = coins
            .iter()
            .map(|(vout, coin)| {
                let amount = format!("{}.{:08}", coin.amount / 100_000_000, coin.amount % 100_000_000);
                json!({"txid": txid, "vout": vout, "scriptPubKey": hex::encode(&coin.script_pubkey), "amount": amount})
            })
            .collect();
        let method = "signrawtransactionwithwallet";
        let reply = self.core.call(method, json!([hex::encode(plan.serialize_legacy()), known]));
        let reply = reply.map_err(|error| format!("{method}: {error}"))?;
        if reply["complete"] != true {
            return Err("the wallet cannot sign for the outputs that the Escape pays".into());
        }
        let hex = reply["hex"].as_str().unwrap_or_default();
        let tx = hex::decode(hex).ok().and_then(|raw| Signed::read(&raw));
        let planned = coins.keys().map(|vout| format!("{txid}:{vout}"));
        let tx = tx.filter(|tx| planned.eq(tx.spent.iter().cloned()) && tx.outputs == plan.outputs);
        Ok((tx.ok_or("the wallet changed the child")?, hex.into()))
    }

    /// Both transactions in one call, and Bitcoin Core's word on each of them (`OPR-86` steps 3 and 4). The bound
    /// that it would put on the child's own rate is taken away, because the child pays for the parent as well.
    /// Returns the fee that the parent pays by itself, if Bitcoin Core tells it.
    fn submit(&self, parent: &Signed, raw: &str, child: &Child) -> Result<Option<u64>, String> {
        let reply = self.core.call("submitpackage", json!([[raw, child.hex], 0]));
        let reply = reply.map_err(|error| format!("submitpackage: {error}"))?;
        for (name, tx) in [("the Escape", parent), ("the child", &child.tx)] {
            let row = &reply["tx-results"][&tx.wtxid];
            if row["txid"] != tx.txid.as_str() || row.get("error").is_some() {
                return Err(format!("Bitcoin Core did not take {name}"));
            }
        }
        if reply["package_msg"] != "success" {
            return Err("Bitcoin Core did not take the package".into());
        }
        Ok(sats(&reply["tx-results"][&parent.wtxid]["fees"]["base"]))
    }
}

/// What a child of this size owes, so that it and its parent, which `paid` for itself, reach the rate together.
/// A parent that paid more leaves the child what it owes for itself.
fn due(parent: &Signed, paid: u64, rate: u64, size: u64) -> Option<u64> {
    let both = rate.checked_mul(parent.vsize() + size)?.saturating_sub(paid);
    Some(both.max(rate.checked_mul(size)?))
}

#[cfg(test)]
mod tests;
