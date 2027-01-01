use super::http::{self, Reply, Route};
use super::transport::{self, DeadlineSocket, Permit, Permits, Places, Trouble, NET_TIMEOUT};
use super::{fail, log, Held, Result as StartResult};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use policy_btc::chain::{Anchor, Cache, ChainSync, VaultSpend};
use policy_btc::rev5::{
    acceptance, display_prev, hex_bytes, incremental_rate, index_synced, refresh_coins,
    rpc_from_auth, spend_coins, standalone_rate, Acceptance, Item, Role, Rules, Spend,
};
use policy_btc::scan::{Limits, Pending};
use policy_btc::wallet::VaultWallet;
use policy_btc::{
    tx::BitcoinTx, BitcoinRpcClient, BlockchainInfo, LongCall, MAX_RPC_RESPONSE_BYTES,
};
use policy_crypto::rev5::{random, tagged_hash, verify, Key};
use policy_fed::rev5::{
    canonical_der, endpoint,
    operator::{Delivery, Parent, Session},
    routable_listen_addr,
    tls::{self, Caller},
    wire::{carrier_signature, stale_claim, Envelope, Partial, Request, PARTIAL_LENGTH},
    CheckedManifest, GuardianConfig, Health, Manifest, OperatorLink, PeerRow, VaultChainSync,
    CONFIG_LIMIT, REVISION,
};
use policy_ffi::rev5::{Command, Config, Engine, Reply as Decision, Resident, Violation};
use policy_ffi::PinVerdict;
use rustls::{ClientConfig, ClientConnection, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use socket2::{Domain, Socket, Type};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(test)]
mod drills;
mod alerts;
mod duties;
mod view;
use alerts::Alerts;
use view::{Authorized, EscapeMaterial, Fresh, History, Pinned, Presence, Retained, View};

type Result<T> = std::result::Result<T, String>;
const RETRY: Duration = Duration::from_millis(300);
/// The bound of the outbound queue, and what one queued recipient takes beside its body (`STO-16`).
const OUTBOX: usize = 64 * 1024 * 1024;
/// What the queue may hold after a relay. The rest is for partials, which must reach an Escape's quorum even
/// while relays wait for a peer that is down.
const RELAYS: usize = 56 * 1024 * 1024;
const OUTBOX_ROW: usize = 128;
/// How long a peer's copy may wait for its ruling. The peer allows its whole exchange 5 seconds.
const RECEIPT: Duration = Duration::from_secs(4);
/// Total time allowed to start all required workers.
const START_PATIENCE: Duration = Duration::from_secs(60);
/// The longest `prepare`: its workers, then three calls for the backend and three for the wallet.
pub(super) const PREPARE_PATIENCE: Duration =
    START_PATIENCE.saturating_add(policy_btc::QUICK_CALL.saturating_mul(6));
/// The highest incremental relay fee of a usable backend, in sat/kvB (`WTC-3`).
const INCREMENTAL_RATE: u64 = 1000;

pub(super) struct Ready {
    listener: TcpListener,
    rpc: BitcoinRpcClient,
    startup_height: u64,
    manifest: Manifest,
    checked: CheckedManifest,
    wallet: Arc<VaultWallet>,
    network: Network,
    operator: Option<Operator>,
    local: u16,
    state: State,
    salt: [u8; 32],
    sign_timeout: Duration,
    limits: Limits,
    workers: Workers,
}

struct Operator {
    link: OperatorLink,
    tls: Option<Arc<ClientConfig>>,
}

#[derive(Default)]
struct MempoolRead {
    call: Option<(String, LongCall)>,
    last: String,
}

enum Network {
    Loopback(Vec<Vec<SocketAddr>>),
    Routable {
        tls: tls::Transport,
        arrivals: BTreeSet<SocketAddr>,
        bearer: Option<Zeroizing<String>>,
    },
}

fn network(
    config: &GuardianConfig,
    manifest: &Manifest,
    checked: &CheckedManifest,
    held: &Held,
    tls: Option<tls::Transport>,
) -> StartResult<(Network, SocketAddr)> {
    let own = &manifest.nodes[usize::from(config.channel.node_id)].transport_endpoints;
    if endpoint(&own[0]).map(|(_, port)| port) != Some(config.listen_port) {
        return Err(fail(
            115,
            "listen port differs from the first pinned endpoint",
        ));
    }
    if checked.loopback {
        if config.read_auth.is_some() || config.listen_addr.is_some() {
            return Err(fail(
                128,
                "listen_addr and read_auth need routable endpoints",
            ));
        }
        let peers = manifest
            .nodes
            .iter()
            .map(|node| {
                node.transport_endpoints
                    .iter()
                    .map(|addr| addr.parse().expect("checked loopback endpoint"))
                    .collect()
            })
            .collect();
        return Ok((
            Network::Loopback(peers),
            (Ipv4Addr::LOCALHOST, config.listen_port).into(),
        ));
    }

    let mut arrivals = BTreeSet::new();
    let mut first = None;
    for pinned in own {
        let addresses = transport::resolve(pinned, Instant::now() + NET_TIMEOUT, || false)
            .map_err(|err| fail(130, err))?;
        let address = addresses
            .first()
            .copied()
            .ok_or_else(|| fail(130, "pinned endpoint has no address"))?;
        first.get_or_insert(address);
        arrivals.extend(addresses.into_iter().map(transport::canonical));
    }
    let bind = match config.listen_addr.as_deref() {
        Some(text) => routable_listen_addr(text, config.listen_port).ok_or_else(|| {
            fail(
                125,
                "listen_addr must name a permitted bind address with the listen port",
            )
        })?,
        None => first.expect("checked local endpoints"),
    };
    let bearer = config
        .read_auth
        .as_ref()
        .map(|auth| {
            let value =
                Zeroizing::new(hex_bytes::<32>(&auth.bearer_hex).map_err(|err| fail(126, err))?);
            let is_pin = held
                .pins
                .classify(auth.bearer_hex.as_bytes())
                .map_err(|err| fail(127, err))?;
            if bool::from(value.as_slice().ct_eq(&checked.coordinator[1..]))
                || Key::matches_public_key(&value, &checked.coordinator)
                || held.pins.matches_verifier(&value)
                || is_pin != PinVerdict::Invalid
            {
                return Err(fail(
                    127,
                    "read credential shares another authentication role",
                ));
            }
            Ok(Zeroizing::new(format!("Bearer {}", auth.bearer_hex)))
        })
        .transpose()?;
    Ok((
        Network::Routable {
            tls: tls.expect("a routable federation has a TLS identity"),
            arrivals,
            bearer,
        },
        bind,
    ))
}

const LOCKDOWN: &str = "user.btc-policy.lockdown.v1";
const GENERATION: &str = "user.btc-policy.generation.v1";

fn open_generation(
    path: &Path,
    allow_durable: bool,
) -> StartResult<(File, Zeroizing<Vec<u8>>, bool)> {
    use rustix::fs::{self, Mode, OFlags, XattrFlags};
    use rustix::io::Errno;
    let fd = fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| fail(101, "configuration file open or read failed"))?;
    let mut file = File::from(fd);
    let metadata = file.metadata().map_err(|err| fail(101, err))?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(fail(
            101,
            "configuration must be this user's own regular file, with no permission for others",
        ));
    }
    if !allow_durable {
        let facts = fs::fstatfs(&file).map_err(|err| fail(101, err))?;
        if !super::volatile(facts.f_type as u64) {
            return Err(fail(102, "configuration filesystem must be tmpfs or ramfs"));
        }
    }
    let attrs = |err| fail(122, err);
    match fs::fgetxattr_query(&file, GENERATION) {
        Ok(_) => return Err(fail(123, "configuration generation has already run")),
        Err(Errno::NODATA) => {}
        Err(err) => return Err(attrs(err)),
    }
    match fs::fsetxattr(&file, LOCKDOWN, &[], XattrFlags::CREATE) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(err) => return Err(attrs(err)),
    }
    let locked = match fs::fgetxattr_query(&file, LOCKDOWN).map_err(attrs)? {
        0 => false,
        1 => true,
        _ => return Err(fail(122, "invalid configuration Lockdown attribute")),
    };
    let mut text = Zeroizing::new(Vec::with_capacity(CONFIG_LIMIT + 1));
    (&mut file)
        .take(CONFIG_LIMIT as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|err| fail(101, err))?;
    if text.len() > CONFIG_LIMIT {
        return Err(fail(101, "configuration exceeds its size limit"));
    }
    Ok((file, text, locked))
}

impl Ready {
    pub(super) fn claim(&self) -> StartResult<()> {
        use rustix::fs::{fsetxattr, XattrFlags};
        #[cfg(test)]
        drills::before_claim(&self.state.generation);
        match fsetxattr(&self.state.generation, GENERATION, b"1", XattrFlags::CREATE) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::EXIST) => {
                Err(fail(123, "configuration generation has already run"))
            }
            Err(err) => Err(fail(122, err)),
        }
    }

    /// Once the create-only claim succeeds, this generation cannot try another start.
    pub(super) fn finish_claim(&self) -> StartResult<()> {
        self.state
            .generation
            .sync_all()
            .map_err(|err| fail(122, err))
    }
}

/// `WTC-3`'s refusals in its order. A backend that gives no usable answer is refused without a cause.
fn check_backend(rpc: &BitcoinRpcClient, network: &str) -> StartResult<BlockchainInfo> {
    let refuse = |cause: &str| Err(fail(120, format!("backend check failed: {cause}")));
    let unread = || fail(120, "backend check failed");
    let info = rpc.get_blockchain_info().map_err(|_| unread())?;
    if !info.follows(network) {
        return refuse("wrong network");
    }
    if info.initialblockdownload {
        return refuse(
            "Bitcoin Core is in initial block download: start again once it has caught up",
        );
    }
    match index_synced(rpc).map_err(|_| unread())? {
        Some(true) => {}
        Some(false) => {
            return refuse(
                "the transaction index is not synced: start again once getindexinfo reports it synced",
            )
        }
        None => {
            return refuse(
                "Bitcoin Core has no transaction index: restart it with txindex=1 and let the index sync",
            )
        }
    }
    let rate = incremental_rate(rpc).map_err(|_| unread())?;
    if rate > INCREMENTAL_RATE {
        return refuse(&format!(
            "the incremental relay fee is {rate} sat/kvB: restart Bitcoin Core with incrementalrelayfee=0.00001 or less"
        ));
    }
    Ok(info)
}

pub(super) fn prepare(held: &Held, path: &Path, pilot: bool) -> StartResult<Ready> {
    if !path.is_absolute() {
        return Err(fail(101, "configuration requires an absolute path"));
    }
    let (generation, text, locked) = open_generation(path, held.allow_durable)?;
    let input = std::str::from_utf8(&text).map_err(|err| fail(101, err))?;
    let config = GuardianConfig::parse(input).map_err(|err| fail(64, err))?;
    let manifest = held.check_local(&config, true, pilot)?;
    let checked = manifest.validate(true).map_err(|err| fail(64, err))?;
    let backend = config.backend().map_err(|err| fail(64, err))?;
    if !backend.ip().to_canonical().is_loopback() {
        return Err(fail(64, "the chain backend must be on loopback"));
    }
    let link = config.operator_link().map_err(|err| fail(64, err))?;
    let operator_key = link.as_ref().and_then(|link| link.tls_key);
    let tls = (!checked.loopback || operator_key.is_some())
        .then(|| {
            tls::Transport::new(
                checked.hash,
                &held.channel,
                &checked.channel_keys,
                operator_key,
            )
        })
        .transpose()
        .map_err(|err| fail(128, err))?;
    let operator = link.map(|link| Operator {
        link,
        tls: tls.as_ref().and_then(|tls| tls.operator.clone()),
    });
    held.check_endorsed(&config)?;
    let (network, addr) = network(&config, &manifest, &checked, held, tls)?;
    let local = config.channel.node_id;
    let rpc = rpc_from_auth(&config.chain_backend.rpc_addr, &config.chain_backend.auth)
        .map_err(|err| fail(64, err))?;
    let workers = Workers::prepare(&manifest, local).map_err(|err| fail(143, err))?;
    // MAN-36 and WTC-3 require this preflight before the bind. The workers cannot talk to the
    // backend until claimed.
    let info = check_backend(&rpc, &manifest.network)?;
    let script = &checked.vault.script.script_pubkey;
    let wallet = Arc::new(VaultWallet::new(&checked.wallet, local, script));
    if let Err(error) = wallet.probe(&rpc) {
        wallet.warn(&error, |line| log::ERR.say(line));
    }
    let listener = transport::bind(addr).map_err(|err| fail(121, err))?;
    let backoff = config
        .pin_attempt_budget
        .backoff_schedule
        .iter()
        .copied()
        .max()
        .unwrap_or(0);
    let sign_timeout = Duration::from_secs(10u64.saturating_add(backoff));
    let limits = Config {
        hot_max_tx: manifest.hot_max_per_tx,
        hot_max_window: manifest.hot_max_per_window,
        hot_window: manifest.hot_window_secs,
        hold: config.hold_secs,
        slack: config.combine_slack(),
        duress_delay: config.duress_delay_secs,
        epsilon: config.epsilon(),
        delivery_horizon: config.delivery_horizon(),
        max_age: config.max_commitment_age_secs,
        refresh_age: manifest.refresh_min_interval_secs,
        refresh_rate: manifest.refresh_max_feerate,
        coverage: manifest.escape_coverage_pct,
        escape_floor: manifest.escape_feerate_floor,
        threshold: manifest.t,
        self_id: local,
        pin_attempts: config.pin_attempt_budget.max_attempts,
        pin_window: config.pin_attempt_budget.window_secs,
        pin_backoff: config.pin_attempt_budget.backoff_schedule,
        pin_lockout: config.pin_attempt_budget.lockout_secs,
    };
    let engine = Engine::new(&limits).map_err(|err| fail(128, err))?;
    let salt = random().map_err(|err| fail(128, err))?;
    let latch = Arc::new(AtomicBool::new(locked));
    if locked {
        let command = Command {
            kind: "latch".into(),
            now: wall(),
            ..Command::default()
        };
        engine.step(&command, true).map_err(|err| fail(123, err))?;
    }
    let state = State {
        engine,
        generation,
        locked: latch,
        poisoned: Arc::new(AtomicBool::new(false)),
        unstored: None,
        outbound: BTreeMap::new(),
        candidates: BTreeMap::new(),
        kept: limits.duress_delay.saturating_add(limits.slack).max(3600),
        authorized: History::default(),
        escape_history: Retained::default(),
        authority_epoch: 0,
        acceptance_keys: BTreeMap::new(),
        next_acceptance_key: 1,
        sends: VecDeque::new(),
        unfinished: BTreeMap::new(),
        serial: 0,
        alerts: Alerts::default(),
        channel_water: 0,
    };
    Ok(Ready {
        listener,
        rpc,
        startup_height: info.blocks,
        manifest,
        checked,
        wallet,
        network,
        operator,
        local,
        state,
        salt,
        sign_timeout,
        limits: Limits::FIXED,
        workers,
    })
}

struct Candidate {
    spend: Arc<Spend>,
    expires: u64,
    is_escape: bool,
    release_after: u64,
    partials: Vec<BTreeMap<u16, Vec<u8>>>,
    released: bool,
    /// The policy core knows that the network showed this transaction. That ends a Hot spend or a
    /// Refresh. An Escape stays due while its window is open (`DUR-31`).
    settled: bool,
    /// This guardian has recorded the confirmation, too.
    confirmed: bool,
    /// No further export before this time, once the escape operator has the parent.
    export_after: u64,
    /// Why a release was refused, and whether the operator has been told.
    refusals: BTreeMap<&'static str, bool>,
}

struct AcceptanceKey {
    id: u64,
    expires: u64,
    primary: String,
    escape: Option<String>,
}

impl Candidate {
    fn new(spend: Spend, expires: u64, is_escape: bool, release_after: u64) -> Self {
        let partials = vec![BTreeMap::new(); spend.digests.len()];
        Self {
            spend: Arc::new(spend),
            expires,
            is_escape,
            release_after,
            partials,
            released: false,
            settled: false,
            confirmed: false,
            export_after: 0,
            refusals: BTreeMap::new(),
        }
    }

    /// Tell the operator once why this release was refused. A refusal that could depend on the
    /// arm answers `waiting`, which is not told, so both PINs leave the same lines (`DUR-1`).
    fn refuse(&mut self, id: &str, code: &str) {
        let reason = match code {
            "closed" => "its release window has closed",
            "outbox" => "its signatures have no room in the outbound queue",
            "defeated" => "another transaction has spent one of its coins",
            "replacement" => {
                "a transaction in the mempool spends its coins, and only a Refresh of the same \
                 coins with a higher fee can replace it"
            }
            "coverage" => "the Escape does not cover enough of the vault",
            "fee_floor" => "the Escape pays less than the fee floor",
            "backend" => "the Bitcoin backend does not accept the transaction",
            _ => return,
        };
        self.refusals.entry(reason).or_insert(false);
        self.tell(id);
    }

    /// Print each refusal that has not reached the log yet. A full log drops a line.
    fn tell(&mut self, id: &str) {
        for (reason, told) in self.refusals.iter_mut().filter(|(_, told)| !**told) {
            *told = log::ERR.say(format!("the release of {id} was refused: {reason}"));
        }
    }
}

struct Send {
    id: u64,
    kind: &'static str,
    /// The hold of a relayed request on its nonce.
    hold: u64,
    body: Arc<Zeroizing<Vec<u8>>>,
    peer: u16,
    until: u64,
    due: Instant,
}

/// The hold of one request on its nonce, until its ruling is final and on its way to a peer.
struct Hold {
    id: u64,
    /// The space that the relay of the request can still take in the outbound queue.
    relay: usize,
    until: u64,
}

/// The delivery report on one peer. Its writers hold the policy state, `/healthz` does not.
#[derive(Default)]
struct Link {
    unanswered: AtomicBool,
    /// A Unix second, or zero while deliveries are answered.
    failing_since: AtomicU64,
}

struct State {
    engine: Engine,
    generation: File,
    locked: Arc<AtomicBool>,
    poisoned: Arc<AtomicBool>,
    /// Why the Lockdown attribute was not written, until the watchtower prints it.
    unstored: Option<std::io::Error>,
    outbound: BTreeMap<u16, TcpStream>,
    candidates: BTreeMap<String, Candidate>,
    /// How long a candidate stays after its commitment expires. An Escape window opens before that
    /// and closes at `T` and the slack.
    kept: u64,
    /// The txid of every transaction this guardian accepted (`WTC-18`), for the process lifetime.
    authorized: History,
    /// Both PIN paths retain the same checked slot through candidate and acceptance expiry.
    escape_history: Retained<EscapeMaterial>,
    authority_epoch: u64,
    acceptance_keys: BTreeMap<[u8; 32], Vec<AcceptanceKey>>,
    next_acceptance_key: u64,
    sends: VecDeque<Send>,
    /// Coordinator nonces being ruled on, or ruled on but not yet on their way to any peer.
    unfinished: BTreeMap<String, Hold>,
    serial: u64,
    alerts: Alerts,
    /// The highest clock reading that judged an envelope (`NCH-16`).
    channel_water: u64,
}

impl State {
    /// What `sends` holds and what the requests being ruled on reserve there. The rows of one body
    /// stand side by side, and it counts once.
    fn outbox(&self) -> usize {
        let mut last = None;
        let queued = self.sends.iter().map(|job| {
            let body = Arc::as_ptr(&job.body);
            let fresh = last.replace(body) != Some(body);
            OUTBOX_ROW + if fresh { job.body.len() } else { 0 }
        });
        queued.chain(self.unfinished.values().map(|hold| hold.relay)).sum()
    }

    fn authorize(&mut self, candidate: &Candidate, role: Role) {
        let spend = Arc::clone(&candidate.spend);
        let txid = spend.tx.txid_display_hex();
        self.authorized.insert(txid, Authorized { spend, role });
    }

    /// The core's name for the acceptance that retains exactly this request.
    fn retained_key(&self, index: &[u8; 32], req: &Request) -> Option<u64> {
        let keys = self.acceptance_keys.get(index)?;
        // Decoding has already required canonical base64, so text equality is exact.
        let exact = keys.iter().find(|key| {
            key.expires == req.expiry()
                && key.primary == req.primary()
                && key.escape.as_deref() == req.escape()
        });
        exact.map(|key| key.id)
    }

    fn authority_changed(&mut self) {
        self.authority_epoch = self
            .authority_epoch
            .checked_add(1)
            .expect("authority generation exhausted");
    }

    fn poison(&mut self, command: &Command) {
        self.locked.store(true, Ordering::Release);
        self.poisoned.store(true, Ordering::Release);
        self.sends.clear();
        for socket in std::mem::take(&mut self.outbound).into_values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let _ = self.persist_latch();
        let _ = self.engine.step(
            &Command {
                kind: "poison".into(),
                ..command.clone()
            },
            true,
        );
    }

    fn apply(&mut self, command: &Command, write: bool) -> Result<Decision> {
        let expected = self
            .engine
            .step(command, false)
            .map_err(|err| err.to_string())?;
        let latching = expected.locked_down && !self.locked.load(Ordering::Acquire);
        if !write
            || (matches!(command.kind.as_str(), "release" | "export")
                && expected.code != command.kind)
            || (command.kind == "channel" && expected.code == "channel_quota")
            || (command.kind == "receipt"
                && matches!(expected.code.as_str(), "new" | "derive" | "stale"))
        {
            if latching {
                // Advancing the clock can reach the cutoff even when the command itself is
                // read-only or refused. Commit the clock, without committing that command.
                self.commit(
                    &Command {
                        kind: "tick".into(),
                        now: command.now,
                        ..Command::default()
                    },
                    true,
                )?;
            }
            return Ok(expected);
        }
        self.commit(command, latching)
    }

    fn persist_latch(&self) -> std::io::Result<()> {
        use rustix::fs::{fsetxattr, XattrFlags};
        #[cfg(test)]
        drills::before_latch_write();
        fsetxattr(&self.generation, LOCKDOWN, b"1", XattrFlags::REPLACE)?;
        self.generation.sync_all()
    }

    fn commit(&mut self, command: &Command, latching: bool) -> Result<Decision> {
        if latching {
            self.locked.store(true, Ordering::Release);
            // `STO-4`: a failed write leaves the latch in memory. It must not stop the Escape.
            self.unstored = self.persist_latch().err();
        }
        let decision = self
            .engine
            .step(command, true)
            .map_err(|err| err.to_string())
            .inspect_err(|_| self.poison(command))?;
        let changed = match command.kind.as_str() {
            "admit" | "release" | "settle" | "sent" => true,
            // Only the decision moves a window or selects. A peer that repeats its copy under
            // Lockdown must not end the view of an Escape that is on its way (`DUR-7`).
            "receipt" => decision.code == "decided",
            _ => false,
        };
        if changed {
            self.authority_changed();
        }
        Ok(decision)
    }
}

/// The hold of one request on its nonce, from its `claim` to its ruling. Every way out of the
/// request ends it, an error and a panic of its worker too (`SPN-31`, `NCH-40`).
struct Ruling<'a> {
    runtime: &'a Runtime,
    nonce: String,
    /// The policy core has ended the evaluation itself.
    judged: bool,
    /// The relay work ends the hold on the nonce, once it is on its way.
    relayed: bool,
}

impl Drop for Ruling<'_> {
    fn drop(&mut self) {
        // After a panic under the lock, no request gets an answer from this policy any more.
        let Ok(mut state) = self.runtime.state.lock() else {
            return;
        };
        if !self.judged {
            let mut command = self.runtime.command("abandon");
            command.nonce.clone_from(&self.nonce);
            let _ = state.apply(&command, true);
        }
        if !self.relayed {
            self.runtime.finish(&mut state, &self.nonce);
        }
    }
}

struct Runtime {
    sign_permits: Arc<Permits>,
    sign_timeout: Duration,
    channel_permits: Arc<Permits>,
    pending_permits: Arc<Permits>,
    /// The memory-hard PIN and Carrier work of every surface.
    pin_work: Arc<Permits>,
    rpc: BitcoinRpcClient,
    startup_height: u64,
    manifest: Manifest,
    checked: CheckedManifest,
    network: Network,
    places: Places,
    operator: Option<Operator>,
    poisoned: Arc<AtomicBool>,
    locked: Arc<AtomicBool>,
    /// The deadline driver's last tick, to 10 seconds. Zero before the first.
    heartbeat: AtomicU64,
    /// The cache refresher's packed `ChainSync`.
    sync: AtomicU32,
    /// The descriptor wallet served the published cache.
    wallet_serving: AtomicBool,
    links: Vec<Link>,
    limits: Limits,
    local: u16,
    held: Held,
    /// The vault's coins at one block. Written by the cache refresher alone, and held only to copy
    /// the pointer.
    vault: Mutex<Option<Arc<Cache>>>,
    /// The state of the descriptor wallet, which only the cache refresher and the wallet's own
    /// worker use.
    wallet: Arc<VaultWallet>,
    /// What the cache refresher saw spent and the release pass has yet to record.
    spends: Mutex<Vec<VaultSpend>>,
    state: Mutex<State>,
    /// Announces new relay work and finished rulings.
    changed: Condvar,
    started: Instant,
    salt: [u8; 32],
    /// How far the policy's wall clock has been set back.
    #[cfg(test)]
    behind: AtomicU64,
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// An inclusive Unix-second cutoff also bounds the monotonic socket deadline.
fn send_deadline(until: u64) -> Option<Instant> {
    let start = Instant::now();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let remaining = Duration::from_secs(until.checked_add(1)?).checked_sub(now)?;
    Some(start + remaining.min(NET_TIMEOUT))
}

impl Runtime {
    fn poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("guardian policy state")
    }

    /// The cached coins, if the cache is at this block.
    #[cfg(test)]
    fn vault_at(&self, anchor: &str) -> Option<Arc<Cache>> {
        let cache = self.vault.lock().expect("vault cache").clone();
        cache.filter(|cache| cache.anchor.hash == anchor)
    }

    fn command(&self, name: &str) -> Command {
        let now = wall();
        #[cfg(test)]
        let now = now - self.behind.load(Ordering::SeqCst);
        Command {
            kind: name.into(),
            now,
            elapsed: self
                .started
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            ..Command::default()
        }
    }

    /// What one body to every peer takes in the outbound queue.
    fn fan_out(&self, body: usize) -> usize {
        body + OUTBOX_ROW * (self.manifest.nodes.len() - 1)
    }

    fn queue(
        &self,
        state: &mut State,
        kind: &'static str,
        hold: u64,
        body: Zeroizing<Vec<u8>>,
        until: u64,
    ) {
        let body = Arc::new(body);
        for peer in &self.manifest.nodes {
            if peer.node_id != self.local {
                state.serial += 1;
                state.sends.push_back(Send {
                    id: state.serial,
                    kind,
                    hold,
                    peer: peer.node_id,
                    body: body.clone(),
                    until,
                    due: Instant::now(),
                });
            }
        }
        self.changed.notify_all();
    }

    fn sign(self: &Arc<Self>, bytes: Zeroizing<Vec<u8>>) -> Result<Reply> {
        let req = Request::parse(&bytes);
        drop(bytes);
        let Ok(req) = req else {
            return Ok(Reply::error(400, "invalid signing request"));
        };
        let Some(permit) = self.sign_permits.try_take() else {
            return Ok(Reply::error(429, "sign capacity exhausted"));
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        let runtime = Arc::clone(self);
        thread::Builder::new()
            .spawn(move || {
                let _permit = permit;
                let _ = sender.send(runtime.request(&req, None, false));
            })
            .map_err(|err| err.to_string())?;
        match receiver.recv_timeout(self.sign_timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(Reply::error(408, "sign task timeout")),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("sign task failed unexpectedly".into())
            }
        }
    }

    fn stamp(&self, command: &mut Command) {
        let Command { now, elapsed, .. } = self.command("");
        command.now = now;
        command.elapsed = elapsed;
    }

    /// The ruling on this nonce is final and its relay, if any, is on its way.
    fn finish(&self, state: &mut State, nonce: &str) {
        if state.unfinished.remove(nonce).is_some() {
            self.changed.notify_all();
        }
    }

    /// The same for the relay of one hold. A later request can have the same nonce.
    fn sent(&self, state: &mut State, hold: u64) {
        let held = state.unfinished.len();
        state.unfinished.retain(|_, row| row.id != hold);
        if state.unfinished.len() < held {
            self.changed.notify_all();
        }
    }

    /// Give back the space of everything whose deadline has passed (`STO-16`).
    fn expire(&self, state: &mut State) {
        let now = wall();
        let mut expired = Vec::new();
        state.sends.retain(|job| {
            if now <= job.until {
                return true;
            }
            expired.push(job.hold);
            let link = &self.links[usize::from(job.peer)];
            if link.unanswered.load(Ordering::Relaxed)
                && link.failing_since.load(Ordering::Relaxed) == 0
            {
                link.failing_since.store(now, Ordering::Release);
            }
            false
        });
        for hold in expired {
            self.sent(state, hold);
        }
        for hold in state.unfinished.values_mut().filter(|hold| hold.until < now) {
            hold.relay = 0;
        }
    }

    /// Run one admitted request to its reply. A peer's copy is acknowledged only once this node
    /// has ruled on its Carrier and started to relay it, and has counted the peer as a holder.
    fn request(&self, req: &Request, peer: Option<u16>, stale: bool) -> Result<Reply> {
        let deadline = Instant::now() + RECEIPT;
        let response = |reason| {
            if stale {
                Reply::rejected("STALE_TIMESTAMP")
            } else if peer.is_some() {
                Reply::accepted()
            } else {
                refusal(reason, None)
            }
        };
        let busy = || match peer {
            Some(_) => Reply::limited(1),
            None => Reply::error(429, "sign capacity exhausted"),
        };
        let summary = self.state().apply(&self.command("tick"), true)?;
        // A peer's copy goes on to its receipt: it can still complete the quorum of an Escape. The
        // policy core admits nothing under Lockdown (`NCH-29`, `SPN-23`).
        let carried = peer.is_some() && req.escape().is_some();
        if summary.locked_down && (stale || !carried) {
            return Ok(response("lockdown"));
        }
        let digest = req.digest(&self.checked.wallet);
        let der = canonical_der(req.signature()).unwrap_or_default();
        if !verify(&self.checked.coordinator, &digest, &der) {
            return Ok(response("coordinator"));
        }
        if req.policy_version() != self.manifest.policy_version {
            return Ok(response("version"));
        }
        let payload = req
            .padded(self.manifest.max_msg_bytes.min(policy_fed::rev5::MAX_BODY))
            .ok();
        let mut command = self.command("admit");
        command.peer = peer;
        command.refresh = req.escape().is_none();
        command.oversize = payload.is_none();
        command.expiry = req.expiry();
        command.nonce = req.nonce().into();
        let signature = carrier_signature(&der);
        command.signature = hex::encode(signature);
        command.claim = hex::encode(stale_claim(&signature));
        command.outer_stale = stale;
        if stale && !carried {
            return Ok(response("replay"));
        }
        let gate = loop {
            if carried {
                if let Some(reply) = self.receipt(&command, &digest, deadline)? {
                    return Ok(reply);
                }
            }
            let size = payload.as_ref().map(|body| body.len());
            match self.claim(&mut command, size)? {
                Some(gate) => break gate,
                None if carried => {}
                None => return Ok(response("replay")),
            }
        };
        if !matches!(
            gate.as_str(),
            "ok" | "oversize" | "outbox" | "horizon" | "subordinated"
        ) {
            return Ok(response(&gate));
        }
        let mut ruling = Ruling {
            runtime: self,
            nonce: command.nonce.clone(),
            judged: false,
            relayed: false,
        };
        let ruled = self.rule(req, &digest, &gate, &mut command, payload, deadline)?;
        ruling.judged = true;
        ruling.relayed = matches!(&ruled, Some((decision, _)) if decision.relay);
        drop(ruling);
        let Some((decision, faults)) = ruled else {
            return Ok(busy());
        };
        let mut pause = Duration::from_secs(decision.delay);
        if peer.is_some() {
            pause = pause.min(deadline.saturating_duration_since(Instant::now()));
        }
        thread::sleep(pause);
        if carried {
            return Ok(self
                .receipt(&command, &digest, deadline)?
                .unwrap_or_else(|| response("replay")));
        }
        if peer.is_some() {
            return Ok(response("replay"));
        }
        Ok(match decision.code.as_str() {
            "accepted" | "repeated" => Reply::json(
                200,
                json!({"accepted": {"commitment_id": command.id,
                "first_seen": decision.first_seen, "remaining_secs": decision.remaining}}),
            ),
            "oversize" => Reply::error(
                400,
                &format!(
                    "request envelope exceeds max_msg_bytes ({} bytes)",
                    self.manifest.max_msg_bytes
                ),
            ),
            "undecodable" => Reply::error(400, "request PSBT could not be decoded"),
            code => refusal(code, faults),
        })
    }

    /// Take this request's nonce for one ruling, or nothing while another request holds it. The
    /// name is the first gate that already ends the request, or `ok`. A request of this size that can
    /// pass takes the space of its whole relay too (`STO-16`).
    fn claim(&self, command: &mut Command, size: Option<usize>) -> Result<Option<String>> {
        let mut state = self.state();
        self.expire(&mut state);
        if state.unfinished.contains_key(&command.nonce) {
            return Ok(None);
        }
        let relay = size.map_or(0, |size| self.fan_out(size));
        command.crowded = state.outbox() + relay > RELAYS;
        self.stamp(command);
        let ingress = Command {
            kind: "ingress".into(),
            ..command.clone()
        };
        let decision = state.apply(&ingress, false)?;
        command.seen = decision.first_seen;
        if matches!(
            decision.code.as_str(),
            "ok" | "oversize" | "outbox" | "horizon" | "subordinated"
        ) {
            let relay = if command.crowded { 0 } else { relay };
            state.serial += 1;
            let hold = Hold {
                id: state.serial,
                relay,
                until: command.expiry,
            };
            state.unfinished.insert(command.nonce.clone(), hold);
        }
        Ok(Some(decision.code))
    }

    /// Resolve a peer's copy against the ruling on its nonce (`NCH-29`), waiting for one that is
    /// under way. Nothing is returned for a Carrier this node has yet to rule on.
    fn receipt(
        &self,
        command: &Command,
        digest: &[u8; 32],
        deadline: Instant,
    ) -> Result<Option<Reply>> {
        let mut receipt = Command {
            kind: "receipt".into(),
            ..command.clone()
        };
        receipt.carrier.clear();
        let mut decision = {
            let wait = deadline.saturating_duration_since(Instant::now());
            let (mut state, _) = self
                .changed
                .wait_timeout_while(self.state(), wait, |state| {
                    state.unfinished.contains_key(&command.nonce)
                })
                .expect("guardian policy state");
            if state.unfinished.contains_key(&command.nonce) {
                return Ok(Some(Reply::limited(1)));
            }
            self.stamp(&mut receipt);
            state.apply(&receipt, true)?
        };
        if decision.code == "derive" {
            let Some(_permit) = self.pin_work.take(deadline) else {
                return Ok(Some(Reply::limited(1)));
            };
            receipt.carrier = hex::encode(self.held.pins.carrier(digest, &self.salt)?);
            let mut state = self.state();
            self.stamp(&mut receipt);
            decision = state.apply(&receipt, true)?;
        }
        Ok(match decision.code.as_str() {
            "retry" => Some(Reply::limited(30)),
            "new" if !command.outer_stale => None,
            _ if command.outer_stale => Some(Reply::rejected("STALE_TIMESTAMP")),
            _ => Some(Reply::accepted()),
        })
    }

    /// Let the policy core judge the PIN and the clocks, gather the evidence, let it decide, and
    /// register and relay what it says. A Spend's intent is on record before anything asks the
    /// backend (`SPN-23`). Nothing is returned when the PIN work found no free slot in time.
    fn rule(
        &self,
        req: &Request,
        digest: &[u8; 32],
        gate: &str,
        command: &mut Command,
        payload: Option<Zeroizing<Vec<u8>>>,
        deadline: Instant,
    ) -> Result<Option<(Decision, Option<Value>)>> {
        let mut package = None;
        let index = acceptance_index(req);
        let judged = !matches!(gate, "oversize" | "outbox" | "horizon");
        if !command.refresh {
            if judged {
                let _permit = match command.peer {
                    Some(_) => match self.pin_work.take(deadline) {
                        Some(permit) => permit,
                        None => return Ok(None),
                    },
                    None => self.pin_work.wait(),
                };
                command.carrier = hex::encode(self.held.pins.carrier(digest, &self.salt)?);
                command.pin = match self.held.pins.classify(req.pin().as_bytes())? {
                    PinVerdict::Invalid => 0,
                    PinVerdict::Normal => 1,
                    PinVerdict::Duress => 2,
                };
            }
            let mut arm = Command {
                kind: "arm".into(),
                ..command.clone()
            };
            command.pin = 0;
            let mut state = self.state();
            // A field that is no base64 matches nothing, because no retained one is like it.
            arm.key = state
                .retained_key(&index, req)
                .map_or_else(String::new, |id| id.to_string());
            self.stamp(&mut arm);
            let mut decision = state.apply(&arm, true)?;
            if decision.code != "armed" {
                self.relay(&mut state, &mut decision, command, payload);
                return Ok(Some((decision, None)));
            }
        }
        if judged {
            command.subordinated = gate == "subordinated";
            package = self.examine(req, command);
            command.malformed = package.is_none();
        }
        if !command.present
            || command.early.is_some()
            || command.late.is_some()
            || command.escape_violation.is_some()
        {
            // Refused Carriers can name the pair, but do not own candidate inputs.
            command.coins.clear();
            command.escape_coins.clear();
        }
        self.stamp(command);
        let mut state = self.state();
        let known = state.retained_key(&index, req);
        let token = known.unwrap_or(state.next_acceptance_key);
        let next_key = state
            .next_acceptance_key
            .checked_add(u64::from(known.is_none()))
            .ok_or("acceptance key space exhausted")?;
        if package.is_some() {
            command.key = token.to_string();
        }
        let mut decision = state.apply(command, true)?;
        if known.is_none() && matches!(decision.code.as_str(), "accepted" | "repeated") {
            state
                .acceptance_keys
                .entry(index)
                .or_default()
                .push(AcceptanceKey {
                    id: token,
                    expires: req.expiry(),
                    primary: req.primary().into(),
                    escape: req.escape().map(str::to_owned),
                });
            state.next_acceptance_key = next_key;
        }
        let faults = package
            .as_ref()
            .and_then(|package| package.faults(&decision.code));
        if decision.code == "accepted" {
            let package = package.expect("policy requires a decoded package");
            let role = if command.refresh {
                Role::Refresh
            } else {
                Role::Spend
            };
            let release_after = decision.first_seen + decision.remaining;
            let primary = Candidate::new(package.primary, req.expiry(), false, release_after);
            state.authorize(&primary, role);
            state.candidates.insert(command.id.clone(), primary);
            if let Some(escape) = package.escape {
                let escape = Candidate::new(escape, req.expiry(), true, 0);
                state.authorize(&escape, Role::Escape);
                state.escape_history.insert(
                    command.escape.clone(),
                    EscapeMaterial {
                        spend: Arc::clone(&escape.spend),
                        selected: false,
                        grounded: package.grounded,
                    },
                );
                state.candidates.insert(command.escape.clone(), escape);
            }
        }
        self.relay(&mut state, &mut decision, command, payload);
        Ok(Some((decision, faults)))
    }

    /// Queue the request for every peer, if the core says so, in the space that it reserved. A request
    /// that lost its space at its deadline takes it again if there is room: the clock can go back.
    fn relay(
        &self,
        state: &mut State,
        decision: &mut Decision,
        command: &Command,
        payload: Option<Zeroizing<Vec<u8>>>,
    ) {
        if decision.relay {
            let payload = payload.expect("an oversize request is never relayed");
            let hold = state.unfinished.get_mut(&command.nonce);
            let Some((id, held)) = hold.map(|hold| (hold.id, std::mem::take(&mut hold.relay))) else {
                decision.relay = false;
                return;
            };
            if held == 0 && state.outbox() + self.fan_out(payload.len()) > RELAYS {
                decision.relay = false;
                return;
            }
            self.queue(state, "request", id, payload, command.expiry);
        }
    }

    /// Decode the package and collect every fact the policy core decides on. Nothing is returned
    /// for a PSBT that does not decode.
    fn examine(&self, req: &Request, command: &mut Command) -> Option<Package> {
        let vault = &self.checked.vault.script;
        let decode = |encoded| Spend::decode(encoded, vault).ok();
        let mut package = Package {
            primary: decode(req.primary())?,
            escape: match req.escape() {
                Some(encoded) => Some(decode(encoded)?),
                None => None,
            },
            primary_faults: vec![],
            escape_faults: vec![],
            young: vec![],
            grounded: false,
        };
        let commitment = |spend: &Spend| {
            hex::encode(spend.commitment(&self.checked.wallet, req.expiry(), req.policy_version()))
        };
        let Package {
            primary,
            escape,
            primary_faults,
            escape_faults,
            young,
            grounded,
        } = &mut package;
        command.id = commitment(primary);
        command.coins = outpoints(primary);
        command.fee = primary.fee;
        command.size = primary.upper_vsize(vault);
        if let Some(escape) = &escape {
            command.escape = commitment(escape);
            command.escape_coins = outpoints(escape);
            command.escape_amount = self.escape_amount(escape);
            command.vault_amount = escape
                .prevouts
                .iter()
                .fold(0, |sum, out| sum.saturating_add(out.amount));
        }
        let inputs = |spend: &Spend| spend.tx.inputs.len() as u64;
        let refs = escape.as_ref().map_or(0, inputs);
        let bytes = escape.as_ref().map_or(0, Spend::retained_bytes);
        let records = u64::from(escape.is_some());
        command.history = policy_ffi::rev5::History {
            records,
            refs,
            entries: 1 + records,
            edges: inputs(primary) + refs,
            bytes: primary.retained_bytes() + bytes,
        };
        // The index holds the exact text of both fields beside a fixed row.
        let text = req.primary().len() + req.escape().unwrap_or_default().len();
        command.key_bytes = 256 + text as u64;
        if command.subordinated {
            return Some(package);
        }
        #[cfg(test)]
        drills::in_preflight();
        let coins = |spend: &Spend| {
            if command.refresh {
                refresh_coins(&self.rpc, &spend.tx.inputs)
            } else {
                spend_coins(&self.rpc, &spend.tx.inputs)
            }
        };
        let Ok(primary_coins) = coins(primary) else {
            return Some(package);
        };
        let Ok(escape_coins) = escape.as_ref().map(coins).transpose() else {
            return Some(package);
        };
        command.present = true;
        let rules = Rules {
            vault,
            hot: &self.checked.hot,
            escape: &self.checked.escape,
        };
        let role = if command.refresh {
            Role::Refresh
        } else {
            Role::Spend
        };
        let verdict = primary.check(role, &rules, &primary_coins);
        command.hot_charge = verdict.hot_charge;
        command.early = verdict.early.as_ref().map(|finding| finding.violation);
        command.late = verdict.late.map(|finding| finding.violation);
        *primary_faults = verdict.early.map_or_else(Vec::new, |finding| finding.items);
        if let (Some(escape), Some(coins)) = (escape, escape_coins) {
            *grounded = coins.iter().all(|coin| coin.output.is_some());
            let verdict = escape.check(Role::Escape, &rules, &coins);
            let capped = verdict.hot_charge > self.manifest.hot_max_per_tx;
            command.escape_violation = verdict
                .early
                .as_ref()
                .map(|finding| finding.violation)
                .or(capped.then_some(Violation::HotBudget))
                .or(verdict.late.map(|finding| finding.violation));
            *escape_faults = verdict.early.map_or_else(Vec::new, |finding| finding.items);
        }
        if command.refresh {
            let ages: Vec<_> = primary_coins
                .iter()
                .map(|coin| coin.age.unwrap_or(0))
                .collect();
            command.age = ages.iter().copied().min().unwrap_or(0);
            *young = (0..ages.len())
                .filter(|index| ages[*index] < self.manifest.refresh_min_interval_secs)
                .map(|index| Item {
                    output: false,
                    index,
                    code: "REFRESH_TOO_SOON",
                })
                .collect();
        }
        Some(package)
    }

    fn escape_amount(&self, spend: &Spend) -> u64 {
        spend
            .tx
            .outputs
            .iter()
            .filter(|output| self.checked.escape.contains(&output.script_pubkey))
            .fold(0, |sum, output| sum.saturating_add(output.amount))
    }

    fn channel(&self, body: &[u8], member: Option<u16>) -> Result<Reply> {
        if self.poisoned() {
            return Ok(Reply::error(500, "channel task failed unexpectedly"));
        }
        let envelope = match Envelope::parse(body) {
            Ok(envelope) => envelope,
            Err(reason) => return Ok(Reply::rejected(reason)),
        };
        let sender = envelope.sender_node_id;
        let reject = |reason| Ok(Reply::rejected(reason));
        if body.len() > self.manifest.max_msg_bytes {
            return reject("OVERSIZED_BODY");
        }
        if envelope.protocol_version != REVISION {
            return reject("BAD_PROTOCOL_VERSION");
        }
        if envelope.wallet_id != self.manifest.wallet_id {
            return reject("WRONG_WALLET");
        }
        if envelope.manifest_hash != self.manifest.manifest_hash {
            return reject("WRONG_MANIFEST");
        }
        if envelope.recipient_node_id != self.local {
            return reject("WRONG_RECIPIENT");
        }
        let Some(key) = self
            .checked
            .channel_keys
            .get(usize::from(sender))
            .filter(|_| sender != self.local)
        else {
            return reject("UNKNOWN_SENDER");
        };
        if member.is_some_and(|member| member != sender) {
            return reject("UNKNOWN_SENDER");
        }
        let der = envelope.signature().unwrap_or_default();
        if !verify(key, &envelope.digest()?, &der) {
            return reject("BAD_CHANNEL_SIG");
        }
        let mut command = self.command("channel");
        command.peer = Some(sender);
        command.nonce = envelope.nonce.clone();
        command.timestamp = envelope.timestamp;
        let decision = {
            let mut state = self.state();
            if self.poisoned() {
                return Ok(Reply::error(500, "channel task failed unexpectedly"));
            }
            let decision = state.apply(&command, true)?;
            if decision.code != "channel_quota" {
                // The core keeps its own high-water after every ruling but this one.
                state.channel_water = state.channel_water.max(command.now);
            }
            if decision.code == "stale" {
                let water = state.channel_water;
                state.alerts.stale(sender, envelope.timestamp, water);
            }
            decision
        };
        let stale = match decision.code.as_str() {
            "stale" => {
                if envelope.msg_type != "request" {
                    return reject("STALE_TIMESTAMP");
                }
                true
            }
            "channel_replay" => return reject("REPLAYED_NONCE"),
            "channel_quota" => {
                return Ok(Reply::limited(30));
            }
            "ok" => false,
            _ => return reject("MALFORMED_JSON"),
        };
        if !matches!(envelope.msg_type.as_str(), "request" | "partial") {
            return reject("UNKNOWN_MSG_TYPE");
        }
        let invalid = if stale {
            "STALE_TIMESTAMP"
        } else {
            "MALFORMED_PAYLOAD"
        };
        let payload = match envelope.payload() {
            Ok(payload) => payload,
            Err(_) => return reject(invalid),
        };
        if envelope.msg_type == "request" {
            let request = match Request::parse(&payload) {
                Ok(request) => request,
                Err(_) => return reject(invalid),
            };
            match request.padded(self.manifest.max_msg_bytes.min(policy_fed::rev5::MAX_BODY)) {
                Ok(expected) if expected.as_slice() == payload.as_slice() => {
                    self.request(&request, Some(sender), stale)
                }
                _ => reject(invalid),
            }
        } else {
            match Partial::parse(&payload) {
                Ok(partial) => self.partial(sender, partial),
                Err(reason) => reject(reason),
            }
        }
    }

    fn partial(&self, sender: u16, message: Partial) -> Result<Reply> {
        let reject = |reason| Ok(Reply::rejected(reason));
        if message.wallet_id != self.manifest.wallet_id {
            return reject("PAYLOAD_WALLET_MISMATCH");
        }
        if message.signer_node_id != sender {
            return reject("SIGNER_MISMATCH");
        }
        if message.sighash_type != 1 {
            return reject("WRONG_SIGHASH_TYPE");
        }
        let mut state = self.state();
        let Some(candidate) = state.candidates.get_mut(&message.commitment_id) else {
            return Ok(Reply::json(409, json!({"status": "UNKNOWN_CANDIDATE"})));
        };
        if message.txid != candidate.spend.tx.txid_display_hex() {
            return reject("WRONG_TXID");
        }
        if message.user_sig_hash != hex::encode(candidate.spend.user_hash()) {
            return reject("WRONG_USER_SIG_HASH");
        }
        let input = message.input as usize;
        let Some(digest) = candidate.spend.digests.get(input) else {
            return reject("WRONG_INPUT");
        };
        let der = canonical_der(&message.partial_sig).unwrap_or_default();
        if !verify(
            &self.checked.signing_keys[usize::from(sender)],
            digest,
            &der,
        ) {
            return reject("BAD_PARTIAL_SIG");
        }
        if let std::collections::btree_map::Entry::Vacant(slot) =
            candidate.partials[input].entry(sender)
        {
            slot.insert(der);
            state.authority_changed();
        }
        Ok(Reply::accepted())
    }

    fn observe(&self, route: Route) -> Result<Reply> {
        if route == Route::Health {
            return Ok(Reply::json(200, json!(self.health())));
        }
        let mut state = self.state();
        if route == Route::Pending && self.poisoned() {
            return Ok(Reply::error(500, "pending query failed unexpectedly"));
        }
        let command = self.command("tick");
        let decision = state.apply(&command, true)?;
        Ok(match route {
            Route::Pending => {
                let mut pending = decision.pending;
                pending.sort();
                Reply::json(200, json!({"pending": pending}))
            }
            Route::Events(since) => Reply::json(200, state.alerts.since(since)),
            _ => Reply::empty(500),
        })
    }
}

/// Where the acceptance of this request's exact bytes and commitment context is kept.
fn acceptance_index(req: &Request) -> [u8; 32] {
    let mut index = vec![u8::from(req.escape().is_none())];
    index.extend(req.expiry().to_le_bytes());
    index.extend(req.policy_version().to_le_bytes());
    index.extend((req.primary().len() as u64).to_le_bytes());
    index.extend(req.primary().as_bytes());
    index.extend(req.escape().unwrap_or_default().as_bytes());
    tagged_hash("btc-policy/vault-node/acceptance/v0", &index)
}

fn outpoints(spend: &Spend) -> Vec<String> {
    spend
        .tx
        .inputs
        .iter()
        .map(|coin| format!("{}:{}", display_prev(coin), coin.prev_vout))
        .collect()
}

/// A decoded request with every item that failed the checks which name items (`API-25`).
struct Package {
    primary: Spend,
    escape: Option<Spend>,
    primary_faults: Vec<Item>,
    escape_faults: Vec<Item>,
    young: Vec<Item>,
    /// The chain confirmed the value of every Escape input.
    grounded: bool,
}

impl Package {
    /// The `faults` member for the check that decided, if that check has items.
    fn faults(&self, code: &str) -> Option<Value> {
        const LIMIT: usize = 32;
        let (tx, items) = match code {
            "refresh_age" => ("refresh", &self.young),
            "consistency" | "prevout" | "ownership" | "replacement" | "destination" | "change" => {
                let role = if self.escape.is_some() {
                    "spend"
                } else {
                    "refresh"
                };
                (role, &self.primary_faults)
            }
            _ if code.starts_with("escape:") => ("escape", &self.escape_faults),
            _ => return None,
        };
        let entries: Vec<_> = items
            .iter()
            .take(LIMIT)
            .map(|item| {
                let place = if item.output { "output" } else { "input" };
                json!({place: item.index, "code": item.code})
            })
            .collect();
        (!entries.is_empty())
            .then(|| json!({"tx": tx, "entries": entries, "truncated": items.len() > LIMIT}))
    }
}

fn refusal(reason: &str, faults: Option<Value>) -> Reply {
    let (role, reason) = match reason.strip_prefix("escape:") {
        Some(reason) => ("escape:", reason),
        None => ("", reason),
    };
    let (code, check) = match reason {
        "lockdown" => ("FRAUD_SUSPECTED", "lockdown"),
        "coordinator" => ("COORD_AUTH_INVALID", "coord_sig"),
        "version" => ("PSBT_INCONSISTENT", "policy_version"),
        "nonce" => ("COORD_AUTH_INVALID", "coord_nonce"),
        "replay" => ("NONCE_REPLAYED", "coord_nonce"),
        "nonce_capacity" => ("COORD_NONCE_CAPACITY", "coord_nonce_capacity"),
        "expiry" => ("COMMITMENT_EXPIRED", "commitment_expiry"),
        "horizon" => ("EXPIRY_TOO_SHORT", "delivery_horizon"),
        "schedule" => ("EXPIRY_TOO_SHORT", "commitment_expiry"),
        "pin" => ("BAD_PIN", "pin"),
        "pin_budget" => ("BAD_PIN", "pin_attempt_budget"),
        "sighash" => ("BAD_SIGHASH", "user_signature"),
        "user_signature" => ("USER_SIG_INVALID", "user_signature"),
        "preflight" | "prevout" => ("PSBT_INCONSISTENT", "prevout_ground_truth"),
        "ownership" => ("UNKNOWN_INPUT", "input_ownership"),
        "replacement" => ("UNKNOWN_INPUT", "replacement_inputs"),
        "destination" => ("DEST_NOT_ALLOWED", "destination_allowlist"),
        "change" => ("CHANGE_NOT_DERIVABLE", "verified_change"),
        "fee" => ("FEE_EXCEEDS_CAP", "fee_cap"),
        "hot_tx" => ("HOT_BUDGET_EXCEEDED", "hot_budget"),
        "hot_window" | "hot_ledger" => ("HOT_VELOCITY_EXCEEDED", "hot_budget_velocity"),
        "class" => ("PSBT_INCONSISTENT", "transaction_class"),
        "identity" => ("PSBT_INCONSISTENT", "candidate_identity"),
        "capacity" => ("CANDIDATE_CAPACITY", "candidate_registry_capacity"),
        "history" => ("HISTORY_CAPACITY", "retained_history_capacity"),
        "outbox" => ("HISTORY_CAPACITY", "relay_outbox_capacity"),
        "subordinated" => ("REFRESH_SUBORDINATED", "refresh_subordination"),
        "refresh_age" => ("REFRESH_TOO_SOON", "refresh_min_interval"),
        "refresh_fee" => ("REFRESH_FEE_EXCEEDS_CAP", "refresh_fee_cap"),
        _ => ("PSBT_INCONSISTENT", "psbt_consistency"),
    };
    let detail = match reason {
        "lockdown" => "funds quarantined by policy",
        "coordinator" => "coordinator signature did not verify",
        "pin_budget" => "PIN attempt budget exhausted",
        "hot_ledger" => "Hot reservation capacity of 4096 entries reached",
        "identity" => "commitment belongs to a resident pair",
        "history" => "retained history reservation unavailable",
        "outbox" => "relay outbox reservation unavailable",
        _ => "validation failed",
    };
    let mut body = json!({"code": code, "check": format!("{role}{check}"), "detail": detail});
    if let Some(faults) = faults {
        body["faults"] = faults;
    }
    Reply::json(200, json!({"refusal": body}))
}

impl http::Service for Arc<Runtime> {
    fn channel_bound(&self) -> usize {
        self.manifest.max_msg_bytes.min(policy_fed::rev5::MAX_BODY)
    }

    fn admit(&self, route: Route) -> std::result::Result<Option<Permit>, Reply> {
        if route == Route::Channel && self.poisoned() {
            return Err(Reply::error(500, "channel task failed unexpectedly"));
        }
        let (permits, busy) = match route {
            Route::Channel => (&self.channel_permits, Reply::limited(1)),
            Route::Pending => (
                &self.pending_permits,
                Reply::error(429, "pending query already in progress"),
            ),
            // A signing request takes its permit once its body has parsed (`API-4`).
            Route::Sign | Route::Health | Route::Events(_) => return Ok(None),
        };
        permits.try_take().map(Some).ok_or(busy)
    }

    fn handle(&self, member: Option<u16>, route: Route, body: Zeroizing<Vec<u8>>) -> Reply {
        let response = match route {
            Route::Sign => self.sign(body),
            Route::Channel => self.channel(&body, member),
            Route::Health | Route::Pending | Route::Events(_) => self.observe(route),
        };
        response.unwrap_or_else(|_| Reply::empty(500))
    }
}

impl Runtime {
    /// Send what is due to one peer. False when the peer could not be reached.
    fn send_pass(&self, peer: u16) -> bool {
        let work = {
            let mut state = self.state();
            self.expire(&mut state);
            state
                .sends
                .iter()
                .filter(|job| job.peer == peer && job.due <= Instant::now())
                .take(8)
                .map(|job| {
                    (
                        job.id,
                        job.kind,
                        job.hold,
                        job.body.clone(),
                        job.until,
                    )
                })
                .collect::<Vec<_>>()
        };
        for (id, kind, hold, body, deadline) in work {
            if wall() > deadline || self.poisoned() {
                break;
            }
            let Ok(nonce) = random::<16>() else {
                break;
            };
            let mut envelope = Envelope {
                msg_type: kind.into(),
                protocol_version: REVISION,
                wallet_id: self.manifest.wallet_id.clone(),
                manifest_hash: self.manifest.manifest_hash.clone(),
                sender_node_id: self.local,
                recipient_node_id: peer,
                payload_b64: STANDARD.encode(body.as_slice()),
                nonce: hex::encode(nonce),
                timestamp: wall(),
                channel_sig: String::new(),
            };
            let Ok(encoded) = envelope.sign(&self.held.channel) else {
                break;
            };
            let answer = self.deliver(peer, &encoded, deadline, &|| {
                self.sent(&mut self.state(), hold);
            });
            let result = answer
                .as_ref()
                .map(|(status, body)| (*status, body["status"].as_str()));
            let delivered = matches!(
                result,
                Some((200, Some("ACCEPTED")) | (400, Some("REJECTED")))
            );
            // A peer that answers but is not ready names its own delay, or gets the usual one.
            let later = match result {
                Some((409, Some("UNKNOWN_CANDIDATE"))) => Some(RETRY),
                Some((429, Some("RATE_LIMITED"))) => {
                    let secs = answer
                        .as_ref()
                        .and_then(|(_, body)| body["retry_after_secs"].as_u64());
                    Some(Duration::from_secs(secs.unwrap_or(1).clamp(1, 60)))
                }
                _ => None,
            };
            let mut state = self.state();
            if self.poisoned() {
                break;
            }
            if matches!(self.network, Network::Routable { .. }) {
                let link = &self.links[usize::from(peer)];
                let answered = delivered || later.is_some();
                link.unanswered.store(!answered, Ordering::Relaxed);
                if answered {
                    link.failing_since.store(0, Ordering::Release);
                }
            }
            if delivered {
                state.sends.retain(|job| job.id != id);
            } else if let Some(delay) = later {
                if let Some(job) = state.sends.iter_mut().find(|job| job.id == id) {
                    job.due = Instant::now() + delay;
                }
            } else {
                return false;
            }
        }
        true
    }

    /// Wait for work that is due to this peer, for one retry interval at most.
    fn await_work(&self, peer: u16) {
        let _ = self
            .changed
            .wait_timeout_while(self.state(), RETRY, |state| {
                let now = Instant::now();
                !state
                    .sends
                    .iter()
                    .any(|job| job.peer == peer && job.due <= now)
            });
    }

    /// `API-26`: each host name of a peer is tried once at the start, on a thread of its own, so that a
    /// name that gives nothing delays nothing.
    fn look_up(&self, peer: u16) {
        if let Network::Routable { .. } = self.network {
            let mut names = BTreeSet::new();
            for endpoint in &self.manifest.nodes[usize::from(peer)].transport_endpoints {
                if !names.insert(transport::host(endpoint)) {
                    continue;
                }
                let deadline = Instant::now() + NET_TIMEOUT;
                if let Ok(found) = transport::resolve(endpoint, deadline, || self.poisoned()) {
                    self.places.learn(peer, endpoint, &found);
                }
            }
        }
    }

    fn deliver(
        &self,
        peer: u16,
        body: &[u8],
        until: u64,
        started: &dyn Fn(),
    ) -> Option<(u16, Value)> {
        let index = usize::from(peer);
        let deadline = send_deadline(until)?;
        let Network::Routable { tls, .. } = &self.network else {
            let Network::Loopback(peers) = &self.network else {
                unreachable!()
            };
            return peers[index]
                .iter()
                .find_map(|addr| http::post_plain(*addr, deadline, body, started));
        };
        for endpoint in &self.manifest.nodes[index].transport_endpoints {
            if self.poisoned() || transport::remaining(deadline).is_err() {
                break;
            }
            let Ok(addresses) = transport::resolve(endpoint, deadline, || self.poisoned()) else {
                continue;
            };
            self.places.learn(peer, endpoint, &addresses);
            for addr in addresses {
                let answer = (|| {
                    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None).ok()?;
                    {
                        let mut state = self.state();
                        if self.poisoned() || transport::remaining(deadline).is_err() {
                            return None;
                        }
                        // Register before connect sends its first packet.
                        state.outbound.insert(peer, socket.try_clone().ok()?.into());
                        transport::start_connect(&socket, addr).ok()?;
                    }
                    let mut stream =
                        transport::finish_connect(socket, deadline, || self.poisoned()).ok()?;
                    let mut conn =
                        ClientConnection::new(tls.peers[index].clone(), addr.ip().into()).ok()?;
                    conn.complete_io(&mut stream).ok()?;
                    let mut stream = StreamOwned::new(conn, stream);
                    let (status, reply) =
                        http::post(&mut stream, endpoint, "/channel", false, body, started)?;
                    Some((status, serde_json::from_slice(&reply).ok()?))
                })();
                let mut state = self.state();
                state.outbound.remove(&peer);
                if self.poisoned() {
                    return None;
                }
                if answer.is_some() {
                    return answer;
                }
            }
        }
        None
    }

    /// The network has this transaction. `sent` also says that this guardian sent it. Every other
    /// Hot spend or Refresh of its coins is defeated for good, even if the network loses it again
    /// (`SPN-33`). A replacement accepted after that stays open until a confirmation defeats it.
    fn settle(&self, state: &mut State, id: &str, kind: &str, confirmed: bool) -> Result<()> {
        let Some(known) = state.candidates.get(id) else {
            return Ok(());
        };
        let recorded = if confirmed {
            known.confirmed
        } else {
            // The watchtower can settle a spend before its sender records the send.
            known.settled && kind != "sent"
        };
        if recorded {
            return Ok(());
        }
        let txid = known.spend.tx.txid_display_hex();
        let coins = outpoints(&known.spend).into_iter();
        let spent = coins.map(|coin| (coin, txid.clone())).collect();
        self.defeat(state, &spent)?;
        self.mark_settled(state, id, kind)?;
        if let Some(candidate) = state.candidates.get_mut(id) {
            candidate.confirmed |= confirmed;
        }
        Ok(())
    }

    /// End each open Hot spend and Refresh of a spent coin. `spent` pairs each coin with the
    /// transaction that took it.
    fn defeat(&self, state: &mut State, spent: &BTreeMap<String, String>) -> Result<()> {
        let ended: Vec<_> = state
            .candidates
            .iter()
            .filter(|(_, candidate)| !candidate.is_escape && !candidate.settled)
            .filter_map(|(id, candidate)| {
                let coins = outpoints(&candidate.spend);
                let by = coins.iter().find_map(|coin| spent.get(coin))?;
                Some((id.clone(), *by != candidate.spend.tx.txid_display_hex()))
            })
            .collect();
        for (id, rival) in ended {
            self.mark_settled(state, &id, "settle")?;
            if let Some(candidate) = state.candidates.get_mut(&id).filter(|_| rival) {
                candidate.refuse(&id, "defeated");
            }
        }
        Ok(())
    }

    fn mark_settled(&self, state: &mut State, id: &str, kind: &str) -> Result<()> {
        let mut cmd = self.command(kind);
        cmd.id = id.into();
        state.apply(&cmd, true)?;
        if let Some(candidate) = state.candidates.get_mut(id) {
            candidate.settled = true;
        }
        Ok(())
    }

    fn release_pass(&self, mempool: &mut MempoolRead) -> Result<()> {
        let spends = std::mem::take(&mut *self.spends.lock().expect("vault spends"));
        self.record(&spends, None)?;
        let (locked, work, observe) = {
            let mut state = self.state();
            let now = wall();
            let kept = state.kept;
            let decision = state.apply(&self.command("tick"), true)?;
            if self.poisoned() {
                return Ok(());
            }
            // Ask the core before spending any backend time on an Escape. Amounts and the
            // current view are checked again at assembly and at the final fence.
            let due = |engine: &Engine, id: &str| {
                let mut command = self.command("release");
                command.id = id.into();
                command.present = true;
                engine
                    .step(&command, false)
                    .is_ok_and(|answer| answer.code == "release")
            };
            state.acceptance_keys.retain(|_, keys| {
                keys.retain(|key| now <= key.expires);
                !keys.is_empty()
            });
            let State {
                engine, candidates, ..
            } = &mut *state;
            candidates.retain(|id, candidate| {
                if !candidate.is_escape && !candidate.settled && candidate.expires < now {
                    candidate.refuse(id, "closed");
                }
                candidate.tell(id);
                // A decision after the cutoff can have moved a window past that time (`DUR-20`).
                now <= candidate.expires.saturating_add(kept)
                    || (candidate.is_escape && due(engine, id))
            });
            let (mut work, mut observe) = (Vec::new(), Vec::new());
            for (id, candidate) in &state.candidates {
                if candidate.is_escape != decision.locked_down || now < candidate.release_after {
                    continue;
                }
                let ready = if candidate.is_escape {
                    due(&state.engine, id)
                } else {
                    !candidate.settled && now <= candidate.expires
                };
                if ready {
                    work.push((id.clone(), Arc::clone(&candidate.spend)));
                } else if candidate.is_escape && !candidate.settled && now <= candidate.expires {
                    observe.push((id.clone(), candidate.spend.tx.txid_display_hex()));
                }
            }
            if decision.locked_down {
                // The core decides by holder quorum and by the Duress bit of every Carrier of the
                // pair. Take all its due Escapes before this pass releases or settles one.
                for (id, _) in &work {
                    if let Some(material) = state.escape_history.get_mut(id) {
                        material.selected = true;
                    }
                }
            }
            (decision.locked_down, work, observe)
        };
        let mut failure = None;
        for (id, spend) in work {
            // Lockdown ends the ordinary work at once, so that it holds up no Escape that is due.
            if self.poisoned() || self.locked.load(Ordering::Acquire) != locked {
                break;
            }
            if let Err(error) = self.release_one(&id, &spend, locked) {
                failure.get_or_insert(error);
            }
        }
        if !self.poisoned() {
            self.settle_non_due(mempool, observe)?;
        }
        failure.map_or(Ok(()), Err)
    }

    /// A non-due Escape can still remove its paired Hot spend from /pending. The watchtower
    /// records confirmations. Check mempool visibility one at a time on a separate connection.
    fn settle_non_due(
        &self,
        mempool: &mut MempoolRead,
        observe: Vec<(String, String)>,
    ) -> Result<()> {
        if let Some((id, call)) = &mut mempool.call {
            let Some(reply) = call.poll() else {
                return Ok(());
            };
            if reply.is_ok() && observe.binary_search_by(|(key, _)| key.cmp(id)).is_ok() {
                self.settle(&mut self.state(), id, "settle", false)?;
            }
            mempool.call = None;
            return Ok(());
        }
        let next = observe.partition_point(|(id, _)| id <= &mempool.last);
        if let Some((id, txid)) = observe.get(next).or_else(|| observe.first()) {
            mempool.last.clone_from(id);
            mempool.call = Some((
                id.clone(),
                self.rpc
                    .call_quick("getmempoolentry", json!([txid]), MAX_RPC_RESPONSE_BYTES),
            ));
        }
        Ok(())
    }

    fn release_one(&self, id: &str, spend: &Arc<Spend>, locked: bool) -> Result<()> {
        let txid = spend.tx.txid_display_hex();
        let pinned = {
            let state = self.state();
            let role = state
                .authorized
                .get(&txid)
                .map_or(if locked { Role::Escape } else { Role::Spend }, |row| {
                    row.role
                });
            Pinned {
                epoch: state.authority_epoch,
                target: Arc::clone(spend),
                history: state.authorized.clone(),
                escape_history: state.escape_history.clone(),
                cache: if locked {
                    self.vault.lock().expect("vault cache").clone()
                } else {
                    None
                },
                role,
            }
        };
        let vault = &self.checked.vault.script;
        let mut view = View::prepare(&self.rpc, pinned, &vault.script_pubkey, || {
            !self.poisoned() && self.locked.load(Ordering::Acquire) == locked
        })?;
        let mut command = self.command("release");
        command.id = id.into();
        command.present = true;
        if view.presence != Presence::Absent {
            let mut state = self.state();
            if self.view_matches(
                &state,
                id,
                &view,
                self.vault.lock().expect("vault cache").as_ref(),
            ) {
                let confirmed = view.presence == Presence::Confirmed;
                self.settle(&mut state, id, "settle", confirmed)?;
            }
            return Ok(());
        }
        command.fee = spend.fee;
        command.resident = view.resident().map(|old| Resident {
            refresh: old.role == Role::Refresh,
            coins: outpoints(&old.spend),
            fee: old.spend.fee,
        });
        if locked {
            let Some(amount) = view.amount else {
                return Ok(());
            };
            command.vault_amount = amount;
            command.escape_amount = self.escape_amount(spend);
            // The sealed floor at the largest size is the only fee test before the witness, on every
            // guardian alike: a peer can finalize and export with this partial (`DUR-37`).
            command.size = spend.upper_vsize(vault);
        }
        let Some(tx) = self.assemble(id, spend, &command, &mut view)? else {
            return Ok(());
        };
        let raw = hex::encode(tx.serialize_wire());
        let vsize = (3 * tx.serialize_legacy().len() + raw.len() / 2).div_ceil(4) as u64;
        if locked {
            // The core tests the floor again at the handoff, now at the exact size.
            command.size = vsize;
        }
        let (fresh, delivery) = view.refresh(&self.rpc, || {
            let verdict = acceptance(&self.rpc, &txid, &raw)?;
            let export = locked && self.operator.is_some() && verdict == Acceptance::BelowFee;
            Ok((verdict, export && self.below_floor(command.fee, vsize)))
        })?;
        match delivery {
            // The backend's own verdict comes first, whatever the signed fee is.
            (Acceptance::Accepted, _) => {
                let fenced = self.fence(&command, &view, &fresh, false)?;
                if fenced.map(drop).is_some() && self.rpc.send_raw_transaction(&raw).is_ok() {
                    self.settle(&mut self.state(), id, "sent", false)?;
                }
            }
            (_, true) => {
                command.kind = "export".into();
                self.export(id, &tx, raw, vsize, &command, (&view, &fresh))?;
            }
            // Another guardian can have sent it since the view. Only a view that still holds
            // makes this the backend's own refusal.
            _ if view.matches(&fresh) => {
                if let Some(candidate) = self.state().candidates.get_mut(id) {
                    candidate.refuse(id, "backend");
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether this fee is below the standalone requirement, read now, at this exact size
    /// (`WTC-15`). A failed reading is no evidence for an export.
    fn below_floor(&self, fee: u64, vsize: u64) -> bool {
        standalone_rate(&self.rpc)
            .is_ok_and(|rate| u128::from(fee) * 1000 < u128::from(vsize) * u128::from(rate))
    }

    fn view_matches(
        &self,
        state: &State,
        id: &str,
        view: &View,
        cache: Option<&Arc<Cache>>,
    ) -> bool {
        state.authority_epoch == view.pinned.epoch
            && state
                .candidates
                .get(id)
                .is_some_and(|candidate| Arc::ptr_eq(&candidate.spend, &view.pinned.target))
            && view
                .pinned
                .cache
                .as_ref()
                .is_none_or(|pinned| cache.is_some_and(|current| Arc::ptr_eq(pinned, current)))
    }

    /// Linearize the handoff against the exact local bindings of the fresh closed bracket.
    fn fence(
        &self,
        command: &Command,
        view: &View,
        fresh: &Fresh,
        write: bool,
    ) -> Result<Option<(MutexGuard<'_, State>, u64)>> {
        let mut state = self.state();
        let cache = self.vault.lock().expect("vault cache");
        if !view.matches(fresh) || !self.view_matches(&state, &command.id, view, cache.as_ref()) {
            return Ok(None);
        }
        let mut current = command.clone();
        self.stamp(&mut current);
        let decision = state.apply(&current, write)?;
        Ok((!self.poisoned() && decision.code == command.kind)
            .then_some((state, decision.release_until)))
    }

    /// Hand a below-relay-fee Escape to the provisioned escape operator (`DUR-38`). An export is
    /// neither a broadcast nor a settlement, so the candidate stays due.
    fn export(
        &self,
        id: &str,
        tx: &BitcoinTx,
        raw: String,
        vsize: u64,
        command: &Command,
        (view, fresh): (&View, &Fresh),
    ) -> Result<()> {
        let Some(operator) = &self.operator else {
            return Ok(());
        };
        let waits = |state: &State| {
            state
                .candidates
                .get(id)
                .is_none_or(|candidate| wall() < candidate.export_after)
        };
        match self.fence(command, view, fresh, false)? {
            Some((state, _)) if !waits(&state) => {}
            _ => return Ok(()),
        }
        let parent = Parent {
            vsize,
            fee: command.fee,
            outputs: tx
                .outputs
                .iter()
                .enumerate()
                .filter(|(_, output)| self.checked.escape.contains(&output.script_pubkey))
                .map(|(index, output)| (index, output.amount))
                .collect(),
            hex: raw,
        };
        if parent.outputs.is_empty() {
            return Ok(());
        }
        let txid = tx.txid_display_hex();
        let endpoint = &operator.link.endpoint;
        let deadline = Instant::now() + Duration::from_secs(2);
        let session = Session::new(&operator.link, &self.manifest.wallet_id, &txid)?;
        let connection = transport::resolve(endpoint, deadline, || false)
            .ok()
            .and_then(|found| found.first().copied())
            .and_then(|addr| {
                let wait = transport::remaining(deadline).ok()?;
                let stream = TcpStream::connect_timeout(&addr, wait).ok()?;
                Some((addr, DeadlineSocket::new(stream, deadline).ok()?))
            });
        let Some((addr, mut socket)) = connection else {
            return Ok(());
        };
        let send = || {
            // Recheck the exact parent after the handshake and the operator proof.
            let (fresh, eligible) = view
                .refresh(&self.rpc, || {
                    let verdict = acceptance(&self.rpc, &txid, &parent.hex)?;
                    Ok(verdict == Acceptance::BelowFee
                        && self.below_floor(parent.fee, parent.vsize))
                })
                .ok()?;
            if !eligible {
                return None;
            }
            let (state, until) = self.fence(command, view, &fresh, true).ok()??;
            drop(state);
            send_deadline(until)
        };
        let delivery = match &operator.tls {
            None => converse(
                &mut socket,
                session,
                endpoint,
                &parent,
                send,
                |socket, until| {
                    socket.set_deadline(until);
                },
            ),
            Some(config) => {
                let mut conn = ClientConnection::new(config.clone(), addr.ip().into())
                    .map_err(|err| err.to_string())?;
                if conn.complete_io(&mut socket).is_err() || conn.is_handshaking() {
                    return Ok(());
                }
                let mut stream = StreamOwned::new(conn, socket);
                converse(
                    &mut stream,
                    session,
                    endpoint,
                    &parent,
                    send,
                    |stream, until| {
                        stream.sock.set_deadline(until);
                    },
                )
            }
        };
        let Some(delivery) = delivery else {
            return Ok(());
        };
        log::OUT.say(format!(
            "escape_export recipient {} txid {txid} {delivery:?}",
            operator.link.recipient
        ));
        if delivery == Delivery::Delivered {
            if let Some(candidate) = self.state().candidates.get_mut(id) {
                candidate.export_after = wall() + 10;
            }
        }
        Ok(())
    }

    fn assemble(
        &self,
        id: &str,
        spend: &Spend,
        command: &Command,
        view: &mut View,
    ) -> Result<Option<BitcoinTx>> {
        let mut state = self.state();
        let cache = self.vault.lock().expect("vault cache");
        if !self.view_matches(&state, id, view, cache.as_ref()) {
            return Ok(None);
        }
        let Some(candidate) = state.candidates.get(id) else {
            return Ok(None);
        };
        let initiate = !candidate.released;
        // `DUR-29`: without room for every partial this pass authorizes none, and a later one can.
        self.expire(&mut state);
        let partials = spend.digests.len() * self.fan_out(PARTIAL_LENGTH);
        if initiate && state.outbox() + partials > OUTBOX {
            if let Some(candidate) = state.candidates.get_mut(id) {
                candidate.refuse(id, "outbox");
            }
            return Ok(None);
        }
        let mut current = command.clone();
        self.stamp(&mut current);
        let decision = state.apply(&current, initiate)?;
        view.pinned.epoch = state.authority_epoch;
        drop(cache);
        let candidate = state
            .candidates
            .get_mut(id)
            .expect("candidate in the locked store");
        if self.poisoned() || decision.code != "release" {
            candidate.refuse(id, &decision.code);
            return Ok(None);
        }
        if initiate {
            let kind = if candidate.is_escape {
                "escape"
            } else {
                "spend"
            };
            let mut bodies = Vec::new();
            let txid = spend.tx.txid_display_hex();
            let user_hash = hex::encode(spend.user_hash());
            for (input, digest) in spend.digests.iter().enumerate() {
                let der = self.held.signing.sign(digest)?;
                let message = Partial {
                    commitment_id: id.into(),
                    wallet_id: self.manifest.wallet_id.clone(),
                    txid: txid.clone(),
                    input: input as u32,
                    signer_node_id: self.local,
                    sighash_type: 1,
                    spend_purpose: kind.into(),
                    user_sig_hash: user_hash.clone(),
                    partial_sig: hex::encode(&der),
                };
                bodies.push(message.padded()?);
                candidate.partials[input].insert(self.local, der);
            }
            candidate.released = true;
            for body in bodies {
                self.queue(&mut state, "partial", 0, body, decision.release_until);
            }
        }
        let candidate = state
            .candidates
            .get(id)
            .expect("candidate in the locked store");
        if candidate
            .partials
            .iter()
            .any(|input| input.len() < usize::from(self.manifest.t))
        {
            return Ok(None);
        }
        let mut tx = spend.tx.clone();
        for (index, input) in tx.inputs.iter_mut().enumerate() {
            let shares: Vec<_> = candidate.partials[index]
                .iter()
                .map(|(id, der)| (self.checked.signing_keys[usize::from(*id)], der.clone()))
                .collect();
            let user = &spend.user_signatures[index];
            input.witness = self
                .checked
                .vault
                .script
                .assemble_cooperative_witness(&user[..user.len() - 1], &shares, 1)
                .map_err(|err| err.to_string())?;
        }
        Ok(Some(tx))
    }
}

/// Prove both ends on one connection, then attempt the parent write on that connection.
fn converse<S: Read + Write>(
    stream: &mut S,
    mut session: Session<'_>,
    endpoint: &str,
    parent: &Parent,
    authorize: impl FnOnce() -> Option<Instant>,
    renew: impl FnOnce(&mut S, Instant),
) -> Option<Delivery> {
    let ask = session.request();
    let (status, reply) = http::post(stream, endpoint, "/session", true, &ask, &|| {})?;
    if !session.open(status, &reply) {
        return None;
    }
    let body = session.export(parent);
    let until = authorize()?;
    renew(stream, until);
    Some(session.delivery(http::post(stream, endpoint, "/export", false, &body, || {})))
}

fn routable_places(manifest: &Manifest, local: u16) -> Places {
    let others = manifest.nodes.iter().filter(|node| node.node_id != local);
    Places::routable(others.map(|node| (node.node_id, &node.transport_endpoints[..])))
}

fn assembled(held: Held, ready: Ready) -> (Arc<Runtime>, TcpListener, Workers) {
    let Ready {
        listener,
        rpc,
        startup_height,
        manifest,
        checked,
        wallet,
        network,
        operator,
        local,
        state,
        salt,
        sign_timeout,
        limits,
        workers,
    } = ready;
    let links = manifest.nodes.iter().map(|_| Link::default()).collect();
    let places = match &network {
        Network::Loopback(_) => Places::loopback(),
        Network::Routable { .. } => routable_places(&manifest, local),
    };
    let runtime = Arc::new(Runtime {
        sign_permits: Permits::new(2),
        sign_timeout,
        channel_permits: Permits::new(64),
        pending_permits: Permits::new(1),
        pin_work: Permits::new(1),
        rpc,
        startup_height,
        manifest,
        checked,
        network,
        places,
        operator,
        poisoned: Arc::clone(&state.poisoned),
        locked: Arc::clone(&state.locked),
        heartbeat: AtomicU64::new(0),
        sync: AtomicU32::new(ChainSync::default().pack()),
        wallet_serving: AtomicBool::new(false),
        links,
        limits,
        local,
        held,
        vault: Mutex::new(None),
        wallet,
        spends: Mutex::new(Vec::new()),
        state: Mutex::new(state),
        changed: Condvar::new(),
        started: Instant::now(),
        salt,
        #[cfg(test)]
        behind: AtomicU64::new(0),
    });
    (runtime, listener, workers)
}

pub(super) fn serve(held: Held, ready: Ready) -> Result<String> {
    log::take_panics();
    let _last_words = log::LastWords;
    let (runtime, listener, workers) = assembled(held, ready);
    workers.release(&runtime);
    run(runtime, &listener)
}

/// Start what needs a thread, and try again until `end` while the machine is short of them.
fn spawned<T>(name: &str, end: Instant, start: impl Fn() -> std::io::Result<T>) -> Result<T> {
    let mut trouble = Trouble::default();
    loop {
        match start() {
            Ok(started) => return Ok(started),
            Err(err) if Instant::now() >= end => {
                return Err(format!("the {name} thread did not start: {err}"));
            }
            Err(err) => trouble.wait("starting a thread", &err),
        }
    }
}

/// A start owns every worker's gate. Dropping a failed attempt disconnects them all.
struct Workers(Vec<mpsc::SyncSender<Arc<Runtime>>>);

impl Workers {
    fn prepare(manifest: &Manifest, local: u16) -> Result<Self> {
        let mut workers = Self(Vec::new());
        let end = Instant::now() + START_PATIENCE;
        spawned("log", end, log::start)?;
        // A guardian that lacks one of these, the deadline driver above all, must not serve.
        let duties: [(&str, fn(&Runtime)); 5] = [
            ("deadline", Runtime::drive_deadline),
            ("vault-coins", Runtime::refresh),
            ("vault-wallet", Runtime::import),
            ("watchtower", Runtime::watch),
            ("release", Runtime::release),
        ];
        for (name, duty) in duties {
            workers.add(name, end, duty)?;
        }
        for peer in manifest
            .nodes
            .iter()
            .map(|member| member.node_id)
            .filter(|id| *id != local)
        {
            workers.add("names", end, move |runtime| runtime.look_up(peer))?;
            workers.add("peer", end, move |runtime| loop {
                if runtime.send_pass(peer) {
                    runtime.await_work(peer);
                } else {
                    thread::sleep(RETRY);
                }
            })?;
        }
        Ok(workers)
    }

    fn add(
        &mut self,
        name: &str,
        end: Instant,
        work: impl Fn(&Runtime) + Clone + std::marker::Send + 'static,
    ) -> Result<()> {
        #[cfg(test)]
        drills::before_thread(name)?;
        let gate = spawned(name, end, || {
            let (send, gate) = mpsc::sync_channel::<Arc<Runtime>>(1);
            let work = work.clone();
            let thread = thread::Builder::new().name(name.into());
            thread.spawn(move || {
                if let Ok(runtime) = gate.recv() {
                    work(&runtime);
                }
            })?;
            Ok(send)
        })?;
        self.0.push(gate);
        Ok(())
    }

    fn release(&self, runtime: &Arc<Runtime>) {
        for worker in &self.0 {
            worker.send(Arc::clone(runtime)).expect("waiting worker");
        }
    }
}

/// Serve until the process dies. Passing listener or handler shortages keep it alive.
fn run(runtime: Arc<Runtime>, listener: &TcpListener) -> Result<String> {
    let local = runtime.local;
    log::ERR.say(
        "WARNING: Automatic Escape is unavailable until the first full scan of the vault's coins has finished"
            .into(),
    );
    log::OUT.say(format!(
        "node_id {local}\nsigning_pubkey {}\nchannel_pubkey {}\nmanifest_hash {}\nserving point reached",
        hex::encode(runtime.held.signing.public_key()),
        hex::encode(runtime.held.channel.public_key()),
        runtime.manifest.manifest_hash
    ));
    let mut trouble = Trouble::default();
    loop {
        let (stream, source) = match listener.accept() {
            Ok(arrival) => arrival,
            Err(err) => {
                trouble.wait("accepting a connection", &err);
                continue;
            }
        };
        let arrived = Instant::now();
        let Some(place) = runtime.places.assign(source.ip()) else {
            continue;
        };
        let runtime = Arc::clone(&runtime);
        let served = thread::Builder::new().spawn(move || {
            // A handler that panics on a broken policy state gives its place back too.
            let _place = place;
            match &runtime.network {
                Network::Loopback(_) => {
                    let _ = http::serve_plain(stream, arrived, &runtime);
                }
                Network::Routable {
                    tls,
                    arrivals,
                    bearer,
                } => {
                    if stream
                        .local_addr()
                        .is_ok_and(|addr| arrivals.contains(&transport::canonical(addr)))
                    {
                        if let Ok(connection) = ServerConnection::new(tls.server.clone()) {
                            let _ = http::serve_tls(
                                stream,
                                arrived,
                                connection,
                                |conn| http::Admission {
                                    caller: conn
                                        .peer_certificates()
                                        .and_then(|chain| chain.first())
                                        .map(|cert| {
                                            tls::classify(
                                                cert,
                                                &runtime.checked.hash,
                                                &runtime.checked.channel_keys,
                                                &runtime.checked.coordinator,
                                            )
                                        })
                                        .unwrap_or(Caller::Unbound),
                                    bearer: bearer.as_ref().map(|value| value.as_str()),
                                },
                                &runtime,
                            );
                        }
                    }
                }
            }
        });
        if let Err(err) = served {
            trouble.wait("starting a thread", &err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use std::io::{BufRead, BufReader};

    fn proof(role: &str, ask: &Value, answer: &str) -> String {
        let message = format!(
            "btc-policy-node escape operator v1\n{role}\n{}\n{}\n{}\n{}\n{answer}",
            ask["wallet_id"].as_str().unwrap(),
            ask["recipient"],
            ask["txid"].as_str().unwrap(),
            ask["challenge"].as_str().unwrap(),
        );
        let mut mac = Hmac::<sha2::Sha512>::new_from_slice(&[0x5a; 32]).unwrap();
        mac.update(message.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Start an escape operator that records every request and runs a callback at authentication.
    pub(super) fn operator_stub(
        role: &'static str,
        opened: impl FnOnce() + std::marker::Send + 'static,
    ) -> (SocketAddr, thread::JoinHandle<Vec<(String, Value)>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut reader = BufReader::new(listener.accept().unwrap().0);
            let mut opened = Some(opened);
            let mut seen: Vec<(String, Value)> = Vec::new();
            loop {
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    if reader.read_line(&mut head).unwrap() == 0 {
                        return seen;
                    }
                }
                // Another test can still call a port that was its own.
                if seen.is_empty() && !head.starts_with("POST /session ") {
                    reader = BufReader::new(listener.accept().unwrap().0);
                    continue;
                }
                let (_, size) = head.split_once("Content-Length: ").unwrap();
                let mut body = vec![0; size.lines().next().unwrap().parse().unwrap()];
                reader.read_exact(&mut body).unwrap();
                let body: Value = serde_json::from_slice(&body).unwrap();
                let answer = "77".repeat(32);
                let reply = if seen.is_empty() {
                    opened.take().unwrap()();
                    json!({"answer": answer, "proof": proof(role, &body, &answer)})
                } else {
                    assert_eq!(body["proof"], proof("node", &body, &answer));
                    json!({"receipt": proof("receipt", &body, &answer)})
                }
                .to_string();
                seen.push((head.lines().next().unwrap().into(), body));
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", reply.len());
                let _ = reader.get_mut().write_all((head + &reply).as_bytes());
            }
        });
        (addr, server)
    }

    fn exchange(role: &'static str, send: bool) -> (Option<Delivery>, Vec<(String, Value)>) {
        let (addr, server) = operator_stub(role, || {});
        let link = OperatorLink {
            recipient: 7,
            endpoint: addr.to_string(),
            credential: Zeroizing::new([0x5a; 32]),
            tls_key: None,
        };
        let parent = Parent {
            vsize: 200,
            fee: 100,
            outputs: vec![(0, 5_000)],
            hex: "0200".into(),
        };
        let (wallet, txid) = ("22".repeat(32), "a1".repeat(32));
        let session = Session::new(&link, &wallet, &txid).unwrap();
        let mut socket = DeadlineSocket::new(
            TcpStream::connect(addr).unwrap(),
            Instant::now() + NET_TIMEOUT,
        )
        .unwrap();
        let delivery = converse(
            &mut socket,
            session,
            &link.endpoint,
            &parent,
            || send.then(|| Instant::now() + NET_TIMEOUT),
            |_, _| {},
        );
        drop(socket);
        (delivery, server.join().unwrap())
    }

    #[test]
    fn a_parent_leaves_only_after_the_operator_proof_and_a_fresh_policy_check() {
        let (delivery, seen) = exchange("listener", true);
        assert_eq!(delivery, Some(Delivery::Delivered));
        assert_eq!(seen[0].0, "POST /session HTTP/1.1");
        assert_eq!(seen[1].0, "POST /export HTTP/1.1");
        assert_eq!(seen[1].1["hex"], "0200");
        for (role, send) in [("node", true), ("listener", false)] {
            let (delivery, seen) = exchange(role, send);
            assert_eq!((delivery, seen.len()), (None, 1));
        }
    }

    #[test]
    fn faults_belong_to_the_check_that_decided() {
        let refused = |code: &str, faults| {
            let reply = refusal(code, faults);
            serde_json::from_slice::<Value>(&reply.body).unwrap()["refusal"].clone()
        };
        let plain = refused("escape:fee", None);
        assert_eq!(plain["code"], "FEE_EXCEEDS_CAP");
        assert_eq!(plain["check"], "escape:fee_cap");
        assert!(plain.get("faults").is_none());
        // `POL-16`: a full ledger has the window's code, and a detail of its own.
        let (window, ledger) = (refused("hot_window", None), refused("hot_ledger", None));
        assert_eq!(
            (&window["code"], &window["check"]),
            (&ledger["code"], &ledger["check"])
        );
        assert_eq!(
            ledger["detail"],
            "Hot reservation capacity of 4096 entries reached"
        );
        let refused = refused("destination", Some(json!({"tx": "spend"})));
        assert_eq!(refused["check"], "destination_allowlist");
        assert_eq!(refused["faults"], json!({"tx": "spend"}));
    }
}
