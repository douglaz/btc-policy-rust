use super::http::{self, Reply, Route};
use super::transport::{self, TLS_TIMEOUT};
use super::{fail, Held, Result as StartResult};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use policy_btc::rev5::{
    active_block, confirmation_age, display_prev, hex_bytes, rpc_from_auth, vault_snapshot, Anchor,
    Spend,
};
use policy_btc::BitcoinRpcClient;
use policy_crypto::rev5::{random, verify, Key};
use policy_fed::rev5::{
    canonical_der, endpoint, routable_listen_addr,
    tls::{self, Caller},
    wire::{carrier_signature, stale_claim, Envelope, Partial, Request},
    CheckedManifest, GuardianConfig, Manifest, REVISION,
};
use policy_ffi::rev5::{Command, Config, Engine, Reply as Decision};
use policy_ffi::PinVerdict;
use policy_wal::{EncryptedWal, WalEntry, WalKey};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use socket2::{Domain, Socket, Type};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, String>;
const RETRY: Duration = Duration::from_millis(300);

pub(super) struct Ready {
    listener: TcpListener,
    rpc: BitcoinRpcClient,
    manifest: Manifest,
    checked: CheckedManifest,
    network: Network,
    local: u16,
    state: State,
    salt: [u8; 32],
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
        let addresses = transport::resolve(pinned, Instant::now() + TLS_TIMEOUT, || false)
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
    let tls = tls::Transport::new(checked.hash, &held.channel, &checked.channel_keys)
        .map_err(|err| fail(128, err))?;
    Ok((
        Network::Routable {
            tls,
            arrivals,
            bearer,
        },
        bind,
    ))
}

fn loopback(endpoint: &str) -> Result<SocketAddr> {
    let address: SocketAddr = endpoint.parse().map_err(|_| "invalid loopback endpoint")?;
    if !address.ip().to_canonical().is_loopback() || address.port() == 0 {
        return Err("revision-five loopback mode requires loopback endpoints".into());
    }
    Ok(address)
}

const LOCKDOWN: &str = "user.btc-policy.lockdown.v1";
const GENERATION: &str = "user.btc-policy.generation.v1";

fn open_generation(
    path: &Path,
    allow_durable: bool,
) -> StartResult<(File, Zeroizing<String>, bool)> {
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
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(fail(
            101,
            "configuration must be an owner-only regular file",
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
    let mut text = Zeroizing::new(String::new());
    (&mut file)
        .take((policy_fed::rev5::MAX_BODY + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|err| fail(101, err))?;
    if text.len() > policy_fed::rev5::MAX_BODY {
        return Err(fail(101, "configuration exceeds its size limit"));
    }
    Ok((file, text, locked))
}

pub(super) fn prepare(held: &Held, folder: &Path, path: &Path, pilot: bool) -> StartResult<Ready> {
    if !path.is_absolute() {
        return Err(fail(101, "configuration requires an absolute path"));
    }
    let (generation, text, locked) = open_generation(path, held.allow_durable)?;
    let config = GuardianConfig::parse(&text).map_err(|err| fail(64, err))?;
    let manifest = held.check_local(&config, true, pilot)?;
    let checked = manifest.validate(true).map_err(|err| fail(64, err))?;
    if config.escape_operator.is_some() {
        return Err(fail(64, "unsupported escape operator configuration"));
    }
    let (network, addr) = network(&config, &manifest, &checked, held)?;
    let local = config.channel.node_id;
    loopback(&config.chain_backend.rpc_addr).map_err(|err| fail(64, err))?;
    let rpc = rpc_from_auth(&config.chain_backend.rpc_addr, &config.chain_backend.auth)
        .map_err(|err| fail(64, err))?;
    let info = rpc
        .get_blockchain_info()
        .map_err(|_| fail(120, "backend check failed"))?;
    let chain = if manifest.network == "bitcoin" {
        "main"
    } else {
        &manifest.network
    };
    if info.chain != chain {
        return Err(fail(120, "backend check failed: wrong network"));
    }
    let listener = transport::bind(addr).map_err(|err| fail(121, err))?;
    let limits = Config {
        hot_max_tx: manifest.hot_max_per_tx,
        hot_max_window: manifest.hot_max_per_window,
        hot_window: manifest.hot_window_secs,
        hold: config.hold_secs,
        slack: config.combine_slack_secs,
        duress_delay: config.duress_delay_secs,
        epsilon: config.epsilon_secs,
        delivery_horizon: config.delivery_horizon_secs,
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
    let wal_path = folder.join("policy.wal");
    if wal_path.symlink_metadata().is_ok() {
        return Err(fail(123, "configuration generation has already run"));
    }
    let wal_key = WalKey::from_master_bytes(random().map_err(|err| fail(128, err))?);
    let (mut wal, prior) = EncryptedWal::open(wal_path, wal_key).map_err(|err| fail(123, err))?;
    if !prior.is_empty() {
        return Err(fail(123, "configuration generation has already run"));
    }
    if locked {
        let command = Command {
            kind: "latch".into(),
            now: wall(),
            ..Command::default()
        };
        wal.append(&WalEntry::Revision5 {
            command: command.clone(),
        })
        .map_err(|err| fail(123, err))?;
        engine.step(&command, true).map_err(|err| fail(123, err))?;
    }
    use rustix::fs::{fsetxattr, XattrFlags};
    match fsetxattr(&generation, GENERATION, b"1", XattrFlags::CREATE) {
        Ok(()) => generation.sync_all().map_err(|err| fail(122, err))?,
        Err(rustix::io::Errno::EXIST) => {
            return Err(fail(123, "configuration generation has already run"))
        }
        Err(err) => return Err(fail(122, err)),
    }
    let state = State {
        engine,
        wal,
        generation,
        locked,
        poisoned: false,
        outbound: BTreeMap::new(),
        peer_health: vec![PeerHealth::default(); manifest.nodes.len()],
        candidates: BTreeMap::new(),
        sends: VecDeque::new(),
        serial: 0,
        alerts: Vec::new(),
        alert_keys: BTreeSet::new(),
        stale_alerts: BTreeMap::new(),
        anchor: None,
        coins: BTreeMap::new(),
        escape_authority: BTreeMap::new(),
    };
    Ok(Ready {
        listener,
        rpc,
        manifest,
        checked,
        network,
        local,
        state,
        salt,
    })
}

struct Candidate {
    spend: Arc<Spend>,
    expires: u64,
    is_escape: bool,
    release_after: u64,
    partials: Vec<BTreeMap<u16, Vec<u8>>>,
    released: bool,
    settled: bool,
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
        }
    }
}

struct Send {
    id: u64,
    kind: &'static str,
    body: Arc<Zeroizing<Vec<u8>>>,
    peer: u16,
    until: u64,
}

#[derive(Clone, Default)]
struct PeerHealth {
    unanswered: bool,
    failing_since: Option<u64>,
}

struct State {
    engine: Engine,
    wal: EncryptedWal,
    generation: File,
    locked: bool,
    poisoned: bool,
    outbound: BTreeMap<u16, TcpStream>,
    peer_health: Vec<PeerHealth>,
    candidates: BTreeMap<String, Candidate>,
    sends: VecDeque<Send>,
    serial: u64,
    alerts: Vec<Value>,
    alert_keys: BTreeSet<(String, String)>,
    stale_alerts: BTreeMap<u16, (u64, u64, usize)>,
    anchor: Option<Anchor>,
    coins: BTreeMap<String, u64>,
    escape_authority: BTreeMap<String, u64>,
}

impl State {
    fn protected_vault_amount(&self) -> Option<u64> {
        self.coins
            .values()
            .chain(
                self.escape_authority.iter().filter_map(|(coin, amount)| {
                    (!self.coins.contains_key(coin)).then_some(amount)
                }),
            )
            .try_fold(0u64, |sum, amount| sum.checked_add(*amount))
    }

    fn poison(&mut self, command: &Command) {
        self.poisoned = true;
        self.sends.clear();
        for socket in std::mem::take(&mut self.outbound).into_values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let _ = self.engine.step(
            &Command {
                kind: "poison".into(),
                ..command.clone()
            },
            true,
        );
    }

    fn apply(&mut self, command: &Command, write: bool) -> Result<Decision> {
        let decide =
            |engine: &Engine, commit| engine.step(command, commit).map_err(|err| err.to_string());
        let expected = decide(&self.engine, false)?;
        if !write
            || (command.kind == "release" && expected.code != "release")
            || (command.kind == "channel" && expected.code == "channel_quota")
            || (command.kind == "receipt"
                && matches!(expected.code.as_str(), "new" | "derive" | "stale"))
        {
            return Ok(expected);
        }
        if command.kind != "tick" || self.locked != expected.locked_down {
            if let Err(err) = self.wal.append(&WalEntry::Revision5 {
                command: command.clone(),
            }) {
                self.poison(command);
                return Err(err.to_string());
            }
        }
        if expected.locked_down && !self.locked {
            use rustix::fs::{fsetxattr, XattrFlags};
            let latch = fsetxattr(&self.generation, LOCKDOWN, b"1", XattrFlags::REPLACE)
                .map_err(|err| err.to_string())
                .and_then(|()| self.generation.sync_all().map_err(|err| err.to_string()));
            if let Err(reason) = latch {
                self.poison(command);
                return Err(reason);
            }
        }
        let decision = decide(&self.engine, true).map_err(|reason| {
            self.poison(command);
            reason
        })?;
        self.locked = decision.locked_down;
        Ok(decision)
    }
}

struct Runtime {
    pin_work: Mutex<()>,
    rpc: BitcoinRpcClient,
    manifest: Manifest,
    checked: CheckedManifest,
    network: Network,
    local: u16,
    held: Held,
    state: Mutex<State>,
    started: Instant,
    salt: [u8; 32],
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Runtime {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("guardian policy state")
    }

    fn command(&self, name: &str) -> Command {
        Command {
            kind: name.into(),
            now: wall(),
            elapsed: self
                .started
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            ..Command::default()
        }
    }

    fn queue(&self, state: &mut State, kind: &'static str, body: Zeroizing<Vec<u8>>, until: u64) {
        let body = Arc::new(body);
        for peer in &self.manifest.nodes {
            if peer.node_id != self.local {
                state.serial += 1;
                state.sends.push_back(Send {
                    id: state.serial,
                    kind,
                    peer: peer.node_id,
                    body: body.clone(),
                    until,
                });
            }
        }
    }

    fn sign(&self, bytes: &[u8]) -> Result<Reply> {
        let Ok(req) = Request::parse(bytes) else {
            return Ok(Reply::empty(400));
        };
        self.request(&req, None, false)
    }

    fn request(&self, req: &Request, peer: Option<u16>, stale: bool) -> Result<Reply> {
        let relayed = peer.is_some();
        let response = |reason| {
            if stale {
                Reply::rejected("STALE_TIMESTAMP")
            } else if relayed {
                Reply::accepted()
            } else {
                refusal(reason)
            }
        };
        let summary = self.state().apply(&self.command("tick"), true)?;
        if summary.locked_down {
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
        let payload = match req.padded(self.manifest.max_msg_bytes.min(policy_fed::rev5::MAX_BODY))
        {
            Ok(payload) => payload,
            Err(_) => return Ok(Reply::empty(413)),
        };
        let mut command = self.command("admit");
        command.peer = peer;
        command.expiry = req.expiry();
        command.nonce = req.nonce().into();
        let signature = carrier_signature(&der);
        command.signature = hex::encode(signature);
        command.claim = hex::encode(stale_claim(&signature));
        command.outer_stale = stale;
        command.seen = command.now;
        let gate = self.state().apply(
            &Command {
                kind: "ingress".into(),
                ..command.clone()
            },
            false,
        )?;
        if gate.code != "ok" {
            return Ok(response(&gate.code));
        }
        let refreshing = req.escape().is_none();
        let pin_work = if refreshing {
            None
        } else {
            let Ok(permit) = self.pin_work.try_lock() else {
                return Ok(Reply::json(
                    429,
                    json!({"status": "RATE_LIMITED", "retry_after_secs": 1}),
                ));
            };
            Some(permit)
        };
        if relayed && !refreshing {
            let mut receipt = command.clone();
            receipt.kind = "receipt".into();
            let mut decision = self.state().apply(&receipt, true)?;
            if decision.code == "derive" {
                receipt.carrier = hex::encode(self.held.pins.carrier(&digest, &self.salt)?);
                decision = self.state().apply(&receipt, true)?;
            }
            match decision.code.as_str() {
                "retry" => {
                    return Ok(Reply::json(
                        429,
                        json!({"status": "RATE_LIMITED", "retry_after_secs": 30}),
                    ))
                }
                "new" if !stale => {}
                _ => return Ok(response("replay")),
            }
        } else if stale {
            return Ok(response("replay"));
        }
        if !refreshing {
            command.carrier = hex::encode(self.held.pins.carrier(&digest, &self.salt)?);
            command.pin = match self.held.pins.classify(req.pin().as_bytes())? {
                PinVerdict::Invalid => 0,
                PinVerdict::Normal => 1,
                PinVerdict::Duress => 2,
            };
        }
        let decoded = self.decode_request(req);
        match decoded.as_ref() {
            Ok((primary, escape, hot_charge, aged, size)) => {
                command.id = hex::encode(primary.commitment(
                    &self.checked.wallet,
                    req.expiry(),
                    req.policy_version(),
                ));
                command.escape = escape.as_ref().map_or_else(String::new, |spend| {
                    hex::encode(spend.commitment(
                        &self.checked.wallet,
                        req.expiry(),
                        req.policy_version(),
                    ))
                });
                command.coins = outpoints(primary);
                command.present = true;
                command.hot_charge = *hot_charge;
                if let Some(escape) = escape {
                    command.escape_coins = outpoints(escape);
                    command.escape_amount = self.escape_amount(escape);
                    command.vault_amount = escape.prevouts.iter().map(|out| out.amount).sum();
                }
                command.fee = primary.fee;
                command.age = *aged;
                command.size = *size;
            }
            Err(_) if !refreshing => {
                // An invalid package still charges a bad PIN. The companion marker keeps
                // the admission in the Spend branch with absent preflight evidence.
                command.escape = "invalid".into();
            }
            Err(_) => {}
        }
        command.now = wall();
        command.elapsed = self
            .started
            .elapsed()
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX);
        let decision = {
            let mut state = self.state();
            let decision = state.apply(&command, true)?;
            if decision.code == "accepted" {
                let (primary, escape, _, _, _) =
                    decoded.expect("policy requires preflight evidence");
                if let Some(escape) = escape {
                    state.candidates.insert(
                        command.escape.clone(),
                        Candidate::new(escape, req.expiry(), true, 0),
                    );
                }
                let release_after = decision.first_seen + decision.remaining;
                state.candidates.insert(
                    command.id.clone(),
                    Candidate::new(primary, req.expiry(), false, release_after),
                );
            }
            if decision.relay {
                self.queue(&mut state, "request", payload, req.expiry());
            }
            decision
        };
        drop(pin_work);
        if decision.delay > 0 {
            thread::sleep(Duration::from_secs(decision.delay.min(5)));
        }
        if relayed {
            return Ok(Reply::accepted());
        }
        Ok(if decision.code == "accepted" {
            Reply::json(
                200,
                json!({"accepted": {"commitment_id": command.id,
                "first_seen": decision.first_seen, "remaining_secs": decision.remaining}}),
            )
        } else {
            refusal(&decision.code)
        })
    }

    fn decode_request(&self, req: &Request) -> Result<(Spend, Option<Spend>, u64, u64, u64)> {
        let script = &self.checked.vault.script;
        let primary = Spend::decode(req.primary(), script)?;
        primary.verify_prevouts(&self.rpc)?;
        let outside: Vec<_> = primary
            .tx
            .outputs
            .iter()
            .filter(|out| out.script_pubkey != script.script_pubkey)
            .collect();
        let Some(encoded) = req.escape() else {
            if !outside.is_empty() || primary.tx.inputs.len() > 24 || !replaceable(&primary) {
                return Err("invalid Refresh transaction".into());
            }
            let age = confirmation_age(&self.rpc, &primary.tx.inputs)?;
            let size = primary.upper_vsize(script);
            return Ok((primary, None, 0, age, size));
        };
        if outside.is_empty()
            || outside
                .iter()
                .any(|out| !self.checked.hot.contains(&out.script_pubkey))
        {
            return Err("Hot destination is not allowlisted".into());
        }
        let escape = Spend::decode(encoded, script)?;
        escape.verify_prevouts(&self.rpc)?;
        if escape.tx.outputs.iter().any(|out| {
            out.script_pubkey != script.script_pubkey
                && !self.checked.escape.contains(&out.script_pubkey)
        }) || !replaceable(&escape)
        {
            return Err("invalid Escape transaction".into());
        }
        let hot_charge = outside.iter().map(|out| out.amount).sum::<u64>() + primary.fee;
        Ok((primary, Some(escape), hot_charge, 0, 0))
    }

    fn escape_amount(&self, spend: &Spend) -> u64 {
        spend
            .tx
            .outputs
            .iter()
            .filter(|output| self.checked.escape.contains(&output.script_pubkey))
            .map(|output| output.amount)
            .sum()
    }

    fn channel(&self, body: &[u8], member: Option<u16>) -> Result<Reply> {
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
        let decision = self.state().apply(&command, true)?;
        let stale = match decision.code.as_str() {
            "stale" => {
                self.record_stale(sender, envelope.timestamp, command.now);
                if envelope.msg_type != "request" {
                    return reject("STALE_TIMESTAMP");
                }
                true
            }
            "channel_replay" => return reject("REPLAYED_NONCE"),
            "channel_quota" => {
                return Ok(Reply::json(
                    429,
                    json!({"status": "RATE_LIMITED", "retry_after_secs": 30}),
                ))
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
        if candidate.is_escape != (message.spend_purpose == "escape") {
            return reject("MALFORMED_PAYLOAD");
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
        candidate.partials[input].entry(sender).or_insert(der);
        Ok(Reply::accepted())
    }

    fn record_stale(&self, sender: u16, sent: u64, current: u64) {
        let mut state = self.state();
        let (previous, count, index) = state
            .stale_alerts
            .get(&sender)
            .copied()
            .unwrap_or((0, 0, 0));
        let event = json!({"kind": "CHANNEL_FRESHNESS_REJECT",
            "peer_node_id": sender, "reject_count": count.saturating_add(1),
            "skew_secs": i128::from(sent) - i128::from(current)});
        let index = if previous == current {
            state.alerts[index] = event;
            index
        } else {
            state.alerts.push(event);
            state.alerts.len() - 1
        };
        state
            .stale_alerts
            .insert(sender, (current, count.saturating_add(1), index));
    }

    fn handle(&self, member: Option<u16>, route: Route, bytes: &[u8]) -> Reply {
        let response = match route {
            Route::Sign => self.sign(bytes),
            Route::Channel => self.channel(bytes, member),
            Route::Health | Route::Pending | Route::Events(_) => self.observe(route),
        };
        response.unwrap_or_else(|_| Reply::empty(500))
    }

    fn observe(&self, route: Route) -> Result<Reply> {
        let mut state = self.state();
        let command = self.command("tick");
        let decision = state.apply(&command, true)?;
        Ok(match route {
            Route::Health => {
                let mut health = json!({
                    "serving": true, "locked_down": decision.locked_down,
                    "last_deadline_tick": command.now / 10 * 10, "generation_claimed": true,
                    "vault_wallet_serving": state.anchor.is_some(),
                });
                if matches!(self.network, Network::Routable { .. }) {
                    health["peers"] = Value::Array(
                        state
                            .peer_health
                            .iter()
                            .enumerate()
                            .filter(|(member, _)| *member != usize::from(self.local))
                            .map(|(member, health)| {
                                json!({
                                    "member": member, "ok": health.failing_since.is_none(),
                                    "failing_since": health.failing_since,
                                })
                            })
                            .collect(),
                    );
                }
                Reply::json(200, health)
            }
            Route::Pending => {
                let mut pending = decision.pending;
                pending.sort();
                Reply::json(200, json!({"pending": pending}))
            }
            Route::Events(since) => Reply::json(
                200,
                json!({
                    "alerts": state.alerts.get(since as usize..).unwrap_or_default(), "cursor": state.alerts.len(),
                }),
            ),
            _ => Reply::empty(500),
        })
    }
}

fn outpoints(spend: &Spend) -> Vec<String> {
    spend
        .tx
        .inputs
        .iter()
        .map(|coin| format!("{}:{}", display_prev(coin), coin.prev_vout))
        .collect()
}

fn replaceable(spend: &Spend) -> bool {
    spend
        .tx
        .inputs
        .iter()
        .all(|input| input.sequence == 0xffff_fffd)
}

fn refusal(reason: &str) -> Reply {
    let (code, check, detail) = match reason {
        "lockdown" => ("FRAUD_SUSPECTED", "lockdown", "funds quarantined by policy"),
        "coordinator" => (
            "COORD_AUTH_INVALID",
            "coord_sig",
            "coordinator signature did not verify",
        ),
        "version" => ("PSBT_INCONSISTENT", "policy_version", "validation failed"),
        "nonce" => ("COORD_AUTH_INVALID", "coord_nonce", "validation failed"),
        "replay" => ("NONCE_REPLAYED", "coord_nonce", "validation failed"),
        "expiry" => (
            "COMMITMENT_EXPIRED",
            "commitment_expiry",
            "validation failed",
        ),
        "horizon" => ("EXPIRY_TOO_SHORT", "delivery_horizon", "validation failed"),
        "schedule" => ("EXPIRY_TOO_SHORT", "commitment_expiry", "validation failed"),
        "pin" => ("BAD_PIN", "pin", "validation failed"),
        "pin_budget" => (
            "BAD_PIN",
            "pin_attempt_budget",
            "PIN attempt budget exhausted",
        ),
        "hot_tx" => ("HOT_BUDGET_EXCEEDED", "hot_budget", "validation failed"),
        "hot_window" => (
            "HOT_VELOCITY_EXCEEDED",
            "hot_budget_velocity",
            "validation failed",
        ),
        "subordinated" => (
            "REFRESH_SUBORDINATED",
            "refresh_subordination",
            "validation failed",
        ),
        "refresh_age" => (
            "REFRESH_TOO_SOON",
            "refresh_min_interval",
            "validation failed",
        ),
        "refresh_fee" => (
            "REFRESH_FEE_EXCEEDS_CAP",
            "refresh_fee_cap",
            "validation failed",
        ),
        "coverage" => (
            "PSBT_INCONSISTENT",
            "transaction_class",
            "validation failed",
        ),
        "preflight" => (
            "PSBT_INCONSISTENT",
            "prevout_ground_truth",
            "validation failed",
        ),
        "capacity" => (
            "CANDIDATE_CAPACITY",
            "candidate_registry_capacity",
            "validation failed",
        ),
        "identity" => (
            "PSBT_INCONSISTENT",
            "candidate_identity",
            "commitment belongs to a resident pair",
        ),
        _ => ("PSBT_INCONSISTENT", "psbt_consistency", "validation failed"),
    };
    Reply::json(
        200,
        json!({"refusal": {"code": code, "check": check, "detail": detail}}),
    )
}

impl Runtime {
    fn send_pass(&self, peer: u16) {
        let work = {
            let mut state = self.state();
            let now = wall();
            let State {
                sends, peer_health, ..
            } = &mut *state;
            sends.retain(|job| {
                if now <= job.until {
                    return true;
                }
                let health = &mut peer_health[usize::from(job.peer)];
                if health.unanswered {
                    health.failing_since.get_or_insert(now);
                }
                false
            });
            state
                .sends
                .iter()
                .filter(|job| job.peer == peer)
                .take(8)
                .map(|job| (job.id, job.kind, job.body.clone(), job.until))
                .collect::<Vec<_>>()
        };
        for (id, kind, body, deadline) in work {
            if wall() > deadline || self.state().poisoned {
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
            let answer = self.deliver(peer, &encoded);
            let result = answer
                .as_ref()
                .map(|(status, body)| (*status, body["status"].as_str()));
            let delivered = matches!(
                result,
                Some((200, Some("ACCEPTED")) | (400, Some("REJECTED")))
            );
            let mut state = self.state();
            if state.poisoned {
                break;
            }
            if matches!(self.network, Network::Routable { .. }) {
                let health = &mut state.peer_health[usize::from(peer)];
                if delivered
                    || matches!(
                        result,
                        Some((409, Some("UNKNOWN_CANDIDATE")) | (429, Some("RATE_LIMITED")))
                    )
                {
                    *health = PeerHealth::default();
                } else {
                    health.unanswered = true;
                }
            }
            if delivered {
                state.sends.retain(|job| job.id != id);
            } else {
                break;
            }
        }
    }

    fn deliver(&self, peer: u16, body: &[u8]) -> Option<(u16, Value)> {
        let index = usize::from(peer);
        let Network::Routable { tls, .. } = &self.network else {
            let Network::Loopback(peers) = &self.network else {
                unreachable!()
            };
            return peers[index]
                .iter()
                .find_map(|addr| http::post_plain(*addr, body));
        };
        let deadline = Instant::now() + TLS_TIMEOUT;
        for endpoint in &self.manifest.nodes[index].transport_endpoints {
            if self.state().poisoned || transport::remaining(deadline).is_err() {
                break;
            }
            let Ok(addresses) = transport::resolve(endpoint, deadline, || self.state().poisoned)
            else {
                continue;
            };
            for addr in addresses {
                let answer = (|| {
                    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None).ok()?;
                    {
                        let mut state = self.state();
                        if state.poisoned || transport::remaining(deadline).is_err() {
                            return None;
                        }
                        // Register before connect sends its first packet.
                        state.outbound.insert(peer, socket.try_clone().ok()?.into());
                        transport::start_connect(&socket, addr).ok()?;
                    }
                    let mut stream =
                        transport::finish_connect(socket, deadline, || self.state().poisoned)
                            .ok()?;
                    let mut conn =
                        ClientConnection::new(tls.peers[index].clone(), addr.ip().into()).ok()?;
                    conn.complete_io(&mut stream).ok()?;
                    http::post(StreamOwned::new(conn, stream), endpoint, body)
                })();
                let mut state = self.state();
                state.outbound.remove(&peer);
                if state.poisoned {
                    return None;
                }
                if answer.is_some() {
                    return answer;
                }
            }
        }
        None
    }

    fn watch_pass(&self) -> Result<()> {
        let anchor = self.state().anchor.clone();
        let tip = self
            .rpc
            .get_blockchain_info()
            .map_err(|err| err.to_string())?;
        let script = &self.checked.vault.script.script_pubkey;
        let Some(mut anchor) = anchor
            .filter(|anchor| self.rpc.get_block_hash(anchor.height).as_ref() == Ok(&anchor.hash))
        else {
            self.state().anchor = None;
            let (anchor, coins) = vault_snapshot(&self.rpc, script)?;
            let mut state = self.state();
            state.coins = coins;
            state.anchor = Some(anchor);
            return Ok(());
        };
        for _ in anchor.height..tip.blocks.min(anchor.height.saturating_add(50)) {
            let block = active_block(&self.rpc, &anchor, script)?;
            let mut state = self.state();
            for spend in block.spends {
                state.coins.remove(&spend.outpoint);
                let ids: Vec<_> = state
                    .candidates
                    .iter()
                    .filter(|(_, candidate)| {
                        candidate.spend.tx.txid_display_hex() == spend.txid && !candidate.settled
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                let known = !ids.is_empty()
                    || state
                        .candidates
                        .values()
                        .any(|candidate| candidate.spend.tx.txid_display_hex() == spend.txid);
                for id in ids {
                    self.settle(&mut state, &id)?;
                }
                if (spend.recovery || !known)
                    && state
                        .alert_keys
                        .insert((spend.txid.clone(), spend.outpoint.clone()))
                {
                    let kind = if spend.recovery {
                        "RECOVERY_PATH_SPEND"
                    } else {
                        "UNRECOGNIZED_SPEND"
                    };
                    state.alerts.push(json!({
                        "kind": kind, "spend_txid": spend.txid, "outpoint": spend.outpoint, "script": hex::encode(script),
                    }));
                }
            }
            state.coins.extend(block.deposits);
            anchor = block.anchor;
            state.anchor = Some(anchor.clone());
        }
        Ok(())
    }

    fn settle(&self, state: &mut State, id: &str) -> Result<()> {
        let mut cmd = self.command("settle");
        cmd.id = id.into();
        state.apply(&cmd, true)?;
        if let Some(candidate) = state.candidates.get_mut(id) {
            candidate.settled = true;
        }
        Ok(())
    }

    fn release_pass(&self) -> Result<()> {
        let (locked, work) = {
            let mut state = self.state();
            let now = wall();
            let decision = state.apply(&self.command("tick"), true)?;
            if state.poisoned {
                return Ok(());
            }
            state
                .candidates
                .retain(|_, candidate| candidate.expires.saturating_add(3600) >= now);
            let work = state
                .candidates
                .iter()
                .filter(|(_, candidate)| {
                    !candidate.settled
                        && candidate.is_escape == decision.locked_down
                        && candidate.release_after <= now
                        && (candidate.is_escape || now <= candidate.expires)
                })
                .map(|(id, candidate)| (id.clone(), candidate.spend.clone()))
                .collect::<Vec<_>>();
            (decision.locked_down, work)
        };
        for (id, spend) in work {
            if self
                .rpc
                .call("getmempoolentry", json!([spend.tx.txid_display_hex()]))
                .is_ok()
            {
                self.settle(&mut self.state(), &id)?;
                continue;
            }
            if spend.verify_prevouts(&self.rpc).is_err() {
                continue;
            }
            let mut command = self.command("release");
            command.id = id.clone();
            command.present = true;
            let escape_anchor = if locked {
                let tip = self
                    .rpc
                    .call("getbestblockhash", json!([]))
                    .map_err(|err| err.to_string())?;
                let state = self.state();
                let Some(anchor) = state
                    .anchor
                    .as_ref()
                    .filter(|anchor| tip.as_str() == Some(&anchor.hash))
                else {
                    continue;
                };
                let Some(amount) = state.protected_vault_amount() else {
                    continue;
                };
                command.vault_amount = amount;
                command.escape_amount = self.escape_amount(&spend);
                command.fee = spend.fee;
                command.size = spend.upper_vsize(&self.checked.vault.script);
                Some(anchor.clone())
            } else {
                None
            };
            if let Some(raw) = self.assemble(&id, &spend, &command, escape_anchor.as_ref())? {
                let raw = hex::encode(raw);
                if self.rpc.test_mempool_accept(&raw).unwrap_or(false) {
                    if let Some(anchor) = &escape_anchor {
                        let tip = self
                            .rpc
                            .call("getbestblockhash", json!([]))
                            .map_err(|err| err.to_string())?;
                        if tip.as_str() != Some(&anchor.hash) {
                            continue;
                        }
                    }
                    // A fresh policy check fences assembly against a concurrent Duress latch.
                    let mut state = self.state();
                    if escape_anchor.as_ref().is_some_and(|anchor| {
                        state.anchor.as_ref() != Some(anchor)
                            || state.protected_vault_amount() != Some(command.vault_amount)
                    }) {
                        continue;
                    }
                    let decision = state.apply(
                        &Command {
                            now: wall(),
                            ..command.clone()
                        },
                        false,
                    )?;
                    if !state.poisoned
                        && decision.code == "release"
                        && self.rpc.send_raw_transaction(&raw).is_ok()
                    {
                        self.settle(&mut state, &id)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn assemble(
        &self,
        id: &str,
        spend: &Spend,
        command: &Command,
        escape_anchor: Option<&Anchor>,
    ) -> Result<Option<Vec<u8>>> {
        let mut state = self.state();
        if escape_anchor.is_some_and(|anchor| {
            state.anchor.as_ref() != Some(anchor)
                || state.protected_vault_amount() != Some(command.vault_amount)
                || spend
                    .tx
                    .inputs
                    .iter()
                    .zip(&spend.prevouts)
                    .any(|(coin, expected)| {
                        let outpoint = format!("{}:{}", display_prev(coin), coin.prev_vout);
                        state.coins.get(&outpoint) != Some(&expected.amount)
                    })
        }) {
            return Ok(None);
        }
        let Some(candidate) = state.candidates.get(id) else {
            return Ok(None);
        };
        let initiate = !candidate.released;
        let decision = state.apply(command, initiate)?;
        if state.poisoned || decision.code != "release" {
            return Ok(None);
        }
        let candidate = state
            .candidates
            .get_mut(id)
            .expect("candidate in the locked store");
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
            if escape_anchor.is_some() {
                state.escape_authority.extend(
                    outpoints(spend)
                        .into_iter()
                        .zip(spend.prevouts.iter().map(|out| out.amount)),
                );
            }
            for body in bodies {
                self.queue(&mut state, "partial", body, decision.release_until);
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
        Ok(Some(tx.serialize_wire()))
    }
}

pub(super) fn serve(held: Held, ready: Ready) -> Result<String> {
    let Ready {
        listener,
        rpc,
        manifest,
        checked,
        network,
        local,
        state,
        salt,
    } = ready;
    let runtime = Arc::new(Runtime {
        pin_work: Mutex::new(()),
        rpc,
        manifest,
        checked,
        network,
        local,
        held,
        state: Mutex::new(state),
        started: Instant::now(),
        salt,
    });
    for peer in runtime
        .manifest
        .nodes
        .iter()
        .map(|member| member.node_id)
        .filter(|id| *id != local)
    {
        let runtime = Arc::clone(&runtime);
        thread::spawn(move || loop {
            runtime.send_pass(peer);
            thread::sleep(RETRY);
        });
    }
    let watch = Arc::clone(&runtime);
    thread::spawn(move || loop {
        let _ = watch.watch_pass();
        thread::sleep(Duration::from_secs(1));
    });
    let release = Arc::clone(&runtime);
    thread::spawn(move || loop {
        let _ = release.release_pass();
        thread::sleep(RETRY);
    });
    println!("node_id {local}");
    println!(
        "signing_pubkey {}",
        hex::encode(runtime.held.signing.public_key())
    );
    println!(
        "channel_pubkey {}",
        hex::encode(runtime.held.channel.public_key())
    );
    println!("manifest_hash {}", runtime.manifest.manifest_hash);
    println!("serving point reached");
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = stream.map_err(|err| err.to_string())?;
        if active.load(Ordering::Relaxed) >= 128 {
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let active = Arc::clone(&active);
        let runtime = Arc::clone(&runtime);
        thread::spawn(move || {
            match &runtime.network {
                Network::Loopback(_) => {
                    http::serve_plain(stream, |route, body| runtime.handle(None, route, body))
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
                                |caller, route, body| {
                                    let member = match caller {
                                        Caller::Member(id) => Some(id),
                                        _ => None,
                                    };
                                    runtime.handle(member, route, body)
                                },
                            );
                        }
                    }
                }
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Err("guardian listener closed".into())
}
