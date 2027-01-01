//! The setup listener and the process-lifetime pairing, endorsement and preparation.

use super::http::{self, Reply};
use super::{log, runtime, transport, Held, Keys};
use policy_btc::rev5::pubkey;
use policy_btc::BitcoinRpcClient;
use policy_crypto::rev5::{random_into, EnrollmentError, Key, Pins};
use policy_fed::rev5::setup::{self, Bundle, Pairing, Prepare, Request, SecretText};
use policy_fed::rev5::{
    routable_listen_addr, socket_address, tls, CheckedManifest, GuardianConfig, Manifest,
    CONFIG_LIMIT, REVISION,
};
use policy_ffi::locked::Locked;
use rustls::ServerConnection;
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, String>;
const PREPARE_LIMIT: Duration = Duration::from_secs(240);

pub(super) struct Host {
    endpoints: Vec<String>,
    backend: SocketAddr,
    listen: Option<SocketAddr>,
    escape: bool,
    pilot: bool,
    weak: bool,
}

impl Host {
    pub(super) fn parse(args: &[String]) -> Result<Self> {
        let mut endpoints = Vec::new();
        let (mut backend, mut listen) = (None, None);
        let (mut escape, mut pilot, mut weak) = (false, false, false);
        let mut args = args.iter();
        while let Some(word) = args.next() {
            match word.as_str() {
                "--endpoint" => endpoints.push(args.next().ok_or("missing endpoint")?.clone()),
                "--chain-backend" if backend.is_none() => backend = args.next().map(String::as_str),
                "--listen-addr" if listen.is_none() => {
                    listen = Some(args.next().ok_or("missing listen address")?.as_str());
                }
                "--escape-credential" if !escape => escape = true,
                "--pilot-mainnet" if !pilot => pilot = true,
                "--allow-weak-kdf" if !weak => weak = true,
                _ => return Err("unknown or repeated guardian argument".into()),
            }
        }
        let (loopback, port) =
            setup::endpoint_form(&endpoints).ok_or("endpoints must use one canonical form")?;
        if endpoints.iter().map(|text| text.len() + 1).sum::<usize>() > CONFIG_LIMIT - 128
            || endpoints.iter().collect::<BTreeSet<_>>().len() != endpoints.len()
        {
            return Err("endpoint list is oversized or repeated".into());
        }
        let listen = match listen {
            Some(_) if loopback => return Err("listen address requires routable endpoints".into()),
            Some(text) => Some(routable_listen_addr(text, port).ok_or(
                "listen address must be a permitted IP literal with the port of the first endpoint",
            )?),
            None => None,
        };
        Ok(Self {
            endpoints,
            backend: backend
                .and_then(socket_address)
                .ok_or("chain backend needs a canonical IP literal and port")?,
            listen,
            escape,
            pilot,
            weak,
        })
    }

    fn listener(&self) -> Result<(TcpListener, BTreeSet<SocketAddr>)> {
        let mut arrivals = BTreeSet::new();
        let mut first = None;
        let deadline = Instant::now() + transport::NET_TIMEOUT;
        for endpoint in &self.endpoints {
            let resolved = transport::resolve(endpoint, deadline, || false)
                .map_err(|_| "could not resolve a local pinned endpoint")?;
            if first.is_none() {
                first = resolved.first().copied();
            }
            arrivals.extend(resolved.into_iter().map(transport::canonical));
        }
        let address = self
            .listen
            .or(first)
            .ok_or("the first endpoint has no usable address")?;
        let listener = transport::bind(address)
            .map_err(|error| format!("could not bind guardian port: {error}"))?;
        Ok((listener, arrivals))
    }
}

fn credentials(host: &Host) -> Result<(BitcoinRpcClient, Option<Zeroizing<[u8; 32]>>)> {
    use rustix::termios::{isatty, tcgetattr, tcsetattr, LocalModes, OptionalActions};
    let stdin = io::stdin();
    let input = stdin.as_fd();
    let before = if isatty(input) {
        let before = tcgetattr(input).map_err(|_| "could not read terminal settings")?;
        let mut hidden = before.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK | LocalModes::ECHONL);
        tcsetattr(input, OptionalActions::Now, &hidden)
            .map_err(|_| "could not suppress terminal echo")?;
        Some(before)
    } else {
        None
    };
    let read = (|| {
        let (login, len) = secret_line::<4097>(input)?;
        let (user, password) = std::str::from_utf8(&login.0[..len])
            .ok()
            .and_then(|line| line.split_once(':'))
            .filter(|(user, pass)| !user.is_empty() && !pass.is_empty())
            .ok_or("Bitcoin Core needs one user:password line")?;
        let rpc =
            BitcoinRpcClient::with_credentials(host.backend.to_string(), user, password, None);
        let escape = if host.escape {
            let (secret, len) = secret_line::<65>(input)?;
            let text =
                std::str::from_utf8(&secret.0[..len]).map_err(|_| "invalid escape credential")?;
            Some(setup::secret_hex(text).ok_or("invalid escape credential")?)
        } else {
            None
        };
        Ok((rpc, escape))
    })();
    if let Some(before) = before {
        tcsetattr(input, OptionalActions::Flush, &before)
            .map_err(|_| "could not restore terminal echo")?;
    }
    read
}

struct SecretLine<const N: usize>([u8; N]);

impl<const N: usize> Default for SecretLine<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> zeroize::Zeroize for SecretLine<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

fn secret_line<const N: usize>(
    input: std::os::fd::BorrowedFd<'_>,
) -> Result<(Locked<SecretLine<N>>, usize)> {
    let mut bytes = Locked::<SecretLine<N>>::new()?;
    for index in 0..N {
        loop {
            match rustix::io::read(input, &mut bytes.0[index..=index]) {
                Ok(1) => break,
                Err(rustix::io::Errno::INTR) => {}
                _ => return Err("a host secret line is missing or incomplete".into()),
            }
        }
        if bytes.0[index] == b'\n' {
            return Ok((bytes, index));
        }
    }
    Err("a host secret line is too long".into())
}

/// A refusal has only a fixed word on the wire.
struct Refusal(&'static str, String);
type SetupResult<T> = std::result::Result<T, Refusal>;

fn fault(word: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal(word, detail.into())
}

struct Session {
    host: Host,
    rpc: BitcoinRpcClient,
    escape: Option<Zeroizing<[u8; 32]>>,
    arrivals: BTreeSet<SocketAddr>,
    pairing: Pairing,
    bundle: Bundle,
    paired: RwLock<Option<[u8; 33]>>,
    work: Mutex<Option<Work>>,
}

struct Work {
    keys: Option<Keys>,
    endorsed: Option<Endorsed>,
    ready: Option<([u8; 32], Pins, runtime::Ready)>,
}

struct Endorsed {
    check: [u8; 32],
    config: GuardianConfig,
    manifest: Manifest,
    checked: Arc<CheckedManifest>,
}

type Started = (Held, runtime::Ready);

impl Session {
    fn bound(&self, peer: Option<&[u8]>) -> bool {
        self.paired
            .read()
            .expect("pairing key")
            .as_ref()
            .is_some_and(|key| {
                peer.is_some_and(|der| tls::setup_binds(der, &self.pairing.tls_key, key))
            })
    }

    fn reply(
        &self,
        peer: Option<&[u8]>,
        request: Request,
        started: &mut Option<Started>,
    ) -> Option<Reply> {
        if let Request::Pair(_, secret) = &request {
            if !bool::from(secret.as_ref().ct_eq(self.pairing.secret.as_ref())) {
                return None;
            }
        }
        let Some(mut work) = self.work.lock().expect("setup work slot").take() else {
            return Some(Reply::error(503, "busy"));
        };
        if work.keys.is_none() {
            *self.work.lock().expect("setup work slot") = Some(work);
            return None;
        }
        // The empty slot is the work permit. Never hold a node lock during I/O.
        let result = match request {
            Request::Pair(request, _) => self.pair(peer, request),
            Request::Endorse(request) => {
                work.endorsed = None;
                work.ready = None;
                self.endorse(
                    work.keys.as_ref().expect("setup keys"),
                    &request.configuration,
                )
                .map(|(reply, endorsed)| {
                    work.endorsed = Some(endorsed);
                    reply
                })
            }
            Request::Prepare(request, check, attempt, read) => {
                work.ready = None;
                self.prepare(&work, request, check, attempt, read)
                    .map(|ready| {
                        work.ready = Some(ready);
                        Reply::json(200, json!({"ready": hex::encode(attempt)}))
                    })
            }
            Request::Start(attempt) => {
                if work
                    .ready
                    .as_ref()
                    .is_some_and(|(prepared, _, _)| *prepared == attempt)
                {
                    let (_, pins, ready) = work.ready.take().expect("matching preparation");
                    let Keys { signing, channel } = work.keys.take().expect("setup keys");
                    *started = Some((
                        Held {
                            signing,
                            channel,
                            pins,
                        },
                        ready,
                    ));
                    Ok(Reply::json(200, json!({"started": hex::encode(attempt)})))
                } else {
                    Err(fault("attempt", "no preparation for the requested attempt"))
                }
            }
        };
        *self.work.lock().expect("setup work slot") = Some(work);
        Some(result.unwrap_or_else(|Refusal(word, detail)| {
            log::ERR.say(format!("setup refused {word}: {detail}"));
            Reply::error(422, word)
        }))
    }

    fn pair(&self, peer: Option<&[u8]>, request: setup::Pair) -> SetupResult<Reply> {
        if request.protocol_version != i64::from(REVISION) {
            return Err(fault(
                "protocol-version",
                format!("expected {REVISION}, received {}", request.protocol_version),
            ));
        }
        let key = pubkey(&request.coordinator_auth_pubkey)
            .map_err(|_| fault("certificate", "coordinator key is not a point"))?;
        if !peer.is_some_and(|der| tls::setup_binds(der, &self.pairing.tls_key, &key)) {
            return Err(fault(
                "certificate",
                "certificate does not bind the requested coordinator",
            ));
        }
        let mut paired = self.paired.write().expect("pairing key");
        if paired.is_some_and(|prior| prior != key) {
            return Err(fault(
                "paired",
                "a different coordinator key already paired",
            ));
        }
        *paired = Some(key);
        Ok(Reply::json(200, json!(self.bundle)))
    }

    fn local(
        &self,
        keys: &Keys,
        config: &GuardianConfig,
        manifest: &Manifest,
        checked: &CheckedManifest,
    ) -> SetupResult<u16> {
        let signing = keys.signing.public_key();
        let member = checked.signing_keys.iter().position(|key| *key == signing)
            .filter(|&id| checked.channel_keys[id] == keys.channel.public_key()
                && manifest.nodes[id].transport_endpoints == self.host.endpoints)
            .ok_or_else(|| fault("member", "this guardian's signing key, channel key and endpoints must identify one member"))?;
        if config.network == "bitcoin" && (!self.host.pilot || self.host.weak) {
            return Err(fault(
                "network",
                "bitcoin requires the pilot setting and forbids the weak PIN digest cost",
            ));
        }
        if config.escape_operator.is_some() != self.escape.is_some() {
            return Err(fault(
                "escape-credential",
                "the escape operator table and a host credential must be given together",
            ));
        }
        Ok(manifest.nodes[member].node_id)
    }

    fn endorse(&self, keys: &Keys, text: &str) -> SetupResult<(Reply, Endorsed)> {
        let config =
            GuardianConfig::parse(text).map_err(|detail| fault("configuration", detail))?;
        let (manifest, checked) = config
            .validate(false)
            .map_err(|detail| fault("configuration", detail))?;
        let coordinator = self
            .paired
            .read()
            .expect("pairing key")
            .as_ref()
            .map(hex::encode);
        if coordinator.as_deref() != Some(config.coordinator_auth_pubkey.as_str()) {
            return Err(fault(
                "coordinator-key",
                "the configuration names a different coordinator",
            ));
        }
        let local = self.local(keys, &config, &manifest, &checked)?;
        let digest = manifest
            .endorsement_digest(&manifest.nodes[usize::from(local)])
            .map_err(|_| fault("configuration", "could not encode the endorsement"))?;
        let signature = keys
            .signing
            .sign(&digest)
            .map_err(|_| fault("configuration", "could not sign the endorsement"))?;
        let check = setup::check_digest(text);
        self.show(local, text, &config, &manifest, &checked, &check)?;
        let reply = Reply::json(200, json!({"endorsement": hex::encode(signature)}));
        Ok((
            reply,
            Endorsed {
                check,
                config,
                manifest,
                checked: Arc::new(checked),
            },
        ))
    }

    fn show(
        &self,
        local: u16,
        text: &str,
        config: &GuardianConfig,
        manifest: &Manifest,
        checked: &CheckedManifest,
        check: &[u8; 32],
    ) -> SetupResult<()> {
        let seconds = u64::from(manifest.recovery_timelock & 0xffff) * 512;
        let days = seconds * 100 / 86_400;
        let recovery = checked
            .vault
            .recovery_keys
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>()
            .join(", ");
        let user = hex::encode(checked.vault.script.user_pubkey);
        let endpoints = self.host.endpoints.join(", ");
        let backend = self.host.backend;
        let (wallet, threshold, members) = (&manifest.wallet_id, manifest.t, manifest.n);
        let (slack, epsilon, horizon) = (
            config.combine_slack(),
            config.epsilon(),
            config.delivery_horizon(),
        );
        let (hold, age, delay) = (
            config.hold_secs,
            config.max_commitment_age_secs,
            config.duress_delay_secs,
        );
        let budget = &config.pin_attempt_budget;
        let pin_budget = format!(
            "PIN attempt budget {} in {} seconds, backoff {:?} seconds, lockout {} seconds",
            budget.max_attempts, budget.window_secs, budget.backoff_schedule, budget.lockout_secs,
        );
        let code = setup::check_code(check);
        let spending = format!(
            "Hot spending caps {} satoshis per transaction and {} satoshis per {} seconds\n\
             Escape coverage {} percent, fee floor {} satoshis per virtual byte\n\
             Refresh interval {} seconds, fee cap {} satoshis per virtual byte",
            manifest.hot_max_per_tx, manifest.hot_max_per_window, manifest.hot_window_secs,
            manifest.escape_coverage_pct, manifest.escape_feerate_floor,
            manifest.refresh_min_interval_secs, manifest.refresh_max_feerate,
        );
        let mut screen = io::stderr().lock();
        write!(screen,
            "{text}guardian {local}, endpoints {endpoints}\nBitcoin Core address {backend}\n\
             wallet id {wallet}, threshold {threshold} of {members}\nuser key {user}\nrecovery keys {recovery}\n\
             recovery timelock {}.{:02} days ({seconds} seconds)\n\
             Hold {hold} seconds, maximum commitment age {age} seconds, duress delay {delay} seconds\n\
             effective combine slack {slack} seconds, epsilon {epsilon} seconds, delivery horizon {horizon} seconds\n\
             {spending}\n{pin_budget}\ncheck code {code}\n", days / 100, days % 100)
            .and_then(|()| screen.flush())
            .map_err(|_| fault("configuration", "could not display the configuration and check code"))
    }

    fn prepare(
        &self,
        work: &Work,
        mut request: Prepare,
        check: [u8; 32],
        attempt: [u8; 32],
        read: Option<Zeroizing<[u8; 32]>>,
    ) -> SetupResult<([u8; 32], Pins, runtime::Ready)> {
        let deadline = Instant::now() + PREPARE_LIMIT;
        let on_time = || {
            (Instant::now() < deadline)
                .then_some(())
                .ok_or_else(|| fault("backend", "preparation deadline passed"))
        };
        let endorsed = work
            .endorsed
            .as_ref()
            .filter(|endorsed| endorsed.check == check)
            .ok_or_else(|| fault("check", "the check digest is not the last endorsed digest"))?;
        let keys = work.keys.as_ref().expect("setup keys");
        let mut config = endorsed.config.clone();
        let mut manifest = endorsed.manifest.clone();
        let checked = Arc::clone(&endorsed.checked);
        if request.endorsements.len() != config.channel.nodes.len() {
            return Err(fault(
                "endorsement",
                format!(
                    "expected {} signatures, received {}",
                    config.channel.nodes.len(),
                    request.endorsements.len()
                ),
            ));
        }
        for ((node, member), endorsement) in config
            .channel
            .nodes
            .iter_mut()
            .zip(&mut manifest.nodes)
            .zip(std::mem::take(&mut request.endorsements))
        {
            node.channel_endorsement = endorsement.clone();
            member.channel_endorsement = endorsement;
        }
        // The digest selects the exact values that passed the shared unsigned phase. Only
        // the signatures can change, so complete the endorsed phase over those same values.
        manifest
            .verify_endorsements()
            .map_err(|detail| fault("endorsement", detail))?;
        if config.render().len() > CONFIG_LIMIT {
            return Err(fault(
                "endorsement",
                "the endorsements would exceed the configuration size limit",
            ));
        }
        let local = self.local(keys, &config, &manifest, &checked)?;
        if config.read_auth != read.is_some() {
            return Err(fault(
                "read-credential",
                "the configuration and preparation disagree about read authorization",
            ));
        }
        let bearer = read
            .as_ref()
            .map(|value| {
                check_read_credential(value, &checked.coordinator, self.escape.as_deref())?;
                let encoded = SecretText::hex(value.as_ref());
                let mut bearer = Zeroizing::new(String::with_capacity(71));
                bearer.push_str("Bearer ");
                bearer.push_str(encoded.text());
                Ok(bearer)
            })
            .transpose()?;
        let link = self
            .escape
            .as_ref()
            .map(|secret| config.operator_link(secret.clone()))
            .transpose()
            .map_err(|detail| fault("escape-credential", detail))?
            .flatten();
        let prepared = runtime::Prepared {
            config,
            manifest,
            checked,
            local,
            rpc: self.rpc.clone(),
            arrivals: self.arrivals.clone(),
            link,
            bearer,
            setup_attempt: setup::attempt_digest(&attempt),
        };
        on_time()?;
        let ready = runtime::prepare(prepared, &keys.channel, deadline - Duration::from_secs(5))
            .map_err(|detail| fault("backend", detail))?;
        on_time()?;
        let pins = Pins::enroll_until(
            setup_pin_bytes(&request.normal_pin)?,
            setup_pin_bytes(&request.duress_pin)?,
            self.host.weak,
            deadline,
        );
        drop(request);
        on_time()?;
        let pins = pins.map_err(|error| match error {
            EnrollmentError::Invalid => fault("pins", "the Normal and Duress PINs must differ"),
            EnrollmentError::Host(detail) => fault("backend", detail),
        })?;
        if read
            .as_ref()
            .is_some_and(|value| pins.matches_verifier(value))
        {
            return Err(fault(
                "read-credential",
                "the read credential shares another role",
            ));
        }
        on_time()?;
        Ok((attempt, pins, ready))
    }
}

fn check_read_credential(
    value: &[u8; 32],
    coordinator: &[u8; 33],
    escape: Option<&[u8; 32]>,
) -> SetupResult<()> {
    if bool::from(value.as_slice().ct_eq(&coordinator[1..]))
        || escape.is_some_and(|escape| bool::from(value.ct_eq(escape)))
        || Key::matches_public_key(value, coordinator)
    {
        return Err(fault(
            "read-credential",
            "the read credential shares another role",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_credentials_cannot_reuse_other_roles() {
        let coordinator = Key::generate().unwrap();
        let public = coordinator.public_key();
        let mut x = [0; 32];
        x.copy_from_slice(&public[1..]);
        let escape = Zeroizing::new([2; 32]);
        for value in [&x, &*escape, coordinator.secret_bytes()] {
            assert_eq!(
                check_read_credential(value, &public, Some(&escape))
                    .err()
                    .map(|fault| fault.0),
                Some("read-credential")
            );
        }
        assert!(check_read_credential(&[1; 32], &public, Some(&escape)).is_ok());
    }
}

fn setup_pin_bytes(pin: &setup::SetupPin) -> SetupResult<&[u8]> {
    pin.bytes()
        .map_err(|detail| fault("backend", detail))?
        .ok_or_else(|| fault("pins", "PINs must have 1 to 63 bytes"))
}

pub(super) fn run(host: Host) -> Result<String> {
    let (held, ready, listener) = policy_ffi::setup_memory::wipe_freed(|| provision(host))?;
    runtime::serve(held, ready, listener)
}

fn provision(host: Host) -> Result<(Held, runtime::Ready, TcpListener)> {
    use rustix::process::{set_dumpable_behavior, DumpableBehavior};
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| "process hardening failed")?;
    use rustix::fs::{fstat, FileType};
    let display = io::stdout();
    let facts = fstat(&display).map_err(|_| "could not inspect the pairing display")?;
    if !matches!(
        FileType::from_raw_mode(facts.st_mode),
        FileType::Fifo | FileType::Socket
    ) && !rustix::termios::isatty(&display)
    {
        return Err("the pairing display must be a terminal, pipe or socket".into());
    }
    if host.weak {
        log::ERR
            .say("WARNING: weak PIN digest cost (--allow-weak-kdf): test guardians only".into());
    }
    if !host.backend.ip().to_canonical().is_loopback() {
        let warning = "WARNING: the Bitcoin Core connection sends the password in plaintext. Use only a private or encrypted network.";
        if !log::ERR.say(warning.into()) {
            return Err("could not display the Bitcoin Core custody warning".into());
        }
    }
    let (rpc, escape) = credentials(&host)?;
    runtime::check_backend(&rpc, None)?;
    runtime::probe_backend_wallet(&rpc);
    let (keys, bundle) = Keys::generate(Key::generate)?;
    let mut seed = Locked::<[u8; 32]>::new()?;
    random_into(&mut *seed)?;
    let server = tls::setup_listener(&seed)?;
    let (listener, arrivals) = host.listener()?;
    let mut secret = Zeroizing::new([0; 16]);
    random_into(&mut *secret)?;
    let pairing = Pairing {
        endpoints: host.endpoints.clone(),
        tls_key: tls::public_key(&seed)?,
        secret,
    };
    drop(seed);
    let code = pairing.code();
    let output = io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| "could not open the pairing display")?;
    let mut screen = std::fs::File::from(output);
    writeln!(screen, "{}", code.as_str())
        .and_then(|()| screen.flush())
        .map_err(|_| "could not display the pairing code")?;
    drop(code);
    let session = Session {
        host,
        rpc,
        escape,
        arrivals,
        pairing,
        bundle,
        paired: RwLock::new(None),
        work: Mutex::new(Some(Work {
            keys: Some(keys),
            endorsed: None,
            ready: None,
        })),
    };
    let (held, ready) = listen(&listener, session, server)?;
    Ok((held, ready, listener))
}

/// Stop every setup connection before passing the same listener to the serving routes.
fn listen(
    listener: &TcpListener,
    session: Session,
    server: Arc<rustls::ServerConfig>,
) -> Result<Started> {
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let session = Arc::new(session);
    let places = transport::Places::loopback();
    let (start, ready) = mpsc::sync_channel(1);
    let mut trouble = transport::Trouble::default();
    let mut connections: Vec<(TcpStream, thread::JoinHandle<()>)> = Vec::new();
    let started = loop {
        if let Ok(started) = ready.try_recv() {
            break started;
        }
        connections.retain(|(_, worker)| !worker.is_finished());
        let (stream, source) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                match ready.recv_timeout(Duration::from_millis(15)) {
                    Ok(started) => break started,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("setup listener ended".into())
                    }
                }
            }
            Err(error) => {
                trouble.wait("accepting a setup connection", &error);
                continue;
            }
        };
        let arrived = Instant::now();
        let Some(place) = places.assign(source.ip()) else {
            continue;
        };
        if !stream
            .local_addr()
            .is_ok_and(|addr| session.arrivals.contains(&transport::canonical(addr)))
        {
            continue;
        }
        let Ok(control) = stream.try_clone() else {
            continue;
        };
        let (session, server, start) = (Arc::clone(&session), Arc::clone(&server), start.clone());
        let worker = thread::Builder::new().spawn(move || {
            policy_ffi::setup_memory::wipe_freed(|| {
                let _place = place;
                let Ok(tls) = ServerConnection::new(server) else {
                    return;
                };
                let mut started = None;
                let _ = http::serve_setup(
                    stream,
                    arrived,
                    tls,
                    |peer| session.bound(peer),
                    |peer, request| session.reply(peer, request, &mut started),
                );
                if let Some(started) = started {
                    let _ = start.send(started);
                }
            })
        });
        match worker {
            Ok(worker) => connections.push((control, worker)),
            Err(error) => trouble.wait("starting a setup connection", &error),
        }
    };
    for (socket, _) in &connections {
        let _ = socket.shutdown(Shutdown::Both);
    }
    for (_, worker) in connections {
        let _ = worker.join();
    }
    listener
        .set_nonblocking(false)
        .map_err(|error| error.to_string())?;
    Ok(started)
}
