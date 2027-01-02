//! Set up a vault in one run, through the guardians' own listeners.

use crate::guardian::{Call, Exchange, Guardians};
use crate::independence;
use crate::recover::{refuse_used_path, say, status, Args, At, Stop};
use crate::rev5::{
    check_backup, check_sizes, create_secret_text, public_namespace, publish_on, tell_shared,
};
use crate::submit::{Io, KEY_FILE};
use crate::terminal;
use crate::timelock::{advice, Timelock, ESCAPE_WARNING};
use policy_btc::rev5::{escape_weakness, relative_locks};
use policy_btc::secret::read_secret;
use policy_crypto::rev5::{random, random_into, verify, Key};
use policy_fed::rev5::{
    artifact_json, canonical_der, check_configuration,
    setup::{self, Bundle, Pairing, SecretText, ENDORSE_PATH, PAIR_PATH, PREPARE_PATH, START_PATH},
    tls, Health, CONFIG_LIMIT, REVISION,
};
use policy_ffi::locked::Locked;
use serde::Serialize;
use std::ffi::OsString;
use std::fs;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

mod input;
use input::{sealed_files, Guardian, Spec};

const USAGE: &str = "\
Usage: btc-policy-operator-rs setup --key COORD_KEY --out NEW_DIR [--input FILE]
         [--read-credential-out NEW_PATH] [--allow-shared-parent]
";

const ANSWER_WAIT: Duration = Duration::from_secs(60);
const PREPARE_WAIT: Duration = Duration::from_secs(300);
const START_WAIT: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_millis(250);
const REPLY_LIMIT: usize = 32 * 1024;
const RETRY_SETUP: &str =
    "Correct the failure and run setup again with the same coordinator key.\n";

pub fn setup(args: &[OsString], io: &mut Io<'_>) -> u8 {
    execute(args, io, &Arc::new(AtomicBool::new(false)))
}

/// CLI setup handles interrupts as a failed run so its secrets are dropped and
/// any artifacts that were published are named.
pub fn interruptible(args: &[OsString], io: &mut Io<'_>) -> std::io::Result<u8> {
    use signal_hook::consts::{SIGINT, SIGTERM};
    let cancelled = Arc::new(AtomicBool::new(false));
    let int = signal_hook::flag::register(SIGINT, Arc::clone(&cancelled))?;
    let term = signal_hook::flag::register(SIGTERM, Arc::clone(&cancelled));
    let result = term.map(|term| {
        let code = execute(args, io, &cancelled);
        signal_hook::low_level::unregister(term);
        code
    });
    signal_hook::low_level::unregister(int);
    result
}

fn execute(args: &[OsString], io: &mut Io<'_>, cancelled: &Arc<AtomicBool>) -> u8 {
    if args == ["--help"] {
        return status(say(io.out, USAGE), USAGE, io.err);
    }
    let result = policy_ffi::setup_memory::wipe_freed(|| command(args, io, cancelled));
    status(result, USAGE, io.err)
}

fn interrupted(cancelled: &AtomicBool) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) {
        return Err("setup was interrupted".into());
    }
    Ok(())
}

fn command(args: &[OsString], io: &mut Io<'_>, cancelled: &Arc<AtomicBool>) -> Result<(), Stop> {
    let flags = ["--allow-shared-parent"];
    let args = Args::read_with(
        args,
        &["--key", "--out", "--input", "--read-credential-out"],
        "",
        &flags,
    )?;
    let (out, bearer, shared) =
        match output_paths(&args, args.all(flags[0]).next().is_some(), public_namespace) {
            Ok(paths) => paths,
            Err(error) => {
                if cancelled.load(Ordering::Acquire) {
                    say(io.err, "No guardian was started.\n")?;
                    interrupted(cancelled)?;
                }
                say(io.err, RETRY_SETUP)?;
                return Err(error);
            }
        };

    let mut progress = Progress::default();
    let result = run(
        &args,
        &out,
        bearer.as_deref(),
        shared,
        io,
        &mut progress,
        cancelled,
    );
    if let Err(error) = result {
        say(
            io.err,
            &failure_guidance(
                &progress,
                &out,
                bearer.as_deref(),
            ),
        )?;
        interrupted(cancelled)?;
        return Err(error);
    }
    Ok(())
}

fn failure_guidance(progress: &Progress, out: &Path, bearer: Option<&Path>) -> String {
    let mut next = if progress.competing {
        "Another setup reached a guardian. Stop every guardian and begin again with new guardians only if no other run has said that the vault is ready.\n".to_owned()
    } else if progress.started {
        "Stop every guardian and begin again with new guardians and a new output folder, but only if no other run has said that the vault is ready.\n"
            .to_owned()
    } else if progress.writing {
        "Inspect the output for a partial set or public records. Run setup again with the same coordinator key and a new output folder.\n".to_owned()
    } else {
        RETRY_SETUP.to_owned()
    };
    if !progress.started && !progress.competing {
        next.insert_str(0, "No guardian was started.\n");
    }
    if progress.sealed {
        next += &format!(
            "DO NOT FUND THIS VAULT. Remove the set at {}.\n",
            out.join("sealed").display()
        );
    }
    if let Some(path) = bearer.filter(|_| progress.bearers) {
        next += &format!("Remove the read credential file at {}.\n", path.display());
    }
    next
}

fn output_paths(
    args: &Args<'_>,
    allowed: bool,
    check_namespace: impl Fn(&Path, bool) -> Result<bool, String>,
) -> Result<(PathBuf, Option<PathBuf>, bool), Stop> {
    let out = new_path("--out", Path::new(args.need("--out")?))?;
    let shared = check_namespace(out.parent().expect("absolute output path"), allowed)?;
    let bearer = args
        .path("--read-credential-out")
        .map(|path| new_path("--read-credential-out", &path))
        .transpose()?;
    let bearer = bearer
        .map(|path| -> Result<_, Stop> {
            if path.starts_with(&out) {
                return Err("--read-credential-out must lie outside --out".into());
            }
            check_namespace(path.parent().expect("absolute read credential path"), false).map_err(|_| {
                "the folder of --read-credential-out must be yours, closed to other writers, and on a \
                 filesystem that keeps modes. --allow-shared-parent does not cover it"
            })?;
            Ok(path)
        })
        .transpose()?;
    Ok((out, bearer, shared))
}

fn new_path(label: &str, path: &Path) -> Result<PathBuf, Stop> {
    refuse_used_path(label, path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|error| format!("{label} parent: {error}"))?;
    let name = path
        .file_name()
        .ok_or_else(|| Stop::Usage(format!("{label} needs a new path")))?;
    Ok(parent.join(name))
}

#[derive(Default)]
struct Progress {
    writing: bool,
    sealed: bool,
    bearers: bool,
    started: bool,
    competing: bool,
}

fn run(
    args: &Args<'_>,
    out: &Path,
    bearer_path: Option<&Path>,
    shared: bool,
    io: &mut Io<'_>,
    progress: &mut Progress,
    cancelled: &Arc<AtomicBool>,
) -> Result<(), Stop> {
    interrupted(cancelled)?;
    let credential_path = Path::new(args.need("--key")?);
    let text = read_secret("the coordinator credential", credential_path, KEY_FILE)
        .map_err(|error| error.to_string())?;
    let key = Key::from_hex(&text)?;
    drop(text);
    let public = hex::encode(key.public_key());
    let mut spec = match args.path("--input") {
        Some(path) => read_input(&path, cancelled)?,
        None => ask_input(io, &public, cancelled)?,
    };
    if spec.coordinator_auth_pubkey != public {
        return Err("the input coordinator_auth_pubkey differs from --key".into());
    }
    if spec.read_auth != bearer_path.is_some() {
        return Err("--read-credential-out is required exactly when read_auth is true".into());
    }
    if !policy_btc::vault_script::VaultScript::valid_recovery_lock(spec.recovery_timelock) {
        return Err("recovery_timelock must be a positive time-based BIP-68 lock".into());
    }
    let lock = Timelock::new(&spec.network, spec.recovery_timelock);
    lock.ask(io.input, io.err, cancelled)?;
    if let Some(question) = spec.short_hold() {
        say(io.err, &question)?;
        if !terminal::setup_typed(io.input, "yes", cancelled) {
            return Err("the short Hold was not confirmed. No guardian was paired".into());
        }
    }
    tell_shared(shared)?;
    let codes = std::mem::take(&mut spec.guardians);
    let (pairing, members) = pair(codes, &public, &key, io, cancelled)?;
    spec.members = members;
    spec.sort_members()?;

    let mut manifest = spec.manifest()?;
    let independence = independence::report(&manifest, &spec.accounts)?;
    let mut config = spec.config(&manifest);
    let unsigned = config.unsigned_text();
    let (_, checked) = check_configuration(&unsigned, &manifest, false)?;
    let wallet_policy = spec.wallet_policy(&manifest)?;
    let check = setup::check_digest(&unsigned);
    let code = setup::check_code(&check);

    let endorsement = serde_json::to_vec(&setup::Endorse {
        configuration: unsigned,
    })
    .map_err(|_| "could not encode the configuration")?;
    let mut signatures = Vec::with_capacity(manifest.nodes.len());
    for (node, member) in manifest.nodes.iter().enumerate() {
        let place = spec.members[node].place;
        wait(io, place, "endorsement")?;
        let reply = answer(
            &pairing,
            place,
            "POST /setup/endorse",
            &endorsement,
            ANSWER_WAIT,
            cancelled,
        )?;
        let endorsed =
            field(&reply, "endorsement").ok_or_else(|| unrecognized(place, "endorse"))?;
        let der = canonical_der(&endorsed).map_err(|_| unrecognized(place, "endorse"))?;
        if !verify(
            &checked.signing_keys[node],
            &manifest.endorsement_digest(member)?,
            &der,
        ) {
            return Err(format!("guardian {place} returned an invalid endorsement").into());
        }
        signatures.push(endorsed.as_str().to_owned());
    }
    for ((member, entry), endorsed) in manifest
        .nodes
        .iter_mut()
        .zip(&mut config.channel.nodes)
        .zip(signatures)
    {
        member.channel_endorsement = endorsed.clone();
        entry.channel_endorsement = endorsed;
    }

    say(io.err, ESCAPE_WARNING)?;
    if let Some(found) = escape_weakness(&manifest.escape_descriptor, manifest.network == "bitcoin")? {
        say(io.err, &format!("WARNING: mainnet refuses this escape wallet: {found}.\n"))?;
    }
    say(io.out, &config.unsigned_text())?;
    say(io.out, &advice(&config))?;
    let locks = relative_locks(
        &manifest.escape_descriptor,
        manifest.network == "bitcoin",
    )?;
    for argument in locks {
        let value = u64::from(argument & 0xffff);
        let wait = if value == 0 {
            "no wait".into()
        } else if argument & (1 << 22) != 0 {
            format!("{} seconds ({value} units of 512 seconds)", value * 512)
        } else {
            format!("{value} blocks")
        };
        say(
            io.out,
            &format!("escape descriptor older({argument}) enforces {wait}\n"),
        )?;
    }
    say(io.out, &format!("check code {code}\n"))?;
    say(io.err, "Read the values on one guardian's screen and compare this check code on every guardian. Type yes to confirm:\n")?;
    if !terminal::setup_typed(io.input, "yes", cancelled) {
        return Err("the guardian comparison was not confirmed".into());
    }

    let attempt = random::<32>()?;
    let attempt_text = hex::encode(attempt);
    let normal = twice(io, "Normal PIN: ", "Repeat Normal PIN: ", cancelled)?;
    let duress = twice(io, "Duress PIN: ", "Repeat Duress PIN: ", cancelled)?;
    if normal.same(&duress) {
        return Err("the Normal and Duress PINs must differ".into());
    }
    let bearers = (0..manifest.nodes.len())
        .map(|_| {
            config
                .read_auth
                .then(|| {
                    let mut bearer = Zeroizing::new([0; 32]);
                    random_into(&mut *bearer)?;
                    Ok::<_, String>(bearer)
                })
                .transpose()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let endorsements: Vec<_> = manifest
        .nodes
        .iter()
        .map(|member| member.channel_endorsement.as_str())
        .collect();
    let check_text = hex::encode(check);
    for (node, read) in bearers.iter().enumerate() {
        let place = spec.members[node].place;
        wait(io, place, "preparation")?;
        let read = read.as_ref().map(|value| SecretText::hex(value.as_ref()));
        let request = Preparation {
            check: &check_text,
            attempt: &attempt_text,
            endorsements: &endorsements,
            normal_pin: normal.text(),
            duress_pin: duress.text(),
            read_credential: read.as_ref().map(SecretText::text),
        };
        let (body, length) = request.encode()?;
        let reply = answer(
            &pairing,
            place,
            "POST /setup/prepare",
            &body.0[..length],
            PREPARE_WAIT,
            cancelled,
        )?;
        if field(&reply, "ready").as_ref().map(|value| value.as_str())
            != Some(attempt_text.as_str())
        {
            return Err(unrecognized(place, "prepare").into());
        }
    }
    drop((normal, duress));
    interrupted(cancelled)?;

    let files = sealed_files(&manifest, &config, wallet_policy)?;
    check_sizes(&files)?;
    let mut record = vec![("independence.txt".into(), independence)];
    record.extend(lock.record());
    (io.at)(At::Writing);
    progress.writing = true;
    let parent = out.parent().expect("absolute output path");
    if public_namespace(parent, shared)? != shared {
        return Err("the output filesystem changed during setup".into());
    }
    publish_on(out, vec![], shared)?;
    let stage = out.join(format!(".sealed-staging-{}", hex::encode(random::<16>()?)));
    publish_on(&stage, files, shared)?;
    check_backup(&stage, None)?;
    publish_on(&out.join("record"), record, shared)?;
    let sealed = out.join("sealed");
    (io.at)(At::Publishing);
    if shared {
        refuse_used_path("sealed directory", &sealed)?;
        fs::rename(&stage, &sealed)
            .map_err(|error| format!("could not publish sealed set: {error}"))?;
    } else {
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &stage,
            rustix::fs::CWD,
            &sealed,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|error| format!("could not publish sealed set: {error}"))?;
    }
    progress.sealed = true;
    if let Some(path) = bearer_path {
        write_bearers(path, &bearers)
            .map_err(|error| format!("read credential file at {}: {error}", path.display()))?;
        progress.bearers = true;
    }
    drop(bearers);

    let serving = Guardians::new(&manifest, &checked, Some(&key), Vec::new())?;
    drop(key);
    let attempt_body = serde_json::to_vec(&setup::Start {
        attempt: attempt_text,
    })
    .map_err(|_| "could not encode the start")?;
    let attempt_hash = hex::encode(setup::attempt_digest(&attempt));
    for guardian in &spec.members {
        wait(io, guardian.place, "start and serving health")?;
    }
    interrupted(cancelled)?;
    (io.at)(At::Sending);
    let nodes: Vec<_> = spec.members.iter().map(|member| member.place).collect();
    let first_send = OnceLock::new();
    let result = start_all(
        &nodes,
        &pairing,
        &serving,
        &attempt_body,
        &attempt,
        &attempt_hash,
        &first_send,
        cancelled,
    );
    progress.started = first_send.get().is_some();
    result.map_err(|failure| {
        progress.competing = failure.competing;
        failure.message
    })?;
    interrupted(cancelled)?;
    say(
        io.out,
        &format!(
            "check code {code}\nwallet id {}\nmanifest hash {}\nVault is ready.\n",
            manifest.wallet_id, manifest.manifest_hash
        ),
    )
}

fn twice(
    io: &mut Io<'_>,
    first: &str,
    again: &str,
    cancelled: &AtomicBool,
) -> Result<terminal::Pin, Stop> {
    let first = terminal::setup_pin(io.input, io.err, first, cancelled)?;
    let second = terminal::setup_pin(io.input, io.err, again, cancelled)?;
    if !first.same(&second) {
        return Err("the two entries of the PIN differ".into());
    }
    Ok(first)
}

#[derive(Serialize)]
struct Preparation<'a> {
    check: &'a str,
    attempt: &'a str,
    endorsements: &'a [&'a str],
    normal_pin: &'a str,
    duress_pin: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_credential: Option<&'a str>,
}

impl Preparation<'_> {
    /// The request in locked pages, and its length.
    fn encode(&self) -> Result<(Locked<PrepareBody>, usize), String> {
        let mut body = Locked::<PrepareBody>::new()?;
        let mut target = &mut body.0[..];
        serde_json::to_writer(&mut target, self)
            .map_err(|_| "could not encode bounded preparation")?;
        let length = setup::PREPARE_LIMIT - target.len();
        Ok((body, length))
    }
}

struct PrepareBody([u8; setup::PREPARE_LIMIT]);

impl Default for PrepareBody {
    fn default() -> Self {
        Self([0; setup::PREPARE_LIMIT])
    }
}

impl Zeroize for PrepareBody {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

fn pair(
    codes: Vec<SecretText>,
    coordinator: &str,
    key: &Key,
    io: &mut Io<'_>,
    cancelled: &Arc<AtomicBool>,
) -> Result<(Guardians, Vec<Guardian>), Stop> {
    if !(3..=15).contains(&codes.len()) || codes.len() % 2 == 0 {
        return Err("setup needs an odd federation of 3 through 15 guardians".into());
    }
    let mut unique = std::collections::BTreeSet::new();
    let codes = codes
        .iter()
        .enumerate()
        .map(|(node, code)| {
            let pairing = Pairing::read(code.text())
                .map_err(|reason| format!("guardian {node}: {reason}"))?;
            for endpoint in &pairing.endpoints {
                if !unique.insert(endpoint.clone()) {
                    return Err(format!("guardian {node}: endpoint is repeated"));
                }
            }
            Ok(pairing)
        })
        .collect::<Result<Vec<_>, String>>()?;
    let loopback = setup::endpoint_form(&codes[0].endpoints)
        .expect("checked endpoints")
        .0;
    if codes.iter().any(|code| {
        setup::endpoint_form(&code.endpoints)
            .expect("checked endpoints")
            .0
            != loopback
    }) {
        return Err("the guardian codes mix endpoint forms".into());
    }
    let mut seed = Locked::<[u8; 32]>::new()?;
    random_into(&mut *seed)?;
    let dial = codes
        .iter()
        .map(|code| tls::setup_coordinator(&seed, key, code.tls_key))
        .collect::<Result<Vec<_>, _>>()?;
    drop(seed);
    let access = Guardians::for_setup(
        codes.iter().map(|code| code.endpoints.clone()).collect(),
        dial,
    );
    let mut members = Vec::with_capacity(codes.len());
    for (place, code) in codes.into_iter().enumerate() {
        wait(io, place, "pairing")?;
        let request = setup::Pair {
            protocol_version: i64::from(REVISION),
            secret: SecretText::hex(code.secret.as_ref()),
            coordinator_auth_pubkey: coordinator.into(),
        };
        let mut body = Zeroizing::new(Vec::with_capacity(4096));
        serde_json::to_writer(&mut *body, &request).map_err(|_| "could not encode pairing")?;
        let reply = answer(
            &access,
            place,
            "POST /setup/pair",
            &body,
            ANSWER_WAIT,
            cancelled,
        )?;
        let bundle: Bundle = artifact_json(&reply).map_err(|_| unrecognized(place, "pair"))?;
        if !bundle.validate() {
            return Err(unrecognized(place, "pair").into());
        }
        members.push(Guardian {
            place,
            bundle,
            endpoints: code.endpoints,
        });
    }
    Ok((access, members))
}

fn wait(io: &mut Io<'_>, guardian: usize, phase: &str) -> Result<(), Stop> {
    say(
        io.out,
        &format!("waiting for guardian {guardian}, {phase}\n"),
    )
}

fn write_bearers(path: &Path, bearers: &[Option<Zeroizing<[u8; 32]>>]) -> Result<(), String> {
    let mut text = Zeroizing::new(String::with_capacity(bearers.len() * 68));
    use std::fmt::Write;
    for (node, value) in bearers.iter().enumerate() {
        let value = value.as_ref().ok_or("missing read credential")?;
        let hex = SecretText::hex(value.as_ref());
        writeln!(text, "{node} {}", hex.text()).expect("write to a string");
    }
    // These credentials are written only to the owner-only file named by MAN-46.
    let parent = path.parent().ok_or("read credential needs a parent folder")?;
    public_namespace(parent, false)?;
    create_secret_text(path, &text)
}

enum Answer {
    Accepted(Zeroizing<String>),
    Refused(&'static str),
    Unrecognized,
    Unanswered,
    Busy,
}

fn exchange(
    from: &Guardians,
    node: usize,
    route: (&str, usize),
    body: &[u8],
    deadline: Instant,
    cancelled: &Arc<AtomicBool>,
    before_write: impl Fn() -> Option<Instant>,
) -> Answer {
    let (line, first) = route;
    let call = Call {
        line,
        body,
        cap: REPLY_LIMIT,
    };
    let endpoints = from.endpoints()[node];
    for offset in 0..endpoints {
        let endpoint = (first + offset) % endpoints;
        let Ok(left) = policy_fed::rev5::socket::remaining(deadline) else {
            break;
        };
        let share = left / (endpoints - offset) as u32;
        let open_until = Instant::now() + share.min(policy_fed::rev5::socket::NET_TIMEOUT);
        let Exchange::Sent(reply) = from.exchange_checked(
            node,
            endpoint,
            &call,
            open_until,
            Some(cancelled),
            &before_write,
        ) else {
            continue;
        };
        let (status, body) = reply.read();
        if reply.incomplete() {
            if line == "POST /setup/start" {
                return Answer::Unanswered;
            }
            continue;
        }
        let Some((status, text)) =
            status.zip(body.and_then(|bytes| std::str::from_utf8(bytes).ok()))
        else {
            return Answer::Unrecognized;
        };
        return match status {
            200 => Answer::Accepted(Zeroizing::new(text.to_owned())),
            503 if field(text, "error").as_ref().map(|value| value.as_str()) == Some("busy") => {
                Answer::Busy
            }
            400 | 408 | 413 | 422 => {
                let reason = field(text, "error");
                reason_code(status, line, reason.as_ref().map(|value| value.as_str()))
                    .map_or(Answer::Unrecognized, Answer::Refused)
            }
            _ => Answer::Unrecognized,
        };
    }
    Answer::Unanswered
}

fn reason_code(status: u16, line: &str, given: Option<&str>) -> Option<&'static str> {
    let reasons: &[&str] = match (status, line.split_once(' ')?.1) {
        (400, _) => &["malformed"],
        (408, _) => &["timeout"],
        (413, _) => &["too-large"],
        (422, PAIR_PATH) => &["protocol-version", "certificate", "paired"],
        (422, ENDORSE_PATH) => &[
            "configuration",
            "coordinator-key",
            "member",
            "network",
            "escape-credential",
        ],
        (422, PREPARE_PATH) => &["check", "endorsement", "read-credential", "backend", "pins"],
        (422, START_PATH) => &["attempt"],
        _ => &[],
    };
    reasons.iter().copied().find(|word| Some(*word) == given)
}

fn field(text: &str, name: &str) -> Option<Zeroizing<String>> {
    let mut members: std::collections::BTreeMap<String, SecretText> = artifact_json(text).ok()?;
    (members.len() == 1)
        .then(|| members.remove(name))
        .flatten()
        .map(|value| Zeroizing::new(value.text().to_owned()))
}

fn unrecognized(node: usize, step: &str) -> String {
    format!("guardian {node} {step}: unrecognized answer")
}

fn answer(
    from: &Guardians,
    node: usize,
    line: &str,
    body: &[u8],
    patience: Duration,
    cancelled: &Arc<AtomicBool>,
) -> Result<Zeroizing<String>, String> {
    let end = Instant::now() + patience;
    let step = line.rsplit('/').next().expect("setup path");
    loop {
        interrupted(cancelled)?;
        match exchange(from, node, (line, 0), body, end, cancelled, || Some(end)) {
            Answer::Accepted(reply) => return Ok(reply),
            Answer::Refused(reason) => return Err(format!("guardian {node} {step}: {reason}")),
            Answer::Unrecognized => return Err(unrecognized(node, step)),
            Answer::Busy | Answer::Unanswered if Instant::now() < end => thread::sleep(RETRY),
            Answer::Busy => return Err(format!("guardian {node} {step}: busy")),
            Answer::Unanswered => return Err(format!("guardian {node} {step}: no answer")),
        }
    }
}

#[derive(Debug)]
struct StartFailure {
    message: String,
    competing: bool,
}

fn start_all(
    places: &[usize],
    pairing: &Guardians,
    serving: &Guardians,
    body: &[u8],
    attempt: &[u8; 32],
    hash: &str,
    first_send: &OnceLock<Instant>,
    cancelled: &Arc<AtomicBool>,
) -> Result<(), StartFailure> {
    let stopped = AtomicBool::new(false);
    let expected = hex::encode(attempt);
    let window = StartWindow {
        body,
        attempt: &expected,
        hash,
        deadline: Instant::now() + ANSWER_WAIT,
        first_send,
        cancelled,
        stopped: &stopped,
    };
    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(places.len());
        for (id, &place) in places.iter().enumerate() {
            let window = &window;
            let start = thread::Builder::new().spawn_scoped(scope, move || {
                window
                    .observe(
                        place,
                        |until, round| {
                            exchange(
                                pairing,
                                place,
                                ("POST /setup/start", round),
                                window.body,
                                until,
                                cancelled,
                                || {
                                    let now = Instant::now();
                                    if cancelled.load(Ordering::Acquire) || now >= window.until() {
                                        return None;
                                    }
                                    let first = *first_send.get_or_init(|| now);
                                    Some((first + START_WAIT).min(now + ANSWER_WAIT))
                                },
                            )
                        },
                        |until, round| {
                            exchange(
                                serving,
                                id,
                                ("GET /healthz", round),
                                &[],
                                until,
                                cancelled,
                                || Some(until),
                            )
                        },
                    )
                    .inspect_err(|_| window.stopped.store(true, Ordering::Release))
            });
            match start {
                Ok(worker) => workers.push((place, worker)),
                Err(_) => {
                    stopped.store(true, Ordering::Release);
                    return Err(StartFailure {
                        message: format!("could not start the worker for guardian {place}"),
                        competing: false,
                    });
                }
            }
        }
        let mut failure = None;
        for (place, worker) in workers {
            let outcome = worker.join().unwrap_or_else(|_| {
                Err(StartFailure {
                    message: format!("guardian {place} start worker ended"),
                    competing: false,
                })
            });
            if let Err(error) = outcome {
                if failure
                    .as_ref()
                    .is_none_or(|old: &StartFailure| error.competing && !old.competing)
                {
                    failure = Some(error);
                }
            }
        }
        failure.map_or(Ok(()), Err)
    })
}

struct StartWindow<'a> {
    body: &'a [u8],
    attempt: &'a str,
    hash: &'a str,
    deadline: Instant,
    first_send: &'a OnceLock<Instant>,
    cancelled: &'a AtomicBool,
    stopped: &'a AtomicBool,
}

impl StartWindow<'_> {
    fn until(&self) -> Instant {
        self.first_send
            .get()
            .map_or(self.deadline, |sent| *sent + START_WAIT)
    }

    fn observe(
        &self,
        place: usize,
        mut start: impl FnMut(Instant, usize) -> Answer,
        mut health: impl FnMut(Instant, usize) -> Answer,
    ) -> Result<(), StartFailure> {
        let fail = |reason: &str, competing| StartFailure {
            message: format!("guardian {place} start: {reason}"),
            competing,
        };
        let mut round = 0;
        let mut started = false;
        while Instant::now() < self.until()
            && !self.cancelled.load(Ordering::Acquire)
            && (round == 0 || !self.stopped.load(Ordering::Acquire))
        {
            if !started {
                let until = self.until().min(Instant::now() + ANSWER_WAIT);
                match start(until, round) {
                    Answer::Accepted(reply)
                        if field(&reply, "started")
                            .as_ref()
                            .is_some_and(|value| value.as_str() == self.attempt) =>
                    {
                        started = true;
                    }
                    Answer::Accepted(_) | Answer::Unrecognized => {
                        return Err(fail("unrecognized answer", false))
                    }
                    Answer::Refused(reason) => return Err(fail(reason, reason == "attempt")),
                    Answer::Unanswered | Answer::Busy => {}
                }
            }
            let until = self.until().min(Instant::now() + Duration::from_secs(5));
            if let Answer::Accepted(reply) = health(until, round) {
                if let Ok(health) = artifact_json::<Health>(&reply) {
                    if health.serving {
                        return if health.setup_attempt == self.hash {
                            Ok(())
                        } else {
                            Err(fail("the guardian serves under another attempt", true))
                        };
                    }
                }
            }
            round += 1;
            thread::sleep(RETRY.min(self.until().saturating_duration_since(Instant::now())));
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err(fail("setup was interrupted", false));
        }
        if self.stopped.load(Ordering::Acquire) {
            return Ok(());
        }
        Err(fail(
            "no serving health for this attempt before the deadline",
            false,
        ))
    }
}

fn read_input(path: &Path, cancelled: &AtomicBool) -> Result<Spec, Stop> {
    use std::os::unix::fs::FileTypeExt;
    let facts = path
        .metadata()
        .map_err(|error| format!("--input: {error}"))?;
    if !facts.is_file() && !facts.file_type().is_fifo() {
        return Err("--input needs a regular file or an input pipe".into());
    }
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
        .map_err(|error| format!("--input: {error}"))?;
    let mut text = Zeroizing::new(vec![0; CONFIG_LIMIT + 1]);
    let mut used = 0;
    while used < text.len() {
        let count = terminal::setup_read(file.as_fd(), &mut text[used..], cancelled)
            .map_err(|error| format!("--input: {error}"))?;
        if count == 0 {
            break;
        }
        used += count;
    }
    text.truncate(used);
    if text.len() > CONFIG_LIMIT {
        return Err("--input exceeds its size limit".into());
    }
    let text = std::str::from_utf8(&text).map_err(|_| "--input is not UTF-8")?;
    Ok(Spec::read(text)?)
}

fn ask_input(io: &mut Io<'_>, public: &str, cancelled: &AtomicBool) -> Result<Spec, Stop> {
    use serde_json::{json, Map, Value};
    let mut ask = Question {
        io,
        remaining: CONFIG_LIMIT,
        cancelled,
    };
    let mut input = Map::new();
    input.insert("coordinator_auth_pubkey".into(), json!(public));
    input.insert(
        "network".into(),
        json!(ask
            .text("Network (bitcoin, signet, regtest): ", false)?
            .as_str()),
    );
    let wallet = ask.value("Register a hardware wallet policy", Some("false"))?;
    let option = wallet
        .as_bool()
        .ok_or("wallet policy needs true or false")?;
    input.insert("wallet_policy".into(), wallet);
    let (user, recovery) = if option {
        ("user_xpub", "recovery_xpubs")
    } else {
        ("user_pubkey", "recovery_pubkeys")
    };
    input.insert(
        user.into(),
        json!(ask.text(&format!("{user}: "), false)?.as_str()),
    );
    let mut keys = Vec::new();
    for id in 1..=3 {
        keys.push(Value::String(
            ask.text(&format!("{recovery} {id}: "), false)?.to_string(),
        ));
    }
    input.insert(recovery.into(), Value::Array(keys));
    input.insert(
        "recovery_timelock".into(),
        ask.value("recovery_timelock", Some("4224679"))?,
    );
    input.insert(
        "escape_descriptor".into(),
        json!(ask.text("Escape wallet descriptor: ", false)?.as_str()),
    );
    input.insert(
        "hot_allowlist".into(),
        ask.value("Hot allowlist (JSON array of descriptors)", None)?,
    );
    let mut policy = Map::new();
    for (name, default) in [
        ("max_derivation_index", None),
        ("hold_secs", Some("21600")),
        ("duress_delay_secs", Some("21600")),
        ("epsilon_secs", Some("60")),
        ("combine_slack_secs", Some("180")),
        ("delivery_horizon_secs", Some("60")),
        ("max_commitment_age_secs", None),
        ("policy_version", None),
        ("escape_feerate_floor", None),
        ("escape_coverage_pct", None),
        ("hot_max_per_tx", None),
        ("hot_max_per_window", None),
        ("hot_window_secs", None),
        ("max_msg_bytes", None),
        ("refresh_min_interval_secs", None),
        ("refresh_max_feerate", None),
    ] {
        policy.insert(name.into(), ask.value(name, default)?);
    }
    input.insert("policy".into(), Value::Object(policy));
    let mut budget = Map::new();
    for (name, default) in [
        ("max_attempts", "5"),
        ("window_secs", "3600"),
        ("backoff_schedule", "[0]"),
        ("lockout_secs", "900"),
    ] {
        budget.insert(name.into(), ask.value(name, Some(default))?);
    }
    input.insert("pin_attempt_budget".into(), Value::Object(budget));
    let escape = ask
        .value("Provision an escape operator", Some("false"))?
        .as_bool()
        .ok_or("escape operator needs true or false")?;
    if escape {
        let endpoint = ask.text("Escape operator endpoint: ", false)?;
        let recipient = ask.value("Escape operator recipient", None)?;
        let mut escape = json!({"endpoint": endpoint.as_str(), "recipient": recipient});
        if policy_fed::rev5::endpoint(&endpoint).is_some_and(|(loopback, _)| !loopback) {
            escape["tls_pubkey_hex"] = json!(ask
                .text("Escape operator TLS public key: ", false)?
                .as_str());
        }
        input.insert("escape_operator".into(), escape);
    }
    input.insert(
        "read_auth".into(),
        ask.value("Provision read credentials", Some("false"))?,
    );

    let count = ask
        .value("Number of guardians", None)?
        .as_u64()
        .filter(|count| (3..=15).contains(count) && count % 2 == 1)
        .ok_or("setup needs an odd federation of 3 through 15 guardians")?;
    input.insert("guardians".into(), json!([]));
    let mut spec = Spec::read(&Value::Object(input).to_string())?;
    for id in 0..count {
        let code = ask.text(&format!("Guardian {id} pairing code: "), true)?;
        spec.guardians.push(SecretText::new(code));
    }
    Ok(spec)
}

struct Question<'a, 'b> {
    io: &'a mut Io<'b>,
    remaining: usize,
    cancelled: &'a AtomicBool,
}

impl Question<'_, '_> {
    fn text(&mut self, prompt: &str, hidden: bool) -> Result<Zeroizing<String>, Stop> {
        let mut quiet = hidden
            .then(|| terminal::Quiet::new(self.io.input))
            .transpose()?;
        say(self.io.err, prompt)?;
        let line = input_line(self.io.input, &mut self.remaining, self.cancelled)?;
        if let Some(quiet) = &mut quiet {
            if quiet.restore()? {
                say(self.io.err, "\n")?;
            }
        }
        Ok(line)
    }

    fn value(&mut self, label: &str, default: Option<&str>) -> Result<serde_json::Value, Stop> {
        let prompt = default.map_or_else(
            || format!("{label}: "),
            |value| format!("{label} [{value}]: "),
        );
        let text = self.text(&prompt, false)?;
        let chosen = if text.trim().is_empty() {
            default.unwrap_or("")
        } else {
            text.as_str()
        };
        artifact_json(chosen).map_err(|_| Stop::Refused(format!("invalid value for {label}")))
    }
}

fn input_line(
    input: BorrowedFd<'_>,
    remaining: &mut usize,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<String>, Stop> {
    let mut line = Zeroizing::new(Vec::with_capacity(*remaining));
    let mut byte = Zeroizing::new([0]);
    loop {
        match terminal::setup_read(input, &mut *byte, cancelled) {
            Ok(1) => {}
            Err(rustix::io::Errno::INTR) => continue,
            _ => return Err("setup input is missing or incomplete".into()),
        }
        if byte[0] == b'\n' {
            break;
        }
        if *remaining == 0 {
            return Err("setup input exceeds its size limit".into());
        }
        *remaining -= 1;
        line.push(byte[0]);
    }
    if std::str::from_utf8(&line).is_err() {
        return Err("setup input is not UTF-8".into());
    }
    let text = String::from_utf8(std::mem::take(&mut *line)).expect("checked UTF-8");
    Ok(Zeroizing::new(text))
}

#[cfg(test)]
mod federation_tests;
#[cfg(test)]
mod tests;
