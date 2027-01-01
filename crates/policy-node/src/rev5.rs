mod http;
mod log;
mod runtime;
mod transport;

use policy_crypto::rev5::{child_mac, Key, Pins};
use policy_fed::rev5::{read_public_file, GuardianConfig, CONFIG_LIMIT, MAX_BODY};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Failure = (u8, String);
type Result<T> = std::result::Result<T, Failure>;

struct Held {
    signing: Key,
    channel: Key,
    pins: Pins,
    allow_durable: bool,
    /// The text of the last template that this guardian endorsed (`MAN-30`). It names no secret.
    endorsed: Option<String>,
}

impl Held {
    /// The keys of a guardian whose parent secret `draw` gives, and its public bundle (`WIR-13`). Only
    /// these two keys are left of what was drawn (`MAN-17`).
    fn keys(draw: impl FnMut() -> std::result::Result<Key, String>) -> Result<(Key, Key, String)> {
        let refused = |err| fail(128, err);
        let (signing, parent) = Key::guardian(draw, child_mac).map_err(refused)?;
        let channel = signing.channel_key().map_err(refused)?;
        let bundle = format!(
            "{{\n  \"parent_pubkey\": \"{}\",\n  \"signing_pubkey\": \"{}\",\n  \"channel_pubkey\": \"{}\"\n}}",
            hex::encode(parent),
            hex::encode(signing.public_key()),
            hex::encode(channel.public_key())
        );
        Ok((signing, channel, bundle))
    }

    fn check_local(
        &self,
        cfg: &GuardianConfig,
        endorsed: bool,
        pilot: bool,
    ) -> Result<policy_fed::rev5::Manifest> {
        if cfg.network == "bitcoin" && !pilot {
            return Err((
                135,
                "network bitcoin needs the explicit pilot setting --pilot-mainnet".into(),
            ));
        }
        // MAN-38: both overrides are for tests, and the weak one may come from an inherited variable.
        if cfg.network == "bitcoin" && (self.pins.weak() || self.allow_durable) {
            return Err(fail(
                149,
                "network bitcoin takes no guardian whose ceremony had a test override: \
                 a weak PIN digest cost or durable storage",
            ));
        }
        let manifest = cfg.manifest().map_err(|err| (64, err))?;
        let checked = manifest.validate(endorsed).map_err(|err| {
            let code = if err.starts_with("node-endpoint:") {
                115
            } else {
                64
            };
            fail(code, err)
        })?;
        let id = usize::from(cfg.channel.node_id);
        if checked.signing_keys.get(id) != Some(&self.signing.public_key())
            || checked.channel_keys.get(id) != Some(&self.channel.public_key())
        {
            return Err((
                123,
                "configuration signing or channel key differs from this guardian".into(),
            ));
        }
        Ok(manifest)
    }

    fn endorse(&mut self, template: &[u8], pilot: bool) -> Result<String> {
        if template.len() > CONFIG_LIMIT {
            return Err(fail(10, "the endorsement template exceeds its size limit"));
        }
        let template = std::str::from_utf8(template).map_err(|err| fail(64, err))?;
        let cfg = GuardianConfig::parse(template).map_err(|err| (10, err))?;
        if !cfg.is_public_template() {
            return Err(fail(144, "the endorsement template holds a credential: it must be the public unsigned template"));
        }
        let manifest = self.check_local(&cfg, false, pilot)?;
        let own = &manifest.nodes[usize::from(cfg.channel.node_id)];
        let digest = manifest.endorsement_digest(own).map_err(|err| (64, err))?;
        let signature = self.signing.sign(&digest).map_err(|err| (128, err))?;
        // The Operator compares this line with what they chose: no signature covers it.
        log::ERR.say(format!("endorsed with {}", cfg.local_values()));
        self.endorsed = Some(cfg.unsigned_template());
        Ok(hex::encode(signature))
    }

    fn check_endorsed(&self, cfg: &GuardianConfig) -> Result<()> {
        if self.endorsed != Some(cfg.unsigned_template()) {
            return Err(fail(
                148,
                "a value other than a credential differs from the template this guardian endorsed last",
            ));
        }
        Ok(())
    }
}

fn fail(code: u8, error: impl std::fmt::Display) -> Failure {
    (code, error.to_string())
}

const CEREMONY: Duration = Duration::from_secs(10);

fn configure_stream(stream: &UnixStream, patience: Duration) -> io::Result<()> {
    let timeout = Some(patience);
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)
}

/// Whether this process's own user runs the program at the other end (`MAN-43`).
fn same_user(stream: &UnixStream) -> bool {
    rustix::net::sockopt::socket_peercred(stream)
        .is_ok_and(|peer| peer.uid == rustix::process::geteuid())
}

fn receive(stream: &UnixStream, patience: Duration) -> io::Result<Zeroizing<Vec<u8>>> {
    configure_stream(stream, patience)?;
    let mut body = Zeroizing::new(Vec::new());
    stream.take((MAX_BODY + 1) as u64).read_to_end(&mut body)?;
    if body.len() > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ceremony request exceeds bound",
        ));
    }
    Ok(body)
}

fn client(folder: &Path, path: &Path, start: bool, pilot: bool) -> Result<String> {
    let patience = if start {
        CEREMONY + runtime::PREPARE_PATIENCE
    } else {
        CEREMONY
    };
    let mut request = vec![if start { b's' } else { b'e' }, u8::from(pilot)];
    if start {
        let absolute = std::path::absolute(path).map_err(|err| fail(141, err))?;
        request.extend_from_slice(
            absolute
                .to_str()
                .ok_or_else(|| fail(141, "invalid path"))?
                .as_bytes(),
        );
    } else {
        request.extend_from_slice(
            read_public_file(path, CONFIG_LIMIT)
                .map_err(|err| fail(141, err))?
                .as_bytes(),
        );
    }
    let mut socket =
        UnixStream::connect(folder.join("ceremony.sock")).map_err(|err| fail(141, err))?;
    if !same_user(&socket) {
        return Err(fail(141, "another user's program answers on the ceremony socket"));
    }
    configure_stream(&socket, CEREMONY).map_err(|err| fail(141, err))?;
    socket
        .write_all(&request)
        .and_then(|()| socket.shutdown(Shutdown::Write))
        .map_err(|err| fail(141, err))?;
    let bytes = receive(&socket, patience).map_err(|err| fail(141, err))?;
    let reply = std::str::from_utf8(&bytes).map_err(|err| fail(141, err))?;
    let (status, body) = reply
        .split_once('\n')
        .ok_or_else(|| fail(141, "invalid guardian response"))?;
    match status.parse::<u8>().map_err(|err| fail(141, err))? {
        0 => Ok(body.to_owned()),
        code => Err((code, body.to_owned())),
    }
}

/// Read one line, a byte at a time (`MAN-20`). A buffered reader would keep the PINs.
fn read_pin(reader: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    const LINE: usize = 66;
    let mut bytes = Zeroizing::new(Vec::with_capacity(LINE));
    let mut byte = Zeroizing::new([0]);
    loop {
        reader.read_exact(&mut *byte)?;
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() == LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PIN needs a terminating line break",
            ));
        }
        bytes.push(byte[0]);
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    Ok(bytes)
}

fn read_pins(weak: bool) -> Result<Pins> {
    use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
    let input = io::stdin();
    let term = tcgetattr(&input).ok();
    if let Some(original) = &term {
        let mut hidden = original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        tcsetattr(&input, OptionalActions::Now, &hidden).map_err(|err| fail(125, err))?;
    }
    let own = input.as_fd().try_clone_to_owned();
    let mut reader = File::from(own.map_err(|err| fail(125, err))?);
    let lines = (|| Ok::<_, io::Error>((read_pin(&mut reader)?, read_pin(&mut reader)?)))();
    if let Some(original) = &term {
        tcsetattr(&input, OptionalActions::Now, original).map_err(|err| fail(125, err))?;
    }
    let bad = || {
        fail(
            137,
            "the ceremony needs two different PIN lines of 1 to 63 bytes",
        )
    };
    let (normal, duress) = lines.map_err(|_| bad())?;
    let sized = |pin: &[u8]| (1..=63).contains(&pin.len());
    if !sized(&normal) || !sized(&duress) || bool::from(normal.ct_eq(&duress)) {
        return Err(bad());
    }
    Pins::enroll(&normal, &duress, weak).map_err(|err| fail(128, err))
}

/// The socket, and the open folder that its path leads through.
struct CeremonySocket {
    path: PathBuf,
    _folder: File,
}

impl Drop for CeremonySocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn volatile(magic: u64) -> bool {
    const TMPFS: u64 = 0x0102_1994;
    const RAMFS: u64 = 0x8584_58f6;
    matches!(magic, TMPFS | RAMFS)
}

/// Move the public bundle over `bundle.json`, so a reader never sees half of one and a new
/// guardian can take the folder of one that ended.
fn publish(folder: &Path, bundle: &str) -> io::Result<()> {
    let staged = folder.join(format!(".bundle.{}.json", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)?;
    writeln!(file, "{bundle}")
        .and_then(|()| fs::rename(&staged, folder.join("bundle.json")))
        .inspect_err(|_| {
            let _ = fs::remove_file(&staged);
        })
}

fn enroll(folder: &Path, weak: bool, allow_durable: bool) -> Result<String> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| fail(103, "process hardening failed"))?;
    // `MAN-43`: not a symbolic link, and this user's own. The components leave out what follows the
    // folder's name, because a slash there would follow a link.
    let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW;
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(folder.components().collect::<PathBuf>())
        .map_err(|err| fail(139, err))?;
    let found = opened.metadata().map_err(|err| fail(139, err))?;
    if !found.is_dir()
        || found.mode() & 0o7777 != 0o700
        || found.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(fail(
            139,
            "ceremony folder must be this user's own directory with mode 0700",
        ));
    }
    if !allow_durable {
        let facts = rustix::fs::fstatfs(&opened).map_err(|err| fail(139, err))?;
        if !volatile(facts.f_type as u64) {
            return Err(fail(102, "configuration filesystem must be tmpfs or ramfs"));
        }
    }
    // One guardian at a time: the lock lasts as long as this process holds the folder open.
    rustix::fs::flock(&opened, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|err| fail(140, format!("another guardian has the ceremony folder: {err}")))?;
    // From here on the opened folder, whatever its path names later.
    let folder = Path::new("/proc/self/fd").join(opened.as_raw_fd().to_string());
    let path = folder.join("ceremony.sock");
    let listener = UnixListener::bind(&path).map_err(|err| fail(140, err))?;
    let socket = CeremonySocket {
        path,
        _folder: opened,
    };
    fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))
        .map_err(|err| fail(140, err))?;
    if weak {
        log::ERR.say("WARNING: weak PIN digest cost (--allow-weak-kdf or BTC_POLICY_ALLOW_WEAK_KDF=1): test guardians only".into());
    }
    if allow_durable {
        log::ERR.say("WARNING: storage that survives a reboot is allowed (--allow-durable-config): test guardians only".into());
    }
    let (signing, channel, bundle) = Held::keys(Key::generate)?;
    let pins = read_pins(weak)?;
    let mut held = Held {
        signing,
        channel,
        pins,
        allow_durable,
        endorsed: None,
    };
    publish(&folder, &bundle).map_err(|err| fail(128, err))?;
    writeln!(io::stdout(), "{bundle}")
        .and_then(|()| io::stdout().flush())
        .map_err(|err| fail(128, err))?;
    let mut trouble = transport::Trouble::default();
    loop {
        // The keys exist in this process only, so a failed `accept` must not end it.
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) => {
                trouble.wait("accepting a ceremony request", &err);
                continue;
            }
        };
        // MAN-43: another user gets no answer.
        if !same_user(&stream) {
            continue;
        }
        let request = receive(&stream, CEREMONY);
        let response = match request.as_ref().map(|bytes| bytes.as_slice()) {
            Ok([b'e', pilot @ (0 | 1), text @ ..]) => held.endorse(text, *pilot == 1),
            Ok([b's', pilot @ (0 | 1), text @ ..]) => {
                let ready = std::str::from_utf8(text)
                    .map_err(|err| fail(64, err))
                    .and_then(|path| runtime::prepare(&held, Path::new(path), *pilot == 1))
                    .and_then(|ready| {
                        ready.claim()?;
                        Ok(ready)
                    });
                match ready {
                    Ok(ready) => {
                        drop(listener);
                        drop(socket);
                        if let Err((status, message)) = ready.finish_claim() {
                            let _ = write!(stream, "{status}\n{message}");
                            return Err((status, message));
                        }
                        let _ = stream.write_all(b"0\nserving point reached");
                        drop(stream);
                        return runtime::serve(held, ready).map_err(|err| fail(143, err));
                    }
                    Err(reason) => Err(reason),
                }
            }
            _ => Err(fail(142, "malformed ceremony request")),
        };
        let (status, message) = match response {
            Ok(output) => (0, output),
            Err(error) => error,
        };
        let _ = write!(stream, "{status}\n{message}");
    }
}

/// `--ceremony` is the pure-Lean guardian's name for `--enroll`.
pub const USAGE: &str = "\
Usage: btc-policy-node-rs --v2 --help
       btc-policy-node-rs --v2 --ceremony|--enroll DIR [--allow-weak-kdf] [--allow-durable-config]
       btc-policy-node-rs --v2 --endorse DIR FILE [--pilot-mainnet]
       btc-policy-node-rs --v2 --start DIR FILE [--pilot-mainnet]";

pub fn main(args: &[String]) -> u8 {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let action = match words.as_slice() {
        ["--help"] => Ok(USAGE.into()),
        ["--ceremony" | "--enroll", folder, flags @ ..]
            if flags
                .iter()
                .all(|flag| matches!(*flag, "--allow-weak-kdf" | "--allow-durable-config")) =>
        {
            enroll(
                Path::new(folder),
                flags.contains(&"--allow-weak-kdf")
                    || std::env::var("BTC_POLICY_ALLOW_WEAK_KDF").as_deref() == Ok("1"),
                flags.contains(&"--allow-durable-config"),
            )
        }
        [mode @ ("--endorse" | "--start"), folder, file, flags @ ..]
            if flags.is_empty() || flags == ["--pilot-mainnet"] =>
        {
            client(
                Path::new(folder),
                Path::new(file),
                *mode == "--start",
                !flags.is_empty(),
            )
        }
        _ => Err(fail(2, USAGE)),
    };
    let told = action.and_then(|message| {
        let told = writeln!(io::stdout(), "{message}").and_then(|()| io::stdout().flush());
        match told {
            // An endorsement is worth its text only. A start has claimed its generation by now,
            // whatever became of the text.
            Err(err) if words.first() == Some(&"--endorse") => Err(fail(128, err)),
            _ => Ok(()),
        }
    });
    match told {
        Ok(()) => 0,
        Err((code, message)) => {
            // The code must reach the caller even if the text cannot.
            let _ = writeln!(io::stderr(), "{message}");
            code
        }
    }
}
