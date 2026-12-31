#![forbid(unsafe_code)]

use policy_operator::backup;
use policy_operator::delivery::Monotonic;
use policy_operator::escape_wallet;
use policy_operator::funding;
use policy_operator::recover::{self, At};
use policy_operator::refresh;
use policy_operator::retire;
use policy_operator::rotate;
use policy_operator::sign;
use policy_operator::spend;
use policy_operator::status;
use policy_operator::submit::Io;
use policy_operator::timelock::Timelock;
use policy_operator::watch;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};

/// An interrupted command that reads the chain exits 1 and says what it leaves behind (`OPR-50`).
/// `written` is what can be there once the chain is read.
fn exit_on_interrupt(at: Arc<Mutex<At>>, written: &'static str) -> std::io::Result<()> {
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    std::thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            let at = *at.lock().expect("the command's place");
            if at == At::Sending {
                let _ = signal_hook::low_level::emulate_default_handler(signal);
            }
            let left = match at {
                At::Writing => written,
                _ => "the command did not finish, nothing was written or sent",
            };
            let mut text = format!("interrupted: {left}\n");
            if at == At::Scanning {
                text += "Bitcoin Core may still be finishing this program's full scan. Its result is \
                         lost. A later run waits for it to end, then starts its own.\n";
            }
            // The command ends also when nobody can read this.
            let _ = std::io::stderr().write_all(text.as_bytes());
            std::process::exit(1);
        }
    });
    Ok(())
}

fn usage() -> String {
    String::from(
        "Usage: btc-policy-operator-rs <command> [args...]\n\
         Commands:\n  \
           key new --out FILE\n  \
           ceremony assemble --spec FILE --out DIR [--allow-shared-parent]\n  \
           ceremony seal --assembly DIR [--allow-shared-parent]\n  \
           backup challenge | backup verify DIR (see backup --help)\n  \
           escape-wallet init | escape-wallet serve (see escape-wallet --help)\n  \
           receive --sealed DIR (see receive --help)\n  \
           balance (--sealed DIR | --backup FILE) --core IP:PORT --core-auth FILE (see balance --help)\n  \
           recover plan | recover finalize (see recover --help)\n  \
           spend plan | spend submit (see spend --help)\n  \
           freeze (see freeze --help)\n  \
           refresh plan | refresh submit (see refresh --help)\n  \
           status --sealed DIR (see status --help)\n  \
           pending --sealed DIR --journal FILE (see pending --help)\n  \
           watch --sealed DIR (see watch --help)\n  \
           retire plan --sealed DIR (see retire --help)\n  \
           rotate plan | rotate sweep | rotate complete (see rotate --help)\n  \
           test-sign (see test-sign --help)\n",
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    let name = raw.first().and_then(|name| name.to_str()).unwrap_or_default();
    let ours = [
        "receive", "balance", "backup", "recover", "spend", "freeze", "refresh", "status", "pending", "watch", "test-sign",
        "escape-wallet", "retire", "rotate",
    ];
    if ours.contains(&name) {
        // The dust check needs it, and nobody should have to know that in an emergency.
        std::env::set_var("LEAN_ABORT_ON_PANIC", "1");
        let at = Arc::new(Mutex::new(At::Reading));
        // Nobody may take the end of a command that submits for a statement about the request, so it has
        // no handler (`OPR-51`). `rotate sweep` has one until its scan has ended. What the others of these hold is
        // a key or a read credential.
        let sweeps = name == "rotate" && raw.get(1).is_some_and(|arg| arg == "sweep");
        let holds = ["freeze", "status", "pending", "watch", "test-sign", "escape-wallet"].contains(&name)
            || sweeps
            || raw.get(1).is_some_and(|arg| arg == "submit");
        if holds {
            // The PIN and the credential stay out of a dump, and out of reach of a debugger.
            use rustix::process::{set_dumpable_behavior, DumpableBehavior};
            set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        }
        if !holds || sweeps {
            let written = match name {
                "recover" => {
                    "the file of --out may exist, and a broadcast that was asked for may have been sent"
                }
                "retire" => "the file of --record may exist and may be unfinished, and nothing was sent",
                "rotate" => {
                    "--sweep may be unfinished, --record may lack its line, the watch file may be deleted, and \
                     nothing was sent. Run the step again, with a new folder for --sweep"
                }
                "backup" => "the file of --out may exist, and nothing was sent",
                _ => "the folder of --out may exist and may be unfinished, and nothing was sent",
            };
            exit_on_interrupt(Arc::clone(&at), written)?;
        }
        let (args, now) = (&raw[1..], |now: At| *at.lock().expect("the command's place") = now);
        // `Stdout` and `Stderr` call a write to a descriptor that takes none a success. A plain file does not.
        let mut out = File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
        let mut err = File::from(std::io::stderr().as_fd().try_clone_to_owned()?);
        let (out, err) = (&mut out, &mut err);
        let status = match name {
            "receive" => funding::receive(args, out, err),
            "balance" => funding::balance(args, out, err, &now),
            "recover" => recover::run(args, out, err, &now),
            _ => {
                let stdin = std::io::stdin();
                let mut io = Io {
                    input: stdin.as_fd(),
                    out,
                    err,
                    at: &now,
                    clock: &Monotonic,
                };
                match name {
                    "backup" => backup::backup(args, &mut io),
                    "escape-wallet" => escape_wallet::escape_wallet(args, &mut io),
                    "spend" => spend::spend(args, &mut io),
                    "refresh" => refresh::refresh(args, &mut io),
                    "status" => status::status(args, &mut io),
                    "pending" => status::pending(args, &mut io),
                    "watch" => watch::watch(args, &mut io),
                    "retire" => retire::retire(args, &mut io),
                    "rotate" => rotate::rotate(args, &mut io),
                    "test-sign" => sign::test_sign(args, &mut io),
                    _ => spend::freeze(args, &mut io),
                }
            }
        };
        std::process::exit(status.into());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The library's own streams call a write to a descriptor that takes none a success (`OPR-4`).
    let tell = |stream: std::os::fd::BorrowedFd<'_>, text: &str| {
        File::from(stream.try_clone_to_owned()?).write_all(text.as_bytes())
    };
    if args.is_empty() {
        tell(std::io::stderr().as_fd(), &usage())?;
        std::process::exit(2);
    }
    if args[0] == "--help" || args[0] == "-h" {
        return Ok(tell(std::io::stdout().as_fd(), &usage())?);
    }
    use std::path::Path;
    // The flag may stand anywhere, once.
    let mut words: Vec<&str> = args.iter().map(String::as_str).collect();
    let flag = words.iter().position(|word| *word == "--allow-shared-parent");
    let shared = flag.filter(|_| words[0] == "ceremony").map(|at| words.remove(at)).is_some();
    match words.as_slice() {
        ["key", "new", "--out", path] => return Ok(policy_operator::rev5::key_new(Path::new(path))?),
        ["ceremony", "assemble", "--spec", spec, "--out", path] => {
            let (input, mut err) = (std::io::stdin(), File::from(std::io::stderr().as_fd().try_clone_to_owned()?));
            let ask = |lock: &Timelock| lock.ask(input.as_fd(), &mut err);
            return Ok(policy_operator::rev5::assemble(Path::new(spec), Path::new(path), shared, ask)?);
        }
        ["ceremony", "seal", "--assembly", path] => {
            return Ok(policy_operator::rev5::seal(Path::new(path), shared)?);
        }
        _ => {}
    }
    // The name is not repeated: it may hold anything.
    tell(std::io::stderr().as_fd(), &format!("unknown command or wrong arguments\n{}", usage()))?;
    std::process::exit(2);
}
