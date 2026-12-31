//! `watch`: the poll of `status` on a timer (`OPR-60`, `OPR-87`). Whatever starts or ends is one line of JSON,
//! and every alarm runs the Operator's own program. An event counts as told only once its line was taken.

mod alarm;
mod memory;

use crate::poll::{journal, Poller, READS};
use crate::record::{self, same_file};
use crate::recover::{say, status, Args, Stop};
use crate::status::{positive, STALE};
use crate::submit::Io;
use alarm::{About, Alarm, Memory, News, Rules};
use memory::cut_short;
pub(crate) use memory::Place;
use rustix::fs::OFlags;
use serde::Serialize;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const WATCH: &str = "\
Usage:
  btc-policy-operator-rs watch --sealed <DIR> [--key <PATH>] [--bearers <PATH>] [--journal <PATH>]
      [--stale-secs <SECONDS>] [--interval <SECONDS>] [--once | --count <NUMBER>] [--log <PATH>]
      [--on-alert <ABSOLUTE_PATH>] [--hook-secs <SECONDS>] [--burst <NUMBER>] [--burst-secs <SECONDS>]
";

const HELP: &str = "
Polls every guardian as `status` does, until you stop it. Each alarm that starts or ends is one line of JSON.

--journal    the authorization record. Beside it the watch keeps what it has told already, so that a restart
             repeats nothing and skips nothing that the guardians still list. Without it every pending request
             and every spend counts as unknown, and a restart tells every spend again
--interval   the pause between two polls. Default: 30. Keep it well below hold_secs: a freeze has to arrive
             before the payment that it stops
--once       one poll. --count makes that many
--log        a file that gets every line too
--on-alert   a program that runs for every alarm, with two arguments: the class and the line. It gets nothing
             else but BTC_POLICY_ALERT_CLASS, BTC_POLICY_ALERT_SUMMARY and BTC_POLICY_ALERT_JSON
--hook-secs  how long that program may take before it is killed. Default: 10
--burst, --burst-secs   how many refused channel messages in how many seconds are an alarm. Default: 3 in 300
--key, --bearers and --stale-secs are those of `status`.

What a line says is the word of guardians. One of them can invent a spend, and can hide one. Your own Bitcoin
Core decides: see `balance`.

This watch runs on the coordinator's machine. Whoever controls that machine can silence it, so silence proves
nothing. That holds also for the alarm that the recovery keys are in use. If --on-alert reaches nobody, a line
`hook-failed` says so, and nothing else does: test it, and look at the watch itself from time to time.

Exit status: 0 if no alarm was raised, 1 if the command refused or nothing took a line, 2 if the arguments are
wrong, 3 if an alarm was raised.
";

/// The time between two looks at a hook that runs.
const LOOK: Duration = Duration::from_millis(20);

/// The arguments after `watch`. Returns the exit status.
pub fn watch(args: &[OsString], io: &mut Io<'_>) -> u8 {
    match command(args, io) {
        Ok(status) => status,
        Err(stop) => status(Err(stop), WATCH, io.err),
    }
}

struct Settings {
    interval: Duration,
    /// The number of polls, or nothing for no end.
    count: Option<u64>,
    log: Option<PathBuf>,
    hook: Option<PathBuf>,
    patience: u64,
}

fn command(args: &[OsString], io: &mut Io<'_>) -> Result<u8, Stop> {
    if args.iter().any(|arg| arg == "--help") {
        return say(io.out, &format!("{WATCH}{HELP}")).map(|()| 0);
    }
    let own = [
        "--stale-secs",
        "--interval",
        "--count",
        "--log",
        "--on-alert",
        "--hook-secs",
        "--burst",
        "--burst-secs",
    ];
    let args = Args::read_with(args, &[&READS[..], &own].concat(), "", &["--once"])?;
    let number = |name, usual| positive(&args, name).map(|given| given.unwrap_or(usual));
    let count = match (args.all("--once").next(), positive(&args, "--count")?) {
        (Some(_), Some(_)) => return Err(Stop::Usage("give either --once or --count".into())),
        (Some(_), None) => Some(1),
        (None, count) => count,
    };
    let settings = Settings {
        interval: Duration::from_secs(number("--interval", 30)?),
        count,
        log: args.path("--log"),
        hook: args.path("--on-alert"),
        patience: number("--hook-secs", 10)?,
    };
    if settings.hook.as_ref().is_some_and(|hook| !hook.is_absolute()) {
        return Err(Stop::Usage("--on-alert is an absolute path".into()));
    }
    let mut rules = Rules {
        stale: number("--stale-secs", STALE)?,
        burst: number("--burst", 3)?,
        window: Duration::from_secs(number("--burst-secs", 300)?),
        needed: 0,
    };
    let poller = Poller::open(&args, io.clock)?;
    rules.needed = usize::from(poller.live.manifest.t);
    let journal = journal(&args)?;
    let nodes = poller.nodes();
    let place = journal.as_deref().map(|journal| Place::new(journal, &poller.live.checked.hash, nodes));
    let own = |log: &Path| {
        let record = journal.as_deref().is_some_and(|journal| same_file(journal, log));
        record || place.as_ref().is_some_and(|place| place.holds(log))
    };
    let foreign = || match settings.log.as_deref().is_some_and(own) {
        true => Err("--log is the authorization record or a file that the watch keeps beside it. Name another file"),
        false => Ok(()),
    };
    foreign()?;
    // Held to the end of the command.
    let _lock = place.as_ref().map(Place::lock).transpose()?;
    let kept = match &place {
        Some(place) => {
            let kept = place.load()?;
            // A file that cannot be replaced is refused now, and not after the first alarm.
            place.save(&kept)?;
            kept
        }
        None => vec![Default::default(); nodes],
    };
    // Once more, now that these files are there: a link to one that was not led nowhere before.
    foreign()?;
    let mut watch = Watch {
        settings: &settings,
        screen: Sink::default(),
        log: settings.log.as_deref().map(Log::open).transpose()?,
    };
    let mut held = journal.as_deref().map(record::read).transpose()?.unwrap_or_default();
    let mut memory = Memory::new(kept);
    let (mut polls, mut raised, mut lost_record, mut lost_file) = (0, false, false, false);
    loop {
        let rows = poller.poll();
        if let Some(journal) = &journal {
            // The record grows only. If it cannot be read now, what it held before still counts.
            match record::read(journal) {
                Ok(read) => (held, lost_record) = (read, false),
                Err(reason) if !lost_record => {
                    lost_record = true;
                    note(io, &format!("{reason}. The watch goes on with what it read of it before"));
                }
                Err(_) => {}
            }
        }
        let news = memory.assess(&rows, &held, &rules);
        raised |= !news.raised.is_empty();
        let heard = watch.tell(&news, io);
        polls += 1;
        let live = rows.iter().filter(|row| row.down(rules.stale).is_none()).count();
        if heard {
            // Last, so that a run that ends before this leaves its events to the next one.
            match place.as_ref().map_or(Ok(()), |place| place.save(&memory.kept)) {
                Ok(()) => lost_file = false,
                Err(reason) if !lost_file => {
                    lost_file = true;
                    note(io, &format!("{reason}. The watch goes on and tries again after the next poll"));
                }
                Err(_) => {}
            }
        }
        let summary = format!("watch: poll {polls}: {live} of {nodes} guardians are live, {} alarms hold", memory.active());
        let shown = watch.screen.take(&summary, "standard output", io.out, io.err);
        if !heard {
            return Err("nothing took a line of the last poll, so nobody can hear this watch. The next run tells its \
                        events again"
                .into());
        }
        if settings.count.is_some_and(|count| polls >= count) {
            return Ok(match (raised, shown) {
                (true, _) => 3,
                (false, true) => 0,
                (false, false) => 1,
            });
        }
        io.clock.sleep(settings.interval);
    }
}

/// Tell standard error. If it is gone, nothing stops for it.
fn note(io: &mut Io<'_>, text: &str) {
    let _ = say(io.err, &format!("watch: {text}\n"));
}

#[derive(Serialize)]
struct Line<'a> {
    at: u64,
    class: &'a str,
    state: &'a str,
    key: &'a str,
    level: &'a str,
    summary: &'a str,
}

fn line(at: u64, state: &str, (class, key): &About, alarm: &Alarm) -> String {
    let line = Line {
        at,
        class: class.name(),
        state,
        key,
        level: &alarm.level,
        summary: &alarm.summary,
    };
    serde_json::to_string(&line).expect("a line of texts and one number")
}

/// One place where lines go.
#[derive(Default)]
struct Sink {
    /// The last write failed, and may have left a part of its line.
    broken: bool,
}

impl Sink {
    /// Write one line from the start of a line. True if it was taken whole. A failure is told once, until a
    /// line is taken again.
    fn take(&mut self, text: &str, name: &str, stream: &mut dyn Write, err: &mut dyn Write) -> bool {
        // The end of a broken line goes by itself: if it is not taken, nothing may follow it.
        let ended = if self.broken { write(stream, "\n") } else { Ok(()) };
        let written = ended.and_then(|()| write(stream, &format!("{text}\n")));
        if let Err(error) = &written {
            if !self.broken {
                let _ = say(err, &format!("watch: {name} does not take the lines of the watch: {error}\n"));
            }
        }
        self.broken = written.is_err();
        !self.broken
    }
}

fn write(stream: &mut dyn Write, text: &str) -> std::io::Result<()> {
    stream.write_all(text.as_bytes())?;
    stream.flush()
}

/// The file of `--log`. It is opened for every line, so that a line never goes into a file that was moved away.
struct Log<'a> {
    path: &'a Path,
    sink: Sink,
}

impl<'a> Log<'a> {
    fn open(path: &'a Path) -> Result<Self, String> {
        append(path).map_err(|error| format!("--log {} cannot be written: {error}", path.display()))?;
        // An earlier run can have ended inside a line.
        let sink = Sink {
            broken: cut_short(path),
        };
        Ok(Self { path, sink })
    }

    fn take(&mut self, text: &str, err: &mut dyn Write) -> bool {
        struct Appended<'a>(&'a Path, Option<File>);
        impl Write for Appended<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let file = match self.1.take() {
                    Some(file) => file,
                    None => append(self.0)?,
                };
                self.1.insert(file).write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.1.as_mut().map_or(Ok(()), Write::flush)
            }
        }
        self.sink.take(text, &self.path.display().to_string(), &mut Appended(self.path, None), err)
    }
}

/// No FIFO without a reader is waited for.
fn append(path: &Path) -> std::io::Result<File> {
    let flags = OFlags::NONBLOCK.bits().cast_signed();
    OpenOptions::new().append(true).create(true).mode(0o600).custom_flags(flags).open(path)
}

struct Watch<'a> {
    settings: &'a Settings,
    screen: Sink,
    log: Option<Log<'a>>,
}

impl Watch<'_> {
    /// All lines of a poll, and then all hooks. False if a line was taken nowhere. The others are written and
    /// run all the same.
    fn tell(&mut self, news: &News, io: &mut Io<'_>) -> bool {
        let at = io.clock.wall();
        let mut heard = true;
        let raised: Vec<_> = news.raised.iter().map(|(about, alarm)| (about, alarm, line(at, "raised", about, alarm))).collect();
        for (_, _, line) in &raised {
            heard &= self.write(line, io);
        }
        for (about, alarm) in &news.cleared {
            heard &= self.write(&line(at, "cleared", about, alarm), io);
        }
        let Some(hook) = &self.settings.hook else {
            return heard;
        };
        for (about, alarm, text) in &raised {
            if let Err(level) = run_hook(hook, self.settings.patience, about.0.name(), &alarm.summary, text) {
                let summary = format!("the program of --on-alert failed for this alarm: {level}. Nobody may have heard of it");
                let failed = Alarm { level, summary };
                heard &= self.write(&line(io.clock.wall(), "hook-failed", about, &failed), io);
            }
        }
        heard
    }

    /// Standard output and the log both get the line. One that took it is enough.
    fn write(&mut self, text: &str, io: &mut Io<'_>) -> bool {
        let shown = self.screen.take(text, "standard output", io.out, io.err);
        let logged = self.log.as_mut().is_some_and(|log| log.take(text, io.err));
        shown || logged
    }
}

/// Run the Operator's program for one alarm, apart from the watch. It gets the two arguments and three
/// variables, and nothing else that the watch has.
fn run_hook(hook: &Path, patience: u64, class: &str, summary: &str, line: &str) -> Result<(), String> {
    let mut command = Command::new(hook);
    command.args([class, line]).env_clear();
    command.envs([
        ("BTC_POLICY_ALERT_CLASS", class),
        ("BTC_POLICY_ALERT_SUMMARY", summary),
        ("BTC_POLICY_ALERT_JSON", line),
    ]);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let started = policy_ffi::apart::apart(&mut command).and_then(|()| command.spawn());
    let mut child = started.map_err(|error| format!("it did not start: {error}"))?;
    let begun = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(status.code().map_or("it was killed".into(), |code| format!("it ended with the exit status {code}")));
            }
            // What cannot be waited for is treated as what takes too long.
            Ok(None) if begun.elapsed().as_secs() < patience => std::thread::sleep(LOOK),
            _ => break,
        }
    }
    // Its process group has its number, and keeps it until it is reaped below.
    let _ = rustix::process::kill_process_group(rustix::process::Pid::from_child(&child), rustix::process::Signal::KILL);
    let _ = child.wait();
    Err(format!("it was killed after {patience} s"))
}

#[cfg(test)]
mod tests;
