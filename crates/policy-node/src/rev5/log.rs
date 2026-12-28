//! What a guardian prints while it serves. One thread for each stream does the writing, so a reader
//! that stalls stops that thread alone, whatever lock the caller holds (`STO-13`).

use std::backtrace::{Backtrace, BacktraceStatus};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

/// How many lines wait for a stalled reader. Later ones are dropped and counted.
pub const WAITING: usize = 256;

struct Line {
    text: String,
    /// The calls behind a panic, not formatted yet. That takes long, so the stream's thread does it.
    trace: Option<Backtrace>,
}

struct Queue {
    lines: VecDeque<Line>,
    dropped: u64,
    served: bool,
    /// The thread has taken a line and has not written it yet.
    writing: bool,
}

pub struct Stream {
    name: &'static str,
    write: fn(&str) -> io::Result<()>,
    /// Held to move a line in or out, never to write one.
    queue: Mutex<Queue>,
    more: Condvar,
}

pub static OUT: Stream = Stream::new("log-out", |line| writeln!(io::stdout(), "{line}"));
pub static ERR: Stream = Stream::new("log-err", |line| writeln!(io::stderr(), "{line}"));

impl Stream {
    const fn new(name: &'static str, write: fn(&str) -> io::Result<()>) -> Self {
        Self {
            name,
            write,
            queue: Mutex::new(Queue {
                lines: VecDeque::new(),
                dropped: 0,
                served: false,
                writing: false,
            }),
            more: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Print this line in its turn. It waits for no reader once `start` has run. False when the
    /// line was dropped, so that its caller does not count it as told.
    pub fn say(&self, text: String) -> bool {
        self.put(Line { text, trace: None })
    }

    fn put(&self, line: Line) -> bool {
        let mut queue = self.queue();
        if !queue.served {
            drop(queue);
            return self.print(&line).is_ok();
        }
        let room = queue.lines.len() < WAITING;
        if room {
            queue.lines.push_back(line);
            self.more.notify_all();
        } else {
            queue.dropped += 1;
        }
        room
    }

    fn print(&self, line: &Line) -> io::Result<()> {
        (self.write)(&line.text)?;
        match &line.trace {
            Some(trace) => (self.write)(&trace.to_string()),
            None => Ok(()),
        }
    }

    /// The next line, and once all have left, how many were dropped behind them.
    fn next(&self) -> Line {
        let idle = |queue: &mut Queue| queue.lines.is_empty() && queue.dropped == 0;
        let mut queue = self.queue();
        queue.writing = false;
        self.more.notify_all();
        let mut queue = (self.more.wait_while(queue, idle)).unwrap_or_else(PoisonError::into_inner);
        queue.writing = true;
        queue.lines.pop_front().unwrap_or_else(|| {
            let dropped = std::mem::take(&mut queue.dropped);
            let text = format!(
                "WARNING: {dropped} lines were dropped here, because nothing read this output"
            );
            Line { text, trace: None }
        })
    }

    /// Wait until every line is written, or for so long.
    fn drain(&self, time: Duration) {
        let waits = |queue: &mut Queue| queue.served && (queue.writing || !queue.lines.is_empty());
        drop(self.more.wait_timeout_while(self.queue(), time, waits));
    }

    fn start(&'static self) -> io::Result<()> {
        let mut queue = self.queue();
        if !queue.served {
            thread::Builder::new()
                .name(self.name.into())
                .spawn(move || loop {
                    // A closed or full output costs its lines only.
                    let _ = self.print(&self.next());
                })?;
            queue.served = true;
        }
        Ok(())
    }
}

/// Give both streams their thread, once for the process.
pub fn start() -> io::Result<()> {
    OUT.start()?;
    ERR.start()
}

/// Dropped by the main thread as it ends, a panic included: the process ends with it, and the
/// reason still waits in the queue. A stalled reader delays that end by one second.
pub struct LastWords;

impl Drop for LastWords {
    fn drop(&mut self) {
        ERR.drain(Duration::from_secs(1));
    }
}

/// Print panics the same way. The standard hook writes to standard error before it unwinds, so a
/// panic under the policy lock would keep that lock for as long as a reader stalls. As in that
/// hook, `RUST_BACKTRACE` adds the calls. Only their addresses are taken here: finding their names
/// is slow, and the poison path waits for the lock (`DUR-7`).
pub fn take_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let thread = thread::current();
        let name = thread.name().unwrap_or("unnamed");
        let trace = Backtrace::capture();
        ERR.put(Line {
            text: format!("the {name} thread {panic}"),
            trace: (trace.status() == BacktraceStatus::Captured).then_some(trace),
        });
    }));
}
