//! What a guardian prints while it serves. One thread for each stream does the writing, so a reader
//! that stalls stops that thread alone, whatever lock the caller holds (`STO-13`).

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

/// How many lines wait for a stalled reader. Later ones are dropped and counted.
pub const WAITING: usize = 256;

struct Queue {
    lines: VecDeque<String>,
    dropped: u64,
    served: bool,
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
            }),
            more: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Print this line in its turn. It waits for no reader once `start` has run. False when the
    /// line was dropped, so that its caller does not count it as told.
    pub fn say(&self, line: String) -> bool {
        let mut queue = self.queue();
        if !queue.served {
            drop(queue);
            return (self.write)(&line).is_ok();
        }
        let room = queue.lines.len() < WAITING;
        if room {
            queue.lines.push_back(line);
            self.more.notify_one();
        } else {
            queue.dropped += 1;
        }
        room
    }

    /// The next line, and once all have left, how many were dropped behind them.
    fn next(&self) -> String {
        let idle = |queue: &mut Queue| queue.lines.is_empty() && queue.dropped == 0;
        let mut queue = self
            .more
            .wait_while(self.queue(), idle)
            .unwrap_or_else(PoisonError::into_inner);
        queue.lines.pop_front().unwrap_or_else(|| {
            let dropped = std::mem::take(&mut queue.dropped);
            format!("WARNING: {dropped} lines were dropped here, because nothing read this output")
        })
    }

    fn start(&'static self) -> io::Result<()> {
        let mut queue = self.queue();
        if !queue.served {
            thread::Builder::new()
                .name(self.name.into())
                .spawn(move || loop {
                    // A closed or full output costs its lines only.
                    let _ = (self.write)(&self.next());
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

/// Print panics the same way. The standard hook writes to standard error before it unwinds, so a
/// panic under the policy lock would keep that lock for as long as a reader stalls.
pub fn take_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let thread = thread::current();
        let name = thread.name().unwrap_or("unnamed");
        ERR.say(format!("the {name} thread {panic}"));
    }));
}
