//! One supervisor for Bitcoin Core's long operations (`WTC-4`): the full UTXO-set scan, and the load,
//! the import and the history scans of the vault wallet.
//!
//! The work runs on its own connection with no total deadline, and only that connection brings a
//! result. Separate quick calls read the progress. The owner calls [`Scan::poll`] from its own
//! loop, so no thread, lock or caller waits for the scan. A scan is never aborted: Core's abort
//! names no owner, so it could stop another program's scan.

use crate::{BitcoinRpcClient, BtcError, LongCall, MAX_RPC_RESPONSE_BYTES};
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Why a scan that somebody else aborted has no result.
pub(crate) const STOPPED: &str = "the full scan was stopped before it was complete";

/// The reply of a long call that is still open.
pub trait Pending {
    fn poll(&mut self) -> Option<Result<Value, BtcError>>;
}

/// What the supervised readers need from the outside. Tests script it with their own clock.
pub trait Backend: Sized {
    type Call: Pending;
    /// The same backend at the endpoint of one of its wallets. It serves every other call too.
    fn wallet(&self, name: &str) -> Self;
    /// Monotonic time since any fixed moment.
    fn now(&self) -> Duration;
    fn sleep(&self, time: Duration);
    fn call(&self, method: &str, params: Value, limit: usize) -> Result<Value, BtcError>;
    fn call_long(&self, method: &str, params: Value, limit: usize) -> Self::Call;
    /// Start a quick call with its own deadline. Polling its result never blocks.
    fn call_quick(&self, method: &str, params: Value) -> Self::Call;

    /// The raw bytes of the complete replies so far, if the backend counts them.
    fn received(&self) -> u64 {
        0
    }

    /// `call` for a reply whose long strings may be cut (`BitcoinRpcClient::call_trimmed`).
    fn call_trimmed(&self, method: &str, params: Value, limit: usize) -> Result<Value, BtcError> {
        self.call(method, params, limit)
    }

    fn quick(&self, method: &str, params: Value) -> Result<Value, BtcError> {
        self.call(method, params, MAX_RPC_RESPONSE_BYTES)
    }

    /// The active block at a height, or nothing when no block occupies it.
    fn active_hash(&self, height: u64) -> Result<Option<String>, BtcError> {
        match self.quick("getblockhash", json!([height])) {
            Ok(hash) => Ok(Some(text(&hash)?)),
            Err(BtcError::Rpc { code: -8, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

pub(crate) fn text(value: &Value) -> Result<String, BtcError> {
    let missing = || BtcError::Protocol("the backend reply lacks a string".into());
    value.as_str().map(str::to_owned).ok_or_else(missing)
}

impl Backend for BitcoinRpcClient {
    type Call = LongCall;

    fn wallet(&self, name: &str) -> Self {
        self.at_wallet(name)
    }

    fn now(&self) -> Duration {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed()
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }

    fn call(&self, method: &str, params: Value, limit: usize) -> Result<Value, BtcError> {
        self.call_bounded(method, params, limit)
    }

    fn quick(&self, method: &str, params: Value) -> Result<Value, BtcError> {
        BitcoinRpcClient::call(self, method, params)
    }

    fn received(&self) -> u64 {
        self.received.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn call_trimmed(&self, method: &str, params: Value, limit: usize) -> Result<Value, BtcError> {
        BitcoinRpcClient::call_trimmed(self, method, params, limit)
    }

    fn call_quick(&self, method: &str, params: Value) -> LongCall {
        BitcoinRpcClient::call_quick(self, method, params, self.response_limit())
    }

    fn call_long(&self, method: &str, params: Value, limit: usize) -> LongCall {
        BitcoinRpcClient::call_long(self, method, params, limit)
    }
}

/// The times of `WTC-4`. The programs use [`Limits::FIXED`] only.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The least time between two progress reads.
    pub sample: Duration,
    /// The first stall window.
    pub stall: Duration,
    /// The first retry delay, which doubles on each consecutive failure.
    pub retry: Duration,
    pub retry_max: Duration,
}

impl Limits {
    pub const FIXED: Self = Self {
        sample: Duration::from_secs(10),
        stall: Duration::from_secs(600),
        retry: Duration::from_secs(1),
        retry_max: Duration::from_secs(60),
    };
}

pub(crate) struct Backoff {
    limits: Limits,
    failures: u32,
}

impl Backoff {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            failures: 0,
        }
    }

    pub fn next(&mut self) -> Duration {
        let factor = 1 << self.failures.min(16);
        self.failures += 1;
        (self.limits.retry * factor).min(self.limits.retry_max)
    }
}

enum Phase<C> {
    Idle,
    Open(C),
    /// No scan of ours is open. `busy` when the backend is still serving another one.
    Waiting {
        until: Duration,
        busy: bool,
    },
}

/// An unbroken run of successful progress reads that showed no advance.
#[derive(Clone, Copy)]
struct Still {
    since: Duration,
    running: bool,
}

/// One long call. Only the full scan is repeated here: wallet work is first compared with what the
/// wallet holds (`WTC-7`).
#[derive(Clone, PartialEq)]
pub(crate) struct Work {
    pub name: &'static str,
    pub method: &'static str,
    pub params: Value,
}

const FULL_SCAN: &str = "scantxoutset";
/// How often a caller that waits for wallet work looks for its reply.
const TICK: Duration = Duration::from_millis(50);

impl Work {
    fn progress(&self) -> (&'static str, Value) {
        match self.method {
            FULL_SCAN => (FULL_SCAN, json!(["status"])),
            _ => ("getwalletinfo", json!([])),
        }
    }

    /// What one progress reply shows: nothing running, or a whole percentage. No reading at all if
    /// the reply says neither.
    fn sample(&self, value: &Value) -> Option<Option<u8>> {
        let percent = match (self.method, value, &value["scanning"]) {
            (FULL_SCAN, Value::Null, _) | (_, _, Value::Bool(false)) => return Some(None),
            (FULL_SCAN, ..) => value["progress"].as_u64()?,
            (_, _, scanning) => (scanning["progress"].as_f64()? * 100.0) as u64,
        };
        Some(Some(percent.min(100) as u8))
    }
}

pub struct Scan<C> {
    work: Work,
    /// The reply cap. A scan reply grows with the number of coins.
    cap: usize,
    limits: Limits,
    phase: Phase<C>,
    backoff: Backoff,
    window: Duration,
    sampled: Duration,
    /// A single outstanding progress call. Its result applies only to the phase that sent it.
    progress: Option<(C, bool)>,
    percent: Option<u8>,
    /// The highest percentage of the open scan.
    reached: Option<u8>,
    still: Option<Still>,
    stalled: bool,
}

impl<C: Pending> Scan<C> {
    pub fn new(script: &[u8], cap: usize, limits: Limits) -> Self {
        let descriptor = format!("raw({})", hex::encode(script));
        let work = Work {
            name: "the full scan",
            method: FULL_SCAN,
            params: json!(["start", [descriptor]]),
        };
        Self {
            work,
            cap,
            limits,
            phase: Phase::Idle,
            backoff: Backoff::new(limits),
            window: limits.stall,
            sampled: Duration::ZERO,
            progress: None,
            percent: None,
            reached: None,
            still: None,
            stalled: false,
        }
    }

    /// Do one piece of wallet work and wait for its reply, however long it takes. A failure is not
    /// repeated here. The stall window goes on growing while the same work fails.
    pub(crate) fn run(
        &mut self,
        backend: &impl Backend<Call = C>,
        work: Work,
        say: &mut dyn FnMut(String),
    ) -> Result<Value, BtcError> {
        if self.work != work {
            self.work = work;
            self.reset();
        }
        self.open(backend);
        loop {
            backend.sleep(TICK);
            if let Some(reply) = self.poll(backend, say) {
                return reply;
            }
            if !self.open_now() {
                return Err(BtcError::Network("the backend sent no reply".into()));
            }
        }
    }

    /// Ask for one complete scan. Nothing changes while one is already wanted.
    pub fn want(&mut self, backend: &impl Backend<Call = C>) {
        if matches!(self.phase, Phase::Idle) {
            self.open(backend);
        }
    }

    /// Drop a retry that nothing needs any more. An open scan keeps its connection.
    pub fn forgo_retry(&mut self) {
        if matches!(self.phase, Phase::Waiting { .. }) {
            self.reset();
        }
    }

    pub fn wanted(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    /// The backend may still be running a scan that this program started.
    pub fn open_now(&self) -> bool {
        matches!(self.phase, Phase::Open(_))
    }

    /// The scan is reported stalled, or it failed and waits for its retry.
    pub fn stalled(&self) -> bool {
        self.stalled || matches!(self.phase, Phase::Waiting { busy: false, .. })
    }

    /// The last reported whole percentage of the scan the backend is running.
    pub fn percent(&self) -> Option<u8> {
        self.percent
    }

    fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.backoff = Backoff::new(self.limits);
        self.window = self.limits.stall;
        self.settle_down();
    }

    fn settle_down(&mut self) {
        if let Some((_, current)) = &mut self.progress {
            *current = false;
        }
        self.percent = None;
        self.reached = None;
        self.still = None;
        self.stalled = false;
    }

    fn open(&mut self, backend: &impl Backend<Call = C>) {
        // A progress read reserves the scan for a moment, so the first one comes a full interval
        // after the start.
        self.sampled = backend.now();
        self.settle_down();
        let (method, params) = (self.work.method, self.work.params.clone());
        self.phase = Phase::Open(backend.call_long(method, params, self.cap));
    }

    fn wait(&mut self, now: Duration, busy: bool, stall_retry: bool) -> Duration {
        if stall_retry {
            self.window *= 2;
        }
        self.settle_down();
        let delay = self.backoff.next();
        let until = now + delay;
        self.phase = Phase::Waiting { until, busy };
        delay
    }

    /// Advance the work without blocking for the scan. A complete scan is returned once. An error
    /// was reported and will be retried, unless the caller gives up.
    pub fn poll(
        &mut self,
        backend: &impl Backend<Call = C>,
        say: &mut dyn FnMut(String),
    ) -> Option<Result<Value, BtcError>> {
        let now = backend.now();
        match &mut self.phase {
            Phase::Idle => {
                self.take_progress();
                return None;
            }
            Phase::Waiting { until, .. } if now >= *until => {
                self.open(backend);
                return None;
            }
            Phase::Waiting { .. } => {}
            Phase::Open(call) => {
                if let Some(reply) = call.poll() {
                    return self.finish(now, reply, say);
                }
            }
        }
        if self.progress.is_none() && now.saturating_sub(self.sampled) >= self.limits.sample {
            self.sampled = now;
            let (method, params) = self.work.progress();
            let status = backend.call_quick(method, params);
            self.progress = Some((status, true));
        }
        if let Some(status) = self.take_progress() {
            self.observe(now, status, say);
        }
        None
    }

    fn take_progress(&mut self) -> Option<Result<Value, BtcError>> {
        let (call, current) = self.progress.as_mut()?;
        let (status, current) = (call.poll()?, *current);
        self.progress = None;
        current.then_some(status)
    }

    fn finish(
        &mut self,
        now: Duration,
        reply: Result<Value, BtcError>,
        say: &mut dyn FnMut(String),
    ) -> Option<Result<Value, BtcError>> {
        if self.work.method != FULL_SCAN {
            match reply {
                Ok(_) => self.reset(),
                Err(_) => {
                    self.wait(now, false, self.stalled);
                }
            }
            return Some(reply);
        }
        let error = match reply {
            Ok(value) => match value["success"].as_bool() {
                Some(true) => {
                    self.reset();
                    return Some(Ok(value));
                }
                Some(false) => BtcError::Protocol(STOPPED.into()),
                None => {
                    BtcError::Protocol("the full scan reply lacks a boolean success field".into())
                }
            },
            Err(BtcError::Rpc { code: -8, .. }) => {
                let delay = self.wait(now, true, false);
                say(format!(
                    "Bitcoin Core is running another full scan: waiting for it to end, next try in {} s",
                    delay.as_secs()
                ));
                return None;
            }
            Err(error) => error,
        };
        let delay = self.wait(now, false, self.stalled);
        say(format!(
            "WARNING: the full scan failed ({error}): retry in {} s",
            delay.as_secs()
        ));
        Some(Err(error))
    }

    /// Judge one progress read. A failed one is no evidence and breaks the run of samples.
    fn observe(
        &mut self,
        now: Duration,
        status: Result<Value, BtcError>,
        say: &mut dyn FnMut(String),
    ) {
        let Some(percent) = status.ok().and_then(|value| self.work.sample(&value)) else {
            self.percent = None;
            self.still = None;
            return;
        };
        self.percent = percent;
        if !self.open_now() {
            return;
        }
        let advanced = percent > self.reached;
        if advanced && self.reached.replace(percent.unwrap_or(0)).is_some() {
            self.still = None;
            if std::mem::take(&mut self.stalled) {
                say(format!("{} advances again", self.work.name));
            }
        }
        let running = percent.is_some();
        let Some(still) = self.still.filter(|still| still.running == running) else {
            self.still = Some(Still {
                since: self.sampled,
                running,
            });
            return;
        };
        // A reply can wait for its reader, so it is evidence of the time when it was asked for.
        if self.sampled.saturating_sub(still.since) < self.window {
            return;
        }
        let minutes = self.window.as_secs() / 60;
        if !running {
            // Dropping the call closes its silent connection.
            let delay = self.wait(now, false, true);
            say(format!(
                "WARNING: Bitcoin Core has run no scan for {minutes} min and sent no reply: \
                 the connection counts as lost, next try in {} s",
                delay.as_secs()
            ));
        } else if !std::mem::replace(&mut self.stalled, true) {
            say(format!(
                "WARNING: {} has not advanced for {minutes} min: still waiting for it",
                self.work.name
            ));
        }
    }
}
