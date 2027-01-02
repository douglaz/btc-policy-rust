//! What `setup` tells the Operator about the vault (`MAN-26`, `MAN-29`), and the one
//! question that it asks before it writes anything (`OPR-78`, `OPR-79`).

use crate::recover::hundredths;
use crate::terminal::setup_typed;
use std::sync::atomic::AtomicBool;
use policy_fed::rev5::GuardianConfig;
use std::io::Write;
use std::os::fd::BorrowedFd;
use std::time::{SystemTime, UNIX_EPOCH};

/// The default lock, 180 days.
const DEFAULT: u32 = 4_224_679;

/// The recovery timelock of a validated ceremony input.
pub struct Timelock {
    mainnet: bool,
    raw: u32,
    now: u64,
}

impl Timelock {
    pub(crate) fn new(network: &str, raw: u32) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        Self {
            mainnet: network == "bitcoin",
            raw,
            now: now.map_or(0, |now| now.as_secs()),
        }
    }

    fn secs(&self) -> u64 {
        u64::from(self.raw & 0xffff) * 512
    }

    fn days(&self) -> String {
        format!("{} days", hundredths(self.secs(), 86_400))
    }

    fn short(&self) -> bool {
        self.raw < DEFAULT
    }

    /// `OPR-78`: a short lock on mainnet takes its own value, because a wrapper can pipe a fixed word.
    fn typed_value(&self) -> bool {
        self.mainnet && self.short()
    }

    pub(crate) fn describe(&self) -> String {
        format!(
            "recovery timelock: {} ({} s, {} units of 512 seconds, raw value {})\n\
             earliest maturity for coins confirmed now: {}\n",
            self.days(),
            self.secs(),
            self.raw & 0xffff,
            self.raw,
            utc(self.now + self.secs())
        )
    }

    /// The line that confirms.
    fn answer(&self) -> String {
        if self.typed_value() {
            match self.secs() {
                secs @ ..86_400 => format!("{secs} seconds"),
                _ => self.days(),
            }
        } else {
            "yes".into()
        }
    }

    /// Show the lock and take the confirmation.
    pub fn ask(&self, input: BorrowedFd<'_>, err: &mut dyn Write, cancelled: &AtomicBool) -> Result<(), String> {
        let warning = if self.short() {
            "WARNING: this is below the default of 180.00 days. Once it is over, two recovery keys move the coins alone.\n"
        } else {
            ""
        };
        let question = format!("{}{warning}Type {} to confirm:\n", self.describe(), self.answer());
        err.write_all(question.as_bytes())
            .and_then(|()| err.flush())
            .map_err(|error| format!("the question cannot be shown: {error}"))?;
        if setup_typed(input, &self.answer(), cancelled) {
            Ok(())
        } else {
            Err("the recovery timelock was not confirmed. Nothing was written".into())
        }
    }

    /// The public record of a confirmation that `OPR-78` requires.
    pub(crate) fn record(&self) -> Option<(String, String)> {
        self.typed_value().then(|| {
            let text = format!(
                "The Operator typed the value of a recovery timelock below the default (OPR-78).\n\
                 typed: {}\nat: {}\n{}",
                self.answer(),
                utc(self.now),
                self.describe()
            );
            ("timelock-confirmation.txt".into(), text)
        })
    }
}

pub(crate) const ESCAPE_WARNING: &str =
    "WARNING: an escape wallet that shares a seed with another key of this vault turns duress into theft. \
     It has to be a multisig, with its keys made and kept apart from every other key, each in a different \
     place and none at home. No single key may be able to spend from it, and every way to spend from it has to \
     wait for a relative lock of at least 2016 blocks, about fourteen days (less is allowed on a test \
     network): a coercer who holds you can have whatever you can reach, and the lock gives help the time to come. On mainnet this program \
     refuses an escape wallet that fails one of these two. It cannot check who holds a key, or where.\n";

/// Explain both waits and the conditions under which the duress schedule can shorten.
pub(crate) fn advice(config: &GuardianConfig) -> String {
    let (delay, epsilon) = (config.duress_delay_secs, config.epsilon());
    let hold = config.hold_secs;
    let floor = delay.min(hold.saturating_sub(epsilon));
    let clock = |secs: u64| format!("{} h {:02} min", secs / 3_600, secs / 60 % 60);
    format!(
        "hold_secs {hold} ({}) is how long every Hot spend waits. duress_delay_secs {delay} ({}) is how long \
         the vault is set to stay quiet after a Duress PIN. Contacts who watch the escape wallet learn of coins that \
         arrive there. No sweep is sent before the quiet time is over, and nobody is told when the Duress PIN is \
         used. So help comes only after that, and only if the sweep goes through. The setup input can set each of the two.\n\
         duress_delay_secs {delay} is a ceiling and not a guarantee. A Hot spend that was accepted before the \
         first Duress PIN, was not broadcast, and whose fire window is still open when the guardian arms, brings \
         Lockdown forward to its fire time less epsilon_secs ({epsilon}), or to that moment if this is past. It \
         does so whether or not it can still be sent.\n\
         Without such a spend, and unless the guardian's clock is set back, Lockdown is due no earlier than \
         {floor} s after the first Duress PIN arrives: the smaller of duress_delay_secs and hold_secs less \
         epsilon_secs.\n",
        clock(hold),
        clock(delay)
    )
}

/// A time as a date of the Gregorian calendar.
fn utc(secs: u64) -> String {
    let days = secs / 86_400 + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    // The year of this count begins in March.
    let month = (5 * day + 2) / 153;
    let (day, month) = (day - (153 * month + 2) / 5 + 1, (month + 2) % 12 + 1);
    let year = era * 400 + year + u64::from(month <= 2);
    let (hour, minute) = (secs / 3_600 % 24, secs / 60 % 60);
    format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::utc;

    /// The dates are those of `date -u`.
    #[test]
    fn a_time_is_shown_as_its_date() {
        for (secs, date) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_782_399, "2000-02-28 23:59 UTC"),
            (951_782_400, "2000-02-29 00:00 UTC"),
            (1_798_761_599, "2026-12-31 23:59 UTC"),
            (1_835_438_400, "2028-02-29 12:00 UTC"),
            (4_107_542_400, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(utc(secs), date);
        }
    }
}
