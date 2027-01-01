//! The things that a person types (`OPR-6`, `OPR-7`, `OPR-44`): the line that confirms and the
//! PIN. Both come straight from the descriptor, one byte at a time, into locked memory.

use crate::recover::{say, Stop};
use policy_ffi::locked::Locked;
use rustix::io::Errno;
use rustix::termios::{isatty, tcgetattr, tcsetattr, LocalModes, OptionalActions, Termios};
use std::io::Write;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// The longest PIN in bytes (`WIR-16`).
const LONGEST: usize = 64;

/// One line. It has room for the byte after the longest one, which must be the end.
struct Line {
    bytes: [u8; LONGEST + 1],
    size: usize,
}

impl Default for Line {
    fn default() -> Self {
        Self {
            bytes: [0; LONGEST + 1],
            size: 0,
        }
    }
}

impl Zeroize for Line {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.size.zeroize();
    }
}

/// A PIN in locked memory, wiped when it goes.
pub(crate) struct Pin(Locked<Line>);

impl Pin {
    pub(crate) fn text(&self) -> &str {
        std::str::from_utf8(&self.0.bytes[..self.0.size]).expect("a PIN that was read as text")
    }

    pub(crate) fn same(&self, other: &Self) -> bool {
        bool::from(self.0.bytes.ct_eq(&other.0.bytes) & (self.0.size as u8).ct_eq(&(other.0.size as u8)))
    }

}

#[derive(PartialEq, Eq)]
enum End {
    Newline,
    Input,
}

/// An input wait that checks for an interrupt without buffering the next byte.
pub(crate) fn setup_read(
    input: BorrowedFd<'_>,
    bytes: &mut [u8],
    cancelled: &AtomicBool,
) -> Result<usize, Errno> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut fds = [PollFd::new(&input, PollFlags::IN)];
    let interval = Timespec { tv_sec: 0, tv_nsec: 100_000_000 };
    loop {
        if cancelled.load(Ordering::Acquire) {
            return Err(Errno::CANCELED);
        }
        match poll(&mut fds, Some(&interval)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => match rustix::io::read(input, &mut *bytes) {
                Err(Errno::AGAIN | Errno::INTR) => {}
                result => return result,
            },
            Err(error) => return Err(error),
        }
    }
}

/// Read one line of at most `cap` bytes and nothing after it.
fn line(input: BorrowedFd<'_>, cap: usize, cancelled: Option<&AtomicBool>) -> Result<(Locked<Line>, End), String> {
    let mut line = Locked::<Line>::new()?;
    loop {
        let size = line.size;
        let bytes = &mut line.bytes[size..=size];
        let read = match cancelled {
            Some(flag) => setup_read(input, bytes, flag),
            None => rustix::io::read(input, &mut *bytes),
        };
        let count = match read {
            Err(Errno::INTR) => continue,
            Err(error) => return Err(format!("standard input cannot be read: {error}")),
            Ok(count) => count,
        };
        if count == 0 {
            return Ok((line, End::Input));
        }
        if line.bytes[size] == b'\n' {
            return Ok((line, End::Newline));
        }
        if size == cap {
            return Err("the line is too long".into());
        }
        line.size += 1;
    }
}

/// Whether the next line is exactly this text. The end of the input confirms nothing.
pub(crate) fn typed(input: BorrowedFd<'_>, text: &str) -> bool {
    matches!(
        line(input, text.len().min(LONGEST), None),
        Ok((line, End::Newline)) if &line.bytes[..line.size] == text.as_bytes()
    )
}

pub(crate) fn setup_typed(input: BorrowedFd<'_>, text: &str, cancelled: &AtomicBool) -> bool {
    matches!(
        line(input, text.len().min(LONGEST), Some(cancelled)),
        Ok((line, End::Newline)) if &line.bytes[..line.size] == text.as_bytes()
    )
}

/// Ask for the one word that authorizes. Nothing else does.
pub(crate) fn confirm(input: BorrowedFd<'_>, err: &mut dyn Write) -> Result<(), Stop> {
    say(err, "Type SPEND to authorize:")?;
    if typed(input, "SPEND") {
        Ok(())
    } else {
        Err("not confirmed. Nothing was sent".into())
    }
}

/// A terminal whose echo is off until this goes.
pub(crate) struct Quiet<'a> {
    input: BorrowedFd<'a>,
    before: Option<Termios>,
}

impl<'a> Quiet<'a> {
    pub(crate) fn new(input: BorrowedFd<'a>) -> Result<Self, String> {
        if !isatty(input) {
            return Ok(Self {
                input,
                before: None,
            });
        }
        let refused = |error| format!("the terminal's echo cannot be turned off: {error}");
        let before = tcgetattr(input).map_err(refused)?;
        let mut quiet = before.clone();
        quiet.local_modes &=
            !(LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK | LocalModes::ECHONL);
        // What was typed before the prompt was shown on the screen, so it is not taken as the PIN.
        tcsetattr(input, OptionalActions::Flush, &quiet).map_err(refused)?;
        Ok(Self {
            input,
            before: Some(before),
        })
    }

    /// What is left of a line that was too long goes too, or the next program would read it.
    pub(crate) fn restore(&mut self) -> Result<bool, String> {
        let Some(before) = self.before.take() else {
            return Ok(false);
        };
        tcsetattr(self.input, OptionalActions::Flush, &before)
            .map_err(|error| format!("the terminal's echo cannot be turned on again: {error}. Type reset"))?;
        Ok(true)
    }
}

impl Drop for Quiet<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Ask for the PIN with the echo off. It is the last thing that the command reads, so it can end with
/// the input.
pub(crate) fn pin(input: BorrowedFd<'_>, err: &mut dyn Write) -> Result<Pin, Stop> {
    read_pin(input, err, "PIN: ", LONGEST, None)
}

pub(crate) fn setup_pin(input: BorrowedFd<'_>, err: &mut dyn Write, prompt: &str, cancelled: &AtomicBool) -> Result<Pin, Stop> {
    read_pin(input, err, prompt, 63, Some(cancelled))
}

fn read_pin(input: BorrowedFd<'_>, err: &mut dyn Write, prompt: &str, cap: usize, cancelled: Option<&AtomicBool>) -> Result<Pin, Stop> {
    let mut quiet = Quiet::new(input)?;
    say(err, prompt)?;
    let read = line(input, cap, cancelled);
    if quiet.restore()? {
        say(err, "\n")?;
    }
    let (line, end) = read?;
    if cancelled.is_some() && end != End::Newline {
        return Err("the PIN line is incomplete".into());
    }
    if line.size == 0 {
        return Err("the PIN is empty. Nothing was sent".into());
    }
    if std::str::from_utf8(&line.bytes[..line.size]).is_err() {
        return Err("the PIN is not text. Nothing was sent".into());
    }
    Ok(Pin(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::AsFd;

    /// What the reader leaves behind for the next one shows that it reads nothing early.
    #[test]
    fn a_line_ends_exactly_where_it_must() {
        let longest = "é".repeat(LONGEST / 2);
        let over = format!("{longest}1");
        let secret = |text: &[u8]| {
            let (mut read, mut write) = std::io::pipe().unwrap();
            write.write_all(text).unwrap();
            drop(write);
            let mut said = Vec::new();
            let pin = pin(read.as_fd(), &mut said);
            assert_eq!(said, b"PIN: ");
            let mut rest = String::new();
            read.read_to_string(&mut rest).unwrap();
            (pin.ok().map(|pin| pin.text().to_owned()), rest)
        };
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(secret(b"1234\nrest"), (some("1234"), "rest".into()));
        assert_eq!(secret(b"12 "), (some("12 "), String::new()));
        assert_eq!(secret(longest.as_bytes()), (some(&longest), String::new()));
        assert_eq!(secret(format!("{longest}\nx").as_bytes()), (some(&longest), "x".into()));
        for refused in [over.as_bytes(), format!("{over}\n").as_bytes(), b"", b"\n", b"\xff\n"] {
            assert_eq!(secret(refused).0, None);
        }

        let word = |text: &[u8]| {
            let (read, mut write) = std::io::pipe().unwrap();
            write.write_all(text).unwrap();
            drop(write);
            let mut said = Vec::new();
            let accepted = confirm(read.as_fd(), &mut said).is_ok();
            assert_eq!(said, b"Type SPEND to authorize:");
            accepted
        };
        assert!(word(b"SPEND\n1234"));
        for refused in [&b"SPEND"[..], b"SPEND \n", b"spend\n", b"SPENDS\n", b"SPEN\n", b" SPEND\n", b"\n", b""] {
            assert!(!word(refused), "{refused:?}");
        }
    }

    #[test]
    fn a_terminal_shows_no_pin_and_gets_its_echo_back() {
        let desk = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&desk).unwrap();
        unlockpt(&desk).unwrap();
        let name = ptsname(&desk, Vec::new()).unwrap();
        let screen = File::options().read(true).write(true).open(name.to_str().unwrap()).unwrap();
        let mut desk = File::from(desk);
        let echoes = || tcgetattr(&screen).unwrap().local_modes.contains(LocalModes::ECHO);
        assert!(echoes());

        /// Types the PIN when the prompt is there, as a person does.
        struct Typist<'a>(&'a mut File, &'a File, Vec<u8>);
        impl Write for Typist<'_> {
            fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
                let echoes = tcgetattr(&*self.1).unwrap().local_modes.contains(LocalModes::ECHO);
                if text == b"PIN: " {
                    assert!(!echoes, "the prompt came before the echo was off");
                    self.0.write_all(b"1234\n")?;
                }
                self.2.extend(text);
                Ok(text.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut typist = Typist(&mut desk, &screen, Vec::new());
        let read = pin(screen.as_fd(), &mut typist).unwrap();
        assert_eq!((read.text(), typist.2.as_slice()), ("1234", &b"PIN: \n"[..]));
        assert!(echoes());
        // The terminal gives back only what this test writes now.
        (&screen).write_all(b"end").unwrap();
        let mut shown = [0; 3];
        desk.read_exact(&mut shown).unwrap();
        assert_eq!(&shown, b"end");

        // A prompt that is lost ends the command with the echo on.
        let mut broken = &mut [0u8; 2][..];
        assert!(pin(screen.as_fd(), &mut broken).is_err());
        assert!(echoes());
    }
}
