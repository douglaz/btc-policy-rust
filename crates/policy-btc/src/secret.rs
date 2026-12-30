//! The one reader of secret files (`OPR-16`): the backend cookie, the coordinator credential and the
//! key of the test signer. All of them are refused for the same reasons.

use std::fs::Metadata;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use zeroize::Zeroizing;

/// Why a secret file was not read. The text names the path and nothing that the file holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Unread {
    Absent(String),
    Refused(String),
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent(reason) | Self::Refused(reason) => f.write_str(reason),
        }
    }
}

/// Whether this is a regular file of this user that nobody else can read.
pub fn private(metadata: &Metadata) -> bool {
    metadata.is_file()
        && metadata.mode() & 0o077 == 0
        && metadata.uid() == rustix::process::geteuid().as_raw()
}

/// Read a regular file of at most `cap` bytes that only this user can read. `what` names its use.
/// The buffer is allocated once, so that no unwiped part of it is left behind.
pub fn read_secret(what: &str, path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>, Unread> {
    let named = |reason: &str| format!("{what} {} {reason}", path.display());
    let refused = |reason: &str| Unread::Refused(named(reason));
    // No link is followed, and no FIFO is waited for.
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(|err| match err.kind() {
            ErrorKind::NotFound => Unread::Absent(named("does not exist")),
            _ => refused(&format!("cannot be opened: {err}")),
        })?;
    let metadata = file
        .metadata()
        .map_err(|err| refused(&format!("cannot be read: {err}")))?;
    if !private(&metadata) {
        return Err(refused("must be a regular file that only its owner can read"));
    }
    let mut text = Zeroizing::new(vec![0; cap + 1]);
    let mut end = 0;
    while end < text.len() {
        match file.read(&mut text[end..]) {
            Ok(0) => break,
            Ok(count) => end += count,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(refused(&format!("cannot be read: {err}"))),
        }
    }
    if end > cap {
        return Err(refused("is too large"));
    }
    text.truncate(end);
    Ok(text)
}
