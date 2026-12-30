//! The authorization record (`OPR-54`): one line for each request, on the disk before its first byte
//! leaves. Nothing protects it from a coordinator that is hostile already.

use policy_btc::secret::private;
use rustix::fs::OFlags;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Serialize)]
pub(crate) struct Entry<'a> {
    /// The version of this line.
    pub(crate) v: u8,
    pub(crate) commitment_id: &'a str,
    /// The unsigned transactions in the order of the request, as Bitcoin Core prints them.
    pub(crate) txids: &'a [String],
    pub(crate) display: &'a str,
    /// Seconds since 1970 by the wall clock.
    pub(crate) time: u64,
    /// The coins of a Spend in the order of its inputs, each as the 36 bytes of the transaction. They are
    /// private, and no message has them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outpoints_v1: Option<&'a [String]>,
}

/// What a record says that this coordinator sent. A member that says something else is not read.
#[derive(Default)]
pub(crate) struct Held {
    pub(crate) ids: HashSet<String>,
    pub(crate) txids: HashSet<String>,
}

#[derive(Deserialize)]
struct Line {
    commitment_id: String,
    txids: Vec<String>,
}

/// Read a record. A line that a crash cut short names nothing, because its request was never sent. A path
/// without a file is refused: as an empty record it would make every request a foreign one.
pub(crate) fn read(path: &Path) -> Result<Held, String> {
    collect(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => format!(
            "the record {} does not exist. Check --journal. The record of a new vault is an empty file that \
             only its owner can read",
            path.display()
        ),
        _ => format!("the record {} cannot be read: {error}", path.display()),
    })
}

fn collect(path: &Path) -> std::io::Result<Held> {
    let mut held = Held::default();
    for line in lines::<Line>(path)? {
        held.ids.insert(line.commitment_id);
        held.txids.extend(line.txids);
    }
    Ok(held)
}

/// The lines of an owner-only file that have this form. Every other line is passed over.
pub(crate) fn lines<T: DeserializeOwned>(path: &Path) -> std::io::Result<Vec<T>> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = OpenOptions::new().read(true).custom_flags(flags.bits().cast_signed()).open(path)?;
    judge(&file.metadata()?)?;
    let mut lines = Vec::new();
    for line in BufReader::new(file).split(b'\n') {
        lines.extend(serde_json::from_slice(&line?));
    }
    Ok(lines)
}

/// Add one whole line to the record. A new file is owner-only from birth.
pub(crate) fn add(path: &Path, entry: &Entry<'_>) -> Result<(), String> {
    append(path, entry).map_err(|error| refused(path, &error))
}

/// Refuse before the PIN what `add` would refuse after it. A record that is not there yet is made then.
pub(crate) fn check(path: &Path) -> Result<(), String> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        found => found.and_then(|found| judge(&found)).map_err(|error| refused(path, &error)),
    }
}

fn refused(path: &Path, error: &std::io::Error) -> String {
    format!("the record {} cannot be written: {error}. Nothing was sent", path.display())
}

/// A record holds the coins of each Spend, so nobody else may read it.
fn judge(found: &Metadata) -> std::io::Result<()> {
    let reason = "it must be a regular file that only its owner can read";
    private(found).then_some(()).ok_or_else(|| std::io::Error::other(reason))
}

/// Whether two names lead to one file, or would once it is made.
pub(crate) fn same_file(first: &Path, second: &Path) -> bool {
    let known = |path: &Path| path.metadata().ok().map(|found| (found.dev(), found.ino()));
    let named = |path: &Path| {
        let folder = path.parent().filter(|folder| !folder.as_os_str().is_empty());
        let folder = folder.unwrap_or(Path::new(".")).canonicalize().ok()?;
        Some(folder.join(path.file_name()?))
    };
    match (known(first), known(second)) {
        (None, None) => named(first).is_some() && named(first) == named(second),
        (first, second) => first == second,
    }
}

/// One whole line at the end of an owner-only file, on the disk before this returns.
pub(crate) fn append(path: &Path, entry: &impl Serialize) -> std::io::Result<()> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut file: File = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(flags.bits().cast_signed())
        .open(path)?;
    judge(&file.metadata()?)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
    let mut text = serde_json::to_string(entry)? + "\n";
    // A line that a crash cut short stays by itself.
    if file.seek(SeekFrom::End(0))? > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        if last != *b"\n" {
            text.insert(0, '\n');
        }
    }
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_record_only_grows_and_is_its_owners_alone() {
        let name = format!("operator-record-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_file(&path);
        let (txids, points) = (["aa".to_owned()], ["bb".to_owned()]);
        let mut entry = Entry {
            v: 1,
            commitment_id: "id",
            txids: &txids,
            display: "two\nlines",
            time: 7,
            outpoints_v1: Some(&points),
        };
        add(&path, &entry).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let first = concat!(
            r#"{"v":1,"commitment_id":"id","txids":["aa"],"display":"two\nlines","time":7,"#,
            r#""outpoints_v1":["bb"]}"#,
            "\n"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
        std::fs::write(&path, format!("{first}cut")).unwrap();
        entry.outpoints_v1 = None;
        add(&path, &entry).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let rest = text.strip_prefix(first).unwrap();
        assert!(rest.starts_with("cut\n{\"v\":1,") && rest.ends_with("\"time\":7}\n"), "{rest}");
        let held = read(&path).unwrap();
        assert!(held.ids.contains("id") && held.txids.contains("aa") && held.ids.len() == 1);
        // The coins in it are private.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(check(&path).is_err() && add(&path, &entry).is_err() && read(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        std::fs::remove_file(&path).unwrap();
        assert!(read(&path).is_err_and(|error| error.contains("does not exist")));
        // What keeps no line is no record.
        assert!(add(Path::new("/dev/null"), &entry).is_err());
    }
}
