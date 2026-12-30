//! The authorization record (`OPR-54`): one line for each request, on the disk before its first byte
//! leaves. Nothing protects it from a coordinator that is hostile already.

use rustix::fs::OFlags;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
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

/// Add one whole line to the record. A new file is owner-only from birth.
pub(crate) fn add(path: &Path, entry: &Entry<'_>) -> Result<(), String> {
    let refused = |reason: String| format!("the record {} cannot be written: {reason}", path.display());
    append(path, entry).map_err(|error| refused(error.to_string()))
}

fn append(path: &Path, entry: &Entry<'_>) -> std::io::Result<()> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut file: File = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(flags.bits().cast_signed())
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("it is not a regular file"));
    }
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
    use std::os::unix::fs::MetadataExt;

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
        std::fs::remove_file(&path).unwrap();
        // What keeps no line is no record.
        assert!(add(Path::new("/dev/null"), &entry).is_err());
    }
}
