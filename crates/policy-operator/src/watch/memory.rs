//! What `watch` keeps of the alerts that it consumed, and the file beside the authorization record that
//! holds it for the next run (`OPR-87`, "Consumed events" and "The watch file").

use crate::poll::{lowercase_hex, Queue, Spend, QUEUE};
use crate::record::same_file;
use crate::rev5::create_file;
use policy_btc::secret::{private, read_secret, Unread};
use policy_crypto::sha256;
use rustix::fs::{flock, FlockOperation, OFlags};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The SHA-256 of the three members that a spend is known by, in hexadecimal digits. Nothing that a guardian
/// chose is kept in another form, except its cursor.
pub(super) type Mark = String;

pub(super) fn mark(spend: &Spend) -> Mark {
    let Spend { kind, txid, outpoint } = spend;
    hex::encode(sha256(format!("{}\n{txid}\n{outpoint}", kind.name()).as_bytes()))
}

/// What is kept of one guardian's queue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Kept {
    /// The last cursor that was read.
    cursor: u64,
    /// The spends that were consumed, the last one first.
    consumed: Vec<Mark>,
    /// Those of the last readable answer.
    pub(super) listed: BTreeSet<Mark>,
}

/// What one readable answer brought.
pub(super) struct Fresh<'a> {
    /// The spends that were not consumed before, each once.
    pub(super) spends: Vec<(&'a Spend, Mark)>,
    /// How the queue lost events that were not read, if it did.
    pub(super) gap: Option<&'static str>,
}

impl Kept {
    pub(super) fn consume<'a>(&mut self, queue: &'a Queue) -> Fresh<'a> {
        // The queue has dropped `cursor - held` numbers in all. More than the last cursor means that one of
        // them came after everything that was read.
        let gap = if queue.cursor < self.cursor {
            Some("cursor went back")
        } else if queue.cursor - queue.held > self.cursor {
            Some("alerts dropped")
        } else {
            None
        };
        let known: BTreeSet<_> = self.consumed.iter().collect();
        let mut listed = BTreeSet::new();
        let mut spends = Vec::new();
        for spend in &queue.spends {
            let mark = mark(spend);
            if listed.insert(mark.clone()) && !known.contains(&mark) {
                spends.push((spend, mark));
            }
        }
        // The events come in the order of their numbers, so the last of them was consumed last.
        let before = std::mem::take(&mut self.consumed);
        let all = spends.iter().rev().map(|(_, mark)| mark.clone()).chain(before);
        // Every listed spend stays, and of the others as many as a queue can hold.
        let mut others = 0;
        self.consumed = all
            .filter(|mark| {
                others += usize::from(!listed.contains(mark));
                listed.contains(mark) || others <= QUEUE
            })
            .collect();
        self.cursor = queue.cursor;
        self.listed = listed;
        Fresh { spends, gap }
    }
}

/// The file of one vault beside a record, its lock, and the name of a new file before it takes its place.
pub(crate) struct Place {
    file: PathBuf,
    lock: PathBuf,
    next: PathBuf,
    /// The whole `manifest_hash`.
    hash: String,
    nodes: usize,
}

#[derive(Deserialize)]
struct Stored {
    manifest_hash: String,
    nodes: Vec<StoredNode>,
}

#[derive(Deserialize)]
struct StoredNode {
    cursor: u64,
    spends: Vec<String>,
}

impl Place {
    /// Beside the record, so that every command that is given the record can find it. One record can serve
    /// two vaults.
    pub(crate) fn new(journal: &Path, hash: &[u8; 32], nodes: usize) -> Self {
        let hash = hex::encode(hash);
        let beside = |ending: &str| {
            let mut name = journal.as_os_str().to_owned();
            name.push(format!(".{}.watch{ending}", &hash[..16]));
            PathBuf::from(name)
        };
        let (file, lock, next) = (beside(""), beside(".lock"), beside(".new"));
        Self {
            file,
            lock,
            next,
            hash,
            nodes,
        }
    }

    /// Whether this path leads to the watch file or to a file beside it.
    pub(super) fn holds(&self, path: &Path) -> bool {
        [&self.file, &self.lock, &self.next].iter().any(|own| same_file(own, path))
    }

    /// Keep every other watch out for as long as the file that comes back is open. The lock's file is never
    /// replaced or deleted, because a second file of its name would hold a second lock.
    pub(crate) fn lock(&self) -> Result<File, String> {
        let named = |reason: String| format!("the lock of the watch file {}: {reason}", self.lock.display());
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let mut open = OpenOptions::new();
        open.write(true).create(true).truncate(false).mode(0o600).custom_flags(flags.bits().cast_signed());
        let file = open.open(&self.lock).map_err(|error| named(error.to_string()))?;
        if !file.metadata().is_ok_and(|found| private(&found)) {
            return Err(named("it must be a regular file that only its owner can read or write".into()));
        }
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|error| match error {
            rustix::io::Errno::WOULDBLOCK => named("another watch holds it. One at a time uses a record".into()),
            error => named(error.to_string()),
        })?;
        Ok(file)
    }

    /// What the last run kept, or nothing if there is no file yet.
    pub(super) fn load(&self) -> Result<Vec<Kept>, String> {
        let file = self.file.display();
        // Two queues of marks for each guardian, and what stands around them.
        let limit = 4096 + self.nodes * 2 * QUEUE * 72;
        let bytes = match read_secret("the watch file", &self.file, limit) {
            Ok(bytes) => bytes,
            Err(Unread::Absent(_)) => return Ok(vec![Kept::default(); self.nodes]),
            Err(Unread::Refused(reason)) => return Err(reason),
        };
        // Only this program writes the file, so one that does not read back to the same bytes is damaged.
        let stored: Option<Stored> = serde_json::from_slice(&bytes).ok();
        let kept = stored.as_ref().map(|stored| stored.nodes.iter().map(StoredNode::kept).collect::<Vec<_>>());
        let (Some(stored), Some(kept)) = (stored, kept) else {
            return Err(damaged(&file));
        };
        let whole = kept.iter().flat_map(|kept| &kept.consumed).all(|mark| mark.len() == 64 && lowercase_hex(mark));
        if !whole || render(&stored.manifest_hash, &kept).as_bytes() != bytes.as_slice() {
            return Err(damaged(&file));
        }
        if stored.manifest_hash != self.hash || kept.len() != self.nodes {
            return Err(format!("the watch file {file} belongs to another vault"));
        }
        Ok(kept)
    }

    /// Replace the file whole. The new one is on the disk before it takes the name, and the name before this
    /// returns.
    pub(super) fn save(&self, kept: &[Kept]) -> Result<(), String> {
        let named = |reason: String| format!("the watch file {} cannot be replaced: {reason}", self.file.display());
        // A run that was killed here left it. The lock keeps every other watch out.
        match std::fs::remove_file(&self.next) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(named(error.to_string())),
            _ => {}
        }
        create_file(&self.next, &render(&self.hash, kept)).map_err(named)?;
        std::fs::rename(&self.next, &self.file).map_err(|error| named(error.to_string()))?;
        sync_folder(&self.file).map_err(|error| named(error.to_string()))
    }

    /// Delete the file and what a killed run left of it, and tell whether one of them was there. The lock's file stays,
    /// and its holder calls this.
    pub(crate) fn delete(&self) -> Result<bool, String> {
        let mut there = false;
        for path in [&self.file, &self.next] {
            match std::fs::remove_file(path) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(format!("{} cannot be deleted: {error}", path.display()));
                }
                removed => there |= removed.is_ok(),
            }
        }
        sync_folder(&self.file).map_err(|error| format!("the deletion of {}: {error}", self.file.display()))?;
        Ok(there)
    }
}

fn damaged(file: &impl std::fmt::Display) -> String {
    format!(
        "the watch file {file} is damaged. Move it away to start again. Then every spend that a guardian still \
         lists is told again"
    )
}

fn sync_folder(file: &Path) -> std::io::Result<()> {
    let folder = file.parent().filter(|folder| !folder.as_os_str().is_empty());
    File::open(folder.unwrap_or(Path::new(".")))?.sync_all()
}

impl StoredNode {
    /// A mark of the last answer has a `+` after it.
    fn kept(&self) -> Kept {
        let marks = self.spends.iter().map(|spend| (spend.trim_end_matches('+').to_owned(), spend.ends_with('+')));
        Kept {
            cursor: self.cursor,
            consumed: marks.clone().map(|(mark, _)| mark).collect(),
            listed: marks.filter(|(_, listed)| *listed).map(|(mark, _)| mark).collect(),
        }
    }
}

fn render(hash: &str, kept: &[Kept]) -> String {
    let nodes = kept.iter().map(|kept| {
        let spends = kept.consumed.iter().map(|mark| {
            let listed = if kept.listed.contains(mark) { "+" } else { "" };
            format!("\"{mark}{listed}\"")
        });
        let spends: Vec<_> = spends.collect();
        format!("\n{{\"cursor\": {}, \"spends\": [{}]}}", kept.cursor, spends.join(", "))
    });
    let nodes: Vec<_> = nodes.collect();
    format!("{{\"v\": 1, \"manifest_hash\": \"{hash}\", \"nodes\": [{}]}}\n", nodes.join(", "))
}

/// Whether the last line of a log was cut short. One that cannot be read is taken as cut.
pub(super) fn cut_short(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let last = || -> std::io::Result<bool> {
        let mut file = OpenOptions::new().read(true).custom_flags(OFlags::NONBLOCK.bits().cast_signed()).open(path)?;
        let found = file.metadata()?;
        if !found.is_file() || found.size() == 0 {
            return Ok(false);
        }
        let mut last = [0];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut last)?;
        Ok(last != *b"\n")
    };
    last().unwrap_or(true)
}

#[cfg(test)]
mod tests;
