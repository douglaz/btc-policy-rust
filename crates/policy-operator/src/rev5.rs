use policy_crypto::{rev5::Key, sha256};
use policy_fed::object_only;
use policy_fed::rev5::{
    artifact_json, check_configuration, read_artifact, read_ceremony, size_limit, verify_policy,
    Manifest, ARTIFACT_NAMES, WALLET_POLICY,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct Backup {
    pub(crate) vault_descriptor: String,
    pub(crate) network: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Index {
    generation: String,
    files: BTreeMap<String, String>,
}

object_only!(Backup, Index);

/// Make a new file with this text. If it cannot be written whole, it does not stay.
pub(crate) fn create_file(path: &Path, text: &str) -> Result<(), String> {
    create_file_on(path, text, Mode::Asked)
}

/// Make a new file for a secret, on a filesystem that shows the mode it was given (`MAN-46`).
pub(crate) fn create_secret_text(path: &Path, text: &str) -> Result<(), String> {
    create_file_on(path, text, Mode::Proved)
}

/// What a new file needs of its mode 0600: nothing on a medium that keeps none, or to ask for it, or to
/// see it as well.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Unkept,
    Asked,
    Proved,
}

fn create_file_on(path: &Path, text: &str, mode: Mode) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .mode(0o600)
        .open(path)
        .map_err(|err| err.to_string())?;
    // The umask may have taken bits from the mode above.
    let restricted = if mode == Mode::Unkept {
        Ok(())
    } else {
        file.set_permissions(Permissions::from_mode(0o600))
            .and_then(|()| {
                if mode == Mode::Proved && file.metadata()?.mode() & 0o777 != 0o600 {
                    return Err(std::io::Error::other("the filesystem did not give the file mode 0600"));
                }
                Ok(())
            })
    };
    let written = restricted.and_then(|()| file.write_all(text.as_bytes()))
        .and_then(|()| file.sync_all());
    written.map_err(|err| match std::fs::remove_file(path) {
        Ok(()) => format!("{err}. The unfinished file was removed"),
        Err(_) => format!("{err}. An unfinished file is left"),
    })
}

/// Write to a standard stream, checked and flushed (`OPR-4`). The library's own streams call a write to a
/// descriptor that takes none a success. A plain file does not.
fn tell(stream: impl AsFd, text: &str) -> Result<(), String> {
    let written = stream.as_fd().try_clone_to_owned().and_then(|own| {
        let mut own = fs::File::from(own);
        own.write_all(text.as_bytes())?;
        own.flush()
    });
    written.map_err(|error| format!("the output cannot be written: {error}"))
}

/// Make a new file that holds 32 secret bytes in hexadecimal (`OPR-16`).
pub(crate) fn create_secret(path: &Path, secret: &[u8; 32]) -> Result<(), String> {
    let mut text = Zeroizing::new([b'\n'; 65]);
    hex::encode_to_slice(secret, &mut text[..64]).map_err(|err| err.to_string())?;
    create_secret_text(path, std::str::from_utf8(&*text).expect("hexadecimal digits"))
}

pub fn key_new(path: &Path) -> Result<(), String> {
    let key = Key::generate()?;
    create_secret(path, key.secret_bytes())?;
    let line = format!("pubkey {}\n", hex::encode(key.public_key()));
    tell(std::io::stdout(), &line)
        .and_then(|()| tell(std::io::stderr(), "Back up this key separately. Losing it without a backup bricks the Normal path.\n"))
        .map_err(|error| format!("{error}. The key file was written"))
}

/// Whether a filesystem keeps no modes: that of FAT and exFAT media (`MAN-40`).
fn modeless(directory: &Path) -> Result<bool, String> {
    let found = rustix::fs::statfs(directory).map_err(|err| err.to_string())?;
    Ok([0x4d44, 0x2011_bab0].contains(&(found.f_type as u64)))
}

/// `MAN-40`: nobody else may be able to replace what the ceremony writes. Returns whether the folder can
/// not tell, which the owner has to accept with the flag that is `allowed`.
pub(crate) fn public_namespace(directory: &Path, allowed: bool) -> Result<bool, String> {
    let metadata = directory.metadata().map_err(|err| err.to_string())?;
    if !metadata.is_dir() {
        return Err("the parent of the ceremony's files is no folder".into());
    }
    let own = metadata.uid() == rustix::process::geteuid().as_raw();
    judge_namespace(metadata.permissions().mode(), own, modeless(directory)?, allowed)
}

fn judge_namespace(mode: u32, own: bool, modeless: bool, allowed: bool) -> Result<bool, String> {
    if modeless && !allowed {
        return Err("this filesystem keeps no modes, so anybody who can write to it could replace the \
             ceremony's files. --allow-shared-parent accepts that"
            .into());
    }
    if !modeless && !own {
        return Err("the folder of the ceremony's files belongs to another user, who could replace them".into());
    }
    if !modeless && mode & 0o022 != 0 {
        return Err("ceremony directory must have an owner-controlled namespace".into());
    }
    Ok(modeless)
}

/// The warning, and the line for the audit record (`OPS-35`).
pub(crate) fn tell_shared(shared: bool) -> Result<(), String> {
    if shared {
        tell(
            std::io::stderr(),
            "WARNING: this filesystem keeps no modes, so anybody who can write to it can replace the ceremony's files\n",
        )?;
        tell(std::io::stdout(), "override: --allow-shared-parent\n")?;
    }
    Ok(())
}

/// Create a folder with these files, owner-only whatever the umask (`MAN-32`). Nothing is created
/// when a file is over its size limit (`MAN-33`).
pub(crate) fn publish(directory: &Path, files: Vec<(String, String)>) -> Result<fs::File, String> {
    publish_on(directory, files, false)
}

pub(crate) fn check_sizes(files: &[(String, String)]) -> Result<(), String> {
    for (name, text) in files {
        if size_limit(name).is_some_and(|limit| text.len() > limit) {
            return Err(format!("{name} would exceed its size limit"));
        }
    }
    Ok(())
}

pub(crate) fn publish_on(directory: &Path, files: Vec<(String, String)>, shared: bool) -> Result<fs::File, String> {
    check_sizes(&files)?;
    DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .map_err(|err| err.to_string())?;
    if !shared {
        if let Err(error) = fs::set_permissions(directory, Permissions::from_mode(0o700)) {
            if !modeless(directory)? {
                return Err(error.to_string());
            }
        }
    }
    let mode = if shared { Mode::Unkept } else { Mode::Asked };
    for (name, text) in files {
        create_file_on(&directory.join(name), &text, mode)?;
    }
    let header = fs::File::open(directory).map_err(|err| err.to_string())?;
    header.sync_all().map_err(|err| err.to_string())?;
    Ok(header)
}

/// The end of most refusals of a backup (`OPR-92`).
const AGAIN: &str = "Fix: restore this file from another copy of the same sealed set";

/// The offline part of `backup verify` in the order of `OPR-92`. The first failure names the file and the fix.
/// `generation` is the manifest hash that the caller expects.
pub fn check_backup(directory: &Path, generation: Option<&str>) -> Result<Manifest, String> {
    let name = "backup-index.json";
    let read = |name: &str| read_artifact(directory, name).map_err(|reason| format!("{reason}. {AGAIN}"));
    let index: Index = artifact_json(&read(name)?).map_err(|reason| format!("{name}: {reason}. {AGAIN}"))?;
    let wrong = |reason: String| Err(format!("{name}: {reason}. {AGAIN}"));
    let required: BTreeSet<_> = ARTIFACT_NAMES
        .into_iter()
        .chain(["descriptor-backup.json", "configuration.toml"])
        .map(str::to_owned)
        .collect();
    if let Some(missing) = required.iter().find(|name| !index.files.contains_key(*name)) {
        return wrong(format!("it is missing {missing}"));
    }
    // So no name of the index leaves the folder.
    if let Some(other) = index.files.keys().find(|name| !required.contains(*name) && *name != WALLET_POLICY) {
        return wrong(format!("it names an unknown file: {other:?}"));
    }
    for (name, expected) in &index.files {
        if hex::encode(sha256(read(name)?.as_bytes())) != *expected {
            return Err(format!("{name}: its hash is not the one in backup-index.json. {AGAIN}"));
        }
    }
    let unread = |error: std::io::Error| format!("the folder cannot be listed: {error}. Fix: copy the sealed set again");
    for entry in fs::read_dir(directory).map_err(unread)? {
        let name = entry.map_err(unread)?.file_name();
        let known = name
            .to_str()
            .is_some_and(|name| name == "backup-index.json" || index.files.contains_key(name));
        if !known {
            return Err(format!(
                "{name:?}: it is not a file of the sealed set. Fix: move it out of this folder. If it is a secret, \
                 replace that secret"
            ));
        }
    }
    let manifest = read_ceremony(directory)
        .map_err(|reason| format!("{reason}. Fix: restore every file from one copy of the sealed set"))?;
    let hash = &manifest.manifest_hash;
    if index.generation != *hash {
        return Err(format!(
            "{name}: its generation is not the hash of the manifest, {hash}. Fix: restore every file from one copy \
             of the sealed set"
        ));
    }
    if generation.is_some_and(|expected| expected != hash) {
        return Err(format!(
            "manifest.json: this is the backup of generation {hash}, and not of the one that --expect-generation \
             names. Fix: find the backup of the vault that you use"
        ));
    }
    let name = "descriptor-backup.json";
    let backup: Backup = artifact_json(&read(name)?).map_err(|reason| format!("{name}: {reason}. {AGAIN}"))?;
    if backup.vault_descriptor != manifest.vault_descriptor || backup.network != manifest.network {
        return Err(format!("{name}: its descriptor or network differs from the manifest. {AGAIN}"));
    }
    let name = "configuration.toml";
    check_configuration(&read(name)?, &manifest, true)
        .map_err(|reason| format!("{name}: {reason}. {AGAIN}"))?;
    // Every index of the escape and Hot descriptors was derived when the set was read.
    verify_policy(directory, &manifest).map_err(|reason| format!("{reason}. {AGAIN}"))?;
    Ok(manifest)
}


#[cfg(test)]
mod tests {
    use super::judge_namespace;

    #[test]
    fn only_the_output_owner_can_control_its_namespace() {
        assert!(judge_namespace(0o700, false, false, false).is_err());
        assert!(judge_namespace(0o720, true, false, false).is_err());
        assert_eq!(judge_namespace(0o700, true, false, false), Ok(false));
        assert!(judge_namespace(0o777, false, true, false).is_err());
        assert_eq!(judge_namespace(0o777, false, true, true), Ok(true));
    }
}
