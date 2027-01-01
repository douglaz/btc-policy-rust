//! Bounded readers for the public files of a ceremony (`MAN-33`) and their JSON profile (`WIR-1`).

use super::{MAX_BODY, WALLET_POLICY};
use serde::de::{DeserializeOwned, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

/// The largest manifest, trailing newline included.
pub const MANIFEST_LIMIT: usize = 131_072;
/// The largest configuration, trailing newline included.
pub const CONFIG_LIMIT: usize = 262_144;
/// The largest integer that every JSON reader keeps exact.
pub const MAX_INTEGER: u64 = (1 << 53) - 1;

/// The largest stored size of a ceremony file, for the names that `MAN-33` bounds.
pub fn size_limit(name: &str) -> Option<usize> {
    match name {
        "manifest.json" => Some(MANIFEST_LIMIT),
        "configuration.toml" => Some(CONFIG_LIMIT),
        "descriptor.txt" | "descriptor-backup.json" | WALLET_POLICY | "backup-index.json" => Some(16_384),
        "wallet-id.txt" | "manifest-hash.txt" | "coordinator-auth.pubkey" => Some(256),
        _ => None,
    }
}

/// Read a regular file of at most `limit` bytes. The size is judged before the content.
pub fn read_public_file(path: &Path, limit: usize) -> Result<String, String> {
    String::from_utf8(read_public_bytes(path, limit)?).map_err(|_| "artifact is not UTF-8".into())
}

/// The same for a file that need not be text.
pub fn read_public_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let regular = |metadata: std::io::Result<std::fs::Metadata>| match metadata {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err("artifact must be a regular file".to_owned()),
        Err(err) => Err(err.to_string()),
    };
    // Opening a FIFO waits for a writer and opening a device can act on it, so look first. The
    // flags and the second look cover a path that is replaced in between.
    regular(path.symlink_metadata())?;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(|err| err.to_string())?;
    regular(file.metadata())?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    if bytes.len() > limit {
        return Err(format!("artifact exceeds its size limit of {limit} bytes"));
    }
    Ok(bytes)
}

/// Read one file of a ceremony folder under the limit of its name.
pub fn read_artifact(directory: &Path, name: &str) -> Result<String, String> {
    read_public_file(&directory.join(name), size_limit(name).unwrap_or(MAX_BODY))
        .map_err(|err| format!("{name}: {err}"))
}

/// The text of an authority file, without the ASCII whitespace around it.
pub fn trimmed(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r'])
}

/// Decode a JSON artifact under the strict profile: no repeated member name at any depth, and
/// every number an integer that needs no rounding. The typed decoder alone would not look inside
/// a member that it is about to refuse for another reason, or bound a `u64`.
pub fn artifact_json<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    let text = exact_numbers(text)?;
    serde_json::from_str::<Strict>(&text)
        .and_then(|Strict| serde_json::from_str(&text))
        .map_err(|err| err.to_string())
}

/// Check numbers in a schema whose decoder already refuses unknown and repeated fields.
pub fn closed_json<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    let decode = |text: &str| serde_json::from_str(text).map_err(|_| "invalid closed JSON object".into());
    match exact_numbers(text)? {
        Cow::Borrowed(text) => decode(text),
        Cow::Owned(text) => decode(&Zeroizing::new(text)),
    }
}

/// Check the number tokens before serde_json can round them. In particular, serde_json would
/// report `-0` as a float, so give its integer decoder `0` with the same byte offsets.
fn exact_numbers(text: &str) -> Result<Cow<'_, str>, String> {
    let mut tokens = text.bytes().enumerate().peekable();
    let mut normalized = Cow::Borrowed(text);
    while let Some((start, byte)) = tokens.next() {
        match byte {
            b'"' => {
                while let Some((_, byte)) = tokens.next() {
                    match byte {
                        b'\\' => {
                            tokens.next();
                        }
                        b'"' => break,
                        _ => {}
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let mut end = start + 1;
                while let Some((index, _)) = tokens.next_if(|(_, byte)| {
                    matches!(byte, b'0'..=b'9' | b'.' | b'e' | b'E' | b'-' | b'+')
                }) {
                    end = index + 1;
                }
                let number = &text[start..end];
                if number.contains(['.', 'e', 'E']) {
                    return Err("number has a fraction or exponent".into());
                }
                if !number
                    .parse::<i64>()
                    .is_ok_and(|value| value.unsigned_abs() <= MAX_INTEGER)
                {
                    return Err("invalid integer or integer outside the exact JSON range".into());
                }
                if number == "-0" {
                    normalized.to_mut().replace_range(start..start + 1, " ");
                }
            }
            _ => {}
        }
    }
    Ok(normalized)
}

struct Strict;

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(source: D) -> Result<Self, D::Error> {
        source.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Strict, E> {
        Ok(Strict)
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<Strict, E> {
        Ok(Strict)
    }

    fn visit_str<E: Error>(self, _: &str) -> Result<Strict, E> {
        Ok(Strict)
    }

    fn visit_u64<E: Error>(self, number: u64) -> Result<Strict, E> {
        if number > MAX_INTEGER {
            return Err(E::custom("integer is outside the exact JSON range"));
        }
        Ok(Strict)
    }

    fn visit_i64<E: Error>(self, number: i64) -> Result<Strict, E> {
        self.visit_u64(number.unsigned_abs())
    }

    // The parser also reports an integer beyond 64 bits here.
    fn visit_f64<E: Error>(self, _: f64) -> Result<Strict, E> {
        Err(E::custom(
            "number has a fraction or exponent, or is outside the exact JSON range",
        ))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Strict, A::Error> {
        while items.next_element::<Strict>()?.is_some() {}
        Ok(Strict)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Strict, A::Error> {
        let mut names = BTreeSet::new();
        while let Some((name, Strict)) = members.next_entry::<String, Strict>()? {
            if !names.insert(name) {
                return Err(A::Error::custom("duplicate name"));
            }
        }
        Ok(Strict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn artifact_numbers_and_names_are_strict_at_every_depth() {
        let read = |text: &str| artifact_json::<Value>(text).is_ok();
        for text in [
            r#"{"a": 9007199254740991, "b": [-9007199254740991, -0, {"a": null}]}"#,
            r#"[{"a": true}, {"a": "9007199254740992"}]"#,
        ] {
            assert!(read(text), "{text}");
        }
        for token in [
            "9007199254740992",
            "-9007199254740992",
            "18446744073709551616",
            "1.0",
            "1e0",
            "1E2",
            "0.5",
            "-0.0",
            "-0e0",
            "-00",
            "01",
        ] {
            for text in [token.to_owned(), format!(r#"{{"a": [{{"b": {token}}}]}}"#)] {
                assert!(!read(&text), "{text}");
            }
        }
        assert_eq!(artifact_json::<u64>("-0"), Ok(0));
        assert_eq!(artifact_json::<String>(r#""\"-0""#), Ok("\"-0".into()));
        for text in [
            r#"{"a": 1, "a": 1}"#,
            r#"[{"b": {"a": 1, "\u0061": 2}}]"#,
            "\u{feff}{}",
            "{} {}",
        ] {
            assert!(!read(text), "{text}");
        }
    }

    #[test]
    fn a_file_passes_at_its_limit_and_fails_one_byte_past_it() {
        let folder = std::env::temp_dir().join(format!(
            "rev5-artifact-{}",
            hex::encode(policy_crypto::rev5::random::<16>().unwrap())
        ));
        std::fs::create_dir(&folder).unwrap();
        let limits = [
            ("manifest.json", 131_072),
            ("configuration.toml", 262_144),
            ("descriptor.txt", 16_384),
            ("descriptor-backup.json", 16_384),
            ("backup-index.json", 16_384),
            ("wallet-id.txt", 256),
            ("manifest-hash.txt", 256),
            ("coordinator-auth.pubkey", 256),
        ];
        for (name, limit) in limits {
            std::fs::write(folder.join(name), vec![b' '; limit]).unwrap();
            assert_eq!(read_artifact(&folder, name).unwrap().len(), limit);
            // The content is not UTF-8 either, so this also shows that the size is judged first.
            std::fs::write(folder.join(name), vec![0xff; limit + 1]).unwrap();
            assert_eq!(
                read_artifact(&folder, name).unwrap_err(),
                format!("{name}: artifact exceeds its size limit of {limit} bytes")
            );
        }
        std::fs::write(folder.join("wallet-id.txt"), [0xff]).unwrap();
        let refused = read_artifact(&folder, "wallet-id.txt").unwrap_err();
        assert!(refused.ends_with("not UTF-8"));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
