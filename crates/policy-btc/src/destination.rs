//! Descriptors of the escape wallet and the Hot wallets, in the public grammar of `MAN-39`.

use crate::descriptor::{append_descriptor_checksum, base58check_decode};
use crate::rev5::hex_bytes;
use miniscript::bitcoin::hashes::{hash160 as h160, ripemd160, sha256};
use miniscript::bitcoin::key::{FromSliceError, PublicKey};
use miniscript::descriptor::{ShInner, SortedMultiVec, WshInner};
use miniscript::expression::{FromTree, Tree};
use miniscript::{
    hash256, translate_hash_clone, BareCtx, Descriptor, ForEachKey, Miniscript, MiniscriptKey, ScriptContext,
    Terminal, Translator,
};
use policy_crypto::rev5::{point, public_child};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

/// The most expressions on one path from the outermost descriptor function to a leaf (`MAN-39`).
const MAX_DEPTH: usize = 32;

pub struct Destination {
    pub scripts: BTreeSet<Vec<u8>>,
    /// The x coordinate of every key: whoever can sign for a key can sign for its negation (`MAN-28`).
    pub keys: BTreeSet<[u8; 32]>,
    pub origins: BTreeSet<[u8; 4]>,
    /// Whether every key expression is a ranged extended key with an origin.
    pub ranged: bool,
    /// Whether no two key expressions share a fingerprint or a public key.
    pub apart: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Extended {
    pub(crate) point: [u8; 33],
    pub(crate) chain: [u8; 32],
    pub(crate) depth: u8,
    pub(crate) number: u32,
}

impl Extended {
    pub(crate) fn child(self, index: u32) -> Option<Self> {
        let depth = self.depth.checked_add(1)?;
        let (point, chain) = public_child(&self.point, &self.chain, index)?;
        Some(Self {
            point,
            chain,
            depth,
            number: index,
        })
    }
}

/// How a descriptor writes a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Form {
    Extended { mainnet: bool },
    Compressed,
    XOnly,
}

/// One key expression. Two are the same cosigner when they render alike (`MAN-26`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Key {
    pub(crate) canonical: String,
    form: Form,
    pub(crate) point: [u8; 33],
    pub(crate) root: Option<Extended>,
    pub(crate) steps: Vec<Vec<u32>>,
    pub(crate) ranged: bool,
    pub(crate) origin: Option<[u8; 4]>,
    /// The path of the origin.
    pub(crate) path: Vec<u32>,
}

/// The version bytes of an extended public key (`POL-8`).
pub(crate) fn version(mainnet: bool) -> [u8; 4] {
    if mainnet {
        [0x04, 0x88, 0xb2, 0x1e]
    } else {
        [0x04, 0x35, 0x87, 0xcf]
    }
}

pub(crate) fn hash160(value: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(value)).into()
}

fn child(text: &str) -> Result<(u32, String), String> {
    let (digits, hardened) = text
        .strip_suffix(['h', '\''])
        .map_or((text, false), |digits| (digits, true));
    let number: u32 = digits.parse().map_err(|_| "invalid derivation step")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) || number >= 1 << 31 {
        return Err("invalid derivation step".into());
    }
    Ok((
        number | (u32::from(hardened) << 31),
        format!("{number}{}", if hardened { "'" } else { "" }),
    ))
}

/// The x coordinate of a key.
pub fn x_only(point: &[u8; 33]) -> [u8; 32] {
    point[1..].try_into().expect("a compressed key")
}

impl fmt::Display for Key {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        to.write_str(&self.canonical)
    }
}

impl MiniscriptKey for Key {
    type Sha256 = sha256::Hash;
    type Hash256 = hash256::Hash;
    type Ripemd160 = ripemd160::Hash;
    type Hash160 = h160::Hash;

    fn is_x_only_key(&self) -> bool {
        self.form == Form::XOnly
    }
}

impl FromStr for Key {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let mut origin_path = Vec::new();
        let (origin, material, mut canonical) = if let Some(rest) = text.strip_prefix('[') {
            let (origin, material) = rest.split_once(']').ok_or("invalid key origin")?;
            let mut parts = origin.split('/');
            let fingerprint = hex_bytes::<4>(
                &parts
                    .next()
                    .ok_or("missing fingerprint")?
                    .to_ascii_lowercase(),
            )?;
            let mut canonical = format!("[{}", hex::encode(fingerprint));
            for part in parts {
                let (step, rendered) = child(part)?;
                origin_path.push(step);
                canonical.push('/');
                canonical.push_str(&rendered);
            }
            canonical.push(']');
            (Some(fingerprint), material, canonical)
        } else {
            (None, text, String::new())
        };
        let mut path = material.split('/').peekable();
        let key = path.next().ok_or("missing destination key")?;
        let definite = match key.len() {
            64 => Some(Form::XOnly),
            66 => Some(Form::Compressed),
            // `sortedmulti` orders such a key in the library otherwise than in Bitcoin Core.
            130 => return Err("an uncompressed public key is not supported".into()),
            _ => None,
        };
        if let Some(form) = definite {
            let key = key.to_ascii_lowercase();
            let mut bytes = hex::decode(&key).map_err(|_| "invalid public key")?;
            if form == Form::XOnly {
                bytes.insert(0, 2);
            }
            let point = PublicKey::from_slice(&bytes).map_err(|_| "invalid public key")?;
            if path.next().is_some() {
                return Err("fixed destination key has a derivation path".into());
            }
            canonical.push_str(&key);
            return Ok(Self {
                canonical,
                form,
                point: point.inner.serialize(),
                root: None,
                steps: vec![],
                ranged: false,
                origin,
                path: origin_path,
            });
        }
        // The decoder takes the square of the length in time. An extended key has 111 characters.
        if key.len() > 120 {
            return Err("not an extended public key".into());
        }
        let bytes = base58check_decode(key).map_err(|_| "not a Base58Check key")?;
        let mainnet = bytes.starts_with(&version(true));
        if bytes.len() != 78
            || bytes[..4] != version(mainnet)
            || !point(&bytes[45..])
            || (bytes[4] == 0 && bytes[5..13] != [0; 8])
        {
            return Err("not an extended public key".into());
        }
        canonical.push_str(key);
        let point = bytes[45..].try_into().expect("extended public point");
        let root = Extended {
            point,
            chain: bytes[13..45].try_into().expect("chain code"),
            depth: bytes[4],
            number: u32::from_be_bytes(bytes[9..13].try_into().expect("child number")),
        };
        let mut steps = Vec::new();
        let mut ranged = false;
        let mut branches = false;
        while let Some(part) = path.next() {
            canonical.push('/');
            if part == "*" && path.peek().is_none() {
                ranged = true;
                canonical.push('*');
                break;
            }
            if let Some(choices) = part
                .strip_prefix('<')
                .and_then(|part| part.strip_suffix('>'))
            {
                let choices: Vec<_> = choices.split(';').map(child).collect::<Result<_, _>>()?;
                let unique: BTreeSet<_> = choices.iter().map(|(index, _)| *index).collect();
                if branches || choices.len() < 2 || unique.len() != choices.len() {
                    return Err("invalid descriptor multipath".into());
                }
                canonical.push('<');
                canonical.push_str(
                    &choices
                        .iter()
                        .map(|(_, text)| text.as_str())
                        .collect::<Vec<_>>()
                        .join(";"),
                );
                canonical.push('>');
                steps.push(choices.into_iter().map(|(index, _)| index).collect());
                branches = true;
            } else {
                let (index, rendered) = child(part)?;
                canonical.push_str(&rendered);
                steps.push(vec![index]);
            }
        }
        Ok(Self {
            canonical,
            form: Form::Extended { mainnet },
            point,
            root: Some(root),
            steps,
            ranged,
            origin,
            path: origin_path,
        })
    }
}

impl Key {
    pub(crate) fn parse(text: &str, mainnet: bool) -> Result<Self, String> {
        text.parse::<Self>()?.on(mainnet)
    }

    /// Refuse an extended key of the other kind of network (`POL-8`).
    fn on(self, mainnet: bool) -> Result<Self, String> {
        match self.form {
            Form::Extended { mainnet: kind } if kind != mainnet => {
                Err("not an extended public key of this network".into())
            }
            _ => Ok(self),
        }
    }

    /// The key at this index of the first branch, and the value of its derivation field in a PSBT (`OPR-92`). An
    /// escape key always has an origin.
    pub(crate) fn child_at(&self, index: u32) -> Result<([u8; 33], Vec<u8>), String> {
        let parent = self.prefix(0, &mut |_| ())?;
        let point = point_at(self, &parent, index)?.ok_or("the escape wallet has no key at this index")?;
        let origin = self.origin.ok_or("an escape key has no origin")?;
        let steps = self.steps.iter().map(|options| options[0]);
        let steps = self.path.iter().copied().chain(steps).chain(self.ranged.then_some(index));
        Ok((point, origin.into_iter().chain(steps.flat_map(u32::to_le_bytes)).collect()))
    }

    fn prefix(&self, branch: usize, seen: &mut impl FnMut(&[u8; 33])) -> Result<Option<Extended>, String> {
        seen(&self.point);
        let Some(mut parent) = self.root else {
            return Ok(None);
        };
        for options in &self.steps {
            let index = options[if options.len() == 1 { 0 } else { branch }];
            parent = parent.child(index).ok_or("invalid destination child")?;
            seen(&parent.point);
        }
        Ok(Some(parent))
    }
}

/// A typed descriptor. The library reads a bare one under the limits of relay, which `MAN-39` does not have,
/// so its Miniscript is read directly.
enum Output<Pk: MiniscriptKey> {
    Descriptor(Descriptor<Pk>),
    Bare(Miniscript<Pk, BareCtx>),
    SortedBare(SortedMultiVec<Pk, BareCtx>),
}

impl Output<Key> {
    /// `Descriptor::from_str` would add tests of the spending policy to a Taproot leaf, and `from_tree` does not.
    /// The limits that stay are those of the script type: 520 bytes in `sh`, and 3600 bytes in `wsh`, the longest
    /// script that nodes relay.
    fn read(body: &str) -> Result<Self, miniscript::Error> {
        let function = body.split('(').next();
        if matches!(function, Some("pkh" | "wpkh" | "sh" | "wsh" | "tr")) {
            return Descriptor::from_tree(Tree::from_str(body)?.root()).map(Self::Descriptor);
        }
        if function == Some("sortedmulti") {
            return SortedMultiVec::from_tree(Tree::from_str(body)?.root()).map(Self::SortedBare);
        }
        Miniscript::from_str_insane(body).map(Self::Bare)
    }

    fn body(&self) -> String {
        match self {
            Self::Descriptor(output) => format!("{output:#}"),
            Self::Bare(script) => script.to_string(),
            Self::SortedBare(keys) => keys.to_string(),
        }
    }

    /// The distinct keys in the order of the text. The library visits the internal key of a `tr` last.
    fn keys(&self) -> Vec<Key> {
        let mut keys = Vec::new();
        if let Self::Descriptor(Descriptor::Tr(tap)) = self {
            keys.push(tap.internal_key().clone());
        }
        let visit = |key: &Key| {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
            true
        };
        match self {
            Self::Descriptor(output) => output.for_each_key(visit),
            Self::Bare(script) => script.for_each_key(visit),
            Self::SortedBare(list) => list.for_each_key(visit),
        };
        keys
    }
}

/// Put one public key in the place of each key expression.
struct Derived<'a> {
    keys: &'a [Key],
    points: &'a [[u8; 33]],
}

impl Translator<Key> for Derived<'_> {
    type TargetPk = PublicKey;
    type Error = FromSliceError;

    fn pk(&mut self, key: &Key) -> Result<PublicKey, FromSliceError> {
        let place = self.keys.iter().position(|other| other == key).expect("a key of the descriptor");
        PublicKey::from_slice(&self.points[place])
    }

    translate_hash_clone!(Key);
}

/// What a Miniscript can ask for besides a signature.
#[derive(Clone, Copy)]
pub(crate) enum Condition {
    Older(u32),
    After,
    Hash,
}

/// The one walk over a descriptor, by the table of `MAN-51`: whether it is open when `signs` says which keys
/// sign and `met` which conditions are met. It asks about every key and condition, in the order of the text.
struct Reading<'a> {
    signs: &'a dyn Fn(&Key) -> bool,
    met: &'a dyn Fn(Condition) -> bool,
}

impl Reading<'_> {
    fn output(&self, output: &Output<Key>) -> bool {
        match output {
            Output::Bare(script) => self.script(script),
            Output::SortedBare(list) => self.multi(list.k(), list.pks()),
            Output::Descriptor(Descriptor::Bare(bare)) => self.script(bare.as_inner()),
            Output::Descriptor(Descriptor::Pkh(pkh)) => (self.signs)(pkh.as_inner()),
            Output::Descriptor(Descriptor::Wpkh(wpkh)) => (self.signs)(wpkh.as_inner()),
            Output::Descriptor(Descriptor::Wsh(wsh)) => self.witness(wsh.as_inner()),
            Output::Descriptor(Descriptor::Sh(sh)) => match sh.as_inner() {
                ShInner::Wsh(wsh) => self.witness(wsh.as_inner()),
                ShInner::Wpkh(wpkh) => (self.signs)(wpkh.as_inner()),
                ShInner::SortedMulti(list) => self.multi(list.k(), list.pks()),
                ShInner::Ms(script) => self.script(script),
            },
            Output::Descriptor(Descriptor::Tr(tap)) => tap
                .leaves()
                .fold((self.signs)(tap.internal_key()), |open, leaf| self.script(leaf.miniscript()) | open),
        }
    }

    fn witness(&self, inner: &WshInner<Key>) -> bool {
        match inner {
            WshInner::SortedMulti(list) => self.multi(list.k(), list.pks()),
            WshInner::Ms(script) => self.script(script),
        }
    }

    fn multi(&self, threshold: usize, keys: &[Key]) -> bool {
        keys.iter().filter(|key| (self.signs)(key)).count() >= threshold
    }

    fn script<Ctx: ScriptContext>(&self, script: &Miniscript<Key, Ctx>) -> bool {
        match script.as_inner() {
            Terminal::True => true,
            // The reader refuses a raw key hash, which is outside the grammar.
            Terminal::False | Terminal::RawPkH(_) => false,
            Terminal::PkK(key) | Terminal::PkH(key) => (self.signs)(key),
            Terminal::Older(lock) => (self.met)(Condition::Older(lock.to_consensus_u32())),
            Terminal::After(_) => (self.met)(Condition::After),
            Terminal::Sha256(_) | Terminal::Hash256(_) | Terminal::Ripemd160(_) | Terminal::Hash160(_) => {
                (self.met)(Condition::Hash)
            }
            Terminal::Alt(x)
            | Terminal::Swap(x)
            | Terminal::Check(x)
            | Terminal::DupIf(x)
            | Terminal::Verify(x)
            | Terminal::NonZero(x)
            | Terminal::ZeroNotEqual(x) => self.script(x),
            Terminal::AndV(x, y) | Terminal::AndB(x, y) => self.script(x) & self.script(y),
            Terminal::OrB(x, y) | Terminal::OrC(x, y) | Terminal::OrD(x, y) | Terminal::OrI(x, y) => {
                self.script(x) | self.script(y)
            }
            Terminal::AndOr(x, y, z) => self.script(x) & self.script(y) | self.script(z),
            Terminal::Thresh(parts) => parts.iter().filter(|part| self.script(part)).count() >= parts.k(),
            Terminal::Multi(keys) => self.multi(keys.k(), keys.data()),
            Terminal::MultiA(keys) => self.multi(keys.k(), keys.data()),
        }
    }
}

const SEPARATORS: [char; 5] = ['(', ')', '{', '}', ','];

/// Whether the first argument of a function is a number.
fn counts(name: &str) -> bool {
    matches!(name, "older" | "after" | "multi" | "multi_a" | "sortedmulti" | "thresh")
}

/// The one spelling of names, wrappers and numbers that the library reads. Input may have others (`MAN-39`).
fn spelling(body: &str) -> Result<String, String> {
    let mut text = String::new();
    let mut number = false;
    for part in body.split_inclusive(SEPARATORS) {
        let token = part.trim_end_matches(SEPARATORS);
        let (wrappers, name) = token.rsplit_once(':').map_or((None, token), |(wrap, name)| (Some(wrap), name));
        if let Some(wrappers) = wrappers {
            if wrappers.split(':').any(str::is_empty) {
                return Err("invalid descriptor wrapper".into());
            }
            text.extend(wrappers.chars().filter(|letter| *letter != ':').map(|letter| letter.to_ascii_lowercase()));
            text.push(':');
        }
        let opens = part.ends_with('(');
        if opens {
            text.push_str(&name.to_ascii_lowercase());
        } else if number && !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()) {
            let digits = name.trim_start_matches('0');
            text.push_str(if digits.is_empty() { "0" } else { digits });
        } else {
            text.push_str(name);
        }
        number = opens && counts(&name.to_ascii_lowercase());
        text.push_str(&part[token.len()..]);
    }
    Ok(text)
}

/// Refuse a fragment outside `MAN-39` and a nesting over its limit, both read from the rendering.
fn profile(body: &str) -> Result<(), String> {
    const FUNCTIONS: &str = "pk pkh wpkh sh wsh tr multi sortedmulti pk_k pk_h after older sha256 hash256 ripemd160 \
         hash160 and_v and_b andor and_n or_b or_c or_d or_i thresh multi_a";
    let mut depths = vec![0];
    let mut number = false;
    for part in body.split_inclusive(SEPARATORS) {
        let token = part.trim_end_matches(SEPARATORS);
        let (wrappers, name) = token.split_once(':').unwrap_or(("", token));
        let function = part.ends_with('(');
        if function && !FUNCTIONS.split(' ').any(|known| known == name) {
            return Err("unsupported destination descriptor expression".into());
        }
        let opens = function || part.ends_with('{');
        let depth = depths.last().copied().unwrap_or(0)
            + wrappers.len()
            + usize::from(opens || !number && matches!(name, "0" | "1"));
        if depth > MAX_DEPTH {
            return Err("descriptor nesting exceeds the grammar limit".into());
        }
        if opens {
            depths.push(depth);
        } else if part.ends_with([')', '}']) {
            depths.pop();
        }
        number = function && counts(name);
    }
    Ok(())
}

/// A descriptor of the public grammar, read once for every use.
pub(crate) struct Wallet {
    output: Output<Key>,
    /// The distinct key expressions in the order in which they first occur.
    pub(crate) keys: Vec<Key>,
    branches: usize,
    canonical: String,
}

impl Wallet {
    pub(crate) fn read(text: &str, mainnet: bool) -> Result<Self, String> {
        let body = text.split_once('#').map_or(text, |(body, _)| body);
        let checksum = |body: &str| append_descriptor_checksum(body).map_err(|err| err.to_string());
        if body != text && checksum(body)? != text {
            return Err("destination checksum mismatch".into());
        }
        let output = Output::read(&spelling(body)?).map_err(|err| format!("destination descriptor: {err}"))?;
        let keys = output.keys().into_iter().map(|key| key.on(mainnet)).collect::<Result<Vec<_>, _>>()?;
        // The library lets one through inside `pk_h`, where no signature would fit it.
        if keys.iter().any(|key| key.form == Form::XOnly) && !matches!(output, Output::Descriptor(Descriptor::Tr(_))) {
            return Err("an x-only key outside Taproot".into());
        }
        let body = output.body();
        profile(&body)?;
        let mut branches = 1;
        for count in keys.iter().flat_map(|key| key.steps.iter().map(Vec::len)).filter(|count| *count > 1) {
            if branches != 1 && branches != count {
                return Err("inconsistent descriptor multipath branches".into());
            }
            branches = count;
        }
        Ok(Self {
            output,
            keys,
            branches,
            canonical: checksum(&body)?,
        })
    }

    /// Whether these keys and conditions spend from it (`MAN-51`).
    pub(crate) fn open(&self, signs: impl Fn(&Key) -> bool, met: impl Fn(Condition) -> bool) -> bool {
        let reading = Reading {
            signs: &signs,
            met: &met,
        };
        reading.output(&self.output)
    }

    /// The argument of each `older`, in the order of the text.
    pub(crate) fn waits(&self) -> Vec<u32> {
        let waits = RefCell::new(Vec::new());
        self.open(
            |_| false,
            |condition| {
                if let Condition::Older(lock) = condition {
                    waits.borrow_mut().push(lock);
                }
                false
            },
        );
        waits.into_inner()
    }

    /// The output with one public key for each of `keys`.
    fn at(&self, points: &[[u8; 33]]) -> Result<Output<PublicKey>, String> {
        let keys = &mut Derived {
            keys: &self.keys,
            points,
        };
        let refused = |error| format!("destination derivation: {error:?}");
        Ok(match &self.output {
            Output::Descriptor(output) => Output::Descriptor(output.translate_pk(keys).map_err(refused)?),
            Output::Bare(script) => Output::Bare(script.translate_pk(keys).map_err(refused)?),
            Output::SortedBare(list) => Output::SortedBare(list.translate_pk(keys).map_err(refused)?),
        })
    }

    fn script(&self, points: &[[u8; 33]]) -> Result<Vec<u8>, String> {
        let script = match self.at(points)? {
            Output::Descriptor(output) => output.script_pubkey(),
            Output::Bare(script) => script.encode(),
            Output::SortedBare(list) => list.encode(),
        };
        Ok(script.into_bytes())
    }

    /// The witness script of a `wsh`, and nothing for another type.
    pub(crate) fn witness_script(&self, points: &[[u8; 33]]) -> Result<Option<Vec<u8>>, String> {
        Ok(match self.at(points)? {
            Output::Descriptor(Descriptor::Wsh(wsh)) => Some(wsh.inner_script().into_bytes()),
            _ => None,
        })
    }
}

pub fn canonical_destination(text: &str, mainnet: bool) -> Result<String, String> {
    Wallet::read(text, mainnet).map(|wallet| wallet.canonical)
}

/// Each relative lock, in descriptor order (MAN-29).
pub fn relative_locks(text: &str, mainnet: bool) -> Result<Vec<u32>, String> {
    Wallet::read(text, mainnet).map(|wallet| wallet.waits())
}

/// Whether every way to spend a destination needs a time lock.
pub fn always_locked(text: &str, mainnet: bool) -> Result<bool, String> {
    let wallet = Wallet::read(text, mainnet)?;
    Ok(!wallet.open(|_| true, |condition| matches!(condition, Condition::Hash)))
}

/// What is wrong with this escape wallet by `MAN-51`, if anything: whether one cosigner alone can spend from it, and
/// whether it can be spent without a relative lock of fourteen days.
pub fn escape_weakness(text: &str, mainnet: bool) -> Result<Option<String>, String> {
    let wallet = Wallet::read(text, mainnet)?;
    let alone = wallet.keys.iter().any(|one| wallet.open(|key| key == one, |_| true));
    let early = wallet.open(
        |_| true,
        |condition| match condition {
            Condition::Older(lock) => lock & 0xffff < if lock & (1 << 22) == 0 { 2016 } else { 2363 },
            Condition::After | Condition::Hash => true,
        },
    );
    let found = [
        (alone, "one key alone can spend from it"),
        (early, "it can be spent without a relative lock of fourteen days"),
    ];
    let found: Vec<_> = found.into_iter().filter(|(yes, _)| *yes).map(|(_, words)| words).collect();
    Ok((!found.is_empty()).then(|| found.join(", and ")))
}

/// The last child index of a scan. A hardened index has no public derivation.
fn last_index(max_index: u32) -> u32 {
    max_index.min(0x7fff_ffff)
}

/// Where a public key of a `KeyTrail` comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The key as the descriptor states it.
    Supplied,
    /// The key after this many steps of the path on one branch.
    Ancestor { branch: usize, steps: usize },
    /// A child of the range on one branch.
    Child { branch: usize, index: u32 },
}

/// One distinct key expression of a descriptor, with every public key the scan of it yields.
pub struct KeyTrail {
    pub expression: String,
    pub origin: Option<[u8; 4]>,
    pub branches: usize,
    pub keys: Vec<(Place, [u8; 33])>,
}

/// List the keys that `destination` collects for comparison, by expression and place.
pub fn key_trails(text: &str, mainnet: bool, max_index: u32) -> Result<Vec<KeyTrail>, String> {
    let mut trails = Vec::new();
    for key in Wallet::read(text, mainnet)?.keys {
        let branches = key.steps.iter().map(Vec::len).max().unwrap_or(1);
        let mut keys = vec![(Place::Supplied, key.point)];
        for (branch, root) in (0..branches).zip(std::iter::repeat(key.root)) {
            let Some(mut parent) = root else { break };
            for (step, options) in key.steps.iter().enumerate() {
                let index = options[if options.len() == 1 { 0 } else { branch }];
                parent = parent.child(index).ok_or("invalid destination child")?;
                let steps = step + 1;
                keys.push((Place::Ancestor { branch, steps }, parent.point));
            }
            if key.ranged {
                keys.extend((0..=last_index(max_index)).filter_map(|index| {
                    let child = parent.child(index)?;
                    Some((Place::Child { branch, index }, child.point))
                }));
            }
        }
        trails.push(KeyTrail {
            expression: key.canonical,
            origin: key.origin,
            branches,
            keys,
        });
    }
    Ok(trails)
}

/// The key of one expression at an index of a branch, given the key before the range. Nothing if that
/// child does not exist.
fn point_at(key: &Key, parent: &Option<Extended>, index: u32) -> Result<Option<[u8; 33]>, String> {
    Ok(match parent {
        None => Some(key.point),
        Some(parent) if !key.ranged => Some(parent.point),
        Some(parent) => {
            if parent.depth == 255 {
                return Err("extended key depth overflow".into());
            }
            parent.child(index).map(|child| child.point)
        }
    })
}

/// The script at index 0 of the first canonical branch, which an Escape pays (`CHN-18`, `OPR-37`).
pub fn first_script(text: &str, mainnet: bool) -> Result<Vec<u8>, String> {
    let wallet = Wallet::read(text, mainnet)?;
    let mut points = Vec::with_capacity(wallet.keys.len());
    for key in &wallet.keys {
        let parent = key.prefix(0, &mut |_| ())?;
        points.push(point_at(key, &parent, 0)?.ok_or("invalid destination child")?);
    }
    wallet.script(&points)
}

pub fn destination(text: &str, mainnet: bool, max_index: u32) -> Result<Destination, String> {
    let wallet = Wallet::read(text, mainnet)?;
    if wallet.canonical != text {
        return Err("destination descriptor is not canonical".into());
    }
    let keys = &wallet.keys;
    let origins: BTreeSet<_> = keys.iter().filter_map(|key| key.origin).collect();
    let ranged = !keys.is_empty() && keys.iter().all(|key| key.ranged && key.origin.is_some());
    let mut apart = origins.len() == keys.iter().filter(|key| key.origin.is_some()).count();
    let count = if keys.iter().any(|key| key.ranged) {
        last_index(max_index)
    } else {
        0
    };
    let mut owners = BTreeMap::new();
    let mut scripts = BTreeSet::new();
    let mut hold = |owner: usize, point: &[u8; 33]| {
        apart &= *owners.entry(x_only(point)).or_insert(owner) == owner;
    };
    for branch in 0..wallet.branches {
        let mut parents = Vec::with_capacity(keys.len());
        for (owner, key) in keys.iter().enumerate() {
            parents.push(key.prefix(branch, &mut |point| hold(owner, point))?);
        }
        for index in 0..=count {
            let mut points = Vec::with_capacity(keys.len());
            for (owner, (key, parent)) in keys.iter().zip(&parents).enumerate() {
                let Some(point) = point_at(key, parent, index)? else {
                    // The script needs every key. The independence scan still needs the other
                    // cosigners' keys at this index.
                    continue;
                };
                hold(owner, &point);
                points.push(point);
            }
            if points.len() == keys.len() {
                scripts.insert(wallet.script(&points)?);
            }
        }
    }
    Ok(Destination {
        scripts,
        keys: owners.into_keys().collect(),
        origins,
        ranged,
        apart,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::base58check_encode;
    use policy_crypto::rev5::Key as Secret;

    fn xpub(seed: u8) -> String {
        let mut bytes = vec![4, 53, 135, 207];
        bytes.extend([0; 9]);
        bytes.extend([seed; 32]);
        bytes.extend(Secret::from_hex(hex::encode([seed; 32]).as_bytes()).unwrap().public_key());
        base58check_encode(&bytes)
    }

    #[test]
    fn depth_is_counted_on_the_canonical_rendering() {
        let key = hex::encode(Secret::generate().unwrap().public_key());
        // `wsh`, then `levels` nested `and_v`, then a leaf that is two levels deep.
        let nested = |levels: usize, leaf: &str, last: &str| {
            let mut body = format!("and_v({leaf},{last})");
            for _ in 1..levels {
                body = format!("and_v(v:pk({key}),{body})");
            }
            format!("wsh({body})")
        };
        let last = format!("pk({key})");
        for leaf in [
            format!("v:pk({key})"),
            format!("v:c:pk_k({key})"),
            format!("vc:pk_k({key})"),
            format!("vc:pk_h({key})"),
            format!("VC:PK_K({key})"),
        ] {
            let deepest = canonical_destination(&nested(29, &leaf, &last), false).unwrap();
            assert_eq!(
                canonical_destination(&deepest, false).as_ref(),
                Ok(&deepest)
            );
            let refused = canonical_destination(&nested(30, &leaf, &last), false).unwrap_err();
            assert!(refused.contains("nesting"), "{leaf}: {refused}");
        }
    }

    fn letters(text: &str) -> String {
        let keys: Vec<_> = (1..5).map(|seed| format!("[{seed:08x}]{}/*", xpub(seed))).collect();
        let (hash, short) = ("12".repeat(32), "34".repeat(20));
        let mut out = String::new();
        for part in text.split_inclusive(SEPARATORS) {
            let token = part.trim_end_matches(SEPARATORS);
            out += match token {
                "A" => &keys[0],
                "B" => &keys[1],
                "C" => &keys[2],
                "D" => &keys[3],
                "H" => &hash,
                "R" => &short,
                _ => token,
            };
            out += &part[token.len()..];
        }
        out
    }

    /// The fixture says how Bitcoin Core made the scripts.
    #[test]
    fn scripts_are_those_of_bitcoin_core() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/core-descriptors.json")).unwrap();
        for row in fixture["rows"].as_array().unwrap() {
            let text = canonical_destination(row["descriptor"].as_str().unwrap(), false).unwrap();
            let branches: Vec<Vec<String>> = serde_json::from_value(row["scripts"].clone()).unwrap();
            assert_eq!(hex::encode(first_script(&text, false).unwrap()), branches[0][0], "{text}");
            let read = destination(&text, false, 2).unwrap().scripts;
            let read: BTreeSet<_> = read.into_iter().map(hex::encode).collect();
            assert_eq!(read, branches.into_iter().flatten().collect(), "{text}");
        }
    }

    /// `MAN-39` asks for a type and a context, and `MAN-26` for no more.
    #[test]
    fn the_whole_public_grammar_is_read_and_nothing_else() {
        let point = hex::encode(Secret::generate().unwrap().public_key());
        for (text, rendered) in [
            // A repeated key, two kinds of lock on one path and a path without a signature are judged nowhere.
            ("tr(A,and_v(v:pk(B),pk(B)))", None),
            ("tr(A,and_v(v:pk(B),and_v(v:older(5),older(4194309))))", None),
            ("tr(A,{older(5),sha256(H)})", None),
            ("wsh(and_v(v:after(5),after(500000000)))", None),
            ("or_b(pk(A),s:pk(B))", None),
            ("multi(1,A,B,C,D)", None),
            ("sh(or_i(pk(A),pk(B)))", None),
            ("WSH(AND_V(v:c:pk_k(A),c:pk_h(B)))", Some("wsh(and_v(v:pk(A),pkh(B)))")),
            ("wsh(and_v(vc:pk_k(A),after(0005)))", Some("wsh(and_v(v:pk(A),after(5)))")),
            ("wsh(and_v(or_c(pk(A),v:pk(B)),1))", Some("wsh(t:or_c(pk(A),v:pk(B)))")),
            ("wsh(or_i(0,or_i(pk(A),0)))", Some("wsh(lu:pk(A))")),
            ("wsh(or_i(pk(A),or_i(0,0)))", Some("wsh(or_i(pk(A),u:0))")),
            ("wsh(andor(pk(A),older(5),0))", Some("wsh(and_n(pk(A),older(5)))")),
        ] {
            let read = canonical_destination(&letters(text), false).unwrap_or_else(|err| panic!("{text}: {err}"));
            assert!(read.starts_with(&letters(rendered.unwrap_or(text))), "{text}: {read}");
            assert_eq!(canonical_destination(&read, false), Ok(read));
        }
        for text in [
            "tr(A,{pk(B)})",
            "tr(A,multi(1,B))",
            "wsh(multi_a(1,A))",
            "wsh(or_b(pk(A),pk(B)))",
            "wsh(v:pk(A))",
            "wsh(expr_raw_pk_h(R))",
            "wsh(older(2147483648))",
            "wsh(:pk(A))",
            "sh(tr(A))",
            "addr(A)",
            "raw(R)",
            "combo(A)",
            "",
        ] {
            assert!(canonical_destination(&letters(text), false).is_err(), "{text}");
        }
        let key = |path: &str| canonical_destination(&format!("wpkh({}{path})", xpub(1)), false);
        assert!(key("/<0;1>/*").is_ok());
        // The same number written in two ways is the same alternative.
        for path in ["/<0;0>/*", "/<1h;1'>/*", "/<0;1;0>/*", "/<0>/*", "/<0;1>/<0;1>/*", "/*/0", "/*h"] {
            assert!(key(path).is_err(), "{path}");
        }
        let long = format!("04{}", "11".repeat(64));
        for text in [format!("pk({long})"), format!("wsh(pk({}))", &point[2..]), format!("wsh(pkh({}))", &point[2..]), format!("sh(tr({point}))"), format!("wpkh({point}/0)")] {
            assert!(canonical_destination(&text, false).is_err(), "{text}");
        }
    }

    /// `CNF-196`, with the answers in the order of `MAN-51`.
    #[test]
    fn a_weak_escape_wallet_is_named() {
        let forms = |lock: u32| format!("wsh(and_v(v:older({lock}),multi(2,A,B,C)))");
        let mut cases = vec![];
        let rows: [(bool, bool, &[&str]); 4] = [
            (
                true,
                true,
                &[
                    "wpkh(A)",
                    "tr(A)",
                    "tr(A,multi_a(2,B,C))",
                    "wsh(sortedmulti(2,A,A,B))",
                    "wsh(t:or_c(pk(A),v:pk(B)))",
                ],
            ),
            (
                true,
                false,
                &[
                    "wsh(and_v(v:older(2016),pk(A)))",
                    "wsh(or_i(and_v(v:older(2016),multi(2,A,B)),and_v(v:older(52560),pk(C))))",
                    "wsh(and_v(v:older(2016),and_v(v:sha256(H),pk(A))))",
                    "wsh(and_v(v:older(2016),or_b(pk(A),s:pk(B))))",
                ],
            ),
            (
                false,
                true,
                &[
                    "wsh(sortedmulti(2,A,B,C))",
                    "sh(wsh(sortedmulti(2,A,B,C)))",
                    "wsh(and_v(v:after(2000000000),multi(2,A,B,C)))",
                    "wsh(or_i(and_v(v:older(2016),multi(2,A,B)),multi(2,C,D)))",
                    "wsh(or_i(multi(2,C,D),and_v(v:older(2016),multi(2,A,B))))",
                    "wsh(or_d(multi(2,A,B),and_v(v:older(2016),multi(2,C,D))))",
                    "wsh(andor(multi(2,A,B),older(2016),multi(2,C,D)))",
                    "wsh(and_v(or_c(pk(A),v:older(2016)),multi(2,B,C)))",
                    "wsh(thresh(3,pk(A),s:pk(B),s:pk(C),sln:older(2016)))",
                ],
            ),
            (
                false,
                false,
                &[
                    "wsh(andor(multi(2,A,B,C),older(2016),0))",
                    "wsh(and_v(v:older(2016),thresh(2,pk(A),s:pk(B),s:pk(C))))",
                    "wsh(and_v(v:older(2016),t:or_c(multi(2,A,B),v:multi(2,C,D))))",
                ],
            ),
        ];
        for (alone, early, texts) in rows {
            cases.extend(texts.iter().map(|text| (alone, early, (*text).to_owned())));
        }
        cases.extend([2015, 65536, 67551, 4196666].map(|lock| (false, true, forms(lock))));
        cases.extend([2016, 65535, 67552, 4196667].map(|lock| (false, false, forms(lock))));
        for (alone, early, text) in cases {
            let found = escape_weakness(&letters(&text), false).unwrap().unwrap_or_default();
            assert_eq!((found.contains("one key"), found.contains("lock")), (alone, early), "{text}");
        }
    }

    #[test]
    fn trails_list_exactly_the_compared_keys() {
        let (first, second) = (
            format!("[1234abcd/48']{}/3/<0;1>/*", xpub(1)),
            format!("[89abcdef]{}/*", xpub(2)),
        );
        let text = format!("wsh(or_i(and_v(v:pk({first}),pk({second})),pk({first})))");
        let text = canonical_destination(&text, false).unwrap();
        let checked = destination(&text, false, 4).unwrap();
        // The first expression appears twice and is one cosigner.
        assert!(checked.ranged && checked.apart);
        let trails = key_trails(&text, false, 4).unwrap();
        let expressions: Vec<_> = trails.iter().map(|trail| &trail.expression).collect();
        assert_eq!(expressions, [&first, &second]);
        assert_eq!((trails[0].branches, trails[1].branches), (2, 1));
        assert_eq!(trails[0].keys.len(), 1 + 2 * (2 + 5));
        assert_eq!(trails[1].keys.len(), 1 + 5);
        let listed: BTreeSet<_> = trails
            .iter()
            .flat_map(|trail| trail.keys.iter().map(|(_, point)| x_only(point)))
            .collect();
        assert_eq!(listed, checked.keys);
        let last = Place::Child {
            branch: 1,
            index: 4,
        };
        assert_eq!(trails[0].keys.last().unwrap().0, last);

        // Two expressions under one fingerprint are refused, and so is a definite key.
        for other in [
            format!("[1234abcd]{}/*", xpub(3)),
            hex::encode(Secret::generate().unwrap().public_key()),
        ] {
            let text = format!("wsh(and_v(v:pk({first}),pk({other})))");
            let text = canonical_destination(&text, false).unwrap();
            let checked = destination(&text, false, 1).unwrap();
            assert!(!checked.ranged || !checked.apart);
        }
    }
}
