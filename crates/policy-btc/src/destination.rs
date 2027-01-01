use crate::descriptor::{append_descriptor_checksum, base58check_decode};
use crate::rev5::{hex_bytes, pubkey};
use crate::vault_script::{push_data, push_script_num};
use policy_crypto::rev5::{point, public_child};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// The most expressions on one path from the outermost descriptor function to a leaf (`MAN-39`).
const MAX_DEPTH: usize = 32;

pub struct Destination {
    pub scripts: BTreeSet<Vec<u8>>,
    pub keys: BTreeSet<[u8; 33]>,
    pub origins: BTreeSet<[u8; 4]>,
    pub ranged_cosigners: bool,
}

#[derive(Clone, Copy)]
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

pub(crate) struct Key {
    pub(crate) point: [u8; 33],
    pub(crate) root: Option<Extended>,
    pub(crate) steps: Vec<Vec<u32>>,
    pub(crate) ranged: bool,
    pub(crate) origin: Option<[u8; 4]>,
    /// The path of the origin.
    pub(crate) path: Vec<u32>,
    pub(crate) canonical: String,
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

impl Key {
    pub(crate) fn parse(text: &str, mainnet: bool) -> Result<Self, String> {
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
        if key.len() == 66 {
            let key = key.to_ascii_lowercase();
            let point = pubkey(&key)?;
            if path.next().is_some() {
                return Err("fixed destination key has a derivation path".into());
            }
            canonical.push_str(&key);
            return Ok(Self {
                point,
                root: None,
                steps: vec![],
                ranged: false,
                origin,
                path: origin_path,
                canonical,
            });
        }
        let bytes = base58check_decode(key).map_err(|_| "not a Base58Check key")?;
        if bytes.len() != 78
            || bytes[..4] != version(mainnet)
            || !point(&bytes[45..])
            || (bytes[4] == 0 && bytes[5..13] != [0; 8])
        {
            return Err("not an extended public key of this network".into());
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
            point,
            root: Some(root),
            steps,
            ranged,
            origin,
            path: origin_path,
            canonical,
        })
    }

    /// The key at this index of the first branch, and the value of its derivation field in a PSBT (`OPR-92`). An
    /// escape key always has an origin.
    pub(crate) fn child_at(&self, index: u32) -> Result<([u8; 33], Vec<u8>), String> {
        let parent = self.prefix(0, &mut BTreeSet::new())?;
        let point = point_at(self, &parent, index)?.ok_or("the escape wallet has no key at this index")?;
        let origin = self.origin.ok_or("an escape key has no origin")?;
        let steps = self.steps.iter().map(|options| options[0]);
        let steps = self.path.iter().copied().chain(steps).chain(self.ranged.then_some(index));
        Ok((point, origin.into_iter().chain(steps.flat_map(u32::to_le_bytes)).collect()))
    }

    fn prefix(
        &self,
        branch: usize,
        inventory: &mut BTreeSet<[u8; 33]>,
    ) -> Result<Option<Extended>, String> {
        inventory.insert(self.point);
        let Some(mut parent) = self.root else {
            return Ok(None);
        };
        for options in &self.steps {
            let index = options[if options.len() == 1 { 0 } else { branch }];
            parent = parent.child(index).ok_or("invalid destination child")?;
            inventory.insert(parent.point);
        }
        Ok(Some(parent))
    }
}

pub(crate) enum Expr {
    Pk(usize),
    Pkh(usize),
    Wpkh(usize),
    Multi(usize, Vec<usize>, bool),
    Older(u32),
    After(u32),
    Verify(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Wsh(Box<Expr>),
    Sh(Box<Expr>),
}

fn arguments(text: &str) -> Result<(&str, Vec<&str>), String> {
    let (name, tail) = text.split_once('(').ok_or("missing descriptor arguments")?;
    let body = tail.strip_suffix(')').ok_or("unterminated descriptor")?;
    let (mut depth, mut start) = (0usize, 0usize);
    let mut parts = Vec::new();
    for (index, byte) in body.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.checked_sub(1).ok_or("unbalanced descriptor")?,
            b',' if depth == 0 => {
                parts.push(&body[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err("unbalanced descriptor".into());
    }
    parts.push(&body[start..]);
    Ok((name, parts))
}

impl Expr {
    fn parse(text: &str, mainnet: bool, keys: &mut Vec<Key>, depth: usize) -> Result<Self, String> {
        // The canonical rendering of `vc:pk_k(K)` is `v:pk(K)`, which is two levels.
        let wrapped = text
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("vc:"));
        if depth < 1 + usize::from(wrapped) {
            return Err("descriptor nesting exceeds the grammar limit".into());
        }
        let (name, args) = arguments(text)?;
        let mut key = |text| {
            let index = keys.len();
            keys.push(Key::parse(text, mainnet)?);
            Ok::<_, String>(index)
        };
        Ok(
            match (name.to_ascii_lowercase().as_str(), args.as_slice()) {
                ("pk" | "c:pk_k", [text]) => Self::Pk(key(text)?),
                ("pkh" | "c:pk_h", [text]) => Self::Pkh(key(text)?),
                ("wpkh", [text]) => Self::Wpkh(key(text)?),
                (kind @ ("multi" | "sortedmulti"), [threshold, rest @ ..]) => {
                    let threshold: usize = threshold
                        .parse()
                        .map_err(|_| "invalid multisig threshold")?;
                    if threshold == 0 || threshold > rest.len() || rest.len() > 20 {
                        return Err("invalid multisig threshold or key count".into());
                    }
                    Self::Multi(
                        threshold,
                        rest.iter()
                            .map(|text| key(text))
                            .collect::<Result<_, _>>()?,
                        kind == "sortedmulti",
                    )
                }
                (kind @ ("older" | "after"), [number]) => {
                    let lock: u32 = number.parse().map_err(|_| "invalid descriptor timelock")?;
                    if lock == 0 || lock >= 1 << 31 {
                        return Err("invalid descriptor timelock".into());
                    }
                    if kind == "older" {
                        Self::Older(lock)
                    } else {
                        Self::After(lock)
                    }
                }
                (kind @ ("and_v" | "or_i"), [left, right]) => {
                    let left = Box::new(Self::parse(left, mainnet, keys, depth - 1)?);
                    let right = Box::new(Self::parse(right, mainnet, keys, depth - 1)?);
                    if kind == "and_v" {
                        Self::And(left, right)
                    } else {
                        Self::Or(left, right)
                    }
                }
                (kind @ ("sh" | "wsh"), [inner]) => {
                    let inner = Box::new(Self::parse(inner, mainnet, keys, depth - 1)?);
                    if kind == "sh" {
                        Self::Sh(inner)
                    } else {
                        Self::Wsh(inner)
                    }
                }
                ("vc:pk_k", [text]) => Self::Verify(Box::new(Self::Pk(key(text)?))),
                ("vc:pk_h", [text]) => Self::Verify(Box::new(Self::Pkh(key(text)?))),
                _ if text
                    .get(..2)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("v:")) =>
                {
                    Self::Verify(Box::new(Self::parse(&text[2..], mainnet, keys, depth - 1)?))
                }
                _ => return Err("unsupported destination descriptor expression".into()),
            },
        )
    }

    /// Return the Miniscript result type and the timelock kinds appearing on its branches.
    fn script_type(&self) -> Option<(bool, u8)> {
        match self {
            Self::Pk(_) | Self::Pkh(_) | Self::Multi(_, _, false) => Some((false, 0)),
            Self::Older(lock) => Some((false, if lock & (1 << 22) == 0 { 1 } else { 2 })),
            Self::After(lock) => Some((false, if *lock < 500_000_000 { 4 } else { 8 })),
            Self::Verify(body) => {
                let (verify, locks) = body.script_type()?;
                (!verify).then_some((true, locks))
            }
            Self::And(left, right) | Self::Or(left, right) => {
                let (left_type, left_lock) = left.script_type()?;
                let (right_type, right_lock) = right.script_type()?;
                let locks = left_lock | right_lock;
                if matches!(self, Self::Or(..)) {
                    return (left_type == right_type).then_some((left_type, locks));
                }
                let cross = (left_lock << 1) & right_lock | (right_lock << 1) & left_lock;
                (left_type && cross & 0b1010 == 0).then_some((right_type, locks))
            }
            _ => None,
        }
    }

    /// Whether every way to satisfy this needs a time lock.
    fn locked(&self) -> bool {
        match self {
            Self::Older(_) | Self::After(_) => true,
            Self::Verify(body) | Self::Wsh(body) | Self::Sh(body) => body.locked(),
            Self::And(left, right) => left.locked() || right.locked(),
            Self::Or(left, right) => left.locked() && right.locked(),
            Self::Pk(_) | Self::Pkh(_) | Self::Wpkh(_) | Self::Multi(..) => false,
        }
    }

    /// Whether these keys can satisfy this once every lock has passed. `signed` is in the order of the keys.
    pub(crate) fn satisfied(&self, signed: &[bool]) -> bool {
        match self {
            Self::Older(_) | Self::After(_) => true,
            Self::Pk(key) | Self::Pkh(key) | Self::Wpkh(key) => signed[*key],
            Self::Multi(threshold, keys, _) => keys.iter().filter(|key| signed[**key]).count() >= *threshold,
            Self::Verify(body) | Self::Wsh(body) | Self::Sh(body) => body.satisfied(signed),
            Self::And(left, right) => left.satisfied(signed) && right.satisfied(signed),
            Self::Or(left, right) => left.satisfied(signed) || right.satisfied(signed),
        }
    }

    /// The largest argument of an `older`.
    pub(crate) fn longest_wait(&self) -> Option<u32> {
        match self {
            Self::Older(lock) => Some(*lock),
            Self::Verify(body) | Self::Wsh(body) | Self::Sh(body) => body.longest_wait(),
            Self::And(left, right) | Self::Or(left, right) => left.longest_wait().max(right.longest_wait()),
            Self::Pk(_) | Self::Pkh(_) | Self::Wpkh(_) | Self::Multi(..) | Self::After(_) => None,
        }
    }

    fn relative_locks(&self, waits: &mut Vec<u32>) {
        match self {
            Self::Older(lock) => waits.push(*lock),
            Self::Verify(body) | Self::Wsh(body) | Self::Sh(body) => body.relative_locks(waits),
            Self::And(left, right) | Self::Or(left, right) => {
                left.relative_locks(waits);
                right.relative_locks(waits);
            }
            _ => {}
        }
    }

    fn output(&self) -> bool {
        match self {
            Self::Pk(_) | Self::Pkh(_) | Self::Wpkh(_) => true,
            Self::Multi(_, keys, _) => keys.len() <= 3,
            Self::Wsh(body) => {
                matches!(**body, Self::Multi(_, _, true))
                    || body.script_type().is_some_and(|(verify, _)| !verify)
            }
            Self::Sh(body) => match &**body {
                Self::Wpkh(_) => true,
                Self::Wsh(_) => body.output(),
                Self::Multi(_, keys, true) => keys.len() <= 15,
                _ => false,
            },
            _ => false,
        }
    }

    fn canonical(&self, keys: &[Key]) -> String {
        match self {
            Self::Pk(index) => format!("pk({})", keys[*index].canonical),
            Self::Pkh(index) => format!("pkh({})", keys[*index].canonical),
            Self::Wpkh(index) => format!("wpkh({})", keys[*index].canonical),
            Self::Older(lock) => format!("older({lock})"),
            Self::After(lock) => format!("after({lock})"),
            Self::Multi(threshold, indices, sorted) => {
                let name = if *sorted { "sortedmulti" } else { "multi" };
                let members: Vec<_> = indices
                    .iter()
                    .map(|index| keys[*index].canonical.as_str())
                    .collect();
                format!("{name}({threshold},{})", members.join(","))
            }
            Self::Verify(body) => format!("v:{}", body.canonical(keys)),
            Self::And(left, right) => {
                format!("and_v({},{})", left.canonical(keys), right.canonical(keys))
            }
            Self::Or(left, right) => {
                format!("or_i({},{})", left.canonical(keys), right.canonical(keys))
            }
            Self::Wsh(body) => format!("wsh({})", body.canonical(keys)),
            Self::Sh(body) => format!("sh({})", body.canonical(keys)),
        }
    }

    pub(crate) fn script(&self, points: &[[u8; 33]]) -> Vec<u8> {
        match self {
            Self::Pk(index) => {
                let mut script = vec![33];
                script.extend(points[*index]);
                script.push(0xac);
                script
            }
            Self::Pkh(index) => {
                let mut script = vec![0x76, 0xa9, 20];
                script.extend(hash160(&points[*index]));
                script.extend([0x88, 0xac]);
                script
            }
            Self::Wpkh(index) => {
                let mut script = vec![0, 20];
                script.extend(hash160(&points[*index]));
                script
            }
            Self::Multi(threshold, indices, sorted) => {
                let mut keys: Vec<_> = indices.iter().map(|index| &points[*index]).collect();
                if *sorted {
                    keys.sort();
                }
                let mut script = vec![];
                push_script_num(&mut script, *threshold as i64);
                for point in &keys {
                    push_data(&mut script, point.as_slice());
                }
                push_script_num(&mut script, keys.len() as i64);
                script.push(0xae);
                script
            }
            Self::Older(lock) | Self::After(lock) => {
                let mut script = vec![];
                push_script_num(&mut script, i64::from(*lock));
                script.push(if matches!(self, Self::Older(_)) {
                    0xb2
                } else {
                    0xb1
                });
                script
            }
            Self::Verify(body) => {
                let mut script = body.script(points);
                match script.last_mut() {
                    Some(op @ (0x87 | 0x9c | 0xac | 0xae)) => *op += 1,
                    _ => script.push(0x69),
                }
                script
            }
            Self::And(left, right) => {
                let mut script = left.script(points);
                script.extend(right.script(points));
                script
            }
            Self::Or(left, right) => {
                let mut script = vec![0x63];
                script.extend(left.script(points));
                script.push(0x67);
                script.extend(right.script(points));
                script.push(0x68);
                script
            }
            Self::Wsh(body) => {
                let mut script = vec![0, 32];
                script.extend(Sha256::digest(body.script(points)));
                script
            }
            Self::Sh(body) => {
                let mut script = vec![0xa9, 20];
                script.extend(hash160(&body.script(points)));
                script.push(0x87);
                script
            }
        }
    }
}

pub(crate) fn parse(text: &str, mainnet: bool) -> Result<(Expr, Vec<Key>, usize, String), String> {
    let body = text.split_once('#').map_or(text, |(body, _)| body);
    let original = append_descriptor_checksum(body).map_err(|err| err.to_string())?;
    if body != text && original != text {
        return Err("destination checksum mismatch".into());
    }
    let mut keys = Vec::new();
    let expr = Expr::parse(body, mainnet, &mut keys, MAX_DEPTH)?;
    if !expr.output() {
        return Err("destination descriptor is not a valid output".into());
    }
    let mut branches = 1;
    for count in keys
        .iter()
        .flat_map(|key| key.steps.iter().map(Vec::len))
        .filter(|count| *count > 1)
    {
        if branches != 1 && branches != count {
            return Err("inconsistent descriptor multipath branches".into());
        }
        branches = count;
    }
    let canonical =
        append_descriptor_checksum(&expr.canonical(&keys)).map_err(|err| err.to_string())?;
    Ok((expr, keys, branches, canonical))
}

pub fn canonical_destination(text: &str, mainnet: bool) -> Result<String, String> {
    parse(text, mainnet).map(|(_, _, _, canonical)| canonical)
}

/// Each relative lock, in descriptor order (MAN-29).
pub fn relative_locks(text: &str, mainnet: bool) -> Result<Vec<u32>, String> {
    let mut waits = Vec::new();
    parse(text, mainnet)?.0.relative_locks(&mut waits);
    Ok(waits)
}

/// Whether every way to spend a destination needs a time lock.
pub fn always_locked(text: &str, mainnet: bool) -> Result<bool, String> {
    parse(text, mainnet).map(|(expr, ..)| expr.locked())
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
    let mut trails: Vec<KeyTrail> = Vec::new();
    for key in parse(text, mainnet)?.1 {
        if trails.iter().any(|seen| seen.expression == key.canonical) {
            continue;
        }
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
    let (expr, keys, ..) = parse(text, mainnet)?;
    let mut points = Vec::with_capacity(keys.len());
    for key in &keys {
        let parent = key.prefix(0, &mut BTreeSet::new())?;
        points.push(point_at(key, &parent, 0)?.ok_or("invalid destination child")?);
    }
    Ok(expr.script(&points))
}

pub fn destination(text: &str, mainnet: bool, max_index: u32) -> Result<Destination, String> {
    let (expr, keys, branches, canonical) = parse(text, mainnet)?;
    if canonical != text {
        return Err("destination descriptor is not canonical".into());
    }
    let origins: BTreeSet<_> = keys.iter().filter_map(|key| key.origin).collect();
    // One expression used twice names one cosigner (`MAN-26`).
    let cosigners: BTreeSet<_> = keys.iter().map(|key| &key.canonical).collect();
    let ranged_cosigners = !keys.is_empty()
        && origins.len() == cosigners.len()
        && keys.iter().all(|key| key.ranged && key.origin.is_some());
    let count = if keys.iter().any(|key| key.ranged) {
        last_index(max_index)
    } else {
        0
    };
    let mut inventory = BTreeSet::new();
    let mut scripts = BTreeSet::new();
    for branch in 0..branches {
        let parents: Vec<_> = keys
            .iter()
            .map(|key| key.prefix(branch, &mut inventory))
            .collect::<Result<_, _>>()?;
        for index in 0..=count {
            let mut points = Vec::with_capacity(keys.len());
            for (key, parent) in keys.iter().zip(&parents) {
                let Some(point) = point_at(key, parent, index)? else {
                    // The script needs every key. The independence scan still needs the other
                    // cosigners' keys at this index.
                    continue;
                };
                inventory.insert(point);
                points.push(point);
            }
            if points.len() == keys.len() {
                scripts.insert(expr.script(&points));
            }
        }
    }
    Ok(Destination {
        scripts,
        keys: inventory,
        origins,
        ranged_cosigners,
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
        bytes.extend(Secret::generate().unwrap().public_key());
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
        assert!(checked.ranged_cosigners);
        let trails = key_trails(&text, false, 4).unwrap();
        let expressions: Vec<_> = trails.iter().map(|trail| &trail.expression).collect();
        assert_eq!(expressions, [&first, &second]);
        assert_eq!((trails[0].branches, trails[1].branches), (2, 1));
        assert_eq!(trails[0].keys.len(), 1 + 2 * (2 + 5));
        assert_eq!(trails[1].keys.len(), 1 + 5);
        let listed: BTreeSet<_> = trails
            .iter()
            .flat_map(|trail| trail.keys.iter().map(|(_, point)| *point))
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
            assert!(!destination(&text, false, 1).unwrap().ranged_cosigners);
        }
    }
}
