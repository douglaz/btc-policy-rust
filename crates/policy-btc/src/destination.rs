use crate::descriptor::{append_descriptor_checksum, base58check_decode};
use crate::rev5::{hex_bytes, pubkey};
use crate::vault_script::{push_data, push_script_num};
use policy_crypto::rev5::{point, public_child};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub struct Destination {
    pub scripts: BTreeSet<Vec<u8>>,
    pub keys: BTreeSet<[u8; 33]>,
    pub origins: BTreeSet<[u8; 4]>,
    pub ranged_cosigners: bool,
}

#[derive(Clone, Copy)]
struct Extended {
    point: [u8; 33],
    chain: [u8; 32],
    depth: u8,
}

impl Extended {
    fn child(self, index: u32) -> Option<Self> {
        let depth = self.depth.checked_add(1)?;
        let (point, chain) = public_child(&self.point, &self.chain, index)?;
        Some(Self {
            point,
            chain,
            depth,
        })
    }
}

struct Key {
    point: [u8; 33],
    root: Option<Extended>,
    steps: Vec<Vec<u32>>,
    ranged: bool,
    origin: Option<[u8; 4]>,
    canonical: String,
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
    fn parse(text: &str, mainnet: bool) -> Result<Self, String> {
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
                canonical.push('/');
                canonical.push_str(&child(part)?.1);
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
                canonical,
            });
        }
        let bytes = base58check_decode(key).map_err(|err| err.to_string())?;
        let version = if mainnet {
            [0x04, 0x88, 0xb2, 0x1e]
        } else {
            [0x04, 0x35, 0x87, 0xcf]
        };
        if bytes.len() != 78
            || bytes[..4] != version
            || !point(&bytes[45..])
            || (bytes[4] == 0 && bytes[5..13] != [0; 8])
        {
            return Err("invalid destination extended public key".into());
        }
        canonical.push_str(key);
        let point = bytes[45..].try_into().expect("extended public point");
        let root = Extended {
            point,
            chain: bytes[13..45].try_into().expect("chain code"),
            depth: bytes[4],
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
            canonical,
        })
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

enum Expr {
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
        if depth == 0 {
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

    fn script(&self, points: &[[u8; 33]]) -> Vec<u8> {
        let hash160 = |value: &[u8]| Ripemd160::digest(Sha256::digest(value));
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

fn parse(text: &str, mainnet: bool) -> Result<(Expr, Vec<Key>, usize, String), String> {
    let body = text.split_once('#').map_or(text, |(body, _)| body);
    let original = append_descriptor_checksum(body).map_err(|err| err.to_string())?;
    if body != text && original != text {
        return Err("destination checksum mismatch".into());
    }
    let mut keys = Vec::new();
    let expr = Expr::parse(body, mainnet, &mut keys, 32)?;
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

pub fn destination(text: &str, mainnet: bool, max_index: u32) -> Result<Destination, String> {
    let (expr, keys, branches, canonical) = parse(text, mainnet)?;
    if canonical != text {
        return Err("destination descriptor is not canonical".into());
    }
    let origins: BTreeSet<_> = keys.iter().filter_map(|key| key.origin).collect();
    let ranged_cosigners =
        !keys.is_empty() && origins.len() == keys.len() && keys.iter().all(|key| key.ranged);
    let count = if keys.iter().any(|key| key.ranged) {
        max_index.min(0x7fff_ffff)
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
                let point = match parent {
                    None => key.point,
                    Some(parent) if !key.ranged => parent.point,
                    Some(parent) => {
                        if parent.depth == 255 {
                            return Err("extended key depth overflow".into());
                        }
                        let Some(child) = parent.child(index) else {
                            break;
                        };
                        child.point
                    }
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
