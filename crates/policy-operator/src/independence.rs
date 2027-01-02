//! The escape-key independence check and its record (`MAN-28`).

use policy_btc::rev5::{key_trails, pubkey, x_only, KeyTrail, Place, Vault};
use policy_btc::account::Account;
use policy_fed::rev5::{compare_accounts, Manifest};
use std::collections::BTreeMap;
use std::fmt::Write;

const LIMITS: &str = "\
limits of this check
  It does not claim seed independence. Keys of one seed at unrelated paths cannot be linked.
  Origins are supplied by the operator and prove nothing.
  One cosigner's extended key can be an unhardened child of the key that another cosigner shows under another
  fingerprint. Whoever holds the parent's private key then holds both, and the compared keys need not meet.
  An ancestor key that no extended public key discloses cannot be recovered or compared.
  It does not claim that two devices are separate. That cannot be verified here.
  Comparing fingerprints is defence in depth, not proof of independent custody.
";

fn fingerprint(trail: &KeyTrail) -> String {
    trail.origin.map_or_else(|| "none".into(), hex::encode)
}

fn list_keys(report: &mut String, trail: &KeyTrail) {
    for (place, point) in &trail.keys {
        let place = match place {
            Place::Supplied => "supplied".to_owned(),
            Place::Ancestor { branch, steps } => format!("branch {branch} ancestor {steps}"),
            Place::Child { branch, index } => format!("branch {branch} index {index}"),
        };
        writeln!(report, "  {place} {}", hex::encode(point)).expect("write to a string");
    }
}

/// Compare every escape cosigner with the vault's keys, the Hot wallet and the cosigners before it, and return the text of
/// `independence.txt`. A refused share is an error, so a record always says `PASS`.
pub fn report(manifest: &Manifest, accounts: &[Account]) -> Result<String, String> {
    let mainnet = manifest.network == "bitcoin";
    let last = manifest.max_derivation_index;
    let vault = Vault::parse(&manifest.vault_descriptor)?;
    let mut compared = vec![("user".to_owned(), vault.script.user_pubkey)];
    let numbered = |role: &str, keys: &[[u8; 33]]| {
        let named = |(index, key): (usize, &[u8; 33])| (format!("{role} {index}"), *key);
        keys.iter().enumerate().map(named).collect::<Vec<_>>()
    };
    compared.extend(numbered("recovery", &vault.recovery_keys));
    compared.extend(numbered("node", &vault.script.guardian_pubkeys));
    let coordinator = pubkey(&manifest.coordinator_auth_pubkey)?;
    compared.push(("coordinator auth".to_owned(), coordinator));

    let mut report = format!(
        "escape-key independence check\n\nnetwork {}\nescape descriptor {}\n\
         scanned range 0..={last} on every branch, both ends included\n\nvault keys\n",
        manifest.network, manifest.escape_descriptor
    );
    for (role, key) in &compared {
        writeln!(report, "  {role} {}", hex::encode(key)).expect("write to a string");
    }
    let mut roles: BTreeMap<_, _> = compared
        .into_iter()
        .map(|(role, key)| (x_only(&key), role))
        .collect();
    let mut origins = BTreeMap::new();
    for (wallet, descriptor) in manifest.hot_allowlist.iter().enumerate() {
        if *descriptor == manifest.escape_descriptor {
            return Err("the Hot allowlist repeats the escape descriptor".into());
        }
        write!(report, "\nhot {wallet} {descriptor}\n").expect("write to a string");
        for (index, trail) in key_trails(descriptor, mainnet, last)?.iter().enumerate() {
            let role = format!("hot {wallet} key {index}");
            write!(
                report,
                "{role} {}\n  master fingerprint {}\n  branches {}\n",
                trail.expression,
                fingerprint(trail),
                trail.branches
            )
            .expect("write to a string");
            list_keys(&mut report, trail);
            for (_, key) in &trail.keys {
                roles.entry(x_only(key)).or_insert_with(|| role.clone());
            }
            origins.extend(trail.origin.map(|origin| (origin, role)));
        }
    }

    let cosigners = key_trails(&manifest.escape_descriptor, mainnet, last)?;
    if cosigners.is_empty() {
        return Err("the escape descriptor holds no key".into());
    }
    for (index, trail) in cosigners.iter().enumerate() {
        let role = format!("escape cosigner {index}");
        let ranged = trail
            .keys
            .iter()
            .any(|(place, _)| matches!(place, Place::Child { .. }));
        let Some(origin) = trail.origin.filter(|_| ranged) else {
            return Err(format!(
                "{role} is not a ranged extended public key with origin"
            ));
        };
        if let Some(other) = trail.keys.iter().find_map(|(_, key)| roles.get(&x_only(key))) {
            return Err(format!("{role} shares a public key with {other}"));
        }
        roles.extend(trail.keys.iter().map(|(_, key)| (x_only(key), role.clone())));
        if let Some(other) = origins.insert(origin, role.clone()) {
            return Err(format!("{role} shares a master fingerprint with {other}"));
        }
        write!(
            report,
            "\n{role} {}\n  master fingerprint {}\n  branches {}\n",
            trail.expression,
            fingerprint(trail),
            trail.branches
        )
        .expect("write to a string");
        list_keys(&mut report, trail);
        report.push_str("  verdict PASS\n");
    }
    if !accounts.is_empty() {
        report.push_str(&compare_accounts(manifest, accounts)?);
    }
    write!(report, "\noverall verdict PASS\n\n{LIMITS}").expect("write to a string");
    Ok(report)
}
