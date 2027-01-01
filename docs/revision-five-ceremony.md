# Revision-five ceremony files

The coordinator assembles public values, each guardian endorses its own template,
and the coordinator seals the set. No secret enters the ceremony folder.

Each guardian starts first, on its own host, as `btc-policy-node-rs --v2 --ceremony DIR`.
`DIR` is a folder on tmpfs that the guardian's user owns, with mode 0700, and no symbolic link, with
or without a slash after its name. The guardian opens it once and uses what it opened, through
`/proc`, so a folder put in its place later changes nothing. It reads the Normal and the Duress PIN
as two lines on standard input, keeps its keys and PIN slots in [locked memory](trust-boundary.md#memory-that-is-locked),
prints its public bundle, writes it to `DIR/bundle.json` and waits for `--endorse` and `--start`. `--enroll` is the
same command under its older name. A new guardian replaces the bundle of one that ended in the same folder.

The bundle has three public keys. Copy `signing_pubkey` and `channel_pubkey` into the guardian's entry of `ceremony.json`.
`parent_pubkey` belongs to the secret that the guardian drew. The signing key is that secret's BIP-32 child `/0/0`, and the
guardian has wiped the secret before it prints the bundle.

```sh
btc-policy-operator-rs ceremony assemble --spec ceremony.json --out ASSEMBLY
btc-policy-node-rs --v2 --endorse DIR ASSEMBLY/node-0.unsigned.toml   # each guardian's host
btc-policy-operator-rs ceremony seal --assembly ASSEMBLY
btc-policy-operator-rs backup verify ASSEMBLY/sealed
```

`backup verify` ends with status 3 here, because the recovery keys and the escape keys are
[proved later](operator-guide.md#1-the-backups-backup-challenge-backup-verify).

`assemble` checks the whole input, then shows the recovery timelock in days, in units of 512 seconds and as the raw
value it seals, with the earliest maturity for coins confirmed now. It writes nothing before you confirm. Type `yes`. On
mainnet a lock below the default of 180 days takes its own value instead, as the question shows it, for example
`90.00 days`. The folder then keeps what you typed in `timelock-confirmation.txt`. On a test network a short lock
only brings a warning. A script gives the answer as one line on standard input.

Read the rest of what it prints:

- An escape wallet that shares a seed with another key of the vault turns duress into theft. It has to be a multisig: any
  two of three keys, each in a different place and none at home. Every way to spend from it has to wait for a relative lock of at least
  2016 blocks, about fourteen days: a coercer who holds you can have whatever you can reach, and the lock gives help the
  time to come. Write `wsh(and_v(v:multi(2,A,B,C),older(2016)))` with the three keys. The program checks none of this.
- `hold_secs` and `duress_delay_secs` are six hours each (21600) when `ceremony.json` leaves them out, and you can give
  each its own value. `max_commitment_age_secs` has no default and has to cover the Hold and `combine_slack_secs`: at
  least 21780 then. Contacts who watch the escape wallet learn of the coins that
  arrive there and not of the Duress PIN, so help comes about six hours after it if the sweep goes through,
  or sooner when an earlier Hot spend shortens the quiet time.
- `duress_delay_secs` is at least 1. It is a ceiling and not a guarantee. The report gives the floor of this vault beside it, and the one
  kind of Hot spend that can bring Lockdown forward below that floor.

## The option for hardware signers

A device that implements BIP-388 wallet policies can sign for the vault if the ceremony takes this option. Ask for it in
`ceremony.json`, and give all of it:

| Member | Instead of | Value |
| --- | --- | --- |
| `"wallet_policy": true` | | asks for the option. Nothing else does |
| `user_xpub` | `user_pubkey` | the account of the user's device, `[<fingerprint>/<path>]<extended public key>` |
| `recovery_xpubs` | `recovery_pubkeys` | the same from each of the three recovery devices |
| `parent_pubkey` in each guardian's entry | | from that guardian's bundle, beside its `signing_pubkey` |

An account is an `xpub` on mainnet and a `tpub` on the test networks, with nothing after it. The last step of its path is
hardened, for example `48'/0'/0'/2'`. Make each on a device of its own, and use the account for nothing else. The vault's
key is the account's child `/0/0`.

`assemble` then compares more: the parent and both children of each vault key with each other, with the coordinator's key
and with the keys of the Hot wallets and the escape wallet, and the fingerprints of the vault's devices with each other
and with the escape wallet's. A recovery key's device may not hold the Hot wallet either. The user's device may, in another account, and `independence.txt` records that.

`seal` adds `wallet-policy.json`, the file that the devices register. It is public. No endorsement covers it, because the
descriptor does: a file passes only if the `/0/0` child of each of its keys is the descriptor's key at that place and its
bytes are the canonical ones. `seal`, `backup verify` and `btc-policy-verify-rs ceremony-v2` check that. Only a command
that writes the devices' fields into a PSBT needs the file, so a damaged one stops nothing else. `backup verify` says
whether the set has it.

Before the first deposit, [each device registers the vault](operator-guide.md#register-the-vault-on-each-device).

The option is taken at the ceremony or not at all. Without it, the input, the set and the vault are what they were.

## Reply and storage

Store each guardian's reply as `ASSEMBLY/endorsement-<id>.txt` before sealing.

Neither the manifest hash nor the endorsement covers the six timing values and the PIN attempt budget. At each endorsement
the guardian shows them on its own error stream: compare them with the values you chose. It starts only on the template
that it endorsed last, with nothing but the credentials and the endorsements filled in, and refuses any other value with
exit 148. To change one before the start, have the guardian endorse a template with the new value.

## What each step writes

| File | Assembly | Sealed set | Size limit in bytes |
| --- | --- | --- | --- |
| `manifest.json` | yes | yes | 131072 |
| `descriptor.txt` | yes | yes | 16384 |
| `wallet-id.txt`, `manifest-hash.txt`, `coordinator-auth.pubkey` | yes | yes | 256 |
| `ceremony.json` | yes | no | 262144 |
| `independence.txt` | yes | no | none, never read back |
| `timelock-confirmation.txt` | for a short lock on mainnet | no | none, never read back |
| `node-<id>.unsigned.toml` | yes | no | 262144 |
| `endorsement-<id>.txt` | from the guardian | no | 256 |
| `node-<id>.toml` | no | yes | 262144 |
| `descriptor-backup.json`, `backup-index.json` | no | yes | 16384 |
| `wallet-policy.json` | no | with the option | 16384 |

Limits include the limit itself. Readers apply them before parsing, and a step that
would exceed one writes nothing. Folders are created with mode 0700 and files with
0600, whatever the umask. Readers accept a public file with any mode.

## What a step refuses

- **JSON:** duplicate names at any depth, fractions, exponents, integers outside
  ±(2^53 − 1), unknown members and text that is not UTF-8. A guardian applies the
  integer bound to the sealed values in its TOML too.
- **Roles:** a coordinator key equal to the user key, a recovery key, a node key or
  a channel key.
- **Addresses:** a `chain_backend` other than a canonical IPv4 or bracketed
  RFC 5952 IPv6 literal with a port from 1 to 65535. Host names and zone
  identifiers are refused. A guardian also requires its backend on loopback.
- **Escape operator:** `tls_pubkey_hex` must be 64 lowercase hexadecimal characters
  that encode an Ed25519 public key. It is required on a routable endpoint and
  refused on a loopback one.
- **Timing:** every relation the guardian checks at start is checked at `assemble`
  and `seal`.
- **Descriptors:** nesting deeper than 32 levels.
- **Templates:** `assemble`, `seal` and `backup verify` render the canonical
  text again and compare bytes. A carriage return, comment, byte order mark,
  different number spelling, value from another ceremony or filled credential is
  refused.
- **Backup index:** any member other than `generation` and `files`, any missing file
  and any other file name.

- **The folder around the files:** the parent of the assembly folder, and the assembly folder itself for `seal`,
  must belong to the user who runs the command and must not be writable by group or others. FAT and exFAT
  media keep no such modes, so there both commands refuse
  unless you add `--allow-shared-parent`. They then warn that anybody who can write to the medium can replace
  the files, and print `override: --allow-shared-parent`. Keep that output with your records. The flag changes
  nothing on another filesystem.

## Independence record

`assemble` compares the keys of every escape-wallet cosigner with the vault keys, the
coordinator key and the Hot keys. It covers the supplied extended key and every child
from 0 to `max_derivation_index` on each branch. It also compares each cosigner's master
fingerprint with those of the Hot keys and of the other cosigners. Any match is
refused. `independence.txt` records the keys compared, the range and each verdict.

The record cannot prove that two keys come from different seeds or that they live
on separate devices. Keep the assembly folder if you want to keep the record: the
sealed set does not carry it.
