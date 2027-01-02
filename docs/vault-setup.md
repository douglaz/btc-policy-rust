# Set up a vault through the coordinator

**DO NOT DEPLOY MAINNET**

Use regtest for rehearsals. Make the user, recovery and escape keys on the
devices that will hold them. Use a freshly installed coordinator for setup
and keep its authentication key backed up separately. Losing it bricks Normal
spending. A compromised coordinator at setup can learn both PINs or enrol
different ones. If you suspect it afterward, rotate to a new vault with new PINs.

## Start each guardian

Start one process on each guardian's own host. Give the process its first
endpoint and repeat `--endpoint` for any others, in the order to seal them. Use
the same endpoint form across the federation. Loopback is for local testing.

```sh
btc-policy-node-rs --v2 --endpoint 127.0.0.1:19001 --chain-backend 127.0.0.1:18443
```

Type the Bitcoin Core `user:password` on standard input. Terminal echo is off
while it is read. The backend address must be a canonical IP literal and port.
For a non-loopback backend, use a private or encrypted network. Bitcoin Core
must be caught up, with a synced transaction index and an incremental relay
fee of at most 1,000 sat/kvB. For routable guardian endpoints,
`--listen-addr IP:PORT` can bind a different local address at the first
endpoint's port. Only arrivals at pinned endpoints are served.

For a test vault with an escape operator, give `--escape-credential` and enter
its 64 lowercase hexadecimal characters on the second line. Give it directly
on each guardian host.

Keep each guardian running. It makes its keys in locked memory, binds its port
and shows one pairing code on a terminal, pipe or socket. Carry that line privately to the coordinator's
setup prompt. A person who sees it before pairing can pair that guardian first.

## Set up the vault

```sh
btc-policy-operator-rs key new --out coordinator.key
btc-policy-operator-rs setup --key coordinator.key --out vault
```

The command asks for the public values and every pairing code. For automation,
`--input` accepts the complete WIR-14 JSON on a separate input stream. Keep
pairing codes off disk by supplying that input through an anonymous pipe. The
recovery timelock is displayed in days, 512-second units and its raw value.
Confirm it before pairing. If the Hold is shorter than the duress delay, the
setup shows both and the quiet time that remains, and asks for a second `yes`.

After pairing, every guardian endorses the same public configuration and
shows its values and a check code. Read the values at one guardian and
**compare the code at every guardian** with the coordinator's code. Type
`yes` only after they all match. A different or missing code can indicate
that a pairing code was replaced. If you already entered the PINs when you
find that, stop every guardian and begin again with two new PINs.

The coordinator then asks for each PIN twice with echo off. Use two
deliberately distinct PINs of 1 to 63 bytes. It prepares all the guardians,
writes the sealed set, starts them, and checks that each serves under this
attempt. Fund the vault only after setup reports that it is ready and you have
[verified the backups](operator-guide.md#1-the-backups-backup-challenge-backup-verify).

The Hold and duress delay default independently to 21,600 seconds. With a
default Hold and combine slack, `max_commitment_age_secs` must be at least
21,780 seconds. The displayed duress delay is a ceiling. Contacts learn of
coins reaching the escape wallet after Lockdown. The setup also prints the
consensus wait of every `older` in the escape descriptor. For example, 2,016
means 2,016 blocks, 4,194,305 means 512 seconds, and 65,536 enforces no wait.
On mainnet the setup refuses an escape wallet that one key can spend, or that
can be spent without a wait of fourteen days. The operator guide says
[which wallet to make](operator-guide.md#before-the-setup-the-escape-wallet-to-make).

For a routable vault, request `read_auth` and give `--read-credential-out
NEW_PATH` if you want read access without the coordinator key. The output is
an owner-only file outside `vault/`. Give that file to `status --bearers` or
`watch --bearers`.

## Keep the public set and records

- `vault/sealed/` contains the manifest, descriptor, wallet id, manifest
  hash, coordinator public key, descriptor backup, endorsed
  `configuration.toml` and hash index. It also includes `wallet-policy.json`
  when selected.
- `vault/record/` contains the independence comparison and, when required,
  the typed short recovery timelock confirmation. The comparison covers
  available public keys and fingerprints through the configured derivation
  range. Device separation and seed independence depend on custody.
- Keep the coordinator key and any read credentials separately. The
  guardian's Bitcoin Core and escape credentials stay with that host.

An interruption while publishing can leave a staging directory and no
`sealed/`. Inspect and remove the residue and use a new output folder for
the next run. Before any guardian has started, setup can be retried with the
same coordinator key and the living guardians' original pairing codes.
After a failed start, follow the command's directions for the whole fleet.
Stop the fleet only if no other run has reported that the vault is ready. A guardian that serves has used its only start.

Use parent directories you own and other users cannot write for the vault and
the read credential file. FAT and exFAT lack these directory permissions.
For the vault's public files, `--allow-shared-parent` accepts that risk and
prints the override. Keep that output with the public records. The folder of
the read credential file has no such exception.

## The option for hardware signers

Request `wallet_policy` and give `user_xpub` and the three `recovery_xpubs`.
Each is an account with its fingerprint and origin path, for example
`[fingerprint/48'/0'/0'/2']xpub…`. Use `tpub` on test networks. The last
step must be hardened. The vault uses each account's `/0/0` child, and setup
checks the relationship to each guardian's returned parent key.

Register the sealed `wallet-policy.json` on each device before funding.
Follow the [device registration steps](operator-guide.md#register-the-vault-on-each-device).
