# Operator Guide (`btc-policy-rust`)

Step-by-step operational workflow for enrolling guardians, sealing a `t`-of-`n` Protocol v2 vault ceremony, verifying `WIR-43` descriptor backups, operating Hot/Escape/Refresh spends, and executing a timelocked BIP-68 CSV Recovery.

> **Safety Gate (V9):** `btc-policy-node-rs` and `btc-policy-operator-rs` support `regtest`, `signet`, and `testnet4` only and explicitly refuse `mainnet`.

## 1. Guardian Enrollment (`--enroll`)

Each of the `n` guardians generates its RAM-only `secp256k1` signing key and emits a signed Proof-of-Possession `EnrollmentOffer`:

```bash
btc-policy-node-rs --enroll --node-id 1 --out offer-1.json
btc-policy-node-rs --enroll --node-id 2 --out offer-2.json
btc-policy-node-rs --enroll --node-id 3 --out offer-3.json
```

Combine the offers into a JSON array `offers.json`.

## 2. Ceremony Assembly & Sealing (`ceremony-assemble`)

The operator verifies every guardian's ECDSA proof-of-possession, compiles the canonical P2WSH `VaultScript`, derives the Bech32 deposit address (`bcrt1q...` / `tb1q...`), produces the `WIR-43` `descriptor-backup.json` (`vault_descriptor` + `network`), and writes per-guardian endorsement bundles:

```bash
btc-policy-operator-rs ceremony-assemble regtest 2 <user_compressed_pubkey_hex> 144 offers.json ceremony-pkg.json
```

## 3. Guardian Endorsement & Echo-Restore (`--endorse`)

Each guardian verifies its endorsement bundle and emits an `EchoRestoreAttestation` proving it holds the exact sealed key before serving live traffic:

```bash
btc-policy-node-rs --endorse --node-id 1 --bundle endorsement-1.json --out echo-1.json
```

## 4. Backup Verification (`backup-verify`, `WIR-43`)

Verify that `descriptor-backup.json` contains strictly `vault_descriptor` and `network` (non-mainnet):

```bash
btc-policy-operator-rs backup-verify descriptor-backup.json
```

## 5. Starting Guardians with Encrypted WAL & Isolated Hooks

```bash
btc-policy-node-rs \
  --network regtest \
  --node-id 1 \
  --bind 127.0.0.1:8781 \
  --wal ./state/node-1.wal \
  --hook /path/to/post-horizon-alert-hook
```

- Every state transition (including authenticated `Carrier` frames) is encrypted with SHA-256-CTR + HMAC-SHA256, hash-chained, and `fsync`ed before releasing any signature.
- Any WAL truncation, key mismatch, or bit flip triggers `DUR-9` fail-closed `Poison` inside the verified Lean kernel on startup.
- Alert hooks fire ONLY on post-horizon `Lockdown` or `Poison` inside a scrubbed environment (`env_clear()`, null stdio).

## 6. Fleet Health & Vault Retirement

```bash
btc-policy-operator-rs status 127.0.0.1:8781,127.0.0.1:8782,127.0.0.1:8783
btc-policy-operator-rs watch 2 127.0.0.1:8781,127.0.0.1:8782,127.0.0.1:8783 descriptor-backup.json 127.0.0.1:18443 ~/.bitcoin/regtest/.cookie
btc-policy-operator-rs retire 127.0.0.1:8781,127.0.0.1:8782,127.0.0.1:8783
```

`status` and `watch` read baseline guardians and revision-five guardians on plaintext loopback endpoints. For a revision-five guardian they warn when Automatic Escape cannot work, and say so when the guardian does not report `vault_chain_sync`.

A revision-five Rust guardian watches from 144 blocks below its startup tip,
clamped to genesis. A spend confirmed before that height raises no alert on
startup. A reorganization can lower the watch range. A guardian can repair its
cache without its wallet after disconnecting up to 100 blocks when Core has their
original prevouts. Escape coverage uses two agreeing collections of named data
and retained inputs. Those samples can miss intervening changes.

With a Bitcoin Core address and cookie file, `watch` also counts the vault's confirmed coins:

- It runs one full scan inside the command, which can take hours on a public chain. Progress goes to stderr. If another program's scan is running, it waits for that scan first.
- Blocks that arrive during the scan are read afterwards and checked against their hash, parent and merkle root. The command starts a new scan if the inventory’s anchor leaves the active chain.
- Each tip allows up to three evidence brackets. If the tip advances, the command walks the inventory forward and can open a bracket at the new tip.
- Backend replies must end at EOF and fit within 16 MiB, including headers. Transfer encoding is refused. Quick calls, including progress reads, have a 60-second deadline. The scan keeps waiting for EOF while Bitcoin Core reports it running. If the backend reports no scan for a full stall window and the connection still holds the reply open, the command drops that connection and retries.
- An unanswered call during the walk or bracket is repeated. A malformed scan reply or another terminal refusal ends the read with a warning in the report, no coin count and exit code 1.
- Ctrl-C ends the command with exit code 1. Bitcoin Core may then still be finishing the scan. Its result is lost, and a later run waits for it to end.
- The guardians are asked after the scan, so their reports are fresh. Run `watch` without the last two arguments for an immediate answer.

### The vault wallet

A revision-five guardian keeps one wallet in its own Bitcoin Core, named
`btc-policy-vault-` and 32 hexadecimal characters. `listwallets` shows it.

- It holds **no key** and cannot spend. It records the vault's coins, so that the
  guardian needs no new full scan for each reorganization.
- Leave it alone: import nothing into it, and do not rescan it by hand. A guardian
  refuses a wallet with a foreign descriptor and says so.
- If you **unload** it, the guardian loads it again at the next block. It is not loaded
  when Bitcoin Core starts, and the guardian does that too.
- If you **delete** it, no coin is at risk. The guardian creates it again and imports
  the history from its last full scan. If the block of that scan has left the chain,
  the guardian serves without the wallet until it needs another full scan.
- To delete it, or to replace one that the guardian refuses, stop Bitcoin Core, delete the
  wallet's folder in Bitcoin Core's wallet directory, and start Bitcoin Core again. Leave
  the guardian running. Do not use `unloadwallet` for this: the guardian can load the
  wallet again before you delete it. No Escape can be sent while Bitcoin Core is stopped,
  so keep the stop short.
- If your Bitcoin Core has no wallet support (`-disablewallet`), the guardian works
  without the wallet. It prints a warning until its retries settle at one a minute.
- After you retire a vault, its wallet serves nothing and can be deleted.

While the wallet cannot be used, the guardian goes on from full scans and new blocks, and `/healthz` reports
`"vault_wallet_serving": false`. Signing, Lockdown and Automatic Escape do not depend
on the wallet.

## 7. Timelocked BIP-68 CSV Recovery (`recover-plan`)

When guardians are unavailable or retired, plan a recovery spend after `csv_blocks` confirmations using the `WIR-43` backup (validated by Lean `recovery_sequence_matches_lock` and `BtcCodec` Core script-specific dust floors):

```bash
btc-policy-operator-rs recover-plan \
  descriptor-backup.json 144 144 <dest_script_pubkey_hex> 40000 500 2000
```
