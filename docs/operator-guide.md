# Operator Guide (`btc-policy-rust`)

How to check a backup, watch the guardians of a vault, and what to know about its wallet and
its Recovery. The [ceremony files](revision-five-ceremony.md) describe how to create a vault,
and the [transport guide](revision-five-transport.md) how to run its guardians.

`backup-verify`, `watch` and `recover-plan` refuse a backup for mainnet.

## 1. Backup verification (`backup-verify`, `WIR-43`)

Verify that `descriptor-backup.json` contains strictly `vault_descriptor` and `network`:

```bash
btc-policy-operator-rs backup-verify descriptor-backup.json
```

`backup-verify-v2` checks a whole sealed set.

## 2. Fleet health

```bash
btc-policy-operator-rs status 127.0.0.1:8781,127.0.0.1:8782,127.0.0.1:8783
btc-policy-operator-rs watch 2 127.0.0.1:8781,127.0.0.1:8782,127.0.0.1:8783 descriptor-backup.json 127.0.0.1:18443 ~/.bitcoin/regtest/.cookie
```

`status` and `watch` read guardians on plaintext loopback endpoints. They warn when Automatic
Escape cannot work, and say so when a guardian does not report `vault_chain_sync`.

A guardian watches from 144 blocks below its startup tip,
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

A guardian keeps one wallet in its own Bitcoin Core, named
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
  without the wallet. It prints a warning when it starts.
- After you retire a vault, its wallet serves nothing and can be deleted.

While the wallet cannot be used, the guardian goes on from full scans and new blocks, and `/healthz` reports
`"vault_wallet_serving": false`. Signing, Lockdown and Automatic Escape do not depend
on the wallet.

## 3. Cold Recovery

When the guardians cannot sign, two of the three cold keys can spend each coin of the vault once
its time lock has passed. **No command of this repository builds or signs that transaction for
you.** Test yours with your own tools before you need it. The
[mixed regtest](revision-five-transport.md) builds one from the sealed descriptor and confirms it
on Bitcoin Core.

The lock is the number in `older(…)` of the backup's descriptor. It counts time and not blocks,
in units of 512 seconds. The transaction has version 2, and the `nSequence` of each input is that
number.

`recover-plan` checks a fee limit, the dust thresholds and an `nSequence` against a lock **in
blocks** that you give it. It does not read the lock in the backup, and it refuses every
`nSequence` that counts time. So it cannot approve the Recovery of a vault, and a plan that it
prints says nothing about whether the vault's script accepts it:

```bash
LEAN_ABORT_ON_PANIC=1 btc-policy-operator-rs recover-plan \
  descriptor-backup.json <blocks> <nsequence> <dest_script_pubkey_hex> 40000 500 2000
```
