# Operator Guide (`btc-policy-rust`)

How to check a backup, watch the guardians of a vault, fund it, and what to know about its wallet
and its Recovery. The [ceremony files](revision-five-ceremony.md) describe how to create a vault,
and the [transport guide](revision-five-transport.md) how to run its guardians.

`backup-verify` and `watch` refuse a backup for mainnet. `recover` takes one: it is the way out of a
vault and it runs no guardian. So do `receive` and `balance`, which only read. All three are tested on
a live chain on regtest only.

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

An Escape must move at least `escape_coverage_pct` percent of the whole vault, counted when it is
sent. A guardian accepts a request whose Escape covers that share of the request's own coins, and
it cannot tell you then that the vault holds more. So an Escape over a part of the coins is accepted,
but it is not sent if the coins left out are worth too much. A deposit that confirms after signing
has the same effect: at 95 percent, one of about a nineteenth of the vault's value is enough, and at
100 percent any deposit is, even dust from a stranger. In both cases a Duress PIN still brings
Lockdown and stops every Hot spend, the guardian prints that the Escape covers too little, and the
coins stay in the vault until the recovery keys can move them. Let every Escape spend all the coins
of the vault, seal a percentage below 100, and make a new request after each deposit.

With a Bitcoin Core address and cookie file, `watch` also counts the vault's confirmed coins. It
refuses a cookie file that another user owns, or that anyone but its owner can read:

- It runs one full scan inside the command, which can take hours on a public chain. Progress goes to stderr. If another program's scan is running, it waits for that scan first.
- Blocks that arrive during the scan are read afterwards and checked against their hash, parent and merkle root. The command starts a new scan if the inventory’s anchor leaves the active chain.
- Each tip allows up to three evidence brackets. If the tip advances, the command walks the inventory forward and can open a bracket at the new tip.
- A backend reply ends at its one Content-Length, or at EOF if it has none, and must fit within 16 MiB, including headers. Transfer encoding is refused. Quick calls, including progress reads, have a 60-second deadline. The scan keeps waiting for its reply while Bitcoin Core reports it running. If the backend reports no scan for a full stall window and the connection still holds the reply open, the command drops that connection and retries.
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

## 3. The deposit address and the coins

### Before the first deposit

A vault has one address. There is no index and no fresh address: every deposit reuses it, and whoever
knows it sees every deposit. `receive` prints it from the sealed folder alone, without a network, a
guardian or a key, so it also works when the guardians are gone or in Lockdown.

**Compare the address before you send anything.** For a vault on mainnet this is required (`OPR-57`),
because a coin that was sent to a wrong address is lost and nothing else shows the fault. Take a
Bitcoin Core release that you have verified, note its version, and run it on a machine without a
network. It needs no blocks and no wallet. `-chain` is `main`, `signet` or `regtest`, as the vault is.

```bash
address=$(btc-policy-operator-rs backup-verify-v2 sealed >&2 && btc-policy-operator-rs receive --sealed sealed)

mkdir core
bitcoind -chain=main -datadir="$PWD/core" -networkactive=0 -connect=0 -listen=0 -disablewallet -daemonwait
core() { bitcoin-cli -chain=main -datadir="$PWD/core" "$@"; }
core getdescriptorinfo "$(cat sealed/descriptor.txt)"
core_address=$(core deriveaddresses "$(cat sealed/descriptor.txt)" | tr -d '[]" \n')
printf '%s\n' "$address" "$core_address"
[ -n "$address" ] && [ "$address" = "$core_address" ] && echo same
core stop
```

1. The first command must print `ok:`, and the comparison must print `same`. Otherwise send
   nothing, and keep the whole output. Look also at the two addresses: they must be equal, and begin with
   `bc1` on mainnet.
2. In the output of `getdescriptorinfo`, `older(N)` is the lock of the recovery keys. It lasts
   `(N - 4194304) * 512` seconds: 4224679 is 180 days. It must be the lock that you chose.
3. Write the address down with the backup, but not inside the sealed folder: `backup-verify-v2` refuses
   an extra file there. Compare each later output of `receive` with it.

| Property | Oracle | Its library | What it finds | What it cannot find |
| --- | --- | --- | --- | --- |
| The address is that of `descriptor.txt` on this network | Bitcoin Core, `deriveaddresses` | Bitcoin Core's own C++ descriptor and address code. This program has its own Rust code | A wrong script, hash, address encoding or network in this program | Wrong keys in the descriptor, the folder of another vault, a fault that both programs share |
| The descriptor is well formed and has the lock that you chose | Bitcoin Core, `getdescriptorinfo`, and you | The same | A damaged descriptor, and a wrong lock if you read it | A key that nobody holds |

This finds a faulty tool, not an attacker who replaces the sealed folder. `backup-verify-v2` and
`btc-policy-verify-rs` share this program's code, so they are no independent check of the address. The
tests make the same comparison with Bitcoin Core on regtest, and hold fixed addresses from Bitcoin Core
31.1 and 32.1 for all three networks.

Send a small deposit first and look for it with `balance`. After each deposit make a new request, for
the reason in [Fleet health](#2-fleet-health).

This program keeps no record of a retired vault. When you retire one, stop using its address and
tell everybody who has it: `receive` still prints it.

### The coins

```bash
btc-policy-operator-rs balance --sealed sealed --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie
```

`balance` scans as `recover plan` does, with the same needs and the same report: the tip and its median
time past, then one line for each coin with its height, and the chain time until two recovery keys
can spend it. It asks no guardian and writes nothing. The exit status is 0 also for an empty vault.

The last line is a **confirmed-chain total, not what you can spend now**. A deposit counts once it is
confirmed. A confirmed coin whose spend is in the mempool keeps counting until that spend confirms.

`--backup descriptor-backup.json` takes the place of `--sealed`, also for a vault of an older revision.
`--sealed` checks the manifest and the four files beside it that say which vault this is, as `receive`
does. Only `backup-verify-v2` checks every file of the folder.

## 4. Recovery without guardians

Two of the three recovery keys can spend each coin of the vault once its time lock has passed.
This needs no guardian, no coordinator and no PIN. It also is the way out of a vault that this
program cannot operate, such as one that an older revision sealed: its coins leave this way as
each one matures, and the vault cannot be rotated.

> **If you were coerced, stop here first.** Cut the power of the coordinator. Do nothing while you
> may still be captive. Once you are safe, verify Lockdown with `/healthz` of every guardian and
> with nothing else. The order is that of `OPS-11` to `OPS-16` in the specification.

You need:

- `descriptor-backup.json`. Give it with `--backup`. If you have the whole sealed folder, give
  that with `--sealed` instead.
- Your own synchronized Bitcoin Core on the vault's network. It needs no wallet and no transaction
  index, but it must hold the blocks of the vault's coins, so it cannot be pruned past them. The
  program warns about a pruned one before the scan, and refuses if the block of a coin is missing.
- A file with one `user:password` line that only you can read, such as Bitcoin Core's `.cookie`.
- Two of the three recovery keys, each with its holder. **No key ever enters this program.**
- An address that you control, for the coins.

### Step 1: plan

```bash
btc-policy-operator-rs recover plan --backup descriptor-backup.json \
  --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie \
  --to <ADDRESS> --out recovery.psbt
```

The program checks that Bitcoin Core follows the vault's network, then scans for the vault's
coins. On a public chain that can take hours. Progress goes to standard error, and there is no
time limit. Ctrl-C is safe: nothing is written yet. Bitcoin Core may finish the lost scan, and a
later run waits for it.

The report has one line for each coin. The lock of each coin runs by itself, from the median time
past of the block before the coin's own. "Median time past" is the clock of the chain, which is
about an hour behind yours. A coin line says `mature`, or how much chain time is left, and
for a young coinbase output how many blocks.

- Without `--coin`, the plan is for every coin of the vault. The program refuses and writes nothing
  if one of them is immature, if they are too many for one transaction (100,000 vB, and 64 MiB of
  previous transactions in the file) or, without `--fee`, if one is not worth what spending it costs.
- Such a refusal ends with the `--coin` arguments of coins that one Recovery can move now, the
  largest first, or says that there are none. Paste them behind the same command, with the same
  `--to` and `--fee`, to spend only those. They are one choice: you can name others. Anybody can
  send tiny coins to the vault's address, so expect this, and leave coins that are not worth it.
- The payment takes everything that the spent coins hold, less the fee. The fee rate comes from
  your Bitcoin Core: its six-block estimate or its mempool's floor, whichever is higher.
  `--fee <SATOSHIS>` sets the whole fee instead. It also works when your Bitcoin Core gives no usable
  quote. A warning then says that the floors of its mempool are unknown.
- The report shows the fee, its rate in sat/vB, its share of the coins, and whether Bitcoin Core had
  an estimate. **Check it before anybody signs.** You get a warning, and no refusal, for a fee above a
  tenth of the coins or a rate below what your Bitcoin Core relays now.
- Bitcoin Core takes no request over 32 MiB. If a holder signs with it and the file is larger, name
  fewer coins.
- `--out` is always a new file. No file is replaced, so give a new name for each run.

### Step 2: two holders sign

Send `recovery.psbt` to the first holder, and what comes back to the second. Tell each of them the
address **by another way** than the file, such as by voice. Each holder uses their own machine,
their own copy of `descriptor-backup.json` and their own Bitcoin Core, and checks before signing:

1. Each input is a coin of the vault. `decodepsbt` lists the inputs. `gettxout <TXID> <VOUT>` must
   show each one with the address that `deriveaddresses` gives for the backup's descriptor.
2. The one output pays the address that you told them.
3. There is no other output, and the amount is that of the coins less a fee that you both accept.

A holder who sees anything else does not sign.

The holder signs with a tool that knows the vault's script and signs `SIGHASH_ALL`. The tests of
this repository use Bitcoin Core's `descriptorprocesspsbt`, which needs no wallet: its descriptor
is that of the backup without the `#` and what follows, with the holder's own public key replaced
by their private key in WIF, its signature type is `ALL`, and `finalize` is `false`. A file that a
signer finalized is refused in step 3. Whoever sees
that descriptor holds the key, so use an offline machine and keep it out of the shell history.

### Step 3: finalize

```bash
btc-policy-operator-rs recover finalize --backup descriptor-backup.json \
  --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie \
  --psbt signed.psbt --out recovery.hex
```

This checks the file again, reads the chain again and refuses anything that is not exactly a
Recovery of this vault: another sequence, a second payment, a coin that is not an unspent coin of
the vault, an amount that is not the coin's, a missing previous transaction, or fewer than two
valid recovery signatures on an input. Then it writes the final transaction and asks Bitcoin Core
whether its mempool would take it.

**Nothing is sent yet.** Compare the address, the amount, the fee, its rate and its share in the
report with what you planned. Then run the same command with a new `--out` and `--broadcast yes`. It sends the
transaction through your own Bitcoin Core, and no guardian is asked. You can also send the file
`recovery.hex` from any other node with `sendrawtransaction`.

If the program is interrupted or loses its connection while it sends, the transaction may be out.
The file holds its exact bytes, and sending the same bytes again is safe. Run the same command again
with a new `--out`: it says so if the transaction is in the mempool or confirmed already, and exits
with 0. If its payment was spent since, look for its id instead. If another transaction replaced it,
the command refuses.

### Practise it

Do this once with a small vault that has a short lock and on the machines that you would really
use. The `nSequence` and the lock come from the descriptor, in units of 512 seconds, and you never
type them.

With `--sealed`, a damaged `descriptor-backup.json` is only a warning if the manifest and
`descriptor.txt` agree. Replace that file from another copy.

The exit status is 0 for success, 1 for a refusal and 2 for a wrong command line. `recover --help`
repeats the short version of this section.

The reference Operator can finalize a Recovery that this program plans, and this program can
finalize one that the reference plans. An old build of the reference leaves out the previous
transactions of the inputs. `finalize` refuses such a file and says so. Then plan again with this
program or with a newer build of the reference, and have two holders sign the new file.
