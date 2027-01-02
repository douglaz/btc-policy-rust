# Operator Guide (`btc-policy-rust`)

How to check a backup, watch the guardians of a vault, fund it, pay from it, and what to know about
its wallet and its Recovery. The [vault setup guide](vault-setup.md) describes how to start a vault,
and the [transport guide](revision-five-transport.md) how to run its guardians.

Every command takes a vault on mainnet except `test-sign`. All of them are tested on a live chain on regtest only.

## Before the setup: the escape wallet to make

When somebody forces you to pay and you use the Duress PIN, the guardians send the coins to your escape wallet. It protects
them only if you cannot spend from it yourself at that moment. So make one that needs two of three keys and a wait of fourteen days:

```text
wsh(and_v(v:older(2016),multi(2,[11111111/48'/0'/0'/2']xpubA…/0/*,[22222222/48'/0'/0'/2']xpubB…/0/*,[33333333/48'/0'/0'/2']xpubC…/0/*)))
```

Write it on one line without spaces, with your own three keys. The eight characters at the start of each key are the
fingerprint that its device shows. This wallet passes the check of the setup on mainnet.

- **`multi(2,…)`**: any two of the three keys sign together. Nobody can take the coins with one key, and you can lose one.
- **`older(2016)`**: a coin has to lie in this wallet for 2016 blocks, about fourteen days, before any keys can move it. That
  is the time for your contacts to get help.
- **Three devices**: make each key on a device of its own, with new seed words, and use it for nothing else. Keep the three keys
  and their backups apart, each in another place, and none at home.

On mainnet the setup, every guardian and the offline check of the sealed folder refuse a wallet, and say why, in two cases:

| The program says | What is wrong | Examples |
| --- | --- | --- |
| `one key alone can spend from it` | There is a way to spend with one key, even if it has to wait | `wpkh(…)`, every `tr(…)`, `multi(1,…)` |
| `it can be spent without a relative lock of fourteen days` | There is a way to spend with no wait or a shorter one | `wsh(sortedmulti(2,…))`, `older(2015)`, `older(65536)`, which looks long and waits for nothing, and `after(…)`, which is a date and not a wait for each coin |

On a test network the setup warns and goes on. The setup also refuses an escape key that it finds anywhere else in the vault, in
the Hot wallet or a second time in the escape wallet. No program can see who holds a key, where it is, or whether two devices have the same
seed words. That part is yours.

Before the first deposit, send a small amount to the escape wallet and spend it with two of the keys after the wait.

**A Hold shorter than the duress delay.** If you choose one, the setup shows both times and how much of the quiet time
is then left, and asks you to type `yes`. The quiet time is the one in which a payment made with the Duress PIN still looks like any
other payment. With the defaults both are six hours and nothing is asked.

## 1. The backups (`backup challenge`, `backup verify`)

A backup is good when the copy of the sealed folder, the recovery keys and the escape keys can all be used. Prove it
before the first deposit, and again as often as your custody plan says (`OPS-24`, `OPS-60`).

```bash
btc-policy-operator-rs backup verify copy-of-sealed
```

This part needs no network and no key. It names the file and the fix at the first failure. It also says whether the
set has `wallet-policy.json`: nothing else would tell you that a copy has lost the file and its entry in the index
together. Give `--expect-generation` with the `manifest_hash` of your vault, so that a good backup of another vault is
refused. The exit status is 3 as long as one of the next two proofs is missing.

**The recovery keys.** Make a challenge, have two holders sign it, each on their own machine, and give it back:

```bash
btc-policy-operator-rs backup challenge --sealed sealed --out challenge.psbt --escape-out escape-challenge.psbt
btc-policy-operator-rs backup verify copy-of-sealed --cold-proof challenge.psbt --escape-proof escape-challenge.psbt
```

Compare the transaction id printed for each proof with the one printed when its corresponding challenge
was written. A signer may return a proof without the witness script. Verification reconstructs it from
the sealed descriptor. Return partial signatures without finalizing either proof.

The challenge looks like a Recovery and can move nothing: its input is a random number and no coin, and it pays 546
sat to the vault. It is good for a day (`--max-age-secs`). A holder signs it as in [step 2 of a
Recovery](#step-2-two-holders-sign), with two differences. The one input states **1 000 sat** and the one output is
**546 sat**, read on a machine of the holder's own. And `gettxout TXID 0 false` must find **nothing** for the input.
The input is output 0 of its transaction and has no `non_witness_utxo`: with one, a signer takes the amount from
there. If anything else is there, the file is no challenge and the holder refuses. The amounts matter as much as the
search: a transaction that is not sent yet is not in the chain either, and a signature over 1 000 sat fits no coin of
another amount.

A tool that wants the whole previous transaction of every input cannot sign a challenge, because there is none. Such a
device can show that it still signs in the rehearsal on a test network (`OPS-76`), with a Recovery of a real coin. That does
not show that it holds the key of this vault. Its holder can compare the extended key that the device shows with the one in
`wallet-policy.json`, which `backup verify` does not count: with fewer than two holders who sign, it never ends with 0.

**The escape keys.** The second file looks like a spend of the escape wallet and can move nothing either. Take it to each
place where an escape key is kept, look at the same two amounts and ask `gettxout` for its one input, which must find
nothing, and sign it on that key's own device. Go on until as many keys have signed as it takes to spend: two for a wallet of any two of three keys. The
signatures may be added to one file, one after the other. No escape key has to leave its device or enter a Bitcoin Core.

`backup verify` names the keys that signed by their fingerprints. Use another pair the next time, so that the third
key is proved as well. The proof does not show where a key is kept, and it does not wait for the lock of the wallet: after
a real sweep the same keys can spend only when that lock has passed. It exists for an escape wallet of the form `wsh(...)`, which
a multisig wallet with a lock has. For another form this part stays unproved and the status is 3.

`backup: verified` and the exit status 0 mean that all three were proved in this one run.

## 2. Fleet health

### One look (`status`, `pending`)

```bash
btc-policy-operator-rs status --sealed sealed --journal vault.journal
btc-policy-operator-rs pending --sealed sealed --journal vault.journal
```

Guardians on a network answer only a caller that they know. Add `--key coordinator.key`, or `--bearers` with a
file that only you can read. Use the file that setup wrote with `--read-credential-out`. Each line contains
a guardian's index, one space and its 64 lowercase hexadecimal digits. The read credential authorizes
health, pending and event queries.

`--journal` is the authorization record that `spend submit`, `freeze` and `refresh submit` write. For a vault
that has sent nothing yet, make an empty one: `install -m 600 /dev/null vault.journal`. Without the record,
`status` treats every pending request as unknown.

`status` writes one line for each guardian, a line for the federation, and then `status: ok` or
`status: ATTENTION`. What is not well is in capital letters, apart from two lines without them:

| In a line | What to do |
|---|---|
| `UNREACHABLE`, `NOT SERVING`, `NO HEARTBEAT`, `HEARTBEAT OLDER THAN` | Count this guardian as lost until it is back. Look at its host and its log |
| `LOCKED DOWN` | Someone used the second PIN, or a freeze came through. The guardian signs only the Escape. It stays so |
| `POISONED` | The guardian stopped itself after a fault. Read its log and count it as lost if the process died |
| `Automatic Escape is unavailable` | Its Bitcoin Core is behind or scans. The guardian signs, but could not send an Escape now |
| `VAULT WALLET NOT SERVING` | See "The vault wallet" below. Signing does not depend on it |
| `DELIVERY FAILING to node` | Look at the link between these two guardians |
| `NOT IN THE RECORD` | A request that this coordinator did not send. Run `pending`, and read the next paragraph |
| `history: 80 percent or more used`, `95 percent or more used` or `not reported` | See "A vault has room for a limited number of payments" in section 5 |
| `ALERTS` | Look at the vault's coins with your own Bitcoin Core (`balance`). One guardian alone can invent an alert |

`pending` shows what each guardian holds and whether all of them hold the same. **A pending id that your record
does not hold cannot tell you which coins it spends.** Do not guess, and do not send another spend to find out.
If you did not send it, freeze the vault with the second PIN (`freeze`). The freeze needs no knowledge of the
coins, and it is final. `pending` never writes such an id. It calls it `unrecognized 1` and so on, because a
guardian that was given a PIN could hide it there. For the same reason counts stop at 512.

The word of a guardian can be a lie, and `status` cannot say that an Escape will succeed.

### The alarm (`watch`)

```bash
btc-policy-operator-rs watch --sealed sealed --journal vault.journal --log watch.log --on-alert /home/you/bin/alarm
```

`watch` polls every guardian as `status` does, 30 seconds after the last poll ended (`--interval`), until you stop
it. `--once` makes one poll, for a timer. Whatever starts or ends is one line of JSON on standard output and in the
`--log` file. For each alarm it runs the program of `--on-alert` with two arguments, the class and the line. That
program gets the variables `BTC_POLICY_ALERT_CLASS`, `BTC_POLICY_ALERT_SUMMARY` and `BTC_POLICY_ALERT_JSON` and no
others, so it has no `PATH`. It has 10 seconds (`--hook-secs`), and then it is killed.

| Class | What to do |
|---|---|
| `UNREQUESTED_PENDING_COMMITMENT` | Did you send this request with another record? If not, someone has your user key and the first PIN. **Freeze the vault before the hold ends** (`freeze`). Do not guess which coins it spends (`OPS-19`, `OPS-74`) |
| `RECOVERY_PATH_SPEND` | Look at the vault's coins with `balance`. If one has left by the recovery branch and you did not do it, two recovery keys are stolen: `refresh` every coin that is left at once, then rotate (`OPS-3`, `OPS-30`) |
| `UNRECOGNIZED_SPEND` | Look with `balance`. A coin that left without your guardians means that guardian keys are stolen: treat it as a compromise (`OPS-30`) |
| `LOCKED_DOWN` | A second PIN was used. Only the Escape and Recovery are left. If it was not you, act as after a coercion (`OPS-11` to `OPS-16`) |
| `QUORUM_LOSSES_REDUCED`, `GUARDIAN_UNREACHABLE_OR_STALE` | Look at the host. `alerts not read` means that the guardian can sign, but this watch hears of no spend from it. A guardian that has died does not come back (`OPS-5`) |
| `AUTOMATIC_ESCAPE_UNAVAILABLE` | Look at that guardian's Bitcoin Core. Seconds after a new block are waited for already |
| `HISTORY_NEARLY_FULL` | The guardian reports 80 percent or more, 95 percent or more, or no usable history figure. Check `status` for the successor warning. The alarm stays at its last level while the guardian is unreachable and clears when it reports less than 80 percent used |
| `EVENT_GAP` | The guardian has dropped alerts that nobody read. Look at the coins with `balance` |
| `PEER_DELIVERY_FAILING` | Look at the link between the two guardians. A cut federation cannot sign (`OPS-75`) |
| `CHANNEL_FRESHNESS_REJECT_BURST` | Look at the clocks of the guardians |

`key` is the index of the guardian, two indexes for a link, or `federation`. For a spend, `level` says how many
guardians report it. One alone can invent a spend, and can hide one. Your own Bitcoin Core decides.

**With `--journal` a restart skips nothing.** Beside the record the watch keeps `vault.journal.HASH.watch`, with the
place in each guardian's list of alerts and hashes of what it has told. An alert goes in there only after its line
was taken by standard output or the log. The hook's answer does not count for that: if it fails, a line
`hook-failed` says so. One watch at a time can use a record. If the file is damaged, the watch refuses to start and
says what to do.

**What it cannot do:**

- It is silent when its machine is, and whoever controls the coordinator can silence it. This holds also for the
  alarm that the recovery keys are in use, which comes when nothing else is wrong. Run it under a service manager
  that tells you when it ends, test the hook, and look at the watch itself from time to time.
- The exit status 1 means that nobody can hear it any more, or that it refused to start. Treat it as an alarm.
- Choose the interval so that two polls, their hooks and your own answer fit well inside `hold_secs`.
- A guardian that dies takes the alerts with it that nobody had read.
- It does not look at the age of the coins. `balance` warns when a coin is past 2/3 and past 5/6 of the vault's
  timelock.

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
btc-policy-operator-rs backup verify sealed
address=$(btc-policy-operator-rs receive --sealed sealed)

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
3. Write the address down with the backup, but not inside the sealed folder: `backup verify` refuses
   an extra file there. Compare each later output of `receive` with it.

| Property | Oracle | Its library | What it finds | What it cannot find |
| --- | --- | --- | --- | --- |
| The address is that of `descriptor.txt` on this network | Bitcoin Core, `deriveaddresses` | Bitcoin Core's own C++ descriptor and address code. This program has its own Rust code | A wrong script, hash, address encoding or network in this program | Wrong keys in the descriptor, the folder of another vault, a fault that both programs share |
| The descriptor is well formed and has the lock that you chose | Bitcoin Core, `getdescriptorinfo`, and you | The same | A damaged descriptor, and a wrong lock if you read it | A key that nobody holds |

This finds a faulty tool, not an attacker who replaces the sealed folder. `backup verify` and
`btc-policy-verify-rs` share this program's code, so they are no independent check of the address. The
tests make the same comparison with Bitcoin Core on regtest, and hold fixed addresses from Bitcoin Core
31.1 and 32.1 for all three networks.

Send a small deposit first and look for it with `balance`. After each deposit make a new request, for
the reason in [Fleet health](#2-fleet-health).

This program keeps no record of a retired vault. When you retire one, stop using its address and
tell everybody who has it: `receive` still prints it.

### Register the vault on each device

This is for a vault that was sealed with the [option for hardware signers](vault-setup.md#the-option-for-hardware-signers).
Only the ceremony can take that option. The user's device and the device of each recovery key register the vault and prove
that they mean this one. **Do not fund the vault until all four have.**

1. Work on a machine that is not the coordinator's, with a copy of the sealed folder. Show first that the copy is the
   federation's. Every guardian reads `expected_manifest_hash` on its own host, in the file that it started from. All of them
   must name the hash of `sealed/manifest-hash.txt`. One that does not is enough to stop: a hostile coordinator can seal one
   guardian's real keys beside keys of its own.
2. Run `btc-policy-operator-rs backup verify sealed`. It must say `wallet policy file: yes`. Then print the address with
   `btc-policy-operator-rs receive --sealed sealed`.
3. In the vendor's own tool, give the device a name for the vault, and the `descriptor_template` and the `keys` of
   `sealed/wallet-policy.json`. A device that keeps no registration returns a code, which its tool needs for each signature.
   Keep that code with the file.
4. Let the device show the address at index 0 of the first branch (`0/0`). It must be the address of step 2, character for
   character. **If it is not, do not fund the vault.**

The address is a hash of the whole script, so this one comparison covers every key, their order, the threshold and the
lock. The device cannot make it for you. Each of the tested ones registered another guardian's key, two exchanged keys and
another lock without a word, and then showed another address.

### The coins

```bash
btc-policy-operator-rs balance --sealed sealed --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie
```

`balance` scans as `recover plan` does, with the same needs and the same report: the tip and its median
time past, then one line for each coin with its height, and the chain time until two recovery keys
can spend it. It asks no guardian and writes nothing. The exit status is 0 also for an empty vault.

If a coin is past 2/3 of the vault's timelock, and again past 5/6, a warning on standard error says so. Refresh the
vault then. The warning helps only if you look, and it stops nobody who holds two recovery keys (`OPR-64`).

How it reads the chain:

- It runs one full scan inside the command, which can take hours on a public chain. Progress goes to stderr. If another program's scan is running, it waits for that scan first.
- Blocks that arrive during the scan are read afterwards and checked against their hash, parent and merkle root. The command starts a new scan if the inventory’s anchor leaves the active chain.
- Each tip allows up to three evidence brackets. If the tip advances, the command walks the inventory forward and can open a bracket at the new tip.
- A backend reply ends at its one Content-Length, or at EOF if it has none, and must fit within 16 MiB, including headers. Transfer encoding is refused. Quick calls, including progress reads, have a 60-second deadline. The scan keeps waiting for its reply while Bitcoin Core reports it running. If the backend reports no scan for a full stall window and the connection still holds the reply open, the command drops that connection and retries.
- An unanswered call during the walk or bracket is repeated. A malformed scan reply or another terminal refusal ends the command with exit code 1.
- Ctrl-C ends the command with exit code 1. Bitcoin Core may then still be finishing the scan. Its result is lost, and a later run waits for it to end.

The last line is a **confirmed-chain total, not what you can spend now**. A deposit counts once it is
confirmed. A confirmed coin whose spend is in the mempool keeps counting until that spend confirms.

`--backup descriptor-backup.json` takes the place of `--sealed`, also for a vault of an older revision.
`--sealed` checks the manifest and the four files beside it that say which vault this is, as `receive`
does. Only `backup verify` checks every file of the folder.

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
- A hardware signer finds its key by a field in the file. `plan` writes the fields of the three recovery keys if the vault has
  a wallet policy file. With `--backup`, add `--wallet-policy wallet-policy.json`. With `--sealed`, the command reads the file
  itself. A file that does not belong to the vault is refused. `--backup` alone then still writes the same payment without
  those fields, for a signer that needs none.

### Step 2: two holders sign

Send `recovery.psbt` to the first holder, and what comes back to the second. Tell each of them two things
**by another way** than the file, such as by voice: the address, and **the highest fee** that you accept. Choose that fee
yourself. Do not read it from the coordinator's display.

Each holder uses their own machine, their own copy of `descriptor-backup.json` and their own Bitcoin Core. No guardian
takes part in a Recovery, so nobody else finds a wrong file. The holder reads it before the key signs:

If the file came back from the first holder's device in binary form, turn it into text first:
`base64 -w0 < returned.psbt > recovery.psbt`.

```bash
bitcoin-cli -stdin decodepsbt < recovery.psbt > recovery.json
jq -c '.tx.vout[] | [.value, .scriptPubKey.address]' recovery.json
jq -r '.tx.vin[] | "\(.txid) \(.vout)"' recovery.json | while read -r txid vout; do
  echo "$txid:$vout $(bitcoin-cli gettxout "$txid" "$vout" | jq -c '[.value, .scriptPubKey.address]')"
done
```

1. The first list has the outputs. There is **one**, and it pays the address that you told them.
2. The second list has one line for each input, from the holder's own chain. Each names the vault's address, which
   `deriveaddresses` gives for the backup's descriptor. A line with nothing after the coin is a coin that does not exist.
3. The fee is the sum of the second list less the output. It is not above the highest fee that you named.

A holder who sees anything else does not sign, and neither does one who was told no address or no highest fee. The file may
already have the other holder's signature, and fields that name the three recovery keys. Both are in order.

**A device's screen does not replace this check.** A device hides an output to the second branch of the vault's policy,
because it takes it for change. The coins would then be outside the vault, where only the recovery keys can move them, after
the lock has run again. As a second sign, the amount and the fee on the screen add up to the sum of the second list. If they
do not, something is hidden.

The holder signs with a tool that knows the vault's script and signs `SIGHASH_ALL`. The tests of
this repository use Bitcoin Core's `descriptorprocesspsbt`, which needs no wallet: its descriptor
is that of the backup without the `#` and what follows, with the holder's own public key replaced
by their private key in WIF, its signature type is `ALL`, and `finalize` is `false`. A file that a
signer finalized is refused in step 3, and so is one with a global extended public key. Whoever sees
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

## 5. Paying from the vault

A Spend pays one of the vault's sealed hot addresses, and the change goes back to the vault. It takes two
commands, with your signer between them. No command opens both the user key and the coordinator's key.

Each payment comes with an **Escape**: a second transaction that moves the same coins to the sealed
escape wallet. Your signer signs both, and the guardians keep the Escape for the case that the vault is
attacked. The PIN that you type decides which of the two can go out.

You need the whole sealed folder, your own synchronized Bitcoin Core on this machine, the coordinator's
key file, and a signer that holds the user key.

**A vault has room for a limited number of payments.** Each guardian keeps its own history of
Spends and Refreshes whose user signatures were valid, even when a later check refused the request.
`status` shows how much each guardian has used. `watch` raises `HISTORY_NEARLY_FULL` at 80 percent,
updates it at 95 percent and tells you when a guardian gives no usable figure. Check `status` when
you get this alarm. If it says the vault needs a successor soon, set up the next vault and run
`rotate plan --trigger full-history --successor <DIR>` (section 10). Start before 95 percent.
Rotation needs room for its own requests, and a guardian can refuse one even at a lower level.

### Step 1: plan

```bash
btc-policy-operator-rs spend plan --sealed sealed --core 127.0.0.1:18443 --core-auth ~/.bitcoin/regtest/.cookie \
  --destination bcrt1qrdl6ja69zg7m8mvk4yfy6h60j262jar7z9ahj9 --amount 2000000 --out payment
```

```text
vault 2f54637d5485d9beeac41a237f3edc72f0e6b00713065ebd121f0fc39c239184 authorization (caller hint; the sealed state is authority)
primary hot-destination transaction: 281 sat fee, 2000000 sat leaving the vault, 1 input(s)
  output 0: 2000000 sat to bcrt1qrdl6ja69zg7m8mvk4yfy6h60j262jar7z9ahj9
  output 1: 7999719 sat to bcrt1q7kxugcyq25e035tw3k90sem8zsl2rjewjd3q33ayxtujvnlswems75vma7 (vault change)
escape-destination transaction: 250 sat fee, 9999750 sat leaving the vault, 1 input(s)
  output 0: 9999750 sat to bcrt1q4w4d4nx276vdhh084t447rn2c6hqsp6ncdt478dy8643kvzksars5sh6lv
what this display does not show:
- A bounded search can miss a covering set that exists. ...
...
wrote hot.psbt, escape.psbt and request.json. Your signer signs the two PSBTs, then run spend submit.
Compare what the signer shows with the display above.
```

The scan for the coins can take hours on a public chain, as for `recover plan`. `plan` takes no key and no
PIN, asks no guardian, and writes only the new folder. If your Bitcoin Core has too little data for a fee
estimate, `plan` says so and uses the floors of its mempool. It refuses if the estimate fails in any other
way. One that runs with `-blocksonly` always does. It can spend the unconfirmed change of one earlier
payment of this vault. The lines after "what this display does not show" are those of the
[list below](#what-the-display-cannot-show) that apply to this payment.

Sign `hot.psbt` and `escape.psbt` with your signer. For a device, read
[Signing with a hardware signer](#signing-with-a-hardware-signer) first. **Compare every amount and address that it shows with
this output**, and sign neither if one differs.

### Signing with a hardware signer

If the vault has a wallet policy file, `spend plan` and `refresh plan` name the user key in the PSBTs, so that the
[registered device](#register-the-vault-on-each-device) finds it. The device reviews one transaction at a time. It does not
know that a payment needs its Escape, and it hides an output that it takes for its own change. So there is a check before it
and one on it.

**Before the device, the whole request.** On a machine that is not the coordinator's, with that machine's own copy of the
sealed folder, check `request.json` and take the PSBTs out of the file that was checked:

```bash
cp payment/request.json checked.json &&
  btc-policy-verify-rs validate sealed checked.json &&
  jq -r .spend.spend checked.json > hot.psbt &&
  jq -r .spend.escape checked.json > escape.psbt
```

For a refresh, the one PSBT is `.refresh.refresh`. Give the device nothing before the whole request has passed. On the
coordinator's own machine the command finds a mistake, but nothing that a hostile machine wants to hide.

**On the device, one review for each PSBT:**

| Review | Compare |
| --- | --- |
| `hot.psbt` | The destination and the amount with the payment that you want |
| `escape.psbt` | The one destination with the escape address in your own written record. Take that record once from the escape wallet, never from the coordinator: it is the address at index 0 of the sealed escape descriptor |
| `refresh.psbt` | The one destination with the vault's address |
| each of them | Every other output, also one that the device calls its own, with the vault's address that `receive` prints |

**If the review of the Escape does not come, do not let the signed `hot.psbt` leave your hands.** Nothing on the screen says
that one is missing. Whoever holds that file can complete it with any Escape that you sign over the same coins, before
or after. If it may have left, sign no other Escape over those coins, unless you still accept the payment. The danger ends
when one of its coins has moved, for example by a confirmed refresh.

The tool that drives the device must return the PSBT with the device's signature and nothing else. It must not finalize it
and must not add a global extended public key: every command refuses such a file.

**Tested on a simulator only.** Each device below was driven by its vendor's host library, on regtest, in a 2-of-3 vault that
these programs sealed and guarded. No real device was used.

| Device | Version | Signed | What to know |
| --- | --- | --- | --- |
| BitBox02 | firmware 9.30.0 | as the user: a payment, an Escape and a refresh that confirmed. As a recovery key: a Recovery that confirmed | It keeps the registration. It shows the change as `This BitBox (same account)` with the address |
| Ledger Nano S Plus | Bitcoin app 2.5.1 | the same | It keeps no registration: its tool stores a code. It shows the change as one more payment |
| Ledger Nano X | Bitcoin app 2.5.1 | as a recovery key: a Recovery that confirmed | The same |

All three showed the vault's address. The BitBox02 and the Nano S Plus also signed a payment with a third output, to the second
branch of the vault's policy, and showed nothing of it. `validate`, `spend submit` and a guardian refused that file. Do not
use a device that does not show the destination and the amount of every output outside its own policy.

**Real devices before real money.** Before the first deposit to a mainnet vault with this option, you and at least two holders
of recovery keys do this on `signet`, with the models and the firmware versions that you will use, and with a vault of the same
threshold and the same number of guardians:

1. Register the vault on each device, with the comparison of the address.
2. Sign a payment and read both reviews. Every guardian accepts it, and it confirms.
3. Sign a refresh. It confirms.
4. Sign a Recovery that `recover finalize` accepts.

Write down each model and its firmware version. After a change of firmware, do it again.

### Step 2: submit

```bash
btc-policy-operator-rs spend submit --sealed sealed --key coordinator.key \
  --hot payment/hot.psbt --escape payment/escape.psbt \
  --core 127.0.0.1:18443 --core-auth ~/.bitcoin/regtest/.cookie \
  --journal ~/vault-journal --valid-secs 7200 --watch-grace-secs 600
```

The command shows the same lines for the two signed files. Then it asks. The display goes to standard
output, and all of this but the last line to standard error:

```text
Type SPEND to authorize:SPEND
PIN: 
delivery may already have happened; terminating ingress/watch is NOT proof the transaction did not/will not broadcast; the change may already be spent; NEVER reissue without an independent chain check.
node 0: accepted
node 0 accepted the request
commitment id e95fd929ef33950b2ea85d0b4e9254962e529b22b8c84c20dd484c6297688956
delivery may already have happened; terminating ingress/watch is NOT proof the transaction did not/will not broadcast; the change may already be spent; NEVER reissue without an independent chain check.
watching this machine's Bitcoin Core for the transaction, once a minute
watch: Bitcoin Core does not show the transaction. Looking again
observed: Bitcoin Core has the transaction, and its output 1 pays 7999719 sat back to the vault. It was broadcast, which is no confirmation
```

- **`observed` is the only success**, with exit status 0. An acceptance by a guardian is none: the
  guardians hold the payment for the sealed waiting time first.
- `--valid-secs` is how long the request lives. It must be longer than that waiting time.
  `--watch-grace-secs` is how long the watch goes on after it. It must be at least the longest
  `combine_slack_secs` of your guardians and 60 seconds more.
- The guardians are asked in turn until one accepts. One acceptance is enough, because they pass the
  request on. `--node` starts at another one, by its index in the manifest. The offer lasts `--valid-secs`
  at most, and 60 seconds at one endpoint, so a slow endpoint can use up the time of those after it.
- Keep the command running until the watch ends. You can end it with Ctrl-C, but that takes nothing back.
- If the terminal shows nothing that you type after the program was killed at the PIN, type `reset`.

**If the command ends with exit status 1, read its last lines before you do anything else:**

| It says | Meaning | What to do |
| --- | --- | --- |
| `delivery may already have happened`, or `inconclusive` | A guardian may have the request, also when you saw only errors | **Never authorize the payment again before you have checked the chain in another way.** The guardians can still send it |
| `DEFINITE NO DELIVERY` | No byte of the request left this machine, whatever the lines before it say | You can run the command again |
| any refusal before the PIN | Nothing was sent | Correct what it names |

### The journal

`--journal` is your own record of what you authorized. Each command adds one line before it sends anything,
and sends nothing if it cannot. The line has the commitment id, the transaction ids, what was displayed,
the time and the coins that the payment spends. It has no PIN and no key. Keep it private, because it
names your coins: a file that others can read, or that another user owns, is refused before the PIN. So is
one file for both `--journal` and `--save`, or for both `--journal` and `--request`.

A request that a guardian shows and that is not in the journal was made by somebody else, with your user
key and a PIN. The journal helps against nobody who controls this machine: nothing protects it from them.

### What the display cannot show

1. Each coin is read individually at the same tip; the reads do not prove the coins were live
   together.
2. One pending parent only; a second pending parent and change of unconfirmed change are refused.
3. While a parent is pending, its change is required in the payment and the paired Escape, even when
   the confirmed coins alone would suffice. If the parent confirms, the signed pair stays valid. If
   it is replaced, evicted or conflicted, neither can confirm unless that exact change output
   becomes available again.
4. A bounded search can miss a covering set that exists. "This search found no covering set", "no
   covering set exists", an exhausted budget and "the payment cannot be funded" are different
   outcomes.
5. Mature confirmed coins left out and verified immature coinbases still count in the floor. The
   change counts once for the roots its parent spent. Coins left out can later be spent by a Spend,
   moved by an eligible refresh, or spent through Recovery after their timelock.
6. While the parent is unconfirmed, a node can assemble the payment only if it accepted the parent
   itself.
7. A deposit that confirms after signing can raise a node's floor and leave the Escape unreleasable.
8. If the change stays unavailable through the sweep window, the Escape misses it. Armed nodes still
   enter Lockdown, the payment can keep its slot and Hot booking, released shares stay usable if the
   exact input returns, and the wallet cannot broadcast the parent.
9. The watch reads only the payment's change. A null is inconclusive (parent gone, payment never
   appeared, another input spent, or the change already spent) and never permits reissue.
10. The payment carries one Escape at one signed fee, standalone or CPFP, and nothing raises that
    fee later. A CPFP Escape needs the escape wallet to build and submit its child before it can
    confirm.
11. A node can release an ordinary Hot share and still be unable to assemble. A full quorum can
    complete the exact signed transaction, and an exposed Hot booking is not refunded at collection.
12. A node's retained accounting can already set a higher floor than the wallet's at signing, with
    no later deposit, so a passing preview does not guarantee an emergency exit.
13. Unconfirmed deposits are outside the wallet's inventory and are never spent or counted until
    they confirm.
14. Refusals name no coin. Reconcile independently; an input record from an earlier Spend can help,
    and a refused attempt writes none.
15. A Spend is refused with the budget reason whenever more than 1 024 confirmed coins are at the
    vault address, whatever the amount. Anyone who knows the vault address can cause this, for
    example with 1 025 deposits of 546 sat (559 650 sat).
16. The pending parent is proved vault-authorized by user and quorum signatures, not proved to be
    one this coordinator requested.
17. After the parent confirms, a node may still count the parent's own Escape and withhold its share
    for a new Escape that leaves the former change out. A node stops counting that Escape only after
    the parent has at least ten confirmations at the node's own tip, and never if the node released
    a share of it; the wallet cannot see either condition, so no wait makes a new Escape certain to
    be released.
18. Nothing this program sends can replace a resident Hot payment or raise its fee.
19. While a payment over pending change is resident, the next Spend is refused; this lasts until the
    first parent confirms, or the first parent or that payment leaves the mempool, with no protocol
    time bound. During the Hold the payment is not resident and this does not apply.

## 6. Freezing a payment

If you were forced to authorize a payment, or you think that the PIN is known, the guardians can still stop
it while they hold it. Give `spend submit` the argument `--save <NEW_PATH>` each time. It keeps the signed
pair with its expiry in a file that has no PIN. While that first command still watches, or after you ended
it, run this:

```bash
btc-policy-operator-rs freeze --sealed sealed --key coordinator.key --request payment.saved \
  --core 127.0.0.1:18443 --core-auth ~/.bitcoin/regtest/.cookie \
  --journal ~/vault-journal --watch-grace-secs 600
```

It shows the pair as `spend submit` does, asks for `SPEND` and the PIN, and sends the same payment once more
with the same expiry. **Type the PIN that you chose for duress.** The program cannot tell the two PINs apart:
it says and does the same for both, so nobody who looks on learns which one you typed.

The watch looks for the payment, not for its Escape. A freeze that works therefore ends like this, with exit
status 1:

```text
Type SPEND to authorize:SPEND
PIN: 
delivery may already have happened; terminating ingress/watch is NOT proof the transaction did not/will not broadcast; the change may already be spent; NEVER reissue without an independent chain check.
node 0: accepted
node 0 accepted the request
commitment id 276e8848aa5e6b264291372f71770250306e58cb0c09315a5775f1a83668e9e1
...
watch: Bitcoin Core does not show the transaction. Looking again
inconclusive: the watch ended, and Bitcoin Core never showed the transaction
delivery may already have happened; terminating ingress/watch is NOT proof the transaction did not/will not broadcast; the change may already be spent; NEVER reissue without an independent chain check.
```

- **Do not look for a Lockdown while you may still be watched.** Once you are safe, `/healthz` of each
  guardian shows it. If some of them are not locked down, start the next freeze at one of those, with
  `--node` and its index in the manifest.
- The freeze cannot be undone. The guardians that take it lock down, and the coins go to the escape wallet.
- It takes back no signature that a guardian has given already, and it needs enough guardians before the
  payment is due. So do it at once. `observed` means that the payment went out.
- Do it before the saved expiry, or the program refuses the file. The payment can have gone out by then, so
  **check the chain in another way before you make any new request.** If there is still something to freeze,
  make a fresh pair with `spend plan`, sign it with the current user key, and give `spend submit` the PIN
  that you chose for duress. The fresh pair may spend the same coins as the payment that you want to stop.

## 7. Refreshing the vault

The time lock of the recovery keys runs for each coin from its own block. A refresh pays old coins back to the
vault, so that their locks start again. Do it well before a lock ends: `balance` shows the time that is left. A
refresh has no PIN and no Escape.

### Step 1: plan

```bash
btc-policy-operator-rs refresh plan --sealed sealed --core 127.0.0.1:18443 \
  --core-auth ~/.bitcoin/regtest/.cookie --out refresh
```

```text
tip: height 113, median time past 1798647598
batch-1/refresh.psbt
vault afa87118bf3c204929097f3214fbcbe273b19d3049315b2612cf6364064ccb7c authorization (caller hint; the sealed state is authority)
vault-refresh transaction: 4764 sat fee, 0 sat leaving the vault, 24 input(s)
  output 0: 23995236 sat to bcrt1q63e5y6vagckypvve744852vr7u2973pg3talnzcz47jp96d2ksksfm03je (vault change)
batch-2/refresh.psbt
vault afa87118bf3c204929097f3214fbcbe273b19d3049315b2612cf6364064ccb7c authorization (caller hint; the sealed state is authority)
vault-refresh transaction: 250 sat fee, 0 sat leaving the vault, 1 input(s)
  output 0: 999750 sat to bcrt1q63e5y6vagckypvve744852vr7u2973pg3talnzcz47jp96d2ksksfm03je (vault change)
0 coin(s) held back
wrote refresh.psbt and request.json for each batch that is not set aside. Your signer signs each PSBT, then run refresh submit with them in this order.
Compare what the signer shows with the display above.
```

- A coin is old enough after `refresh_min_interval_secs` and a margin of the same length, but of one day at
  most. Younger coins are held back and only counted. If all are, the command says so, makes no folder and
  exits with 0.
- The oldest coins go first, 24 in a batch.
- A batch is **set aside** if its fee is above a tenth of its coins, or if they are dust. It gets no file. The
  output says how many coins it has, their sum and when the first of their locks ends. A warning comes when
  one of them is past 5/6 of its lock. Those coins stay as they are. Plan again when fees are lower, or spend them.
- If a coin of the vault is being spent in the mempool, nothing is planned until that is settled.
- A warning comes when the sealed `refresh_max_feerate` is below the floor of your Bitcoin Core's mempool. The batches are
  written, but this backend may take none of them until the floor falls.

Each output must go to the address of your vault. Your signer signs each `refresh.psbt`. For a device, check the request of
each batch first, as in [Signing with a hardware signer](#signing-with-a-hardware-signer).

### Step 2: submit

```bash
btc-policy-operator-rs refresh submit --sealed sealed --key coordinator.key \
  --psbt refresh/batch-1/refresh.psbt --psbt refresh/batch-2/refresh.psbt \
  --core 127.0.0.1:18443 --core-auth ~/.bitcoin/regtest/.cookie \
  --journal ~/vault-journal --valid-secs 3600 --watch-grace-secs 600
```

Give the batches in the order of their numbers. The command shows, sends and watches one after the other, as
`spend submit` does, but asks nothing. The next batch goes out only when your Bitcoin Core has shown the one
before. The exit status is 0 only if that is so for all of them:

```text
batch 1 of 2: observed: Bitcoin Core has the transaction, and its output 0 pays 23995236 sat back to the vault. It was broadcast, which is no confirmation
batch 2 of 2: observed: Bitcoin Core has the transaction, and its output 0 pays 999750 sat back to the vault. It was broadcast, which is no confirmation
```

A batch can also be `locally refused`, which means that nothing of it was sent, or `refused`, `inconclusive` or
`DEFINITE NO DELIVERY`. Each of these ends the run, and the batches after it are `unsent`. What section 5
says about them holds here too.

## 8. Rehearsing with test keys (`test-sign`)

On signet and regtest the program can sign with a key in a file, so that you can practise every flow without a
hardware signer. **It refuses a mainnet vault, and nothing changes that.**

```bash
btc-policy-operator-rs key new --out user.key    # before setup; give the public key at the setup prompt
btc-policy-operator-rs test-sign --sealed sealed --key user.key \
  --psbt payment/hot.psbt --psbt payment/escape.psbt
```

```text
vault 2f54637d5485d9beeac41a237f3edc72f0e6b00713065ebd121f0fc39c239184 authorization (caller hint; the sealed state is authority)
primary hot-destination transaction: 281 sat fee, 2000000 sat leaving the vault, 1 input(s)
  output 0: 2000000 sat to bcrt1qrdl6ja69zg7m8mvk4yfy6h60j262jar7z9ahj9
  output 1: 7999719 sat to bcrt1q7kxugcyq25e035tw3k90sem8zsl2rjewjd3q33ayxtujvnlswems75vma7 (vault change)
escape-destination transaction: 250 sat fee, 9999750 sat leaving the vault, 1 input(s)
  output 0: 9999750 sat to bcrt1q4w4d4nx276vdhh084t447rn2c6hqsp6ncdt478dy8643kvzksars5sh6lv
signed 2 file(s)
```

It checks the files against the sealed folder and shows them before it opens the key, and it rewrites them only
once all of them are signed. A payment takes its two files in one command, and a refresh one command for each
batch. The file of `recover plan` works too: run the command once with each of two recovery keys, one after the
other, and then `recover finalize`. It asks no Bitcoin Core, so do the checks of
[section 4](#step-2-two-holders-sign) yourself.

## 9. The escape wallet's machine (`escape-wallet`)

**For test networks only.** The machine below signs by itself, so it needs enough escape keys online to spend. The keys of
a vault with real money have to be where not even you can collect them alone, so on mainnet the ceremony and the guardians
refuse an `[escape_operator]` table. There an Escape has only its own fee, fixed when `spend plan`
writes the payment: the rate of that moment (the estimate, or what Bitcoin Core's mempool asks if that is more), or the sealed
`escape_feerate_floor` if it is higher. So choose that floor at the ceremony for a worse market than
today's. When fees are too high for the vault's size, `spend plan` refuses the payment instead of writing an Escape that
nobody would pay for.

A payment carries one Escape at one fee. If fees rise before it is needed, Bitcoin Core refuses the Escape because it
pays too little, and a guardian cannot send it. A guardian with an `[escape_operator]` table then gives the Escape to
the escape wallet, which adds a second transaction, the child, that pays for both. That is what `escape-wallet serve`
does. It runs on the escape wallet's own machine, with that wallet's own Bitcoin Core 31.0 or later, and **never on the
coordinator's machine**. Without it the guardians keep trying only until `combine_slack_secs` after the release
time. An Escape that no mempool took by then is not sent again, and its coins leave only through Recovery.

Make its two secrets before the ceremony:

```bash
btc-policy-operator-rs escape-wallet init --out escape-wallet
```

```text
tls_pubkey_hex 86c329d533c54843354039bb4806ed65d9ba29b4378b2601758e34ea61c634f9
credential.hex goes to each guardian over a private channel. tls-seed.hex stays on this machine
```

- Setup takes the public endpoint, recipient number and TLS public key for a routable endpoint.
- Start each guardian with `--escape-credential`. Enter the credential as its second standard-input line after
  the Bitcoin Core login. Give it directly on the guardian host.
- `init` never writes over a file. If it failed, remove its folder and run it again.

Then keep this running, with a copy of the sealed folder:

```bash
btc-policy-operator-rs escape-wallet serve --sealed sealed \
  --credential escape-wallet/credential.hex --tls-seed escape-wallet/tls-seed.hex \
  --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie --wallet escape \
  --package-feerate 20 --max-child-fee 200000
```

- **The wallet** is the one with the keys of the sealed escape descriptor. It must be unlocked, because it signs the child
  when an Escape comes, and nobody is asked then. Its keys stay in Bitcoin Core.
- **`--package-feerate`** is what the Escape and its child pay together at least. When Bitcoin Core asks for more at the
  time of an export, the child pays more, up to `--max-child-fee`.
- **`--max-child-fee`** is a limit in satoshis, and an Escape that needs more is not sent. Choose it for a day with high
  fees: an Escape of 400 vB with a child of 150 vB needs 110 000 sat at 200 sat/vB.
- The child spends the Escape's outputs and pays the rest back to the same escape address.
- `--listen` is for a machine that has another address than the sealed endpoint names, for example behind a router.
  Without TLS the program listens on this machine alone.
- If every key of the escape wallet waits for a time lock, the program refuses to start: no child can wait.

It writes one line for each event:

```text
{"at":1800000000,"endpoint":"192.0.2.7:9100","event":"serving","recipient":7,"tls":true}
{"at":1800086400,"child":"7d1f…","event":"package","parent":"c04a…","receipt":true}
```

| Event | What it means |
|---|---|
| `session` | A guardian asked and exported nothing. It asks before each attempt, and another guardian may have been faster |
| `package` | Bitcoin Core took the Escape `parent` and its `child`. Neither has confirmed yet, so look for both on the chain. `receipt` is false if the guardian had gone. It exports again, and gets the same child |
| `unavailable` | An export came and could not be packaged, for the `reason` given. The guardians try again until the sweep window ends, so repair it at once: unlock the wallet, or start the command again with a higher `--max-child-fee` |
| `refused` | A caller that is no guardian of this vault, or one with another credential |

An `unavailable` whose reason is that Bitcoin Core did not take the Escape can have a cause that passes: the Escape spends
the change of a payment that this Bitcoin Core does not know, or a payment that conflicts with it is waiting there.

## 10. Moving to another vault (`retire plan`, `rotate`)

A vault cannot be changed. Another PIN, another guardian or another key means a new vault, and the coins have to move.
**No way moves the whole vault and leaves it in use.** `retire plan` shows the three ways out and their limits. It reads
the sealed folder and nothing else:

```bash
btc-policy-operator-rs retire plan --sealed sealed --balance 250000000 --successor next/sealed --record plan.json
```

`--successor` checks the next vault: the same network, no shorter recovery timelock, no fewer guardians, no lower
threshold, and no key that the old vault uses, whatever it used it for. The keys of the Hot and escape wallets count, at
every index. Only the same Hot wallet or the same escape wallet may come back in its place, and the output says so.

A vault whose Hot allowlist is empty has no Hot spend and so no sweep. Its coins leave through Recovery alone.

`rotate` then goes with you through the move. Its trigger decides what comes first:

| `--trigger` | When | What comes first |
|---|---|---|
| `duress` | Somebody forced you | The sweep |
| `compromise` | Somebody else may have a key, a PIN or a guardian, or a guardian release is known to be compromised | The sweep |
| `patch`, `dead-node`, `key-change` | Planned work | The next vault |
| `forgotten-pin`, `lost-recovery-key` | A secret is gone and nobody else has it | The next vault |
| `full-history` | Status says the vault needs a successor soon | The next vault |

### Step 1: plan

```bash
btc-policy-operator-rs rotate plan --sealed sealed --trigger compromise --record rotation.jsonl \
  --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie --sweep sweep
```

It lists the coins, says whether a sweep can be composed now and which coins it leaves, and starts the audit record.
With `--sweep` it writes `hot.psbt` and `escape.psbt`, and [your signer signs both](#signing-with-a-hardware-signer).
After any trigger of the lower rows, give `--successor` too. `--record` is a new file, or the one of an earlier rotation.
The plan is in the record before the pair is written. If the folder of `--sweep` then cannot be written, use
nothing that is in it: the same command with a new folder makes the pair.

You can leave `--sweep` out and move the coins with [`spend`](#5-paying-from-the-vault) within the budget. **Hot spends
never empty a vault, because each leaves change.** Such a rotation ends only when the last change has left through
[Recovery](#4-recovery-without-guardians), after its wait. Then go to step 3.

### Step 2: sweep

```bash
btc-policy-operator-rs rotate sweep --sealed sealed --record rotation.jsonl --key coordinator.key \
  --hot sweep/hot.psbt --escape sweep/escape.psbt --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie \
  --journal journal --valid-secs 90000 --watch-grace-secs 3660
```

**This ends the vault.** The command first reads the confirmed chain and names the coins that the sweep leaves, also
those that came after step 1. Type SPEND and then the **second PIN**. The guardians lock down when their duress delay is over,
and send the coins to the escape wallet. With the first PIN they send the small payment of the pair, and nothing is swept.

- It needs as many guardians as the threshold that are not locked down. With fewer, only
  [Recovery](#4-recovery-without-guardians) is left.
- `--valid-secs` and `--watch-grace-secs` follow the same rules as in [`spend submit`](#step-2-submit). The command looks
  for the Escape, and ends with status 0 when Bitcoin Core has it.
- The [escape wallet's machine](#9-the-escape-wallets-machine-escape-wallet) can have to pay for the Escape. This command
  may then end inconclusive although the sweep worked. Step 3 finds out.

### Step 3: complete

Keep the [watch](#the-alarm-watch) running until the sweep has confirmed. Then end it and run:

```bash
btc-policy-operator-rs rotate complete --sealed sealed --record rotation.jsonl \
  --core 127.0.0.1:8332 --core-auth ~/.bitcoin/.cookie --journal journal
```

It looks at the confirmed chain alone, and adds what it saw to the record. While one coin of the sweep is still there, it
deletes nothing and ends with status 1. Then, after `duress` or `compromise`, it deletes the watch file beside
`--journal`. It refuses while a watch still uses that file. Other rotations delete nothing.

It looks for the Escape too, in every run. If the escape wallet has spent the output of the Escape already, it reads the
confirmed blocks back to 24 hours before the sweep, and says so.

| Status | What it means |
|---|---|
| `0` | The step is done. Also where only the next vault is missing, and where a block was not given, an earlier run saw the Escape confirmed, and no block that was given has the payment of a pair with the same coins |
| `1` with `refused:` | The rotation is not complete. The text says why, and what to do |
| `1` with a report on standard error | Every coin of the sweep is gone, but the chain does not show the Escape, or a block was not given. **The vault can still be open.** What was deleted stays deleted, and the record has its line |
| `2` | The arguments are wrong |

- **If it says that the chain has the payment of the pair**, nothing was swept and nothing was deleted. Your PIN was the
  first one, or a freeze came after guardians had released that payment. **The vault can still be open.** Keep the watch
  running, and ask every guardian for the Lockdown with [`status`](#one-look-status-pending) once you are safe. Begin again
  with step 1. If the vault is locked down, only [Recovery](#4-recovery-without-guardians) moves what is left.
- **If it says that a block was not given**, your Bitcoin Core is pruned, or the chain moved during the search. What
  became of the sweep is then unknown. Run this step again with a Bitcoin Core that still has the blocks since the sweep.
- **If it says that the chain does not show the Escape**, another transaction took the coins, and the vault can still be
  open. Look in the escape wallet, and ask every guardian for the Lockdown with [`status`](#one-look-status-pending)
  before you end the watch for good.
- **A coin that no step ever saw confirmed does not count as spent.** It can be the change of a payment that still waits.
  Then only a confirmed Escape settles the sweep. If the transaction that makes the coin can no longer confirm, begin
  again with step 1.
- **If it says that no file of a watch was there**, nothing was deleted. Unless an earlier run deleted it or you moved it
  away, your watch used another `--journal`, another name of it through a link, or none, or it never ran. End that watch, and run this step
  again with the `--journal` that it was given.
- **It cannot find every watch.** End those on other machines, with another `--journal` or with none, and timers that
  start one. Delete the `.watch` file beside every other journal, the files of `watch --log`, and what your own alarm
  program kept.
- **If `freeze` or `spend submit` sent the sweep**, run step 1 without `--sweep`, and name the request here with
  `--request` and the commitment id that the command printed.
- **The rotation is not complete before the next vault exists.** Make it, then run this step again with `--successor` and
  its sealed folder. The record then names both vaults. This step does not look whether the next vault holds coins:
  [`balance`](#3-the-deposit-address-and-the-coins) shows it.
- **If the coins left through Recovery alone** after a compromise, this step refuses. What allows the deletion is that
  the coins of a sweep are spent, and there is no sweep. The `.watch` file may stay.

### What stays yours

- Pay nothing to the old address any more. No program marks it.
- Keep the old sealed folder and at least two of its recovery keys. Somebody can still pay to the old address:
  `balance` shows such a coin, and `recover` moves it once it has matured.
- Choose both PINs of the next vault anew. Neither may be one of the old PINs, not even with the two swapped, and
  neither may belong to any other vault. No program checks this.
- Keep `rotation.jsonl` with the records of both vaults. It has one line for each step: the coins, the sweep, what was
  left, the keys that nobody may use again, the keys of the Hot and escape wallets, and the names of both vaults. It is private, like the journal.
