# Revision-five guardian transport

Rust and pure-Lean guardians can share a Protocol v2 revision-5 federation. Use
one endpoint form throughout the manifest. Loopback uses plaintext HTTP.
Routable federations use the F74 TLS 1.3 wire profile for guardian requests
and peer deliveries. Finalize and seal the endpoints before starting guardians.

Each guardian creates an in-memory Ed25519 key at startup. Its 324-byte
self-signed certificate carries a low-S secp256k1 signature over the sealed
manifest hash and the Ed25519 public key. The signature uses the F74 channel
binding tag. Coordinators use the distinct F74 coordinator binding tag and the
sealed coordinator authentication key. A guardian checks the TLS handshake
signature and gives authority only to bindings from its own sealed manifest.

Each side sends exactly one certificate. A second certificate, or any byte after
the first one, fails the handshake in both directions. The validity fields must
be real calendar dates in their exact `UTCTime` or `GeneralizedTime` form.
Neither is compared with a clock.

A guardian dials each peer using the channel key sealed for that particular
member. Routable connections use X25519, Ed25519, and either AES-256-GCM or
ChaCha20-Poly1305. Every connection completes a fresh handshake. A connection to
a guardian carries one request and response.

| Route | Routable access |
| --- | --- |
| `POST /sign` | Coordinator certificate |
| `POST /channel` | Member certificate matching the envelope sender |
| `GET /healthz`, `GET /pending`, `GET /events` | Coordinator certificate or the guardian's read credential |

The read credential authorizes reads only. A write request that carries it is
closed without an HTTP response, as is a write from a caller without the
required certificate. Any other `Authorization` value on a write is ignored.
Unauthorized
reads return an empty HTTP 401 response. Configure the optional read credential
on the guardian only.

```toml
[read_auth]
bearer_hex = "<64 lowercase hexadecimal characters>"
```

Present it in the `Authorization: Bearer <bearer_hex>` header. A caller
without a certificate can use this header for reads.

Only `/events` takes a query string. Any `?` on another route returns 404. A read
ignores the body that its headers announce, and the connection closes after the
reply.

## Request limits

| Limit | Reply past the limit |
| --- | --- |
| 128 connections at once on all routes, 96 of them for everybody on a routable listener | closed at once |
| 5 seconds from the arrival for the TLS handshake and the headers together | 408, or a closed connection before the handshake ends |
| 5 seconds for the body | 408 on `/sign`, 429 with a one-second retry on `/channel` |
| 1048576 body bytes on `/sign` | 413 |
| `max_msg_bytes` on `/channel` | 400 `OVERSIZED_BODY` |
| 2 concurrent `/sign` requests, refreshes included | 429 |
| 64 concurrent `/channel` requests | 429 with a one-second retry |
| 1 concurrent `/pending` request | 429 |

A routable guardian keeps 32 of its 128 places for the other members, in equal parts. It chooses the place when
a connection arrives, by its source address alone. So strangers who hold every common place cannot keep the
members from relaying. A member's address is the IP address of an endpoint that the manifest pins for it, or what
the endpoint's host name gave the last time this guardian resolved it, at its start or to dial. Two things follow:

- A member that dials from another address, behind address translation or from a second interface, has only the
  common places. So has the coordinator. Pin the address that a member really dials from.
- The address gives a place and no authority. The certificate still decides what a caller may do.

The share does not help when the traffic fills the host's own accept queue or its link. A loopback guardian has no
share, because every caller there has one address.

A shortage of file descriptors or threads costs connections, not the guardian: it
waits a moment, warns at most once a minute and goes on. Lockdown still comes on
time.

A guardian acknowledges a peer's copy of a spend request only once it has ruled
on the request and started to relay it. Until then it answers 429, and the peer
retries. In Lockdown it admits no new request, but it still counts the copies of
a request that it had passed on before: the last one can complete the quorum of an
Escape. The answer is the same under both PINs. A request refused by policy is not relayed. An over-cap spend and
refusals that depend on one guardian's own state, such as its clock, are.

What a guardian still has to send to the others waits in a queue of 64 MiB at most. Requests may
bring it to 56 MiB, and the rest is for signatures alone. A request whose relay does not fit is
refused `HISTORY_CAPACITY` with the check `relay_outbox_capacity`, before its PIN is read and with
the same answer under both PINs. Send it again later with a new nonce. So requests that wait for a
guardian that is down leave room for the signatures of an Escape. A guardian sends its signatures
for a transaction only when all of them fit in the 64 MiB. Until then it tries again on each pass,
for as long as it may still send them. An entry leaves when the other guardian has it, or when its
request expires. So a guardian that is down keeps its entries in the queues of all the others.

A guardian keeps every transaction that it accepted for as long as it runs, because a
later check of an Escape needs them. That history has fixed ceilings: 4,096 Escapes,
65,536 transactions, 262,144 inputs and 128 MiB. Each new request takes its part once the
user's signatures have verified, even if a later check refuses it. A guardian without room
answers `HISTORY_CAPACITY` to every new Spend and Refresh. Nothing frees the space. The
requests that it accepted before stay in force, and so does Lockdown. If too few guardians
have room for a quorum, move the coins with the recovery keys.

**A coordinator can fill that history for good without your key.** Transactions that you signed
once are enough: it sends them again with another expiry or other bytes around them, and each
one is charged. On a full guardian a request with the Duress PIN still counts, stops every Hot
spend and brings Lockdown, but its own Escape is refused with it. Only an Escape that the
guardian had accepted before can then be sent.

## Chain backend

A start exits 120 with `backend check failed` unless the guardian's own Bitcoin
Core answers and reports the chain the manifest seals. On `signet` it must also
report the BIP-325 challenge of the public default signet, in either letter case.
A missing challenge or a custom signet is refused. The start then refuses, in this
order, and says what to do:

- a Bitcoin Core in initial block download;
- one without a transaction index (`txindex=1`), or whose index is not synced;
- one whose incremental relay fee (`incrementalrelayfee`) is above 1000 sat/kvB.

These checks run once. The guardian then waits for a corrected start.

The start then probes the vault wallet described below, before it binds its port. The
probe **creates that wallet if it is missing**, still empty, so a start that is refused
later can leave one behind. A wallet that cannot be used costs a warning, not the start.

`--start` allows up to one minute to reserve all required workers, plus up to six
minutes for these checks: three calls for the backend and up to three for the wallet,
with one minute each. The workers wait for the generation claim. A worker shortage or a
refused claim leaves the ceremony open for another start. Once the generation is
claimed, the guardian finishes setup before reporting that it has reached the serving
point.

The guardian serves at once and reads the vault's coins in the background with a
full UTXO-set scan, which can take hours on a public chain. Until that scan has
finished, **Automatic Escape does not work on this guardian**. Lockdown still
comes on time. Its in-memory latch becomes visible before the guardian writes the
Lockdown attribute of its configuration file. If that write fails, the guardian
stays in Lockdown, its Escape goes on, and the watchtower prints a warning on its
next pass. The guardian keeps no log of its decisions. The guardian prints a warning at the start and whenever the state
below changes.

- A scan has no time limit, and blocks that arrive meanwhile are read afterwards.
  A guardian that has its coins reads new blocks in groups of up to 32. After
  a reorganization, it can undo up to 100 blocks from their original transaction
  and prevout data, then prove the walk on the active branch. A completed scan
  with a disconnected anchor can seed this repair. Missing proof or a longer
  disconnect requires a cold scan. After an unanswered read, the guardian can
  retry from the held inventory while the new scan runs. Progress reads run
  separately and each has its own 60-second deadline.
- A scan without progress for ten minutes is reported as stalled. The guardian
  keeps waiting for it. If the connection is lost or the scan ends without a
  reply, it starts another one after 1 to 60 seconds.
- Bitcoin Core runs one full scan at a time. Guardians that share a backend, or
  a scan started by hand, take turns. The guardian never aborts a scan. Neither
  should you: an aborted scan starts from zero.
- Every other backend call has 60 seconds in total. A failed one is retried.

After its first full scan the guardian fills a **vault wallet** in the same Bitcoin
Core and then reads the vault's coins from it, so a later block or a short
reorganization needs no full scan. The wallet is named
`btc-policy-vault-<32 hexadecimal characters>`, after the vault, the guardian and the
vault's script. It watches that script and holds no key.

- The import scans the chain in ranges of up to 144 blocks from the oldest block that
  matters. It can take hours, prints its progress, and holds nothing up. After a
  failure or a restart of Bitcoin Core it goes on from the last proved range.
- Until the wallet is complete, or whenever it cannot be read, the coins come from the
  full scan and the walk of new blocks. The guardian prints each reason once and tries
  the wallet again, at most a minute after each failure.
- At a new block the guardian asks the wallet and walks the block at the same time. It
  takes the wallet's answer if that is there first. Otherwise the walk serves, and
  `vault_wallet_serving` is false until the answer comes.
- One listing of the wallet holds about 38 000 coins, because the reply may have 64 MiB
  and each coin repeats the wallet's label, where the import keeps its record. Above
  that the wallet cannot be read. A full scan has room for about 150 000 coins.
- The import rests on a block about ten below the full scan that it started from. If a
  reorganization replaces that block, the wallet needs a repair: the guardian starts a
  new full scan, and Automatic Escape is unavailable, at once or from the next block,
  until that scan has finished.
- No signature, Lockdown or Escape waits for the wallet, and a request never causes a
  wallet call.

The [operator guide](operator-guide.md#the-vault-wallet) says what to do with this
wallet in Bitcoin Core.

The watchtower starts 144 blocks below the startup tip, or at genesis on a
shorter chain. It proves ranges of up to 144 blocks and immediately continues
when it has more to read. A spend confirmed before the start height raises no
alert on startup. The watchtower rewinds to its highest active anchor after a
reorganization. If it loses every anchor or a pass panics, it starts again at
the lower of its startup height and the current lookback. A lowered range can
include spends below the startup height. This coverage assumes a single
guardian lifetime and funding after ceremony.

## Health

`GET /healthz` answers from published values, so it answers while the backend or
any other work hangs.

| Member | Meaning |
| --- | --- |
| `locked_down` | Lockdown is latched |
| `last_deadline_tick` | Last second, in steps of 10, at which the Lockdown deadline was checked. If it stops, the guardian has failed closed |
| `vault_wallet_serving` | The vault wallet served the current coins. False while they come from a full scan or a walk of new blocks, or are unknown |
| `vault_chain_sync` | The state of the coins, below |
| `peers` | Delivery report for each other member. Routable endpoints only |

`vault_chain_sync.state` is the first of these that applies:

| State | Meaning |
| --- | --- |
| `ready` | The coins match the current tip |
| `stalled` | The full scan does not advance, or failed and waits for its retry |
| `scanning` | A full scan runs, or waits for another program's scan to end |
| `catching_up` | The guardian has its coins and reads newer blocks |
| `never_synced` | No scan has started yet |

`percent` is the scan's reported progress or `null`.
`automatic_escape_chain_ready` is true only in `ready`. It covers the chain part
only: an Escape also needs its quorum, its coverage and its time window. Guardians
of an older build do not serve `vault_chain_sync`. That is no error, but their
state is then unknown.

## Escape broadcast

A broadcast does not end an Escape. While its window is open, that is until
`combine_slack_secs` after Lockdown, the guardian looks for the transaction in the
mempool and in the chain, and sends it again when it is in neither. Every check of
the first broadcast applies again. The guardian checks policy eligibility before
performing those backend reads. After the window nothing is sent. A separate
mempool check can still settle a pending pair when the network shows its Escape.

Assembly samples named prevouts, transaction membership and any replacement
spenders in batches. An automatic Escape also reads the watched coins against a
cache at the sampled tip. The guardian compares two collections bracketed by
tip reads, and repeats the bracket after slow work before handoff. Unrelated
mempool arrivals and residents add no fire-time queries. Equal collections can
miss a fact that changes and returns, and replies across keys can reflect
different instants. Coverage uses the sampled observations and the guardian's
retained Escape inputs. The standalone relay requirement is read only when Bitcoin Core
refuses a finalized Escape for its fee, and again before the handoff.

After a reorganization, an Escape that Core has returned to the mempool is
already visible to the guardian. An absent Escape can be sent again once the
cache reaches the active tip, including after a bounded disconnect repair.

The guardian does not send a Hot spend or a refresh again after its broadcast.
Once the network shows a transaction, the guardian ends every other Hot spend and
refresh that it holds for one of its coins, even if the network loses it again. A
refresh accepted later over the same ordered coins with a higher fee replaces a
refresh that is still in the mempool.

The guardian signs each accepted spend on its own. When it refuses to release one, it
prints the commitment and the reason once on standard error: the window has closed,
another transaction has spent one of its coins, a transaction in the mempool cannot be replaced, Bitcoin Core does not accept it, or an
Escape covers too little or pays too little.

A stalled reader of standard output or standard error cannot hold up the guardian. Each
stream has a thread that writes, and 256 lines wait for it. Later lines are dropped, and
their number is printed once the output is read again.

Bitcoin Core can do so by itself. The vault wallet records every transaction that spends
a vault coin, and Core puts an unconfirmed one that left the mempool back when it loads
the wallet, and sends it again from time to time. That holds for an Escape too, also after
its window.

## Escape operator

A guardian can hand an Escape that pays less than the current relay fee to an
escape operator, who can attach a fee-paying child. The table is optional and
stays on the guardian. On mainnet a guardian with the table does not start. Every guardian signs an Escape that pays the sealed
`escape_feerate_floor`, with the table or without it, so one guardian that holds
the table can export with the signatures of others that do not.

Bitcoin Core's answer for the finalized Escape comes first. If Core accepts it,
the guardian broadcasts it. If Core refuses it for its fee, and the fee is below
Core's current requirement, a guardian with the table exports it. In every other
case nothing leaves, and the guardian asks again on its next pass.

```toml
[escape_operator]
recipient = 1
credential_hex = "<64 lowercase hexadecimal characters>"
endpoint = "<loopback endpoint with port>"
```

A loopback endpoint uses plaintext HTTP. A routable endpoint uses TLS 1.3 and
needs `tls_pubkey_hex`, the operator's 32-byte Ed25519 key. The credential must
differ from the read credential, and `delivery_horizon_secs` must be below
`combine_slack_secs`. The guardian sends the finalized Escape only inside the
export window after Lockdown, and only on a connection where the operator has
proved that it holds the credential. An export is not a broadcast: the guardian
keeps trying to settle the Escape. It checks the current relay requirement on
the exact finalized transaction again after operator authentication.

The other end is `btc-policy-operator-rs escape-wallet serve`, which runs beside the escape wallet. The
[operator guide](operator-guide.md#9-the-escape-wallets-machine-escape-wallet) describes it. On a routable
endpoint it takes only a guardian whose certificate is bound to a channel key of this vault.

## Mixed federation test

The mixed regtest exercises two Rust and three pure-Lean guardians in each
endpoint form. The routable run checks TLS negotiation, certificate bindings,
route admission, and a confirmed spend relayed through the mixed federation.

Use the built binaries from a separate checkout of the Protocol v2 revision-five
Lean reference at `3ec87f3` or later. The harness also uses that checkout's
`tests/node` fixtures and Nix development environment. On Linux with user
namespaces enabled, run both profiles from this repository:

```sh
export BTC_POLICY_LEAN_REF_BIN="$(realpath ../btc-policy-lean/.lake/build/bin)"
nix develop --no-update-lock-file --command bash tests/regtest/mixed_federation.sh
```

The harness looks for Bitcoin Core's `bitcoind` in `PATH`. Set `BITCOIND_BIN`
to use a specific binary.
