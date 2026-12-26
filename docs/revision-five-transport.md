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
| 5 seconds for the TLS handshake and the headers together | 408, or a closed connection before the handshake ends |
| 5 seconds for the body | 408 on `/sign`, 429 with a one-second retry on `/channel` |
| 1048576 body bytes on `/sign` | 413 |
| `max_msg_bytes` on `/channel` | 400 `OVERSIZED_BODY` |
| 2 concurrent `/sign` requests, refreshes included | 429 |
| 64 concurrent `/channel` requests | 429 with a one-second retry |
| 1 concurrent `/pending` request | 429 |

A shortage of file descriptors or threads costs connections, not the guardian: it
waits a moment, warns at most once a minute and goes on. Lockdown still comes on
time.

A guardian acknowledges a peer's copy of a spend request only once it has ruled
on the request and started to relay it. Until then it answers 429, and the peer
retries. A request refused by policy is not relayed. An over-cap spend and
refusals that depend on one guardian's own state, such as its clock, are.

## Chain backend

A start exits 120 with `backend check failed` unless the guardian's own Bitcoin
Core answers and reports the chain the manifest seals. On `signet` it must also
report the BIP-325 challenge of the public default signet, in either letter case.
A missing challenge or a custom signet is refused. The guardian then waits for a
corrected start. `--start` allows this check up to one minute, plus up to one
minute to reserve all required workers. Those workers wait for the generation
claim. A worker shortage or a refused claim leaves the ceremony open for another
start. Once the generation is claimed, the guardian finishes setup before
reporting that it has reached the serving point.

Start Bitcoin Core with `txindex=1` and let it finish syncing first: a start does
not check either.

The guardian serves at once and reads the vault's coins in the background with a
full UTXO-set scan, which can take hours on a public chain. Until that scan has
finished, **Automatic Escape does not work on this guardian**. Lockdown still
comes on time. Its in-memory latch becomes visible before the guardian writes
persistent state. A failed write leaves the guardian locked and poisoned. The
guardian prints a warning at the start and whenever the state
below changes.

- A scan has no time limit, and blocks that arrive meanwhile are read afterwards.
  A guardian that has its coins reads new blocks only. It scans again after a
  reorganization of its last block or a failed block read, and keeps trying to
  catch up without that scan. Progress reads run separately and each has its own
  60-second deadline.
- A scan without progress for ten minutes is reported as stalled. The guardian
  keeps waiting for it. If the connection is lost or the scan ends without a
  reply, it starts another one after 1 to 60 seconds.
- Bitcoin Core runs one full scan at a time. Guardians that share a backend, or
  a scan started by hand, take turns. The guardian never aborts a scan. Neither
  should you: an aborted scan starts from zero.
- Every other backend call has 60 seconds in total. A failed one is retried.

The watchtower reads the chain separately, from the genesis block, in steps of at
most 144 blocks. The guardian checks each pass against the captured tip and
discards spends and settlements from an abandoned fork even if the original tip
returns during the pass. A restart begins again at genesis. On a long chain it reaches
recent blocks late, but a guardian also raises alerts for the blocks it reads
while it keeps its coins current.

## Health

`GET /healthz` answers from published values, so it answers while the backend or
any other work hangs.

| Member | Meaning |
| --- | --- |
| `locked_down` | Lockdown is latched |
| `last_deadline_tick` | Last second, in steps of 10, at which the Lockdown deadline was checked. If it stops, the guardian has failed closed |
| `vault_wallet_serving` | Always false: this guardian has no descriptor wallet and reads its coins with scans |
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

After a reorganization of its last block a guardian needs a new full scan before
it can send again. On a public chain that scan is likely to outlast the window.
Bitcoin Core usually returns the transactions of a removed block to its mempool,
and then no second broadcast is needed.

A Hot spend or a refresh that has been broadcast is not sent again.

## Escape operator

A guardian can hand an Escape that pays less than the current relay fee to an
escape operator, who can attach a fee-paying child. The table is optional and
stays on the guardian.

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
keeps trying to settle the Escape.

## Mixed federation test

The mixed regtest exercises two Rust and three pure-Lean guardians in each
endpoint form. The routable run checks TLS negotiation, certificate bindings,
route admission, and a confirmed spend relayed through the mixed federation.

Use the built binaries from a separate Protocol v2 revision-five Lean
reference checkout with F74 support. The harness also uses that checkout's
`tests/node` fixtures and Nix development environment. On Linux with user
namespaces enabled, run both profiles from this repository:

```sh
export BTC_POLICY_LEAN_REF_BIN="$(realpath ../btc-policy-lean/.lake/build/bin)"
nix develop --no-update-lock-file --command bash tests/regtest/mixed_federation.sh
```

The harness looks for Bitcoin Core's `bitcoind` in `PATH`. Set `BITCOIND_BIN`
to use a specific binary.
