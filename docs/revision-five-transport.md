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

A guardian dials each peer using the channel key sealed for that particular
member. Routable connections use X25519, Ed25519, and either AES-256-GCM or
ChaCha20-Poly1305. Every connection completes a fresh handshake and carries one
request and response.

| Route | Routable access |
| --- | --- |
| `POST /sign` | Coordinator certificate |
| `POST /channel` | Member certificate matching the envelope sender |
| `GET /healthz`, `GET /pending`, `GET /events` | Coordinator certificate or the guardian's read credential |

A write request with a bearer credential is closed without an HTTP response,
as is a write from a caller without the required certificate. Unauthorized
reads return an empty HTTP 401 response. Configure the optional read credential
on the guardian only.

```toml
[read_auth]
bearer_hex = "<64 lowercase hexadecimal characters>"
```

Present it in the `Authorization: Bearer <bearer_hex>` header. A caller
without a certificate can use this header for reads.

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
