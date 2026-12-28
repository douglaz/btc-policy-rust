# btc-policy-rust

Run a Bitcoin soft vault with a federation of guardians. Hot spends need a user
signature and a threshold of guardian signatures. Guardians enforce destination
allowlists, a spending budget and a hold before signing. A Duress PIN can trigger
Lockdown and an Escape sweep. Cold keys provide a separate, time-locked recovery
path.

## Quick start

On Linux with Nix flakes enabled, build the guardians and run the verification
suite from the repository root.

```sh
nix develop --no-update-lock-file --command bash tools/check-all.sh
```

The vault guardian is `btc-policy-node-rs --v2`. The [ceremony files](docs/revision-five-ceremony.md)
and the [transport guide](docs/revision-five-transport.md) describe how to set it up.

### The insecure demonstration

Without `--v2` the same program is the older baseline guardian. It starts only with
`--insecure-demo`, and **it protects no vault**:

- The caller supplies the class, the digest and the time of what it signs, so a caller can pass
  every limit and the hold.
- Its health report and its signatures show that the Duress PIN was used.
- Without a seed file its keys are public, and without a configuration file its PINs are.

```sh
nix develop --no-update-lock-file --command cargo run --locked -p policy-node --bin btc-policy-node-rs -- --insecure-demo --network regtest --bind 127.0.0.1:8787
curl http://127.0.0.1:8787/healthz
```

## Mixed federations

The live Bitcoin Core regtest uses two native Rust and three pure-Lean guardians
in a 3-of-5 vault. The loopback run checks mixed signing quorums, Duress and
Lockdown, an Escape sweep, and time-locked cold recovery. The routable run checks
F74 TLS 1.3, coordinator and member certificate bindings, read credentials, and
a confirmed spend. See the transport guide for sealed endpoints and how to run
both profiles.

## Architecture

- **Lean 4** executes the guardian policy and implements the Bitcoin wire codec,
  dust rules, and BIP-143 preimages. The gate audits theorem dependencies and
  independently replays the compiled Lean declarations.
- **Native Rust** handles Bitcoin Core RPC, PSBT validation, key and PIN custody,
  persistence, federation transport, ceremony tools, and offline verification.
  The revision-five guardian calls Lean policy transitions through a C11 bridge
  owned by one Rust thread.
- **Bitcoin Core** supplies chain and mempool observations and validates the
  witnessed transactions guardians submit.

This is experimental software for test networks. Keep funds on regtest. The
baseline guardian refuses mainnet, and revision-five startup has an explicit pilot
flag for mainnet. The proofs cover specified Lean transitions and observations.
The transport and transaction paths also have integration tests.

## Documentation

- [Revision-five transport and mixed regtest](docs/revision-five-transport.md)
- [Revision-five ceremony files](docs/revision-five-ceremony.md)
- [Operator guide](docs/operator-guide.md)
- [Conformance matrix](docs/conformance-matrix.md)
- [Formal core](docs/formal-core.md)
- [Trust boundary](docs/trust-boundary.md)
- [Security policy](SECURITY.md)

## License

Available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
