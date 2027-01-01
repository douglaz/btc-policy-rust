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

Before you publish a change, also run `tools/check-spec-pin.sh`. It needs the network, and it fails when the public
[specification](https://github.com/douglaz/btc-policy-spec) has rules newer than the ones that `conformance/` names.

The vault guardian is `btc-policy-node-rs --v2`. The [ceremony files](docs/revision-five-ceremony.md)
and the [transport guide](docs/revision-five-transport.md) describe how to set it up.

`btc-policy-operator-rs backup verify` checks a copy of the sealed folder, and with the challenges of `backup challenge`
signed by the recovery keys and the escape keys it proves that [the backups can be used](docs/operator-guide.md#1-the-backups-backup-challenge-backup-verify).

Before the first deposit, `btc-policy-operator-rs receive` prints the vault's one address. Compare it with
Bitcoin Core's, as the [operator guide](docs/operator-guide.md#3-the-deposit-address-and-the-coins) shows.
`balance` lists the coins that the vault holds.

`btc-policy-operator-rs spend plan` and `spend submit` make a payment, with your signer between them. The
[operator guide](docs/operator-guide.md#5-paying-from-the-vault) says what each output means, and when a payment
must not be authorized again. A hardware signer can sign for a vault whose ceremony
[took that option](docs/revision-five-ceremony.md#the-option-for-hardware-signers).
`freeze` stops a payment while the guardians hold it, and `refresh` starts the time locks of old coins again.

`btc-policy-operator-rs status` asks every guardian how it is, and `pending` compares the requests that they
hold with your own record. `watch` does it on a timer and runs your own program for each alarm. The
[operator guide](docs/operator-guide.md#2-fleet-health) says what to do about each finding.

`btc-policy-operator-rs escape-wallet` runs beside the escape wallet. It pays for an Escape whose own fee has become
[too low to be sent](docs/operator-guide.md#9-the-escape-wallets-machine-escape-wallet).
`btc-policy-operator-rs retire plan` shows the ways out of a vault, and `btc-policy-operator-rs rotate` goes with you
through [the move to the next one](docs/operator-guide.md#10-moving-to-another-vault-retire-plan-rotate).

If the guardians are gone, `btc-policy-operator-rs recover` moves the vault's coins with
two of its three recovery keys. The [operator guide](docs/operator-guide.md#4-recovery-without-guardians)
has the steps.

Without `--v2` the program starts nothing. An older demonstration guardian, which
protected no vault, was last in commit `ae51c71`.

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
  The guardian calls Lean policy transitions through a C11 bridge
  owned by one Rust thread.
- **Bitcoin Core** supplies chain and mempool observations and validates the
  witnessed transactions guardians submit.

This is experimental software for test networks. Keep funds on regtest. The
guardian needs an explicit pilot flag for mainnet. The proofs cover specified Lean transitions and observations.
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
