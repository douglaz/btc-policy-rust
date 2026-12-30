# Protocol v2 Conformance Matrix (`btc-policy-rust`)

Traceability for the guardian, the operator's program and the verifier. See also the
[formal core](formal-core.md), the [transport guide](revision-five-transport.md) and the
[ceremony files](revision-five-ceremony.md).

The clause numbers refer to specification commit
`4874f9fdc192a111b008133ea25958b1633aa8c0`. A clause without an entry here or in
`conformance/` is not claimed.

## Codec, backup and Recovery

| Requirement | Lean theorems | Rust implementation | Test and control |
| --- | --- | --- | --- |
| `CHN-19` Bitcoin Core's script-specific dust thresholds | `dust_p2wpkh_exact`, `dust_p2wsh_exact`, `dust_p2tr_exact`, `dust_p2sh_exact`, `dust_p2pkh_exact`, `dust_op_return_zero` | `policy-ffi::dust_threshold`, `policy-btc::{tx,escape,recovery}` | `policy-ffi/tests/codec.rs`; `recover::tests` (293 sat to P2WPKH); control `flat-dust-floor` |
| BIP-143 digests | `BtcCodec.bip143_all_signed_fields`, `BtcCodec.parseTx_serializeSegwit`, `BtcCodec.parseCompactSize_encodeCompactSize` | `policy-ffi::bip143_digest`, `policy-btc::tx` | `policy-ffi/tests/codec.rs` over two published digests; live Core `drills` |
| `WIR-43` descriptor backup, and `V9` no mainnet in `backup-verify` and `watch` | none | `policy-operator::{verify_descriptor_backup_json,validate_non_mainnet}` | `policy-operator` `tests` |

### `recover`

No theorem covers these rows. `recover::tests` runs the commands on a scripted backend. The live
drill, `policy-operator/tests/recover.rs`, runs the program on Bitcoin Core with no guardian, and Bitcoin
Core signs for the holders. The clause numbers of these rows refer to specification commit
`5e128de`.

| Requirement | Rust implementation | Test and control | Limits |
| --- | --- | --- | --- |
| `OPR-72`, `OPR-62`, `CHN-10` maturity of each coin, no premature Recovery, version 2 and the sealed lock on every input | `policy-operator::recover`, `policy-btc::recovery` | `recover::tests`; live drill before and after maturity, with all coins, one chosen coin and a vault that a stranger filled with dust; controls `recovery-fee-is-not-the-rate-times-the-size`, `recovery-names-a-set-that-does-not-compose`, `recovery-measures-a-coin-alone-against-a-whole-fee`, `recovery-planned-while-immature`, `recovery-finalized-while-immature`, `recovery-lock-counted-from-the-coins-own-block`, `recovery-with-another-lock` | The fee is `OPR-36`'s rate for the largest size after signing, or `--fee`. It has no ceiling, only warnings |
| `OPR-72`, `OPR-73`, `CHN-9` exactly this vault's Recovery, each input with its whole previous transaction, two valid signatures in descriptor order | `policy-btc::recovery` | `recover::tests` and live drill, with altered artifacts; controls `recovery-with-a-second-payment`, `recovery-of-a-coin-the-chain-does-not-hold`, `recovery-trusts-the-previous-transaction`, `recovery-trusts-the-stated-amount`, `recovery-with-one-signature`, `recovery-counts-an-invalid-signature`, `recovery-takes-a-high-s-signature`, `recovery-signatures-in-another-order` | The holders' own checks are theirs. This program has no command for them |
| `OPR-75` a broadcast needs `--broadcast yes` and follows a mempool test | `policy-operator::recover` | `recover::tests`, live drill; controls `recovery-sent-without-the-flag`, `recovery-sent-on-any-flag-value`, `recovery-sent-without-a-mempool-test`, `recovery-sent-already-by-another-payment` | |
| `OPR-74`, `OPR-12`, `OPR-78`, `OPS-23` Recovery from the backup file alone, or from a sealed set of revision 4 or 5 | `policy-operator::recover`, `policy-btc::rev5::Vault::parse_cold` | `recover::tests`, live drill from both sources | A set that lacks a later rule is read. No vault of revision 4 was available for a live test |
| `OPR-37`, `WTC-3` address and backend on the sealed network | `policy-btc::address`, `policy-btc::inventory` | `address` tests over the published vectors of BIP-173 and BIP-350, `recover::tests`; controls `recovery-pays-an-address-of-another-network`, `recovery-on-another-network` | Test networks share legacy address versions, so a legacy address does not tell signet from regtest |
| `OPR-82` evidence of each coin | `policy-btc::inventory` | `scripted`; control `recovery-ignores-the-scanned-output` | `recover` only. A coin costs up to five calls |
| `OPR-4`, `OPR-5`, `OPR-8`, `OPR-16`, `OPR-17` exit statuses, arguments, no backend text, private cookie read for each call | `policy-operator::recover`, `policy-btc::BitcoinRpcClient` | `recover::tests`, `policy-btc` `tests` | `watch` still reads its cookie once, and the other commands exit 1 for a wrong command line |
| `OPR-76`, `OPR-77` coercion order in the help, and the exit of an older vault | `policy-operator::recover` | `recover::tests` | |

## Revision-five wire and ceremony rules

| Requirement | Rust implementation | Test |
| --- | --- | --- |
| `WIR-15`, `MAN-35`, `OPR-92` canonical templates | `policy-fed::rev5::template` | `policy-operator/tests/ceremony.rs` |
| `WIR-1`, `MAN-41` strict JSON and sealed integer range | `policy-fed::rev5::{artifact,manifest}` | `ceremony.rs`, `policy-node/tests/guardian_start.rs` |
| `MAN-33` size limits and closed backup index | `policy-fed::rev5::artifact`, `policy-operator::rev5` | `ceremony.rs`, `artifact::tests` |
| `MAN-32`, `MAN-40` output modes | `policy-operator::rev5` | `ceremony.rs`, under umask 000 and 0777 |
| `MAN-10` coordinator role separation | `policy-fed::rev5::manifest` | `ceremony.rs` |
| `WIR-14`, `MAN-8` backend address | `policy-fed::rev5::manifest`, `policy-node::rev5` | `ceremony.rs`, `guardian_start.rs` |
| `MAN-42` escape operator key | `policy-fed::rev5::{manifest,tls}` | `ceremony.rs`, `guardian_start.rs` |
| `MAN-28`, `MAN-29` independence record | `policy-operator::independence` | `ceremony.rs` |
| `MAN-39` descriptor nesting | `policy-btc::destination` | `destination` tests |
| `WIR-38`, `WIR-39`, `WIR-42` certificates | `policy-fed::rev5::tls` | `tls` tests over the published vectors |
| `API-2`, `API-3`, `API-5` query strings and reads with a body | `policy-node::rev5::http` | `http` tests |
| `SPN-5`, `SPN-8` witness script and finalized inputs | `policy-btc::rev5` | `rev5` tests |

## Chain reading

No theorem covers these rules, except where one is named. Scripted tests run hours of scanning on a controlled
clock. `drills` runs whole guardians on a backend that holds and drops calls. Its
live tests use `BTC_POLICY_REGTEST_BITCOIND=1` and Bitcoin Core. The large-network
rows below refer to specification commit `800692bcf0600bdd55b9a4c27a60c3c0d94c830f`.

| Requirement | Rust implementation | Test | Limits |
| --- | --- | --- | --- |
| `WTC-3`, `CNF-87` refusals at the start, before the bind and the generation claim | `policy-node::rev5::runtime::check_backend`, `policy-btc::BlockchainInfo::follows` | `guardian_start.rs` on a real process against a scripted backend, with each fault behind the ones checked before it; `policy-btc` `tests` | Checked once. Two regtest chains look the same, and so does a fork that reports `main` |
| `WTC-4` long scans and quick calls | `policy-btc::{scan,BitcoinRpcClient}` | `policy-btc` `tests`, `scripted`; `drills`; controls `scan-with-a-deadline`, `stalled-scan-abandoned`, `broadcast-under-the-state-lock` | The long operations are the full scan and the load, import and history scans of the vault wallet. Scripted hours cover the full scan. Wallet work shares its supervisor and has no multi-hour test |
| `WTC-5`, `WTC-6`, `WTC-11`, `WTC-12` vault-coin cache | `policy-btc::chain::Refresher`, `policy-node::rev5::runtime` | `CNF-91` and `CNF-185` cache paths in `scripted`; Core 31.1 one-block reorg in `drills`; controls `scan-published-off-the-chain`, `disconnect-visits-transactions-forward`, `disconnect-forgets-spent-coins`, `stale-cache-called-ready`, `scan-progress-blocks-the-walk` | Up to 100 blocks of undo with original prevouts, followed by walks of at most 32 blocks. An inactive cold scan can seed cache repair |
| `WTC-6`, `WTC-7`, `WTC-8`, `WTC-9`, `CNF-91` descriptor wallet | `policy-btc::wallet`, `policy-btc::chain::Refresher`, `policy-node::rev5::runtime::duties` | `scripted::wallet`; Core 31.1 in `drills::wallet`: build, deposits, spends, an immature coinbase, a 3-block and a 12-block reorganization, a Core restart during the import, an unloaded, foreign and deleted wallet, a listing without a reply, and both PIN paths; controls `marker-precedes-the-proof`, `birthday-ignores-the-scanned-coins`, `birthday-ignores-the-spent-coins`, `import-stops-at-the-first-tip`, `short-history-range-counts`, `skipped-blocks-behind-the-descriptor-time`, `inactive-marker-accepted`, `repair-without-a-latch`, `walk-moves-a-latched-cache`, `repair-keeps-the-old-cache`, `wallet-hides-the-coins-of-lost-spends`, `walk-waits-for-the-wallet`, `second-scan-beside-a-finished-one` | Exercised on regtest only. The wallet and the walk work side by side at a new tip: the walk serves when the wallet has not answered by its end. After a failed walk, a wallet that was just asked has one refresh to answer before the full scan starts, which neither a later failure nor a newer tip renews. An answer that comes during a failed walk is served, and no scan starts. A wallet changed by hand is refused for a foreign descriptor or private keys; other changes, such as a removed transaction, are not detected. `WTC-3`'s startup probe warns before the bind, and later work warns once for each cause until the wallet answers. The probe creates a missing wallet and does not load an unloaded one |
| `WTC-12`, `WTC-13`, `WTC-14` watchtower | `policy-btc::chain::Watchtower` | `CNF-89` scenarios in `scripted`; controls `watchtower-starts-at-genesis`, `watchtower-skips-reset-lookback`, `missing-prevout-skipped`, `returned-tip-accepts-the-abandoned-fork` | No startup alert for a spend confirmed before the start height. A lowered reset range is classified |
| `WTC-20`, `NCH-16`, `API-18` alert queue | `policy-node::rev5::runtime::alerts` | `alerts::tests`; controls `alert-queue-without-a-limit`, `peer-displaces-a-spend-alert`, `rejects-at-one-high-water-fill-the-queue` | 1,024 events. A reject never replaces a spend, but a later spend replaces the oldest event, which can be a spend with rejects behind it |
| `WTC-2`, `WTC-10`, `DUR-29` release observations | `policy-btc::BitcoinRpcClient`, `policy-node::rev5::runtime::view` | `CNF-92` scoped traffic, view changes and local generation in `drills`; Core 31.1 with 50,000 residents and steady arrivals; controls `escape-view-reads-the-whole-pool`, `escape-view-uses-one-collection`, `escape-handoff-accepts-stale-view` | Sampled agreement can miss intervening changes and can include replies from different instants. Rust's retained-input accounting (`DUR-22`) has no linked retirement certificates. It counts the Escapes that the core can release, not one selected under the normal PIN alone |
| `WTC-24`, `WTC-25` named ancestry and Refresh replacement | `policy-node::rev5::runtime::view`, `PolicyCore/Revision5.lean` | `revision5_release_binds_one_commitment`; `CNF-109` diamond and missing replacement parent in `drills`, up to a signed release with a higher fee and a refused one with a lower fee; a replacement on live Core that confirms; controls `replacement-treats-an-absent-parent-as-confirmed`, `equal-fee-refresh-replaces`, `replaced-refresh-reported-without-its-fee` | Up to 24 distinct unconfirmed ancestors. A replacement that a guardian accepted before it saw the first Refresh in its mempool ends with that sighting (`SPN-33`) |
| `STO-13`, `STO-14` background loops | `policy-node::rev5::runtime::duties` | `drills`; control `no-deadline-driver` | The cache refresher runs every second |
| `DUR-7`, `STO-13`: output that nobody reads delays no Lockdown, release or answer | `policy-node::rev5::log` | `drills` with a full pipe behind both streams, up to Lockdown at `T`, a broadcast Escape and a panic; control `refusal-printed-under-the-state-lock` | Past 256 waiting lines for a stream, lines are dropped and counted. A refusal, the unstored Lockdown attribute and the latest message of each duty are tried again until they are queued. With `RUST_BACKTRACE`, the log thread finds the names of a panic's calls, so the policy lock does not wait for them. That was measured by hand: no test sets it |
| `STO-4`, `STO-15`, `CNF-48`, `ADR-0032` decision 5: latch before its attribute, a failed attribute write poisons nothing, no decision log, claim after reserving workers | `policy-node::rev5::runtime` | `drills`; controls `lockdown-latch-not-published`, `lockdown-attribute-precedes-the-latch`, `failed-lockdown-attribute-poisons`, `claim-precedes-worker-start` | Crash durability is untested. A failed write is tested by removing the attribute, not on a full RAM disk. A failed sync and the printed warning are untested |
| `STO-13`: a shortage during serving is retried | `policy-node::rev5`, `rev5::transport::Trouble` | `drills`; `guardian_start.rs` on a real process; control `failed-accept-ends-the-guardian` | A connection may be dropped during a thread shortage |
| `SPN-39`, `DUR-31` repeated Escape broadcast | `PolicyCore/Revision5.lean`, `policy-node::rev5::runtime` | `revision5_only_the_window_ends_an_escape`, `revision5_settled_blocks_hot`; `drills`; controls `settlement-ends-an-escape`, `lost-escape-abandoned`, `non-due-escape-gets-backend-work` | A reorganization can require cache repair before another broadcast |
| `API-19` health report | `policy-fed::rev5::Health` | `health` tests over the published fixtures; `drills`; mixed regtest | `vault_wallet_serving` is true only while the wallet served the published cache |
| `OPR-50` Operator backend framing and deadlines | `policy-btc::BitcoinRpcClient`, `policy-btc::scan` | `tests`; live Core `drills`; controls `operator-uses-the-guardians-framing`, `operator-takes-bytes-past-the-declared-length` | Backend exchanges only, as specification commit `5e128de` has them |
| `OPR-82` Operator inventory and tip bracket | `policy-btc::inventory`, `policy-operator::watch` | `scripted`; `policy-operator/tests/watch.rs`; controls `operator-skips-the-merkle-root`, `third-bracket-refuses-a-new-tip` | Without evidence for single coins, which `recover` adds |

## Rules read at `68e97d8`

These rows refer to specification commit `68e97d806b66107d5bd81ad0313a81645ca94fbc`.

| Requirement | Rust implementation | Test and control | Limits |
| --- | --- | --- | --- |
| `DUR-37`, `DUR-38`, `WTC-15`, `WTC-26`, `CNF-159` one fee test before the witness, then the backend's verdict and the fee at the exact size | `policy-node::rev5::runtime`, `PolicyCore/Revision5.lean` | `drills`: the sealed floor on 2-of-3 and 8-of-15 with three requirements and a failed reading, with the table and without it; every verdict and requirement on two witness lengths of one Escape, with partials of guardians that hold no table; an export checked again after the operator's proof; Core with a fee delta of each sign; controls `escape-partial-waits-for-the-requirement`, `requirement-overrules-an-acceptance`, `escape-export-on-the-verdict-alone`, `requirement-rounded-to-whole-satoshis`, `escape-export-keeps-the-pre-session-fee-class` | No theorem covers the choice of the delivery. The 8-of-15 runs stop at the partial |
| `SPN-26`, `POL-12`, `CNF-11` order of the refusals: sighash type, user signature, coin mismatch, no outputs, foreign input and output, more paid than held, fee cap | `policy-btc::rev5` | `rev5::tests`: a value left out of the PSBT and a signature over amount 0, alone and with another sighash type; no outputs with and without a signature; an overspend with and without a foreign output; `drills`: the first of these as the spend under both PINs, after which nothing is held; controls `missing-value-verified-as-zero`, `empty-outputs-answered-before-the-signature`, `overspend-passes-the-fee-cap` | A PSBT with no inputs does not decode and is answered HTTP 400. The guardian records no refusals to replay |
| `CHN-30` no more vault outputs than inputs, as a fault of the transaction's class | `policy-btc::rev5` | `rev5::tests`; control `fan-out-is-no-fault-of-the-class` | The guardian records no refusals, so this one is judged anew each time |
| `WIR-26` to `WIR-32`, `WIR-42` tagged digests | `policy-crypto::rev5`, `policy-fed::rev5`, `policy-btc::rev5` | `rev5::tls::tests` computes nine of the ten published digests with the functions that the guardian signs and verifies with, and `policy-crypto` the tenth, the channel key; controls `manifest-digest-with-a-constant-network`, `channel-key-under-another-tag` | The values are copied from the blocks of the wire contract |
| `ADR-0023` decision 3: the programs run what the kernel checked | `PolicyAudit.lean`, step 3 of `tools/check-all.sh` | Control `compiled-code-replaced` plants an `implemented_by`, an `extern`, an `init`, an `unsafe`, a `partial`, an `opaque`, a body under another function's compiled name, a `csimp` lemma and a false constructor number, and each must be named | The C bridge, the Lean compiler and the audit itself are trusted |

## Rule read at `253942b`

This row refers to specification commit `253942be7e699dc5265d4d6b7cd06a93d1e46e3f`.

| Requirement | Implementation | Theorem and test | Limits |
| --- | --- | --- | --- |
| `SPN-23`, `DUR-4`, `DUR-5`, `SPN-17`, `SPN-18`, `CNF-158` the arm hook of a Spend looks its exact bytes up and writes its intent before the backend is asked, and any holder decision for that pair reads the mark from then on | `PolicyCore/Revision5.lean` (`arm`, then `admit`), `policy-node::rev5::runtime` | `revision5_arm_records_the_intent`, `revision5_only_an_exact_key_binds`, `revision5_a_marked_pair_arms_at_every_decision`, `revision5_early_refusal_names_only_a_retained_pair`, `revision5_only_a_right_pin_waits`, `revision5_ruling_reads_no_pin`; `rev5::tests`: gates 13, 14 and 16 under the three PINs, with the pair's decision after the refusal or during the preflight; `drills`: a decision while the backend holds the Duress request's previous outputs, up to its refusal at gate 16 or its acceptance, and a locked-out guardian with the exact bytes of an accepted pair and with other bytes for the same transactions; controls `similar-request-names-the-pair`, `mark-read-from-staged-requests-alone`, `arm-hook-finds-no-pair`, `backend-asked-before-the-arm-hook` | The guardian records no refusals, so only an acceptance can bind. The arm hook does the same work under the three PINs by its construction. That is not measured, and no theorem says it. The clock refusals at gate 13 are tested on the core alone |

## Signing, the Hot window and the Escape window

These rows are for the revision-five guardian. `rev5::tests` are the engine tests in
`policy-ffi`.

| Requirement | Implementation | Theorem and test | Limits |
| --- | --- | --- | --- |
| `SPN-38`, `SPN-46`, `DUR-10` an authorization binds to its own commitment | `PolicyCore/Revision5.lean` | `revision5_release_binds_one_commitment`, `revision5_release_leaves_no_trace`, `revision5_branches_exclusive`; `rev5::tests`; on live Core a signed spend that no node relays, then a second spend of its coin that confirms; control `journal-refuses-a-second-authorization` | An Escape whose coin another transaction has spent fails its own check and gets no partial |
| `SPN-33` a settled transaction ends the other spends of its coins | `policy-node::rev5::runtime` | `drills`; control `settlement-leaves-a-rival-spend-due` | Reaches the candidates that are still held |
| `POL-16`, `POL-18`, `POL-19` Hot window on both clocks, and the refund of a charge that was never exposed | `PolicyCore/Revision5.lean` | `revision5_accepted_spend_fits`, `revision5_hot_window`, `revision5_hot_window_bound`, `revision5_refund_is_unexposed`; `rev5::tests` with forward and backward wall steps; controls `wall-step-frees-a-hot-charge`, `exposed-charge-refunded`. A test fills the ledger to 4,096 charges, and another checks that the refusal names the capacity | Every authorized release exposes its charge, even when the network then refuses the transaction |
| `SPN-11`, `SPN-13`, `SPN-14` effective time, nonce pruning and high-water | `PolicyCore/Revision5.lean` | `revision5_a_corrected_clock_is_followed`, `revision5_pruned_nonce_stays_expired`; `rev5::tests` with a clock that runs ahead and is corrected; controls `clock-spike-lasts`, `pruned-nonce-leaves-no-high-water`, `removed-spend-accepted-again` | A tick while the clock is ahead removes the pairs that look expired. They do not come back (`SPN-32`), but their Duress bits still count |
| `DUR-7`, `DUR-13`, `DUR-14`, `SPN-38` time ratchet, start and movement of `T` | `PolicyCore/Revision5.lean` | `revision5_armed_cutoff_never_extends`, `revision5_ratchet_outlives_a_corrected_clock`; `rev5::tests`; control `cutoff-forgets-the-ratchet` | A repeated acceptance moves the ratchet but does not recompute `T`, which that spend's first acceptance has already capped. A decision while the clock is ahead leaves a late `T`. A Refresh waits for it under both PINs, or the wait would show the arm |
| `DUR-6` no holder at or after `D` | `PolicyCore/Revision5.lean` | `rev5::tests`; control `late-receipt-makes-a-holder` | |
| `DUR-8`, `DUR-20`, `DUR-31`, `SPN-38` an Escape's window opens at `T` | `PolicyCore/Revision5.lean`, `policy-node::rev5::runtime` | `revision5_no_escape_before_its_window`; `rev5::tests` and `drills` with a Lockdown that latches before `T`; control `escape-leaves-before-its-window` | A partial that was authorized while the clock ran ahead stays authorized when the clock is corrected |
| `NCH-13` freshness clock of the node channel | `PolicyCore/Revision5.lean` | `revision5_channel_clock_is_its_own`; `rev5::tests`; control `channel-reads-the-policy-clock` | A channel clock that ran ahead stays ahead (`F3`). The theorem covers the channel's steps, not that the policy's steps leave its clock alone |
| `DUR-20` an Escape's window ends at `T` and the slack | `PolicyCore/Revision5.lean`, `policy-node::rev5::runtime` | `revision5_escape_row_lives_to_its_close`, `revision5_windows_held`, `revision5_row_leaves_by_its_own_times`, `exhibit_repeated_decisions_keep_no_old_row`; `rev5::tests`; `drills`; controls `escape-row-dies-with-its-commitment`, `later-decisions-keep-an-opened-row` | An unarmed guardian keeps the row of an opened pair for the duress delay and the slack after its decision, under both PINs. `SPN-41` removes a selected Escape and its pair once `T` and the slack have passed, whatever their expiry. Here a row whose own expiry is later stays until then: its window has closed, but it still answers for its commitment |
| `SPN-45`, `DUR-1` same answers under both PINs | `PolicyCore/Revision5.lean` | `revision5_pre_horizon_silence`, `revision5_refresh_refusal_ignores_the_arm`; `rev5::tests` compares whole answers of one request sequence up to `T` | One sequence, not all. Time is not compared here |

A refused release prints one line per commitment and reason on the guardian's standard error.
`API-19` closes the health report, so it has no counter there. A refusal that could depend on
the armed state is not printed.
