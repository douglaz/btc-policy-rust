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
| `CHN-19` Bitcoin Core's script-specific dust thresholds | `dust_p2wpkh_exact`, `dust_p2wsh_exact`, `dust_p2tr_exact`, `dust_p2sh_exact`, `dust_p2pkh_exact`, `dust_op_return_zero` | `policy-ffi::dust_threshold`, `policy-btc::{tx,escape}`, `policy-operator::plan_recovery` | `policy-ffi/tests/codec.rs`; `policy-operator` `tests` (293 and 294 sat to P2WPKH); control `flat-dust-floor` |
| BIP-143 digests | `BtcCodec.bip143_all_signed_fields`, `BtcCodec.parseTx_serializeSegwit`, `BtcCodec.parseCompactSize_encodeCompactSize` | `policy-ffi::bip143_digest`, `policy-btc::tx` | `policy-ffi/tests/codec.rs` over two published digests; live Core `drills` |
| BIP-68 check of a lock in blocks | `recoverySequenceMatchesLock_sound`, `recovery_lock_rejects_disable_bit`, `recovery_lock_rejects_time_bit`, `exhibit_csv_144_accepts_and_rejects` | `policy-ffi::recovery_sequence_matches_lock`, `policy-operator::plan_recovery` | `policy-operator` `tests`; control `recovery-csv-bypass`. A vault's own lock counts time, which this check refuses. No command composes or finalizes a Recovery (`OPR-72`, `OPR-75`) |
| `WIR-43` descriptor backup, and `V9` no mainnet in the commands that read it | none | `policy-operator::{verify_descriptor_backup_json,validate_non_mainnet}` | `policy-operator` `tests` |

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
| `WTC-2`, `WTC-10`, `WTC-15`, `DUR-29`, `DUR-37`, `DUR-38` release observations and fee | `policy-btc::BitcoinRpcClient`, `policy-node::rev5::runtime::view` | `CNF-92` scoped traffic, view changes, local generation, fee and export checks in `drills`; Core 31.1 with 50,000 residents and steady arrivals; controls `escape-view-reads-the-whole-pool`, `escape-view-uses-one-collection`, `escape-handoff-accepts-stale-view` | Sampled agreement can miss intervening changes and can include replies from different instants. Rust's retained-input accounting (`DUR-22`) has no linked retirement certificates. It counts the Escapes that the core can release, not one selected under the normal PIN alone |
| `WTC-24`, `WTC-25` named ancestry and Refresh replacement | `policy-node::rev5::runtime::view`, `PolicyCore/Revision5.lean` | `revision5_release_binds_one_commitment`; `CNF-109` diamond and missing replacement parent in `drills`, up to a signed release with a higher fee and a refused one with a lower fee; a replacement on live Core that confirms; controls `replacement-treats-an-absent-parent-as-confirmed`, `equal-fee-refresh-replaces`, `replaced-refresh-reported-without-its-fee` | Up to 24 distinct unconfirmed ancestors. A replacement that a guardian accepted before it saw the first Refresh in its mempool ends with that sighting (`SPN-33`) |
| `STO-13`, `STO-14` background loops | `policy-node::rev5::runtime::duties` | `drills`; control `no-deadline-driver` | The cache refresher runs every second |
| `DUR-7`, `STO-13`: output that nobody reads delays no Lockdown, release or answer | `policy-node::rev5::log` | `drills` with a full pipe behind both streams, up to Lockdown at `T`, a broadcast Escape and a panic; control `refusal-printed-under-the-state-lock` | Past 256 waiting lines for a stream, lines are dropped and counted. A refusal, the unstored Lockdown attribute and the latest message of each duty are tried again until they are queued. With `RUST_BACKTRACE`, the log thread finds the names of a panic's calls, so the policy lock does not wait for them. That was measured by hand: no test sets it |
| `STO-4`, `STO-15`, `CNF-48`, `ADR-0032` decision 5: latch before its attribute, a failed attribute write poisons nothing, no decision log, claim after reserving workers | `policy-node::rev5::runtime` | `drills`; controls `lockdown-latch-not-published`, `lockdown-attribute-precedes-the-latch`, `failed-lockdown-attribute-poisons`, `claim-precedes-worker-start` | Crash durability is untested. A failed write is tested by removing the attribute, not on a full RAM disk. A failed sync and the printed warning are untested |
| `STO-13`: a shortage during serving is retried | `policy-node::rev5`, `rev5::transport::Trouble` | `drills`; `guardian_start.rs` on a real process; control `failed-accept-ends-the-guardian` | A connection may be dropped during a thread shortage |
| `SPN-39`, `DUR-31` repeated Escape broadcast | `PolicyCore/Revision5.lean`, `policy-node::rev5::runtime` | `revision5_only_the_window_ends_an_escape`, `revision5_settled_blocks_hot`; `drills`; controls `settlement-ends-an-escape`, `lost-escape-abandoned`, `non-due-escape-gets-backend-work` | A reorganization can require cache repair before another broadcast |
| `API-19` health report | `policy-fed::rev5::Health` | `health` tests over the published fixtures; `drills`; mixed regtest | `vault_wallet_serving` is true only while the wallet served the published cache |
| `OPR-50` Operator backend framing and deadlines | `policy-btc::BitcoinRpcClient`, `policy-btc::scan` | `tests`; live Core `drills`; control `operator-accepts-a-framed-prefix` | Backend exchanges only |
| `OPR-82` Operator inventory and tip bracket | `policy-btc::inventory`, `policy-operator::watch` | `scripted`; `policy-operator/tests/watch.rs`; controls `operator-skips-the-merkle-root`, `third-bracket-refuses-a-new-tip` | `watch` only, without evidence for single coins |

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
