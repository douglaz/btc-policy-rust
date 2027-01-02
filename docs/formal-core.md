# Formal Core (`lean/`)

The verified policy kernel lives under `lean/` with zero Mathlib dependencies:

- `PolicyCore/Revision5.lean`: the guardian calls this kernel for admission, replay checks, holder quorum, Lockdown, and signing eligibility.
- `packages/btc-codec-lean/`: SegWit/legacy wire codec, BIP-143 preimages, and Bitcoin Core's script-specific dust thresholds.

## Audited Theorem Inventory (67 Required Theorems)

`lake exe policy-audit` enforces that all 67 required theorems are present and depend strictly on standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound` — zero `sorryAx`, zero `Lean.ofReduceBool`), and `lake env leanchecker --fresh` independently replays `PolicyProofs` and `PolicyFfi`.

The audit also refuses what would let the programs run something else than the term that the kernel checked, in every module of the core, the codec, the proofs and the bridge: an `implemented_by`, `extern`, `init` or `csimp` attribute, an `unsafe`, `partial` or `opaque` declaration, and a definition with the name of another function's compiled body. It accepts two forms that Lean writes itself, a type's constructor number and the body of a structural recursion, after comparing them with the checked definition. A local `csimp` attribute leaves no trace in the compiled file, so no Lean source except the audit may contain that word. The audit does not see a program that runs while a module is compiled and puts the word together.

The required theorems are:

- **Codec:** `dust_*_exact` (5 script types), `dust_op_return_zero`, `bip143_all_signed_fields`, `parseTx_serializeSegwit` and `parseCompactSize_encodeCompactSize`.
- **Guardian:** 56 theorems named `revision5_*`, described below, `exhibit_repeated_decisions_keep_no_old_row` and `exhibit_an_escape_spends_the_coins_of_its_spend`.

## Proof boundary

The `revision5_*` theorems cover:

- the observation returned by a policy clock advance before the cutoff `T`,
  whatever `T` either node holds, and that no refusal of a Refresh reads the arm;
- that before `T` an armed node gives a Refresh the verdict, the release and the published
  state that its ordinary twin gives, and that both keep the same state except the arm, its
  cutoff and the Duress bits;
- Refresh subordination under either PIN, and by a Spend that is still being evaluated: its
  in-flight marker is held from the end of its first step until its own second step or the
  end of its worker, over any other run of steps, and no longer. That the guardian reports
  the end of every worker is tested in Rust, not proved;
- sticky Lockdown, the armed Hot gate and the Escape Lockdown gate, and that no
  state releases both a Hot spend or a Refresh and an Escape;
- what a release answer proves: the commitment is its own row, it is due, and a
  resident transaction it replaces is a Refresh of the same ordered coins at a
  lower fee. A release changes no state, so it cannot refuse a later one;
- the Hot window: a step books a charge only for an accepted Hot spend, drops a
  charge only when its monotonic window and its wall expiry are both past, or when
  it was never exposed, has expired and its spend has left the registry, and
  keeps the sum of the booked charges within the limit over any run of steps;
- that a corrected clock is followed down to the high-water of the pruned nonces,
  and that no clock step makes a pruned nonce valid again;
- that an armed `T` never moves later at a holder decision, except to the present time
  when it has passed, that the row of a selected Escape lives until its window closes in
  every state that a run of steps reaches, that later decisions of other pairs keep no row
  before the cutoff, and that a window which has closed on an armed node stays closed;
- that Lockdown ends no holder decision that is still due: the receipt that completes the
  quorum of a resident Carrier counts there too and releases nothing Hot, but a poisoned
  node counts none;
- that a holder decision's Duress bit is the OR over every record of its commitment, and
  that its start is the earliest first sight among the marked ones. That both PINs do the
  same work there follows from how the two are written, and no theorem says it;
- that a corrected clock takes back neither the Lockdown nor the close of a Hot
  window that the ratchet has reached;
- that the verdict on a node channel envelope reads none of the policy's clocks, and
  that judging one moves none of them. No theorem covers the other direction: that
  no policy step reads or moves the channel's freshness clock;
- that a Spend is accepted, or repeated without the exact bytes of an earlier acceptance,
  only with an Escape over exactly its own coins, in any order;
- the two steps of a Spend. The first one records the request's intent, with the pair of
  its exact retained bytes and its Duress bit, whatever the clocks, the PIN and the PIN
  budget then say. Only a right PIN on a guardian that is not locked out goes on to the
  second step, which reads no PIN. Over any run of steps after the first one, a holder
  decision for another Carrier of that pair arms the guardian;
- that a Spend refused by a late clock check or for its PIN names the pair of its intent
  alone, and keeps its own Duress bit either way;
- the history that a guardian keeps for its lifetime: no step takes it over a ceiling or
  refunds any of it, a fresh request without room is refused before its evidence and its
  policy are judged, and an exact replay is still answered, without a new charge. The size
  of a request comes from Rust;
- that settlement ends a Hot spend and a Refresh, that nothing of an Escape is
  released or exported before its window opens at `T`, whatever has latched
  Lockdown, and that only the close of its window ends an Escape.

Their premises concern the state and inputs passed into Lean. They do not show
how `T` is computed, that Rust runs the first step before it asks the backend,
that the resident transaction Rust reports is the one in the mempool, or that two
guardians agree. Rust supplies chain evidence, validates
transactions and signatures, marks what a settled transaction defeats, and
implements transport, scheduling, persistence and broadcast. The mixed
regression tests exercise those components together.
