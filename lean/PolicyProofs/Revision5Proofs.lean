import PolicyCore.Revision5

namespace PolicyProofs

open PolicyCore.Revision5

section
variable (s : State) (input other : Command) (endsAt : Nat)

/-! Taking a nonce changes the nonce log and its high-water, and nothing else. -/
@[simp] private theorem consume_config : (s.consume input endsAt).config = s.config := rfl
@[simp] private theorem consume_wall : (s.consume input endsAt).wall = s.wall := rfl
@[simp] private theorem consume_candidates :
    (s.consume input endsAt).candidates = s.candidates := rfl
@[simp] private theorem consume_charges : (s.consume input endsAt).charges = s.charges := rfl
@[simp] private theorem consume_acceptances :
    (s.consume input endsAt).acceptances = s.acceptances := rfl
@[simp] private theorem consume_acceptance :
    (s.consume input endsAt).acceptance other = s.acceptance other := rfl
@[simp] private theorem consume_liveCharges :
    (s.consume input endsAt).liveCharges other = s.liveCharges other := rfl
end

theorem revision5_lockdown_irreversible (s : State) (now : Nat) (h : s.locked = true) :
    (s.advance now).locked = true := by
  simp [State.advance, h]

/-- Before `T` an armed node answers as an unarmed one, whatever `T` either of them holds. `T` reads
the ratchet beside the effective time (`DUR-7`). -/
theorem revision5_pre_horizon_silence (s : State) (now cutoff other : Nat)
    (before : max s.ratchet (max s.highWater now) < cutoff) :
    ({ s with armed := true, deadline := cutoff }.advance now).observe "ok" =
      ({ s with armed := false, deadline := other }.advance now).observe "ok" := by
  have notReached : ¬ cutoff ≤ max s.ratchet (max s.highWater now) := Nat.not_le.mpr before
  have open_ : ¬ cutoff + s.config.slack < max s.highWater now := by omega
  simp [State.advance, State.latest, State.observe, State.pending, State.keeps, notReached, open_]

/-- `DUR-7`, `SPN-38`: a corrected clock does not take back what the ratchet has reached. An armed
node locks down at `T`, and a Hot window that has closed stays closed. -/
theorem revision5_ratchet_outlives_a_corrected_clock (s : State) (now elapsed : Nat) (c : Candidate) :
    (s.armed = true → s.deadline ≤ s.ratchet → (s.advance now).locked = true) ∧
      (c.refresh = false → c.close s.config < s.ratchet → s.eligible c false elapsed = false) := by
  constructor
  · intro armed reached
    have past : s.deadline ≤ max s.ratchet (max s.highWater now) :=
      Nat.le_trans reached (Nat.le_max_left _ _)
    simp [State.advance, State.latest, armed, past]
  · intro spend closed
    have past : ¬ max s.ratchet s.wall ≤ c.close s.config :=
      Nat.not_le.mpr (Nat.lt_of_lt_of_le closed (Nat.le_max_left _ _))
    simp [State.eligible, State.closeRead, State.closesAt, State.latest, spend, past]

/-- `NCH-13`: the node channel has a freshness clock of its own. Its verdict reads no clock of the
policy, and it moves none. -/
theorem revision5_channel_clock_is_its_own (s : State) (input : Command) (wall water ratchet : Nat) :
    ({ s with wall, highWater := water, ratchet }.channel input).2.code = (s.channel input).2.code ∧
      (s.channel input).1.wall = s.wall ∧ (s.channel input).1.highWater = s.highWater ∧
      (s.channel input).1.ratchet = s.ratchet := by
  simp only [State.channel, Id.run]
  repeat' split
  all_goals simp_all [pure, State.observe]

/-- The refusal of a Refresh does not read the arm (`SPN-45`). -/
theorem revision5_refresh_refusal_ignores_the_arm (s : State) (input : Command) (armed : Bool) :
    { s with armed }.ruleRefresh input = s.ruleRefresh input := rfl

theorem revision5_open_intent_covers_refresh (s : State) (c : Candidate)
    (resident : c ∈ s.candidates) (spend : c.refresh = false) (opened : c.opened = true)
    (before : s.wall < c.firstSeen + s.config.duressDelay) : s.refreshBlocked = true := by
  have covered : s.candidates.any (fun row =>
      !row.refresh && row.opened && s.wall < row.firstSeen + s.config.duressDelay) = true := by
    exact List.any_eq_true.mpr ⟨c, resident, by simp [spend, opened, before]⟩
  simp [State.refreshBlocked, covered]

theorem revision5_armed_blocks_hot (s : State) (c : Candidate) (elapsed : Nat) (armed : s.armed = true) :
    s.eligible c false elapsed = false := by
  simp [State.eligible, armed]

theorem revision5_escape_requires_lockdown (s : State) (c : Candidate) (elapsed : Nat)
    (openState : s.locked = false) :
    s.eligible c true elapsed = false := by
  simp [State.eligible, openState]

theorem revision5_settled_blocks_hot (s : State) (c : Candidate) (elapsed : Nat)
    (settled : c.settled = true) : s.eligible c false elapsed = false := by
  simp [State.eligible, settled]

/-- Settlement never ends an Escape. Its window does. -/
theorem revision5_only_the_window_ends_an_escape (s : State) (c : Candidate) (elapsed : Nat) :
    s.eligible { c with settled := true } true elapsed = s.eligible c true elapsed ∧
      (s.eligible c true elapsed = true → s.wall ≤ s.deadline + s.config.slack) := by
  refine ⟨rfl, fun due => ?_⟩
  simp only [State.eligible, State.closesAt, Bool.and_eq_true, decide_eq_true_eq] at due
  exact due.1.2

/-- The row of a selected Escape carries a bound that no later `T` passes. -/
def WindowsHeld (s : State) : Prop :=
  ∀ c ∈ s.candidates, c.refresh = false → c.opened = true → c.duress = true →
    s.armed = true ∧ s.deadline ≤ c.decidedAt + s.config.duressDelay

/-- `DUR-20`: the row of a selected Escape outlives its commitment until its window closes. Every
state that the guardian reaches meets the premise (`revision5_windows_held`). -/
theorem revision5_escape_row_lives_to_its_close (s : State) (c : Candidate) (now : Nat)
    (held : WindowsHeld s) (known : c ∈ s.candidates) (spend : c.refresh = false)
    (opened : c.opened = true) (selected : c.duress = true)
    (within : max s.highWater now ≤ s.deadline + s.config.slack) :
    c ∈ (s.advance now).candidates := by
  have bound := (held c known spend opened selected).2
  have inside : max s.highWater now ≤ c.decidedAt + s.config.duressDelay + s.config.slack := by omega
  have still : ¬ s.deadline + s.config.slack < max s.highWater now := Nat.not_lt.mpr within
  have kept : s.keeps (max s.highWater now) c = true := by
    simp [State.keeps, spend, opened, inside, still]
  simp only [State.advance, List.mem_map, List.mem_filter]
  exact ⟨c, ⟨known, by simp [kept]⟩, by simp [kept]⟩

/-- A row leaves the registry by its own times, however often other decisions move `T`. What stays
is a record that releases nothing, and only while its commitment could come back (`SPN-32`). -/
theorem revision5_row_leaves_by_its_own_times (s : State) (c : Candidate) (now : Nat)
    (kept : c ∈ (s.advance now).candidates) :
    max s.highWater now ≤ max c.expiry (c.decidedAt + s.config.duressDelay + s.config.slack) ∨
      (c.admitted = false ∧ s.highWater < c.expiry) := by
  simp only [State.advance, List.mem_map, List.mem_filter] at kept
  obtain ⟨old, ⟨_, stays⟩, same⟩ := kept
  cases held : s.keeps (max s.highWater now) old with
  | true =>
    simp only [held, ite_true] at same
    subst same
    simp only [State.keeps, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at held
    omega
  | false =>
    simp only [held, Bool.false_eq_true, ite_false] at same
    subst same
    simp only [held, Bool.false_or, decide_eq_true_eq] at stays
    exact .inr ⟨rfl, stays⟩

/-- `SPN-13`: a clock that ran ahead and is corrected leaves this node at the corrected time, or at
the expiry of the last nonce that an accept pruned meanwhile. -/
theorem revision5_a_corrected_clock_is_followed (s : State) (ahead now : Nat) :
    ((s.advance ahead).advance now).wall = max s.highWater now := rfl

/-- `SPN-13`: no clock step brings a pruned nonce back. Its expiry has passed for good. -/
theorem revision5_pruned_nonce_stays_expired (s : State) (input : Command) (endsAt now : Nat)
    (row : Consumed) (known : row ∈ s.consumed) :
    row ∈ (s.consume input endsAt).consumed ∨
      row.expiry ≤ ((s.consume input endsAt).advance now).wall := by
  cases live : row.live s.wall input.elapsed with
  | true => exact .inl (List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨known, live⟩))
  | false =>
    right
    have grows : ∀ (rows : List Consumed) (water : Nat),
        water ≤ rows.foldl (fun water row => max water row.expiry) water ∧
          ∀ r ∈ rows, r.expiry ≤ rows.foldl (fun water row => max water row.expiry) water := by
      intro rows
      induction rows with
      | nil => intro water; exact ⟨Nat.le_refl _, by simp⟩
      | cons first rest ih =>
        intro water
        have next := ih (max water first.expiry)
        refine ⟨Nat.le_trans (Nat.le_max_left _ _) next.1, fun r member => ?_⟩
        rcases List.mem_cons.mp member with same | later
        · subst same; exact Nat.le_trans (Nat.le_max_right _ _) next.1
        · exact next.2 r later
    have spent : row ∈ s.consumed.filter (fun r => !r.live s.wall input.elapsed) :=
      List.mem_filter.mpr ⟨known, by simp [live]⟩
    exact Nat.le_trans ((grows _ s.highWater).2 row spent) (Nat.le_max_left _ _)

theorem revision5_computed_deadline_bound (s : State) (c : Candidate) :
    s.computeDeadline c ≤ s.latest + s.config.duressDelay := by
  have lowered : ∀ (rows : List Candidate) (pick : Candidate → Bool) (value : Candidate → Nat)
      (start : Nat), rows.foldl (fun least row =>
        if pick row then min least (value row) else least) start ≤ start := by
    intro rows pick value
    induction rows with
    | nil => intro start; exact Nat.le_refl _
    | cons row rest ih =>
      intro start
      refine Nat.le_trans (ih _) ?_
      dsimp only
      split <;> omega
  unfold State.computeDeadline
  dsimp only
  refine Nat.max_le.mpr ⟨Nat.le_trans (Nat.le_max_right _ _) (Nat.le_add_right _ _), ?_⟩
  exact Nat.le_trans (lowered _ _ _ _) (Nat.add_le_add_right (lowered _ _ _ _) _)

theorem revision5_holder_holds_windows (s : State) (c : Candidate) (peer : Nat)
    (held : WindowsHeld s) (early : s.armed = true → s.latest < s.deadline) :
    WindowsHeld (s.noteHolder c peer) := by
  have reached : s.wall ≤ s.latest := Nat.le_max_right _ _
  have computed := revision5_computed_deadline_bound s c
  unfold State.noteHolder
  split
  · exact held
  · intro row known spend opened selected
    simp only [List.mem_map] at known
    obtain ⟨old, resident, same⟩ := known
    have before := held old resident
    dsimp only
    -- A decision either leaves `T` alone or writes one that its own bound covers.
    by_cases quorum : s.config.threshold ≤ (peer :: c.holders).length
    · cases armed : s.armed with
      | true =>
        have ahead := early armed
        simp only [quorum, decide_true, Bool.true_or, Bool.not_true, ite_true,
          Bool.false_eq_true, ite_false, true_and]
        simp only [quorum, decide_true, ite_true, Bool.true_and] at same
        split at same
        · subst same; dsimp only; omega
        · split at same
          · subst same; dsimp only; omega
          · subst same
            have := (before spend opened selected).2
            omega
      | false =>
        have unselected : old.refresh = false → old.opened = true → old.duress = false := by
          intro a b
          cases d : old.duress with
          | false => rfl
          | true => simp [armed] at before; exact absurd d (by simp [before a b])
        simp only [quorum, decide_true, Bool.true_and, Bool.false_or, Bool.not_true,
          Bool.false_eq_true, ite_false]
        simp only [quorum, decide_true, ite_true, Bool.true_and] at same
        split at same
        · subst same; exact ⟨selected, computed⟩
        · split at same
          · rename_i pair
            subst same
            refine ⟨?_, computed⟩
            dsimp only at spend opened selected
            cases shared : s.pairDuress c with
            | true => rfl
            | false =>
              simp only [shared, Bool.or_false] at selected
              simp only [State.pairDuress, Bool.or_eq_false_iff, List.any_eq_false] at shared
              cases already : old.opened with
              | true => simp [unselected spend already] at selected
              | false =>
                have := shared.2 old resident
                simp_all
          · subst same
            simp [unselected spend opened] at selected
    · simp only [quorum, decide_false, Bool.not_false, ite_true, Bool.false_and, Bool.or_false]
      simp only [quorum, decide_false, Bool.false_and, Bool.false_eq_true, ite_false] at same
      split at same
      · subst same; simp at opened
      · subst same; exact before spend opened selected

theorem revision5_pin_keeps_rows (s : State) (input : Command) :
    ∃ failures until_, (s.chargePin input).1 =
      { s with pinFailures := failures, pinLockedUntil := until_ } := by
  unfold State.chargePin
  repeat' split
  all_goals exact ⟨_, _, rfl⟩

theorem revision5_remember_holds_windows (s : State) (input : Command) (gate : Gate)
    (duress : Bool) (delay : Nat) (held : WindowsHeld s)
    (early : s.armed = true → s.latest < s.deadline) :
    WindowsHeld (s.remember input gate duress delay).1 := by
  have reached : s.wall ≤ s.latest := Nat.le_max_right _ _
  unfold State.remember
  dsimp only [State.consume]
  split
  · exact held
  · intro row known spend opened selected
    simp only [List.mem_cons] at known
    rcases known with new | old
    · subst new; simp_all
    · have before := held row old spend opened selected
      have ahead := early before.1
      have capped : ∀ (moves : Prop) [Decidable moves] (cap : Nat),
          (if moves then max s.wall (min s.deadline cap) else s.deadline) ≤ max s.wall s.deadline := by
        intro moves _ cap
        split <;> omega
      have room : max s.wall s.deadline ≤ row.decidedAt + s.config.duressDelay := by omega
      exact ⟨before.1, Nat.le_trans (capped _ _) room⟩

/-- `DUR-13`: once armed, no holder decision moves `T` later. -/
theorem revision5_armed_cutoff_never_extends (s : State) (c : Candidate) (peer : Nat)
    (armed : s.armed = true) : (s.noteHolder c peer).deadline ≤ max s.deadline s.wall := by
  unfold State.noteHolder
  split
  · exact Nat.le_max_left _ _
  · dsimp only
    split
    · exact Nat.le_max_left _ _
    · omega

/-! ## Signing -/

/-- What a released commitment proves. The authorization is its own: the row holds this id, is due
now, and any resident transaction it replaces is a Refresh of the same ordered coins at a lower
fee, replaced by a Refresh. -/
theorem revision5_release_binds_one_commitment (s : State) (input : Command)
    (released : (s.release input).2.code = "release") :
    ∃ c ∈ s.candidates, c.admitted = true ∧ (c.id = input.id ∨ c.escape = input.id) ∧
      s.eligible c (c.escape == input.id) input.elapsed = true ∧ input.present = true ∧
      ∀ old, input.resident = some old →
        c.refresh = true ∧ old.refresh = true ∧ old.coins = c.coins ∧ old.fee < input.fee := by
  simp only [State.release, Id.run] at released
  split at released
  · rename_i c found
    have named := List.find?_some found
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at named
    split at released
    · split at released <;> simp [pure, State.observe] at released
    · rename_i ready
      split at released
      · simp [pure, State.observe] at released
      · split at released
        · simp [pure, State.observe] at released
        · split at released
          · simp [pure, State.observe] at released
          · rename_i replaced
            simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at ready
            refine ⟨c, List.mem_of_find?_eq_some found, named.1, named.2, ready.1, ready.2, ?_⟩
            intro old resident
            simpa [resident, Candidate.replaces, and_assoc] using replaced
  · simp [pure, State.observe] at released

/-- `DUR-8`, `DUR-20`, `DUR-31`: before `T` no partial, no handoff and no export of an Escape is
released, whatever has latched Lockdown. The premise `escape` says that no accepted spend has this
id, so the id can only name an Escape. -/
theorem revision5_no_escape_before_its_window (s : State) (input : Command)
    (early : s.wall < s.deadline)
    (escape : ∀ c ∈ s.candidates, c.admitted = true → c.id ≠ input.id) :
    (s.release input).2.code ≠ "release" ∧ (s.exportParent input).2.code ≠ "export" := by
  have waits : (s.release input).2.code ≠ "release" := by
    intro released
    obtain ⟨c, known, admitted, named, due, _⟩ :=
      revision5_release_binds_one_commitment s input released
    have own : (c.escape == input.id) = true :=
      beq_iff_eq.mpr (named.resolve_left (escape c known admitted))
    rw [own] at due
    simp only [State.eligible, Bool.and_eq_true, decide_eq_true_eq, ite_true] at due
    omega
  refine ⟨waits, ?_⟩
  simp [State.exportParent, waits, State.observe]

/-- Signing one commitment leaves nothing behind that could refuse another. -/
theorem revision5_release_leaves_no_trace (s : State) (input : Command) :
    (s.release input).1 = s := by
  unfold State.release
  simp only [Id.run]
  repeat' split
  all_goals rfl

/-- No state releases both a Hot spend or a Refresh and an Escape. -/
theorem revision5_branches_exclusive (s : State) (hot escape : Candidate) (first second : Nat)
    (due : s.eligible hot false first = true) : s.eligible escape true second = false := by
  cases locked : s.locked with
  | false => exact revision5_escape_requires_lockdown s escape second locked
  | true => simp [State.eligible, locked] at due

/-- No step takes a selected Escape's bound away. -/
theorem revision5_step_holds_windows (s : State) (input : Command) (held : WindowsHeld s) :
    WindowsHeld (step s input).1 := by
  have advanced : WindowsHeld (s.advance input.now) := by
    intro row known spend opened selected
    simp only [State.advance, List.mem_map, List.mem_filter] at known
    obtain ⟨old, ⟨resident, _⟩, same⟩ := known
    split at same <;> subst same <;> exact held old resident spend opened selected
  have early : (s.advance input.now).locked = false → (s.advance input.now).armed = true →
      (s.advance input.now).latest < (s.advance input.now).deadline := by
    intro free armed
    simp only [State.advance, State.latest, Bool.or_eq_false_iff, Bool.and_eq_false_iff]
      at free armed ⊢
    rcases free.2 with other | other
    · simp [armed] at other
    · have := of_decide_eq_false other
      omega
  unfold step
  dsimp only
  generalize s.advance input.now = t at advanced early ⊢
  have marked : ∀ (change : Candidate → Candidate),
      (∀ c, (change c).refresh = c.refresh ∧ (change c).opened = c.opened ∧
        (change c).duress = c.duress ∧ (change c).decidedAt = c.decidedAt) →
      WindowsHeld { t with candidates := t.candidates.map change } := by
    intro change quiet row known spend opened selected
    simp only [List.mem_map] at known
    obtain ⟨old, resident, same⟩ := known
    subst same
    obtain ⟨a, b, d, e⟩ := quiet old
    rw [e]
    exact advanced old resident (a ▸ spend) (b ▸ opened) (d ▸ selected)
  have admitted : WindowsHeld (t.admit input).1 := by
    unfold State.admit
    dsimp only
    split
    · exact advanced
    · rename_i passed
      have free : t.locked = false := by
        cases locked : t.locked with
        | false => rfl
        | true => simp [State.ingressGate, locked] at passed
      have charged : ∀ gate duress delay,
          WindowsHeld ((t.chargePin input).1.remember input gate duress delay).1 := by
        intro gate duress delay
        obtain ⟨failures, locked, same⟩ := revision5_pin_keeps_rows t input
        rw [same]
        exact revision5_remember_holds_windows _ _ _ _ _ advanced (early free)
      repeat' split
      all_goals first
        | exact revision5_remember_holds_windows _ _ _ _ _ advanced (early free)
        | (rename_i found; have := charged; rw [found] at this; exact this _ _ _)
  have received : WindowsHeld (t.receipt input).1 := by
    simp only [State.receipt, Id.run]
    split
    · exact advanced
    · rename_i passed
      have free : t.locked = false := by
        simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at passed
        exact passed.2
      split
      · split
        · rename_i c found
          have claimed : ∀ claims, WindowsHeld { t with
              candidates := t.candidates.map fun row =>
                if row.nonce == c.nonce then { c with alternateClaims := claims } else row } := by
            intro claims row known
            simp only [List.mem_map] at known
            obtain ⟨old, resident, same⟩ := known
            split at same
            · subst same; exact advanced c (List.mem_of_find?_eq_some found)
            · subst same; exact advanced old resident
          repeat' split
          all_goals first
            | exact advanced
            | exact claimed _
            | exact revision5_holder_holds_windows _ _ _ advanced (early free)
            | exact revision5_holder_holds_windows _ _ _ (claimed _) (early free)
        · split <;> exact advanced
      · exact advanced
  split
  case h_2 => exact admitted
  case h_3 => exact received
  case h_4 => dsimp only; rw [revision5_release_leaves_no_trace]; split <;> exact advanced
  case h_5 => simp only [State.exportParent]; split <;> exact advanced
  case h_6 =>
    simp only [State.channel, Id.run]
    repeat' split
    all_goals exact advanced
  case h_7 => exact marked _ fun c => by split <;> exact ⟨rfl, rfl, rfl, rfl⟩
  case h_8 => exact marked _ fun c => by split <;> exact ⟨rfl, rfl, rfl, rfl⟩
  all_goals first | exact advanced | exact held

/-- Over any run of steps from a state without rows, a selected Escape keeps its bound. -/
theorem revision5_windows_held (s : State) (inputs : List Command) (fresh : s.candidates = []) :
    WindowsHeld (inputs.foldl (fun state input => (step state input).1) s) := by
  have start : WindowsHeld s := by intro row known; simp [fresh] at known
  clear fresh
  induction inputs generalizing s with
  | nil => exact start
  | cons input rest ih => exact ih _ (revision5_step_holds_windows s input start)

/-! ## The Hot window (`POL-16`, `POL-19`) -/

/-- Whatever ends an admission, its relay bit is the deciding gate's own flag. -/
theorem revision5_remember_answers_by_gate (s : State) (input : Command) (gate : Gate)
    (duress : Bool) (delay : Nat) :
    (s.remember input gate duress delay).2.relay = gate.propagates input.refresh ∧
      (s.remember input gate duress delay).2.code = gate.code := by
  cases repeated : gate == .repeated <;> cases accepted : gate == .accepted <;>
    cases quiet : (input.refresh || !gate.stages) <;>
      simp [State.remember, State.observe, repeated, accepted, quiet]

theorem revision5_holder_keeps_ledger (s : State) (c : Candidate) (peer : Nat) :
    (s.noteHolder c peer).charges = s.charges ∧ (s.noteHolder c peer).config = s.config := by
  unfold State.noteHolder
  split <;> exact ⟨rfl, rfl⟩

theorem revision5_receipt_keeps_ledger (s : State) (input : Command) :
    (s.receipt input).1.charges = s.charges ∧ (s.receipt input).1.config = s.config := by
  simp only [State.receipt, Id.run]
  repeat' split
  all_goals first | exact ⟨rfl, rfl⟩ | exact revision5_holder_keeps_ledger _ _ _

theorem revision5_pin_keeps_ledger (s : State) (input : Command) :
    (s.chargePin input).1.charges = s.charges ∧ (s.chargePin input).1.config = s.config := by
  unfold State.chargePin
  repeat' split
  all_goals exact ⟨rfl, rfl⟩

theorem revision5_remember_charges (s : State) (input : Command) (gate : Gate) (duress : Bool)
    (delay : Nat) : (s.remember input gate duress delay).1.charges = s.charged input gate := by
  cases accepted : gate == .accepted <;> cases quiet : (input.refresh || !gate.stages) <;>
    simp_all [State.remember, State.charged]

/-- A Hot spend is accepted only while the live charges leave room for it. -/
theorem revision5_accepted_spend_fits (s : State) (input : Command)
    (accepted : s.ruleSpend input = .accepted) :
    hotTotal (s.liveCharges input) + input.hotCharge ≤ s.config.hotMaxWindow := by
  simp only [State.ruleSpend] at accepted
  repeat' split at accepted
  all_goals first
    | contradiction
    | (rename_i fits _ _ _ _ _ _ _ _ _
       simp_all
       done)
    | (simp_all; omega)

/-- An admission books a charge only for an accepted Hot spend, which then stays within the limit. -/
theorem revision5_admission_charges (s : State) (input : Command) :
    (s.admit input).1.charges = s.charges ∨ ((s.admit input).2.code = "accepted" ∧
      (s.admit input).1.charges =
        ⟨input.id, input.hotCharge, input.elapsed, input.expiry, false⟩ :: s.liveCharges input ∧
      hotTotal (s.admit input).1.charges ≤ s.config.hotMaxWindow) := by
  -- Every branch ends in one gate. Only an accepted Spend charges.
  have ruled : ∀ (u : State) (gate : Gate) (duress : Bool) (delay : Nat),
      u.charges = s.charges → u.config = s.config →
      (gate = .accepted → input.refresh = false → u.ruleSpend input = .accepted) →
      (u.remember input gate duress delay).1.charges = s.charges ∨
        ((u.remember input gate duress delay).2.code = "accepted" ∧
          (u.remember input gate duress delay).1.charges =
            ⟨input.id, input.hotCharge, input.elapsed, input.expiry, false⟩ :: s.liveCharges input ∧
          hotTotal (u.remember input gate duress delay).1.charges ≤ s.config.hotMaxWindow) := by
    intro u gate duress delay same limits rule
    rw [revision5_remember_charges, (revision5_remember_answers_by_gate u input gate duress delay).2]
    cases spend : input.refresh
    · by_cases accepted : gate = .accepted
      · right
        have fits := revision5_accepted_spend_fits u input (rule accepted spend)
        have live : u.liveCharges input = s.liveCharges input := by
          simp only [State.liveCharges, same, limits]
        rw [live, limits] at fits
        subst accepted
        refine ⟨rfl, by simp [State.charged, spend, live], ?_⟩
        simp only [State.charged, spend, live, Bool.false_or, bne_self_eq_false,
          Bool.false_eq_true, ite_false, hotTotal, List.map_cons, List.sum_cons] at fits ⊢
        omega
      · left
        simp [State.charged, accepted, same]
    · left
      simp [State.charged, spend, same]
  have pin := revision5_pin_keeps_ledger s input
  unfold State.admit
  dsimp only
  split
  · exact .inl rfl
  · split
    · rename_i gate entered
      refine ruled s gate _ _ rfl rfl fun accepted _ => ?_
      subst accepted
      simp only [State.entryGate] at entered
      repeat' split at entered
      all_goals simp at entered
    · split
      · rename_i gate late
        refine ruled s gate _ _ rfl rfl fun accepted _ => ?_
        subst accepted
        simp only [State.lateGate] at late
        repeat' split at late
        all_goals simp at late
      · split
        · rename_i refresh
          exact ruled s _ _ _ rfl rfl fun _ spend => by simp [spend] at refresh
        · split
          · rename_i charged gate delay found
            rw [found] at pin
            refine ruled charged gate _ _ pin.1 pin.2
              fun accepted _ => ?_
            subst accepted
            simp only [State.chargePin] at found
            repeat' split at found
            all_goals simp at found
          · rename_i charged delay found
            rw [found] at pin
            exact ruled charged _ _ _ pin.1 pin.2
              fun accepted _ => accepted

/-- `POL-18`: the clock refunds a charge only while this guardian has not exposed it, past its own
expiry, and once its spend has left the registry. -/
theorem revision5_refund_is_unexposed (s : State) (now : Nat) (c : Charge) (known : c ∈ s.charges) :
    c ∈ (s.advance now).charges ∨ (c.exposed = false ∧ c.expiry < now ∧
      ∀ row ∈ (s.advance now).candidates, row.admitted = true → row.id ≠ c.id) := by
  cases gone : c.refundable now (s.advance now).candidates with
  | false => exact .inl (List.mem_filter.mpr ⟨known, congrArg not gone⟩)
  | true =>
    right
    simp only [Charge.refundable, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq,
      List.any_eq_false] at gone
    refine ⟨gone.1.1, gone.1.2, fun row resident held same => gone.2 row resident ?_⟩
    simp [held, same]

/-- What every step does to the ledger once its clock has made the refunds. An accepted Hot spend
drops only charges whose monotonic window and wall expiry are both past and then stays within the
limit. A release marks its own charge. Nothing else touches it. -/
theorem revision5_hot_window (s : State) (input : Command) :
    let t := s.advance input.now
    (step s input).1.charges = s.charges ∨ (step s input).1.charges = t.charges ∨
      ((step s input).2.code = "release" ∧
        (step s input).1.charges = (t.expose input.id).charges) ∨
      ((step s input).2.code = "accepted" ∧
        (step s input).1.charges =
          ⟨input.id, input.hotCharge, input.elapsed, input.expiry, false⟩ :: t.liveCharges input ∧
        (∀ c ∈ t.charges, c ∈ (step s input).1.charges ∨
          (c.reservedAt + 1000 * s.config.hotWindow < input.elapsed ∧ c.expiry < input.now)) ∧
        hotTotal (step s input).1.charges ≤ s.config.hotMaxWindow) := by
  intro t
  unfold step
  dsimp only
  split
  case h_2 =>
    rcases revision5_admission_charges t input with same | ⟨code, charges, bound⟩
    · exact .inr (.inl same)
    · refine .inr (.inr (.inr ⟨code, charges, fun c known => ?_, bound⟩))
      rw [charges]
      by_cases live : c.live s.config.hotWindow input = true
      · exact .inl (List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨known, live⟩))
      · right
        simp only [Charge.live, Bool.or_eq_true, decide_eq_true_eq, not_or, Nat.not_le] at live
        exact live
  case h_4 =>
    right
    dsimp only
    rw [revision5_release_leaves_no_trace]
    split
    · rename_i released
      exact .inr (.inl ⟨by simpa using released, rfl⟩)
    · exact .inl rfl
  case h_12 => exact .inl rfl
  all_goals right; left
  case h_3 => exact (revision5_receipt_keeps_ledger _ _).1
  case h_5 => simp only [State.exportParent]; split <;> rfl
  case h_6 =>
    simp only [State.channel, Id.run]
    repeat' split
    all_goals rfl
  all_goals rfl

theorem revision5_step_keeps_config (s : State) (input : Command) :
    (step s input).1.config = s.config := by
  have kept : ∀ (u : State) (gate : Gate) (duress : Bool) (delay : Nat),
      (u.remember input gate duress delay).1.config = u.config := by
    intro u gate duress delay
    cases accepted : gate == .accepted <;> cases quiet : (input.refresh || !gate.stages) <;>
      simp [State.remember, accepted, quiet]
  have pin := (revision5_pin_keeps_ledger (s.advance input.now) input).2
  unfold step
  dsimp only
  split
  case h_2 =>
    unfold State.admit
    dsimp only
    repeat' split
    all_goals first
      | rfl
      | exact kept _ _ _ _
      | (rename_i found; rw [found] at pin; exact (kept _ _ _ _).trans pin)
  case h_3 => exact (revision5_receipt_keeps_ledger _ _).2
  case h_4 => dsimp only; rw [revision5_release_leaves_no_trace]; split <;> rfl
  case h_5 => simp only [State.exportParent]; split <;> rfl
  case h_6 =>
    simp only [State.channel, Id.run]
    repeat' split
    all_goals rfl
  all_goals rfl

private theorem filtered_total (charges : List Charge) (keep : Charge → Bool) :
    hotTotal (charges.filter keep) ≤ hotTotal charges := by
  induction charges with
  | nil => exact Nat.le_refl _
  | cons c rest ih =>
    cases kept : keep c <;> simp [hotTotal, kept] at ih ⊢ <;> omega

private theorem exposed_total (charges : List Charge) (id : String) :
    hotTotal (charges.map fun r => if r.id == id then { r with exposed := true } else r) =
      hotTotal charges := by
  simp only [hotTotal, List.map_map]
  congr 1
  refine List.map_congr_left fun r _ => ?_
  dsimp only [Function.comp]
  split <;> rfl

/-- Over any run of steps the booked charges stay within the window limit. -/
theorem revision5_hot_window_bound (s : State) (inputs : List Command)
    (bounded : hotTotal s.charges ≤ s.config.hotMaxWindow) :
    hotTotal (inputs.foldl (fun state input => (step state input).1) s).charges ≤
      s.config.hotMaxWindow := by
  induction inputs generalizing s with
  | nil => exact bounded
  | cons input rest ih =>
    have next : hotTotal (step s input).1.charges ≤ (step s input).1.config.hotMaxWindow := by
      rw [revision5_step_keeps_config]
      have refunded : hotTotal (s.advance input.now).charges ≤ s.config.hotMaxWindow :=
        Nat.le_trans (filtered_total _ _) bounded
      rcases revision5_hot_window s input with same | same | ⟨_, same⟩ | ⟨_, _, _, fits⟩
      · rw [same]; exact bounded
      · rw [same]; exact refunded
      · rw [same]; exact Nat.le_trans (Nat.le_of_eq (exposed_total _ _)) refunded
      · exact fits
    have result := ih (step s input).1 next
    rw [revision5_step_keeps_config] at result
    exact result

/-! ## Admission outcomes -/

/-- Only the gates `SPN-5` and `SPN-19` name may relay a Spend. -/
theorem revision5_spend_relay_gates (gate : Gate) (relayed : gate.propagates false = true) :
    gate = .horizon ∨ gate.stages = true := by
  cases gate <;> simp_all [Gate.propagates, Gate.stages]

/-- A holder always relays the Carrier it holds. -/
theorem revision5_staged_gates_relay (gate : Gate) (staged : gate.stages = true) :
    gate.propagates false = true := by
  simp [Gate.propagates, staged]

/-- A policy refusal of the Spend or of its Escape is neither relayed nor staged. -/
theorem revision5_policy_refusal_private (s : State) (input : Command) (gate : Gate)
    (duress : Bool) (delay : Nat)
    (policy : gate = .malformed ∨ gate = .oversize ∨ gate = .coverage ∨
      (∃ reason, gate = .escapeViolation reason) ∨
      ∃ reason, reason ≠ .hotBudget ∧ gate = .violation reason) :
    (s.remember input gate duress delay).2.relay = false ∧
      (s.remember input gate duress delay).1.candidates = s.candidates := by
  have quiet : gate.stages = false ∧ gate ≠ .accepted ∧ ∀ refresh, gate.propagates refresh = false := by
    rcases policy with h | h | h | ⟨reason, h⟩ | ⟨reason, other, h⟩ <;> subst h
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
    · refine ⟨?_, by simp, ?_⟩
      · cases reason <;> first | rfl | exact absurd rfl other
      · intro r
        cases r <;> cases reason <;> first | rfl | exact absurd rfl other
  obtain ⟨unstaged, unaccepted, unrelayed⟩ := quiet
  simp [State.remember, unstaged, unaccepted, unrelayed]

/-- `SPN-23`: a Spend refused at gate 13, 14 or 16 names its pair only when its exact key is retained,
and keeps its own Duress bit either way. -/
theorem revision5_early_refusal_names_only_a_retained_pair (s : State) (input : Command) (gate : Gate)
    (duress : Bool) (delay : Nat) (spend : input.refresh = false)
    (early : gate = .lateExpiry ∨ gate = .lateHorizon ∨ gate = .pinBudget ∨ gate = .pin) :
    ∃ c, (s.remember input gate duress delay).1.candidates = c :: s.candidates ∧ c.duress = duress ∧
      (c.id, c.escape) = if s.retained input then (input.id, input.escape) else ("", "") := by
  rcases early with h | h | h | h <;> subst h <;> cases known : s.retained input <;>
    simp_all [State.remember, State.retained, Gate.stages, Gate.precedesLookup]

/-- A relayed admission passed every gate that leaves the nonce unused, and the gate that
answered it is one that may relay. -/
theorem revision5_admission_relay (s : State) (input : Command)
    (relayed : (s.admit input).2.relay = true) :
    s.ingressGate input = "ok" ∧ ∃ gate : Gate,
      gate.propagates input.refresh = true ∧ (s.admit input).2.code = gate.code := by
  cases passed : s.ingressGate input == "ok" with
  | false =>
    have refused : (s.ingressGate input != "ok") = true := by simp [bne, passed]
    simp [State.admit, refused, State.observe] at relayed
  | true =>
    have open_ : (s.ingressGate input != "ok") = false := by simp [bne, passed]
    have ruled : ∃ state gate duress delay,
        s.admit input = State.remember state input gate duress delay := by
      simp only [State.admit, open_]
      repeat' split
      all_goals first | contradiction | exact ⟨_, _, _, _, rfl⟩
    obtain ⟨state, gate, duress, delay, same⟩ := ruled
    have answer := revision5_remember_answers_by_gate state input gate duress delay
    rw [same] at relayed ⊢
    exact ⟨by simpa using passed, gate, answer.1 ▸ relayed, answer.2⟩

/-- End to end: a Spend with a policy violation gets that violation as its answer, reaches no
peer and leaves this node outside the Carrier's holder set. -/
theorem revision5_violating_spend_stays_local (s : State) (input : Command) (reason : Violation)
    (policy : reason ≠ .hotBudget) (spend : input.refresh = false)
    (passed : s.ingressGate input = "ok") (entered : s.entryGate input = none)
    (timely : s.lateGate input = none) (unlocked : s.pinLockedUntil ≤ input.elapsed / 1000)
    (pin : input.pin ≠ 0) (decoded : input.malformed = false) (fresh : s.retained input = false)
    (evidence : input.present = true) (violated : input.violation s.config = some reason) :
    (s.admit input).2.code = reason.code ∧ (s.admit input).2.relay = false ∧
      (s.admit input).1.candidates = s.candidates := by
  have charge : s.chargePin input = (s, none, 0) := by
    simp [State.chargePin, Nat.not_lt.mpr unlocked, pin]
  have ruled : s.ruleSpend input = .violation reason := by
    simp [State.ruleSpend, decoded, fresh, evidence, violated]
  have result : s.admit input = s.remember input (.violation reason) (input.pin == 2) := by
    simp [State.admit, passed, entered, timely, spend, charge, ruled]
  rw [result]
  have hidden := revision5_policy_refusal_private s input (.violation reason) (input.pin == 2) 0
    (.inr (.inr (.inr (.inr ⟨reason, policy, rfl⟩))))
  exact ⟨(revision5_remember_answers_by_gate s input _ _ 0).2, hidden⟩

/-- The first violation of a decodable, fresh Spend is the one the caller is told. -/
theorem revision5_violation_preserved (s : State) (input : Command) (reason : Violation)
    (decoded : input.malformed = false) (fresh : s.retained input = false)
    (evidence : input.present = true) (violated : input.violation s.config = some reason) :
    s.ruleSpend input = .violation reason ∧ (Gate.violation reason).code = reason.code := by
  simp [State.ruleSpend, decoded, fresh, evidence, violated, Gate.code]

/-- A check before the Hot cap hides the cap, and the cap hides every later check (`SPN-26`). -/
theorem revision5_violation_order (input : Command) (cfg : Config) (reason : Violation) :
    (input.early = some reason → input.violation cfg = some reason) ∧
      (input.early = none → cfg.hotMaxTx < input.hotCharge → input.violation cfg = some .hotBudget) := by
  constructor
  · intro first
    simp [Command.violation, first]
  · intro first over
    simp [Command.violation, first, over]

/-- The retained acceptance key answers before backend evidence and policy are read again. -/
theorem revision5_retained_key_repeats (s : State) (input : Command)
    (decoded : input.malformed = false) (known : s.retained input = true) :
    s.ruleSpend input = .repeated := by
  simp [State.ruleSpend, decoded, known]

/-- A repeated acceptance answers with the first one verbatim, charges nothing and is relayed. -/
theorem revision5_repeat_is_verbatim (s : State) (input : Command) (first : Acceptance)
    (duress : Bool) (delay : Nat) (known : s.acceptance input = some first) :
    let result := s.remember input .repeated duress delay
    result.2.firstSeen = first.firstSeen ∧ result.2.remaining = first.remaining ∧
      result.2.relay = true ∧ result.1.charges = s.charges := by
  cases kind : input.refresh <;>
    simp [State.remember, State.observe, State.charged, Gate.stages, Gate.propagates, known, kind]

/-- An acceptance is retained under its key, so the same request under a new nonce repeats it. -/
theorem revision5_acceptance_retained (s : State) (input : Command) (duress : Bool) (delay : Nat)
    (keyed : input.key.isEmpty = false) :
    (s.remember input .accepted duress delay).1.retained input = true := by
  cases known : s.acceptances.any (·.key == input.key) <;>
    simp [State.remember, State.retained, keyed, known]

/-- An export stays strictly after the concealment horizon and inside the Escape window. -/
theorem revision5_export_window (s : State) (input : Command)
    (exported : (s.exportParent input).2.code = "export") :
    s.armed = true ∧ s.deadline + s.config.deliveryHorizon < s.wall ∧
      s.wall ≤ s.deadline + s.config.slack := by
  unfold State.exportParent at exported
  dsimp only at exported
  split at exported
  · rename_i allowed
    have window : s.exportWindow = true := by
      simp only [Bool.and_eq_true] at allowed
      exact allowed.1.2
    simpa [State.exportWindow, and_assoc] using window
  · simp [State.observe] at exported

end PolicyProofs
