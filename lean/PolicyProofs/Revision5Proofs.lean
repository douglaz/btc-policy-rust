import PolicyCore.Revision5

namespace PolicyProofs

open PolicyCore.Revision5

/-! What the selections without a branch compute. -/
theorem either_eq (a b : Bool) : either a b = (a || b) := by cases a <;> cases b <;> rfl
theorem pick_eq (bit : Bool) (yes no : Nat) : pick bit yes no = if bit then yes else no := by
  cases bit
  · show 0 * yes + 1 * no = no; omega
  · show 1 * yes + 0 * no = yes; omega
theorem lowered_eq (start : Nat) (bit same : Bool) (firstSeen : Nat) :
    lowered start bit same firstSeen = if bit && same then min start firstSeen else start := by
  cases bit <;> cases same <;> simp [lowered, pick_eq] <;> split <;> omega

private theorem marks_eq {α : Type} (bit same : α → Bool) (rows : List α) (start : Bool) :
    rows.foldl (fun found row => found ||| ((bit row).toUInt8 &&& (same row).toUInt8)) start.toUInt8 =
      (start || rows.any fun row => bit row && same row).toUInt8 := by
  induction rows generalizing start with
  | nil => simp
  | cons row rest ih =>
    have joined : start.toUInt8 ||| ((bit row).toUInt8 &&& (same row).toUInt8) =
        (start || (bit row && same row)).toUInt8 := by
      cases start <;> cases bit row <;> cases same row <;> rfl
    rw [List.foldl_cons, joined, ih, List.any_cons, Bool.or_assoc]

/-- `DUR-5`: the pair's bit is the OR over every record of the commitment, wherever it stands. -/
theorem revision5_pair_bit_reads_every_record (s : State) (c : Candidate) :
    s.pairDuress c = ((c.duress || s.candidates.any fun row =>
      row.duress && !row.refresh && !c.id.isEmpty && row.id == c.id) ||
        s.consumed.any fun row => row.intent.duress && !c.id.isEmpty && row.intent.id == c.id) := by
  unfold State.pairDuress
  dsimp only
  rw [marks_eq (·.duress) (fun row : Candidate => !row.refresh && !c.id.isEmpty && row.id == c.id),
    marks_eq (·.intent.duress) (fun row : Consumed => !c.id.isEmpty && row.intent.id == c.id)]
  simp only [← Bool.and_assoc]
  generalize (_ || _ : Bool) = bit
  cases bit <;> rfl

/-- `DUR-13`: the start of a decision is the earliest first sight among the marked records of its
Spend, and the latest time read if there is none. -/
theorem revision5_deadline_reads_every_record (s : State) (c : Candidate) :
    s.computeDeadline c =
      let start := s.candidates.foldl (fun start row =>
        if row.own && (row.nonce == c.nonce || (!c.id.isEmpty && row.id == c.id))
        then min start row.firstSeen else start) s.latest
      let start := s.consumed.foldl (fun start row =>
        if row.intent.duress && (row.nonce == c.nonce || (!c.id.isEmpty && row.intent.id == c.id))
        then min start row.intent.firstSeen else start) start
      max s.wall (s.candidates.foldl (fun limit row =>
        if row.admitted && !row.refresh && !row.broadcast && s.latest ≤ row.close s.config
        then min limit (row.fireAt - s.config.epsilon) else limit) (start + s.config.duressDelay)) := by
  simp only [State.computeDeadline, lowered_eq]

section
variable (s : State) (input other : Command) (gate : Gate) (endsAt : Nat) (intent : Intent) (nonce id escape : String)

/-! Taking a nonce and ending its ruling change the nonce log and its high-water, and nothing else. -/
@[simp] private theorem consume_config : (s.consume input endsAt intent).config = s.config := rfl
@[simp] private theorem consume_wall : (s.consume input endsAt intent).wall = s.wall := rfl
@[simp] private theorem consume_candidates :
    (s.consume input endsAt intent).candidates = s.candidates := rfl
@[simp] private theorem consume_charges :
    (s.consume input endsAt intent).charges = s.charges := rfl
@[simp] private theorem finish_config : (s.finish nonce id escape).config = s.config := rfl
@[simp] private theorem finish_candidates :
    (s.finish nonce id escape).candidates = s.candidates := rfl
@[simp] private theorem finish_charges : (s.finish nonce id escape).charges = s.charges := rfl
@[simp] private theorem finish_acceptances :
    (s.finish nonce id escape).acceptances = s.acceptances := rfl
@[simp] private theorem finish_history : (s.finish nonce id escape).history = s.history := rfl
@[simp] private theorem finish_acceptance :
    (s.finish nonce id escape).acceptance other = s.acceptance other := rfl
@[simp] private theorem finish_liveCharges :
    (s.finish nonce id escape).liveCharges other = s.liveCharges other := rfl

/-! The charge of the history changes nothing else. -/
@[simp] private theorem record_config : (s.record input gate).config = s.config := rfl
@[simp] private theorem record_candidates : (s.record input gate).candidates = s.candidates := rfl
@[simp] private theorem record_charges : (s.record input gate).charges = s.charges := rfl
@[simp] private theorem record_acceptances : (s.record input gate).acceptances = s.acceptances := rfl
@[simp] private theorem record_acceptance :
    (s.record input gate).acceptance other = s.acceptance other := rfl
@[simp] private theorem record_liveCharges :
    (s.record input gate).liveCharges other = s.liveCharges other := rfl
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

/-- `DUR-11`: an armed guardian releases no Hot spend. Of a Refresh, the due test does not read the arm. -/
theorem revision5_armed_blocks_hot (s : State) (c : Candidate) (elapsed : Nat) :
    (s.armed = true → c.refresh = false → s.eligible c false elapsed = false) ∧
      (c.refresh = true → ∀ armed deadline,
        { s with armed, deadline }.eligible c false elapsed = s.eligible c false elapsed) := by
  constructor
  · intro armed hot
    simp [State.eligible, armed, hot]
  · intro refresh armed deadline
    simp [State.eligible, State.closeRead, State.closesAt, State.refreshBlocked, State.pending, refresh]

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
  exact ⟨c, ⟨known, by simp [kept]⟩, by simp [kept, still]⟩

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
    dsimp only
    omega
  | false =>
    simp only [held, Bool.false_eq_true, ite_false] at same
    subst same
    simp only [held, Bool.false_or, decide_eq_true_eq] at stays
    exact .inr ⟨rfl, stays⟩

/-- `SPN-41`: once the window of an armed node has closed, no later state sends the Escape of a pair
that a decision had opened or selected by then, whatever a later decision does to `T`. -/
theorem revision5_a_closed_window_stays_closed (s : State) (c : Candidate) (now : Nat)
    (armed : s.armed = true) (over : s.deadline + s.config.slack < max s.highWater now)
    (kept : c ∈ (s.advance now).candidates) (decided : c.decided = true) :
    c.closed = true ∧ ∀ (later : State) (elapsed : Nat), later.eligible c true elapsed = false := by
  have closed : c.closed = true := by
    simp only [State.advance, List.mem_map] at kept
    obtain ⟨old, _, same⟩ := kept
    split at same <;> subst same <;> simp_all [Candidate.decided]
  exact ⟨closed, fun later elapsed => by simp [State.eligible, closed]⟩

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
  have lowered : ∀ {α : Type} (rows : List α) (pick : α → Bool) (value : α → Nat)
      (start : Nat), rows.foldl (fun least row =>
        if pick row then min least (value row) else least) start ≤ start := by
    intro _ rows pick value
    induction rows with
    | nil => intro start; exact Nat.le_refl _
    | cons row rest ih =>
      intro start
      refine Nat.le_trans (ih _) ?_
      dsimp only
      split <;> omega
  rw [revision5_deadline_reads_every_record]
  dsimp only
  refine Nat.max_le.mpr ⟨Nat.le_trans (Nat.le_max_right _ _) (Nat.le_add_right _ _), ?_⟩
  exact Nat.le_trans (lowered _ _ _ _) (Nat.add_le_add_right
    (Nat.le_trans (lowered _ _ _ _) (lowered _ _ _ _)) _)

/-- `DUR-20`: every decision, one after the cutoff too, leaves each selected Escape a bound that its
window does not pass. -/
theorem revision5_holder_holds_windows (s : State) (c : Candidate) (peer : Nat)
    (held : WindowsHeld s) : WindowsHeld (s.noteHolder c peer) := by
  have reached : s.wall ≤ s.latest := Nat.le_max_right _ _
  have computed := revision5_computed_deadline_bound s c
  unfold State.noteHolder
  simp only [either_eq, pick_eq]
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
        simp only [quorum, decide_true, Bool.true_or, Bool.not_true, ite_true,
          Bool.false_eq_true, ite_false, true_and]
        simp only [quorum, armed, decide_true, ite_true, Bool.true_and, Bool.and_true] at same
        split at same
        · subst same; dsimp only; omega
        · split at same
          · subst same; dsimp only; omega
          · split at same
            · subst same; dsimp only; omega
            · rename_i still
              subst same
              have := (before spend opened selected).2
              simp [Candidate.decided, spend, opened] at still
              omega
      | false =>
        have unselected : old.refresh = false → old.opened = true → old.duress = false := by
          intro a b
          cases d : old.duress with
          | false => rfl
          | true => simp [armed] at before; exact absurd d (by simp [before a b])
        simp only [quorum, decide_true, Bool.false_or, Bool.not_true,
          Bool.false_eq_true, ite_true, ite_false]
        simp only [quorum, armed, decide_true, ite_true, Bool.true_and, Bool.and_false,
          Bool.false_and, Bool.false_eq_true, ite_false] at same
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
              rw [revision5_pair_bit_reads_every_record] at shared
              simp only [Bool.or_eq_false_iff, List.any_eq_false] at shared
              cases already : old.opened with
              | true => simp [unselected spend already] at selected
              | false =>
                have := shared.1.2 old resident
                simp_all
          · subst same
            simp [unselected spend opened] at selected
    · simp only [quorum, decide_false, Bool.not_false, ite_true, ite_false]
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

/-- What `arm` and `admit` do to the state before they settle a gate: they write the nonce log and
the PIN budget. -/
def Noted (s u : State) : Prop :=
  ∃ water rows failures until_, u =
    { s with highWater := water, consumed := rows, pinFailures := failures, pinLockedUntil := until_ }

/-- The two ways in which a step on one request ends. It leaves without a relay, or it settles one
gate, and it accepts a Spend only for the reason `accepts`. -/
def Settled (s : State) (input : Command) (accepts : Prop) (result : State × Reply) : Prop :=
  ∃ u, Noted s u ∧ ((result.1 = u ∧ result.2.relay = false ∧ result.2.code ≠ "accepted") ∨
    ∃ gate row delay, result = u.remember input gate row delay ∧
      (gate = .accepted → input.refresh = false → accepts))

private theorem ingress_never_accepts (s : State) (input : Command) (first : Bool) :
    s.ingressGate input first ≠ "accepted" := by
  unfold State.ingressGate
  dsimp only
  repeat' split
  all_goals decide

private theorem entry_never_accepts (s : State) (input : Command) :
    s.entryGate input ≠ some .accepted := by
  unfold State.entryGate
  repeat' split
  all_goals simp

private theorem late_never_accepts (s : State) (input : Command) :
    s.lateGate input ≠ some .accepted := by
  unfold State.lateGate
  repeat' split
  all_goals simp

private theorem pin_never_accepts (s : State) (input : Command) :
    (s.chargePin input).2.1 ≠ some .accepted := by
  unfold State.chargePin
  repeat' split
  all_goals simp

theorem revision5_arm_settles (s : State) (input : Command) : Settled s input False (s.arm input) := by
  have noted : ∀ intent, Noted s (s.consume input
      (input.elapsed + 1000 * (input.expiry - s.wall)) intent) := fun _ => ⟨_, _, _, _, rfl⟩
  unfold State.arm
  dsimp only
  split
  · exact ⟨s, ⟨_, _, _, _, rfl⟩, .inl ⟨rfl, rfl, ingress_never_accepts s input false⟩⟩
  · split
    · rename_i gate entered
      exact ⟨_, noted _, .inr ⟨_, _, _, rfl, fun same => by
        subst same; exact absurd entered (entry_never_accepts s input)⟩⟩
    · split
      · rename_i gate late
        exact ⟨_, noted _, .inr ⟨_, _, _, rfl, fun same => by
          subst same; exact absurd late (late_never_accepts _ input)⟩⟩
      · generalize held : s.consume input _ _ = t
        obtain ⟨failures, until_, pinned⟩ := revision5_pin_keeps_rows t input
        have charged : Noted s (t.chargePin input).1 := by
          rw [pinned, ← held]; exact ⟨_, _, _, _, rfl⟩
        have refused := pin_never_accepts t input
        split
        · rename_i after gate delay found
          rw [found] at charged refused
          exact ⟨after, charged, .inr ⟨_, _, _, rfl, fun same => absurd (congrArg some same) refused⟩⟩
        · rename_i after delay found
          rw [found] at charged
          exact ⟨after, charged, .inl ⟨rfl, rfl, by simp [State.observe]⟩⟩

theorem revision5_admit_settles (s : State) (input : Command) :
    Settled s input (s.ruleSpend input = .accepted) (s.admit input) := by
  unfold State.admit
  dsimp only
  split
  · rename_i refresh
    split
    · exact ⟨s, ⟨_, _, _, _, rfl⟩, .inl ⟨rfl, rfl, ingress_never_accepts s input false⟩⟩
    · exact ⟨_, ⟨_, _, _, _, rfl⟩, .inr ⟨_, _, _, rfl, fun _ spend => by simp [spend] at refresh⟩⟩
  · split
    · exact ⟨s, ⟨_, _, _, _, rfl⟩, .inl ⟨rfl, rfl, by simp [State.observe]⟩⟩
    · split
      · exact ⟨_, ⟨_, _, _, _, rfl⟩, .inl ⟨rfl, rfl, by simp [State.observe]⟩⟩
      · refine ⟨s, ⟨_, _, _, _, rfl⟩, .inr ⟨_, _, _, rfl, fun accepted _ => ?_⟩⟩
        cases late : s.lateGate input with
        | none => simpa [late] using accepted
        | some gate =>
          simp only [late, Option.getD_some] at accepted
          exact absurd (accepted ▸ late) (late_never_accepts s input)

theorem revision5_remember_holds_windows (s : State) (input : Command) (gate : Gate)
    (row : Consumed) (delay : Nat) (held : WindowsHeld s)
    (early : s.armed = true → s.latest < s.deadline) :
    WindowsHeld (s.remember input gate row delay).1 := by
  have reached : s.wall ≤ s.latest := Nat.le_max_right _ _
  unfold State.remember
  dsimp only [State.finish]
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
  simp only [pick_eq, armed, ite_true]
  split
  · exact Nat.le_max_left _ _
  · dsimp only
    split
    · exact Nat.le_max_left _ _
    · omega

/-- `NCH-29`, `SPN-23`: Lockdown ends no decision that is still due. A receipt that completes the
quorum of a resident Carrier counts there as anywhere, unless the node is poisoned, and it releases
nothing Hot. -/
theorem revision5_lockdown_ends_no_pending_decision (s : State) (input : Command) (c : Candidate)
    (peer : Nat) (locked : s.locked = true) (whole : s.poisoned = false)
    (current : input.outerStale = false) (sender : input.peer = some peer)
    (staged : s.candidates.find? (fun c => c.nonce == input.nonce) = some c)
    (waits : c.refresh = false ∧ c.opened = false ∧ c.holders.contains peer = false)
    (exact : input.expiry = c.expiry ∧ c.signature = input.signature)
    (timely : s.wall < c.expiry ∧ input.elapsed < c.endsAt)
    (quorum : s.config.threshold ≤ c.holders.length + 1) :
    (s.receipt input).1 = s.noteHolder c peer ∧ (s.receipt input).2.code = "decided" ∧
      ∀ row elapsed, (s.receipt input).1.eligible row false elapsed = false := by
  have kept : (s.noteHolder c peer).locked = true := by
    unfold State.noteHolder
    split <;> simp [locked]
  have counted : (s.receipt input).1 = s.noteHolder c peer ∧ (s.receipt input).2.code = "decided" := by
    have wall := Nat.not_le.mpr timely.1
    have elapsed := Nat.not_le.mpr timely.2
    have holder : peer ∉ c.holders := by simpa using waits.2.2
    simp [State.receipt, Id.run, State.observe, whole, current, sender, staged, waits.1, waits.2.1,
      holder, exact.1, exact.2, wall, elapsed, quorum]
    exact ⟨rfl, rfl⟩
  refine ⟨counted.1, counted.2, fun row elapsed => ?_⟩
  rw [counted.1]
  simp [State.eligible, kept]

/-- `DUR-9`: a poisoned node decides nothing, whatever a receipt says. -/
theorem revision5_a_poisoned_node_counts_no_holder (s : State) (input : Command)
    (poisoned : s.poisoned = true) : (s.receipt input).1 = s := by
  simp [State.receipt, Id.run, poisoned]
  rfl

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
  have settled : ∀ accepts result, Settled t input accepts result → t.locked = false ∨ result.1.candidates =
      t.candidates ∧ result.1.armed = t.armed ∧ result.1.deadline = t.deadline ∧
      result.1.config = t.config → WindowsHeld result.1 := by
    intro _ result shape free
    rcases free with free | ⟨rows, armed, deadline, config⟩
    · obtain ⟨u, ⟨_, _, _, _, same⟩, ⟨quiet, _⟩ | ⟨gate, row, delay, ruled, _⟩⟩ := shape
      · rw [quiet, same]; exact advanced
      · rw [ruled, same]; exact revision5_remember_holds_windows _ _ _ _ _ advanced (early free)
    · unfold WindowsHeld
      rw [rows, armed, deadline, config]; exact advanced
  have refused : t.locked = true → t.ingressGate input = "lockdown" := by
    intro locked; simp [State.ingressGate, locked]
  have admitted : WindowsHeld (t.admit input).1 := by
    refine settled _ _ (revision5_admit_settles t input) ?_
    cases locked : t.locked with
    | false => exact .inl rfl
    | true =>
      right
      unfold State.admit
      dsimp only
      simp only [refused locked, locked, Bool.true_or]
      repeat' split
      all_goals first | exact ⟨rfl, rfl, rfl, rfl⟩ | contradiction
  have armed : WindowsHeld (t.arm input).1 := by
    refine settled _ _ (revision5_arm_settles t input) ?_
    cases locked : t.locked with
    | false => exact .inl rfl
    | true => right; simp [State.arm, refused locked]
  have received : WindowsHeld (t.receipt input).1 := by
    simp only [State.receipt, Id.run]
    split
    · exact advanced
    · split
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
            | exact revision5_holder_holds_windows _ _ _ advanced
            | exact revision5_holder_holds_windows _ _ _ (claimed _)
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
  case h_12 => exact armed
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
    (row : Consumed) (delay : Nat) :
    (s.remember input gate row delay).2.relay = gate.propagates input.refresh ∧
      (s.remember input gate row delay).2.code = gate.code := by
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

theorem revision5_remember_charges (s : State) (input : Command) (gate : Gate) (row : Consumed)
    (delay : Nat) : (s.remember input gate row delay).1.charges = s.charged input gate := by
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
    | (rename_i fits _ _ _ _ _ _ _ _ _ _
       simp_all
       done)
    | (simp_all; omega)

/-- `SPN-27`: a Spend that is accepted, or repeated without the exact bytes of an earlier acceptance,
has an Escape over exactly its own coins. -/
theorem revision5_accepted_pair_spends_the_same_coins (s : State) (input : Command)
    (fresh : s.retained input = false)
    (ruled : s.ruleSpend input = .accepted ∨ s.ruleSpend input = .repeated) :
    input.coins.Perm input.escapeCoins := by
  apply List.isPerm_iff.mp
  change input.sameCoins = true
  cases same : input.sameCoins
  · simp only [State.ruleSpend, fresh, same, Bool.not_false, Bool.false_eq_true, ite_true, ite_false]
      at ruled
    repeat' split at ruled
    all_goals rcases ruled with wrong | wrong <;> cases wrong
  · rfl

/-- An admission books a charge only for an accepted Hot spend, which then stays within the limit. -/
theorem revision5_admission_charges (s : State) (input : Command) :
    (s.admit input).1.charges = s.charges ∨ ((s.admit input).2.code = "accepted" ∧
      (s.admit input).1.charges =
        ⟨input.id, input.hotCharge, input.elapsed, input.expiry, false⟩ :: s.liveCharges input ∧
      hotTotal (s.admit input).1.charges ≤ s.config.hotMaxWindow) := by
  obtain ⟨u, ⟨_, _, _, _, same⟩, ⟨quiet, _⟩ | ⟨gate, row, delay, ruled, verdict⟩⟩ :=
    revision5_admit_settles s input
  · left; rw [quiet, same]
  · rw [ruled, revision5_remember_charges, (revision5_remember_answers_by_gate _ _ _ _ _).2, same]
    cases spend : input.refresh
    · by_cases accepted : gate = .accepted
      · right
        have fits := revision5_accepted_spend_fits s input (verdict accepted spend)
        subst accepted
        refine ⟨rfl, by simp [State.charged, State.liveCharges, spend], ?_⟩
        simp only [State.charged, State.liveCharges, spend, Bool.false_or, bne_self_eq_false,
          Bool.false_eq_true, ite_false, hotTotal, List.map_cons, List.sum_cons] at fits ⊢
        omega
      · left
        simp [State.charged, accepted]
    · left
      simp [State.charged, spend]

/-- The arm hook and the PIN book no charge. -/
theorem revision5_arm_charges_nothing (s : State) (input : Command) :
    (s.arm input).1.charges = s.charges := by
  obtain ⟨u, ⟨_, _, _, _, same⟩, ⟨quiet, _⟩ | ⟨gate, row, delay, ruled, verdict⟩⟩ :=
    revision5_arm_settles s input
  · rw [quiet, same]
  · rw [ruled, revision5_remember_charges, same]
    cases spend : input.refresh
    · have refused : gate ≠ .accepted := fun accepted => verdict accepted spend
      simp [State.charged, refused]
    · simp [State.charged, spend]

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
  case h_14 => exact .inl rfl
  all_goals right; left
  case h_12 => exact revision5_arm_charges_nothing _ _
  case h_3 => exact (revision5_receipt_keeps_ledger _ _).1
  case h_5 => simp only [State.exportParent]; split <;> rfl
  case h_6 =>
    simp only [State.channel, Id.run]
    repeat' split
    all_goals rfl
  all_goals rfl

theorem revision5_step_keeps_config (s : State) (input : Command) :
    (step s input).1.config = s.config := by
  have settled : ∀ accepts result, Settled (s.advance input.now) input accepts result →
      result.1.config = s.config := by
    intro _ result ⟨u, ⟨_, _, _, _, same⟩, shape⟩
    rcases shape with ⟨quiet, _⟩ | ⟨gate, row, delay, ruled, _⟩
    · rw [quiet, same]; rfl
    · rw [ruled, same]
      cases accepted : gate == .accepted <;> cases quiet : (input.refresh || !gate.stages) <;>
        simp [State.remember, State.advance, accepted, quiet]
  unfold step
  dsimp only
  split
  case h_2 => exact settled _ _ (revision5_admit_settles _ input)
  case h_12 => exact settled _ _ (revision5_arm_settles _ input)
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

/-! ## Retained history (`STO-7`) -/

private theorem within_iff (h : History) : h.within = true ↔ h.records ≤ 4096 ∧ h.refs ≤ 262144 ∧
    h.entries ≤ 65536 ∧ h.edges ≤ 262144 ∧ h.bytes ≤ 134217728 := by
  simp [History.within, and_assoc]

/-- A gate that keeps the charge of a request comes only after the reservation has fitted. -/
private theorem spend_reserves (s : State) (input : Command)
    (kept : (s.ruleSpend input).verified = true) (fresh : s.retained input = false) :
    s.room input = true := by
  cases room : s.room input with
  | true => rfl
  | false => cases bad : input.malformed <;> simp [State.ruleSpend, Gate.verified, fresh, room, bad] at kept

private theorem refresh_reserves (s : State) (input : Command)
    (kept : (s.ruleRefresh input).verified = true) (fresh : s.retained input = false) :
    s.room input = true := by
  cases room : s.room input with
  | true => rfl
  | false =>
    cases bad : input.malformed <;> cases wait : input.subordinated || s.refreshBlocked <;>
      simp [State.ruleRefresh, Gate.verified, fresh, room, bad, wait] at kept

private theorem entry_unverified (s : State) (input : Command) (gate : Gate)
    (found : s.entryGate input = some gate ∨ s.lateGate input = some gate ∨
      (s.chargePin input).2.1 = some gate) : gate.verified = false := by
  rcases found with h | h | h
  · unfold State.entryGate at h
    repeat' split at h
    all_goals simp_all [Gate.verified]
    all_goals (subst h; rfl)
  · unfold State.lateGate at h
    repeat' split at h
    all_goals simp_all [Gate.verified]
    all_goals (subst h; rfl)
  · unfold State.chargePin at h
    repeat' split at h
    all_goals simp_all [Gate.verified]
    all_goals (subst h; rfl)

/-- A step on one request keeps the ceilings, and refunds nothing. -/
def KeepsHistory (s u : State) : Prop :=
  (s.held.within = true → u.held.within = true) ∧ s.history.records ≤ u.history.records ∧
    s.history.refs ≤ u.history.refs ∧ s.history.entries ≤ u.history.entries ∧
    s.history.edges ≤ u.history.edges ∧ s.history.bytes ≤ u.history.bytes

private theorem bounded_same (s u : State) (history : u.history = s.history)
    (keys : u.acceptances = s.acceptances) : KeepsHistory s u := by
  simp [KeepsHistory, State.held, history, keys]

private theorem bounded_trans {s t u : State} (first : KeepsHistory s t) (second : KeepsHistory t u) :
    KeepsHistory s u := by
  refine ⟨fun fits => second.1 (first.1 fits), ?_⟩
  have := first.2
  have := second.2
  omega

private theorem bounded_remember (s : State) (input : Command) (gate : Gate) (row : Consumed)
    (delay : Nat)
    (reserved : gate.verified = true → s.retained input = false → s.room input = true) :
    KeepsHistory s (s.remember input gate row delay).1 := by
  have keyed : s.acceptances.any (·.key == input.key) = false → s.retained input = false := by
    intro missing; simp [State.retained, missing]
  cases kept : gate.verified && !s.retained input with
  | false =>
    have same : (s.remember input gate row delay).1.history = s.history := by
      have : ∀ id escape, (s.finish input.nonce id escape).retained input = s.retained input :=
        fun _ _ => rfl
      simp only [State.remember]
      split <;> simp [State.record, this, kept] <;> rfl
    have keys : (s.remember input gate row delay).1.acceptances = s.acceptances := by
      simp only [State.remember]
      split
      · rfl
      · by_cases adds : ((gate == .accepted || gate == .repeated) &&
            !s.acceptances.any (·.key == input.key)) = true
        · exfalso
          simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Bool.not_eq_true'] at adds
          have := keyed adds.2
          rcases adds.1 with h | h <;> subst h <;> simp [Gate.verified, this] at kept
        · simp only [record_acceptances, finish_acceptances, adds, Bool.false_eq_true, ite_false]
    exact bounded_same _ _ same keys
  | true =>
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at kept
    have room := reserved kept.1 kept.2
    have grown : (s.remember input gate row delay).1.history = s.history.add input.history := by
      have : ∀ id escape, (s.finish input.nonce id escape).retained input = false := fun _ _ => kept.2
      simp only [State.remember]
      split <;> simp [State.record, this, kept.1] <;> rfl
    have keys : ((s.remember input gate row delay).1.acceptances.map (·.bytes)).sum ≤
        (s.acceptances.map (·.bytes)).sum + input.keyBytes := by
      simp only [State.remember]
      split
      · exact Nat.le_add_right _ _
      · by_cases adds : ((gate == .accepted || gate == .repeated) &&
            !s.acceptances.any (·.key == input.key)) = true
        · simp only [record_acceptances, finish_acceptances, adds, ite_true, List.map_cons,
            List.sum_cons]
          omega
        · simp only [record_acceptances, finish_acceptances, adds, Bool.false_eq_true, ite_false]
          exact Nat.le_add_right _ _
    simp only [State.room, within_iff, History.add, State.held] at room
    refine ⟨fun _ => ?_, ?_⟩
    · simp only [within_iff, State.held, grown, History.add]
      omega
    · simp only [grown, History.add]
      omega

private theorem bounded_arm (s : State) (input : Command) : KeepsHistory s (s.arm input).1 := by
  have taken : ∀ (intent : Intent) (endsAt : Nat) (gate : Gate) (row : Consumed) (delay : Nat),
      gate.verified = false →
        KeepsHistory s ((s.consume input endsAt intent).remember input gate row delay).1 :=
    fun intent endsAt gate row delay early =>
      bounded_remember (s.consume input endsAt intent) input gate row delay (by simp [early])
  unfold State.arm
  dsimp only
  split
  · exact bounded_same _ _ rfl rfl
  · split
    · rename_i gate found
      exact taken _ _ _ _ _ (entry_unverified s input gate (.inl found))
    · split
      · rename_i gate found
        exact taken _ _ _ _ _ (entry_unverified _ input gate (.inr (.inl found)))
      · generalize held : s.consume input _ _ = t
        have first : KeepsHistory s t := held ▸ bounded_same _ _ rfl rfl
        have pin : KeepsHistory t (t.chargePin input).1 := by
          obtain ⟨_, _, same⟩ := revision5_pin_keeps_rows t input
          exact bounded_same _ _ (by rw [same]) (by rw [same])
        split <;> rename_i found
        · have early := entry_unverified t input _ (.inr (.inr (by rw [found])))
          rw [found] at pin
          exact bounded_trans first (bounded_trans pin
            (bounded_remember _ _ _ _ _ (by simp [early])))
        · rw [found] at pin
          exact bounded_trans first pin

private theorem bounded_admit (s : State) (input : Command) : KeepsHistory s (s.admit input).1 := by
  unfold State.admit
  dsimp only
  split
  · split
    · exact bounded_same _ _ rfl rfl
    · refine bounded_remember (s.consume input 0 _) input _ _ 0 fun kept fresh => ?_
      cases early : (s.entryGate input).or (s.lateGate input) with
      | none => rw [early] at kept; exact refresh_reserves s input kept fresh
      | some gate =>
        rw [early] at kept
        have found := Option.or_eq_some_iff.mp early
        have := entry_unverified s input gate (found.imp id fun late => .inl late.2)
        simp [this] at kept
  · split
    · exact bounded_same _ _ rfl rfl
    · split
      · exact bounded_same _ _ rfl rfl
      · refine bounded_remember s input _ _ 0 fun kept fresh => ?_
        cases early : s.lateGate input with
        | none => rw [early] at kept; exact spend_reserves s input kept fresh
        | some gate =>
          rw [early] at kept
          have := entry_unverified s input gate (.inr (.inl early))
          simp [this] at kept

/-- `STO-7`: a step never takes the history of this node over a ceiling, and it refunds none of it. -/
theorem revision5_step_bounds_history (s : State) (input : Command) :
    KeepsHistory s (step s input).1 := by
  have moved : KeepsHistory s (s.advance input.now) := by
    have fewer : ∀ rows : List Acceptance,
        ((rows.filter fun row => decide (max s.highWater input.now ≤ row.expiry)).map (·.bytes)).sum ≤
          (rows.map (·.bytes)).sum := by
      intro rows
      induction rows with
      | nil => exact Nat.le_refl _
      | cons first rest ih => simp only [List.filter_cons]; split <;> simp <;> omega
    have := fewer s.acceptances
    refine ⟨fun fits => ?_, by simp [State.advance]⟩
    simp only [within_iff, State.held, History.add, State.advance] at fits ⊢
    omega
  have trans : ∀ {u : State}, KeepsHistory (s.advance input.now) u → KeepsHistory s u := bounded_trans moved
  have held : ∀ (u : State) (c : Candidate) (peer : Nat),
      (u.noteHolder c peer).history = u.history ∧ (u.noteHolder c peer).acceptances = u.acceptances := by
    intro u c peer
    unfold State.noteHolder
    split <;> exact ⟨rfl, rfl⟩
  unfold step
  dsimp only
  split
  case h_14 => exact bounded_same _ _ rfl rfl
  case h_2 => exact trans (bounded_admit _ _)
  case h_12 => exact trans (bounded_arm _ _)
  case h_3 =>
    refine trans ?_
    simp only [State.receipt, Id.run]
    repeat' split
    all_goals first
      | exact bounded_same _ _ rfl rfl
      | exact bounded_same _ _ (held _ _ _).1 (held _ _ _).2
  case h_4 =>
    dsimp only
    rw [revision5_release_leaves_no_trace]
    split <;> exact trans (bounded_same _ _ rfl rfl)
  case h_5 => simp only [State.exportParent]; split <;> exact trans (bounded_same _ _ rfl rfl)
  case h_6 =>
    simp only [State.channel, Id.run]
    repeat' split
    all_goals exact trans (bounded_same _ _ rfl rfl)
  all_goals exact trans (bounded_same _ _ rfl rfl)

/-- `STO-7`: over any run of steps, the committed history and the live replay keys stay within the
fixed ceilings. -/
theorem revision5_history_bound (s : State) (inputs : List Command)
    (bounded : s.held.within = true) :
    (inputs.foldl (fun state input => (step state input).1) s).held.within = true := by
  induction inputs generalizing s with
  | nil => exact bounded
  | cons input rest ih => exact ih _ ((revision5_step_bounds_history s input).1 bounded)

/-- `SPN-23`: without room, a fresh request ends at gate 20a, in either role. It leaves the history
and the replay index as they were and is relayed. A Spend stages under its own pair, and that row
gives no authority. A Refresh stages nothing. -/
theorem revision5_full_history_refuses (s : State) (input : Command) (row : Consumed) (delay : Nat)
    (decoded : input.malformed = false) (fresh : s.retained input = false)
    (full : s.room input = false) :
    let result := s.remember input .history row delay
    s.ruleSpend input = .history ∧
      (input.subordinated = false → s.refreshBlocked = false → s.ruleRefresh input = .history) ∧
      result.2.relay = true ∧ result.1.history = s.history ∧ result.1.acceptances = s.acceptances ∧
      if input.refresh then result.1.candidates = s.candidates
      else ∃ c, result.1.candidates = c :: s.candidates ∧ c.id = input.id ∧
        c.escape = input.escape ∧ c.duress = row.intent.duress ∧ c.admitted = false := by
  refine ⟨by simp [State.ruleSpend, decoded, fresh, full], fun early free => by
    simp [State.ruleRefresh, decoded, early, free, fresh, full], ?_⟩
  cases kind : input.refresh <;>
    simp [State.remember, State.record, State.observe, State.finish, Gate.verified, Gate.stages,
      Gate.propagates, Gate.precedesLookup, kind]

/-- `STO-7`: an exact replay is answered however full the history is, and is not charged again. -/
theorem revision5_exact_replay_is_not_charged (s : State) (input : Command) (row : Consumed)
    (delay : Nat) (decoded : input.malformed = false) (known : s.retained input = true) :
    let result := s.remember input .repeated row delay
    s.ruleSpend input = .repeated ∧ result.1.history = s.history ∧
      result.1.acceptances = s.acceptances := by
  have found : s.acceptances.any (·.key == input.key) = true := by
    simp only [State.retained, Bool.and_eq_true] at known; exact known.2
  have retained : ∀ id escape, (s.finish input.nonce id escape).retained input = true :=
    fun _ _ => known
  refine ⟨by simp [State.ruleSpend, decoded, known], ?_⟩
  cases kind : input.refresh <;>
    simp [State.remember, State.record, Gate.stages, found, kind, retained]

/-! ## Admission outcomes -/

/-- Only the gates `SPN-5` and `SPN-19` name may relay a Spend. -/
theorem revision5_spend_relay_gates (gate : Gate) (relayed : gate.propagates false = true) :
    gate = .horizon ∨ gate.stages = true := by
  cases gate <;> simp_all [Gate.propagates, Gate.stages]

/-- A holder always relays the Carrier it holds. -/
theorem revision5_staged_gates_relay (gate : Gate) (staged : gate.stages = true) :
    gate.propagates false = true := by
  simp [Gate.propagates, staged]

/-- A policy refusal of the Spend or of its Escape is neither relayed nor staged. Nor is a request
whose relay has no room in the outbound queue (`STO-16`). -/
theorem revision5_policy_refusal_private (s : State) (input : Command) (gate : Gate)
    (row : Consumed) (delay : Nat)
    (policy : gate = .malformed ∨ gate = .oversize ∨ gate = .outbox ∨ gate = .coverage ∨
      (∃ reason, gate = .escapeViolation reason) ∨
      ∃ reason, reason ≠ .hotBudget ∧ gate = .violation reason) :
    (s.remember input gate row delay).2.relay = false ∧
      (s.remember input gate row delay).1.candidates = s.candidates := by
  have quiet : gate.stages = false ∧ gate ≠ .accepted ∧ ∀ refresh, gate.propagates refresh = false := by
    rcases policy with h | h | h | h | ⟨reason, h⟩ | ⟨reason, other, h⟩ <;> subst h
    · exact ⟨rfl, by simp, by intro r; cases r <;> rfl⟩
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

/-- `STO-16`: a request whose relay has no room is refused before its PIN is read. It reaches no
peer, and it changes no candidate, no ledger row, no PIN attempt and no history. -/
theorem revision5_full_outbox_refuses (s : State) (input : Command)
    (passed : s.ingressGate input = "ok") (fits : input.oversize = false)
    (full : input.crowded = true) :
    let result := if input.refresh then s.admit input else s.arm input
    result.2.code = "outbox" ∧ result.2.relay = false ∧
      result.1.candidates = s.candidates ∧ result.1.charges = s.charges ∧
      result.1.history = s.history ∧ result.1.acceptances = s.acceptances ∧
      result.1.pinFailures = s.pinFailures ∧ result.1.pinLockedUntil = s.pinLockedUntil := by
  have gate : s.entryGate input = some .outbox := by simp [State.entryGate, fits, full]
  cases kind : input.refresh <;>
    simp [State.admit, State.arm, passed, kind, gate, State.remember, Gate.stages, Gate.propagates,
      State.record, Gate.verified, State.finish, State.consume, State.observe, Gate.code]

/-- `SPN-23`: a Spend refused at gate 13, 14 or 16 names the pair of its intent and no other, and keeps
the Duress bit of its intent. -/
theorem revision5_early_refusal_names_only_a_retained_pair (s : State) (input : Command) (gate : Gate)
    (row : Consumed) (delay : Nat) (spend : input.refresh = false)
    (early : gate = .lateExpiry ∨ gate = .lateHorizon ∨ gate = .pinBudget ∨ gate = .pin) :
    ∃ c, (s.remember input gate row delay).1.candidates = c :: s.candidates ∧
      c.duress = row.intent.duress ∧ c.id = row.intent.id ∧ c.escape = row.intent.escape := by
  rcases early with h | h | h | h <;> subst h <;>
    simp [State.remember, Gate.stages, Gate.precedesLookup, spend]

/-- The arm hook names a pair only from an acceptance that retains exactly the request's key. -/
theorem revision5_only_an_exact_key_binds (s : State) (input : Command) :
    (s.retained input = false ∧ s.retainedPair input = ("", "")) ∨
      ∃ row ∈ s.acceptances, row.key = input.key ∧ s.retainedPair input = (row.id, row.escape) := by
  unfold State.retainedPair State.retained
  split
  · simp_all
  · split
    · rename_i row found
      exact .inr ⟨row, List.mem_of_find?_eq_some found, by simpa using List.find?_some found, rfl⟩
    · rename_i missing
      left
      simp_all

/-- Nothing that ends a ruling changes an intent, but for the ids of one that named no pair. -/
def SameIntent (row kept : Consumed) : Prop :=
  kept.nonce = row.nonce ∧ kept.expiry = row.expiry ∧ kept.intent.duress = row.intent.duress ∧
    kept.intent.firstSeen = row.intent.firstSeen ∧
    (row.intent.id ≠ "" → kept.intent.id = row.intent.id ∧ kept.intent.escape = row.intent.escape)

/-- An intent of `s` is still in `u`, or its commitment has expired there for good. -/
def KeepsIntents (s u : State) : Prop :=
  s.highWater ≤ u.highWater ∧ ∀ row ∈ s.consumed,
    (∃ kept ∈ u.consumed, SameIntent row kept) ∨ row.expiry ≤ u.highWater

private theorem keeps_same (s u : State) (water : u.highWater = s.highWater)
    (rows : u.consumed = s.consumed) : KeepsIntents s u :=
  ⟨Nat.le_of_eq water.symm, fun row known =>
    .inl ⟨row, rows ▸ known, rfl, rfl, rfl, rfl, fun _ => ⟨rfl, rfl⟩⟩⟩

private theorem keeps_trans {s t u : State} (first : KeepsIntents s t) (second : KeepsIntents t u) :
    KeepsIntents s u := by
  refine ⟨Nat.le_trans first.1 second.1, fun row known => ?_⟩
  rcases first.2 row known with ⟨mid, there, a, b, c, d, e⟩ | gone
  · rcases second.2 mid there with ⟨kept, last, a', b', c', d', e'⟩ | gone
    · refine .inl ⟨kept, last, a'.trans a, b'.trans b, c'.trans c, d'.trans d, fun named => ?_⟩
      have := e named
      have := e' (this.1 ▸ named)
      simp_all
    · exact .inr (b ▸ gone)
  · exact .inr (Nat.le_trans gone second.1)

private theorem keeps_finish (s : State) (nonce id escape : String) :
    KeepsIntents s (s.finish nonce id escape) := by
  refine ⟨Nat.le_refl _, fun row known => .inl ⟨_, List.mem_map.mpr ⟨row, known, rfl⟩, ?_⟩⟩
  split <;> refine ⟨rfl, rfl, rfl, rfl, fun named => ?_⟩ <;> simp [named]

private theorem keeps_consume (s : State) (input : Command) (endsAt : Nat) (intent : Intent) :
    KeepsIntents s (s.consume input endsAt intent) := by
  have grows : ∀ (rows : List Consumed) (water : Nat),
      water ≤ rows.foldl (fun water row => max water row.expiry) water := by
    intro rows
    induction rows with
    | nil => intro water; exact Nat.le_refl _
    | cons first rest ih => intro water; exact Nat.le_trans (Nat.le_max_left _ _) (ih _)
  refine ⟨grows _ _, fun row known => ?_⟩
  cases live : row.live s.wall input.elapsed with
  | true => exact .inl ⟨row, List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨known, live⟩),
      rfl, rfl, rfl, rfl, fun _ => ⟨rfl, rfl⟩⟩
  | false =>
    have reached : ∀ (rows : List Consumed) (water : Nat), row ∈ rows →
        row.expiry ≤ rows.foldl (fun water row => max water row.expiry) water := by
      intro rows
      induction rows with
      | nil => intro _ member; simp at member
      | cons first rest ih =>
        intro water member
        rcases List.mem_cons.mp member with same | later
        · subst same; exact Nat.le_trans (Nat.le_max_right _ _) (grows rest _)
        · exact ih _ later
    exact .inr (reached _ _ (List.mem_filter.mpr ⟨known, by simp [live]⟩))

private theorem keeps_remember (s : State) (input : Command) (gate : Gate) (row : Consumed)
    (delay : Nat) : KeepsIntents s (s.remember input gate row delay).1 := by
  refine keeps_trans (keeps_finish s input.nonce (if gate.precedesLookup then "" else input.id)
    (if gate.precedesLookup then "" else input.escape)) (keeps_same _ _ ?_ ?_)
  all_goals
    simp only [State.remember]
    split <;> rfl

private theorem keeps_pin (s : State) (input : Command) :
    KeepsIntents s (s.chargePin input).1 := by
  obtain ⟨_, _, same⟩ := revision5_pin_keeps_rows s input
  exact keeps_same _ _ (by rw [same]) (by rw [same])

private theorem keeps_arm (s : State) (input : Command) : KeepsIntents s (s.arm input).1 := by
  unfold State.arm
  dsimp only
  split
  · exact keeps_same _ _ rfl rfl
  · split
    · exact keeps_trans (keeps_consume _ _ _ _) (keeps_remember _ _ _ _ _)
    · generalize taken : s.consume input _ _ = t
      have first : KeepsIntents s t := taken ▸ keeps_consume _ _ _ _
      have pin := keeps_pin t input
      split
      · exact keeps_trans first (keeps_remember _ _ _ _ _)
      · split <;> rename_i found <;> rw [found] at pin
        · exact keeps_trans first (keeps_trans pin (keeps_remember _ _ _ _ _))
        · exact keeps_trans first pin

/-- What the arm hook has written when it returns, by the request alone (`DUR-4`). -/
private theorem arm_from_intent (s : State) (input : Command) (spend : input.refresh = false)
    (passed : s.ingressGate input = "ok") (entered : s.entryGate input = none) :
    ∃ intent : Intent, intent.duress = (input.pin == 2) ∧ intent.firstSeen = min s.wall input.seen ∧
      (intent.id, intent.escape) = s.retainedPair input ∧
      KeepsIntents (s.consume input (input.elapsed + 1000 * (input.expiry - s.wall)) intent)
        (s.arm input).1 := by
  refine ⟨{ id := (s.retainedPair input).1, escape := (s.retainedPair input).2
            duress := input.pin == 2, firstSeen := min s.wall input.seen, ruling := true },
    rfl, rfl, rfl, ?_⟩
  simp only [State.arm, passed, entered, spend, bne_self_eq_false, Bool.or_false, Bool.false_eq_true,
    ite_false]
  split
  · exact keeps_remember _ _ _ _ _
  · have pin := keeps_pin (s.consume input (input.elapsed + 1000 * (input.expiry - s.wall))
      { id := (s.retainedPair input).1, escape := (s.retainedPair input).2
        duress := input.pin == 2, firstSeen := min s.wall input.seen, ruling := true }) input
    split <;> rename_i found <;> rw [found] at pin
    · exact keeps_trans pin (keeps_remember _ _ _ _ _)
    · exact pin

/-- `SPN-23`, `DUR-4`: gate 12 refuses nothing. The first step of a Spend that reaches it records the
intent, whatever the clocks, the PIN and the budget then say, and before anything asks the backend. -/
theorem revision5_arm_records_the_intent (s : State) (input : Command) (spend : input.refresh = false)
    (passed : s.ingressGate input = "ok") (entered : s.entryGate input = none) :
    (∃ row ∈ (s.arm input).1.consumed, row.nonce = input.nonce ∧ row.expiry = input.expiry ∧
      row.intent.duress = (input.pin == 2) ∧ row.intent.firstSeen = min s.wall input.seen ∧
      ((s.retainedPair input).1 ≠ "" → (row.intent.id, row.intent.escape) = s.retainedPair input)) ∨
      input.expiry ≤ (s.arm input).1.highWater := by
  obtain ⟨intent, duress, seen, pair, keeps⟩ := arm_from_intent s input spend passed entered
  have id : intent.id = (s.retainedPair input).1 := congrArg Prod.fst pair
  have escape : intent.escape = (s.retainedPair input).2 := congrArg Prod.snd pair
  rcases keeps.2 _ (List.mem_cons_self ..) with ⟨row, known, a, b, c, d, e⟩ | gone
  · refine .inl ⟨row, known, a, b, c.trans duress, d.trans seen, fun named => ?_⟩
    have := e (id ▸ named)
    rw [this.1, this.2, id, escape]
  · exact .inr gone

theorem revision5_step_keeps_intents (s : State) (input : Command) :
    KeepsIntents s (step s input).1 := by
  have moved : KeepsIntents s (s.advance input.now) := keeps_same _ _ rfl rfl
  have held : ∀ (u : State) (c : Candidate) (peer : Nat), KeepsIntents u (u.noteHolder c peer) := by
    intro u c peer
    unfold State.noteHolder
    split <;> exact keeps_same _ _ rfl rfl
  unfold step
  dsimp only
  split
  case h_14 => exact keeps_same _ _ rfl rfl
  all_goals refine keeps_trans moved ?_
  case h_2 =>
    unfold State.admit
    dsimp only
    repeat' split
    all_goals first
      | exact keeps_same _ _ rfl rfl
      | exact keeps_trans (keeps_consume _ _ _ _) (keeps_remember _ _ _ _ _)
      | exact keeps_finish _ _ _ _
      | exact keeps_remember _ _ _ _ _
  case h_3 =>
    simp only [State.receipt, Id.run]
    repeat' split
    all_goals first
      | exact keeps_same _ _ rfl rfl
      | exact held _ _ _
      | (refine keeps_trans ?_ (held _ _ _); exact keeps_same _ _ rfl rfl)
  case h_4 =>
    dsimp only
    rw [revision5_release_leaves_no_trace]
    split <;> exact keeps_same _ _ rfl rfl
  case h_5 => simp only [State.exportParent]; split <;> exact keeps_same _ _ rfl rfl
  case h_6 =>
    simp only [State.channel, Id.run]
    repeat' split
    all_goals exact keeps_same _ _ rfl rfl
  case h_12 =>
    exact keeps_arm _ _
  case h_13 => exact keeps_finish _ _ _ _
  all_goals exact keeps_same _ _ rfl rfl

/-- The in-flight marker of this nonce is held (`SPN-31`). -/
def Ruling (s : State) (nonce : String) : Prop :=
  ∃ row ∈ s.consumed, row.nonce = nonce ∧ row.intent.ruling = true

/-- `SPN-45`: while any Spend holds its marker, no Refresh passes when its nonce is admitted, the
registration refuses each one as subordinated, and none is due. -/
theorem revision5_a_ruling_blocks_refresh (s : State) (nonce : String) (held : Ruling s nonce)
    (input : Command) (refresh : input.refresh = true) :
    (s.ingress input).2.code ≠ "ok" ∧
      (input.malformed = false → s.ruleRefresh input = .subordinated) ∧
      ∀ c elapsed, c.refresh = true → s.eligible c false elapsed = false := by
  obtain ⟨row, known, _, ruling⟩ := held
  have blocked : s.refreshBlocked = true := by
    have : s.consumed.any (·.intent.ruling) = true := List.any_eq_true.mpr ⟨row, known, ruling⟩
    simp [State.refreshBlocked, this]
  refine ⟨?_, fun decoded => by simp [State.ruleRefresh, decoded, blocked],
    fun c elapsed same => by simp [State.eligible, same, blocked]⟩
  simp only [State.ingress, State.observe, refresh, blocked, Bool.and_self, ite_true]
  split
  · rename_i shut
    simpa using shut
  · split
    · rename_i gate found
      simp only [State.entryGate] at found
      repeat' split at found
      all_goals simp at found
      all_goals subst found; simp [Gate.code]
    · simp

private theorem remember_rows (s : State) (input : Command) (gate : Gate) (row : Consumed)
    (delay : Nat) : ∃ id escape, (s.remember input gate row delay).1.consumed =
      (s.finish input.nonce id escape).consumed := by
  refine ⟨if gate.precedesLookup then "" else input.id,
    if gate.precedesLookup then "" else input.escape, ?_⟩
  simp only [State.remember]
  split <;> rfl

private theorem ruling_finish {s : State} {nonce other : String} (id escape : String)
    (apart : other ≠ nonce) (held : Ruling s nonce) : Ruling (s.finish other id escape) nonce := by
  obtain ⟨row, known, same, ruling⟩ := held
  refine ⟨row, List.mem_map.mpr ⟨row, known, ?_⟩, same, ruling⟩
  simp [same, Ne.symm apart]

private theorem ruling_consume {s : State} {nonce : String} (input : Command) (endsAt : Nat)
    (intent : Intent) (held : Ruling s nonce) : Ruling (s.consume input endsAt intent) nonce := by
  obtain ⟨row, known, same, ruling⟩ := held
  exact ⟨row, List.mem_cons_of_mem _ (List.mem_filter.mpr ⟨known, by simp [Consumed.live, ruling]⟩),
    same, ruling⟩

private theorem ruling_remember {s : State} {nonce : String} (input : Command) (gate : Gate)
    (row : Consumed) (delay : Nat) (apart : input.nonce ≠ nonce) (held : Ruling s nonce) :
    Ruling (s.remember input gate row delay).1 nonce := by
  obtain ⟨id, escape, rows⟩ := remember_rows s input gate row delay
  unfold Ruling
  rw [rows]
  exact ruling_finish id escape apart held

private theorem ruling_arm {s : State} {nonce : String} (input : Command) (held : Ruling s nonce) :
    Ruling (s.arm input).1 nonce := by
  by_cases same : input.nonce = nonce
  · -- A nonce that waits for its ruling is live, so its own copy is a replay at gate 6.
    have shut : s.ingressGate input ≠ "ok" := by
      obtain ⟨row, known, named, ruling⟩ := held
      have replay : (s.consumed.filter (·.live s.wall input.elapsed)).any (·.nonce == input.nonce) := by
        refine List.any_eq_true.mpr ⟨row, List.mem_filter.mpr ⟨known, ?_⟩, by simp [named, same]⟩
        simp [Consumed.live, ruling]
      unfold State.ingressGate
      repeat' split
      all_goals simp_all
    simpa [State.arm, shut] using held
  · unfold State.arm
    dsimp only
    split
    · exact held
    · split
      · exact ruling_remember _ _ _ _ same (ruling_consume _ _ _ held)
      · generalize taken : s.consume input _ _ = t
        have first : Ruling t nonce := taken ▸ ruling_consume _ _ _ held
        have pin : Ruling (t.chargePin input).1 nonce := by
          obtain ⟨_, _, rows⟩ := revision5_pin_keeps_rows t input
          rw [rows]; exact first
        split
        · exact ruling_remember _ _ _ _ same first
        · split <;> rename_i found <;> rw [found] at pin
          · exact ruling_remember _ _ _ _ same pin
          · exact pin

private theorem ruling_admit {s : State} {nonce : String} (input : Command)
    (apart : input.nonce ≠ nonce) (held : Ruling s nonce) : Ruling (s.admit input).1 nonce := by
  unfold State.admit
  dsimp only
  repeat' split
  all_goals first
    | exact held
    | exact ruling_remember _ _ _ _ apart (ruling_consume _ _ _ held)
    | exact ruling_finish _ _ apart held
    | exact ruling_remember _ _ _ _ apart held

/-- `SPN-31`: only the `admit` or the `abandon` of its own nonce ends a marker. Any other step keeps
it: the passing of its expiry and of its `D`, the accept of another nonce, a copy, a latch. -/
theorem revision5_only_its_end_releases_a_ruling (s : State) (nonce : String) (later : List Command)
    (held : Ruling s nonce)
    (others : ∀ input ∈ later, input.kind = "admit" ∨ input.kind = "abandon" → input.nonce ≠ nonce) :
    Ruling (later.foldl (fun state input => (step state input).1) s) nonce := by
  induction later generalizing s with
  | nil => exact held
  | cons input rest ih =>
    refine ih _ ?_ fun other member => others other (List.mem_cons_of_mem _ member)
    have apart := others input (List.mem_cons_self ..)
    have moved : Ruling (s.advance input.now) nonce := held
    have holder : ∀ {u : State} (c : Candidate) (peer : Nat), Ruling u nonce →
        Ruling (u.noteHolder c peer) nonce := by
      intro u c peer held
      unfold State.noteHolder
      split <;> exact held
    unfold step
    dsimp only
    split
    case h_14 => exact held
    case h_2 kind => exact ruling_admit _ (apart (.inl kind)) moved
    case h_3 =>
      simp only [State.receipt, Id.run]
      repeat' split
      all_goals first
        | exact moved
        | exact holder _ _ moved
        | (refine holder _ _ ?_; exact moved)
    case h_4 =>
      dsimp only
      rw [revision5_release_leaves_no_trace]
      split <;> exact moved
    case h_5 => simp only [State.exportParent]; split <;> exact moved
    case h_6 =>
      simp only [State.channel, Id.run]
      repeat' split
      all_goals exact moved
    case h_12 => exact ruling_arm _ moved
    case h_13 kind => exact ruling_finish _ _ (apart (.inr kind)) moved
    all_goals exact moved

/-- `SPN-31`: the marker is held from the answer `armed` on, and no longer than its request. The
`admit` of a Spend releases it whatever its answer is, and so does `abandon`. -/
theorem revision5_a_ruling_is_held_for_its_request (s : State) (input : Command) :
    ((s.arm input).2.code = "armed" → Ruling (s.arm input).1 input.nonce) ∧
      (input.refresh = false → ¬ Ruling (s.admit input).1 input.nonce) ∧
      (input.kind = "abandon" → ¬ Ruling (step s input).1 input.nonce) := by
  have ended : ∀ (u : State) (id escape : String), ¬ Ruling (u.finish input.nonce id escape) input.nonce := by
    rintro u id escape ⟨row, known, same, ruling⟩
    obtain ⟨old, _, rfl⟩ := List.mem_map.mp known
    dsimp only at same ruling
    split at ruling
    · simp at ruling
    · rename_i kept
      split at same
      · contradiction
      · exact kept (by simp [same, ruling])
  refine ⟨fun answer => ?_, fun spend => ?_, fun kind => by simpa [step, kind] using ended _ "" ""⟩
  · have gated : ∀ (u : State) (gate : Gate) (row : Consumed) (delay : Nat),
        (u.remember input gate row delay).2.code ≠ "armed" := by
      intro u gate row delay
      rw [(revision5_remember_answers_by_gate u input gate row delay).2]
      cases gate with
      | violation reason => cases reason <;> simp [Gate.code, Violation.code]
      | escapeViolation reason => cases reason <;> decide
      | coverage => decide
      | _ => simp [Gate.code]
    revert answer
    unfold State.arm
    dsimp only
    split
    · intro answer
      simp only [State.observe, State.ingressGate] at answer
      repeat' split at answer
      all_goals simp at answer
    · split
      · exact fun answer => absurd answer (gated _ _ _ _)
      · generalize taken : s.consume input _ _ = t
        have first : Ruling t input.nonce := taken ▸ ⟨_, List.mem_cons_self .., rfl, rfl⟩
        have pin : Ruling (t.chargePin input).1 input.nonce := by
          obtain ⟨_, _, rows⟩ := revision5_pin_keeps_rows t input
          rw [rows]; exact first
        split
        · exact fun answer => absurd answer (gated _ _ _ _)
        · split <;> rename_i found <;> rw [found] at pin
          · exact fun answer => absurd answer (gated _ _ _ _)
          · exact fun _ => pin
  · simp only [State.admit, spend, Bool.false_eq_true, ite_false]
    split
    · rename_i none
      rintro ⟨row, known, same, ruling⟩
      have := List.find?_eq_none.mp none row known
      simp [same, ruling] at this
    · split
      · exact ended _ _ _
      · obtain ⟨id, escape, rows⟩ := remember_rows s input
          ((s.lateGate input).getD (s.ruleSpend input)) _ 0
        unfold Ruling
        rw [rows]
        exact ended _ _ _

/-- `DUR-5`, `SPN-23`: a holder decision reads the mark of a request for the same pair from gate 12
on. Take a Spend with the Duress PIN whose exact bytes an acceptance retains, any run of steps after
its first one, its own ruling among them or still to come, and any other Carrier of that commitment
that then reaches its quorum in time. The decision arms, and no Hot spend is due from then on. -/
theorem revision5_a_marked_pair_arms_at_every_decision (s : State) (duress : Command)
    (later : List Command) (c : Candidate) (peer now : Nat) (kind : duress.kind = "arm")
    (spend : duress.refresh = false) (pin : duress.pin = 2)
    (passed : (s.advance duress.now).ingressGate duress = "ok")
    (entered : (s.advance duress.now).entryGate duress = none)
    (named : c.id ≠ "") (pair : ((s.advance duress.now).retainedPair duress).1 = c.id)
    (expiry : c.expiry = duress.expiry) :
    let t := (later.foldl (fun state input => (step state input).1) (step s duress).1).advance now
    c.opened = false → c.holders.contains peer = false → t.wall < c.expiry →
      t.config.threshold ≤ c.holders.length + 1 →
      (t.noteHolder c peer).armed = true ∧
        ∀ row elapsed, row.refresh = false → (t.noteHolder c peer).eligible row false elapsed = false := by
  intro t closed fresh early quorum
  have run : ∀ (inputs : List Command) (u : State),
      KeepsIntents u (inputs.foldl (fun state input => (step state input).1) u) := by
    intro inputs
    induction inputs with
    | nil => intro u; exact keeps_same _ _ rfl rfl
    | cons input rest ih => intro u; exact keeps_trans (revision5_step_keeps_intents u input) (ih _)
  have first : (step s duress).1 = ((s.advance duress.now).arm duress).1 := by simp [step, kind]
  obtain ⟨intent, own, _, ids, keeps⟩ := arm_from_intent _ duress spend passed entered
  rw [← first] at keeps
  have kept := keeps_trans keeps (keeps_trans (run later _) (keeps_same _ t rfl rfl))
  have id : intent.id = c.id := (congrArg Prod.fst ids).trans pair
  have marked : t.pairDuress c = true := by
    rcases kept.2 _ (List.mem_cons_self ..) with ⟨row, known, _, _, bit, _, same⟩ | gone
    · have := (same (id ▸ named)).1
      simp only [revision5_pair_bit_reads_every_record, Bool.or_eq_true, List.any_eq_true]
      exact .inr ⟨row, known, by simp [bit, own, pin, this, id, named]⟩
    · have : t.highWater ≤ t.wall := Nat.le_max_left _ _
      dsimp only at gone
      omega
  have arms : (t.noteHolder c peer).armed = true := by
    have counted : ¬ c.expiry ≤ t.wall := Nat.not_le.mpr early
    unfold State.noteHolder
    simp only [either_eq, closed, fresh, counted, decide_false, Bool.or_self, Bool.false_eq_true,
      ite_false, List.length_cons, quorum, decide_true, ite_true, marked, Bool.or_true]
  exact ⟨arms, fun row elapsed => (revision5_armed_blocks_hot _ row elapsed).1 arms⟩

/-- The ordinary twin of a guardian: the same state without the arm, its cutoff and every Duress bit. -/
def ordinary (s : State) : State :=
  { s with
    armed := false
    deadline := 0
    candidates := s.candidates.map fun c => { c with own := false, duress := false }
    consumed := s.consumed.map fun row => { row with intent := { row.intent with duress := false } } }

/-- No cutoff that this state holds has come when its clock reads `now`. -/
def BeforeCutoff (s : State) (now : Nat) : Prop :=
  s.armed = true → max s.ratchet (max s.highWater now) < s.deadline

private theorem ordinary_advance (s : State) (now : Nat) (early : BeforeCutoff s now) :
    (ordinary s).advance now = ordinary (s.advance now) := by
  have kept : ∀ c : Candidate, (ordinary s).keeps (max s.highWater now) { c with own := false, duress := false } =
      s.keeps (max s.highWater now) c := by
    intro c
    cases armed : s.armed with
    | false => simp [ordinary, State.keeps, armed]; rfl
    | true =>
      have before := early armed
      have inside : ¬ s.deadline + s.config.slack < max s.highWater now := by omega
      simp [ordinary, State.keeps, armed, inside]; rfl
  have shut : (s.armed && decide (s.deadline ≤ max s.ratchet (max s.highWater now))) = false := by
    cases armed : s.armed <;> simp
    have := early armed
    omega
  have inside : (decide (s.deadline + s.config.slack < max s.highWater now) && s.armed) = false := by
    cases armed : s.armed <;> simp
    have := early armed
    omega
  have rows : ((ordinary s).advance now).candidates = (ordinary (s.advance now)).candidates := by
    simp only [State.advance, ordinary, List.filter_map, List.map_map] at kept ⊢
    simp only [Function.comp_def, kept]
    refine List.map_congr_left fun c _ => ?_
    simp only [inside, Bool.false_and, Bool.and_false, Bool.or_false]
    split <;> rfl
  have same : ∀ r : Charge, r.refundable now ((ordinary s).advance now).candidates =
      r.refundable now (s.advance now).candidates := by
    intro r
    rw [rows]
    simp [ordinary, Charge.refundable, Function.comp_def]
  have charges : ((ordinary s).advance now).charges = (s.advance now).charges :=
    List.filter_congr fun r _ => congrArg (!·) (same r)
  have locked : ((ordinary s).advance now).locked = (s.advance now).locked := by
    show (s.locked || (false && _)) = (s.locked || (s.armed && decide (s.deadline ≤ max s.ratchet (max s.highWater now))))
    rw [shut, Bool.false_and]
  calc (ordinary s).advance now
      = { (ordinary s).advance now with
          candidates := ((ordinary s).advance now).candidates
          charges := ((ordinary s).advance now).charges
          locked := ((ordinary s).advance now).locked } := rfl
    _ = ordinary (s.advance now) := by rw [rows, charges, locked]; rfl

section
variable (s : State) (input : Command)

private theorem ordinary_live (now elapsed : Nat) : (ordinary s).consumed.filter (·.live now elapsed) =
    (s.consumed.filter (·.live now elapsed)).map fun row =>
      { row with intent := { row.intent with duress := false } } := List.filter_map

@[simp] private theorem ordinary_pending : (ordinary s).pending = s.pending := by
  simp only [ordinary, State.pending, List.filter_map, List.map_map]
  rfl

@[simp] private theorem ordinary_observe (code : String) (seen remaining deadline delay : Nat) :
    (ordinary s).observe code seen remaining deadline delay = s.observe code seen remaining deadline delay := by
  simp only [State.observe, ordinary_pending]
  rfl

@[simp] private theorem ordinary_blocked : (ordinary s).refreshBlocked = s.refreshBlocked := by
  simp only [State.refreshBlocked, ordinary_pending]
  simp only [ordinary, List.any_map]
  rfl

@[simp] private theorem ordinary_gate (first : Bool) :
    (ordinary s).ingressGate input first = s.ingressGate input first := by
  have live := ordinary_live s s.wall input.elapsed
  unfold State.ingressGate
  rw [show (ordinary s).wall = s.wall from rfl, live]
  simp only [List.any_map, List.length_map]
  rfl

private theorem ordinary_consume (firstSeen : Nat) :
    (ordinary s).consume input 0 { firstSeen } = ordinary (s.consume input 0 { firstSeen }) := by
  have live := ordinary_live s s.wall input.elapsed
  have spent : (ordinary s).consumed.filter (!·.live s.wall input.elapsed) =
    (s.consumed.filter (!·.live s.wall input.elapsed)).map fun row =>
      { row with intent := { row.intent with duress := false } } := List.filter_map
  unfold State.consume
  dsimp only
  rw [show (ordinary s).wall = s.wall from rfl, live, spent, List.foldl_map]
  rfl

@[simp] private theorem ordinary_rule : (ordinary s).ruleRefresh input = s.ruleRefresh input := by
  have taken : (ordinary s).taken input = s.taken input := by
    simp only [ordinary, State.taken, State.removed, List.any_map]
    rfl
  have full : (ordinary s).full = s.full := by
    simp only [ordinary, State.full, List.countP_map]
    rfl
  simp only [State.ruleRefresh, ordinary_blocked, taken, full]
  rfl

private theorem together (u v : State) (same : u = ordinary v) (code : String)
    (seen remaining deadline delay : Nat) (relay : Bool) :
    (u, { u.observe code seen remaining deadline delay with relay }) =
      (ordinary v, { v.observe code seen remaining deadline delay with relay }) := by
  rw [same, ordinary_observe]

private theorem ordinary_remember (gate : Gate) (row : Consumed) (refresh : input.refresh = true)
    (plain : row.intent.duress = false) (early : s.armed = true → s.latest < s.deadline) :
    (ordinary s).remember input gate row =
      (ordinary (s.remember input gate row).1, (s.remember input gate row).2) := by
  have finish : ∀ id escape, (ordinary s).finish input.nonce id escape =
      ordinary (s.finish input.nonce id escape) := by
    intro id escape
    simp only [State.finish, ordinary, List.map_map]
    congr 1
    refine List.map_congr_left fun row _ => ?_
    simp only [Function.comp_def]
    split <;> rfl
  have record : ∀ t : State, (ordinary t).record input gate = ordinary (t.record input gate) := by
    intro t; rfl
  have shut : ∀ t : State, t.armed = s.armed → t.latest = s.latest → t.deadline = s.deadline →
      (t.armed && decide (t.deadline ≤ t.latest)) = false := by
    intro t a b c
    rw [a, b, c]
    cases armed : s.armed <;> simp
    exact early armed
  unfold State.remember
  dsimp only
  rw [finish, record]
  generalize held : (s.finish input.nonce _ _).record input gate = t
  have quiet := shut t (by rw [← held]; rfl) (by rw [← held]; rfl) (by rw [← held]; rfl)
  simp only [refresh, Bool.not_true, Bool.and_false, Bool.false_and, Bool.true_or, Bool.and_true]
  split
  · simp only [ordinary_observe]
    congr 2
  · have open_ : (ordinary t).armed = false := rfl
    simp only [open_, Bool.false_and, Bool.or_false, quiet, Bool.false_eq_true, ite_false]
    obtain ⟨_, _, _, ⟨_, _, _, _, _⟩⟩ := row
    cases plain
    symm
    exact (together _ _ rfl _ _ _ _ _ _).symm

end
/-- `SPN-45`, `DUR-11`: before `T` a guardian answers a Refresh as its ordinary twin does. That holds
for the verdict, for the release, for what it publishes meanwhile, and for the state that each step
leaves. -/
theorem revision5_refresh_answers_hide_the_arm (s : State) (input : Command)
    (early : BeforeCutoff s input.now)
    (kind : ((input.kind = "ingress" ∨ input.kind = "admit") ∧ input.refresh = true) ∨
      input.kind = "tick" ∨ (input.kind = "release" ∧ ∀ c ∈ s.candidates,
        c.id = input.id ∨ c.escape = input.id → c.refresh = true ∧ c.escape ≠ input.id)) :
    step (ordinary s) input = (ordinary (step s input).1, (step s input).2) := by
  have advanced := ordinary_advance s input.now early
  have held : (s.advance input.now).armed = true →
      (s.advance input.now).latest < (s.advance input.now).deadline := early
  unfold step
  dsimp only
  rw [advanced]
  generalize same : s.advance input.now = t at held
  rcases kind with ⟨ingress | admit, refresh⟩ | tick | ⟨release, rows⟩
  · simp only [ingress, State.ingress, ordinary_gate, ordinary_blocked, ordinary_observe]
    rfl
  · simp only [admit, State.admit, refresh, ite_true, ordinary_gate, ordinary_observe]
    split
    · rfl
    · rw [show (ordinary t).wall = t.wall from rfl, ordinary_consume, ordinary_rule]
      exact ordinary_remember _ input _ _ refresh rfl held
  · simp only [tick, ordinary_observe]
  · have own : ∀ c ∈ t.candidates, c.id = input.id ∨ c.escape = input.id →
        c.refresh = true ∧ c.escape ≠ input.id := by
      intro c known named
      rw [← same] at known
      simp only [State.advance, List.mem_map, List.mem_filter] at known
      obtain ⟨old, ⟨resident, _⟩, rfl⟩ := known
      have := rows old resident
      split at named <;> split <;> simp_all
    have answer : ((ordinary t).release input).2 = (t.release input).2 := by
      have found : (ordinary t).candidates.find? (fun c => c.admitted && (c.id == input.id || c.escape == input.id)) =
          (t.candidates.find? (fun c => c.admitted && (c.id == input.id || c.escape == input.id))).map fun c =>
            { c with own := false, duress := false } := List.find?_map
      unfold State.release
      simp only [Id.run, found]
      cases row : t.candidates.find? (fun c => c.admitted && (c.id == input.id || c.escape == input.id)) with
      | none => simp [pure]
      | some c =>
        have named := List.find?_some row
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at named
        obtain ⟨refresh, other⟩ := own c (List.mem_of_find?_eq_some row) named.2
        have hot : (c.escape == input.id) = false := by simp [other]
        have due : (ordinary t).eligible { c with own := false, duress := false } false input.elapsed =
            t.eligible c false input.elapsed := by
          simp only [State.eligible, State.closeRead, State.closesAt, ordinary_blocked, refresh]
          rfl
        have read : (ordinary t).closeRead { c with own := false, duress := false } false = t.closeRead c false := rfl
        simp only [Option.map_some, hot, due, read, pure, Bool.false_and, Bool.false_eq_true, ite_false,
          State.closesAt]
        rw [show (ordinary t).config = t.config from rfl,
          show ∀ fee, Candidate.replaces { c with own := false, duress := false } fee = c.replaces fee from fun _ => rfl]
        simp only [apply_ite Prod.snd, ordinary_observe]
        rfl
    simp only [release, revision5_release_leaves_no_trace, answer]
    split <;> rfl

/-- `SPN-18`: only a right PIN on a guardian that is not locked out gets as far as a ruling, and so as
far as the backend. -/
theorem revision5_only_a_right_pin_waits (s : State) (input : Command)
    (waits : (s.arm input).2.code = "armed") :
    input.pin ≠ 0 ∧ s.pinLockedUntil ≤ input.elapsed / 1000 := by
  have coded : ∀ gate : Gate, gate.code ≠ "armed" := by
    intro gate
    cases gate <;> first | decide | (rename_i reason; cases reason <;> decide)
  unfold State.arm at waits
  dsimp only at waits
  split at waits
  · exfalso
    revert waits
    simp only [State.observe, State.ingressGate]
    repeat' split
    all_goals decide
  · split at waits
    · exact absurd ((revision5_remember_answers_by_gate _ _ _ _ _).2.symm.trans waits) (coded _)
    · split at waits
      · exact absurd ((revision5_remember_answers_by_gate _ _ _ _ _).2.symm.trans waits) (coded _)
      · split at waits <;> rename_i found
        · exact absurd ((revision5_remember_answers_by_gate _ _ _ _ _).2.symm.trans waits) (coded _)
        · simp only [State.chargePin, State.consume] at found
          by_cases open_ : input.elapsed / 1000 < s.pinLockedUntil
          · simp [open_] at found
          · by_cases wrong : input.pin = 0
            · simp [open_, wrong] at found
            · exact ⟨wrong, Nat.not_lt.mp open_⟩

/-- The second step of a Spend judges no PIN: it reads neither the verdict nor the budget. -/
theorem revision5_ruling_reads_no_pin (s : State) (input : Command) (pin until_ : Nat)
    (failures : List Nat) (spend : input.refresh = false) :
    ({ s with pinFailures := failures, pinLockedUntil := until_ }.admit { input with pin }).2 =
      (s.admit input).2 := by
  have ruled : ∀ (gate : Gate) (row : Consumed),
      ({ s with pinFailures := failures, pinLockedUntil := until_ }.remember { input with pin }
        gate row).2 = (s.remember input gate row).2 := by
    intro gate row
    unfold State.remember
    dsimp only
    split
    · cases gate == .repeated <;> rfl
    · rfl
  cases input
  dsimp only at spend
  subst spend
  unfold State.admit
  simp only [Bool.false_eq_true, ite_false]
  generalize found : s.ruling _ = waiting
  have same : { s with pinFailures := failures, pinLockedUntil := until_ }.ruling _ = waiting := found
  rw [same]
  cases waiting with
  | none => rfl
  | some row =>
    dsimp only
    cases s.locked || s.poisoned with
    | true => rfl
    | false => exact ruled _ row

/-- A relayed answer passed every gate that leaves the nonce unused, and the gate that answered it is
one that may relay. The second step of a Spend finds the intent that its first step wrote. -/
theorem revision5_admission_relay (s : State) (input : Command) :
    ((s.arm input).2.relay = true → s.ingressGate input = "ok" ∧ ∃ gate : Gate,
      gate.propagates input.refresh = true ∧ (s.arm input).2.code = gate.code) ∧
    ((s.admit input).2.relay = true →
      (if input.refresh then s.ingressGate input = "ok"
        else ∃ row ∈ s.consumed, row.nonce = input.nonce ∧ row.intent.ruling = true) ∧
      ∃ gate : Gate, gate.propagates input.refresh = true ∧ (s.admit input).2.code = gate.code) := by
  have gated : ∀ accepts result, Settled s input accepts result → result.2.relay = true →
      ∃ gate : Gate, gate.propagates input.refresh = true ∧ result.2.code = gate.code := by
    intro _ result ⟨u, _, shape⟩ relayed
    rcases shape with ⟨_, quiet, _⟩ | ⟨gate, row, delay, ruled, _⟩
    · simp [quiet] at relayed
    · have answer := revision5_remember_answers_by_gate u input gate row delay
      rw [ruled] at relayed ⊢
      exact ⟨gate, answer.1 ▸ relayed, answer.2⟩
  refine ⟨fun relayed => ⟨?_, gated _ _ (revision5_arm_settles s input) relayed⟩,
    fun relayed => ⟨?_, gated _ _ (revision5_admit_settles s input) relayed⟩⟩
  · unfold State.arm at relayed
    dsimp only at relayed
    split at relayed
    · simp [State.observe] at relayed
    · rename_i passed
      simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, not_or, Decidable.not_not] at passed
      exact passed.1
  · unfold State.admit at relayed
    dsimp only at relayed
    split
    · rename_i refresh
      simp only [refresh, ite_true] at relayed
      split at relayed
      · simp [State.observe] at relayed
      · rename_i passed
        simpa using passed
    · rename_i refresh
      simp only [refresh, Bool.false_eq_true, ite_false] at relayed
      split at relayed
      · simp [State.observe] at relayed
      · rename_i row found
        have known := List.find?_some found
        simp only [Bool.and_eq_true, beq_iff_eq] at known
        exact ⟨row, List.mem_of_find?_eq_some found, known⟩

/-- End to end: a Spend with a policy violation gets that violation as its answer, reaches no
peer and leaves this node outside the Carrier's holder set. Only a full history answers before it. -/
theorem revision5_violating_spend_stays_local (s : State) (input : Command) (reason : Violation)
    (policy : reason ≠ .hotBudget) (spend : input.refresh = false)
    (passed : s.ingressGate input = "ok") (entered : s.entryGate input = none)
    (timely : s.lateGate input = none) (unlocked : s.pinLockedUntil ≤ input.elapsed / 1000)
    (pin : input.pin ≠ 0) (decoded : input.malformed = false) (fresh : s.retained input = false)
    (evidence : input.present = true) (violated : input.violation s.config = some reason) :
    let armed := (s.arm input).1
    if s.room input then
      (armed.admit input).2.code = reason.code ∧ (armed.admit input).2.relay = false ∧
        (armed.admit input).1.candidates = s.candidates
    else (armed.admit input).2.code = "history" := by
  let intent : Intent := { id := (s.retainedPair input).1, escape := (s.retainedPair input).2
                           duress := input.pin == 2, firstSeen := min s.wall input.seen, ruling := true }
  let endsAt := input.elapsed + 1000 * (input.expiry - s.wall)
  let held := s.consume input endsAt intent
  let row : Consumed := ⟨input.nonce, input.expiry, endsAt, intent⟩
  have waits : (s.arm input).1 = held := by
    have timely : held.lateGate input = none := timely
    have charge : held.chargePin input = (held, none, 0) := by
      simp [State.chargePin, held, State.consume, Nat.not_lt.mpr unlocked, pin]
    simp only [State.arm, passed, entered, spend, bne_self_eq_false, Bool.or_false,
      Bool.false_eq_true, ite_false]
    simp only [held, endsAt, intent] at timely charge ⊢
    simp only [timely, charge]
  have free : (s.locked || s.poisoned) = false := by
    cases shut : s.locked || s.poisoned with
    | false => rfl
    | true => simp [State.ingressGate, shut] at passed
  have found : held.ruling input.nonce = some row := by
    simp [State.ruling, held, row, State.consume, intent]
  have ruled : held.ruleSpend input = if s.room input then .violation reason else .history := by
    have fresh : held.retained input = false := fresh
    have room : held.room input = s.room input := rfl
    cases found : s.room input <;>
      simp [State.ruleSpend, decoded, fresh, evidence, held, violated, room, found]
  have result : held.admit input = held.remember input (held.ruleSpend input) row := by
    have timely : held.lateGate input = none := timely
    have free : (held.locked || held.poisoned) = false := free
    simp [State.admit, spend, found, free, timely]
  intro armed
  simp only [armed, waits, result, ruled]
  split
  · have hidden := revision5_policy_refusal_private held input (.violation reason) row 0
      (.inr (.inr (.inr (.inr (.inr ⟨reason, policy, rfl⟩)))))
    exact ⟨(revision5_remember_answers_by_gate held input _ _ 0).2, hidden⟩
  · exact (revision5_remember_answers_by_gate held input _ _ 0).2

/-- The first violation of a decodable, fresh Spend is the one the caller is told, unless the history
has no room for the request, which gate 20a finds first. -/
theorem revision5_violation_preserved (s : State) (input : Command) (reason : Violation)
    (decoded : input.malformed = false) (fresh : s.retained input = false)
    (evidence : input.present = true) (violated : input.violation s.config = some reason) :
    s.ruleSpend input = (if s.room input then .violation reason else .history) ∧
      (Gate.violation reason).code = reason.code := by
  cases room : s.room input <;>
    simp [State.ruleSpend, decoded, fresh, evidence, violated, Gate.code, room]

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
    (row : Consumed) (delay : Nat) (known : s.acceptance input = some first) :
    let result := s.remember input .repeated row delay
    result.2.firstSeen = first.firstSeen ∧ result.2.remaining = first.remaining ∧
      result.2.relay = true ∧ result.1.charges = s.charges := by
  cases kind : input.refresh <;>
    simp [State.remember, State.observe, State.charged, Gate.stages, Gate.propagates, known, kind]

/-- An acceptance is retained under its key, so the same request under a new nonce repeats it. -/
theorem revision5_acceptance_retained (s : State) (input : Command) (row : Consumed) (delay : Nat)
    (keyed : input.key.isEmpty = false) :
    (s.remember input .accepted row delay).1.retained input = true := by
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
