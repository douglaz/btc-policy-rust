import BtcCodec.Tx

/-!
# Canonical parsing

The round-trip theorems show that every parser accepts the encoding of a well-formed value.
This module proves the converse: a parser accepts only that encoding. `parseTx bs = some t`
therefore holds exactly when `bs` is `serializeSegwit t` for a well-formed `t` with at least
one input, so no transaction has a second accepted byte string.

The proofs live apart from the parsers so that a mutated parser still compiles on its own.
The executable vectors then have to reject the mutant as well as the proofs here.
-/

namespace BtcCodec

/-- `p` accepts only `enc x` ahead of the unconsumed suffix, and only for `x` satisfying `ok`. -/
def Canonical (p : Parser α) (enc : α → Bytes) (ok : α → Prop) : Prop :=
  ∀ {bs : Bytes} {x : α} {rest : Bytes}, p bs = some (x, rest) → ok x ∧ enc x ++ rest = bs

theorem decodeLE_lt (xs : Bytes) : decodeLE xs < 2 ^ (8 * xs.length) := by
  induction xs with
  | nil => simp [decodeLE]
  | cons x xs ih =>
    have hx := x.toNat_lt
    rw [decodeLE, List.length_cons, Nat.mul_succ, Nat.pow_add]
    omega

theorem encodeLE_decodeLE (xs : Bytes) : encodeLE xs.length (decodeLE xs) = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    have hx := x.toNat_lt
    have hb : (x.toNat + 256 * decodeLE xs).toUInt8 = x :=
      UInt8.toNat_inj.mp (show (x.toNat + 256 * decodeLE xs) % 256 = x.toNat by omega)
    have hd : (x.toNat + 256 * decodeLE xs) / 256 = decodeLE xs := by omega
    rw [List.length_cons, decodeLE, encodeLE, hb, hd, ih]

theorem parseBytes_canonical {n : Nat} :
    Canonical (parseBytes n) id (fun xs => xs.length = n) := by
  intro bs xs rest h
  simp only [parseBytes] at h
  split at h
  · next hl =>
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj h)
    exact ⟨hl, List.take_append_drop n bs⟩
  · cases h

theorem parseLE_canonical {w : Nat} :
    Canonical (parseLE w) (encodeLE w) (fun n => n < 2 ^ (8 * w)) := by
  intro bs n rest h
  simp only [parseLE, Option.map_eq_some_iff, Prod.exists, Prod.mk.injEq] at h
  obtain ⟨xs, r, hp, rfl, rfl⟩ := h
  obtain ⟨rfl, rfl⟩ := parseBytes_canonical hp
  exact ⟨decodeLE_lt xs, by rw [encodeLE_decodeLE]; rfl⟩

theorem extended_canonical {w low : Nat} :
    Canonical (extended w low) (encodeLE w) (fun n => low ≤ n ∧ n < 2 ^ (8 * w)) := by
  intro bs n rest h
  simp only [extended, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨m, r, hp, h⟩ := h
  split at h
  · next hl =>
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj h)
    obtain ⟨hu, hbs⟩ := parseLE_canonical hp
    exact ⟨⟨hl, hu⟩, hbs⟩
  · cases h

/-- CompactSize minimality: each value has exactly one accepted encoding. -/
theorem parseCompactSize_canonical :
    Canonical parseCompactSize encodeCompactSize (fun n => n < 2 ^ 64) := by
  intro bs n rest h
  cases bs with
  | nil => simp [parseCompactSize] at h
  | cons x xs =>
    have hx := x.toNat_lt
    simp only [parseCompactSize] at h
    split at h
    · next hs =>
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj h)
      exact ⟨by omega, by simp [encodeCompactSize, hs]⟩
    next hs =>
    split at h
    · next h253 =>
      obtain ⟨⟨hl, hu⟩, rfl⟩ := extended_canonical h
      obtain rfl : x = 253 := by simpa using h253
      refine ⟨by omega, ?_⟩
      rw [encodeCompactSize, ite_eq_right (by omega), ite_eq_left (by omega)]
      rfl
    next h253 =>
    split at h
    · next h254 =>
      obtain ⟨⟨hl, hu⟩, rfl⟩ := extended_canonical h
      obtain rfl : x = 254 := by simpa using h254
      refine ⟨by omega, ?_⟩
      rw [encodeCompactSize, ite_eq_right (by omega), ite_eq_right (by omega),
        ite_eq_left (by omega)]
      rfl
    next h254 =>
    obtain ⟨⟨hl, hu⟩, rfl⟩ := extended_canonical h
    have n253 : x.toNat ≠ 253 := fun e => h253 (by simpa using UInt8.toNat_inj.mp e)
    have n254 : x.toNat ≠ 254 := fun e => h254 (by simpa using UInt8.toNat_inj.mp e)
    obtain rfl : x = 255 := UInt8.toNat_inj.mp (show x.toNat = 255 by omega)
    refine ⟨by omega, ?_⟩
    rw [encodeCompactSize, ite_eq_right (by omega), ite_eq_right (by omega),
      ite_eq_right (by omega)]
    rfl

theorem parseVarBytes_canonical :
    Canonical parseVarBytes encodeVarBytes (fun xs => xs.length < 2 ^ 64) := by
  intro bs xs rest h
  simp only [parseVarBytes, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨n, r, hc, hp⟩ := h
  obtain ⟨hn, rfl⟩ := parseCompactSize_canonical hc
  obtain ⟨rfl, rfl⟩ := parseBytes_canonical hp
  exact ⟨hn, by rw [encodeVarBytes, List.append_assoc]; rfl⟩

theorem parseOutPoint_canonical : Canonical parseOutPoint encodeOutPoint OutPoint.WellFormed := by
  intro bs p rest h
  simp only [parseOutPoint, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists,
    Option.pure_def, Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨txid, b1, h1, vout, b2, h2, rfl, rfl⟩ := h
  obtain ⟨hid, rfl⟩ := parseBytes_canonical h1
  obtain ⟨hv, rfl⟩ := parseLE_canonical h2
  exact ⟨⟨hid, hv⟩, by simp [encodeOutPoint]⟩

theorem parseInput_canonical : Canonical parseInput encodeInput TxIn.WellFormed := by
  intro bs i rest h
  simp only [parseInput, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists,
    Option.pure_def, Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨p, b1, h1, s, b2, h2, n, b3, h3, rfl, rfl⟩ := h
  obtain ⟨hp, rfl⟩ := parseOutPoint_canonical h1
  obtain ⟨hs, rfl⟩ := parseVarBytes_canonical h2
  obtain ⟨hn, rfl⟩ := parseLE_canonical h3
  exact ⟨⟨hp, hs, hn⟩, by simp [encodeInput]⟩

theorem parseOutput_canonical : Canonical parseOutput encodeOutput TxOut.WellFormed := by
  intro bs o rest h
  simp only [parseOutput, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists,
    Option.pure_def, Option.some.injEq, Prod.mk.injEq] at h
  obtain ⟨a, b1, h1, s, b2, h2, rfl, rfl⟩ := h
  obtain ⟨ha, rfl⟩ := parseLE_canonical h1
  obtain ⟨hs, rfl⟩ := parseVarBytes_canonical h2
  exact ⟨⟨ha, hs⟩, by simp [encodeOutput]⟩

theorem parseMany_acc_canonical {p : Parser α} {f : α → Bytes} {ok : α → Prop}
    (hp : Canonical p f ok) {n : Nat} {acc xs : List α} {bs rest : Bytes}
    (h : parseMany p n acc bs = some (xs, rest)) :
    ∃ ys, xs = acc.reverse ++ ys ∧ ys.length = n ∧ (∀ y ∈ ys, ok y) ∧
      ys.flatMap f ++ rest = bs := by
  induction n generalizing acc bs with
  | zero =>
    rw [parseMany] at h
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj h)
    exact ⟨[], by simp, rfl, by simp, by simp⟩
  | succ n ih =>
    rw [parseMany] at h
    split at h
    · cases h
    next x r hx =>
    obtain ⟨hok, rfl⟩ := hp hx
    obtain ⟨ys, rfl, rfl, hys, rfl⟩ := ih h
    exact ⟨x :: ys, by simp, rfl, by simpa using ⟨hok, hys⟩, by simp⟩

/-- An exact element count: the parser returns `n` canonical elements and nothing else. -/
theorem parseMany_canonical {p : Parser α} {f : α → Bytes} {ok : α → Prop}
    (hp : Canonical p f ok) {n : Nat} :
    Canonical (parseMany p n []) (List.flatMap f)
      (fun xs => xs.length = n ∧ ∀ x ∈ xs, ok x) := by
  intro bs xs rest h
  obtain ⟨ys, rfl, hn, hys, hb⟩ := parseMany_acc_canonical hp h
  exact ⟨⟨by simpa using hn, by simpa using hys⟩, by simpa using hb⟩

theorem parseCounted_canonical {p : Parser α} {f : α → Bytes} {ok : α → Prop}
    (hp : Canonical p f ok) :
    Canonical (parseCounted p) (counted f)
      (fun xs => xs.length < 2 ^ 64 ∧ ∀ x ∈ xs, ok x) := by
  intro bs xs rest h
  simp only [parseCounted, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨n, r, hc, hm⟩ := h
  obtain ⟨hn, rfl⟩ := parseCompactSize_canonical hc
  obtain ⟨⟨rfl, hxs⟩, rfl⟩ := parseMany_canonical hp hm
  exact ⟨⟨hn, hxs⟩, by rw [counted, List.append_assoc]⟩

theorem parseWitness_canonical : Canonical parseWitness encodeWitness witnessValid :=
  parseCounted_canonical parseVarBytes_canonical

/-- Undoes the continuation copy that `let x ← if c then a else b` puts in both branches. -/
private theorem ite_bind_eq_some {c : Prop} [Decidable c] {a b : Option α} {k : α → Option β}
    {y : β} (h : (if c then a.bind k else b.bind k) = some y) :
    ∃ x, (if c then a else b) = some x ∧ k x = some y := by
  by_cases hc : c
  · rw [ite_eq_left hc] at h ⊢
    exact Option.bind_eq_some_iff.mp h
  · rw [ite_eq_right hc] at h ⊢
    exact Option.bind_eq_some_iff.mp h

/-- The shared transaction tail, given an already validated version and input count. -/
theorem parseBody_canonical {v n : Nat} {wit : Bool} {bs : Bytes} {t : Tx}
    (hv : v < 2 ^ 32) (hn : n < 2 ^ 64) (h0 : n ≠ 0) (h : parseBody v n wit bs = some t) :
    t.WellFormed ∧ t.version = v ∧ t.inputs.length = n ∧ t.witnesses.isEmpty = !wit ∧
      body t t.witnesses = bs := by
  simp only [parseBody, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨ins, b1, h1, outs, b2, h2, h⟩ := h
  obtain ⟨⟨ws, b3⟩, h3, h⟩ := ite_bind_eq_some h
  dsimp only at h
  split at h
  · cases h
  next hany =>
  simp only [Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨lock, r, h4, h⟩ := h
  split at h
  next hr =>
    obtain rfl := Option.some.inj h
    obtain rfl := List.isEmpty_iff.mp hr
    obtain ⟨⟨hlen, hins⟩, rfl⟩ := parseMany_canonical parseInput_canonical h1
    obtain ⟨⟨hoc, houts⟩, rfl⟩ := parseCounted_canonical parseOutput_canonical h2
    obtain ⟨hlock, rfl⟩ := parseLE_canonical h4
    have hic : ins.length < 2 ^ 64 := hlen ▸ hn
    have hi0 : ins ≠ [] := List.ne_nil_of_length_pos (by omega)
    cases wit with
    | false =>
      simp only [Bool.false_eq_true, ite_false, Option.some.injEq, Prod.mk.injEq] at h3
      obtain ⟨rfl, rfl⟩ := h3
      exact ⟨⟨hv, hlock, hic, hoc, hins, houts, by simp, by simp⟩, rfl, hlen, rfl,
        by simp [body]⟩
    | true =>
      simp only [ite_true] at h3
      obtain ⟨⟨hwl, hws⟩, rfl⟩ := parseMany_canonical parseWitness_canonical h3
      have hany : ws.any (fun w => !w.isEmpty) = true := by simpa using hany
      have hw0 : ws ≠ [] := by rintro rfl; simp at hany
      exact ⟨⟨hv, hlock, hic, hoc, hins, houts, hws, fun _ => ⟨hi0, hwl.trans hlen.symm, hany⟩⟩,
        rfl, hlen, by simp [hw0], by simp [body]⟩
  · cases h

/-- `parseTx` accepts exactly the canonical bytes of well-formed transactions with an input. -/
theorem parseTx_eq_some_iff {bs : Bytes} {t : Tx} :
    parseTx bs = some t ↔ t.WellFormed ∧ t.inputs ≠ [] ∧ serializeSegwit t = bs := by
  constructor
  · intro h
    simp only [parseTx, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
    obtain ⟨v, b1, hpv, n, b2, hpn, h⟩ := h
    obtain ⟨hv, rfl⟩ := parseLE_canonical hpv
    obtain ⟨hn, rfl⟩ := parseCompactSize_canonical hpn
    split at h
    · next hz =>
      subst hz
      simp only [Option.bind_eq_some_iff, Prod.exists] at h
      obtain ⟨flag, b3, hf, h⟩ := h
      split at h
      · cases h
      next hflag =>
      simp only [Option.bind_eq_some_iff, Prod.exists] at h
      obtain ⟨count, b4, hc, h⟩ := h
      split at h
      · cases h
      next hcount =>
      obtain ⟨-, rfl⟩ := parseLE_canonical hf
      obtain ⟨hcn, rfl⟩ := parseCompactSize_canonical hc
      obtain rfl : flag = 1 := by simpa using hflag
      obtain ⟨wf, rfl, rfl, he, rfl⟩ := parseBody_canonical hv hcn hcount h
      have he : t.witnesses.isEmpty = false := by simpa using he
      have hmarker : encodeCompactSize 0 = [0] := rfl
      have hflag : encodeLE 1 1 = [1] := rfl
      exact ⟨wf, List.ne_nil_of_length_pos (by omega),
        by simp [serializeSegwit, he, hmarker, hflag]⟩
    · next hz =>
      obtain ⟨wf, rfl, rfl, he, rfl⟩ := parseBody_canonical hv hn hz h
      have hw : t.witnesses = [] := List.isEmpty_iff.mp (by simpa using he)
      exact ⟨wf, List.ne_nil_of_length_pos (by omega),
        by simp [serializeSegwit, serializeLegacy, hw]⟩
  · rintro ⟨wf, hi, rfl⟩
    by_cases hw : t.witnesses = []
    · simpa [serializeSegwit, hw] using parseTx_serializeLegacy wf hw hi
    · exact parseTx_serializeSegwit wf (wf.framing hw).2.2

/-- Parser soundness: accepted bytes are the canonical serialization of a well-formed value. -/
theorem parseTx_canonical (bs : Bytes) (t : Tx) :
    parseTx bs = some t → t.WellFormed ∧ serializeSegwit t = bs :=
  fun h => ⟨(parseTx_eq_some_iff.mp h).1, (parseTx_eq_some_iff.mp h).2.2⟩

/-- Non-malleability of the wire form: no transaction has two accepted byte strings. -/
theorem parseTx_injective {a b : Bytes} {t : Tx}
    (ha : parseTx a = some t) (hb : parseTx b = some t) : a = b :=
  (parseTx_canonical a t ha).2.symm.trans (parseTx_canonical b t hb).2

private def inputless : Tx := ⟨2, [], [⟨1, List.replicate 34 0 ++ [1, 0]⟩], [], 0⟩
private def witnessTwin : Tx :=
  ⟨2, [⟨⟨List.replicate 7 0 ++ 36 :: List.replicate 24 0, 0⟩, [], 0⟩], [], [[[]]], 0⟩

/-- The input condition is necessary. A well-formed transaction without inputs can share its
bytes with a witness transaction, and that witness transaction is the one `parseTx` returns. -/
theorem parseTx_empty_inputs_counterexample :
    ∃ x y : Tx, x.WellFormed ∧ y.WellFormed ∧ x ≠ y ∧
      serializeSegwit x = serializeSegwit y ∧ parseTx (serializeSegwit x) = some y := by
  have hx : inputless.WellFormed := by
    constructor <;> simp [inputless, TxOut.WellFormed]
  have hy : witnessTwin.WellFormed := by
    constructor <;> simp [witnessTwin, TxIn.WellFormed, OutPoint.WellFormed, witnessValid]
  have e : serializeSegwit inputless = serializeSegwit witnessTwin := by decide
  exact ⟨inputless, witnessTwin, hx, hy, by decide, e,
    parseTx_eq_some_iff.mpr ⟨hy, by decide, e.symm⟩⟩

@[simp] theorem to_fromByteArray (bs : ByteArray) : toByteArray (fromByteArray bs) = bs := by
  simp [fromByteArray, toByteArray]

/-- `parseTx_canonical` for callers holding a `ByteArray`. -/
theorem parseTx_canonical_byteArray (bs : ByteArray) (t : Tx) :
    parseTx (fromByteArray bs) = some t →
      t.WellFormed ∧ toByteArray (serializeSegwit t) = bs := by
  intro h
  obtain ⟨wf, e⟩ := parseTx_canonical _ t h
  exact ⟨wf, by rw [e, to_fromByteArray]⟩

end BtcCodec
