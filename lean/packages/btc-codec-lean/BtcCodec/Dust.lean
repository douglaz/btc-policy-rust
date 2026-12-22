import BtcCodec.Tx

namespace BtcCodec

def dustRelayFee : Nat := 3000

/-- Core's `CScript::IsWitnessProgram`: 4 to 42 bytes, a version opcode (`OP_0` or `OP_1`
to `OP_16`), then one direct push of the rest of the script. -/
def witnessProgram (script : Bytes) : Bool :=
  match script with
  | version :: push :: _ =>
    decide (4 ≤ script.length ∧ script.length ≤ 42 ∧
      (version.toNat = 0 ∨ (0x51 ≤ version.toNat ∧ version.toNat ≤ 0x60)) ∧
      push.toNat + 2 = script.length)
  | _ => false

/-- Core's `CScript::IsUnspendable`: an `OP_RETURN` script, or one over `MAX_SCRIPT_SIZE`. -/
def unspendableScript (script : Bytes) : Bool :=
  script.head? == some 0x6a || decide (10000 < script.length)

/-- Bitcoin Core's `GetDustThreshold` for an output paying `script` at the relay
feerate `relay` (sat per 1000 vB): the output's serialized size plus the size of the input
that would spend it (67 vB for a witness program, 148 bytes otherwise), times the rate,
rounded up. An unspendable script has threshold 0. At `dustRelayFee` this gives P2WPKH 294,
P2WSH and P2TR 330, P2SH 540 and P2PKH 546 sat; any other script follows the same rule. -/
def dustThresholdAt (relay : Nat) (script : Bytes) : Nat :=
  if unspendableScript script then 0 else
    let spend := if witnessProgram script then 32 + 4 + 1 + 107 / 4 + 4 else 32 + 4 + 1 + 107 + 4
    let size := 8 + compactSizeLength script.length + script.length + spend
    (relay * size + 999) / 1000

/-- The dust threshold every component uses: Core's default policy (`minimal_non_dust`). -/
def dustThreshold (script : Bytes) : Nat := dustThresholdAt dustRelayFee script

/-- a positive output at or above its own script's dust threshold, equality passing.
The node's core and the offline validator both decide dust with this one function. -/
def aboveDust (relay : Nat) (o : TxOut) : Bool :=
  decide (dustThresholdAt relay o.scriptPubKey ≤ o.amount ∧ 0 < o.amount)

theorem dustThresholdAt_mono {r₁ r₂ : Nat} (s : Bytes) (h : r₁ ≤ r₂) :
    dustThresholdAt r₁ s ≤ dustThresholdAt r₂ s := by
  unfold dustThresholdAt
  split
  · exact Nat.le_refl _
  · exact Nat.div_le_div_right (Nat.add_le_add_right (Nat.mul_le_mul_right _ h) _)

theorem aboveDust_iff (relay : Nat) (o : TxOut) :
    aboveDust relay o = true ↔ dustThresholdAt relay o.scriptPubKey ≤ o.amount ∧ 0 < o.amount := by
  simp [aboveDust]

theorem dustThreshold_p2wpkh (payload : Bytes) (h : payload.length = 20) :
    dustThreshold (0 :: 20 :: payload) = 294 := by
  simp only [dustThreshold, dustThresholdAt, witnessProgram, unspendableScript,
    List.length_cons, List.head?_cons, h]
  decide

theorem dustThreshold_p2wsh (payload : Bytes) (h : payload.length = 32) :
    dustThreshold (0 :: 32 :: payload) = 330 := by
  simp only [dustThreshold, dustThresholdAt, witnessProgram, unspendableScript,
    List.length_cons, List.head?_cons, h]
  decide

theorem dustThreshold_p2tr (payload : Bytes) (h : payload.length = 32) :
    dustThreshold (0x51 :: 32 :: payload) = 330 := by
  simp only [dustThreshold, dustThresholdAt, witnessProgram, unspendableScript,
    List.length_cons, List.head?_cons, h]
  decide

theorem dustThreshold_p2sh (payload : Bytes) (h : payload.length = 20) :
    dustThreshold (0xa9 :: 20 :: payload ++ [0x87]) = 540 := by
  simp only [dustThreshold, dustThresholdAt, witnessProgram, unspendableScript,
    List.cons_append, List.length_cons, List.length_append, List.head?_cons, h]
  decide

theorem dustThreshold_p2pkh (payload : Bytes) (h : payload.length = 20) :
    dustThreshold (0x76 :: 0xa9 :: 20 :: payload ++ [0x88, 0xac]) = 546 := by
  simp only [dustThreshold, dustThresholdAt, witnessProgram, unspendableScript,
    List.cons_append, List.length_cons, List.length_append, List.head?_cons, h]
  decide

theorem dustThreshold_opReturn (payload : Bytes) : dustThreshold (0x6a :: payload) = 0 := by
  simp [dustThreshold, dustThresholdAt, unspendableScript]

end BtcCodec
