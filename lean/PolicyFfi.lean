import PolicyCore
import BtcCodec

namespace PolicyFfi

open PolicyCore
open BtcCodec

private def toListBytes (ba : ByteArray) : List UInt8 := ba.data.toList
private def ofListBytes (bs : List UInt8) : ByteArray := ⟨bs.toArray⟩

private def takeU64 (bs : List UInt8) : Option (Nat × List UInt8) :=
  parseLE 8 bs

private def takeU32 (bs : List UInt8) : Option (Nat × List UInt8) :=
  parseLE 4 bs

private def takeByte (bs : List UInt8) : Option (UInt8 × List UInt8) :=
  match bs with
  | [] => Option.none
  | b :: rest => some (b, rest)

private def parseOutputsLoop : Nat → List UInt8 → Option (List TxOut × List UInt8)
  | 0, bs => some ([], bs)
  | n + 1, bs => do
      let (amount, bs1) ← takeU64 bs
      let (script, bs2) ← parseVarBytes bs1
      let (rest, bs3) ← parseOutputsLoop n bs2
      some ({ amount := amount, scriptPubKey := script } :: rest, bs3)

private def parseTxidListLoop : Nat → List UInt8 → Option (List (List UInt8) × List UInt8)
  | 0, bs => some ([], bs)
  | n + 1, bs => do
      let (txid, bs1) ← parseVarBytes bs
      let (rest, bs2) ← parseTxidListLoop n bs1
      some (txid :: rest, bs2)

/-- Decode immutable Policy config frame (7 × u64 LE = 56 bytes). -/
def decodePolicy (bs : List UInt8) : Option Policy := do
  let (hotMaxTx, b1) ← takeU64 bs
  let (hotMaxWindow, b2) ← takeU64 b1
  let (hotWindowSecs, b3) ← takeU64 b2
  let (maxFeeSats, b4) ← takeU64 b3
  let (holdSecs, b5) ← takeU64 b4
  let (duressDelaySecs, b6) ← takeU64 b5
  let (dustRelayFee, b7) ← takeU64 b6
  if b7.isEmpty then
    some
      { hotMaxTx := hotMaxTx
        hotMaxWindow := hotMaxWindow
        hotWindowSecs := hotWindowSecs
        maxFeeSats := maxFeeSats
        holdSecs := holdSecs
        duressDelaySecs := duressDelaySecs
        dustRelayFee := dustRelayFee }
  else
    Option.none

/-- Decode an Action frame:
    tag 0 = signRequest (txid:varBytes, txClass:u8, fee:u64, verdict:u8, now:u64, nOuts:compactSize, outputs)
    tag 1 = tick (now:u64)
    tag 2 = chainReorg (newHeight:u64, now:u64, nEvicted:compactSize, txids)
    tag 3 = poison -/
def decodeAction (bs : List UInt8) : Option Action := do
  let (tag, b0) ← takeByte bs
  match tag.toNat with
  | 0 =>
      let (txid, b1) ← parseVarBytes b0
      let (clsByte, b2) ← takeByte b1
      let txClass ← TxClass.ofCode clsByte
      let (fee, b3) ← takeU64 b2
      let (vByte, b4) ← takeByte b3
      let verdict ← PinVerdict.ofCode vByte
      let (now, b5) ← takeU64 b4
      let (nOuts, b6) ← parseCompactSize b5
      let (outs, b7) ← parseOutputsLoop nOuts b6
      if b7.isEmpty then some (.signRequest txid txClass outs fee verdict now) else Option.none
  | 1 =>
      let (now, b1) ← takeU64 b0
      if b1.isEmpty then some (.tick now) else Option.none
  | 2 =>
      let (newHeight, b1) ← takeU64 b0
      let (now, b2) ← takeU64 b1
      let (nEv, b3) ← parseCompactSize b2
      let (ev, b4) ← parseTxidListLoop nEv b3
      if b4.isEmpty then some (.chainReorg newHeight ev now) else Option.none
  | 3 =>
      if b0.isEmpty then some .poison else Option.none
  | _ => Option.none

private def encodeEffect : Effect → List UInt8
  | .authorizeSign txid txClass charge =>
      [0, txClass.toCode] ++ encodeVarBytes txid ++ encodeLE 8 charge
  | .enterLockdown =>
      [1]

/-- Canonical reply frame:
    accepted:u8, refusal:u8, statusTag:u8, emittedSigs:u32, pendingCount:u32, remainingBudget:u64,
    nEffects:u32, effects... -/
def encodeStepReply (res : StepResult) : ByteArray :=
  let head :=
    [ if res.obs.accepted then (1 : UInt8) else 0
    , res.obs.refusal.toCode
    , res.obs.statusTag.toUInt8 ]
    ++ encodeLE 4 res.obs.emittedSignatures
    ++ encodeLE 4 res.obs.pendingCount
    ++ encodeLE 8 res.obs.remainingHotBudget
    ++ encodeLE 4 res.effects.length
  let effBytes := res.effects.foldl (fun acc e => acc ++ encodeEffect e) []
  ofListBytes (head ++ effBytes)

/-- Canonical summary frame (23 bytes):
    lockedDown:u8, poisoned:u8, armed:u8, chainHeight:u64, pendingCount:u32, remainingBudget:u64 -/
def encodeSummary (st : NodeState) (now : Nat) : ByteArray :=
  ofListBytes (
    [ if st.lockedDown then (1 : UInt8) else 0
    , if st.poisoned then (1 : UInt8) else 0
    , if st.armed then (1 : UInt8) else 0 ]
    ++ encodeLE 8 st.chainHeight
    ++ encodeLE 4 st.pending.length
    ++ encodeLE 8 (remainingHotBudget st now))

@[export policy_lean_create]
def policyLeanCreate (cfgBytes : ByteArray) : Option NodeState :=
  (decodePolicy (toListBytes cfgBytes)).map NodeState.initial

@[export policy_lean_step]
def policyLeanStep (st : NodeState) (actBytes : ByteArray) : NodeState × ByteArray :=
  match decodeAction (toListBytes actBytes) with
  | Option.none => (st, ByteArray.empty)
  | some act =>
      let res := step st act
      (res.state, encodeStepReply res)

@[export policy_lean_summary]
def policyLeanSummary (st : NodeState) (now : UInt64) : ByteArray :=
  encodeSummary st now.toNat

@[export policy_lean_dust]
def policyLeanDust (scriptBytes : ByteArray) : UInt64 :=
  (dustThreshold (toListBytes scriptBytes)).toUInt64

/-- Compute concrete BIP-143 SIGHASH_ALL (or arbitrary hashType) 32-byte digest from wire bytes:
    txBytes:varBytes || inputIdx:u32 || scriptCode:varBytes || amount:u64 || hashType:u32 -/
@[export policy_lean_bip143]
def policyLeanBip143 (reqBytes : ByteArray) : ByteArray :=
  let parsed : Option (List UInt8) := do
    let bs := toListBytes reqBytes
    let (rawTx, b1) ← parseVarBytes bs
    let (inputIdx, b2) ← takeU32 b1
    let (scriptCode, b3) ← parseVarBytes b2
    let (amount, b4) ← takeU64 b3
    let (hashType, b5) ← takeU32 b4
    if !b5.isEmpty then Option.none
    else
      let tx ← parseTx rawTx
      let pre ← bip143Preimage dsha256 tx inputIdx scriptCode amount hashType
      some (dsha256 pre)
  match parsed with
  | Option.none => ByteArray.empty
  | some digest => ofListBytes digest

@[export policy_lean_apply_carrier]
def policyLeanApplyCarrier (st : NodeState) (tag : UInt8) (cutoffAt : UInt64) : NodeState :=
  let kind : CarrierKind :=
    match tag.toNat with
    | 1 => .duressArm cutoffAt.toNat
    | 2 => .lockdown
    | _ => .heartbeat
  applyCarrier st { senderId := 0, epoch := 0, kind := kind, payload := [] }

@[export policy_lean_recovery_lock]
def policyLeanRecoveryLock (csvBlocks : UInt32) (nSequence : UInt32) : UInt8 :=
  if recoverySequenceMatchesLock csvBlocks.toNat nSequence.toNat then 1 else 0

end PolicyFfi
