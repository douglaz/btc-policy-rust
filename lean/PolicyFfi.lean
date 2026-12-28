import PolicyCore
import BtcCodec
import Lean.Data.Json.Parser

namespace PolicyFfi

open PolicyCore
open BtcCodec

private def toListBytes (ba : ByteArray) : List UInt8 := ba.data.toList
private def ofListBytes (bs : List UInt8) : ByteArray := ⟨bs.toArray⟩

private def takeU64 (bs : List UInt8) : Option (Nat × List UInt8) :=
  parseLE 8 bs

private def takeU32 (bs : List UInt8) : Option (Nat × List UInt8) :=
  parseLE 4 bs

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

@[export policy_lean_recovery_lock]
def policyLeanRecoveryLock (csvBlocks : UInt32) (nSequence : UInt32) : UInt8 :=
  if recoverySequenceMatchesLock csvBlocks.toNat nSequence.toNat then 1 else 0

end PolicyFfi

namespace PolicyFfi

open Lean PolicyCore.Revision5

private def jsonFromBytes (bytes : ByteArray) : Except String Json := do
  let some text := String.fromUTF8? bytes | throw "invalid UTF-8"
  Json.parse text

@[export policy_lean_rev5_create]
def rev5Create (bytes : ByteArray) : Option State :=
  match jsonFromBytes bytes >>= fromJson? with
  | .ok config => some { config }
  | .error _ => none

@[export policy_lean_rev5_step]
def rev5Step (state : State) (bytes : ByteArray) : State × ByteArray :=
  match jsonFromBytes bytes >>= fromJson? with
  | .ok input =>
    let (next, reply) := step state input
    (next, (toJson reply).compress.toUTF8)
  | .error _ => (state, ByteArray.empty)

end PolicyFfi
