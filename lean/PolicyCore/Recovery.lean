namespace PolicyCore

/-- Check BIP-68 relative locktime nSequence for timelocked Recovery spends:
    must be non-final, disable-flag clear, block-based, and >= required CSV blocks. -/
def recoverySequenceMatchesLock (csvBlocks : Nat) (nSequence : Nat) : Bool :=
  let disableBit := (nSequence / 2147483648) % 2
  let typeBit := (nSequence / 4194304) % 2
  let masked := nSequence % 65536
  decide (disableBit = 0) && decide (typeBit = 0) && decide (csvBlocks ≤ masked)

end PolicyCore
