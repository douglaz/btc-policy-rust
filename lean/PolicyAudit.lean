import Lean
import Lean.Util.CollectAxioms
import PolicyProofs
import PolicyFfi

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

private def requiredTheorems : List Name :=
  [ ``PolicyProofs.dust_p2wpkh_exact
  , ``PolicyProofs.dust_p2wsh_exact
  , ``PolicyProofs.dust_p2tr_exact
  , ``PolicyProofs.dust_p2sh_exact
  , ``PolicyProofs.dust_p2pkh_exact
  , ``PolicyProofs.dust_op_return_zero
  , ``BtcCodec.bip143_all_signed_fields
  , ``BtcCodec.parseTx_serializeSegwit
  , ``BtcCodec.parseCompactSize_encodeCompactSize
  , ``PolicyProofs.recoverySequenceMatchesLock_sound
  , ``PolicyProofs.recovery_lock_rejects_disable_bit
  , ``PolicyProofs.recovery_lock_rejects_time_bit
  , ``PolicyProofs.revision5_lockdown_irreversible
  , ``PolicyProofs.revision5_pre_horizon_silence
  , ``PolicyProofs.revision5_open_intent_covers_refresh
  , ``PolicyProofs.revision5_armed_blocks_hot
  , ``PolicyProofs.revision5_escape_requires_lockdown
  , ``PolicyProofs.revision5_settled_blocks_hot
  , ``PolicyProofs.revision5_only_the_window_ends_an_escape
  , ``PolicyProofs.revision5_release_binds_one_commitment
  , ``PolicyProofs.revision5_release_leaves_no_trace
  , ``PolicyProofs.revision5_branches_exclusive
  , ``PolicyProofs.revision5_accepted_spend_fits
  , ``PolicyProofs.revision5_hot_window
  , ``PolicyProofs.revision5_hot_window_bound
  , ``PolicyProofs.revision5_refund_is_unexposed
  , ``PolicyProofs.revision5_escape_row_lives_to_its_close
  , ``PolicyProofs.revision5_windows_held
  , ``PolicyProofs.revision5_row_leaves_by_its_own_times
  , ``PolicyProofs.revision5_armed_cutoff_never_extends
  , ``PolicyProofs.revision5_a_corrected_clock_is_followed
  , ``PolicyProofs.revision5_pruned_nonce_stays_expired
  , ``PolicyProofs.revision5_refresh_refusal_ignores_the_arm
  , ``PolicyProofs.revision5_ratchet_outlives_a_corrected_clock
  , ``PolicyProofs.revision5_channel_clock_is_its_own
  , ``PolicyProofs.revision5_no_escape_before_its_window
  , ``PolicyProofs.revision5_spend_relay_gates
  , ``PolicyProofs.revision5_staged_gates_relay
  , ``PolicyProofs.revision5_policy_refusal_private
  , ``PolicyProofs.revision5_remember_answers_by_gate
  , ``PolicyProofs.revision5_admission_relay
  , ``PolicyProofs.revision5_violating_spend_stays_local
  , ``PolicyProofs.revision5_violation_preserved
  , ``PolicyProofs.revision5_violation_order
  , ``PolicyProofs.revision5_retained_key_repeats
  , ``PolicyProofs.revision5_repeat_is_verbatim
  , ``PolicyProofs.revision5_acceptance_retained
  , ``PolicyProofs.revision5_export_window
  , ``PolicyProofs.exhibit_csv_144_accepts_and_rejects
  , ``PolicyProofs.exhibit_repeated_decisions_keep_no_old_row
  ]

def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `PolicyProofs }, { module := `PolicyFfi }] {}
  let ctx : Core.Context := { fileName := "<policy-audit>", fileMap := default }
  let st : Core.State := { env := env }
  let auditAction : CoreM (Bool × Nat × Nat) := do
    let mut failed := false
    let mut checkedReq : Nat := 0
    for nm in requiredTheorems do
      match env.find? nm with
      | none =>
          IO.eprintln s!"FAIL: missing required theorem {nm}"
          failed := true
      | some (.thmInfo _) =>
          let axioms ← collectAxioms nm
          for ax in axioms do
            if !allowedAxioms.contains ax then
              IO.eprintln s!"FAIL: forbidden axiom {ax} in {nm}"
              failed := true
          checkedReq := checkedReq + 1
      | some _ =>
          IO.eprintln s!"FAIL: required declaration is not a theorem {nm}"
          failed := true
    let mut checkedDecls : Nat := 0
    for mod in env.header.modules, data in env.header.moduleData do
      let m := mod.module
      let inScope :=
        (`PolicyCore).isPrefixOf m || (`PolicyProofs).isPrefixOf m ||
        (`PolicyFfi).isPrefixOf m || (`BtcCodec).isPrefixOf m
      if !inScope then continue
      for nm in data.constNames do
        checkedDecls := checkedDecls + 1
        let axioms ← collectAxioms nm
        for ax in axioms do
          if !allowedAxioms.contains ax then
            IO.eprintln s!"FAIL: forbidden axiom {ax} in {nm}"
            failed := true
    return (failed, checkedReq, checkedDecls)
  let ((failed, checkedReq, checkedDecls), _) ← auditAction.toIO ctx st
  if failed then
    return 1
  IO.println s!"policy-audit: PASS ({checkedReq} required theorems, {checkedDecls} scoped declarations, standard axioms only)"
  return 0
