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
  , ``PolicyProofs.allAboveDust_implies_mem
  , ``PolicyProofs.law2_poison_irreversible
  , ``PolicyProofs.law2_poison_no_effects
  , ``PolicyProofs.law2_lockdown_irreversible
  , ``PolicyProofs.law2_armed_irreversible
  , ``PolicyProofs.law2_armed_never_authorizes_hot
  , ``PolicyProofs.law4_reorg_never_amplifies_hot_budget
  , ``PolicyProofs.law4_hot_admit_respects_caps
  , ``PolicyProofs.law4_spn26_fee_before_dust
  , ``PolicyProofs.law1_pre_horizon_step_silence
  , ``PolicyProofs.law1_pre_horizon_trace_silence
  , ``BtcCodec.bip143_all_signed_fields
  , ``BtcCodec.parseTx_serializeSegwit
  , ``BtcCodec.parseCompactSize_encodeCompactSize
  , ``PolicyProofs.fed_armed_monotone
  , ``PolicyProofs.fed_duress_blocks_hot_quorum
  , ``PolicyProofs.fed_reorg_never_amplifies_budget
  , ``PolicyProofs.fed_broadcast_pre_horizon_silence
  , ``PolicyProofs.fed_carrier_wire_length_constant
  , ``PolicyProofs.fed_applyCarrier_poison_inert
  , ``PolicyProofs.fed_applyCarrier_armed_monotone
  , ``PolicyProofs.recoverySequenceMatchesLock_sound
  , ``PolicyProofs.law3_quorum_empty_false
  , ``PolicyProofs.law3_quorum_requires_t_receipts
  , ``PolicyProofs.law3_poison_blocks_all_tx_classes
  , ``PolicyProofs.law4_hot_admit_preserves_window_bound
  , ``PolicyProofs.ceremony_valid_implies_blocking_minority_blocks
  , ``PolicyProofs.recovery_lock_rejects_disable_bit
  , ``PolicyProofs.recovery_lock_rejects_time_bit
  , ``PolicyProofs.trace_poison_irreversible_and_zero_effects
  , ``PolicyProofs.trace_armed_never_authorizes_hot
  , ``PolicyProofs.trace_reorg_sequence_never_amplifies_budget
  , ``PolicyProofs.trace_sign_sequence_preserves_window_bound
  , ``PolicyProofs.fed_trace_pre_horizon_silence
  , ``PolicyProofs.fed_trace_duress_blocks_hot_quorum_forever
  , ``PolicyProofs.fed_trace_reorg_sequence_never_amplifies_any_node
  , ``PolicyProofs.fed_applyCarrier_all_armed_monotone
  , ``PolicyProofs.law2_freeze_zero_effects
  , ``PolicyProofs.law2_freeze_armed_irreversible
  , ``PolicyProofs.law1_freeze_pre_horizon_silence
  , ``PolicyProofs.law2_lockdown_escape_never_authorizes_hot
  , ``PolicyProofs.law2_lockdown_escape_poison_blocked
  , ``PolicyProofs.law4_escape_admit_respects_script_fee_and_dust
  , ``PolicyProofs.law2_freeze_poison_irreversible
  , ``PolicyProofs.law2_freeze_lockdown_irreversible
  , ``PolicyProofs.law4_freeze_never_amplifies_hot_budget
  , ``PolicyProofs.law2_lockdown_escape_preserves_state
  , ``PolicyProofs.law4_outputsAllowed_hot_mem
  , ``PolicyProofs.law4_outputsAllowed_escape_mem
  , ``PolicyProofs.law3_recordSig_preserves_no_equivocation
  , ``PolicyProofs.law3_recordSig_monotone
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
  , ``PolicyProofs.exhibit_spn26_dual_fault_fee_first
  , ``PolicyProofs.exhibit_csv_144_accepts_and_rejects
  , ``PolicyProofs.exhibit_3of5_twin_pre_horizon_silence
  , ``PolicyProofs.exhibit_3of5_armed_minority_blocks_quorum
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
