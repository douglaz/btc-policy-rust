#!/usr/bin/env python3
"""Planted negative controls: the Lean proofs, the axiom audit and the chain-scan tests each reject
broken semantics."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEAN_DIR = ROOT / "lean"


class Theorem(str):
    """The theorem that a planted fault must break. A build that fails anywhere else, as in a core
    that no longer compiles, shows nothing."""


def declaration_at(source: str, line: int) -> list[str]:
    """The declaration of a Lean source that holds this line, if there is one."""
    above = "\n".join(source.splitlines()[:line])
    head = r"^(?:@\[[^\]\n]*\] *)*(?:(?:private|protected|noncomputable) +)*"
    return re.findall(head + r"(?:theorem|def|abbrev|instance|example)\b *(\S*)", above, re.MULTILINE)[-1:]


def check_attribution() -> None:
    """An error must not count for the declaration before the one that holds it."""
    source = "theorem first : p := by\n  simp\n@[simp] private theorem second : q := by\n  simp\n"
    named = [declaration_at(source, line) for line in (1, 2, 3, 4)]
    if named != [["first"], ["first"], ["second"], ["second"]]:
        raise RuntimeError(f"errors are credited to the wrong declaration: {named}")


def broken_theorems(work: Path, output: str) -> set[str]:
    """The declarations that hold the errors of a Lean build."""
    broken = set()
    for name, line in re.findall(r"^error: (\S+\.lean):(\d+):\d+:", output, re.MULTILINE):
        for source in work.rglob(name):
            broken.update(declaration_at(source.read_text(), int(line)))
    return broken


def run_control(
    name: str,
    rel_file: str,
    old: str,
    new: str,
    cmd: list[str],
    expected: str,
) -> None:
    """Plant one fault and run a command that must fail, and either print every expected line or
    break the expected theorem."""
    with tempfile.TemporaryDirectory(prefix=f"ctrl-{name}-") as td:
        work = Path(td) / "lean"
        shutil.copytree(LEAN_DIR, work, symlinks=True)
        target = work / rel_file
        src = target.read_text()
        if old not in src:
            raise RuntimeError(f"[{name}] mutation anchor not found in {rel_file}")
        target.write_text(src.replace(old, new, 1))
        res = subprocess.run(
            cmd,
            cwd=work,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        if res.returncode == 0:
            raise RuntimeError(
                f"[{name}] NEGATIVE CONTROL FAILED: mutated code passed!\n{res.stdout}"
            )
        if isinstance(expected, Theorem) and expected not in broken_theorems(work, res.stdout):
            raise RuntimeError(f"[{name}] did not break {expected}:\n{res.stdout}")
        for line in [] if isinstance(expected, Theorem) else expected.splitlines():
            if line not in res.stdout:
                raise RuntimeError(
                    f"[{name}] failed with unexpected error (expected {line!r}):\n{res.stdout}"
                )
        print(f"CONTROL PASS (rejected as expected): {name}")


# Name, crate, file relative to `crates`, original text, planted fault, and the test that must fail. A test
# on real processes is named with its file, as in `guardian_start.rs::name`.
RUST_CONTROLS = [
    (
        "history-published-only-under-the-first-pin",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        let decision = state.apply(command, true)?;\n        if known.is_none()",
        "        let before = state.history_used.load(Ordering::Acquire);\n"
        "        let decision = state.apply(command, true)?;\n"
        "        if !command.refresh && self.held.pins.classify(req.pin().as_bytes())? == PinVerdict::Duress {\n"
        "            state.history_used.store(before, Ordering::Release);\n"
        "        }\n"
        "        if known.is_none()",
        "rev5::runtime::drills::a_history_charge_is_published_under_both_pins",
    ),
    (
        "history-counts-the-replay-index",
        "policy-ffi",
        "../lean/PolicyFfi.lean",
        "toJson next.history.used",
        "toJson next.held.used",
        "rev5::tests::history_excludes_the_live_replay_index_and_its_pruning",
    ),
    (
        "refresh-passes-a-pending-spend",
        "policy-ffi",
        "../lean/PolicyCore/Revision5.lean",
        "  !s.pending.isEmpty || s.consumed.any",
        "  s.consumed.any",
        "rev5::tests::a_refresh_waits_for_a_pending_spend_and_for_nothing_else",
    ),
    (
        "longer-length-taken",
        "policy-node",
        "policy-btc/src/psbt.rs",
        "    if value < least {",
        "    if value < least && false {",
        "rev5::runtime::drills::a_length_in_a_longer_form_is_refused_on_both_routes",
    ),
    (
        "longer-field-type-taken",
        "policy-node",
        "policy-btc/src/psbt.rs",
        "    read_compact_size(&key, &mut 0)?;\n",
        "",
        "rev5::runtime::drills::a_length_in_a_longer_form_is_refused_on_both_routes",
    ),
    (
        "negative-zero-in-an-artifact",
        "policy-fed",
        "policy-fed/src/rev5/artifact.rs",
        "    exact_numbers(text)?;\n    serde_json::from_str::<Strict>(text)",
        '    exact_numbers(text)?;\n    let text = &text.replace("-0", " 0");\n    serde_json::from_str::<Strict>(text)',
        "rev5::artifact::tests::artifact_numbers_and_names_are_strict_at_every_depth",
    ),
    (
        "psbt-with-a-json-escape",
        "policy-fed",
        "policy-fed/src/rev5/wire.rs",
        "    <&str>::deserialize(source).map(str::to_owned)",
        "    String::deserialize(source)",
        "rev5::wire::tests::a_request_is_an_object_at_every_level",
    ),
    (
        "taproot-leaf-judged-by-the-library",
        "policy-btc",
        "policy-btc/src/destination.rs",
        "            return Descriptor::from_tree(Tree::from_str(body)?.root()).map(Self::Descriptor);",
        "            return body.parse().map(Self::Descriptor);",
        "destination::tests::the_whole_public_grammar_is_read_and_nothing_else",
    ),
    (
        "equal-multipath-alternatives-taken",
        "policy-btc",
        "policy-btc/src/destination.rs",
        " || unique.len() != choices.len() {",
        " {",
        "destination::tests::the_whole_public_grammar_is_read_and_nothing_else",
    ),
    (
        "third-branch-of-andor-ignored",
        "policy-btc",
        "policy-btc/src/destination.rs",
        "=> self.script(x) & self.script(y) | self.script(z),",
        "=> self.script(x) & self.script(y) | self.script(z) & false,",
        "destination::tests::a_weak_escape_wallet_is_named",
    ),
    (
        "older-compared-as-a-plain-number",
        "policy-btc",
        "policy-btc/src/destination.rs",
        "lock & 0xffff < if lock & (1 << 22) == 0 { 2016 } else { 2363 }",
        "lock < 2016",
        "destination::tests::a_weak_escape_wallet_is_named",
    ),
    (
        "guardian-skips-the-escape-wallet-check",
        "policy-node",
        "policy-fed/src/rev5/manifest.rs",
        '        if self.network == "bitcoin" {\n            admit_escape',
        '        if self.network == "none" {\n            admit_escape',
        "guardian_start.rs::a_guardian_applies_the_pilot_and_test_override_at_endorsement",
    ),
    (
        "escape-cosigners-not-compared",
        "policy-operator",
        "policy-operator/src/independence.rs",
        "        roles.extend(trail.keys.iter().map(|(_, key)| (x_only(key), role.clone())));\n",
        "",
        "setup.rs::escape_independence_checks_later_cosigners_and_the_inclusive_range",
    ),
    (
        "negated-key-passes-for-another",
        "policy-operator",
        "policy-btc/src/destination.rs",
        '    point[1..].try_into().expect("a compressed key")\n',
        '    let mut x: [u8; 32] = point[1..].try_into().expect("a compressed key");\n    x[0] ^= point[0];\n    x\n',
        "setup.rs::escape_independence_checks_later_cosigners_and_the_inclusive_range",
    ),
    (
        "short-hold-not-asked-about",
        "policy-operator",
        "policy-operator/src/setup.rs",
        "spec.short_hold() {",
        "spec.short_hold().filter(|_| false) {",
        "setup.rs::the_operator_confirms_the_recovery_timelock_before_it_pairs",
    ),
    (
        "peer-history-number-is-printed",
        "policy-operator",
        "policy-operator/src/poll.rs",
        '            _ => ("not reported", false, false),',
        '            _ => (&*Box::leak(value.map(Value::to_string).unwrap_or_default().into_boxed_str()), false, false),',
        "status::tests::history_levels_and_successor_warning_use_only_closed_reports",
    ),
    (
        "memory-lock-failure-ignored",
        "policy-node",
        "policy-ffi/src/locked.rs",
        "            .map_err(refused)?;\n        Ok(locked)",
        "            .or(Ok::<_, String>(()))?;\n        Ok(locked)",
        "guardian_start.rs::a_guardian_that_may_lock_no_memory_ends",
    ),
    (
        "setup-heap-allocation-left-in-memory",
        "policy-ffi",
        "policy-ffi/src/setup_memory.rs",
        "        if erasing() {",
        "        if false {",
        "setup_memory::tests::allocations_freed_during_setup_are_erased",
    ),
    (
        "guardian-key-is-another-child",
        "policy-crypto",
        "policy-crypto/src/rev5.rs",
        "mac(chain, &self.public, 0)",
        "mac(chain, &self.public, 1)",
        "rev5::tests::a_guardians_keys_are_the_published_ones",
    ),
    (
        "invalid-child-taken-with-the-same-parent",
        "policy-crypto",
        "policy-crypto/src/rev5.rs",
        "        loop {\n            let parent = draw()?;\n",
        "        let parent = draw()?;\n        loop {\n",
        "rev5::tests::an_invalid_child_draws_a_new_parent_and_takes_no_other_number",
    ),
    (
        "parent-outlives-the-bundle",
        "policy-node",
        "policy-crypto/src/rev5.rs",
        "                return Ok((signing, parent.public));",
        "                let public = parent.public;\n                std::mem::forget(parent);\n                return Ok((signing, public));",
        "rev5::runtime::drills::a_running_guardian_holds_its_keys_in_locked_memory_alone",
    ),
    (
        "derivation-field-reaches-the-wire",
        "policy-operator",
        "policy-btc/src/signer.rs",
        "            ..PsbtInput::default()\n",
        "            derivations: std::mem::take(&mut input.derivations),\n            ..PsbtInput::default()\n",
        "submit::tests::a_device_finds_its_key_in_every_plan_and_no_guardian_sees_the_field",
    ),
    (
        "validator-without-the-policy-core",
        "policy-verify",
        "policy-verify/src/main.rs",
        "            std::env::set_var(\"LEAN_ABORT_ON_PANIC\", \"1\");\n",
        "",
        "validate.rs::the_validator_runs_without_an_environment",
    ),
    (
        "global-extended-key-taken",
        "policy-operator",
        "policy-btc/src/psbt.rs",
        "            if k[0] == PSBT_GLOBAL_XPUB && profile != Profile::Guardian {",
        "            if k[0] == PSBT_GLOBAL_XPUB && k.len() == 1 {",
        "submit::tests::a_device_finds_its_key_in_every_plan_and_no_guardian_sees_the_field",
    ),
    (
        "uncompressed-derivation-key-taken",
        "policy-btc",
        "policy-btc/src/psbt.rs",
        " && policy_crypto::rev5::point(&key[1..])",
        " && (policy_crypto::rev5::point(&key[1..]) || (key.len() == 66 && key[1] == 4))",
        "rev5::tests::decoding_refuses_final_fields_and_a_foreign_witness_script",
    ),
    (
        "wallet-policy-in-another-key-order",
        "policy-operator",
        "policy-fed/src/rev5/wallet_policy.rs",
        "        if account.definite() != *definite {",
        "        if !vault_keys.contains(&account.definite()) {",
        "setup.rs::a_changed_wallet_policy_is_refused_and_binds_no_other_command",
    ),
    (
        "lost-wallet-policy-read-as-none",
        "policy-operator",
        "policy-fed/src/rev5/wallet_policy.rs",
        "        Ok(true) if !there => {",
        "        Ok(true) if !there && false => {",
        "setup.rs::a_changed_wallet_policy_is_refused_and_binds_no_other_command",
    ),
    (
        "pasted-text-of-the-input-repeated",
        "policy-operator",
        "policy-operator/src/setup/input.rs",
        '.map_err(|_| "invalid setup input: check WIR-14 fields and JSON types")?',
        '.map_err(|_| format!("invalid setup input: {text}"))?',
        "setup.rs::setup_input_is_closed_and_pasted_input_is_private",
    ),
    (
        "setup-in-a-folder-of-another-user",
        "policy-operator",
        "policy-operator/src/rev5.rs",
        "    if !modeless && !own {",
        "    if !modeless && !own && false {",
        "rev5::tests::only_the_output_owner_can_control_its_namespace",
    ),
    (
        "half-given-option-taken",
        "policy-operator",
        "policy-operator/src/setup/input.rs",
        "            if given != wanted {",
        "            if wanted && !given {",
        "setup.rs::setup_input_is_closed_and_pasted_input_is_private",
    ),
    (
        "short-lock-takes-a-fixed-word",
        "policy-operator",
        "policy-operator/src/timelock.rs",
        "        self.mainnet && self.short()\n",
        "        false\n",
        "setup.rs::the_operator_confirms_the_recovery_timelock_before_it_pairs",
    ),
    (
        "share-assigned-after-the-handshake",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        let Some(place) = runtime.places.assign(source.ip()) else {\n            continue;\n        };\n",
        "        let place = runtime.places.assign(source.ip());\n",
        "rev5::runtime::drills::a_share_of_the_connections_is_kept_for_the_other_members",
    ),
    (
        "headers-have-their-own-five-seconds",
        "policy-node",
        "policy-node/src/rev5/http.rs",
        "    tls.complete_io(&mut socket)?;\n    if tls.is_handshaking() {\n        return Err(io::ErrorKind::UnexpectedEof.into());",
        "    tls.complete_io(&mut socket)?;\n    socket.renew();\n    if tls.is_handshaking() {\n        return Err(io::ErrorKind::UnexpectedEof.into());",
        "rev5::runtime::drills::a_share_of_the_connections_is_kept_for_the_other_members",
    ),
    (
        "lockdown-drops-a-peers-copy",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if summary.locked_down && (stale || !carried) {",
        "if summary.locked_down {",
        "rev5::runtime::drills::a_copy_that_comes_after_lockdown_still_counts_its_sender",
    ),
    (
        "repeated-copy-ends-the-escape-view",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '"receipt" => decision.code == "decided",',
        '"receipt" => true,',
        "rev5::runtime::drills::a_copy_that_comes_after_lockdown_still_counts_its_sender",
    ),
    (
        "moved-escape-window-forgotten",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                    || (candidate.is_escape && due(engine, id))\n",
        "",
        "rev5::runtime::drills::an_escape_is_kept_until_the_last_window_it_can_have",
    ),
    (
        "lost-worker-keeps-its-marker",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        if !self.judged {",
        "        if false {",
        "rev5::runtime::drills::a_refresh_waits_for_a_spend_in_its_preflight",
    ),
    (
        "lost-worker-keeps-its-nonce",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        if !self.relayed {",
        "        if self.judged && !self.relayed {",
        "rev5::runtime::drills::a_refresh_waits_for_a_spend_in_its_preflight",
    ),
    (
        "body-left-in-the-read-buffer",
        "policy-node",
        "policy-node/src/rev5/http.rs",
        "io::Cursor<Zeroizing<Vec<u8>>>",
        "io::Cursor<Vec<u8>>",
        "rev5::http::tests::nothing_of_a_body_is_left_when_its_request_ends",
    ),
    (
        "running-keys-in-pages-that-can-be-swapped",
        "policy-node",
        "policy-ffi/src/locked.rs",
        "mlock(pages, size)",
        "mlock(pages, 0)",
        "rev5::runtime::drills::a_running_guardian_holds_its_keys_in_locked_memory_alone",
    ),
    (
        "secret-pages-in-a-dump",
        "policy-crypto",
        "policy-ffi/src/locked.rs",
        "Advice::LinuxDontDump)",
        "Advice::LinuxDoDump)",
        "rev5::tests::each_secret_has_one_copy_and_its_pages_are_locked",
    ),
    (
        "used-stack-left-as-it-was",
        "policy-crypto",
        "policy-crypto/src/lib.rs",
        "            overwrite();\n",
        "            let _ = overwrite;\n",
        "rev5::tests::each_secret_has_one_copy_and_its_pages_are_locked",
    ),
    (
        "test-guardian-on-mainnet",
        "policy-node",
        "policy-node/src/rev5/setup.rs",
        "(!self.host.pilot || self.host.weak)",
        "!self.host.pilot",
        "guardian_start.rs::a_guardian_applies_the_pilot_and_test_override_at_endorsement",
    ),
    (
        "endorsement-ignores-guardian-endpoints",
        "policy-node",
        "policy-node/src/rev5/setup.rs",
        " && manifest.nodes[id].transport_endpoints == self.host.endpoints",
        "",
        "guardian_start.rs::retired_keys_and_a_refused_endorsement_clear_earlier_state",
    ),
    (
        "stale-endorsed-configuration-accepted",
        "policy-node",
        "policy-node/src/rev5/setup.rs",
        ".filter(|endorsed| endorsed.check == check)",
        ".filter(|_| true)",
        "guardian_start.rs::only_the_latest_endorsement_and_preparation_can_start",
    ),
    (
        "preparation-read-into-pageable-memory",
        "policy-node",
        "policy-node/src/rev5/http.rs",
        "policy_ffi::locked::Locked::<PrepareBody>::new()",
        "Ok::<_, String>(Box::<PrepareBody>::default())",
        "rev5::http::tests::a_preparation_is_read_into_locked_pages",
    ),
    (
        "lost-run-says-nothing-was-started",
        "policy-operator",
        "policy-operator/src/setup.rs",
        "!progress.started && !progress.competing",
        "!progress.started",
        "setup::federation_tests::a_run_that_reaches_no_setup_still_finds_the_run_that_won",
    ),
    (
        "pairing-certificate-not-pinned",
        "policy-fed",
        "policy-fed/src/rev5/tls.rs",
        "Arc::new(PinnedTlsKey(guardian))",
        "Arc::new(PinnedTlsKey(public_key(seed)?))",
        "rev5::tls::tests::setup_dial_accepts_only_the_pairing_key",
    ),
    (
        "timelock-confirmation-ignored",
        "policy-operator",
        "policy-operator/src/setup.rs",
        "    lock.ask(io.input, io.err, cancelled)?;",
        "    let _ = lock.ask(io.input, io.err, cancelled);",
        "setup.rs::the_operator_confirms_the_recovery_timelock_before_it_pairs",
    ),
    (
        "late-receipt-makes-a-holder",
        "policy-ffi",
        "../lean/PolicyCore/Revision5.lean",
        "input.expiry != c.expiry ||\n      c.endsAt ≤ input.elapsed then",
        "input.expiry != c.expiry then",
        "rev5::tests::a_nonce_is_pruned_by_an_accept_after_both_its_clocks_and_never_returns",
    ),
    (
        "removed-spend-accepted-again",
        "policy-ffi",
        "../lean/PolicyCore/Revision5.lean",
        "input.id == input.escape || s.removed input || ",
        "input.id == input.escape || ",
        "rev5::tests::a_commitment_that_a_wrong_clock_removed_stays_out_and_keeps_its_duress_bit",
    ),
    (
        "refused-request-gives-its-charge-back",
        "policy-ffi",
        "../lean/PolicyCore/Revision5.lean",
        "  | .violation _ | .escapeViolation _ | .accepted",
        "  | .violation _ | .accepted",
        "rev5::tests::a_full_history_refuses_only_what_is_new",
    ),
    (
        "request-charged-without-its-own-bytes",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "bytes: primary.retained_bytes() + bytes,",
        "bytes: 0 * (primary.retained_bytes() + bytes),",
        "rev5::runtime::drills::a_spend_without_room_in_the_history_is_refused",
    ),
    (
        "escape-operator-on-mainnet",
        "policy-operator",
        "policy-fed/src/rev5/manifest.rs",
        'if self.network == "bitcoin" {\n            return',
        "if false {\n            return",
        "setup.rs::the_configuration_applies_the_timing_ranges_and_defaults",
    ),
    (
        "cpfp-escape-on-mainnet",
        "policy-btc",
        "policy-btc/src/compose.rs",
        "\"bitcoin\" => &[Form::Standalone],",
        "\"bitcoin\" => &[Form::Standalone, Form::Cpfp],",
        "scripted::spend::a_cpfp_escape_is_composed_only_where_no_standalone_one_passes",
    ),
    (
        "equal-salts-enroll-pins",
        "policy-crypto",
        "policy-crypto/src/rev5.rs",
        "if salts[0] == salts[1] {",
        "if false {",
        "rev5::tests::equal_salts_enroll_no_pins",
    ),
    (
        "left-out-wait-is-one-hour",
        "policy-operator",
        "policy-operator/src/setup/input.rs",
        "    21_600\n",
        "    3_600\n",
        "setup.rs::the_configuration_applies_the_timing_ranges_and_defaults",
    ),
    (
        "vault-without-a-duress-delay",
        "policy-operator",
        "policy-fed/src/rev5/manifest.rs",
        "(1..=age).contains(&cfg.duress_delay_secs)",
        "(0..=age).contains(&cfg.duress_delay_secs)",
        "setup.rs::the_configuration_applies_the_timing_ranges_and_defaults",
    ),
    (
        "full-queue-takes-another-relay",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "command.crowded = state.outbox() + relay > RELAYS;",
        "command.crowded = state.outbox() + relay > OUTBOX;",
        "rev5::runtime::drills::a_full_outbound_queue_refuses_a_request_before_its_pin",
    ),
    (
        "relay-reserved-for-one-recipient-alone",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "body + OUTBOX_ROW * (self.manifest.nodes.len() - 1)",
        "body + OUTBOX_ROW",
        "rev5::runtime::drills::a_full_outbound_queue_refuses_a_request_before_its_pin",
    ),
    (
        "relay-charged-beside-its-own-reservation",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            hold.relay = 0;\n",
        "            hold.relay += 0;\n",
        "rev5::runtime::drills::a_full_outbound_queue_refuses_a_request_before_its_pin",
    ),
    (
        "expired-work-keeps-its-space",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if now <= job.until {",
        "if now <= job.until || job.body.len() > 1000 {",
        "rev5::runtime::drills::expired_work_gives_its_space_back_and_ends_no_later_request",
    ),
    (
        "late-ruling-loses-its-space",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        for hold in expired {\n",
        "        state.unfinished.values_mut().for_each(|hold| hold.relay = 0);\n        for hold in expired {\n",
        "rev5::runtime::drills::a_late_ruling_still_has_room_for_its_relay",
    ),
    (
        "queued-body-counted-again-between-others",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "let fresh = bodies.insert(Arc::as_ptr(&job.body));",
        "let fresh = bodies.insert(Arc::as_ptr(&job.body));\n            bodies.retain(|body| *body == Arc::as_ptr(&job.body));",
        "rev5::runtime::drills::expired_work_gives_its_space_back_and_ends_no_later_request",
    ),
    (
        "expired-relay-keeps-its-nonce",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        self.expire(&mut state);\n        if state.unfinished.contains_key(&command.nonce) {\n            return Ok(None);\n        }\n",
        "        if state.unfinished.contains_key(&command.nonce) {\n            return Ok(None);\n        }\n        self.expire(&mut state);\n",
        "rev5::runtime::drills::expired_work_gives_its_space_back_and_ends_no_later_request",
    ),
    (
        "old-relay-ends-the-hold-of-a-new-request",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "state.unfinished.retain(|_, row| row.id != hold);",
        "state.unfinished.clear();",
        "rev5::runtime::drills::expired_work_gives_its_space_back_and_ends_no_later_request",
    ),
    (
        "full-queue-authorizes-a-partial",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if initiate && state.outbox() + partials > OUTBOX {",
        "if false && state.outbox() + partials > OUTBOX {",
        "rev5::runtime::drills::a_full_outbound_queue_authorizes_no_partial",
    ),
    (
        "whole-history-copied-for-one-write",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "const PARTS: usize = 256;",
        "const PARTS: usize = 1;",
        "rev5::runtime::view::tests::a_write_beside_a_snapshot_copies_a_small_part_of_a_full_history",
    ),
    (
        "escape-change-counted-beside-its-coin",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "                live.remove(&point);\n",
        "",
        "rev5::runtime::drills::a_selected_escape_stays_in_the_protected_value_after_its_coin_is_spent",
    ),
    (
        "unconfirmed-escape-value-taken-as-evidence",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "*grounded = coins.iter().all(|coin| coin.output.is_some());",
        "*grounded = coins.iter().all(|_| true);",
        "rev5::runtime::drills::both_pin_paths_retain_the_same_escape_material_slot",
    ),
    (
        "arm-hook-finds-no-pair",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        ".map_or_else(String::new, |id| id.to_string());",
        ".map_or_else(String::new, |_| String::new());",
        "rev5::runtime::drills::a_refused_duress_request_names_only_the_pair_of_its_exact_bytes",
    ),
    (
        "backend-asked-before-the-arm-hook",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            command.pin = 0;\n",
        "            command.pin = 0;\n            self.examine(req, &mut command.clone());\n",
        "rev5::runtime::drills::a_decision_during_the_preflight_reads_the_duress_mark",
    ),
    (
        "duress-alone-allocates-an-escape-history-slot",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                state.escape_history.insert(\n"
        "                    command.escape.clone(),\n"
        "                    EscapeMaterial {\n"
        "                        spend: Arc::clone(&escape.spend),\n"
        "                        selected: false,\n"
        "                        grounded: package.grounded,\n"
        "                    },\n"
        "                );",
        "                let pin = self.held.pins.classify(req.pin().as_bytes())?;\n"
        "                if matches!(pin, PinVerdict::Duress) {\n"
        "                    state.escape_history.insert(\n"
        "                        command.escape.clone(),\n"
        "                        EscapeMaterial { spend: Arc::clone(&escape.spend), selected: false, grounded: package.grounded },\n"
        "                    );\n"
        "                }",
        "rev5::runtime::drills::both_pin_paths_retain_the_same_escape_material_slot",
    ),
    (
        "escape-view-reads-the-whole-pool",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "    let mut first = Reads::default();\n"
        "    first.fetch(rpc, keys.clone())?;\n"
        "    let evidence = evidence()?;",
        '    let read_pool = || rpc.call("getrawmempool", json!([false, true])).map_err(|e| e.to_string());\n'
        "    let sequence = read_pool()?[\"mempool_sequence\"].clone();\n"
        "    let mut first = Reads::default();\n"
        "    first.fetch(rpc, keys.clone())?;\n"
        "    let evidence = evidence()?;\n"
        '    if read_pool()?["mempool_sequence"] != sequence { return Err("pool moved".into()); }',
        "rev5::runtime::drills::unrelated_residents_and_arrivals_do_not_change_the_escape_view",
    ),
    (
        "replacement-treats-an-absent-parent-as-confirmed",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "if reads.0.get(&Query::Resident(txid.clone())) != Some(&Fact::Resident(true)) {",
        "if !reads.0.contains_key(&Query::Resident(txid.clone())) {",
        "rev5::runtime::drills::named_ancestry_reuses_the_diamond_and_proves_refresh_replacement",
    ),
    (
        "escape-view-uses-one-collection",
        "policy-node",
        "policy-node/src/rev5/runtime/view.rs",
        "    let mut first = Reads::default();\n"
        "    first.fetch(rpc, keys.clone())?;\n"
        "    let evidence = evidence()?;\n"
        "    let mut second = Reads::default();\n"
        "    second.fetch(rpc, keys)?;\n"
        "    let after = tip(rpc).map_err(|error| error.to_string())?;\n"
        "    if first != second || &after != before {",
        "    let evidence = evidence()?;\n"
        "    let mut second = Reads::default();\n"
        "    second.fetch(rpc, keys)?;\n"
        "    let after = tip(rpc).map_err(|error| error.to_string())?;\n"
        "    if &after != before {",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "escape-handoff-accepts-stale-view",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if !view.matches(fresh) || !self.view_matches",
        "if false && !view.matches(fresh) || !self.view_matches",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "escape-export-keeps-the-pre-session-fee-class",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "&& self.below_floor(parent.fee, parent.vsize)",
        "&& (true || self.below_floor(parent.fee, parent.vsize))",
        "rev5::runtime::drills::escape_export_checks_the_exact_fee_after_operator_authentication",
    ),
    (
        "escape-permit-ignores-local-authority-generation",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "state.authority_epoch == view.pinned.epoch",
        "(state.authority_epoch == view.pinned.epoch || true)",
        "rev5::runtime::drills::changed_observations_or_authority_prevent_egress",
    ),
    (
        "escape-partial-waits-for-the-requirement",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            command.size = spend.upper_vsize(vault);\n",
        "            command.size = spend.upper_vsize(vault);\n"
        "            if self.operator.is_none() && self.below_floor(spend.fee, command.size) {\n"
        "                return Ok(());\n"
        "            }\n",
        "rev5::runtime::drills::the_sealed_floor_alone_decides_an_escape_partial",
    ),
    (
        "requirement-overrules-an-acceptance",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "(Acceptance::Accepted, _) => {",
        "(Acceptance::Accepted, _) if !self.below_floor(command.fee, vsize) => {",
        "rev5::runtime::drills::the_verdict_and_the_exact_size_choose_the_delivery_of_an_escape",
    ),
    (
        "escape-export-on-the-verdict-alone",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        ".is_ok_and(|rate| u128::from(fee) * 1000 < u128::from(vsize) * u128::from(rate))",
        ".is_ok_and(|rate| u128::from(fee) * 1000 < u128::from(vsize) * u128::from(rate)) || true",
        "rev5::runtime::drills::the_verdict_and_the_exact_size_choose_the_delivery_of_an_escape",
    ),
    (
        "requirement-rounded-to-whole-satoshis",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "u128::from(vsize) * u128::from(rate)",
        "u128::from(vsize) * u128::from(rate.div_ceil(1000) * 1000)",
        "rev5::runtime::drills::the_verdict_and_the_exact_size_choose_the_delivery_of_an_escape",
    ),
    (
        "missing-value-verified-as-zero",
        "policy-btc",
        "policy-btc/src/rev5.rs",
        "if self.valueless {",
        "if false {",
        "rev5::tests::a_refusal_keeps_its_cause_and_its_items",
    ),
    (
        "empty-outputs-answered-before-the-signature",
        "policy-btc",
        "policy-btc/src/rev5.rs",
        "        if !signed {\n",
        "        if !self.tx.outputs.is_empty() && !signed {\n",
        "rev5::tests::a_refusal_keeps_its_cause_and_its_items",
    ),
    (
        "overspend-passes-the-fee-cap",
        "policy-btc",
        "policy-btc/src/rev5.rs",
        "(total(&self.tx.outputs) > total(&self.prevouts))",
        "(total(&self.tx.outputs) > u128::MAX - 1)",
        "rev5::tests::a_refusal_keeps_its_cause_and_its_items",
    ),
    (
        "fan-out-is-no-fault-of-the-class",
        "policy-btc",
        "policy-btc/src/rev5.rs",
        "class != Some(role) || kept > self.tx.inputs.len()",
        "class != Some(role)",
        "rev5::tests::a_refusal_keeps_its_cause_and_its_items",
    ),
    (
        "manifest-digest-with-a-constant-network",
        "policy-fed",
        "policy-fed/src/rev5/manifest.rs",
        "bytes.push(self.network_code()?);",
        "bytes.push(1);",
        "rev5::tls::tests::the_program_computes_the_published_digests",
    ),
    (
        "channel-key-under-another-tag",
        "policy-crypto",
        "policy-crypto/src/rev5.rs",
        "btc-policy/channel-key/v0",
        "btc-policy/channel-key/v1",
        "rev5::tests::the_channel_key_is_the_published_one",
    ),
    (
        "size-bound-above-the-composer",
        "policy-btc",
        "policy-btc/src/rev5.rs",
        "const LONGEST_SIGNATURE: usize = 72;",
        "const LONGEST_SIGNATURE: usize = 73;",
        "rev5::tests::the_size_bound_is_the_one_a_composer_computes",
    ),
    (
        "watchtower-ignores-parent-links",
        "policy-btc",
        "policy-btc/src/chain.rs",
        'if value["previousblockhash"].as_str() != parent',
        'if false && value["previousblockhash"].as_str() != parent',
        "scripted::the_watchtower_retries_the_same_range_after_either_parent_link_fails",
    ),
    (
        "watchtower-starts-at-genesis",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "            None => self.start,",
        "            None => 0,",
        "scripted::the_watchtower_starts_near_the_tip_and_commits_each_pass",
    ),
    (
        "watchtower-skips-reset-lookback",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "None if rewound || self.reset => self.start.min(tip.height.saturating_sub(PASS)),",
        "None if rewound || self.reset => self.start,",
        "scripted::the_watchtower_goes_back_to_the_fork",
    ),
    (
        "operator-uses-the-guardians-framing",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "        if self.operator_framing {\n            let limit = limit.min(OPERATOR_RESPONSE_BYTES);",
        "        if false && self.operator_framing {\n            let limit = limit.min(OPERATOR_RESPONSE_BYTES);",
        "tests::an_operator_reply_ends_at_its_one_content_length_or_with_the_stream",
    ),
    (
        "operator-takes-bytes-past-the-declared-length",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "total.filter(|total| *total <= end)",
        "total.filter(|total| *total <= end).map(|_| end)",
        "tests::an_operator_reply_ends_at_its_one_content_length_or_with_the_stream",
    ),
    (
        "amount-read-as-a-binary-fraction",
        "policy-btc",
        "policy-btc/src/amount.rs",
        "decimal(&number.as_number()?.to_string())?",
        "decimal(&format!(\"{:.8}\", number.as_f64()?))?",
        "amount::tests::an_amount_is_read_exactly_or_not_at_all",
    ),
    (
        "second-read-bound-by-the-id-alone",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        "filter(|raw| Sha256::digest(raw)[..] == proof.digest)",
        "filter(|raw| created(raw, txid).is_some())",
        "scripted::spend::refresh_batches_hold_the_oldest_coins_and_leave_what_no_guardian_releases",
    ),
    (
        "lost-public-key-is-a-success",
        "policy-operator",
        "policy-operator/src/rev5.rs",
        'written.map_err(|error| format!("the output cannot be written: {error}"))',
        "written.or(Ok(()))",
        "setup.rs::receive_and_balance_take_only_a_live_vault",
    ),
    (
        "reply-of-a-guardian-is-decoded",
        "policy-operator",
        "policy-fed/src/rev5/wire.rs",
        "serde_json::from_str::<serde::de::IgnoredAny>(",
        "serde_json::from_str::<std::collections::BTreeMap<String, serde::de::IgnoredAny>>(",
        "delivery::tests::an_echo_in_a_reply_is_copied_nowhere",
    ),
    (
        "decoded-data-charged-after-decoding",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        "            (decoded, Some(DECODED)),\n",
        "            (decoded.max(OPERATOR_RESPONSE_BYTES), Some(DECODED)),\n",
        "scripted::spend::each_budget_is_enough_at_its_limit_and_refused_one_below",
    ),
    (
        "any-failure-is-no-fee-estimate",
        "policy-operator",
        "policy-btc/src/inventory.rs",
        "                (None, Some(said)) if !said.is_empty() && said.iter().all(Value::is_string) => None,\n",
        "                (None, _) => None,\n",
        "refresh::tests::a_plan_says_that_there_is_no_estimate_and_takes_no_other_failure_for_that",
    ),
    (
        "unknown-refusal-number-is-printed",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "_ => (0, ",
        "_ => (code, ",
        "tests::a_refusal_shows_only_a_number_that_this_program_knows",
    ),
    (
        "spender-lookup-with-a-field-twice",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "            if lookup {\n",
        "            if false && lookup {\n",
        "tests::the_spender_lookup_has_each_field_once",
    ),
    (
        "operator-takes-a-reply-without-a-length",
        "policy-btc",
        "policy-btc/src/lib.rs",
        'None => Err(framing("no RPC content length")),',
        "None => rpc_result(status, body, Some(REQUEST_ID)),",
        "tests::an_operator_reply_ends_at_its_one_content_length_or_with_the_stream",
    ),
    (
        "returned-tip-accepts-the-abandoned-fork",
        "policy-btc",
        "policy-btc/src/chain.rs",
        '        if last == tip.height {\n            prove_active_end(backend, &blocks)?;\n        }\n'
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }\n'
        '        if last == tip.height {\n'
        '            if blocks.last().map(|block| &block.anchor) != Some(&tip) {\n'
        '                return Err(bad("the scanned range did not end at the captured tip"));\n'
        '            }\n        } else {\n            prove_active_end(backend, &blocks)?;\n        }',
        '        prove_active_end(backend, &blocks)?;\n'
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }',
        "scripted::a_returning_fork_is_discarded_below_the_captured_tip",
    ),
    (
        "captured-tip-hash-not-compared",
        "policy-btc",
        "policy-btc/src/chain.rs",
        '        if last == tip.height {\n            prove_active_end(backend, &blocks)?;\n        }\n'
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }\n'
        '        if last == tip.height {\n'
        '            if blocks.last().map(|block| &block.anchor) != Some(&tip) {\n'
        '                return Err(bad("the scanned range did not end at the captured tip"));\n'
        '            }\n        } else {\n            prove_active_end(backend, &blocks)?;\n        }',
        '        if !tip.active(backend)? {\n'
        '            return Err(bad("the captured tip was replaced"));\n        }\n'
        '        prove_active_end(backend, &blocks)?;',
        "scripted::a_returning_fork_is_discarded_at_the_captured_tip",
    ),
    (
        "scan-progress-blocks-the-walk",
        "policy-btc",
        "policy-btc/src/scan.rs",
        '            let status = backend.call_quick(method, params);\n'
        '            self.progress = Some((status, true));',
        '            let status = backend.quick(method, params);\n'
        '            self.observe(now, status, say);',
        "scripted::a_slow_progress_read_cannot_hold_up_the_walk",
    ),
    (
        "third-bracket-refuses-a-new-tip",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        '                    inventory.anchor.height\n                ));\n            }',
        '                    inventory.anchor.height\n                ));\n'
        '                if *opened.get(hash).unwrap() == 3 {\n'
        '                    return Err(bad("the backend reported movement three times at one tip").into());\n'
        '                }\n            }',
        "scripted::a_new_tip_after_the_third_bracket_earns_a_bracket",
    ),
    (
        "non-due-escape-gets-backend-work",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                    due(&state.engine, id)\n",
        "                    !candidate.settled || due(&state.engine, id)\n",
        "rev5::runtime::drills::an_escape_that_is_not_due_cannot_delay_a_due_escape",
    ),
    (
        "lockdown-latch-not-published",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            self.locked.store(true, Ordering::Release);",
        "            // Omit the published RAM latch.",
        "rev5::runtime::drills::a_failing_listener_ends_no_guardian",
    ),
    (
        "due-escapes-retained-one-release-at-a-time",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '            if decision.locked_down {\n'
        '                // The core decides by holder quorum and by the Duress bit of every Carrier of the\n'
        '                // pair. Take all its due Escapes before this pass releases or settles one.\n'
        '                for (id, _) in &work {\n'
        '                    if let Some(material) = state.escape_history.get_mut(id) {\n'
        '                        material.selected = true;\n'
        '                    }\n'
        '                }\n'
        '            }\n'
        '            (decision.locked_down, work, observe)\n'
        '        };\n'
        '        let mut failure = None;\n'
        '        for (id, spend) in work {\n'
        '            // Lockdown ends the ordinary work at once, so that it holds up no Escape that is due.\n'
        '            if self.poisoned() || self.locked.load(Ordering::Acquire) != locked {\n'
        '                break;\n'
        '            }\n',
        '            (decision.locked_down, work, observe)\n'
        '        };\n'
        '        let mut failure = None;\n'
        '        for (id, spend) in work {\n'
        '            // Lockdown ends the ordinary work at once, so that it holds up no Escape that is due.\n'
        '            if self.poisoned() || self.locked.load(Ordering::Acquire) != locked {\n'
        '                break;\n'
        '            }\n'
        '            if let Some(slot) = self.state().escape_history.get_mut(&id) {\n'
        '                slot.selected = true;\n'
        '            }\n',
        "rev5::runtime::drills::one_failed_escape_does_not_end_the_release_pass",
    ),
    (
        "scan-with-a-deadline",
        "policy-btc",
        "policy-btc/src/lib.rs",
        "        if !quick {\n            stream.deadline = None;\n        }\n",
        "        let _ = quick;\n",
        "tests::one_deadline_covers_a_reply_that_drips",
    ),
    (
        "stalled-scan-abandoned",
        "policy-btc",
        "policy-btc/src/scan.rs",
        "        if !running {",
        "        if !running || !self.stalled {",
        "scripted::a_stall_is_reported_and_never_abandoned",
    ),
    (
        "scan-published-off-the-chain",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "        let at = self.cache.as_ref().map(|cache| &cache.anchor);",
        "        if let Some(scan) = &inactive_scan { publish(self.sync(), Some(&Arc::new(scan.0.clone())), false); }\n"
        "        let at = self.cache.as_ref().map(|cache| &cache.anchor);",
        "scripted::a_scan_outside_the_disconnect_limit_is_discarded",
    ),
    (
        "finished-scan-forgets-the-repair-base",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "let repair_base = self.repair_base.take().or_else(|| inactive_scan.take());",
        "let repair_base = inactive_scan.take().or_else(|| self.repair_base.take());",
        "scripted::a_second_inactive_scan_does_not_replace_the_held_repair_base",
    ),
    (
        "disconnect-visits-transactions-forward",
        "policy-btc",
        "policy-btc/src/chain.rs",
        'for tx in list(&value["tx"])?.iter().rev() {',
        'for tx in list(&value["tx"])? {',
        "scripted::the_cache_disconnects_by_hash_without_publishing_the_old_branch",
    ),
    (
        "disconnect-forgets-spent-coins",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "cache.coins.insert(coin, amount);",
        "let _ = (coin, amount);",
        "scripted::the_cache_disconnects_by_hash_without_publishing_the_old_branch",
    ),
    (
        "stale-cache-called-ready",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "                self.current = next.anchor == tip;",
        "                self.current = true;",
        "scripted::a_scan_of_hours_is_published_at_its_own_block_and_then_caught_up",
    ),
    (
        "verbose-block-read-whole",
        "policy-btc",
        "policy-btc/src/chain.rs",
        'backend.call_trimmed("getblock"',
        'backend.call("getblock"',
        "scripted::the_watchtower_starts_near_the_tip_and_commits_each_pass",
    ),
    (
        "missing-prevout-skipped",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "if paid.ok_or_else(|| bad(\"block input lacks its previous output\"))? != script {",
        "if paid.unwrap_or_default() != script {",
        "scripted::the_watchtower_starts_near_the_tip_and_commits_each_pass",
    ),
    (
        "operator-skips-the-merkle-root",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        "if block.hash != hash || !block.merkle {",
        "if block.hash != hash {",
        "scripted::the_operator_refuses_bad_blocks",
    ),
    (
        "broadcast-under-the-state-lock",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "if fenced.map(drop).is_some() &&",
        "if fenced.is_some() &&",
        "rev5::runtime::drills::a_silent_backend_holds_up_no_reader_and_no_request",
    ),
    (
        "no-deadline-driver",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '        ("deadline", Runtime::drive_deadline),\n',
        '        ("deadline", |_| ()),\n',
        "rev5::runtime::drills::a_silent_backend_holds_up_no_reader_and_no_request",
    ),
    (
        "refusal-printed-under-the-state-lock",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        '*told = log::ERR.say(format!("the release of {id} was refused: {reason}"));',
        '*told = writeln!(std::io::stderr(), "the release of {id} was refused: {reason}").is_ok();',
        "rev5::runtime::drills::a_stalled_log_reader_stops_neither_lockdown_nor_the_escape",
    ),
    (
        "failed-accept-ends-the-guardian",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        'trouble.wait("accepting a connection", &err);\n                continue;',
        "return Err(err.to_string());",
        "rev5::runtime::drills::a_failing_listener_ends_no_guardian",
    ),
    (
        "lost-escape-abandoned",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "                    due(&state.engine, id)\n",
        "                    !candidate.settled && due(&state.engine, id)\n",
        "rev5::runtime::drills::an_escape_that_the_network_loses_is_sent_again_inside_its_window",
    ),
    (
        "settlement-leaves-a-rival-spend-due",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "        self.defeat(state, &spent)?;\n",
        "        let _: BTreeMap<String, String> = spent;\n",
        "rev5::runtime::drills::a_hot_spend_that_the_network_loses_is_not_sent_again",
    ),
    (
        "replaced-refresh-reported-without-its-fee",
        "policy-node",
        "policy-node/src/rev5/runtime.rs",
        "            fee: old.spend.fee,\n",
        "            fee: 0,\n",
        "rev5::runtime::drills::named_ancestry_reuses_the_diamond_and_proves_refresh_replacement",
    ),
    (
        "marker-precedes-the-proof",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        '        let proved = self.prove(backend, &address, &mut plan, say)?;\n',
        '        self.import(backend, &wallet.marker(&plan)?, None, say)?;\n'
        '        let proved = self.prove(backend, &address, &mut plan, say)?;\n',
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "birthday-ignores-the-scanned-coins",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'spent.chain(seed.lowest).fold(height, u64::min)',
        'spent.fold(height, u64::min)',
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "birthday-ignores-the-spent-coins",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'let spent = blocks.iter().filter_map(|block| block.oldest);',
        'let spent = blocks.iter().filter_map(|_| None);',
        "scripted::wallet::the_wallet_serves_only_a_history_proved_from_its_birthday",
    ),
    (
        "import-stops-at-the-first-tip",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        '        loop {\n'
        '            let processed = self.wallet.processed(backend)?;\n'
        '            let first = match plan.proved.last() {\n'
        '                Some(done) if *done == processed',
        '        let processed = self.wallet.processed(backend)?;\n'
        '        loop {\n'
        '            let first = match plan.proved.last() {\n'
        '                Some(done) if done.height == processed.height',
        "scripted::wallet::the_wallet_serves_only_a_history_proved_from_its_birthday",
    ),
    (
        "short-history-range-counts",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'if !whole || !linked',
        'if !linked',
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "inactive-marker-accepted",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'if marker.birthday <= birthday && marker.settled.active(backend)? {',
        'if marker.birthday <= birthday {',
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "wallet-hides-the-coins-of-lost-spends",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        'if row["category"] == "send" && row["confirmations"] == 0 {',
        'if false && row["category"] == "send" {',
        "scripted::wallet::the_wallet_serves_only_a_history_proved_from_its_birthday",
    ),
    (
        "repair-without-a-latch",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        '            replace: true,\n',
        '            replace: false,\n',
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "walk-moves-a-latched-cache",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        "        self.shared().replace\n",
        "        false\n",
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "repair-keeps-the-old-cache",
        "policy-btc",
        "policy-btc/src/chain.rs",
        '            _ if self.wallet.replacing() => true,\n',
        '',
        "scripted::wallet::a_new_guardian_repairs_the_wallet_that_an_earlier_one_left",
    ),
    (
        "walk-waits-for-the-wallet",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "        if self.current || self.wallet.replacing() {\n",
        "        if self.current || asked || self.wallet.replacing() {\n",
        "scripted::wallet::a_wallet_that_does_not_answer_holds_up_no_walk_and_is_asked_ever_less_often",
    ),
    (
        "second-scan-beside-a-finished-one",
        "policy-btc",
        "policy-btc/src/chain.rs",
        "if self.wallet.wants_scan() && self.scanned.is_none() {",
        "if self.wallet.wants_scan() {",
        "scripted::wallet::a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts",
    ),
    (
        "skipped-blocks-behind-the-descriptor-time",
        "policy-btc",
        "policy-btc/src/wallet.rs",
        "is_none_or(|time| time + GRACE < since)",
        "is_none_or(|_| since == u64::MAX)",
        "scripted::wallet::an_interrupted_import_goes_on_from_what_the_wallet_holds",
    ),
    (
        "recovery-planned-while-immature",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "self.immature(spent).or_else(|| {",
        "None.or_else(|| {",
        "recover::tests::a_plan_spends_only_mature_coins",
    ),
    (
        "recovery-finalized-while-immature",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "if let Some(reason) = chain.immature(&spent) {",
        "if let Some(reason) = chain.immature(&spent).filter(|_| false) {",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-lock-counted-from-the-coins-own-block",
        "policy-operator",
        "policy-btc/src/inventory.rs",
        "                previous.time\n",
        "                own.time\n",
        "recover::tests::a_plan_spends_only_mature_coins",
    ),
    (
        "recovery-ignores-the-scanned-output",
        "policy-btc",
        "policy-btc/src/inventory.rs",
        "*amount == coin.amount && *script == self.script",
        "true || *amount == coin.amount && *script == self.script",
        "scripted::evidence_that_does_not_fit_refuses_the_whole_inventory",
    ),
    (
        "recovery-with-another-lock",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "if input.sequence != self.recovery_lock {",
        "if false && input.sequence != self.recovery_lock {",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-with-a-second-payment",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "if tx.outputs.len() != 1 {",
        "if tx.outputs.is_empty() {",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-of-a-coin-the-chain-does-not-hold",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "Some(coin) if coin.amount == *amount => {}",
        "Some(_) | None if true => {}",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-trusts-the-previous-transaction",
        "policy-operator",
        "policy-btc/src/inventory.rs",
        "if !bytes.0.is_empty() || display(id) != txid {",
        "if !bytes.0.is_empty() {",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-trusts-the-stated-amount",
        "policy-operator",
        "policy-btc/src/signer.rs",
        "if stated != Some(&coin) {",
        "if stated.is_none() {",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-with-one-signature",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "if chosen.len() < 2 {",
        "if chosen.is_empty() {",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-counts-an-invalid-signature",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "&& verify(*key, &digest, der)",
        "&& (true || verify(*key, &digest, der))",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-signatures-in-another-order",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "let present = self.recovery_keys.iter().enumerate();",
        "let present = self.recovery_keys.iter().enumerate().rev();",
        "recover::tests::finalize_sends_only_when_it_is_told_to",
    ),
    (
        "recovery-takes-a-high-s-signature",
        "policy-operator",
        "policy-crypto/src/rev5.rs",
        "sig.normalize_s().is_none() && key.verify_prehash(digest, sig)",
        "key.verify_prehash(digest, &sig.normalize_s().unwrap_or(*sig))",
        "recover::tests::finalize_refuses_every_altered_artifact",
    ),
    (
        "recovery-sent-already-by-another-payment",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "as_u64().filter(|_| same)",
        "as_u64().filter(|_| true || same)",
        "recover::tests::the_search_for_a_sent_recovery_costs_no_scan_and_takes_only_its_own_payment",
    ),
    (
        "recovery-names-a-set-that-does-not-compose",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "payment.ok().filter(|_| terms.worth(coin.amount, count))",
        "payment.ok().or(Some(Payment { output: TxOut { amount: 0, script_pubkey: vec![] }, funds, fee: 0, size: 1 }))",
        "recover::tests::a_refused_plan_names_a_set_that_passes_or_says_that_there_is_none",
    ),
    (
        "recovery-measures-a-coin-alone-against-a-whole-fee",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "matches!(self.price, Price::Rate(_))",
        "matches!(self.price, Price::Rate(_) | Price::Whole(_))",
        "recover::tests::a_refused_plan_names_a_set_that_passes_or_says_that_there_is_none",
    ),
    (
        "recovery-fee-is-not-the-rate-times-the-size",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "Self::Rate(rate) => rate.saturating_mul(size),",
        "Self::Rate(rate) => rate.saturating_mul(size) + 1,",
        "recover::tests::the_fee_is_shown_with_its_rate_and_its_share_of_the_coins",
    ),
    (
        "recovery-sent-without-the-flag",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "        if !send {\n",
        "        if false && !send {\n",
        "recover::tests::finalize_sends_only_when_it_is_told_to",
    ),
    (
        "recovery-sent-on-any-flag-value",
        "policy-operator",
        "policy-operator/src/recover.rs",
        'Some(value) if value == "yes" => true,',
        "Some(_) if true => true,",
        "recover::tests::a_wrong_command_line_exits_2_and_help_exits_0_without_any_access",
    ),
    (
        "recovery-sent-without-a-mempool-test",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "if !sender.test(&txid, &raw)? {",
        "if false {",
        "recover::tests::finalize_sends_only_when_it_is_told_to",
    ),
    (
        "recovery-on-another-network",
        "policy-operator",
        "policy-btc/src/inventory.rs",
        "if !chain.follows(self.network) {",
        "if false && !chain.follows(self.network) {",
        "recover::tests::another_chain_is_refused_before_any_other_read",
    ),
    (
        "recovery-pays-an-address-of-another-network",
        "policy-btc",
        "policy-btc/src/address.rs",
        "Some((version, hash)) if hash.len() == 20 && *version == p2pkh => {",
        "Some((version, hash)) if hash.len() == 20 && *version != p2sh => {",
        "address::tests::an_address_gives_its_script_on_its_own_network_only",
    ),
    (
        "deposit-address-of-another-network",
        "policy-operator",
        "policy-operator/src/funding.rs",
        "address_of(&vault.script.script_pubkey, &manifest.network)",
        'address_of(&vault.script.script_pubkey, "regtest")',
        "setup.rs::the_published_vaults_seal_the_published_wallet_policies",
    ),
    (
        "deposit-address-of-an-unchecked-set",
        "policy-operator",
        "policy-operator/src/funding.rs",
        'read_ceremony(Path::new(args.need("--sealed")?))?;',
        'std::fs::read_to_string(Path::new(args.need("--sealed")?).join("manifest.json"))\n'
        '        .map_err(|err| err.to_string())\n'
        '        .and_then(|text| policy_fed::rev5::artifact_json::<Manifest>(&text))?;',
        "setup.rs::receive_and_balance_take_only_a_live_vault",
    ),
    (
        "manifest-fields-judged-before-the-revision",
        "policy-operator",
        "policy-fed/src/rev5/manifest.rs",
        "if protocol_version != u64::from(REVISION) {",
        "if false && protocol_version != u64::from(REVISION) {",
        "setup.rs::receive_and_balance_take_only_a_live_vault",
    ),
    (
        "lost-output-is-a-success",
        "policy-operator",
        "policy-operator/src/main.rs",
        "File::from(std::io::stdout().as_fd().try_clone_to_owned()?)",
        "std::io::stdout()",
        "setup.rs::receive_and_balance_take_only_a_live_vault",
    ),
    (
        "balance-leaves-a-coin-out",
        "policy-operator",
        "policy-operator/src/funding.rs",
        "coins.values().map(|coin| coin.amount).sum()",
        "coins.values().skip(1).map(|coin| coin.amount).sum()",
        "recover::tests::balance_lists_every_confirmed_coin_with_their_total",
    ),
    (
        "silent-guardian-counts-as-live",
        "policy-operator",
        "policy-operator/src/poll.rs",
        'Err(Unread::Unreachable) => return Some("no answer"),',
        "Err(Unread::Unreachable) => return None,",
        "status::tests::one_bad_answer_calls_for_attention_and_costs_one_line",
    ),
    (
        "old-heartbeat-counts-as-live",
        "policy-operator",
        "policy-operator/src/poll.rs",
        "(_, Some(age)) if age > stale =>",
        "(_, Some(age)) if age > stale && age == 0 =>",
        "status::tests::one_bad_answer_calls_for_attention_and_costs_one_line",
    ),
    (
        "unknown-pending-id-is-not-told",
        "policy-operator",
        "policy-operator/src/status.rs",
        "held.is_some_and(|held| held.ids.contains(id))",
        "held.is_none_or(|held| held.ids.contains(id) || !id.is_empty())",
        "status::tests::one_bad_answer_calls_for_attention_and_costs_one_line",
    ),
    (
        "first-health-answer-decides",
        "policy-operator",
        "policy-operator/src/poll.rs",
        "            row.health = self.health(node);\n            if",
        "            let _ = self.health(node);\n            if",
        "status::tests::a_guardian_behind_the_tip_is_asked_again_and_its_last_answer_counts",
    ),
    (
        "pending-writes-an-id-that-a-guardian-chose",
        "policy-operator",
        "policy-operator/src/status.rs",
        'format!("unrecognized {n}")',
        "id.to_string()",
        "status::tests::pending_shows_who_holds_what_and_writes_no_strange_id",
    ),
    (
        "unread-list-agrees",
        "policy-operator",
        "policy-operator/src/status.rs",
        "list.as_ref().is_ok_and(|ids| ids.contains(id))) {",
        "list.as_ref().map_or(true, |ids| ids.contains(id))) {",
        "status::tests::pending_shows_who_holds_what_and_writes_no_strange_id",
    ),
    (
        "read-credential-without-tls",
        "policy-operator",
        "policy-operator/src/guardian.rs",
        ".and_then(Option::as_ref).filter(|_| self.dial.is_some())",
        ".and_then(Option::as_ref)",
        "guardian::tests::a_guardian_on_a_network_proves_itself_before_it_gets_a_byte",
    ),
    (
        "event-consumed-before-it-was-told",
        "policy-operator",
        "policy-operator/src/watch.rs",
        "        if heard {\n            // Last,",
        "        if heard || !heard {\n            // Last,",
        "watch::tests::a_spend_is_told_until_a_line_was_taken_and_then_never_again",
    ),
    (
        "second-theft-has-no-alarm",
        "policy-operator",
        "policy-operator/src/watch/alarm.rs",
        "|| renewed.contains(about) {",
        "|| (renewed.contains(about) && before.is_none()) {",
        "watch::tests::every_unrecorded_request_raises_the_alarm_again",
    ),
    (
        "lockdown-ends-with-the-connection",
        "policy-operator",
        "policy-operator/src/watch/alarm.rs",
        "                self.stays((Class::LockedDown, key.clone()), conditions);\n",
        "",
        "watch::tests::every_condition_starts_changes_and_ends_with_a_line",
    ),
    (
        "unread-alerts-are-no-alarm",
        "policy-operator",
        "policy-operator/src/watch/alarm.rs",
        "row.events.is_err().then(|| alarm(",
        "(row.events.is_err() && node > 99).then(|| alarm(",
        "watch::tests::every_condition_starts_changes_and_ends_with_a_line",
    ),
    (
        "lost-events-are-not-told",
        "policy-operator",
        "policy-operator/src/watch/memory.rs",
        "queue.cursor - queue.held > self.cursor",
        "queue.cursor - queue.held > queue.cursor",
        "watch::memory::tests::a_spend_is_told_once_while_the_queue_can_hold_it",
    ),
    (
        "record-explains-a-recovery-spend",
        "policy-operator",
        "policy-operator/src/watch/alarm.rs",
        "kind == Kind::Unrecognized && held.txids",
        "held.txids",
        "watch::tests::a_spend_is_told_until_a_line_was_taken_and_then_never_again",
    ),
    (
        "two-watches-on-one-record",
        "policy-operator",
        "policy-operator/src/watch/memory.rs",
        "FlockOperation::NonBlockingLockExclusive",
        "FlockOperation::NonBlockingLockShared",
        "watch::tests::a_spend_is_told_until_a_line_was_taken_and_then_never_again",
    ),
    (
        "rejects-before-the-run-are-a-burst",
        "policy-operator",
        "policy-operator/src/watch/alarm.rs",
        "let before = self.counts.insert((node, peer), (count, now));",
        "let before = self.counts.insert((node, peer), (count, now)).or(Some((0, now)));",
        "watch::tests::a_burst_is_a_rise_that_this_run_saw_within_its_time",
    ),
    (
        "unread-alerts-end-a-burst",
        "policy-operator",
        "policy-operator/src/watch/alarm.rs",
        "            let now = row.heard;\n",
        "            let now = row.heard;\n            if row.events.is_err() {\n                continue;\n            }\n",
        "watch::tests::a_burst_is_a_rise_that_this_run_saw_within_its_time",
    ),
    (
        "burst-by-the-end-of-the-poll",
        "policy-operator",
        "policy-operator/src/watch.rs",
        "        let rows = poller.poll();\n",
        "        let mut rows = poller.poll();\n        rows.iter_mut().for_each(|row| row.heard = io.clock.now());\n",
        "watch::tests::a_burst_is_a_rise_that_this_run_saw_within_its_time",
    ),
    (
        "hook-outlives-its-time",
        "policy-operator",
        "policy-operator/src/watch.rs",
        "rustix::process::kill_process_group(",
        "rustix::process::kill_process(",
        "watch::tests::the_hook_runs_apart_from_the_watch_and_its_failure_is_told",
    ),
    (
        "nag-by-days",
        "policy-operator",
        "policy-operator/src/recover.rs",
        "6 * past >= 5 * lasts",
        "past >= 150 * 86_400",
        "recover::tests::balance_lists_every_confirmed_coin_with_their_total",
    ),
    (
        "hook-inherits-an-open-file",
        "policy-operator",
        "policy-ffi/src/apart.rs",
        "fcntl_setfd(file, flags | FdFlags::CLOEXEC)",
        "fcntl_setfd(file, flags)",
        "watch::tests::the_hook_runs_apart_from_the_watch_and_its_failure_is_told",
    ),
    (
        "challenge-that-a-broadcast-would-accept",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "if made.unsigned_tx_bytes != psbt.unsigned_tx_bytes {",
        "if made.unsigned_tx_bytes.is_empty() {",
        "backup::tests::what_could_move_a_coin_is_no_challenge",
    ),
    (
        "challenge-over-a-real-coin",
        "policy-operator",
        "policy-btc/src/recovery.rs",
        "if given.non_witness_utxo.is_some() {",
        "if given.non_witness_utxo.is_some() && given.sighash_type.is_none() {",
        "backup::tests::what_could_move_a_coin_is_no_challenge",
    ),
    (
        "challenge-has-a-fixed-input",
        "policy-operator",
        "policy-operator/src/backup.rs",
        "vault.challenge(random()?, now, &signers)?",
        "vault.challenge([7; 32], now, &signers)?",
        "backup::tests::a_backup_is_verified_only_when_every_part_was_proved",
    ),
    (
        "backup-verified-with-a-part-unread",
        "policy-operator",
        "policy-operator/src/backup.rs",
        "let whole = proof.is_some() && escape.is_some();",
        "let whole = proof.is_some() || escape.is_some();",
        "backup::tests::a_backup_is_verified_only_when_every_part_was_proved",
    ),
    (
        "one-recovery-key-proves-recovery",
        "policy-operator",
        "policy-operator/src/backup.rs",
        "if places.len() < 2 {",
        "if places.is_empty() {",
        "backup::tests::a_backup_is_verified_only_when_every_part_was_proved",
    ),
    (
        "one-escape-key-proves-the-wallet",
        "policy-operator",
        "policy-btc/src/destination.rs",
        "(self.signs)(key)).count() >= threshold",
        "(self.signs)(key)).count() >= threshold.min(1)",
        "backup::tests::escape_keys_prove_that_they_can_spend_and_move_nothing",
    ),
    (
        "escape-challenge-that-pays-elsewhere",
        "policy-operator",
        "policy-btc/src/escape_proof.rs",
        "if made.psbt.unsigned_tx_bytes != psbt.unsigned_tx_bytes {",
        "if made.psbt.unsigned_tx_bytes.is_empty() {",
        "backup::tests::escape_keys_prove_that_they_can_spend_and_move_nothing",
    ),
    (
        "escape-challenge-over-a-real-coin",
        "policy-operator",
        "policy-btc/src/escape_proof.rs",
        "if given.non_witness_utxo.is_some() {",
        "if given.non_witness_utxo.is_some() && given.sighash_type.is_none() {",
        "backup::tests::escape_keys_prove_that_they_can_spend_and_move_nothing",
    ),
    (
        "escape-proof-with-any-signature",
        "policy-operator",
        "policy-btc/src/escape_proof.rs",
        "u32::from(*kind) == SIGHASH_ALL && verify(point, &digest, der)",
        "u32::from(*kind) == SIGHASH_ALL && !der.is_empty()",
        "backup::tests::escape_keys_prove_that_they_can_spend_and_move_nothing",
    ),
    (
        "escape-proof-with-either-key",
        "policy-operator",
        "policy-btc/src/destination.rs",
        "Terminal::AndB(x, y) => self.script(x) & self.script(y),",
        "Terminal::AndB(x, y) => self.script(x) | self.script(y),",
        "backup::tests::an_escape_proof_follows_the_descriptor",
    ),
    (
        "escape-challenge-of-one-address",
        "policy-operator",
        "policy-btc/src/escape_proof.rs",
        "let pick = u32::from_be_bytes(nonce[..4]",
        "let pick = 0 * u32::from_be_bytes(nonce[..4]",
        "backup::tests::escape_keys_prove_that_they_can_spend_and_move_nothing",
    ),
    (
        "backup-of-another-generation",
        "policy-operator",
        "policy-operator/src/rev5.rs",
        "if generation.is_some_and(|expected| expected != hash) {",
        "if generation.is_some_and(|_| hash.is_empty()) {",
        "setup.rs::the_backup_index_and_the_configuration_are_checked_in_order",
    ),
    (
        "child-above-the-chosen-maximum",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "(fee <= self.most).then_some(fee)",
        "Some(fee)",
        "escape_wallet::tests::an_escape_that_cannot_be_packaged_is_unavailable",
    ),
    (
        "package-taken-on-one-word",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        'row["txid"] != tx.txid.as_str() || row.get("error").is_some()',
        'row["txid"] != tx.txid.as_str()',
        "escape_wallet::tests::an_escape_that_cannot_be_packaged_is_unavailable",
    ),
    (
        "child-for-an-output-of-somebody-else",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "if !escape.contains(&output.script_pubkey) {",
        "if output.script_pubkey.is_empty() {",
        "escape_wallet::tests::an_escape_that_cannot_be_packaged_is_unavailable",
    ),
    (
        "floor-of-the-start-kept",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "self.rate.max(floor.div_ceil(1_000))",
        "self.rate.max(floor.div_ceil(u64::MAX))",
        "escape_wallet::tests::a_child_pays_for_the_escape_and_is_made_once",
    ),
    (
        "one-child-for-each-guardian",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "Some(known) if enough(&known.child, paid) =>",
        "Some(known) if enough(&known.child, paid) && rate == 0 =>",
        "escape_wallet::tests::a_child_pays_for_the_escape_and_is_made_once",
    ),
    (
        "known-child-whatever-it-pays",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "Some(known) if enough(&known.child, paid) =>",
        "Some(known) if known.child.fee >= rate =>",
        "escape_wallet::tests::a_child_pays_for_the_escape_and_is_made_once",
    ),
    (
        "stated-fee-is-believed",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "            paid = base.unwrap_or(paid);\n",
        "",
        "escape_wallet::tests::a_child_pays_for_the_escape_and_is_made_once",
    ),
    (
        "escape-wallet-takes-any-certificate",
        "policy-operator",
        "policy-operator/src/escape_wallet.rs",
        "matches!(caller, Caller::Member(_)) &&",
        "!matches!(caller, Caller::Coordinator) &&",
        "escape_wallet::tests::a_routable_escape_wallet_and_its_guardians_prove_themselves",
    ),
    (
        "locked-escape-wallet-is-served",
        "policy-operator",
        "policy-btc/src/destination.rs",
        "|condition| matches!(condition, Condition::Hash)",
        "|condition| matches!(condition, Condition::Hash | Condition::After)",
        "escape_wallet::tests::an_escape_wallet_that_cannot_serve_does_not_start",
    ),
    (
        "export-without-a-proof",
        "policy-fed",
        "policy-fed/src/rev5/operator.rs",
        'if !same || !self.proven("node", &export.proof) {',
        "if !same {",
        "rev5::operator::tests::the_escape_wallet_takes_one_proved_export_of_its_own_session",
    ),
    (
        "successor-with-a-used-key",
        "policy-operator",
        "policy-operator/src/retire.rs",
        ".find(|(_, was)| was.is_none() || !stays)",
        ".find(|(before, was)| (was.is_none() || !stays) && *before == name)",
        "retire::tests::a_plan_states_the_limits_and_a_successor_is_no_weaker_and_shares_no_key",
    ),
    (
        "successor-with-a-shorter-lock",
        "policy-operator",
        "policy-operator/src/retire.rs",
        "if waits[1] < waits[0] {",
        "if waits[1] == 0 {",
        "retire::tests::a_plan_states_the_limits_and_a_successor_is_no_weaker_and_shares_no_key",
    ),
    (
        "sweep-not-called-terminal",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "THIS SWEEP ENDS THE VAULT {}. ",
        "THIS SWEEPS THE VAULT {}. ",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "sweep-sent-before-its-record",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "let mut keep = |_| record::append(file, &step).map_err(unsent);\n"
        "    let offered = deliver(&live, &route, &approved, Some(pin), Expiry::After(lasts), &mut keep, io)?;\n",
        "let mut keep = |_| Ok(());\n"
        "    let offered = deliver(&live, &route, &approved, Some(pin), Expiry::After(lasts), &mut keep, io)?;\n"
        "    record::append(file, &step).map_err(unsent)?;\n",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "part-of-a-sweep-is-the-sweep",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "    match waiting {\n",
        "    match waiting / sweep.coins.len() {\n",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "first-pin-taken-for-a-sweep",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "0 if trace.found.contains(&sweep.payment_txid) =>",
        "0 if trace.found.contains(&sweep.payment_txid) && unseen > 0 =>",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "unconfirmed-coin-counts-as-spent",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "0 if unseen > 0 =>",
        "0 if unseen > sweep.coins.len() =>",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "escape-named-that-the-chain-does-not-show",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "0 => Ok(Settled { sweep, shown: false }),",
        "0 => Ok(Settled { sweep, shown: true }),",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "escape-in-the-mempool-is-confirmed",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        ".is_some_and(|deep| deep > 0)",
        ".is_some()",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "spent-escape-is-not-looked-for-in-the-blocks",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "=> trace.found.extend([txid.clone()]),",
        "=> {}",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "block-search-ends-too-early",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "time.saturating_add(BEFORE) < since",
        "time.saturating_add(BEFORE) <= since",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "unread-block-has-no-escape",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "trace.cut = Some(height);",
        "trace.cut = None;",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "escape-of-an-earlier-run-is-forgotten",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "=> shown.extend(escape_txid),",
        "=> shown.extend(escape_txid.filter(|_| false)),",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "earlier-sweep-stands-in-for-the-last",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "let shown = |sweep: &&Sweep| trace.found.contains(&sweep.escape_txid) ||",
        "let shown = |sweep: &&Sweep| !sweep.escape_txid.is_empty() ||",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "deposit-after-the-plan-is-not-told",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "left_out(&vault, height, &named",
        "left_out(&coins, height, &named",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "plan-needs-a-hot-wallet",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "match payments.into_iter().min_by_key(|(amount, script)| (script.len(), *amount)) {",
        "match Some(payments.into_iter().min_by_key(|(amount, script)| (script.len(), *amount)).unwrap()) {",
        "rotate::tests::a_vault_without_a_hot_wallet_has_a_plan_and_no_sweep",
    ),
    (
        "hot-spend-offered-without-a-hot-wallet",
        "policy-operator",
        "policy-operator/src/retire.rs",
        "if manifest.hot_allowlist.is_empty() {",
        "if manifest.hot_allowlist.len() > 99 {",
        "retire::tests::a_plan_states_the_limits_and_a_successor_is_no_weaker_and_shares_no_key",
    ),
    (
        "incident-help-without-the-order",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "{USAGE}{HELP}{COERCED}",
        "{USAGE}{HELP}",
        "rotate::tests::every_incident_command_cites_the_coercion_order",
    ),
    (
        "deletion-under-a-running-watch",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "_held = place.lock()",
        "_held = Ok::<_, String>(())",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "rotation-without-its-escape-is-a-success",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "        say(io.err, &text)?;\n        return Err(Stop::Told);\n",
        "        say(io.err, &text)?;\n        return Ok(());\n",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "missing-watch-file-is-a-deletion",
        "policy-operator",
        "policy-operator/src/watch/memory.rs",
        "removed => there |= removed.is_ok(),",
        "_ => there = true,",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "rotation-takes-the-request-of-another-vault",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        " && sent.display.starts_with(&heading(wallet))",
        "",
        "rotate::tests::a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled",
    ),
    (
        "routine-rotation-without-a-successor",
        "policy-operator",
        "policy-operator/src/rotate.rs",
        "if !sweep_first && next.is_none() {",
        "if trigger.is_empty() && next.is_none() {",
        "rotate::tests::a_routine_rotation_waits_for_its_successor_and_keeps_the_watch",
    ),
    (
        "unheard-interrupt-is-ignored",
        "policy-operator",
        "policy-operator/src/main.rs",
        "let _ = std::io::stderr().write_all(text.as_bytes());",
        "std::io::stderr().write_all(text.as_bytes()).unwrap();",
        "interrupt.rs::an_interrupted_scan_ends_and_says_what_it_leaves",
    ),
    (
        "peer-displaces-a-spend-alert",
        "policy-node",
        "policy-node/src/rev5/runtime/alerts.rs",
        "self.events.iter().position(|event| matches!(event.key, Key::Stale(..)))",
        "Some(0)",
        "rev5::runtime::alerts::tests::a_peer_fills_no_queue_and_displaces_no_spend",
    ),
    (
        "alert-queue-without-a-limit",
        "policy-node",
        "policy-node/src/rev5/runtime/alerts.rs",
        "if self.events.len() >= CAPACITY {",
        "if self.events.len() == usize::MAX {",
        "rev5::runtime::alerts::tests::a_peer_fills_no_queue_and_displaces_no_spend",
    ),
    (
        "rejects-at-one-high-water-fill-the-queue",
        "policy-node",
        "policy-node/src/rev5/runtime/alerts.rs",
        "Some((old, _)) if water == old => {",
        "Some((old, _)) if water == old && water == 0 => {",
        "rev5::runtime::alerts::tests::rejects_at_one_high_water_share_one_event",
    ),
    (
        "plan-over-the-change-of-an-unproved-parent",
        "policy-btc",
        "policy-btc/src/view.rs",
        "parent.txid == named && parent.tx.bare && (!shaped || signed()),",
        "parent.txid == named && parent.tx.bare,",
        "scripted::spend::a_view_that_is_not_proved_is_refused_with_the_first_reason_that_applies",
    ),
    (
        "former-change-reported-for-one-block-more",
        "policy-btc",
        "policy-btc/src/compose.rs",
        "view.confirmations(point) < 10 && left_change",
        "view.confirmations(point) <= 10 && left_change",
        "scripted::spend::the_change_of_one_proved_parent_is_spent_and_counted_once",
    ),
    (
        "former-change-reported-for-one-block-less",
        "policy-btc",
        "policy-btc/src/compose.rs",
        "view.confirmations(point) < 10 && left_change",
        "view.confirmations(point) < 9 && left_change",
        "scripted::spend::the_change_of_one_proved_parent_is_spent_and_counted_once",
    ),
    (
        "plan-over-a-coin-that-is-gone",
        "policy-btc",
        "policy-btc/src/view.rs",
        "                None => faults.add(Refusal::Unavailable),\n",
        "                None => {}\n",
        "scripted::spend::a_view_that_is_not_proved_is_refused_with_the_first_reason_that_applies",
    ),
    (
        "sent-pair-is-not-the-one-that-was-shown",
        "policy-operator",
        "policy-operator/src/submit.rs",
        "    let primary = approved.wire[0].clone();\n",
        "    let primary = approved.wire[approved.wire.len() - 1].clone();\n",
        "submit::tests::a_pair_is_sent_as_it_was_shown_and_only_the_chain_ends_the_watch",
    ),
    (
        "saved-pair-is-also-the-record",
        "policy-operator",
        "policy-operator/src/spend.rs",
        "        if same_file(path, &route.journal) {\n",
        "        if false && same_file(path, &route.journal) {\n",
        "submit::tests::what_ends_a_command_before_the_offer_sends_nothing",
    ),
    (
        "record-that-others-can-read",
        "policy-operator",
        "policy-operator/src/submit.rs",
        "        record::check(&self.journal)?;\n",
        "",
        "submit::tests::what_ends_a_command_before_the_offer_sends_nothing",
    ),
    (
        "credential-kept-during-the-offer",
        "policy-operator",
        "policy-operator/src/submit.rs",
        "    drop(credential);\n",
        "",
        "submit::tests::a_pair_is_sent_as_it_was_shown_and_only_the_chain_ends_the_watch",
    ),
    (
        "lost-warning-before-the-offer-ignored",
        "policy-operator",
        "policy-operator/src/submit.rs",
        '    say(io.err, &format!("{WARNING}\\n"))?;\n',
        '    let _ = say(io.err, &format!("{WARNING}\\n"));\n',
        "submit::tests::what_ends_a_command_before_the_offer_sends_nothing",
    ),
    (
        "first-replay-taken-as-delivery",
        "policy-operator",
        "policy-operator/src/delivery.rs",
        'Attempt::Refused("NONCE_REPLAYED") if before =>',
        'Attempt::Refused("NONCE_REPLAYED") =>',
        "delivery::tests::an_offer_goes_on_until_a_guardian_has_this_request",
    ),
    (
        "acceptance-of-another-commitment",
        "policy-operator",
        "policy-operator/src/delivery.rs",
        "Some(Answer::Accepted(given)) if given == id => Attempt::Accepted,",
        "Some(Answer::Accepted(given)) if given == id || !given.is_empty() => Attempt::Accepted,",
        "delivery::tests::an_offer_goes_on_until_a_guardian_has_this_request",
    ),
    (
        "refresh-over-a-coin-with-a-spend-in-the-mempool",
        "policy-operator",
        "policy-btc/src/view.rs",
        " && (pays || spent.is_empty()),",
        ",",
        "refresh::tests::a_plan_without_a_batch_writes_nothing",
    ),
    (
        "refresh-without-its-margin",
        "policy-btc",
        "policy-btc/src/compose.rs",
        ".saturating_add(interval.min(86_400))",
        "",
        "scripted::spend::refresh_batches_hold_the_oldest_coins_and_leave_what_no_guardian_releases",
    ),
    (
        "next-batch-sent-after-an-unseen-one",
        "policy-operator",
        "policy-operator/src/refresh.rs",
        "    Ok(outcome == Outcome::Observed)\n",
        "    Ok(outcome != Outcome::NoDelivery)\n",
        "refresh::tests::the_oldest_coins_go_first_and_each_batch_waits_for_the_one_before",
    ),
    (
        "test-signer-takes-a-mainnet-vault",
        "policy-operator",
        "policy-operator/src/sign.rs",
        'if live.manifest.network == "bitcoin" {',
        'if live.manifest.network == "main" {',
        "setup.rs::receive_and_balance_take_only_a_live_vault",
    ),
    (
        "test-key-read-before-the-display",
        "policy-operator",
        "policy-operator/src/sign.rs",
        "    let files = files?;\n",
        '    let files = files?;\n    read_secret("the test key", key, KEY_FILE).map_err(|error| error.to_string())?;\n',
        "sign::tests::a_group_is_signed_as_a_whole_after_it_was_shown",
    ),
]


def run_rust_controls() -> None:
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT
    )
    build = Path(json.loads(metadata)["target_directory"]) / "controls"
    crates = sorted({row[1] for row in RUST_CONTROLS})
    with ThreadPoolExecutor() as pool:
        for passed in pool.map(lambda crate: plant_faults(crate, build / crate), crates):
            print("\n".join(passed))


def plant_faults(crate: str, build: Path) -> list[str]:
    """Plant each fault of one crate in a copy of them all. The copy shares the Lean build, unless
    its faults are in the Lean core that the crate links. Its build folder is its own, so that no
    faulty program can pass for a real one, and its files are new to it."""
    env = os.environ | {"CARGO_TARGET_DIR": str(build)}
    passed = []
    with tempfile.TemporaryDirectory(prefix=f"ctrl-{crate}-") as td:
        work = Path(td)
        shutil.copytree(ROOT / "crates", work / "crates", copy_function=shutil.copy)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(ROOT / name, work / name)
        if crate == "policy-ffi":
            shutil.copytree(LEAN_DIR, work / "lean", symlinks=True)
        else:
            (work / "lean").symlink_to(LEAN_DIR)
        for name, _, rel_file, old, new, test in (row for row in RUST_CONTROLS if row[1] == crate):
            target = work / "crates" / rel_file
            src = target.read_text()
            if src.count(old) != 1:
                raise RuntimeError(f"[{name}] mutation anchor is not unique in {rel_file}")
            target.write_text(src.replace(old, new))
            suite, _, test = test.rpartition(".rs::")
            place = ["--test", suite] if suite else ["--lib"]
            # A fault can leave a test waiting for ever, and the limit ends its whole process group.
            res = subprocess.run(
                ["timeout", "--kill-after=10", "1200", "cargo", "test", "--locked", "-p", crate, *place]
                + ["--", "--exact", test],
                cwd=work,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            target.write_text(src)
            # The closing list, because on one CPU the output of the test splits its "... FAILED" line.
            if res.returncode == 0 or f"\nfailures:\n    {test}\n\ntest result: FAILED" not in res.stdout:
                raise RuntimeError(f"[{name}] NEGATIVE CONTROL FAILED:\n{res.stdout}")
            passed.append(f"CONTROL PASS (rejected as expected): {name}")
    return passed


# One declaration of each kind that makes a program run something else than what the kernel checked.
COMPILED_OVERRIDES = """
def Planted.other (n : Nat) : Nat := n + 1
@[implemented_by Planted.other] def Planted.replaced (n : Nat) : Nat := n
@[extern c inline "#1"] def Planted.foreign (n : Nat) : Nat := n
def Planted.start : IO Nat := pure 1
@[init Planted.start] def Planted.begun : Nat := 0
unsafe def Planted.loose : Nat := 0
partial def Planted.endless (n : Nat) : Nat := Planted.endless (n + 1)
opaque Planted.hidden : Nat
noncomputable def Planted.named._unsafe_rec (n : Nat) : Nat := n + 1
def Planted.named (n : Nat) : Nat := n
def Planted.twin (n : Nat) : Nat := n
@[csimp] theorem Planted.same : @Planted.named = @Planted.twin := rfl
set_option genCtorIdx false in
inductive Planted.Two | first | second
unsafe def Planted.Two.ctorIdx._impl (_ : Planted.Two) : Nat := 1
@[implemented_by Planted.Two.ctorIdx._impl] def Planted.Two.ctorIdx (two : Planted.Two) : Nat :=
  Planted.Two.casesOn two (nat_lit 0) (nat_lit 1)
"""
COMPILED_OVERRIDE_REFUSALS = """FAIL: Planted.replaced has an implemented_by attribute
FAIL: Planted.foreign has an extern attribute
FAIL: Planted.begun has an init attribute
FAIL: Planted.loose is unsafe
FAIL: Planted.endless is opaque
FAIL: Planted.hidden is opaque
FAIL: Planted.named._unsafe_rec has the name of another function's compiled body
FAIL: Planted.same has a csimp attribute
FAIL: Planted.Two.ctorIdx has an implemented_by attribute
FAIL: ./PolicyFfi.lean names csimp"""


def main() -> int:
    check_attribution()
    controls = [
        (
            "flat-dust-floor",
            "packages/btc-codec-lean/BtcCodec/Dust.lean",
            "    (relay * size + 999) / 1000",
            "    330",
            ["lake", "build", "PolicyProofs"],
            Theorem("dustThreshold_p2wpkh"),
        ),
        (
            "policy-refusal-relayed",
            "PolicyCore/Revision5.lean",
            "  else gate.stages || gate == .horizon",
            "  else true",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_policy_refusal_private"),
        ),
        (
            "escape-of-as-many-other-coins",
            "PolicyCore/Revision5.lean",
            "input.coins.isPerm input.escapeCoins",
            "input.coins.length == input.escapeCoins.length",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_accepted_pair_spends_the_same_coins"),
        ),
        (
            "escape-of-the-same-coins-and-more",
            "PolicyCore/Revision5.lean",
            "input.coins.isPerm input.escapeCoins",
            "input.coins.all input.escapeCoins.contains",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_accepted_pair_spends_the_same_coins"),
        ),
        (
            "similar-request-names-the-pair",
            "PolicyCore/Revision5.lean",
            '    | none => ("", "")\n\n/-- Gates 11 to 14',
            "    | none => (input.id, input.escape)\n\n/-- Gates 11 to 14",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_only_an_exact_key_binds"),
        ),
        (
            "fresh-spend-evaluated-without-a-reservation",
            "PolicyCore/Revision5.lean",
            "  else if s.retained input then .repeated\n"
            "  else if !s.room input then .history\n"
            "  else if !input.present then .preflight\n"
            "  else match input.violation s.config with\n"
            "    | some reason => .violation reason\n"
            "    | none =>\n"
            "      let live",
            "  else if s.retained input then .repeated\n"
            "  else if !input.present then .preflight\n"
            "  else match input.violation s.config with\n"
            "    | some reason => .violation reason\n"
            "    | none =>\n"
            "      let live",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_full_history_refuses"),
        ),
        (
            "horizon-read-before-the-outbound-queue",
            "PolicyCore/Revision5.lean",
            "  else if input.crowded then some .outbox\n",
            "",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_full_outbox_refuses"),
        ),
        (
            "mark-read-from-staged-requests-alone",
            "PolicyCore/Revision5.lean",
            "  let bit := s.consumed.foldl (fun bit row =>\n"
            "    let same := !c.id.isEmpty && row.intent.id == c.id\n"
            "    bit ||| (row.intent.duress.toUInt8 &&& same.toUInt8)) bit\n",
            "",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_pair_bit_reads_every_record"),
        ),
        (
            "unmarked-record-starts-the-countdown",
            "PolicyCore/Revision5.lean",
            "    let seen := pick bit firstSeen start\n",
            "    let seen := firstSeen\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("lowered_eq"),
        ),
        (
            "lockdown-ends-a-pending-decision",
            "PolicyCore/Revision5.lean",
            "  if s.poisoned || (s.locked && input.outerStale) then",
            "  if s.poisoned || s.locked then",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_lockdown_ends_no_pending_decision"),
        ),
        (
            "poisoned-node-decides",
            "PolicyCore/Revision5.lean",
            "  if s.poisoned || (s.locked && input.outerStale) then",
            "  if s.locked && input.outerStale then",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_a_poisoned_node_counts_no_holder"),
        ),
        (
            "late-decision-leaves-the-other-windows",
            "PolicyCore/Revision5.lean",
            "      else if moved && row.decided then { row with decidedAt := s.latest }\n",
            "",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_holder_holds_windows"),
        ),
        (
            "late-decision-opens-a-closed-window",
            "PolicyCore/Revision5.lean",
            "c.duress && !c.closed && s.armed",
            "c.duress && s.armed",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_a_closed_window_stays_closed"),
        ),
        (
            "refresh-does-not-see-a-spend-in-its-preflight",
            "PolicyCore/Revision5.lean",
            "  !s.pending.isEmpty || s.consumed.any (·.intent.ruling)\n",
            "  !s.pending.isEmpty\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_a_ruling_blocks_refresh"),
        ),
        (
            "refresh-waits-while-armed",
            "PolicyCore/Revision5.lean",
            "then !s.refreshBlocked else",
            "then !s.armed && !s.refreshBlocked else",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_refresh_answers_hide_the_arm"),
        ),
        (
            "expired-marker-pruned",
            "PolicyCore/Revision5.lean",
            "  row.intent.ruling || now < row.expiry",
            "  now < row.expiry",
            ["lake", "build", "PolicyProofs"],
            Theorem("ruling_consume"),
        ),
        (
            "marker-outlives-its-request",
            "PolicyCore/Revision5.lean",
            "            ruling := false\n",
            "            ruling := row.intent.duress\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_a_ruling_is_held_for_its_request"),
        ),
        (
            "settlement-ends-an-escape",
            "PolicyCore/Revision5.lean",
            "    if escape then s.locked",
            "    if escape then !c.settled && s.locked",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_only_the_window_ends_an_escape"),
        ),
        (
            "journal-refuses-a-second-authorization",
            "PolicyCore/Revision5.lean",
            '  if !input.resident.all (c.replaces input.fee) then return reject "replacement"\n'
            '  return (s, s.observe',
            '  if !input.resident.all (c.replaces input.fee) then return reject "replacement"\n'
            '  if s.consumed.any (fun row => c.coins.contains row.nonce) then return reject "equivocation"\n'
            '  return ({ s with consumed := c.coins.map (⟨·, 2 ^ 63, 0, {}⟩) ++ s.consumed }, s.observe',
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_release_leaves_no_trace"),
        ),
        (
            "equal-fee-refresh-replaces",
            "PolicyCore/Revision5.lean",
            "old.coins == c.coins && old.fee < fee",
            "old.coins == c.coins && old.fee ≤ fee",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_release_binds_one_commitment"),
        ),
        (
            "wall-step-frees-a-hot-charge",
            "PolicyCore/Revision5.lean",
            "  input.elapsed ≤ c.reservedAt + 1000 * window || input.now ≤ c.expiry",
            "  input.now ≤ c.expiry",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_hot_window"),
        ),
        (
            "exposed-charge-refunded",
            "PolicyCore/Revision5.lean",
            "  !r.exposed && r.expiry < raw &&",
            "  r.expiry < raw &&",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_refund_is_unexposed"),
        ),
        (
            "escape-row-dies-with-its-commitment",
            "PolicyCore/Revision5.lean",
            "  now ≤ c.expiry || (!c.refresh && c.opened &&",
            "  now ≤ c.expiry && (!c.refresh || c.opened ||",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_escape_row_lives_to_its_close"),
        ),
        (
            "later-decisions-keep-an-opened-row",
            "PolicyCore/Revision5.lean",
            "    now ≤ c.decidedAt + s.config.duressDelay",
            "    now ≤ max s.deadline c.decidedAt + s.config.duressDelay",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_row_leaves_by_its_own_times"),
        ),
        (
            "clock-spike-lasts",
            "PolicyCore/Revision5.lean",
            "  let now := max s.highWater raw\n",
            "  let now := max s.wall raw\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_a_corrected_clock_is_followed"),
        ),
        (
            "pruned-nonce-leaves-no-high-water",
            "PolicyCore/Revision5.lean",
            "(fun water row => max water row.expiry) s.highWater",
            "(fun water _ => water) s.highWater",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_pruned_nonce_stays_expired"),
        ),
        (
            "escape-leaves-before-its-window",
            "PolicyCore/Revision5.lean",
            "!c.closed && s.armed && s.deadline ≤ s.wall\n",
            "!c.closed && s.armed\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_no_escape_before_its_window"),
        ),
        (
            "cutoff-forgets-the-ratchet",
            "PolicyCore/Revision5.lean",
            "def State.latest (s : State) : Nat := max s.ratchet s.wall\n",
            "def State.latest (s : State) : Nat := s.wall\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_ratchet_outlives_a_corrected_clock"),
        ),
        (
            "channel-reads-the-policy-clock",
            "PolicyCore/Revision5.lean",
            "  let now := max s.channelWater input.now\n",
            "  let now := max s.wall input.now\n",
            ["lake", "build", "PolicyProofs"],
            Theorem("revision5_channel_clock_is_its_own"),
        ),
        (
            "sorry-axiom-plant",
            "PolicyProofs/Revision5Proofs.lean",
            "    (s.advance now).locked = true := by\n  simp [State.advance, h]\n",
            "    (s.advance now).locked = true := by\n  sorry\n",
            ["bash", "-c", "lake build PolicyProofs PolicyAudit && lake exe policy-audit"],
            "forbidden axiom",
        ),
        (
            "compiled-code-replaced",
            "PolicyFfi.lean",
            "namespace PolicyFfi\n",
            COMPILED_OVERRIDES + "\nnamespace PolicyFfi\n",
            ["bash", "-c", "lake build PolicyFfi policy-audit && lake exe policy-audit"],
            COMPILED_OVERRIDE_REFUSALS,
        ),
    ]
    for name, rel_file, old, new, cmd, expected in controls:
        run_control(name, rel_file, old, new, cmd, expected)
    run_rust_controls()
    print(f"All {len(controls) + len(RUST_CONTROLS)} planted negative controls passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
