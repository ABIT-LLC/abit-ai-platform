"""Frontend-only completion regressions; no guest, Docker or systemd access."""
from __future__ import annotations

import copy
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / "linux/abit-ai"
SOURCE = ROOT / "erp_postmigration_completion_operator.py"
spec = importlib.util.spec_from_file_location("orch21_completion_guest_tests", SOURCE)
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)
PREDECESSOR_SOURCE = (ROOT / "erp_postmigration_recovery_operator.py").read_bytes()
prior = guest.load_predecessor(PREDECESSOR_SOURCE)
legacy_spec = importlib.util.spec_from_file_location("orch21_completion_inert_fixtures",
    Path(__file__).with_name("test_erp_postmigration_recovery_guest.py"))
legacy = importlib.util.module_from_spec(legacy_spec)
legacy_spec.loader.exec_module(legacy)


def request():
    old = legacy.request()
    old.update(recovery_command_id=guest.PRIOR_COMMAND,
               authorization_sha256=guest.PRIOR_APPROVAL_SHA,
               authorization_expires_at_unix=1796483914)
    return {
        "schema": guest.REQUEST_SCHEMA, "completion_command_id": guest.COMMAND,
        "release_id": guest.RELEASE, "original_stage_command_id": guest.ORIGINAL_COMMAND,
        "prior_recovery_command_id": guest.PRIOR_COMMAND,
        "prior_recovery_manifest_sha256": guest.PRIOR_MANIFEST_SHA,
        "prior_recovery_host_journal_sha256": guest.PRIOR_HOST_JOURNAL_SHA,
        "prior_recovery_intent_sha256": guest.PRIOR_INTENT_SHA,
        "prior_recovery_held_receipt_sha256": guest.PRIOR_HELD_SHA,
        "prior_recovery_request_sha256": guest.PRIOR_REQUEST_SHA,
        "prior_recovery_approval_sha256": guest.PRIOR_APPROVAL_SHA,
        "terminal_evidence_sha256": guest.TERMINAL_SHA,
        "frontend_container_id": guest.FRONTEND_ID,
        "recovery_operator_sha256": guest.PREDECESSOR_SHA,
        "prior_recovery_request": old,
        "authorization_sha256": "b" * 64,
        "authorization_expires_at_unix": 2000000000,
    }


class ContractTests(unittest.TestCase):
    def test_exact_15_base_17_delivered_request_and_original14_hash(self):
        value = request()
        self.assertEqual(len(guest.BASE_REQUEST_KEYS), 15)
        self.assertEqual(len(value), 17)
        self.assertEqual(set(value), guest.REQUEST_KEYS)
        self.assertEqual(len(value["prior_recovery_request"]), 14)
        self.assertEqual(guest.digest(value["prior_recovery_request"]), guest.PRIOR_REQUEST_SHA)
        guest.validate_request(value)

    def test_all_fixed_lineage_and_scope_fields_are_exact(self):
        for key in guest.BASE_REQUEST_KEYS - {"prior_recovery_request"}:
            value = request()
            value[key] = "changed"
            with self.subTest(key=key), self.assertRaises(guest.CheckFailure):
                guest.validate_request(value)

    def test_nested_old_request_cannot_be_reissued_or_rewritten(self):
        for key, change in (("authorization_expires_at_unix", 2000000000),
                            ("authorization_sha256", "c" * 64),
                            ("recovery_command_id", guest.COMMAND)):
            value = request()
            value["prior_recovery_request"][key] = change
            with self.subTest(key=key), self.assertRaisesRegex(guest.CheckFailure, "PRIOR_DELIVERED_REQUEST"):
                guest.validate_request(value)

    def test_missing_extra_and_oversized_request_are_rejected(self):
        values = [{k: v for k, v in request().items() if k != "terminal_evidence_sha256"},
                  {**request(), "allow_restart": True}]
        huge = request()
        huge["prior_recovery_request"]["guard_candidate_base64"] = "X" * guest.MAX_REQUEST
        values.append(huge)
        for value in values:
            with self.subTest(keys=len(value)), self.assertRaises(guest.CheckFailure):
                guest.validate_request(value)

    def test_new_authority_digest_and_expiry_are_strict(self):
        for value in (None, True, "f" * 63, "G" * 64):
            with self.subTest(digest=value), self.assertRaises(guest.CheckFailure):
                guest.validate_request({**request(), "authorization_sha256": value})
        for value in (None, True, False, 0, -1, 1.5, "2000000000", 2 ** 63):
            with self.subTest(expiry=value), self.assertRaises(guest.CheckFailure):
                guest.validate_request({**request(), "authorization_expires_at_unix": value})

    def test_only_three_modes_are_available(self):
        with patch.object(guest, "Runtime") as runtime:
            for mode in ("recover", "stage", "rollback", "resume", "restart", "migrate", None):
                with self.subTest(mode=mode), self.assertRaises(guest.CheckFailure):
                    guest.completion(request(), mode, predecessor_source=PREDECESSOR_SOURCE)
            runtime.assert_not_called()

    def test_predecessor_bytes_are_exact_and_never_installed(self):
        self.assertEqual(len(PREDECESSOR_SOURCE), 54367)
        self.assertEqual(guest.sha(PREDECESSOR_SOURCE), guest.PREDECESSOR_SHA)
        self.assertEqual(guest.load_predecessor(PREDECESSOR_SOURCE).NEW_IDS["frontend"], guest.FRONTEND_ID)
        for value in (PREDECESSOR_SOURCE + b"\n", b"x" + PREDECESSOR_SOURCE[1:], PREDECESSOR_SOURCE.decode(), None):
            with self.subTest(kind=type(value).__name__), self.assertRaisesRegex(guest.CheckFailure, "PREDECESSOR_SOURCE"):
                guest.load_predecessor(value)

    def test_duplicate_and_nonfinite_json_are_rejected(self):
        for value in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(value=value), self.assertRaises(guest.CheckFailure):
                guest.decode_json(value)


class MemoryRuntime(guest.Runtime):
    """Real finite completion driver with only external boundaries in memory."""
    def __init__(self, value=None):
        self.request = value or request()
        self.prior = prior
        self.check_code = "BOOTSTRAP"
        self.phase = "unopened"
        self.intent = None
        self.intent_sha = None
        self.locked = False
        self.frontend_preimage = None
        self.capture_authorization()
        self.persisted = None
        self.calls, self.writes, self.starts = [], [], []
        self.running = False
        self.fail_at = None

    @contextmanager
    def lock(self):
        self.locked = True
        self.calls.append("lock")
        try:
            yield
        finally:
            self.locked = False
            self.calls.append("unlock")

    def bind_predecessor(self):
        self.calls.append("immutable-predecessor")
        if self.fail_at == "predecessor":
            raise guest.CheckFailure("PRIOR_RECOVERY_PREFIX")

    def read_intent(self):
        self.intent = copy.deepcopy(self.persisted)
        self.intent_sha = guest.digest(self.persisted) if self.persisted else None
        self.phase = self.persisted["phase"] if self.persisted else "absent"
        return self.intent

    def write_intent(self, *, first=False):
        guest.need(self.locked, "COMPLETION_LOCK_REQUIRED")
        self.bind_predecessor()
        if first:
            self.authorize_effect()
            guest.need(self.persisted is None, "COMPLETION_ALREADY_OPENED")
        self.persisted = copy.deepcopy(self.intent)
        self.intent_sha, self.phase = guest.digest(self.persisted), self.persisted["phase"]
        self.writes.append(self.phase)

    def proof(self, *, final):
        self.calls.append("final-proof" if final else "mixed-proof")
        if self.fail_at == ("final-proof" if final else "mixed-proof"):
            raise guest.CheckFailure("ACTUAL_PROOF_FAILED")
        guest.need(self.running is final, "FRONTEND_STATE")
        if not final:
            self.frontend_preimage = {"id": guest.FRONTEND_ID, "running": False}
        self.authorization_fresh()
        return {"check_code": "VERIFIED_FINAL" if final else "VERIFIED_FRONTEND_COMPLETION_PRECONDITIONS",
                "container_roles": {"frontend": {"id": guest.FRONTEND_ID, "running": self.running}}}

    def start_frontend(self):
        self.authorize_effect()
        self.calls.append("start-frontend")
        if self.fail_at == "start":
            raise RuntimeError("secret-value-must-not-escape")
        self.running = True
        self.starts.append(guest.FRONTEND_ID)


def drive(runtime, mode):
    with patch.object(guest, "Runtime", return_value=runtime):
        return guest.completion(runtime.request, mode, predecessor_source=PREDECESSOR_SOURCE)


class DriverTests(unittest.TestCase):
    def test_preflight_has_no_intent_or_effect(self):
        runtime = MemoryRuntime()
        value = drive(runtime, "preflight")
        self.assertEqual(value["status"], "ready")
        self.assertTrue(value["ready"])
        self.assertFalse(value["completion_confirmed"])
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.starts, [])
        self.assertIn("mixed-proof", runtime.calls)

    def test_complete_starts_exact_frontend_once_and_records_full_proof(self):
        runtime = MemoryRuntime()
        value = drive(runtime, "complete")
        self.assertEqual(value["status"], "confirmed")
        self.assertEqual(runtime.starts, [guest.FRONTEND_ID])
        self.assertEqual(runtime.writes, ["prepared", "before:start:frontend", "after:start:frontend", "confirmed"])
        self.assertEqual(runtime.persisted["effects"], ["start:frontend"])
        self.assertIsNotNone(runtime.persisted["completion_sha256"])
        self.assertLess(runtime.calls.index("mixed-proof"), runtime.calls.index("start-frontend"))
        self.assertLess(runtime.calls.index("start-frontend"), runtime.calls.index("final-proof"))

    def test_every_existing_intent_blocks_replay(self):
        for phase, effects in (("prepared", []), ("before:start:frontend", []),
                               ("after:start:frontend", ["start:frontend"]),
                               ("confirmed", ["start:frontend"])):
            runtime = MemoryRuntime()
            runtime.persisted = {**runtime.intent_identity(), "phase": phase, "effects": effects,
                                 "completion_sha256": "a" * 64 if phase == "confirmed" else None}
            with self.subTest(phase=phase):
                value = drive(runtime, "complete")
                self.assertEqual(value["detail"]["check_code"], "COMPLETION_ALREADY_OPENED")
                self.assertEqual(runtime.writes, [])
                self.assertEqual(runtime.starts, [])

    def test_absent_or_partial_verify_never_resumes_or_writes(self):
        for phase in (None, "prepared", "before:start:frontend", "after:start:frontend"):
            runtime = MemoryRuntime()
            if phase:
                runtime.persisted = {**runtime.intent_identity(), "phase": phase,
                    "effects": ["start:frontend"] if phase.startswith("after:") else [],
                    "completion_sha256": None}
            with self.subTest(phase=phase):
                value = drive(runtime, "verify")
                self.assertEqual(value["status"], "held")
                self.assertEqual(value["detail"]["check_code"], "COMPLETION_NOT_CONFIRMED")
                self.assertEqual(runtime.writes, [])
                self.assertEqual(runtime.starts, [])

    def test_confirmed_verify_rechecks_readonly_final_state(self):
        runtime = MemoryRuntime()
        self.assertTrue(drive(runtime, "complete")["completion_confirmed"])
        runtime.calls.clear()
        runtime.writes.clear()
        runtime.starts.clear()
        value = drive(runtime, "verify")
        self.assertTrue(value["completion_confirmed"])
        self.assertIn("final-proof", runtime.calls)
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.starts, [])

    def test_start_uncertainty_preserves_before_marker_without_retry(self):
        runtime = MemoryRuntime()
        runtime.fail_at = "start"
        value = drive(runtime, "complete")
        self.assertEqual(value["status"], "held")
        self.assertEqual(value["phase"], "before:start:frontend")
        self.assertEqual(runtime.persisted["effects"], [])
        self.assertNotIn("secret-value", json.dumps(value))
        self.assertEqual(drive(runtime, "complete")["detail"]["check_code"], "COMPLETION_ALREADY_OPENED")
        self.assertEqual(runtime.calls.count("start-frontend"), 1)

    def test_final_proof_failure_does_not_claim_confirmation(self):
        runtime = MemoryRuntime()
        runtime.fail_at = "final-proof"
        value = drive(runtime, "complete")
        self.assertEqual(value["status"], "held")
        self.assertEqual(value["phase"], "after:start:frontend")
        self.assertEqual(runtime.starts, [guest.FRONTEND_ID])
        self.assertIsNone(runtime.persisted["completion_sha256"])
        self.assertFalse(value["completion_confirmed"])

    def test_failed_predecessor_or_preflight_has_no_effect_or_intent(self):
        for failure in ("predecessor", "mixed-proof"):
            runtime = MemoryRuntime()
            runtime.fail_at = failure
            with self.subTest(failure=failure):
                value = drive(runtime, "complete")
                self.assertEqual(value["status"], "held")
                self.assertEqual(runtime.writes, [])
                self.assertEqual(runtime.starts, [])

    def test_receipt_has_exact21_fields_and_no_old_success_claim(self):
        value = drive(MemoryRuntime(), "preflight")
        expected = {"schema", "mode", "completion_command_id", "release_id", "original_stage_command_id",
                    "prior_recovery_command_id", "request_sha256", "authorization_sha256",
                    "prior_recovery_manifest_sha256", "prior_recovery_host_journal_sha256",
                    "prior_recovery_intent_sha256", "prior_recovery_held_receipt_sha256",
                    "status", "phase", "ready", "completion_confirmed", "prior_recovery_confirmed",
                    "original_stage_confirmed", "completion_intent_sha256", "detail", "safety"}
        self.assertEqual(set(value), expected)
        self.assertEqual(len(expected), 21)
        self.assertEqual(value["request_sha256"], guest.digest(request()))
        self.assertFalse(value["prior_recovery_confirmed"])
        self.assertFalse(value["original_stage_confirmed"])
        self.assertEqual(value["safety"], guest.SAFETY)
        self.assertEqual(len(value["safety"]), 7)
        self.assertTrue(all(item is False for item in value["safety"].values()))

    def test_receipt_size_bound_and_lock_scope_are_retained(self):
        with self.assertRaises(guest.CheckFailure):
            guest.make_receipt(request(), "preflight", MemoryRuntime(), status="ready",
                               detail={"overflow": "x" * guest.MAX_RECEIPT})
        runtime = MemoryRuntime()
        with self.assertRaises(guest.CheckFailure):
            runtime.open_intent()
        with self.assertRaises(guest.CheckFailure):
            runtime.effect()


def created_frontend(current):
    current["RestartCount"] = 0
    current["State"].update(Status="created", Running=False, Paused=False, Restarting=False,
                            Dead=False, OOMKilled=False, Pid=0,
                            StartedAt="0001-01-01T00:00:00Z",
                            FinishedAt="0001-01-01T00:00:00Z")
    return current


def readonly_basis(owner):
    fixture, items = legacy.container_fixture()
    created_frontend(items[legacy.original.NAMES["frontend"]])
    items[legacy.original.NAMES["scheduler"]]["State"]["Running"] = True
    for role, identity in prior.NEW_IDS.items():
        items[identity] = items[legacy.original.NAMES[role]]
    def initialize(self, old_request, guard):
        self.__dict__.update(fixture.__dict__)
        self.request, self.guard = old_request, guard
        self.historical_verify = False
    with patch.object(prior.Runtime, "__init__", initialize):
        basis = guest.proof_runtime(prior, owner)
    return basis, items


class ReadOnlyReuseTests(unittest.TestCase):
    def owner(self):
        value = object.__new__(guest.Runtime)
        value.request = request()
        value.capture_authorization()
        return value

    def test_actual_mixed_validator_accepts_three_running_and_stopped_frontend_without_spoofing(self):
        basis, items = readonly_basis(self.owner())
        before = copy.deepcopy(items)
        roles, retained = basis.containers_mixed()
        self.assertTrue(all(roles[r]["running"] for r in ("backend", "agentic_governance_worker", "scheduler")))
        self.assertFalse(roles["frontend"]["running"])
        self.assertTrue(all(value["running"] is False for value in retained.values()))
        self.assertEqual(items, before)

    def test_mixed_validator_rejects_any_wrong_application_running_state(self):
        for role in prior.NEW_IDS:
            basis, items = readonly_basis(self.owner())
            items[legacy.original.NAMES[role]]["State"]["Running"] = role == "frontend"
            with self.subTest(role=role), self.assertRaises(guest.CheckFailure):
                basis.containers_mixed()

    def test_mixed_validator_preserves_full_infrastructure_config_mount_and_retained_identity_guards(self):
        for case in ("infra", "env", "mount", "retained", "label"):
            basis, items = readonly_basis(self.owner())
            front = items[legacy.original.NAMES["frontend"]]
            if case == "infra": items[legacy.original.NAMES["db"]]["State"]["Running"] = False
            if case == "env": front["Config"]["Env"].append("UNREVIEWED=1")
            if case == "mount": front["Mounts"][0]["RW"] = False
            if case == "retained": items[basis.manifest["containers"]["backend"]["id"]]["State"]["Running"] = True
            if case == "label": front["Config"]["Labels"]["unreviewed"] = "changed"
            with self.subTest(case=case), self.assertRaises(guest.CheckFailure):
                basis.containers_mixed()

    def test_predecessor_effect_and_journal_methods_are_permanently_denied(self):
        basis, _ = readonly_basis(self.owner())
        for call in (basis.authorize_effect, lambda: basis.write_intent(first=True), basis.write_intent):
            with self.assertRaises(guest.CheckFailure):
                call()
        basis.locked = True
        basis.containers_mixed()
        with self.assertRaisesRegex(guest.CheckFailure, "PREDECESSOR_EFFECT_DENIED"):
            basis.start_container("frontend")

    def test_expired_old_authority_cannot_override_fresh_new_lease_or_change_old_request(self):
        clock = legacy.Clock()
        clock.wall = 1800000000
        calls = []
        with clock.installed():
            owner = self.owner()
            basis, _ = readonly_basis(owner)
            before = copy.deepcopy(basis.request)
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                if len(calls) == 1:
                    raise legacy.original._StageWorkerPending("natural heartbeat pending")
                return {"worker_count": 1}
            basis.op._StageWorkerPending = legacy.original._StageWorkerPending
            basis.op._stage_native_readback = probe
            self.assertLess(basis.request["authorization_expires_at_unix"], clock.wall)
            self.assertEqual(basis.wait_native_worker(), {"worker_count": 1})
            self.assertEqual(basis.request, before)
            self.assertEqual(guest.digest(basis.request), guest.PRIOR_REQUEST_SHA)
        self.assertEqual(len(calls), 2)

    def test_new_lease_stops_predecessor_poll_despite_historical_old_request(self):
        clock = legacy.Clock()
        calls = []
        with clock.installed():
            owner = self.owner()
            owner.request = {**request(), "authorization_expires_at_unix": int(clock.wall + 6)}
            owner.capture_authorization()
            basis, _ = readonly_basis(owner)
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                raise legacy.original._StageWorkerPending("stale")
            basis.op._StageWorkerPending = legacy.original._StageWorkerPending
            basis.op._stage_native_readback = probe
            with self.assertRaisesRegex(guest.CheckFailure, "COMPLETION_AUTHORIZATION_EXPIRED"):
                basis.wait_native_worker()
        self.assertEqual(len(calls), 2)
        self.assertLessEqual(clock.mono, 111)

    def test_final_proof_is_the_unchanged_predecessor_proof_and_rebinds_both_sides(self):
        runtime = self.owner()
        runtime.locked = True
        calls = []
        runtime.bind_predecessor = lambda: calls.append("bind")
        def proof(*, final):
            self.assertIs(final, True)
            calls.append("full-final")
            return {"check_code": "VERIFIED_FINAL", "actual": True}
        runtime.basis = types.SimpleNamespace(proof=proof)
        self.assertEqual(runtime.proof(final=True)["actual"], True)
        self.assertEqual(calls, ["bind", "full-final", "bind"])

    def test_prefix_binding_requires_exact_nine_acknowledged_effects_and_hash(self):
        runtime = self.owner()
        runtime.prior = prior
        old_runtime = object.__new__(prior.Runtime)
        old_runtime.request = request()["prior_recovery_request"]
        original = {**old_runtime.intent_identity(), "phase": guest.PRIOR_PHASE,
                    "effects": list(prior.EFFECTS[:-1]), "completion_sha256": None}
        self.assertEqual(guest.sha(guest.canonical(original) + b"\n"), guest.PRIOR_INTENT_SHA)
        cases = [("valid", None), ("phase", "before:maintenance-off:megabuild.abit.ai"),
                 ("effects", list(prior.EFFECTS)), ("completion_sha256", "f" * 64),
                 ("authorization_sha256", "f" * 64), ("request_sha256", "f" * 64)]
        for key, change in cases:
            value = copy.deepcopy(original)
            if key != "valid": value[key] = change
            runtime.basis = types.SimpleNamespace(
                original_bindings=lambda: None, read_recovery=lambda: value,
                intent_sha=guest.PRIOR_INTENT_SHA)
            with self.subTest(key=key):
                if key == "valid": runtime.bind_predecessor()
                else:
                    with self.assertRaises(guest.CheckFailure):
                        runtime.bind_predecessor()
            self.assertEqual(value.get("phase"), change if key == "phase" else guest.PRIOR_PHASE)
        runtime.basis = types.SimpleNamespace(original_bindings=lambda: None,
            read_recovery=lambda: original, intent_sha="f" * 64)
        with self.assertRaises(guest.CheckFailure):
            runtime.bind_predecessor()


class CompositionProofTests(unittest.TestCase):
    def fixture(self, failure=None):
        runtime = MemoryRuntime()
        calls = []
        def boundary(name, value):
            def observe(*args, **kwargs):
                calls.append(name)
                if name == failure:
                    raise prior.CheckFailure("ACTUAL_BOUNDARY_FAILED")
                return copy.deepcopy(value)
            return observe
        runtime.basis = types.SimpleNamespace(
            no_original_process=boundary("process", None),
            containers_mixed=boundary("containers", (
                {"frontend": {"id": guest.FRONTEND_ID, "running": False}}, {})),
            units=boundary("units", {}), guard_and_files=boundary("guard-files", None),
            configs=boundary("configs", {}), guard_proof=boundary("native206", {}),
            metadata_and_source=boundary("metadata79-source269", ({}, {})),
            http_and_governance=boundary("authenticated-native-governance", (
                {"status_code": 200}, {"worker_count": 1})), images={})
        runtime.proof = types.MethodType(guest.Runtime.proof, runtime)
        return runtime, calls

    def test_actual_mixed_proof_requires_all_read_gates_and_returns_exact15_detail(self):
        runtime, calls = self.fixture()
        result = drive(runtime, "preflight")
        self.assertEqual(result["status"], "ready")
        self.assertEqual(calls, ["process", "containers", "units", "guard-files", "configs",
                                "native206", "metadata79-source269", "authenticated-native-governance"])
        self.assertEqual(set(result["detail"]), {
            "container_roles", "image_roles", "metadata_preservation", "source_inventory",
            "native_runtime", "unit_states", "site_config_sha256", "retained_original_app_containers",
            "authenticated_identity", "native_governance", "check_code", "guard_backup",
            "legacy_connection_verified", "original_process_absent", "global_lock_exclusive"})
        self.assertEqual(result["detail"]["check_code"], "VERIFIED_FRONTEND_COMPLETION_PRECONDITIONS")
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.starts, [])

    def test_each_actual_read_gate_failure_blocks_intent_and_effect(self):
        for failure in ("process", "containers", "units", "guard-files", "configs",
                        "native206", "metadata79-source269", "authenticated-native-governance"):
            runtime, calls = self.fixture(failure)
            with self.subTest(failure=failure):
                result = drive(runtime, "complete")
                self.assertEqual(result["status"], "held")
                self.assertEqual(result["detail"]["check_code"], "ACTUAL_BOUNDARY_FAILED")
                self.assertEqual(calls[-1], failure)
                self.assertEqual(runtime.writes, [])
                self.assertEqual(runtime.starts, [])


def start_fixture(clock, expires_in=60):
    runtime = object.__new__(guest.Runtime)
    runtime.request = {**request(), "authorization_expires_at_unix": int(clock.wall + expires_in)}
    runtime.capture_authorization()
    runtime.locked = True
    runtime.bind_predecessor = lambda: None
    old, items = legacy.container_fixture()
    current = created_frontend(items[legacy.original.NAMES["frontend"]])
    runtime.frontend_preimage = legacy.original.container_identity(current)
    starts = []
    runtime.basis = types.SimpleNamespace(op=legacy.original,
        api=types.SimpleNamespace(inspect_container=lambda _: current, start=starts.append))
    return runtime, current, starts


class LeaseAndStartTests(unittest.TestCase):
    def test_only_the_exact_existing_frontend_is_started(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime, current, starts = start_fixture(clock)
            runtime.start_frontend()
        self.assertEqual(starts, [guest.FRONTEND_ID])

    def test_any_changed_frontend_preimage_blocks_start(self):
        for case in ("id", "name", "running", "image", "config", "host", "mount"):
            clock = legacy.Clock()
            with clock.installed():
                runtime, current, starts = start_fixture(clock)
                if case == "id": current["Id"] = "f" * 64
                if case == "name": current["Name"] += "-changed"
                if case == "running": current["State"]["Running"] = True
                if case == "image": current["Image"] = "sha256:" + "f" * 64
                if case == "config": current["Config"]["Env"].append("UNREVIEWED=1")
                if case == "host": current["HostConfig"]["Privileged"] = True
                if case == "mount": current["Mounts"][0]["RW"] = False
                with self.subTest(case=case), self.assertRaisesRegex(guest.CheckFailure, "FRONTEND_(START_PREIMAGE|CREATED_STATE)"):
                    runtime.start_frontend()
                self.assertEqual(starts, [])

    def test_preflight_and_immediate_start_both_reject_previously_started_or_unhealthy_frontend(self):
        cases = [("Status", "exited"), ("RestartCount", 1), ("Running", True),
                 ("Paused", True), ("Restarting", True), ("Dead", True), ("OOMKilled", True),
                 ("Pid", 42), ("StartedAt", "2026-12-05T14:31:00Z"),
                 ("FinishedAt", "2026-12-05T14:32:00Z"), ("RestartCount", False), ("Pid", False)]
        for field, value in cases:
            for point in ("preflight", "start"):
                clock = legacy.Clock()
                with self.subTest(field=field, value=value, point=point), clock.installed():
                    if point == "preflight":
                        owner = object.__new__(guest.Runtime)
                        owner.request = request()
                        owner.capture_authorization()
                        basis, items = readonly_basis(owner)
                        current = items[legacy.original.NAMES["frontend"]]
                        call = basis.containers_mixed
                        starts = []
                    else:
                        runtime, current, starts = start_fixture(clock)
                        call = runtime.start_frontend
                    (current if field == "RestartCount" else current["State"])[field] = value
                    with self.assertRaisesRegex(guest.CheckFailure, "FRONTEND_CREATED_STATE"):
                        call()
                    self.assertEqual(starts, [])

    def test_expiry_after_slow_frontend_read_prevents_start(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime, current, starts = start_fixture(clock, expires_in=10)
            def inspect(_):
                clock.advance(11)
                return current
            runtime.basis.api.inspect_container = inspect
            with self.assertRaisesRegex(guest.CheckFailure, "COMPLETION_AUTHORIZATION_EXPIRED"):
                runtime.start_frontend()
        self.assertEqual(starts, [])

    def test_no_lock_or_unpinned_frontend_has_no_effect(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime, _, starts = start_fixture(clock)
            runtime.locked = False
            with self.assertRaises(guest.CheckFailure):
                runtime.start_frontend()
            runtime.locked = True
            runtime.frontend_preimage["id"] = "f" * 64
            with self.assertRaises(guest.CheckFailure):
                runtime.start_frontend()
        self.assertEqual(starts, [])

    def test_expired_entry_has_no_runtime_or_intent(self):
        clock = legacy.Clock()
        with clock.installed(), patch.object(guest, "Runtime") as runtime:
            value = {**request(), "authorization_expires_at_unix": int(clock.wall)}
            for mode in ("preflight", "complete"):
                result = guest.completion(value, mode, predecessor_source=PREDECESSOR_SOURCE)
                self.assertEqual(result["detail"]["check_code"], "COMPLETION_AUTHORIZATION_EXPIRED")
            runtime.assert_not_called()

    def test_expiry_after_full_preflight_stops_before_exclusive_intent(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 10)})
            proof = runtime.proof
            def slow_proof(**kwargs):
                value = proof(**kwargs)
                clock.advance(11)
                return value
            runtime.proof = slow_proof
            result = drive(runtime, "complete")
        self.assertEqual(result["detail"]["check_code"], "COMPLETION_AUTHORIZATION_EXPIRED")
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.starts, [])

    def test_expiry_after_before_marker_stops_without_start(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 10)})
            write = runtime.write_intent
            def slow_write(**kwargs):
                write(**kwargs)
                if runtime.phase == "before:start:frontend":
                    clock.advance(11)
            runtime.write_intent = slow_write
            result = drive(runtime, "complete")
        self.assertEqual(result["detail"]["check_code"], "COMPLETION_AUTHORIZATION_EXPIRED")
        self.assertEqual(runtime.phase, "before:start:frontend")
        self.assertEqual(runtime.starts, [])

    def test_new_lease_uses_both_absolute_and_monotonic_deadlines(self):
        for clock_change in ("wall-forward", "wall-back"):
            clock = legacy.Clock()
            with clock.installed():
                runtime, _, _ = start_fixture(clock, expires_in=10)
                if clock_change == "wall-forward": clock.wall += 11
                else:
                    clock.advance(11)
                    clock.wall -= 1000
                with self.subTest(change=clock_change), self.assertRaisesRegex(
                        guest.CheckFailure, "COMPLETION_AUTHORIZATION_EXPIRED"):
                    runtime.authorization_fresh()

    def test_historical_verify_is_readonly_after_expiry(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall - 1)})
            runtime.running = True
            runtime.persisted = {**runtime.intent_identity(), "phase": "confirmed",
                                 "effects": [guest.EFFECT], "completion_sha256": "c" * 64}
            result = drive(runtime, "verify")
            self.assertTrue(result["completion_confirmed"])
            with self.assertRaisesRegex(guest.CheckFailure, "HISTORICAL_VERIFY_READ_ONLY"):
                runtime.authorize_effect()
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.starts, [])

    def test_actual_intent_writer_rechecks_lease_after_predecessor_read(self):
        clock, writes = legacy.Clock(), []
        with clock.installed():
            runtime, _, _ = start_fixture(clock, expires_in=10)
            runtime.intent = {"phase": "prepared"}
            runtime.bind_predecessor = lambda: clock.advance(11)
            runtime.basis.op = types.SimpleNamespace(atomic_intent=lambda *a, **k: writes.append((a, k)))
            with self.assertRaisesRegex(guest.CheckFailure, "COMPLETION_AUTHORIZATION_EXPIRED"):
                runtime.write_intent(first=True)
        self.assertEqual(writes, [])

    def test_acknowledged_start_audit_survives_expiry_without_new_effect(self):
        clock = legacy.Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 10)})
            with runtime.lock():
                runtime.open_intent()
                start = runtime.start_frontend
                def slow_start():
                    start()
                    clock.advance(11)
                runtime.start_frontend = slow_start
                runtime.effect()
                self.assertEqual(runtime.persisted["phase"], "after:start:frontend")
                self.assertEqual(runtime.persisted["effects"], [guest.EFFECT])
        self.assertEqual(runtime.starts, [guest.FRONTEND_ID])



# Targeted native HTTP regressions. All file descriptors and HTTP openers below
# are isolated fixtures; the actual probe code executes without a guest/network.
def bridge_probe_fixture(*, probe=None, site_changes=None, common_changes=None,
                         status=200, message_changes=None, bad_custody=None):
    import hmac
    import io
    import stat
    import urllib.request
    import urllib.error
    from contextlib import redirect_stdout
    root = "/home/frappe/frappe-bench/sites"
    base = root + "/erp.abit.ai/private/agentic-governance"
    common_token = "common_bridge_fixture_" * 3
    site_token = "native_bridge_fixture_" * 3
    api_key, api_secret = "fixture_api_key_123", "fixture_api_secret_456"
    common = {"abit_agentic_service_user": "ai-developer@abitcons.com",
              "abit_agentic_bridge_token": common_token, "db_password": "not-for-output"}
    site = {"abit_agentic_bridge_token": site_token}
    common.update(common_changes or {})
    site.update(site_changes or {})
    values = {
        base + "/channel-client-config.json": {
            "bridge_id": "erp-abit-ai-agentic-v1-20261114", "local_base": "http://127.0.0.1:8000",
            "native_token_file": base + "/api-credentials.json",
            "control_token_file": base + "/control-token", "site": "erp.abit.ai",
            "service_user": "ai-developer@abitcons.com"},
        base + "/api-credentials.json": {"schema_version": 1,
            "erp_user": "ai-developer@abitcons.com", "api_key": api_key, "api_secret": api_secret},
        root + "/common_site_config.json": common,
        root + "/erp.abit.ai/site_config.json": site,
    }
    files = {path: json.dumps(value).encode() for path, value in values.items()}
    descriptors, opened, requests, handlers = {}, [], [], []
    def open_file(path, flags):
        name = str(path)
        if flags != os.O_RDONLY | os.O_NOFOLLOW or name not in files:
            raise AssertionError("probe attempted an unapproved file operation")
        fd = 100 + len(descriptors)
        descriptors[fd] = {"name": name, "offset": 0}
        opened.append(name)
        return fd
    def file_stat(fd):
        name = descriptors[fd]["name"]
        mode = 0o644 if name.endswith("/common_site_config.json") else 0o600
        if name == bad_custody:
            mode = 0o666
        return types.SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=1000, st_gid=1000,
            st_nlink=1, st_size=len(files[name]), st_dev=1, st_ino=fd, st_mtime_ns=1)
    def read_file(fd, count):
        item = descriptors[fd]
        raw = files[item["name"]][item["offset"]:item["offset"] + count]
        item["offset"] += len(raw)
        return raw
    message = {"site_id": "erp.abit.ai", "queue_name": "agentic-governance",
               "queue_timeout_seconds": 600, "observed_at_unix": 1700000000}
    message.update(message_changes or {})
    response_bytes = json.dumps({"message": message}).encode()
    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return None
        def read(self, count): return response_bytes[:count]
    def open_http(req, timeout):
        actual = {key.lower(): value for key, value in req.header_items()}
        requests.append({"url": req.full_url, "method": req.get_method(),
                         "headers": actual, "timeout": timeout})
        fixed = ("http://127.0.0.1:8000/api/method/abit_ai_assistant.agentic_control."
                 "governance_queue_request_readback?expected_site_id=erp.abit.ai")
        bridge = actual.get("x-abit-agentic-bridge", "")
        authorized = (req.full_url == fixed and req.get_method() == "GET"
            and actual.get("host") == "erp.abit.ai"
            and actual.get("authorization") == "token " + api_key + ":" + api_secret
            and hmac.compare_digest(bridge.encode(), site_token.encode()))
        code = status if authorized else 403
        if code != 200:
            raise urllib.error.HTTPError(req.full_url, code, "private-response-not-for-output", {}, None)
        return Response()
    def build_opener(*values):
        handlers.extend(values)
        return types.SimpleNamespace(open=open_http)
    output = io.StringIO()
    code = 0
    with patch.object(Path, "resolve", lambda path, *a, **k: path), \
         patch.object(os, "geteuid", return_value=1000), \
         patch.object(os, "open", side_effect=open_file), \
         patch.object(os, "fstat", side_effect=file_stat), \
         patch.object(os, "read", side_effect=read_file), \
         patch.object(os, "close", return_value=None), \
         patch.object(urllib.request, "build_opener", side_effect=build_opener), \
         redirect_stdout(output):
        try:
            exec(compile(probe or guest.BRIDGE_HTTP_QUEUE_PROBE, "<fixed-bridge-probe>", "exec"), {})
        except SystemExit as error:
            code = error.code
    raw = output.getvalue()
    return {"code": code, "value": json.loads(raw), "output": raw, "opened": opened,
            "requests": requests, "handlers": handlers, "response": response_bytes,
            "private_values": (common_token, site_token, api_key, api_secret, "not-for-output",
                               "private-response-not-for-output")}


def completion_http_basis(clock, *, expires_in=3600, historical=False):
    owner = object.__new__(guest.Runtime)
    owner.request = {**request(), "authorization_expires_at_unix": int(clock.wall + expires_in)}
    owner.capture_authorization()
    owner.historical_verify = historical
    basis, _ = readonly_basis(owner)
    return owner, basis


def native_identity_fixture():
    return {"ready": True, "status_code": 200, "site": "erp.abit.ai",
            "service_user": "ai-developer@abitcons.com", "native_uid": 1000,
            "response_sha256": "f" * 64}


def read_result(value):
    return {"returncode": 0, "stderr": b"", "stdout": guest.canonical(value)}


class BridgeReadbackRegressionTests(unittest.TestCase):
    def test_actual_probe_supplies_native_bridge_header_and_site_overrides_common(self):
        result = bridge_probe_fixture()
        self.assertEqual(result["code"], 0)
        self.assertTrue(result["value"]["ready"])
        self.assertTrue(result["value"]["authenticated_request"])
        self.assertEqual(result["value"]["response_sha256"], guest.sha(result["response"]))
        self.assertEqual(len(result["requests"]), 1)
        self.assertEqual(result["requests"][0]["timeout"], 10)
        self.assertEqual(result["requests"][0]["headers"]["x-abit-agentic-bridge"],
                         "native_bridge_fixture_" * 3)
        self.assertEqual(result["handlers"][0].proxies, {})
        self.assertIsNone(result["handlers"][1].redirect_request(
            None, None, 302, None, None, "https://foreign.invalid"))
        self.assertFalse(any(path.endswith("/control-token") for path in result["opened"]))
        for secret in result["private_values"]:
            self.assertNotIn(secret, result["output"])

    def test_same_native_boundary_rejects_the_original_missing_header_probe(self):
        before = bridge_probe_fixture(probe=legacy.original._STAGE_HTTP_QUEUE_PROBE)
        after = bridge_probe_fixture()
        self.assertEqual(before["code"], 78)
        self.assertFalse(before["value"]["ready"])
        self.assertEqual(after["code"], 0)
        self.assertTrue(after["value"]["ready"])
        self.assertEqual(len(before["requests"]), 1)
        self.assertNotIn("x-abit-agentic-bridge", before["requests"][0]["headers"])

    def test_missing_short_injected_bridge_or_wrong_native_principal_never_requests(self):
        changes = ({"abit_agentic_bridge_token": None},
                   {"abit_agentic_bridge_token": "short"},
                   {"abit_agentic_bridge_token": "x" * 32 + "\r\nInjected: yes"},
                   {"abit_agentic_service_user": "Guest"})
        for change in changes:
            with self.subTest(change=list(change)):
                result = bridge_probe_fixture(site_changes=change)
                self.assertEqual(result["code"], 78)
                self.assertEqual(result["value"], {
                    "ready": False, "check_code": "NATIVE_GOVERNANCE_REJECTED"})
                self.assertEqual(result["requests"], [])
                for secret in result["private_values"]:
                    self.assertNotIn(secret, result["output"])

    def test_probe_distinguishes_only503_from_authentication_and_server_failures(self):
        for status in (503, 401, 403, 500):
            with self.subTest(status=status):
                result = bridge_probe_fixture(status=status)
                self.assertEqual(len(result["requests"]), 1)
                if status == 503:
                    self.assertEqual(result["code"], 0)
                    self.assertEqual(result["value"], {"ready": False, "status_code": 503})
                else:
                    self.assertEqual(result["code"], 78)
                    self.assertEqual(result["value"], {
                        "ready": False, "check_code": "NATIVE_GOVERNANCE_REJECTED"})
                for secret in result["private_values"]:
                    self.assertNotIn(secret, result["output"])

    def test_changed_config_custody_and_foreign_governance_response_fail_closed(self):
        invalid = ({"bad_custody": "/home/frappe/frappe-bench/sites/common_site_config.json"},
                   {"message_changes": {"site_id": "megabuild.abit.ai"}},
                   {"message_changes": {"queue_name": "default"}},
                   {"message_changes": {"queue_timeout_seconds": True}},
                   {"message_changes": {"unexpected": "not-allowed"}})
        for params in invalid:
            with self.subTest(params=params):
                result = bridge_probe_fixture(**params)
                self.assertEqual(result["code"], 78)
                self.assertFalse(result["value"]["ready"])

    def test_identity_wait_accepts_cache_expiry_beyond60_seconds(self):
        clock, calls = legacy.Clock(), []
        with clock.installed():
            _, basis = completion_http_basis(clock)
            def run(argv, *, timeout):
                calls.append((clock.mono, argv, timeout))
                value = {"ready": False, "status_code": 503} if clock.mono < 162 else native_identity_fixture()
                return read_result(value)
            basis.op._stage_run = run
            self.assertEqual(basis.identity_readback(), native_identity_fixture())
        self.assertEqual(clock.mono, 162)
        self.assertEqual(len(calls), 63)
        self.assertTrue(all(call[1][-1] == prior.IDENTITY_PROBE for call in calls))
        self.assertTrue(all(0 < call[2] <= 20 for call in calls))
        self.assertGreaterEqual(guest.HTTP_READBACK_POLL_SECONDS, 90)

    def test_persistent503_is_bounded_at90_seconds_without_extra_attempt(self):
        clock, calls = legacy.Clock(), []
        with clock.installed():
            _, basis = completion_http_basis(clock)
            def run(argv, *, timeout):
                calls.append(clock.mono)
                return read_result({"ready": False, "status_code": 503})
            basis.op._stage_run = run
            with self.assertRaisesRegex(guest.CheckFailure, "^AUTHENTICATED_NATIVE_IDENTITY_TIMEOUT$"):
                basis.identity_readback()
        self.assertEqual(clock.mono, 190)
        self.assertEqual(len(calls), 90)
        self.assertLess(calls[-1], 190)

    def test_late_success_after_poll_budget_is_not_accepted(self):
        clock = legacy.Clock()
        with clock.installed():
            _, basis = completion_http_basis(clock)
            def run(argv, *, timeout):
                clock.advance(91)
                return read_result(native_identity_fixture())
            basis.op._stage_run = run
            with self.assertRaisesRegex(guest.CheckFailure, "AUTHENTICATED_NATIVE_IDENTITY_TIMEOUT"):
                basis.identity_readback()

    def test_new05_expiry_during_http_probe_rejects_even_valid_identity(self):
        clock = legacy.Clock()
        with clock.installed():
            _, basis = completion_http_basis(clock, expires_in=6)
            def run(argv, *, timeout):
                clock.advance(7)
                return read_result(native_identity_fixture())
            basis.op._stage_run = run
            with self.assertRaisesRegex(guest.CheckFailure, "COMPLETION_AUTHORIZATION_EXPIRED"):
                basis.identity_readback()

    def test_historical_verify_http_after_expiry_remains_readonly_and_bounded(self):
        clock = legacy.Clock()
        with clock.installed():
            owner, basis = completion_http_basis(clock, expires_in=-1, historical=True)
            def run(argv, *, timeout):
                value = {"ready": False, "status_code": 503} if clock.mono < 162 else native_identity_fixture()
                return read_result(value)
            basis.op._stage_run = run
            self.assertTrue(basis.identity_readback()["ready"])
            with self.assertRaisesRegex(guest.CheckFailure, "HISTORICAL_VERIFY_READ_ONLY"):
                owner.authorize_effect()
            with self.assertRaisesRegex(guest.CheckFailure, "PREDECESSOR_EFFECT_DENIED"):
                basis.authorize_effect()
        self.assertEqual(clock.mono, 162)

    def test_native_identity_wrong_fields_never_trigger_503_retry(self):
        changes = ({"service_user": "Guest"}, {"site": "megabuild.abit.ai"},
                   {"status_code": True}, {"native_uid": "1000"},
                   {"response_sha256": "g" * 64}, {"extra": True})
        for change in changes:
            clock, calls = legacy.Clock(), []
            with self.subTest(change=change), clock.installed():
                _, basis = completion_http_basis(clock)
                def run(argv, *, timeout):
                    calls.append(clock.mono)
                    return read_result({**native_identity_fixture(), **change})
                basis.op._stage_run = run
                with self.assertRaisesRegex(guest.CheckFailure, "NATIVE_IDENTITY_READBACK"):
                    basis.identity_readback()
                self.assertEqual(len(calls), 1)
                self.assertEqual(clock.sleeps, [])

    def test_transport_failure_is_safe_and_never_retried(self):
        clock, calls = legacy.Clock(), []
        with clock.installed():
            _, basis = completion_http_basis(clock)
            def run(argv, *, timeout):
                calls.append(argv)
                raise RuntimeError("private-api-secret-must-not-escape")
            basis.op._stage_run = run
            with self.assertRaisesRegex(prior.CheckFailure, "^AUTHENTICATED_NATIVE_IDENTITY$"):
                basis.identity_readback()
        self.assertEqual(len(calls), 1)

    def test_real_governance_composition_uses_bridge_probe_and_original_receipt_shape(self):
        clock, probes = legacy.Clock(), []
        with clock.installed():
            _, basis = completion_http_basis(clock)
            native = {"worker_count": 1, "observed_at_unix": int(clock.wall),
                      "queue_timeout_seconds": 600, "queue_name": "fixture:agentic-governance"}
            basis.wait_native_worker = lambda: native
            basis.manifest["source_commit"] = "7788b57f59d986e96aaad76b6813cfd5c4458c90"
            basis.op._stage_governance_receipt = legacy.original._stage_governance_receipt
            http = {"site_id": "erp.abit.ai", "queue_name": "agentic-governance",
                    "queue_timeout_seconds": 600, "observed_at_unix": int(clock.wall),
                    "ready": True, "authenticated_request": True, "response_sha256": "c" * 64}
            def run(argv, *, timeout):
                probes.append(argv[-1])
                return read_result(native_identity_fixture() if argv[-1] == prior.IDENTITY_PROBE else http)
            basis.op._stage_run = run
            identity, governance = basis.http_and_governance()
            self.assertEqual(identity, native_identity_fixture())
            self.assertEqual(governance, legacy.original._stage_governance_receipt(
                native, basis.manifest, http))
        self.assertEqual(probes, [prior.IDENTITY_PROBE, guest.BRIDGE_HTTP_QUEUE_PROBE])

    def test_governance_freshness_boundaries_and_native_timeout_are_unchanged(self):
        for age, changed_timeout, accepted in ((60, 600, True), (-30, 600, True),
                                               (61, 600, False), (-31, 600, False),
                                               (0, 601, False)):
            clock = legacy.Clock()
            with self.subTest(age=age, timeout=changed_timeout), clock.installed():
                _, basis = completion_http_basis(clock)
                native = {"worker_count": 1, "observed_at_unix": int(clock.wall),
                          "queue_timeout_seconds": 600, "queue_name": "fixture:agentic-governance"}
                basis.wait_native_worker = lambda: native
                basis.manifest["source_commit"] = "7788b57f59d986e96aaad76b6813cfd5c4458c90"
                basis.op._stage_governance_receipt = legacy.original._stage_governance_receipt
                http = {"site_id": "erp.abit.ai", "queue_name": "agentic-governance",
                        "queue_timeout_seconds": changed_timeout, "observed_at_unix": int(clock.wall - age),
                        "ready": True, "authenticated_request": True, "response_sha256": "c" * 64}
                basis.op._stage_run = lambda argv, **k: read_result(
                    native_identity_fixture() if argv[-1] == prior.IDENTITY_PROBE else http)
                if accepted:
                    self.assertTrue(basis.http_and_governance()[1]["request_queue_registered"])
                else:
                    with self.assertRaisesRegex(guest.CheckFailure, "NATIVE_GOVERNANCE_HTTP_READBACK"):
                        basis.http_and_governance()

    def test_historical_worker_read_after_both_expiries_keeps_effects_disabled(self):
        clock, calls = legacy.Clock(), []
        clock.wall = 1800000000
        with clock.installed():
            owner, basis = completion_http_basis(clock, expires_in=-1, historical=True)
            before = copy.deepcopy(basis.request)
            def probe(*a, **k):
                calls.append(clock.mono)
                if len(calls) == 1:
                    raise legacy.original._StageWorkerPending("natural heartbeat")
                return {"worker_count": 1}
            basis.op._StageWorkerPending = legacy.original._StageWorkerPending
            basis.op._stage_native_readback = probe
            self.assertEqual(basis.wait_native_worker(), {"worker_count": 1})
            self.assertEqual(basis.request, before)
            with self.assertRaises(guest.CheckFailure):
                owner.authorize_effect()
            with self.assertRaises(guest.CheckFailure):
                basis.authorize_effect()
        self.assertEqual(calls, [100, 105])

    def test_historical_worker_read_keeps450_second_observation_cap(self):
        clock, calls = legacy.Clock(), []
        with clock.installed():
            _, basis = completion_http_basis(clock, expires_in=-1, historical=True)
            def probe(*a, **k):
                calls.append(clock.mono)
                raise legacy.original._StageWorkerPending("natural heartbeat pending")
            basis.op._StageWorkerPending = legacy.original._StageWorkerPending
            basis.op._stage_native_readback = probe
            with self.assertRaisesRegex(prior.CheckFailure, "NATIVE_WORKER_HEARTBEAT_TIMEOUT"):
                basis.wait_native_worker()
        self.assertEqual(prior.NATIVE_WORKER_POLL_SECONDS, 450)
        self.assertEqual(clock.mono, 550)
        self.assertEqual(len(calls), 90)


if __name__ == "__main__":
    unittest.main()
