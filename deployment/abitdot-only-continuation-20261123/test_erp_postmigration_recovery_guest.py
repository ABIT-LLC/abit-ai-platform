"""Recovery-only guest regressions; no guest, Docker, ERP or systemd access."""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
from contextlib import contextmanager, redirect_stdout
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / "linux/abit-ai"
SOURCE = ROOT / "erp_postmigration_recovery_operator.py"
spec = importlib.util.spec_from_file_location("orch21_postmigration_recovery_tests", SOURCE)
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)
original_spec = importlib.util.spec_from_file_location("orch21_recovery_original_primitives_tests",
                                                       ROOT / "erp_eight_service_operator.py")
original = importlib.util.module_from_spec(original_spec)
original_spec.loader.exec_module(original)
GUARD = (ROOT / "agentic-gateway/erp_channel_v1_candidate_host_guard.py").read_bytes()


def request():
    return {
        "schema": guest.REQUEST_SCHEMA, "recovery_command_id": "ORCH21-ERP-RECOVERY-20261205-01",
        "release_id": guest.RELEASE, "original_command_id": guest.ORIGINAL_COMMAND,
        "original_guest_manifest_sha256": guest.MANIFEST_SHA,
        "original_stage_intent_sha256": guest.STAGE_SHA,
        "original_install_intent_sha256": guest.INSTALL_SHA,
        "original_operator_sha256": guest.OPERATOR_SHA,
        "terminal_evidence_sha256": guest.TERMINAL_SHA,
        "guard_preimage_sha256": guest.OLD_GUARD_SHA,
        "guard_candidate_sha256": guest.NEW_GUARD_SHA,
        "guard_candidate_base64": base64.b64encode(GUARD).decode(),
        "authorization_sha256": "a" * 64,
        "authorization_expires_at_unix": 2000000000,
    }


class ContractTests(unittest.TestCase):
    def test_exact_request_and_actual_guard_pin(self):
        value = request()
        self.assertEqual(len(value), 14)
        self.assertEqual(set(value), guest.REQUEST_KEYS)
        self.assertEqual(guest.validate_request(value), GUARD)
        self.assertEqual(len(GUARD), 8526)
        self.assertEqual(guest.sha(GUARD), guest.NEW_GUARD_SHA)

    def test_missing_or_additional_authority_field_is_rejected(self):
        for value in ({k: v for k, v in request().items() if k != "terminal_evidence_sha256"},
                      {**request(), "allow_migration": True}):
            with self.subTest(keys=set(value)), self.assertRaises(guest.CheckFailure):
                guest.validate_request(value)

    def test_all_original_identity_pins_are_fixed(self):
        keys = ("schema", "release_id", "original_command_id", "original_guest_manifest_sha256",
                "original_stage_intent_sha256", "original_install_intent_sha256",
                "original_operator_sha256", "terminal_evidence_sha256",
                "guard_preimage_sha256", "guard_candidate_sha256")
        for key in keys:
            with self.subTest(key=key), self.assertRaises(guest.CheckFailure):
                guest.validate_request({**request(), key: "b" * 64})

    def test_command_id_cannot_replay_original_or_add_shell_syntax(self):
        for value in (guest.ORIGINAL_COMMAND, "lowercase", "A;id;BBBB", "X" * 101, True):
            with self.subTest(value=value), self.assertRaises(guest.CheckFailure):
                guest.validate_request({**request(), "recovery_command_id": value})

    def test_authority_hash_is_a_strict_digest(self):
        for value in ("a" * 63, "A" * 64, "g" * 64, None, True, 123):
            with self.subTest(value=value), self.assertRaises(guest.CheckFailure):
                guest.validate_request({**request(), "authorization_sha256": value})

    def test_guard_bytes_cannot_be_changed_or_reencoded(self):
        for value in (base64.b64encode(GUARD + b"\n").decode(),
                      request()["guard_candidate_base64"] + "\n", "not-base64", None):
            with self.subTest(value_type=type(value)), self.assertRaises(guest.CheckFailure):
                guest.validate_request({**request(), "guard_candidate_base64": value})

    def test_request_size_is_bounded_before_runtime(self):
        with self.assertRaises(guest.CheckFailure):
            guest.validate_request({**request(), "guard_candidate_base64": "A" * 65537})

    def test_duplicate_and_nonfinite_json_are_rejected(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(guest.CheckFailure):
                guest.decode_json(raw)

    def test_only_three_modes_and_invalid_request_never_construct_runtime(self):
        with patch.object(guest, "Runtime") as runtime:
            for mode in ("stage", "rollback", "migrate", "search-index", "resume", None):
                with self.subTest(mode=mode), self.assertRaises(guest.CheckFailure):
                    guest.recovery(request(), mode)
            with self.assertRaises(guest.CheckFailure):
                guest.recovery({**request(), "unexpected": 1})
            runtime.assert_not_called()


class MemoryRuntime(guest.Runtime):
    """Exercise the actual finite driver/effect journal with in-memory boundaries."""
    def __init__(self, value=None, guard=None):
        self.request = value or request()
        self.capture_authorization()
        self.guard = guard or GUARD
        self.check_code = "BOOTSTRAP"
        self.phase = "unopened"
        self.intent = None
        self.intent_sha = None
        self.guard_sha = guest.OLD_GUARD_SHA
        self.locked = False
        self.persisted = None
        self.calls = []
        self.writes = []
        self.mutations = []
        self.fail_at = None
        self.current_guard = guest.OLD_GUARD_SHA
        self.configs_released = set()
        self.running = {"backend", "agentic_governance_worker"}

    @contextmanager
    def lock(self):
        self.calls.append("lock")
        self.locked = True
        try:
            yield
        finally:
            self.locked = False
            self.calls.append("unlock")

    def original_bindings(self):
        self.calls.append("original-bindings")
        if self.fail_at == "original-bindings":
            raise guest.CheckFailure("ORIGINAL_EVIDENCE_CHANGED")

    def read_recovery(self):
        self.intent = copy.deepcopy(self.persisted)
        self.intent_sha = guest.digest(self.persisted) if self.persisted else None
        self.phase = self.persisted["phase"] if self.persisted else "absent"
        return self.intent

    def write_intent(self, *, first=False):
        self.original_bindings()
        guest.need(self.locked, "RECOVERY_LOCK_REQUIRED")
        guest.need(not first or self.persisted is None, "RECOVERY_ALREADY_OPENED")
        self.persisted = copy.deepcopy(self.intent)
        self.intent_sha = guest.digest(self.persisted)
        self.phase = self.intent["phase"]
        self.writes.append(self.phase)

    def fail(self, point):
        if self.fail_at == point:
            raise RuntimeError("secret-token-that-must-never-escape")
        self.calls.append(point)

    def proof(self, *, final):
        self.fail("proof-final" if final else "proof-fenced")
        self.guard_sha = guest.NEW_GUARD_SHA if final else guest.OLD_GUARD_SHA
        if final:
            guest.need("frontend" in self.running, "FRONTEND_NOT_STARTED")
        return {"container_roles": {"fixture": "final" if final else "fenced"},
                "image_roles": {}, "check_code": "VERIFIED_FINAL" if final else "VERIFIED_FENCED_PRECONDITIONS"}

    def replace_guard(self):
        self.fail("replace-guard")
        self.current_guard = self.guard_sha = guest.NEW_GUARD_SHA
        self.mutations.append("replace-guard")

    def guard_proof(self):
        self.fail("guard-proof")
        return {"native_runtime_verified": True, "private_files_verified": 206}

    def start_unit(self, unit):
        self.fail("start-unit:" + unit)
        self.mutations.append("start-unit:" + unit)

    def start_container(self, role):
        self.fail("start:" + role)
        self.running.add(role)
        self.mutations.append("start:" + role)

    def units(self, *, final):
        self.fail("units-final")
        return {}

    def guard_and_files(self, *, corrected):
        guest.need(self.current_guard == guest.NEW_GUARD_SHA if corrected else
                   self.current_guard == guest.OLD_GUARD_SHA, "GUARD_STATE")

    def metadata_and_source(self, *, final):
        self.fail("metadata-source")
        guest.need("frontend" not in self.running, "FRONTEND_OPENED_EARLY")

    def restore_config(self, site):
        self.fail("maintenance-off:" + site)
        self.configs_released.add(site)
        self.mutations.append("maintenance-off:" + site)

    def configs(self, *, final):
        guest.need(self.configs_released == set(guest.SITES), "CONFIGS_NOT_RELEASED")

    def http_and_governance(self):
        self.fail("authenticated-http")
        guest.need(self.configs_released == set(guest.SITES), "HTTP_BEFORE_CONFIG_RESTORE")
        guest.need("frontend" not in self.running, "FRONTEND_BEFORE_AUTHENTICATED_HTTP")


class DriverTests(unittest.TestCase):
    def run_driver(self, runtime, mode):
        with patch.object(guest, "Runtime", return_value=runtime):
            return guest.recovery(runtime.request, mode)

    def test_preflight_only_observes_and_does_not_open_recovery(self):
        runtime = MemoryRuntime()
        result = self.run_driver(runtime, "preflight")
        self.assertEqual(result["status"], "ready")
        self.assertTrue(result["ready"])
        self.assertFalse(result["recovery_confirmed"])
        self.assertIsNone(result["recovery_intent_sha256"])
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.mutations, [])
        self.assertIn("proof-fenced", runtime.calls)

    def test_recover_performs_exact_finite_effects_once(self):
        runtime = MemoryRuntime()
        result = self.run_driver(runtime, "recover")
        self.assertEqual(result["status"], "confirmed")
        self.assertEqual(runtime.mutations, list(guest.EFFECTS))
        self.assertEqual(runtime.persisted["effects"], list(guest.EFFECTS))
        self.assertEqual(runtime.persisted["phase"], "confirmed")
        self.assertEqual(len(runtime.writes), 2 + 2 * len(guest.EFFECTS))
        self.assertEqual(runtime.writes[0], "prepared")
        self.assertEqual(runtime.writes[-1], "confirmed")
        for name in guest.EFFECTS:
            self.assertLess(runtime.writes.index("before:" + name),
                            runtime.writes.index("after:" + name))

    def test_guard_and_native_proof_precede_services_and_frontend_is_last(self):
        runtime = MemoryRuntime()
        result = self.run_driver(runtime, "recover")
        self.assertTrue(result["recovery_confirmed"])
        self.assertLess(runtime.calls.index("guard-proof"), runtime.calls.index("start-unit:" + guest.V1))
        self.assertLess(runtime.calls.index("metadata-source"),
                        runtime.calls.index("maintenance-off:" + guest.SITES[0]))
        self.assertLess(runtime.calls.index("authenticated-http"), runtime.calls.index("start:frontend"))
        self.assertEqual(runtime.mutations[-1], "start:frontend")

    def test_existing_partial_intent_blocks_all_recovery_mutations(self):
        runtime = MemoryRuntime()
        runtime.persisted = {**runtime.intent_identity(), "phase": "before:replace-guard",
                             "effects": [], "completion_sha256": None}
        result = self.run_driver(runtime, "recover")
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["detail"]["check_code"], "RECOVERY_ALREADY_OPENED")
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.mutations, [])

    def test_verify_absent_is_held_and_never_recovers(self):
        runtime = MemoryRuntime()
        result = self.run_driver(runtime, "verify")
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["detail"]["check_code"], "RECOVERY_NOT_CONFIRMED")
        self.assertEqual(runtime.mutations, [])
        self.assertEqual(runtime.writes, [])

    def test_verify_partial_does_not_resume(self):
        runtime = MemoryRuntime()
        runtime.persisted = {**runtime.intent_identity(), "phase": "before:start:scheduler",
                             "effects": list(guest.EFFECTS[:6]), "completion_sha256": None}
        result = self.run_driver(runtime, "verify")
        self.assertEqual(result["status"], "held")
        self.assertEqual(runtime.mutations, [])
        self.assertEqual(runtime.writes, [])

    def test_confirmed_verify_requires_fresh_final_proof_without_effects(self):
        runtime = MemoryRuntime()
        self.assertTrue(self.run_driver(runtime, "recover")["recovery_confirmed"])
        runtime.calls.clear()
        runtime.mutations.clear()
        runtime.writes.clear()
        result = self.run_driver(runtime, "verify")
        self.assertEqual(result["status"], "confirmed")
        self.assertIn("proof-final", runtime.calls)
        self.assertEqual(runtime.mutations, [])
        self.assertEqual(runtime.writes, [])

    def test_guard_write_failure_remains_before_and_secret_is_redacted(self):
        runtime = MemoryRuntime()
        runtime.fail_at = "replace-guard"
        result = self.run_driver(runtime, "recover")
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["phase"], "before:replace-guard")
        self.assertEqual(runtime.persisted["effects"], [])
        self.assertEqual(runtime.mutations, [])
        self.assertNotIn("secret-token", json.dumps(result))

    def test_unit_failure_keeps_exact_before_marker_and_does_not_unfence(self):
        runtime = MemoryRuntime()
        runtime.fail_at = "start-unit:" + guest.V1
        result = self.run_driver(runtime, "recover")
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["phase"], "before:start-unit:" + guest.V1)
        self.assertEqual(runtime.mutations, ["replace-guard"])
        self.assertEqual(runtime.configs_released, set())

    def test_authenticated_http_failure_keeps_frontend_stopped(self):
        runtime = MemoryRuntime()
        runtime.fail_at = "authenticated-http"
        result = self.run_driver(runtime, "recover")
        self.assertEqual(result["status"], "held")
        self.assertNotIn("frontend", runtime.running)
        self.assertEqual(runtime.persisted["effects"], list(guest.EFFECTS[:-1]))
        self.assertNotEqual(runtime.persisted["phase"], "confirmed")
        second = self.run_driver(runtime, "recover")
        self.assertEqual(second["detail"]["check_code"], "RECOVERY_ALREADY_OPENED")

    def test_failed_preconditions_create_no_recovery_intent(self):
        for point in ("original-bindings", "proof-fenced"):
            with self.subTest(point=point):
                runtime = MemoryRuntime()
                runtime.fail_at = point
                result = self.run_driver(runtime, "recover")
                self.assertEqual(result["status"], "held")
                self.assertEqual(runtime.writes, [])
                self.assertEqual(runtime.mutations, [])

    def test_fresh_final_failure_cannot_claim_confirmed(self):
        runtime = MemoryRuntime()
        runtime.fail_at = "proof-final"
        result = self.run_driver(runtime, "recover")
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["recovery_confirmed"])
        self.assertEqual(runtime.persisted["phase"], "after:start:frontend")
        self.assertIsNone(runtime.persisted["completion_sha256"])

    def test_all_successes_keep_original_held_and_prohibited_effects_false(self):
        runtime = MemoryRuntime()
        result = self.run_driver(runtime, "recover")
        self.assertFalse(result["original_stage_confirmed"])
        self.assertEqual(result["safety"], guest.SAFETY)
        self.assertTrue(all(value is False for value in result["safety"].values()))
        self.assertEqual(result["original_stage_intent_sha256"], guest.STAGE_SHA)
        self.assertEqual(result["original_install_intent_sha256"], guest.INSTALL_SHA)
        self.assertEqual(result["guard_sha256"], guest.NEW_GUARD_SHA)
        self.assertLessEqual(len(guest.canonical(result)) + 1, guest.MAX_RECEIPT)

    def test_receipt_identity_and_exact_shape(self):
        runtime = MemoryRuntime()
        value = self.run_driver(runtime, "preflight")
        expected = {"schema", "mode", "recovery_command_id", "release_id", "original_command_id",
                    "request_sha256", "authorization_sha256", "original_guest_manifest_sha256",
                    "original_stage_intent_sha256", "original_install_intent_sha256", "status",
                    "phase", "ready", "recovery_confirmed", "original_stage_confirmed",
                    "guard_sha256", "recovery_intent_sha256", "detail", "safety"}
        self.assertEqual(set(value), expected)
        self.assertEqual(value["request_sha256"], guest.digest(request()))
        self.assertEqual(value["authorization_sha256"], request()["authorization_sha256"])

    def test_effect_order_and_exclusive_lock_are_enforced_by_real_effect(self):
        runtime = MemoryRuntime()
        with self.assertRaises(guest.CheckFailure):
            runtime.open_intent()
        with runtime.lock():
            runtime.open_intent()
            with self.assertRaises(guest.CheckFailure):
                runtime.effect("start:frontend", lambda: self.fail("must not execute"))

    def test_receipt_over_transport_limit_is_not_returned(self):
        with self.assertRaises(guest.CheckFailure):
            guest.make_receipt(request(), "preflight", MemoryRuntime(), status="ready",
                               detail={"too_large": "x" * guest.MAX_RECEIPT})


def container_fixture():
    runtime = object.__new__(guest.Runtime)
    runtime.request = request()
    runtime.plan = {"metadata_preservation": {"bytecode_environment": {"PYTHONDONTWRITEBYTECODE": "1"}}}
    images = {r: {"tag": "fixture-" + r, "guest_image_id": "sha256:" + hashlib.sha256(r.encode()).hexdigest(),
                  "config_sha256": "1" * 64, "rootfs_sha256": "2" * 64}
              for r in ("backend_worker", "frontend", "scheduler")}
    mtls = [("/fixture/cert", "/run/secrets/cert"), ("/fixture/key", "/run/secrets/key"),
            ("/fixture/ca", "/run/secrets/ca")]
    items = {}
    pins = {}
    for role, name in original.NAMES.items():
        old_id = hashlib.sha256(("old-" + role).encode()).hexdigest()
        old = {
            "Id": old_id, "Name": "/" + name, "Image": "sha256:" + "9" * 64,
            "State": {"Running": True},
            "Config": {"Image": "old-image", "Env": ["KEEP=1"], "Labels": {"com.docker.compose.image": "old-image"}},
            "HostConfig": {"Binds": [], "Mounts": [{"Type": "volume", "Source": "sites", "Target": "/sites"}],
                           "OomKillDisable": None, "Privileged": False},
            "Mounts": [{"Type": "volume", "Name": "sites", "Source": "/fixture/sites", "Destination": "/sites", "RW": True}],
            "NetworkSettings": {"Networks": {original.NETWORK: {"Aliases": [name]}}},
        }
        pins[role] = original.container_identity(old)
        if role in original.APP_ROLES:
            old["Name"] += ".orch21-hold-" + guest.RELEASE
            old["State"]["Running"] = False
            current = copy.deepcopy(old)
            current["Id"] = guest.NEW_IDS[role]
            current["Name"] = "/" + name
            current["Image"] = images[original.IMAGE_ROLE[role]]["guest_image_id"]
            current["State"]["Running"] = role in ("backend", "agentic_governance_worker")
            current["Config"]["Image"] = current["Image"]
            current["Config"]["Env"].append("PYTHONDONTWRITEBYTECODE=1")
            current["Config"]["Labels"] = {"com.docker.compose.image": current["Image"],
                "org.abit.orch21.erp.source_commit": "fixture-erp",
                "org.abit.orch21.erp.release_id": guest.RELEASE}
            current["HostConfig"]["OomKillDisable"] = False
            if role in ("backend", "agentic_governance_worker"):
                current["HostConfig"]["Binds"] = [s + ":" + d + ":ro" for s, d in mtls]
                current["Mounts"] += [{"Type": "bind", "Source": s, "Destination": d, "RW": False}
                                      for s, d in mtls]
            items[name] = current
        else:
            items[name] = old
        items[old_id] = old
    class API:
        def inspect_container(self, identity):
            return copy.deepcopy(items[identity])
        def inspect_image(self, identity):
            return {"Config": {"Labels": {"org.abit.orch21.erp.source_commit": "fixture-erp"}}}
    runtime.api = API()
    runtime.manifest = {"containers": pins}
    runtime.op = types.SimpleNamespace(
        NAMES=original.NAMES, APP_ROLES=original.APP_ROLES, IMAGE_ROLE=original.IMAGE_ROLE,
        NETWORK=original.NETWORK, container_identity=original.container_identity,
        mount_identity=original.mount_identity, _stage_expected_config=original._stage_expected_config,
        check_images=lambda api, manifest: images,
        check_mtls_files=lambda manifest: mtls)
    return runtime, items


class ReadbackBoundaryTests(unittest.TestCase):
    def test_actual_container_validator_accepts_exact_held_state(self):
        runtime, items = container_fixture()
        roles, retained = runtime.containers(final=False)
        self.assertEqual(set(roles), set(original.NAMES))
        self.assertEqual(set(retained), set(original.APP_ROLES))
        self.assertTrue(all(value["running"] is False for value in retained.values()))
        self.assertFalse(roles["frontend"]["running"])
        self.assertEqual(len(runtime.images), 3)

    def test_final_validator_requires_all_four_candidates_running(self):
        runtime, items = container_fixture()
        with self.assertRaises(guest.CheckFailure):
            runtime.containers(final=True)
        for role in original.APP_ROLES:
            items[original.NAMES[role]]["State"]["Running"] = True
        roles, _ = runtime.containers(final=True)
        self.assertTrue(all(value["running"] for value in roles.values()))

    def test_infrastructure_and_retained_original_cannot_change(self):
        for case in ("infra-id", "old-running", "old-name"):
            runtime, items = container_fixture()
            if case == "infra-id":
                items[original.NAMES["db"]]["Id"] = "f" * 64
            else:
                old = items[runtime.manifest["containers"]["backend"]["id"]]
                old["State"]["Running"] = True if case == "old-running" else old["State"]["Running"]
                if case == "old-name":
                    old["Name"] += "-unexpected"
            with self.subTest(case=case), self.assertRaises(guest.CheckFailure):
                runtime.containers(final=False)

    def test_candidate_id_environment_labels_privilege_and_mount_drift_fail_closed(self):
        for case in ("id", "env", "label", "privilege", "mount"):
            runtime, items = container_fixture()
            current = items[original.NAMES["backend"]]
            if case == "id": current["Id"] = "f" * 64
            if case == "env": current["Config"]["Env"][0] = "KEEP=changed"
            if case == "label": current["Config"]["Labels"]["unreviewed"] = "value"
            if case == "privilege": current["HostConfig"]["Privileged"] = True
            if case == "mount": current["Mounts"][-1]["RW"] = True
            with self.subTest(case=case), self.assertRaises(guest.CheckFailure):
                runtime.containers(final=False)

    def test_extra_network_lost_alias_and_early_frontend_fail_closed(self):
        for case in ("network", "alias", "frontend"):
            runtime, items = container_fixture()
            current = items[original.NAMES["backend"]]
            if case == "network": current["NetworkSettings"]["Networks"]["unreviewed"] = {"Aliases": []}
            if case == "alias": current["NetworkSettings"]["Networks"][original.NETWORK]["Aliases"] = []
            if case == "frontend": items[original.NAMES["frontend"]]["State"]["Running"] = True
            with self.subTest(case=case), self.assertRaises(guest.CheckFailure):
                runtime.containers(final=False)

    def test_guard_proof_calls_all_three_functions_and_never_guard_main(self):
        runtime = object.__new__(guest.Runtime)
        runtime.guard = (
            "calls=[]\n"
            "def read_backend():\n calls.append('backend');return {'id':" + repr(guest.NEW_IDS["backend"]) + ",'image':'sha256:fixture'}\n"
            "def verify_unit(identity):\n assert calls==['backend'];calls.append('unit')\n"
            "def verify_native_runtime(identity):\n assert calls==['backend','unit'];return {'native_runtime_verified':True,'private_files_verified':206}\n"
            "if __name__=='__main__':raise RuntimeError('main must never execute')\n").encode()
        proof = runtime.guard_proof()
        self.assertTrue(proof["native_runtime_verified"])
        self.assertEqual(proof["private_files_verified"], 206)

    def test_guard_failure_retains_a_specific_safe_check_code(self):
        runtime = object.__new__(guest.Runtime)
        runtime.guard = b"def read_backend():\n raise RuntimeError('sensitive details')\n"
        with self.assertRaisesRegex(guest.CheckFailure, "^GUARD_BACKEND$"):
            runtime.guard_proof()

    def test_unit_observer_rejects_pending_job_dropin_or_control_process(self):
        base = {"Id": guest.V1, "ActiveState": "failed", "SubState": "failed", "Result": "exit-code",
                "MainPID": "0", "ControlPID": "0", "Job": "", "NeedDaemonReload": "no",
                "FragmentPath": "/etc/systemd/system/" + guest.V1, "DropInPaths": ""}
        for field, value in (("Job", "123"), ("ControlPID", "42"), ("DropInPaths", "/tmp/extra.conf"),
                             ("NeedDaemonReload", "yes"), ("FragmentPath", "/tmp/evil.service")):
            runtime = object.__new__(guest.Runtime)
            fields = {**base, field: value}
            runtime.op = types.SimpleNamespace(_stage_run=lambda *a, **k: {
                "stdout": ("\n".join(k + "=" + v for k, v in fields.items()) + "\n").encode(),
                "stderr": b"", "returncode": 0})
            with self.subTest(field=field), self.assertRaises(guest.CheckFailure):
                runtime.unit_state(guest.V1)

    def test_start_methods_cannot_expand_to_v2_or_replace_backend(self):
        runtime = object.__new__(guest.Runtime)
        runtime.locked = True
        with self.assertRaises(guest.CheckFailure):
            runtime.start_unit(guest.V2)
        for role in ("backend", "agentic_governance_worker", "db", "arbitrary"):
            with self.subTest(role=role), self.assertRaises(guest.CheckFailure):
                runtime.start_container(role)

    def test_private_regular_reader_rejects_links_and_wrong_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence.json"
            path.write_bytes(b"{}")
            path.chmod(0o600)
            self.assertEqual(guest.regular(path, uid=os.getuid())[0], b"{}")
            alias = Path(folder) / "alias.json"
            alias.symlink_to(path)
            with self.assertRaises(guest.CheckFailure):
                guest.regular(alias, uid=os.getuid())
            alias.unlink()
            os.link(path, alias)
            with self.assertRaises(guest.CheckFailure):
                guest.regular(path, uid=os.getuid())
            alias.unlink()
            path.chmod(0o660)
            with self.assertRaises(guest.CheckFailure):
                guest.regular(path, uid=os.getuid())

    def test_own_journal_compare_and_swap_blocks_changed_preimage(self):
        runtime = object.__new__(guest.Runtime)
        runtime.locked = True
        runtime.intent = {"phase": "before:replace-guard"}
        runtime.intent_sha = "0" * 64
        runtime.original_bindings = lambda: None
        writes = []
        runtime.op = types.SimpleNamespace(atomic_intent=lambda *a, **k: writes.append((a, k)))
        with patch.object(guest, "regular", return_value=(b'{"changed":true}', None)):
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_INTENT_CHANGED"):
                runtime.write_intent()
        self.assertEqual(writes, [])

    def test_original_evidence_change_blocks_every_own_journal_write(self):
        runtime = object.__new__(guest.Runtime)
        runtime.locked = True
        runtime.original_bindings = lambda: (_ for _ in ()).throw(guest.CheckFailure("ORIGINAL_EVIDENCE_CHANGED"))
        runtime.op = types.SimpleNamespace(atomic_intent=lambda *a, **k: self.fail("must not write"))
        with self.assertRaisesRegex(guest.CheckFailure, "ORIGINAL_EVIDENCE_CHANGED"):
            runtime.write_intent(first=True)

    def test_native_identity_probe_is_get_only_and_does_not_disclose_credentials(self):
        self.assertIn('method="GET"', guest.IDENTITY_PROBE)
        self.assertIn("/api/method/frappe.auth.get_logged_user", guest.IDENTITY_PROBE)
        self.assertNotIn('method="POST"', guest.IDENTITY_PROBE)
        self.assertNotIn("traceback", guest.IDENTITY_PROBE)
        self.assertNotIn("print(v", guest.IDENTITY_PROBE)
        self.assertNotIn("print(raw", guest.IDENTITY_PROBE)



def archive_fixture(change=None):
    inventory = {"commit": "c" * 40, "tree": "d" * 40, "package_tree": "e" * 40,
                 "count": 269, "files": []}
    members = []
    for name in ("abit_ai_assistant", "abit_ai_assistant/fixture"):
        member = tarfile.TarInfo(name)
        member.type, member.uid, member.gid, member.mode = tarfile.DIRTYPE, 1000, 1000, 0o755
        members.append((member, b""))
    for index in range(269):
        name = "abit_ai_assistant/fixture/file_%03d.py" % index
        data = ("fixture-%03d\n" % index).encode()
        member = tarfile.TarInfo(name)
        member.uid, member.gid, member.mode, member.size = 1000, 1000, 0o644, len(data)
        members.append((member, data))
        inventory["files"].append({"path": name, "mode": "100644", "bytes": len(data),
                                   "sha256": guest.sha(data)})
    if change:
        change(members)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for member, data in members:
            archive.addfile(member, io.BytesIO(data) if member.isfile() else None)
    return stream.getvalue(), inventory


class ArchiveInventoryTests(unittest.TestCase):
    def test_exact_archive_preserves_full_file_and_directory_contract(self):
        raw, inventory = archive_fixture()
        value = guest.verify_source_archive(raw, inventory)
        self.assertEqual(set(value), {"source_inventory_sha256", "source_file_count",
            "observed_file_count", "temporary_export_count", "compiled_cache_count",
            "cache_policy", "method", "archive_sha256", "archive_bytes",
            "directory_count", "directory_inventory_sha256"})
        self.assertEqual(value["source_file_count"], 269)
        self.assertEqual(value["observed_file_count"], 269)
        self.assertEqual(value["directory_count"], 2)
        self.assertEqual(value["directory_inventory_sha256"], guest.digest([
            {"path": name, "uid": 1000, "gid": 1000, "mode": 0o755}
            for name in ("abit_ai_assistant", "abit_ai_assistant/fixture")]))
        self.assertEqual(value["archive_sha256"], guest.sha(raw))
        self.assertEqual(value["archive_bytes"], len(raw))
        self.assertEqual(value["method"], "docker-get-archive")
        self.assertEqual(value["temporary_export_count"], 0)
        self.assertEqual(value["compiled_cache_count"], 0)

    def test_missing_file_or_directory_is_rejected(self):
        for index in (0, 1, 2):
            raw, inventory = archive_fixture(lambda members: members.pop(index))
            with self.subTest(index=index), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_duplicate_file_or_directory_is_rejected(self):
        for index in (0, 2):
            raw, inventory = archive_fixture(lambda members: members.append(copy.deepcopy(members[index])))
            with self.subTest(index=index), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_absolute_parent_and_noncanonical_paths_are_rejected(self):
        for name in ("/etc/passwd", "abit_ai_assistant/../escape.py",
                     "abit_ai_assistant/./fixture/file_000.py",
                     "abit_ai_assistant//fixture/file_000.py", "abit_ai_assistant\\escape.py"):
            def change(members):
                members[2][0].name = name
            raw, inventory = archive_fixture(change)
            with self.subTest(name=name), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_extra_file_or_empty_directory_is_rejected(self):
        for is_dir in (False, True):
            def change(members):
                member = tarfile.TarInfo("abit_ai_assistant/unreviewed")
                member.uid = member.gid = 1000
                member.mode = 0o755 if is_dir else 0o644
                member.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
                member.size = 0 if is_dir else 1
                members.append((member, b"" if is_dir else b"x"))
            raw, inventory = archive_fixture(change)
            with self.subTest(is_dir=is_dir), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_compiled_file_or_cache_directory_is_rejected(self):
        for name, is_dir in (("abit_ai_assistant/__pycache__", True),
                             ("abit_ai_assistant/fixture/cache.pyc", False)):
            def change(members):
                member = tarfile.TarInfo(name)
                member.uid = member.gid = 1000
                member.mode = 0o755 if is_dir else 0o644
                member.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
                member.size = 0
                members.append((member, b""))
            raw, inventory = archive_fixture(change)
            with self.subTest(name=name), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_symlink_and_hardlink_are_rejected(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            def change(members):
                member = members[2][0]
                member.type, member.size, member.linkname = kind, 0, "/etc/passwd"
            raw, inventory = archive_fixture(change)
            with self.subTest(kind=kind), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_devices_and_fifo_are_rejected(self):
        for kind in (tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE):
            def change(members):
                members[2][0].type, members[2][0].size = kind, 0
            raw, inventory = archive_fixture(change)
            with self.subTest(kind=kind), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_wrong_file_or_directory_owner_group_or_mode_is_rejected(self):
        for index in (0, 1, 2):
            for field, value in (("uid", 0), ("gid", 0), ("mode", 0o777)):
                def change(members):
                    setattr(members[index][0], field, value)
                raw, inventory = archive_fixture(change)
                with self.subTest(index=index, field=field), self.assertRaises(guest.CheckFailure):
                    guest.verify_source_archive(raw, inventory)

    def test_wrong_file_hash_or_declared_size_is_rejected(self):
        for kind in ("hash", "size"):
            def change(members):
                member, data = members[2]
                if kind == "hash":
                    members[2] = (member, b"X" + data[1:])
                else:
                    member.size += 1
                    members[2] = (member, data + b"x")
            raw, inventory = archive_fixture(change)
            with self.subTest(kind=kind), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, inventory)

    def test_truncated_or_unsealed_or_trailing_content_is_rejected(self):
        raw, inventory = archive_fixture()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            list(archive)
            end = archive.offset
        for invalid in (raw[:-1], raw[:end], raw + b"x" * 512):
            with self.subTest(size=len(invalid)), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(invalid, inventory)

    def test_size_count_and_duplicate_expected_source_bounds(self):
        raw, inventory = archive_fixture()
        for invalid in (b"", b"\0" * (guest.MAX_SOURCE_ARCHIVE + 512)):
            with self.subTest(size=len(invalid)), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(invalid, inventory)
        for value in ({**inventory, "count": True},
                      {**inventory, "files": inventory["files"][:-1]},
                      {**inventory, "files": [inventory["files"][0]] * 269}):
            with self.subTest(expected_shape=True), self.assertRaises(guest.CheckFailure):
                guest.verify_source_archive(raw, value)

    def test_all_four_stopped_or_running_roles_use_archive_without_python(self):
        raw, inventory = archive_fixture()
        called = []
        class API:
            def get_archive(self, identity, path, chunk_size):
                called.append((identity, path, chunk_size))
                return iter((raw[:65536], raw[65536:])), {"name": "abit_ai_assistant", "linkTarget": ""}
        runtime = object.__new__(guest.Runtime)
        runtime.api = API()
        runtime.stage_intent = {}
        runtime.manifest = {}
        runtime.plan = {"metadata_preservation": {"source_inventory": inventory}}
        metadata = {"protected_row_count": 79, "plan_sha256": guest.METADATA_SHA,
                    "source_inventory_sha256": guest.digest(inventory)}
        runtime.op = types.SimpleNamespace(
            APP_ROLES=original.APP_ROLES,
            _stage_metadata_completed=lambda *args: metadata,
            _stage_metadata_inventory=original._stage_metadata_inventory)
        with patch.object(guest, "SOURCE_INVENTORY_SHA", guest.digest(inventory)):
            for final in (False, True):
                called.clear()
                _, value = runtime.metadata_and_source(final=final)
                self.assertEqual(set(value["role_readbacks"]), set(original.APP_ROLES))
                self.assertEqual({row[0] for row in called}, set(guest.NEW_IDS.values()))
                self.assertTrue(all(row[1:] == (guest.PACKAGE_ROOT, 65536) for row in called))
                self.assertTrue(all(row["method"] == "docker-get-archive"
                                    for row in value["role_readbacks"].values()))

    def test_backup_reference_is_exact_retained_private_candidate(self):
        value = guest.GUARD_BACKUP
        self.assertEqual(value, {"path": guest.PREFIX + "host_guard.candidate",
            "sha256": guest.OLD_GUARD_SHA, "uid": 0, "gid": 0, "mode": 0o600, "verified": True})
        runtime = MemoryRuntime()
        self.assertEqual(runtime.intent_identity()["guard_backup"], value)



class Clock:
    def __init__(self):
        self.wall = 1700000000.0
        self.mono = 100.0
        self.sleeps = []

    def advance(self, seconds):
        self.wall += seconds
        self.mono += seconds

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.advance(seconds)

    @contextmanager
    def installed(self):
        with patch.object(guest.time, "time", side_effect=lambda: self.wall), \
             patch.object(guest.time, "monotonic", side_effect=lambda: self.mono), \
             patch.object(guest.time, "sleep", side_effect=self.sleep):
            yield self


def timed_runtime(clock, probe, *, expires_in=3600):
    runtime = object.__new__(guest.Runtime)
    runtime.request = {**request(), "authorization_expires_at_unix": int(clock.wall + expires_in)}
    runtime.capture_authorization()
    runtime.manifest = {}
    runtime.op = types.SimpleNamespace(
        _StageWorkerPending=original._StageWorkerPending,
        _stage_native_readback=probe)
    return runtime


class HeartbeatLeaseTests(unittest.TestCase):
    def test_delivered_expiry_is_a_strict_bounded_integer(self):
        for value in (True, False, None, 0, -1, 1.5, "2000000000", 2 ** 63):
            with self.subTest(value=value), self.assertRaisesRegex(
                    guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRY"):
                guest.validate_request({**request(), "authorization_expires_at_unix": value})

    def test_fresh_first_observation_never_sleeps_or_mutates(self):
        clock, calls = Clock(), []
        with clock.installed():
            def probe(*args, **kwargs):
                calls.append((args, kwargs))
                return {"worker_count": 1, "heartbeat": int(clock.wall)}
            runtime = timed_runtime(clock, probe)
            value = runtime.wait_native_worker()
        self.assertEqual(value["worker_count"], 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0][0], guest.NEW_IDS["backend"])
        self.assertEqual(calls[0][1], {"require_worker": True})
        self.assertEqual(clock.sleeps, [])

    def test_only_original_pending_is_retried_until_natural_freshness(self):
        clock, calls = Clock(), []
        with clock.installed():
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                if len(calls) < 3:
                    raise original._StageWorkerPending("stale")
                return {"worker_count": 1}
            runtime = timed_runtime(clock, probe)
            self.assertEqual(runtime.wait_native_worker(), {"worker_count": 1})
        self.assertEqual(calls, [100.0, 105.0, 110.0])
        self.assertEqual(clock.sleeps, [5, 5])

    def test_generic_native_validation_error_is_immediate_and_not_retried(self):
        clock, calls = Clock(), []
        with clock.installed():
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                raise RuntimeError("dependency mismatch")
            runtime = timed_runtime(clock, probe)
            with self.assertRaisesRegex(RuntimeError, "dependency mismatch"):
                runtime.wait_native_worker()
        self.assertEqual(len(calls), 1)
        self.assertEqual(clock.sleeps, [])

    def test_permanent_pending_stops_at_450_monotonic_seconds(self):
        clock, calls = Clock(), []
        with clock.installed():
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                raise original._StageWorkerPending("stale")
            runtime = timed_runtime(clock, probe)
            with self.assertRaisesRegex(guest.CheckFailure, "NATIVE_WORKER_HEARTBEAT_TIMEOUT"):
                runtime.wait_native_worker()
        self.assertEqual(clock.mono, 550.0)
        self.assertEqual(len(calls), 90)
        self.assertTrue(all(0 < value <= 5 for value in clock.sleeps))
        self.assertEqual(guest.NATIVE_WORKER_POLL_SECONDS, 450)

    def test_90_second_probe_overrun_cannot_admit_a_late_fresh_reply(self):
        clock, calls = Clock(), []
        with clock.installed():
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                clock.advance(90)
                if len(calls) < 5:
                    raise original._StageWorkerPending("stale")
                return {"worker_count": 1}
            runtime = timed_runtime(clock, probe)
            with self.assertRaisesRegex(guest.CheckFailure, "NATIVE_WORKER_HEARTBEAT_TIMEOUT"):
                runtime.wait_native_worker()
        self.assertEqual(len(calls), 5)
        self.assertEqual(clock.mono, 570.0)
        self.assertEqual(clock.sleeps, [5, 5, 5, 5])

    def test_expiry_during_wait_stops_before_another_probe(self):
        clock, calls = Clock(), []
        with clock.installed():
            def probe(*args, **kwargs):
                calls.append(clock.mono)
                raise original._StageWorkerPending("stale")
            runtime = timed_runtime(clock, probe, expires_in=6)
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.wait_native_worker()
        self.assertEqual(len(calls), 2)
        self.assertEqual(clock.sleeps, [5, 1])

    def test_expiry_during_probe_rejects_even_a_fresh_reply(self):
        clock = Clock()
        with clock.installed():
            def probe(*args, **kwargs):
                clock.advance(7)
                return {"worker_count": 1}
            runtime = timed_runtime(clock, probe, expires_in=6)
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.wait_native_worker()

    def test_monotonic_capture_prevents_wall_clock_rollback_extension(self):
        clock = Clock()
        with clock.installed():
            runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
            clock.advance(11)
            clock.wall -= 1000
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.authorization_fresh()

    def test_absolute_clock_expiry_blocks_even_before_monotonic_budget(self):
        clock = Clock()
        with clock.installed():
            runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
            clock.wall += 11
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.authorization_fresh()

    def test_expired_entry_returns_held_before_runtime_construction(self):
        clock = Clock()
        with clock.installed(), patch.object(guest, "Runtime") as runtime:
            value = {**request(), "authorization_expires_at_unix": int(clock.wall)}
            for mode in ("preflight", "recover"):
                result = guest.recovery(value, mode)
                self.assertEqual(result["status"], "held")
                self.assertEqual(result["detail"]["check_code"], "RECOVERY_AUTHORIZATION_EXPIRED")
            runtime.assert_not_called()

    def test_wait_timeout_in_real_driver_opens_no_intent_or_effect(self):
        clock = Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 3600)})
            runtime.manifest = {}
            def pending(*args, **kwargs):
                raise original._StageWorkerPending("stale")
            runtime.op = types.SimpleNamespace(_StageWorkerPending=original._StageWorkerPending,
                                              _stage_native_readback=pending)
            runtime.proof = lambda **kwargs: runtime.wait_native_worker()
            with patch.object(guest, "Runtime", return_value=runtime):
                result = guest.recovery(runtime.request, "recover")
        self.assertEqual(result["detail"]["check_code"], "NATIVE_WORKER_HEARTBEAT_TIMEOUT")
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.mutations, [])
        self.assertIsNone(runtime.persisted)

    def test_expiry_after_slow_preconditions_opens_no_intent(self):
        clock = Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 10)})
            def proof(**kwargs):
                clock.advance(11)
                return {}
            runtime.proof = proof
            with patch.object(guest, "Runtime", return_value=runtime):
                result = guest.recovery(runtime.request, "recover")
        self.assertEqual(result["detail"]["check_code"], "RECOVERY_AUTHORIZATION_EXPIRED")
        self.assertEqual(runtime.writes, [])
        self.assertEqual(runtime.mutations, [])

    def test_expiry_during_original_bindings_prevents_first_intent_write(self):
        clock, writes = Clock(), []
        with clock.installed():
            runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
            runtime.locked = True
            runtime.intent = {"phase": "prepared"}
            runtime.original_bindings = lambda: clock.advance(11)
            runtime.op.atomic_intent = lambda *a, **k: writes.append((a, k))
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.write_intent(first=True)
        self.assertEqual(writes, [])

    def test_expired_authority_does_not_suppress_completed_effect_audit_write(self):
        clock, writes = Clock(), []
        with clock.installed():
            runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
            runtime.locked = True
            before = b'{"phase":"before:replace-guard"}'
            runtime.intent = {"phase": "after:replace-guard"}
            after = guest.canonical(runtime.intent)
            runtime.intent_sha = guest.sha(before)
            runtime.original_bindings = lambda: None
            runtime.op.atomic_intent = lambda *a, **k: writes.append((a, k))
            clock.advance(11)
            with patch.object(guest, "regular", side_effect=[(before, None), (after, None)]):
                runtime.write_intent()
        self.assertEqual(len(writes), 1)
        self.assertEqual(runtime.phase, "after:replace-guard")
        self.assertEqual(runtime.intent_sha, guest.sha(after))

    def test_expiry_after_before_effect_marker_blocks_first_effect(self):
        clock = Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 10)})
            persist = runtime.write_intent
            def write_intent(**kwargs):
                persist(**kwargs)
                if runtime.phase == "before:replace-guard":
                    clock.advance(11)
            runtime.write_intent = write_intent
            with patch.object(guest, "Runtime", return_value=runtime):
                result = guest.recovery(runtime.request, "recover")
        self.assertEqual(result["detail"]["check_code"], "RECOVERY_AUTHORIZATION_EXPIRED")
        self.assertEqual(runtime.phase, "before:replace-guard")
        self.assertEqual(runtime.mutations, [])

    def test_completed_effect_evidence_survives_expiry_but_next_effect_is_blocked(self):
        clock = Clock()
        with clock.installed():
            runtime = MemoryRuntime({**request(), "authorization_expires_at_unix": int(clock.wall + 10)})
            with runtime.lock():
                runtime.open_intent()
                def effect():
                    runtime.mutations.append("replace-guard")
                    clock.advance(11)
                runtime.effect("replace-guard", effect)
                self.assertEqual(runtime.persisted["phase"], "after:replace-guard")
                self.assertEqual(runtime.persisted["effects"], ["replace-guard"])
                with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                    runtime.effect("start-unit:" + guest.V1, lambda: self.fail("expired effect"))
        self.assertEqual(runtime.mutations, ["replace-guard"])

    def test_expiry_after_unit_preimage_read_blocks_systemctl_start(self):
        clock, starts = Clock(), []
        with clock.installed():
            runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
            runtime.locked = True
            runtime.op._stage_run = lambda *a, **k: starts.append((a, k))
            def state(unit):
                clock.advance(11)
                return {"ActiveState": "failed", "MainPID": "0"}
            runtime.unit_state = state
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.start_unit(guest.V1)
        self.assertEqual(starts, [])

    def test_expiry_after_container_preimage_read_blocks_docker_start(self):
        clock, starts = Clock(), []
        with clock.installed():
            runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
            runtime.locked = True
            runtime.op.NAMES, runtime.op.IMAGE_ROLE = original.NAMES, original.IMAGE_ROLE
            runtime.images = {"frontend": {"guest_image_id": "sha256:" + "f" * 64}}
            def inspect(identity):
                clock.advance(11)
                return {"Id": identity, "Name": "/" + original.NAMES["frontend"],
                        "State": {"Running": False}, "Image": "sha256:" + "f" * 64}
            runtime.api = types.SimpleNamespace(inspect_container=inspect, start=starts.append)
            with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                runtime.start_container("frontend")
        self.assertEqual(starts, [])

    def test_historical_verify_after_expiry_is_read_only_and_still_proves_fresh_state(self):
        clock = Clock()
        with clock.installed():
            value = {**request(), "authorization_expires_at_unix": int(clock.wall - 1)}
            runtime = MemoryRuntime(value)
            runtime.running.add("frontend")
            runtime.persisted = {**runtime.intent_identity(), "phase": "confirmed",
                                 "effects": list(guest.EFFECTS), "completion_sha256": "d" * 64}
            with patch.object(guest, "Runtime", return_value=runtime):
                result = guest.recovery(value, "verify")
            self.assertEqual(result["status"], "confirmed")
            self.assertIn("proof-final", runtime.calls)
            self.assertEqual(runtime.writes, [])
            self.assertEqual(runtime.mutations, [])
            runtime.op = types.SimpleNamespace(
                _StageWorkerPending=original._StageWorkerPending,
                _stage_native_readback=lambda *a, **k: {"worker_count": 1})
            runtime.manifest = {}
            self.assertEqual(runtime.wait_native_worker(), {"worker_count": 1})
            with self.assertRaisesRegex(guest.CheckFailure, "HISTORICAL_VERIFY_READ_ONLY"):
                runtime.authorize_effect()

    def test_original_probe_keeps_exact_120_second_age_and_30_second_future_boundaries(self):
        clock = Clock()
        with tempfile.TemporaryDirectory() as directory, clock.installed():
            package = Path(directory)
            hashes = {}
            for name in ("agentic_control.py", "agentic_assignment_trigger.py", "hooks.py"):
                raw = ("fixture:" + name).encode()
                (package / name).write_bytes(raw)
                hashes[name] = guest.sha(raw)
            for age, accepted in ((120, True), (121, False), (-30, True), (-31, False)):
                heartbeat = datetime.fromtimestamp(clock.wall - age, timezone.utc)
                raw = {b"queues": b"fixture:agentic-governance",
                       b"last_heartbeat": heartbeat.isoformat().encode()}
                redis = types.SimpleNamespace(smembers=lambda _: {b"rq:worker:fixture"},
                    hgetall=lambda _: raw)
                frappe = types.ModuleType("frappe")
                frappe.init = lambda **kwargs: None
                frappe.connect = lambda: None
                frappe.destroy = lambda: None
                frappe.conf = {"workers": {"agentic-governance": {"timeout": 600}}}
                frappe.local = types.SimpleNamespace(site="erp.abit.ai")
                frappe.db = types.SimpleNamespace(exists=lambda *a: True, rollback=lambda: None)
                frappe.get_installed_apps = lambda: ["abit_ai_assistant"]
                app = types.ModuleType("abit_ai_assistant")
                app.__file__ = str(package / "__init__.py")
                bg = types.ModuleType("frappe.utils.background_jobs")
                bg.get_queue = lambda _: types.SimpleNamespace(
                    name="fixture:agentic-governance", connection=redis)
                bg.get_queues_timeout = lambda: {"agentic-governance": 600}
                bg.generate_qname = lambda _: "fixture:agentic-governance"
                rq_utils = types.ModuleType("rq.utils")
                rq_utils.utcparse = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
                modules = {"frappe": frappe, "abit_ai_assistant": app,
                           "frappe.utils": types.ModuleType("frappe.utils"),
                           "frappe.utils.background_jobs": bg,
                           "rq": types.ModuleType("rq"), "rq.utils": rq_utils}
                def run(*args, **kwargs):
                    output = io.StringIO()
                    with patch.dict(sys.modules, modules), redirect_stdout(output):
                        exec(compile(original._STAGE_NATIVE_PROBE, "<original-native-probe>", "exec"), {})
                    return {"returncode": 0, "stdout": output.getvalue().encode(), "stderr": b""}
                with self.subTest(age=age), patch.object(original, "_stage_run", side_effect=run), \
                     patch.object(original, "validate_erp_stage_plan", return_value={"native_source_sha256": hashes}):
                    if accepted:
                        self.assertEqual(original._stage_native_readback("fixture", {}, require_worker=True)["worker_count"], 1)
                    else:
                        with self.assertRaises(original._StageWorkerPending):
                            original._stage_native_readback("fixture", {}, require_worker=True)
        self.assertEqual(guest.sha((ROOT / "erp_eight_service_operator.py").read_bytes()), guest.OPERATOR_SHA)


class ExpiringTargetWriteTests(unittest.TestCase):
    def fixture(self, clock, folder):
        runtime = timed_runtime(clock, lambda *a, **k: {}, expires_in=10)
        runtime.locked = True
        runtime.op.STAGE_SITES = Path(folder) / "sites"
        runtime.op._stage_open_parent = original._stage_open_parent
        path = Path(folder) / "guard.py"
        path.write_bytes(b"retained-preimage\n")
        path.chmod(0o644)
        return runtime, path

    def test_scoped_atomic_replacement_preserves_original_cas_and_custody(self):
        clock = Clock()
        with tempfile.TemporaryDirectory() as folder, clock.installed():
            runtime, path = self.fixture(clock, folder)
            with patch.object(guest, "GUARD_PATH", path):
                runtime.target_write(path, b"approved-candidate\n", uid=os.getuid(), gid=os.getgid(),
                                     mode=0o644, expected_sha=guest.sha(b"retained-preimage\n"))
            self.assertEqual(path.read_bytes(), b"approved-candidate\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_expiry_after_either_internal_preimage_read_preserves_original_and_removes_only_own_temp(self):
        for expire_after_read in (1, 2):
            clock = Clock()
            with self.subTest(expire_after_read=expire_after_read), \
                 tempfile.TemporaryDirectory() as folder, clock.installed():
                runtime, path = self.fixture(clock, folder)
                before = path.stat()
                real_read = os.read
                completed_reads = []
                def read(fd, count):
                    raw = real_read(fd, count)
                    if raw == b"":
                        completed_reads.append(fd)
                        if len(completed_reads) == expire_after_read:
                            clock.advance(11)
                    return raw
                with patch.object(guest, "GUARD_PATH", path), \
                     patch.object(guest.os, "read", side_effect=read), \
                     patch.object(guest.os, "replace") as replace:
                    with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_AUTHORIZATION_EXPIRED"):
                        runtime.target_write(path, b"approved-candidate\n", uid=os.getuid(), gid=os.getgid(),
                                             mode=0o644, expected_sha=guest.sha(b"retained-preimage\n"))
                    replace.assert_not_called()
                self.assertEqual(path.read_bytes(), b"retained-preimage\n")
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), (before.st_dev, before.st_ino))
                self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_changed_preimage_or_unscoped_target_is_never_replaced(self):
        clock = Clock()
        with tempfile.TemporaryDirectory() as folder, clock.installed():
            runtime, path = self.fixture(clock, folder)
            with patch.object(guest, "GUARD_PATH", path):
                with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_TARGET_PREIMAGE"):
                    runtime.target_write(path, b"candidate\n", uid=os.getuid(), gid=os.getgid(),
                                         mode=0o644, expected_sha="f" * 64)
                with self.assertRaisesRegex(guest.CheckFailure, "RECOVERY_TARGET_SCOPE"):
                    runtime.target_write(Path(folder) / "other", b"x", uid=os.getuid(), gid=os.getgid(),
                                         mode=0o644, expected_sha="f" * 64)
            self.assertEqual(path.read_bytes(), b"retained-preimage\n")
            self.assertEqual(list(Path(folder).iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
