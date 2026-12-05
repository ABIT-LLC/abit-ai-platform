"""Isolated frontend-completion authority, lineage and one-shot regressions.

Real Ed25519 envelopes, private temporary files and Git history exercise the
host boundary. Only fixed remote observations are simulated. No production
guest, ERP database, HTTP endpoint or Azure operation is contacted.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

completion = load_module("isolated_frontend_completion", HERE / "erp_stage_completion_controller.py")
old_fixtures = load_module("isolated_completion_prior_fixtures", HERE / "test_erp_stage_recovery_controller.py")
# Reuse the existing genuine historical fixture with the exact same imported
# dependency chain that the completion controller executes.
old_fixtures.recovery = completion.recovery
recovery = completion.recovery
release = completion.release

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def private_write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)

class CompletionFixture:
    def __init__(self, root):
        self.root = root
        self.old = old_fixtures.RecoveryFixture(root)
        f = self.old
        for name in ("repository", "source_root", "receipts_dir", "trust_dir",
                     "keys", "fingerprints", "now", "primary", "original", "guest", "guest_path"):
            setattr(self, name, getattr(f, name))
        self.release_id, self.command_id = f.release_id, f.command_id
        self.recovery_command_id = completion.PRIOR_COMMAND
        self.completion_command_id = completion.COMPLETION_COMMAND
        f.recovery_command_id = self.recovery_command_id
        f.request["recovery_command_id"] = self.recovery_command_id
        f.manifest["recovery_command_id"] = self.recovery_command_id
        f.manifest["guest_request"] = copy.deepcopy(f.request)
        f.write_manifest()
        for receipt in f.receipts.values():
            receipt.update(recovery_command_id=self.recovery_command_id,
                           manifest_sha256=f.manifest_sha,
                           guest_request_sha256=digest(canonical(f.request)))
        old_hashes = f.seal_all()
        self.prior_request = recovery._delivered_request(
            f.manifest, {"receipts": f.receipts, "envelope_sha256": old_hashes})
        self.prior_request_sha = digest(canonical(self.prior_request))
        self.prior_approval_sha = old_hashes["release_approval"]
        self.prior_commit = f.commit
        self.prior_manifest = copy.deepcopy(f.manifest)
        self.prior_manifest_path = f.manifest_path
        self.prior_manifest_sha = f.manifest_sha

        old_actions = old_fixtures.FakeRecoveryActions(f)
        before = old_actions.receipt("preflight", self.prior_request)
        self.prior_preflight = self.receipts_dir / (
            self.recovery_command_id + ".recovery-preflight.guest.json")
        private_write(self.prior_preflight, canonical(before) + b"\n")
        self.intent = {
            "schema": "abit.orch21.erp-postmigration-recovery-intent.v1",
            "release_id": self.release_id, "original_command_id": self.command_id,
            "recovery_command_id": self.recovery_command_id,
            "phase": completion.EXPECTED_PRIOR_PHASE,
            "effects": list(completion.PRIOR_EFFECTS),
            "completion_sha256": None, "request_sha256": self.prior_request_sha,
            "authorization_sha256": self.prior_approval_sha,
            "guard_candidate_sha256": recovery.GUARD_AFTER_SHA,
        }
        self.prior_intent_sha = digest(canonical(self.intent))
        held = old_actions.receipt("recover", self.prior_request)
        held.update(status="held", phase=completion.EXPECTED_PRIOR_PHASE,
                    ready=False, recovery_confirmed=False,
                    recovery_intent_sha256=self.prior_intent_sha,
                    detail={"check_code": "NATIVE_IDENTITY_READBACK"})
        self.prior_held_path = self.receipts_dir / (
            self.recovery_command_id + ".recovery-recover.guest.json")
        private_write(self.prior_held_path, canonical(held) + b"\n")
        opened_ns = (self.now + 2) * 1_000_000_000
        self.prior_rows = [
            {"phase": "opened", "manifest_sha256": f.manifest_sha, "commit": f.commit,
             "release_id": self.release_id, "at_ns": opened_ns},
            {"phase": "recovery_authorized", "recovery_command_id": self.recovery_command_id,
             "approval_sha256": self.prior_approval_sha, "request_sha256": self.prior_request_sha,
             "evidence_envelope_sha256": old_hashes,
             "original_stage_journal_sha256": digest(f.original_journal.read_bytes()),
             "original_stage_intent_sha256": f.original_stage_sha, "at_ns": opened_ns + 1},
            {"phase": "recovery_preflight_verified", "recovery_command_id": self.recovery_command_id,
             "saved_receipt_sha256": digest(self.prior_preflight.read_bytes()),
             "guest_receipt_sha256": digest(canonical(before)), "at_ns": opened_ns + 2},
            {"phase": "recovery_intent", "recovery_command_id": self.recovery_command_id,
             "at_ns": opened_ns + 3},
            {"phase": "held_for_operator_reconciliation", "reason": "ReleaseBlocked",
             "at_ns": opened_ns + 4},
        ]
        self.prior_journal_path = self.receipts_dir / (
            self.recovery_command_id + ".erp-stage-recovery.journal.jsonl")
        private_write(self.prior_journal_path,
                      b"".join(canonical(row) + b"\n" for row in self.prior_rows))
        final = old_actions.receipt("verify", self.prior_request)["detail"]
        self.final_detail = copy.deepcopy(final)
        mixed = copy.deepcopy(final["container_roles"])
        mixed["frontend"]["running"] = False
        self.frontend_id = mixed["frontend"]["id"]
        intent_path = "/root/orch21-erp-" + self.release_id + "-postmigration-recovery.intent.json"
        observed_intent = {
            "sha256": self.prior_intent_sha, "uid": 0, "gid": 0, "mode": 0o600,
            "value": copy.deepcopy(self.intent),
        }
        self.terminal_value = {
            "schema": "abit.orch21.erp-recovery-held-host-evidence.v1",
            "read_only": True, "returncode": 0, "stderr_bytes": 0,
            "source_commit": self.prior_commit, "trust_unchanged": True,
            "trust_before": {"config": self.original["ssh_config_sha256"]},
            "trust_after": {"config": self.original["ssh_config_sha256"]},
            "started_at_unix": self.now + 3,
            "guest": {
                "read_only": True, "guest_writes": False, "diagnostic_completed": True,
                "protected_state_unchanged": True, "operation_lock_exclusive": True,
                "before": {intent_path: copy.deepcopy(observed_intent)},
                "after": {intent_path: copy.deepcopy(observed_intent)},
                "process_before": {"recognized_operator_or_migration_count": 0},
                "process_after": {"recognized_operator_or_migration_count": 0},
                "identity_probe": {"returncode": 0, "stderr_bytes": 0,
                                   "value": copy.deepcopy(final["authenticated_identity"])},
                "containers": {
                    role: {"identity": copy.deepcopy(row), "restart_count": 0,
                           "state": {"Running": role != "frontend", "Restarting": False,
                                     "Paused": False, "Dead": False, "OOMKilled": False,
                                     "Status": "created" if role == "frontend" else "running"}}
                    for role, row in mixed.items()
                },
            },
        }
        self.terminal_path = self.receipts_dir / (
            "erp-stage-completion-" + self.release_id + ".terminal-evidence.json")
        private_write(self.terminal_path, canonical(self.terminal_value))
        self.prior_paths = [
            f.original_path, f.guest_path, f.original_journal, f.terminal,
            self.prior_manifest_path, self.prior_preflight, self.prior_held_path,
            self.prior_journal_path, self.terminal_path,
            *(f.receipt_path(role) for role in recovery.ROLES),
        ]
        self.prior_bytes = {path: path.read_bytes() for path in self.prior_paths}
        self.prior = {
            "source_commit": self.prior_commit,
            "host_manifest": {"path": str(self.prior_manifest_path), "sha256": self.prior_manifest_sha},
            "host_journal": {"path": str(self.prior_journal_path),
                             "sha256": digest(self.prior_journal_path.read_bytes())},
            "held_guest_receipt": {"path": str(self.prior_held_path),
                                   "sha256": digest(self.prior_held_path.read_bytes())},
            "approval_sha256": self.prior_approval_sha, "request_sha256": self.prior_request_sha,
            "guest_intent_sha256": self.prior_intent_sha,
            "recovery_operator_sha256": f.manifest["source_sha256"]["recovery_operator"],
            "terminal_evidence": {"path": str(self.terminal_path), "sha256": digest(self.terminal_path.read_bytes())},
        }
        actual_root = HERE.parents[1]
        for name in ("completion_controller", "completion_operator"):
            relative = completion.SOURCE_PATHS[name]
            target = self.repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(actual_root / relative, target)
            target.chmod(0o644)
        f.base.git("add", ".")
        self.commit = f.base.commit_source()
        self.source_hashes = {
            name: digest((self.repository / relative).read_bytes())
            for name, relative in completion.SOURCE_PATHS.items()
        }
        self.ci_sha = digest(b"fixture-exact-head-completion-ci")
        self.request = {
            "schema": completion.REQUEST_SCHEMA, "completion_command_id": self.completion_command_id,
            "release_id": self.release_id, "original_stage_command_id": self.command_id,
            "prior_recovery_command_id": self.recovery_command_id,
            "prior_recovery_manifest_sha256": self.prior_manifest_sha,
            "prior_recovery_host_journal_sha256": self.prior["host_journal"]["sha256"],
            "prior_recovery_intent_sha256": self.prior_intent_sha,
            "prior_recovery_held_receipt_sha256": self.prior["held_guest_receipt"]["sha256"],
            "prior_recovery_request_sha256": self.prior_request_sha,
            "prior_recovery_approval_sha256": self.prior_approval_sha,
            "terminal_evidence_sha256": self.prior["terminal_evidence"]["sha256"],
            "frontend_container_id": self.frontend_id,
            "recovery_operator_sha256": self.source_hashes["recovery_operator"],
            "prior_recovery_request": copy.deepcopy(self.prior_request),
        }
        self.manifest = {
            "schema": completion.SCHEMA, "purpose": completion.PURPOSE,
            "ready_for_completion": True, "ready_for_production": False,
            "release_id": self.release_id, "command_id": self.command_id,
            "recovery_command_id": self.recovery_command_id,
            "completion_command_id": self.completion_command_id,
            "worktree": {"head": self.commit, "dirty": False},
            "source_sha256": copy.deepcopy(self.source_hashes),
            "completion_ci_sha256": self.ci_sha,
            "prior_recovery": copy.deepcopy(self.prior), "guest_request": copy.deepcopy(self.request),
        }
        for name in completion.LINEAGE_FIELDS:
            self.manifest[name] = copy.deepcopy(self.original[name])
        self.write_manifest()
        self.receipts = {}
        for role in completion.ROLES:
            receipt = copy.deepcopy(f.receipts[role])
            receipt.update(schema=completion.RECEIPT_SCHEMA, purpose=completion.PURPOSE,
                manifest_sha256=self.manifest_sha, commit=self.commit,
                completion_command_id=self.completion_command_id,
                issued_at_unix=self.now - 5, expires_at_unix=self.now + 1800,
                **completion._common_receipt_fields(self.manifest))
            receipt.update({name: False for name in completion.PERMISSION_KEYS})
            self.receipts[role] = receipt
        self.receipts["operator_recovery"].update(
            mutation_scope=completion.PURPOSE, permitted_effects=["start:frontend"],
            terminal_effect_verified=True, prior_journals_preserved=True)
        self.receipts["independent_review"].update(
            frontend_only_reviewed=True, no_prefix_replay_reviewed=True,
            predecessor_preservation_reviewed=True)
        self.receipts["azure_ci"].update(
            source_commit=self.commit, artifact_sha256=self.ci_sha,
            erp_completion_tests_passed=True,
            completion_source_sha256=copy.deepcopy(self.source_hashes))
        self.receipts["qa"]["artifact_sha256"] = self.ci_sha
        self.seal_all()

    def write_manifest(self):
        raw = canonical(self.manifest)
        self.manifest_sha = digest(raw)
        self.manifest_path = self.receipts_dir / (
            "erp-stage-completion-" + self.release_id + "-" + self.manifest_sha + ".manifest.json")
        private_write(self.manifest_path, raw)

    def reseal_manifest(self):
        self.write_manifest()
        for receipt in self.receipts.values():
            receipt.update(manifest_sha256=self.manifest_sha,
                           **completion._common_receipt_fields(self.manifest))
        self.seal_all()

    def receipt_path(self, role):
        return completion._receipt_path(self.receipts_dir, self.completion_command_id, role)

    def seal(self, role, key=None):
        receipt = self.receipts[role]
        raw = canonical({"receipt": receipt, "signature": base64.b64encode(
            (key or self.keys[role]).sign(canonical(receipt))).decode()})
        private_write(self.receipt_path(role), raw)
        return digest(raw)

    def seal_all(self):
        hashes = {}
        for role in completion.ROLES:
            if role == "release_approval":
                self.receipts[role]["evidence_envelope_sha256"] = dict(hashes)
            hashes[role] = self.seal(role)
        return hashes

    def authorize(self, *, now=None):
        return completion.verify_completion_authorization(
            self.manifest, self.manifest_sha, self.commit, self.receipts_dir, self.trust_dir,
            now=self.now if now is None else now)

    def arguments(self):
        return self.manifest_path, self.manifest_sha, self.receipts_dir, self.trust_dir, self.source_root

class FakeCompletionActions:
    def __init__(self, fixture):
        self.fixture = fixture
        self.manifest = copy.deepcopy(fixture.manifest)
        self.original = copy.deepcopy(fixture.original)
        self.guest = copy.deepcopy(fixture.guest)
        self.request = completion._delivered_request(fixture.manifest, fixture.authorize())
        self.read_only = False
        self.calls, self.call_requests = [], []
        self.mutations, self.primary_reads, self.postchecks = 0, 0, 0
        self.primary_changed = False
        self.fail_at = self.held_at = self.alter = self.after_call = None
        self.held_phase = "before:start:frontend"
        self.held_code = "FRONTEND_START"
        self.postcheck_error = None

    def read_primary(self):
        self.primary_reads += 1
        value = copy.deepcopy(self.fixture.primary)
        if self.primary_changed:
            value["pid"] += 1
        return value

    def guest_call(self, mode, request):
        self.calls.append(mode)
        self.call_requests.append(copy.deepcopy(request))
        if mode == "complete":
            self.mutations += 1
        if mode == self.fail_at:
            raise TimeoutError("simulated frontend acknowledgement loss")
        value = self.receipt(mode, request)
        if mode == self.held_at:
            value.update(status="held", phase=self.held_phase, ready=False,
                completion_confirmed=False, detail={"check_code": self.held_code},
                completion_intent_sha256=(None if self.held_phase in {"unopened", "absent"}
                                          else digest(b"fixture-completion-intent")))
        if self.alter:
            self.alter(mode, value)
        if self.after_call:
            self.after_call(mode)
        return value

    def receipt(self, mode, request):
        detail = copy.deepcopy(self.fixture.final_detail)
        preflight = mode == "preflight"
        detail["container_roles"]["frontend"]["running"] = not preflight
        detail["native_governance"]["worker_observed_at_unix"] = int(time.time())
        detail["check_code"] = ("VERIFIED_FRONTEND_COMPLETION_PRECONDITIONS"
                                if preflight else "VERIFIED_FINAL")
        return {
            "schema": completion.RECEIPT_SCHEMA, "mode": mode,
            "completion_command_id": request["completion_command_id"],
            "release_id": request["release_id"],
            "original_stage_command_id": request["original_stage_command_id"],
            "prior_recovery_command_id": request["prior_recovery_command_id"],
            "request_sha256": digest(canonical(request)),
            "authorization_sha256": request["authorization_sha256"],
            **{key: request[key] for key in (
                "prior_recovery_manifest_sha256", "prior_recovery_host_journal_sha256",
                "prior_recovery_intent_sha256", "prior_recovery_held_receipt_sha256")},
            "status": "ready" if preflight else "confirmed",
            "phase": "absent" if preflight else "confirmed", "ready": preflight,
            "completion_confirmed": not preflight, "prior_recovery_confirmed": False,
            "original_stage_confirmed": False,
            "completion_intent_sha256": None if preflight else digest(b"fixture-completion-intent"),
            "detail": detail, "safety": {name: False for name in completion.SAFETY_KEYS},
        }

    def postcheck(self, original, observed):
        self.postchecks += 1
        if self.postcheck_error:
            raise self.postcheck_error
        if original != self.original or observed["container_roles"]["frontend"]["running"] is not True:
            raise AssertionError("completion postcheck context differs")
        return {
            "schema": "abit.orch21.erp-recovery-postdeploy-readonly.v1", "passed": True,
            "old_primary_identity_preserved": True, "old_primary_identity": self.fixture.primary,
            "work_submitted": False, "runtime_changes_requested": False,
            "guest_file_writes_requested": False, "v2_activation_performed": False,
            "original_stage_confirmed": False, "v1_registration_proven": False,
            "production_acceptance_proven": False,
        }

class CompletionCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="orch21-completion-host-")
        self.addCleanup(self.temp.cleanup)
        self.fixture = CompletionFixture(Path(self.temp.name).resolve())
        f, old = self.fixture, self.fixture.old
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(sys, "dont_write_bytecode", True))
        self.stack.enter_context(patch.object(release, "APPROVED_TRUST_DIR", f.trust_dir))
        self.stack.enter_context(patch.object(release, "APPROVED_RECEIPT_KEY_SHA256", f.fingerprints))
        self.stack.enter_context(patch.object(release, "APPROVED_TRUST_OWNER_UID", os.geteuid()))
        self.stack.enter_context(patch.object(completion, "APPROVED_COMPLETION", None))
        old_fixed = {
            "ORIGINAL_COMMIT": old.original["worktree"]["head"],
            "ORIGINAL_HOST_SHA": digest(old.original_path.read_bytes()),
            "ORIGINAL_GUEST_SHA": digest(old.guest_path.read_bytes()),
            "ORIGINAL_JOURNAL_SHA": digest(old.original_journal.read_bytes()),
            "ORIGINAL_APPROVAL_SHA": old.original_approval_sha,
            "ORIGINAL_INTENT_SHA": old.original_stage_sha,
            "ORIGINAL_INSTALL_SHA": old.original_install_sha,
            "ORIGINAL_OPERATOR_SHA": old.original["source_sha256"]["erp_eight_operator"],
            "TERMINAL_SHA": digest(old.terminal.read_bytes()),
        }
        for name, value in old_fixed.items():
            self.stack.enter_context(patch.object(recovery, name, value))
        new_fixed = {
            "PRIOR_COMMIT": f.prior_commit, "PRIOR_MANIFEST_SHA": f.prior_manifest_sha,
            "PRIOR_JOURNAL_SHA": f.prior["host_journal"]["sha256"],
            "PRIOR_HELD_SHA": f.prior["held_guest_receipt"]["sha256"],
            "PRIOR_APPROVAL_SHA": f.prior_approval_sha, "PRIOR_REQUEST_SHA": f.prior_request_sha,
            "PRIOR_INTENT_SHA": f.prior_intent_sha,
            "TERMINAL_SHA": f.prior["terminal_evidence"]["sha256"], "FRONTEND_ID": f.frontend_id,
        }
        for name, value in new_fixed.items():
            self.stack.enter_context(patch.object(completion, name, value))
        self.actions = None

    def denied(self, callback):
        with self.assertRaises((RuntimeError, ValueError, OSError)):
            callback()

    def bind(self, *, read_only=False):
        actions = FakeCompletionActions(self.fixture)
        actions.read_only = read_only
        completion.APPROVED_COMPLETION = actions
        self.actions = actions
        return actions

    def operate(self, function=completion.complete_frontend):
        f = self.fixture
        return function(*f.arguments(), guest_manifest_copy=f.guest_path, actions=self.actions)

    def preserved(self):
        self.assertEqual(self.fixture.prior_bytes,
                         {path: path.read_bytes() for path in self.fixture.prior_paths})

    def load(self):
        f = self.fixture
        return completion.load_completion_manifest(f.manifest_path, f.manifest_sha, f.source_root)

    def check(self, receipt, mode):
        f = self.fixture
        return completion._confirm_guest(receipt, f.manifest, self.actions.request,
                                         f.original, f.guest, mode, allow_held=True)


class CompletionAuthorizationTests(CompletionCase):
    def test_six_real_signatures_bind_only_the_frontend_completion(self):
        f = self.fixture
        result = f.authorize()
        self.assertEqual(set(result["receipts"]), set(completion.ROLES))
        self.assertEqual(result["envelope_sha256"],
                         {role: digest(f.receipt_path(role).read_bytes()) for role in completion.ROLES})
        self.assertEqual(result["receipts"]["operator_recovery"]["permitted_effects"], ["start:frontend"])
        self.assertFalse(list(f.receipts_dir.glob("*.erp-stage-completion.journal.jsonl")))
        self.preserved()

    def test_completion_receipt_paths_reject_other_commands_and_path_injection(self):
        for command in (completion.PRIOR_COMMAND, completion.ORIGINAL_COMMAND,
                        "../COMPLETE", "OTHER-COMPLETE-0001", "", None, True):
            with self.subTest(command=command):
                self.denied(lambda: completion._receipt_path(self.fixture.receipts_dir, command, "qa"))
        for role in ("../qa", "rollback-release_approval", "", None):
            self.denied(lambda: completion._receipt_path(
                self.fixture.receipts_dir, completion.COMPLETION_COMMAND, role))

    def test_no_fallback_to_prior_recovery_stage_or_global_receipts(self):
        f = self.fixture
        for role in completion.ROLES:
            path, old_path = f.receipt_path(role), f.old.receipt_path(role)
            raw = path.read_bytes()
            original = old_path.read_bytes()
            path.unlink()
            try:
                self.denied(f.authorize)
                self.assertEqual(old_path.read_bytes(), original)
            finally:
                private_write(path, raw)

    def test_modified_signature_and_foreign_role_key_are_denied(self):
        f = self.fixture
        raw = f.receipt_path("qa").read_bytes()
        value = json.loads(raw)
        value["receipt"]["status"] = "substituted"
        private_write(f.receipt_path("qa"), canonical(value))
        self.denied(f.authorize)
        private_write(f.receipt_path("qa"), raw)
        f.seal("release_approval", f.keys["backup"])
        self.denied(f.authorize)

    def test_prior_recovery_signature_domain_is_not_completion_authority(self):
        f = self.fixture
        f.receipts["release_approval"].update(schema=recovery.RECEIPT_SCHEMA, purpose=recovery.PURPOSE)
        f.seal_all()
        self.denied(f.authorize)

    def test_every_predecessor_and_current_identity_binding_is_signed(self):
        f = self.fixture
        baseline = copy.deepcopy(f.receipts["operator_recovery"])
        fields = {
            "release_id": "ABIT-ORCH-21-20261205-v2-r2",
            "command_id": "ORCH21-ERP-STAGE-OTHER", "recovery_command_id": "OTHER-RECOVERY-0001",
            "completion_command_id": "OTHER-COMPLETION-0001", "commit": "0"*40,
            "manifest_sha256": "0"*64, "site_id": "other.example.test",
            **{key: "f"*64 for key in completion._common_receipt_fields(f.manifest)},
        }
        for key, value in fields.items():
            with self.subTest(field=key):
                f.receipts["operator_recovery"] = {**baseline, key: value}
                f.seal_all()
                self.denied(f.authorize)

    def test_replay_database_and_v2_permissions_require_exact_false(self):
        f = self.fixture
        baseline = copy.deepcopy(f.receipts["release_approval"])
        for key in completion.PERMISSION_KEYS:
            for value in (True, 0, "false", None):
                with self.subTest(field=key, value=value):
                    f.receipts["release_approval"] = {**baseline, key: value}
                    f.seal_all()
                    self.denied(f.authorize)

    def test_operator_may_authorize_no_other_effect_or_prefix_replay(self):
        f = self.fixture
        baseline = copy.deepcopy(f.receipts["operator_recovery"])
        changes = {
            "permitted_effects": ["start:frontend", "start:backend"],
            "mutation_scope": recovery.PURPOSE, "terminal_effect_verified": False,
            "prior_journals_preserved": False, "old_primary_identity": {},
        }
        for key, value in changes.items():
            with self.subTest(field=key):
                f.receipts["operator_recovery"] = {**baseline, key: value}
                f.seal_all()
                self.denied(f.authorize)

    def test_expired_future_boolean_and_unbounded_role_times_are_denied(self):
        f = self.fixture
        baseline = copy.deepcopy(f.receipts["release_approval"])
        for issued, expires in (
            (f.now-120, f.now-1), (f.now+60, f.now+300), (f.now-5, f.now+3601),
            (True, f.now+30), (f.now-5, True), (f.now+1, f.now),
        ):
            with self.subTest(issued=issued, expires=expires):
                f.receipts["release_approval"] = {
                    **baseline, "issued_at_unix": issued, "expires_at_unix": expires}
                f.seal_all()
                self.denied(f.authorize)

    def test_approval_binds_all_five_raw_envelopes(self):
        f = self.fixture
        f.receipts["qa"]["issued_at_unix"] -= 1
        f.seal("qa")
        self.denied(f.authorize)

    def test_exact_head_ci_source_counts_and_agent_are_bound(self):
        f = self.fixture
        baseline = copy.deepcopy(f.receipts["azure_ci"])
        changes = {
            "pipeline_id": 199, "pool_id": 120, "queue_id": 2441, "agent_id": 257,
            "source_commit": "0"*40, "artifact_sha256": "0"*64,
            "erp_completion_tests_passed": False, "tests_passed": False,
            "completion_source_sha256": {}, "erp_app_commit": "0"*40,
            "erp_app_tree": "0"*40,
        }
        for key, value in changes.items():
            with self.subTest(field=key):
                f.receipts["azure_ci"] = {**baseline, key: value}
                f.seal_all()
                self.denied(f.authorize)

    def test_review_requires_frontend_only_and_predecessor_preservation(self):
        f = self.fixture
        baseline = copy.deepcopy(f.receipts["independent_review"])
        for key in ("frontend_only_reviewed", "no_prefix_replay_reviewed",
                    "predecessor_preservation_reviewed"):
            for value in (False, 1, None):
                with self.subTest(field=key, value=value):
                    f.receipts["independent_review"] = {**baseline, key: value}
                    f.seal_all()
                    self.denied(f.authorize)

    def test_backup_artifact_substitution_and_qa_mismatch_are_denied(self):
        f = self.fixture
        backup = f.receipts["backup"]["artifacts"]["isolated_restore_evidence"]
        path = Path(backup["path"])
        raw = path.read_bytes()
        private_write(path, raw + b"\n")
        self.denied(f.authorize)
        private_write(path, raw)
        f.receipts["qa"]["artifact_sha256"] = "0"*64
        f.seal_all()
        self.denied(f.authorize)

    def test_distinct_key_identity_is_required_even_with_matching_role_fingerprints(self):
        f = self.fixture
        duplicate = f.trust_dir / "qa.pem"
        original = duplicate.read_bytes()
        replacement = (f.trust_dir / "backup.pem").read_bytes()
        private_write(duplicate, replacement)
        f.receipts["qa"]["artifact_sha256"] = f.ci_sha
        f.seal("qa", f.keys["backup"])
        f.receipts["release_approval"]["evidence_envelope_sha256"] = {
            role: digest(f.receipt_path(role).read_bytes())
            for role in completion.ROLES if role != "release_approval"}
        f.seal("release_approval")
        pins = dict(f.fingerprints, qa=digest(replacement))
        with patch.object(release, "APPROVED_RECEIPT_KEY_SHA256", pins):
            self.denied(f.authorize)
        private_write(duplicate, original)

    def test_each_of_six_verified_expiries_can_limit_the_17_key_delivery(self):
        f = self.fixture
        auth = f.authorize()
        for role in completion.ROLES:
            value = copy.deepcopy(auth)
            value["receipts"][role]["expires_at_unix"] = f.now+60
            request = completion._delivered_request(f.manifest, value)
            self.assertEqual(set(request), completion.REQUEST_KEYS |
                             {"authorization_sha256", "authorization_expires_at_unix"})
            self.assertEqual(request["authorization_expires_at_unix"], f.now+60)
            self.assertEqual(request["prior_recovery_request"], f.prior_request)
            self.assertEqual(digest(canonical(request["prior_recovery_request"])), f.prior_request_sha)

    def test_missing_extra_and_noninteger_expiry_roles_are_denied(self):
        f, auth = self.fixture, self.fixture.authorize()
        for role in completion.ROLES:
            bad = copy.deepcopy(auth)
            del bad["receipts"][role]
            self.denied(lambda: completion._delivered_request(f.manifest, bad))
        for value in (None, True, "123", 0, -1, 1.5):
            bad = copy.deepcopy(auth)
            bad["receipts"]["qa"]["expires_at_unix"] = value
            self.denied(lambda: completion._delivered_request(f.manifest, bad))
        bad = copy.deepcopy(auth)
        bad["receipts"]["extra"] = bad["receipts"]["qa"]
        self.denied(lambda: completion._delivered_request(f.manifest, bad))

    def test_caller_cannot_supply_delivery_approval_or_expiration(self):
        f = self.fixture
        for key in ("authorization_sha256", "authorization_expires_at_unix"):
            bad = copy.deepcopy(f.manifest)
            bad["guest_request"][key] = "caller-selected"
            self.denied(lambda: completion._delivered_request(bad, f.authorize()))

class CompletionLineageTests(CompletionCase):
    def test_real_current_and_historical_git_trees_and_all_authorities_validate(self):
        f = self.fixture
        value, sha, commit = self.load()
        self.assertEqual((value, sha, commit), (f.manifest, f.manifest_sha, f.commit))
        lineage = completion._load_prior_lineage(f.manifest, f.source_root)
        auth = completion._verify_prior_authority(f.manifest, lineage, f.receipts_dir, f.trust_dir)
        self.assertEqual(auth["envelope_sha256"]["release_approval"], f.prior_approval_sha)
        self.preserved()

    def test_digest_qualified_filename_rejects_wrong_digest_or_legacy_alias(self):
        f = self.fixture
        for basename in (
            "erp-stage-completion-" + f.release_id + ".manifest.json",
            "erp-stage-completion-" + f.release_id + "-" + "0"*64 + ".manifest.json",
        ):
            target = f.receipts_dir / basename
            private_write(target, f.manifest_path.read_bytes())
            self.denied(lambda: completion.load_completion_manifest(target, f.manifest_sha, f.source_root))

    def test_manifest_scope_extra_fields_and_caller_expiry_are_denied(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest)
        for key, value in (
            ("purpose", recovery.PURPOSE), ("ready_for_production", True),
            ("ready_for_completion", 1), ("completion_command_id", f.recovery_command_id),
            ("extra", "unreviewed"),
        ):
            f.manifest = {**copy.deepcopy(original), key: value}
            f.write_manifest()
            self.denied(self.load)
        f.manifest = copy.deepcopy(original)
        f.manifest["guest_request"]["authorization_expires_at_unix"] = f.now+3600
        f.write_manifest()
        self.denied(self.load)

    def test_missing_or_extra_predecessor_pin_and_foreign_frontend_are_denied(self):
        f, original = self.fixture, copy.deepcopy(self.fixture.manifest)
        for field in f.manifest["prior_recovery"]:
            f.manifest = copy.deepcopy(original)
            del f.manifest["prior_recovery"][field]
            f.write_manifest()
            self.denied(self.load)
        f.manifest = copy.deepcopy(original)
        f.manifest["guest_request"]["frontend_container_id"] = "0"*64
        f.write_manifest()
        self.denied(self.load)

    def test_modified_prior_request_cannot_be_reauthorized_by_new_signatures(self):
        f = self.fixture
        f.manifest["guest_request"]["prior_recovery_request"]["authorization_expires_at_unix"] += 1
        f.reseal_manifest()
        self.denied(self.load)

    def test_changed_prior_journal_and_receipt_bytes_block_even_before_guest_dispatch(self):
        f = self.fixture
        for path in (f.prior_journal_path, f.prior_held_path, f.prior_manifest_path,
                     f.terminal_path, f.old.original_journal):
            raw = path.read_bytes()
            private_write(path, raw+b"\n")
            with self.subTest(path=path.name):
                self.denied(self.load)
            private_write(path, raw)
        self.preserved()

    def test_old04_receipt_authority_is_verified_at_its_original_time(self):
        f = self.fixture
        lineage = completion._load_prior_lineage(f.manifest, f.source_root)
        with patch.object(completion.time, "time", return_value=f.now+7200):
            result = completion._verify_prior_authority(f.manifest, lineage, f.receipts_dir, f.trust_dir)
        self.assertEqual(result["envelope_sha256"]["release_approval"], f.prior_approval_sha)
        f.old.receipts["release_approval"]["purpose"] = completion.PURPOSE
        f.old.seal_all()
        self.denied(lambda: completion._verify_prior_authority(
            f.manifest, lineage, f.receipts_dir, f.trust_dir))

    def test_terminal_requires_exact_nine_effects_and_no_prior_confirmation(self):
        f = self.fixture
        old = completion._reference
        baseline = copy.deepcopy(f.terminal_value)
        intent_path = "/root/orch21-erp-" + f.release_id + "-postmigration-recovery.intent.json"
        for field, value in (("effects", list(completion.PRIOR_EFFECTS)+["start:frontend"]),
                             ("phase", "confirmed"), ("completion_sha256", "a"*64)):
            terminal = copy.deepcopy(baseline)
            for point in ("before", "after"):
                terminal["guest"][point][intent_path]["value"][field] = value
            def ref(item, t=terminal):
                return t if item == f.manifest["prior_recovery"]["terminal_evidence"] else old(item)
            with self.subTest(field=field), patch.object(completion, "_reference", side_effect=ref):
                self.denied(lambda: completion._terminal(f.manifest))

    def test_terminal_requires_stopped_frontend_other_running_roles_and_exclusive_lock(self):
        f = self.fixture
        baseline = copy.deepcopy(f.terminal_value)
        for key in ("running_backend", "running_frontend", "restart", "lock", "process"):
            value = copy.deepcopy(baseline)
            if key == "running_backend":
                value["guest"]["containers"]["backend"]["identity"]["running"] = False
            elif key == "running_frontend":
                value["guest"]["containers"]["frontend"]["identity"]["running"] = True
            elif key == "restart":
                value["guest"]["containers"]["frontend"]["restart_count"] = 1
            elif key == "lock":
                value["guest"]["operation_lock_exclusive"] = False
            else:
                value["guest"]["process_after"]["recognized_operator_or_migration_count"] = 1
            with self.subTest(key=key), patch.object(completion, "_reference", return_value=value):
                self.denied(lambda: completion._terminal(f.manifest))

    def test_changed_current_source_or_dirty_worktree_cannot_pass(self):
        f = self.fixture
        path = f.repository / completion.SOURCE_PATHS["completion_operator"]
        raw = path.read_bytes()
        path.write_bytes(raw+b"\n")
        self.denied(self.load)
        path.write_bytes(raw)
        f.manifest["worktree"]["dirty"] = True
        f.write_manifest()
        self.denied(self.load)

    def test_new_commit_cannot_replace_any_preserved_recovery_helper(self):
        f = self.fixture
        path = f.repository / completion.SOURCE_PATHS["recovery_operator"]
        path.write_bytes(path.read_bytes()+b"\n# altered historical helper\n")
        f.old.base.git("add", ".")
        f.commit = f.old.base.commit_source()
        f.manifest["worktree"]["head"] = f.commit
        f.manifest["source_sha256"]["recovery_operator"] = digest(path.read_bytes())
        f.write_manifest()
        self.denied(self.load)

    def test_manifest_requires_exact_all_twelve_source_aliases(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest)
        for name in completion.SOURCE_PATHS:
            f.manifest = copy.deepcopy(original)
            del f.manifest["source_sha256"][name]
            f.write_manifest()
            self.denied(self.load)
        f.manifest = copy.deepcopy(original)
        f.manifest["source_sha256"]["extra"] = "0"*64
        f.write_manifest()
        self.denied(self.load)


class CompletionOperationTests(CompletionCase):
    def journal(self):
        return completion._journal_path(self.fixture.receipts_dir, self.fixture.manifest)

    def readback(self):
        self.actions.read_only = True
        return self.operate(completion.reconcile_completion)

    def test_ready_preflight_has_live_identity_and_no_journal_or_mutation(self):
        actions = self.bind()
        result = self.operate(completion.preflight_completion)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertTrue(result["ready"])
        self.assertFalse(result["mutation_dispatched"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(result["guest_receipt"]["detail"]["authenticated_identity"]["status_code"], 200)
        self.assertFalse(self.journal().exists())
        self.preserved()

    def test_exact_one_start_dispatch_and_confirmed_readback_preserve_all_predecessors(self):
        actions = self.bind()
        result = self.operate()
        self.assertEqual(actions.calls, ["preflight", "complete", "verify"])
        self.assertEqual(actions.mutations, 1)
        self.assertEqual(result["guest_receipt"]["mode"], "verify")
        self.assertTrue(result["completion_confirmed"])
        self.assertTrue(result["completion_completed"])
        self.assertTrue(result["mutation_dispatched"])
        self.assertTrue(result["mutation_performed"])
        self.assertFalse(result["mutation_outcome_unknown"])
        for key in ("original_stage_confirmed", "prior_recovery_confirmed",
                    "prefix_replayed", "production_acceptance_proven", "v2_activation_performed"):
            self.assertIs(result[key], False)
        rows = [json.loads(line) for line in self.journal().read_bytes().splitlines()]
        self.assertEqual(sum(row["phase"] == "completion_intent" for row in rows), 1)
        self.assertEqual(rows[-1]["phase"], "completion_verified")
        self.assertIs(type(rows[2]["proof_verified_at_unix"]), int)
        self.assertLessEqual(rows[2]["proof_verified_at_unix"], rows[2]["at_ns"]//1_000_000_000)
        self.preserved()

    def test_second_complete_call_cannot_replay_the_start(self):
        actions = self.bind()
        self.operate()
        before = self.journal().read_bytes()
        self.denied(self.operate)
        self.assertEqual(actions.calls.count("complete"), 1)
        self.assertEqual(self.journal().read_bytes(), before)
        self.preserved()

    def test_held_internal_preflight_returns_code_without_creating_journal_or_saving_observations(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "preflight", "absent"
        result = self.operate()
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(result["guest_receipt"]["detail"], {"check_code": "FRONTEND_START"})
        self.assertFalse(result["mutation_dispatched"])
        self.assertIs(result["mutation_performed"], False)
        self.assertFalse(result["completion_completed"])
        self.assertFalse(self.journal().exists())
        self.assertFalse(list(self.fixture.receipts_dir.glob("*.completion-*.guest.json")))
        self.preserved()

    def test_malformed_or_unbound_held_preflight_is_denied(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "preflight", "absent"
        actions.alter = lambda mode, value: value.update(request_sha256="0"*64)
        self.denied(self.operate)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertFalse(self.journal().exists())

    def test_core_change_during_held_preflight_prevents_false_readiness(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "preflight", "absent"
        actions.after_call = lambda mode: setattr(actions, "primary_changed", True)
        self.denied(self.operate)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertFalse(self.journal().exists())

    def test_bound_pre_effect_held_is_known_no_mutation_without_retry(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "complete", "prepared"
        result = self.operate()
        self.assertEqual(actions.calls, ["preflight", "complete"])
        self.assertTrue(result["mutation_dispatched"])
        self.assertIs(result["mutation_performed"], False)
        self.assertIs(result["mutation_outcome_unknown"], False)
        self.denied(self.operate)
        self.assertEqual(actions.calls.count("complete"), 1)
        self.preserved()

    def test_unknown_frontend_start_remains_nullable_and_not_confirmed(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "complete", "before:start:frontend"
        result = self.operate()
        self.assertTrue(result["mutation_dispatched"])
        self.assertTrue(result["mutation_outcome_unknown"])
        self.assertIsNone(result["mutation_performed"])
        self.assertFalse(result["completion_confirmed"])
        self.assertFalse(result["completion_completed"])
        self.assertEqual(actions.calls, ["preflight", "complete"])
        self.preserved()

    def test_acknowledged_start_with_held_final_proof_reports_known_mutation(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "complete", "after:start:frontend"
        result = self.operate()
        self.assertIs(result["mutation_performed"], True)
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertFalse(result["completion_confirmed"])
        self.assertEqual(result["guest_receipt"]["mode"], "complete")
        self.preserved()

    def test_held_verify_after_start_never_promotes_completion(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "verify", "confirmed"
        result = self.operate()
        self.assertEqual(actions.calls, ["preflight", "complete", "verify"])
        self.assertIs(result["mutation_performed"], True)
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertFalse(result["completion_confirmed"])
        self.assertFalse(result["completion_completed"])
        self.assertEqual(result["guest_receipt"]["mode"], "verify")
        self.preserved()

    def test_transport_acknowledgement_loss_is_journaled_without_replay(self):
        actions = self.bind()
        actions.fail_at = "complete"
        result = self.operate()
        self.assertEqual(result["status"], "held")
        self.assertTrue(result["mutation_dispatched"])
        self.assertIsNone(result["mutation_performed"])
        self.assertTrue(result["mutation_outcome_unknown"])
        self.assertIsNone(result["guest_receipt"])
        self.assertEqual(result["host_failure"]["schema"], "abit.orch21.erp-completion-host-failure.v1")
        self.assertEqual(result["host_failure"]["request_sha256"], digest(canonical(actions.request)))
        self.assertIsNone(result["host_failure"]["last_verified_guest_receipt_sha256"])
        self.assertTrue(result["host_failure"]["journal_recorded"])
        self.assertEqual(result["host_failure"]["journal_sha256"], digest(self.journal().read_bytes()))
        self.assertNotIn("simulated frontend acknowledgement loss", json.dumps(result))
        self.assertEqual(actions.calls, ["preflight", "complete"])
        rows = [json.loads(line) for line in self.journal().read_bytes().splitlines()]
        self.assertEqual(rows[-1]["phase"], "held_for_operator_reconciliation")
        self.assertFalse(any(row["phase"] == "completion_acknowledged" for row in rows))
        self.denied(self.operate)
        self.assertEqual(actions.calls.count("complete"), 1)
        self.preserved()

    def test_postdispatch_malformed_receipt_is_held_and_not_retried(self):
        actions = self.bind()
        actions.alter = lambda mode, value: value.update(
            prior_recovery_confirmed=True) if mode == "complete" else None
        result = self.operate()
        self.assertEqual(result["status"], "held")
        self.assertIsNone(result["mutation_performed"])
        self.assertTrue(result["mutation_outcome_unknown"])
        self.assertIsNone(result["guest_receipt"])
        self.assertIsNone(result["host_failure"]["last_verified_guest_receipt_sha256"])
        self.assertEqual(actions.calls, ["preflight", "complete"])
        self.assertEqual(json.loads(self.journal().read_bytes().splitlines()[-1])["phase"],
                         "held_for_operator_reconciliation")
        self.preserved()


    def test_lost_verify_after_validated_start_retains_known_acknowledgement(self):
        actions = self.bind()
        actions.fail_at = "verify"
        result = self.operate()
        self.assertEqual(actions.calls, ["preflight", "complete", "verify"])
        self.assertEqual(result["status"], "held")
        self.assertIs(result["mutation_performed"], True)
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertIsNone(result["guest_receipt"])
        self.assertEqual(result["host_failure"]["last_verified_guest_phase"], "confirmed")
        self.assertEqual(result["host_failure"]["last_verified_guest_status"], "confirmed")
        self.assertFalse(result["completion_confirmed"])
        self.assertFalse(result["completion_completed"])
        self.denied(self.operate)
        self.assertEqual(actions.calls.count("complete"), 1)
        self.preserved()

    def test_receipt_custody_failure_after_validated_start_does_not_erase_ack(self):
        actions = self.bind()
        original = completion._save_observation
        def save(directory, manifest, name, value):
            if name == "complete":
                raise OSError("private-diagnostic-must-not-escape")
            return original(directory, manifest, name, value)
        with patch.object(completion, "_save_observation", side_effect=save):
            result = self.operate()
        self.assertEqual(actions.calls, ["preflight", "complete"])
        self.assertIs(result["mutation_performed"], True)
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertIsNone(result["guest_receipt"])
        self.assertEqual(result["host_failure"]["last_verified_guest_status"], "confirmed")
        self.assertEqual(result["host_failure"]["journal_sha256"], digest(self.journal().read_bytes()))
        self.assertNotIn("private-diagnostic-must-not-escape", json.dumps(result))
        self.preserved()

    def test_held_journal_append_failure_is_reported_without_retry_or_replacement(self):
        actions = self.bind()
        actions.fail_at = "complete"
        original = release.ReleaseJournal.record
        def record(journal, phase, **values):
            if phase == "held_for_operator_reconciliation":
                raise OSError("private-journal-diagnostic")
            return original(journal, phase, **values)
        with patch.object(release.ReleaseJournal, "record", new=record):
            result = self.operate()
        self.assertEqual(result["status"], "held")
        self.assertIsNone(result["mutation_performed"])
        self.assertTrue(result["mutation_outcome_unknown"])
        self.assertFalse(result["host_failure"]["journal_recorded"])
        self.assertEqual(result["host_failure"]["journal_sha256"], digest(self.journal().read_bytes()))
        self.assertNotIn("private-journal-diagnostic", json.dumps(result))
        self.denied(self.operate)
        self.assertEqual(actions.calls.count("complete"), 1)
        self.preserved()

    def test_cli_prints_parseable_host_held_json_and_keeps_nonzero_exit(self):
        f, actions = self.fixture, self.bind()
        actions.fail_at = "complete"
        argv = ["completion", "--manifest", str(f.manifest_path),
                "--manifest-sha256", f.manifest_sha, "--receipts-dir", str(f.receipts_dir),
                "--trust-dir", str(f.trust_dir), "--source-root", str(f.source_root),
                "--guest-operator-manifest-copy", str(f.guest_path), "--complete-frontend"]
        with patch.object(sys, "argv", argv), patch.object(
                completion, "bind_completion_actions", return_value=actions), patch("builtins.print") as printed:
            code = completion.main()
        self.assertEqual(code, 2)
        printed.assert_called_once()
        result = json.loads(printed.call_args.args[0])
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["manifest_sha256"], f.manifest_sha)
        self.assertIsNone(result["guest_receipt"])
        self.assertTrue(result["mutation_dispatched"])
        self.assertTrue(result["mutation_outcome_unknown"])
        self.assertIsNone(result["mutation_performed"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertFalse(result["prior_recovery_confirmed"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["completion_confirmed"])
        self.assertEqual(actions.calls.count("complete"), 1)
        self.preserved()

    def test_expiry_during_preflight_prevents_the_frontend_dispatch(self):
        f, actions = self.fixture, self.bind()
        clock = [f.now]
        actions.after_call = lambda mode: clock.__setitem__(0, f.now+4000) if mode == "preflight" else None
        with patch.object(completion.time, "time", side_effect=lambda: clock[0]):
            self.denied(self.operate)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertFalse(self.journal().exists())

    def test_expiry_after_slow_authorization_hashing_is_rechecked_before_dispatch(self):
        f, actions = self.fixture, self.bind()
        clock, count = [f.now], [0]
        real = completion.verify_completion_authorization
        def verify(*args, **kwargs):
            result = real(*args, **kwargs)
            count[0] += 1
            if count[0] == 2:
                clock[0] = f.now+4000
            return result
        with patch.object(completion.time, "time", side_effect=lambda: clock[0]),                 patch.object(completion, "verify_completion_authorization", side_effect=verify):
            result = self.operate()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["mutation_dispatched"])
        self.assertFalse(result["mutation_performed"])
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertIsNone(result["guest_receipt"])
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)
        self.assertEqual(json.loads(self.journal().read_bytes().splitlines()[-1])["phase"],
                         "held_for_operator_reconciliation")

    def test_core_identity_is_rechecked_immediately_before_start_dispatch(self):
        actions = self.bind()
        actions.after_call = lambda mode: setattr(actions, "primary_changed", True) if mode == "preflight" else None
        result = self.operate()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["mutation_dispatched"])
        self.assertFalse(result["mutation_performed"])
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertIsNone(result["guest_receipt"])
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)

    def test_predecessor_bytes_changed_after_preflight_block_the_dispatch(self):
        f, actions = self.fixture, self.bind()
        actions.after_call = lambda mode: private_write(
            f.prior_journal_path, f.prior_journal_path.read_bytes()+b"\n") if mode == "preflight" else None
        self.denied(self.operate)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)

    def test_adapter_identity_and_readonly_scope_cannot_be_substituted(self):
        self.bind()
        original = completion.APPROVED_COMPLETION
        completion.APPROVED_COMPLETION = object()
        self.denied(self.operate)
        completion.APPROVED_COMPLETION = original
        self.actions.read_only = True
        self.denied(self.operate)
        self.assertEqual(self.actions.calls, [])

    def test_historical_expired_reconciliation_keeps_the_exact17_key_request(self):
        f, actions = self.fixture, self.bind()
        self.operate()
        raw = self.journal().read_bytes()
        old_request = copy.deepcopy(actions.request)
        with patch.object(completion.time, "time", return_value=f.now+4000):
            result = self.readback()
        self.assertTrue(result["completion_confirmed"])
        self.assertTrue(result["postdeployment_verified"])
        self.assertFalse(result["completion_completed"])
        self.assertFalse(result["mutation_dispatched"])
        self.assertFalse(result["mutation_performed"])
        self.assertFalse(result["prior_recovery_confirmed"])
        self.assertEqual(len(old_request), 17)
        self.assertTrue(all(value == old_request for value in actions.call_requests))
        self.assertEqual(actions.calls.count("complete"), 1)
        self.assertEqual(self.journal().read_bytes(), raw)
        self.preserved()

    def test_saved_preflight_uses_its_verified_time_not_later_journal_append_time(self):
        f, actions = self.fixture, self.bind()
        self.operate()
        rows = [json.loads(line) for line in self.journal().read_bytes().splitlines()]
        proof_time = rows[2]["proof_verified_at_unix"]
        for row in rows[2:]:
            row["at_ns"] += 300*1_000_000_000
        private_write(self.journal(), b"".join(canonical(row)+b"\n" for row in rows))
        before = self.journal().read_bytes()
        with patch.object(completion.time, "time", return_value=f.now+4000):
            result = self.readback()
        self.assertTrue(result["postdeployment_verified"])
        self.assertLess(proof_time, rows[2]["at_ns"]//1_000_000_000-120)
        self.assertEqual(self.journal().read_bytes(), before)

    def test_fresh_reconciliation_receipt_cannot_reuse_stale_worker_readback(self):
        f, actions = self.fixture, self.bind()
        self.operate()
        before = self.journal().read_bytes()
        def stale(mode, value):
            if mode == "verify":
                value["detail"]["native_governance"]["worker_observed_at_unix"] = f.now
        actions.alter = stale
        with patch.object(completion.time, "time", return_value=f.now+4000):
            self.denied(self.readback)
        self.assertEqual(self.journal().read_bytes(), before)
        self.assertEqual(actions.calls.count("complete"), 1)

    def test_saved_preflight_requires_valid_captured_proof_time(self):
        f, actions = self.fixture, self.bind()
        self.operate()
        original = self.journal().read_bytes()
        for value in (None, True, 0, -1, f.now+4000):
            rows = [json.loads(line) for line in original.splitlines()]
            rows[2]["proof_verified_at_unix"] = value
            private_write(self.journal(), b"".join(canonical(row)+b"\n" for row in rows))
            with self.subTest(value=value):
                self.denied(self.readback)
        self.assertEqual(actions.calls.count("complete"), 1)

    def test_held_readonly_reconcile_never_claims_or_performs_a_start(self):
        actions = self.bind()
        actions.held_at, actions.held_phase = "complete", "before:start:frontend"
        self.operate()
        actions.held_at, actions.held_phase = "verify", "before:start:frontend"
        before = self.journal().read_bytes()
        result = self.readback()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["mutation_dispatched"])
        self.assertIs(result["mutation_performed"], False)
        self.assertFalse(result["mutation_outcome_unknown"])
        self.assertFalse(result["postdeployment_verified"])
        self.assertEqual(self.journal().read_bytes(), before)

    def test_readonly_postcheck_failure_does_not_restart_or_promote_predecessors(self):
        actions = self.bind()
        self.operate()
        before = self.journal().read_bytes()
        actions.postcheck_error = ValueError("simulated actual frontend HTTP failure")
        self.denied(self.readback)
        self.assertEqual(actions.calls.count("complete"), 1)
        self.assertEqual(self.journal().read_bytes(), before)
        self.preserved()

    def test_reconciliation_requires_its_original_single_dispatch_journal(self):
        actions = self.bind(read_only=True)
        self.denied(lambda: self.operate(completion.reconcile_completion))
        self.assertEqual(actions.calls, [])


class CompletionReceiptTests(CompletionCase):
    def setUp(self):
        super().setUp()
        self.bind()

    def test_positive_preflight_and_final_receipts_match_real_mixed_state(self):
        before = self.actions.receipt("preflight", self.actions.request)
        after = self.actions.receipt("verify", self.actions.request)
        self.check(before, "preflight")
        self.check(after, "verify")
        self.assertEqual(len(before), 21)
        self.assertFalse(before["detail"]["container_roles"]["frontend"]["running"])
        self.assertTrue(before["detail"]["container_roles"]["scheduler"]["running"])
        self.assertEqual(before["detail"]["authenticated_identity"]["status_code"], 200)

    def test_no_receipt_can_promote_old_stage_or_recovery_or_permit_replay(self):
        baseline = self.actions.receipt("verify", self.actions.request)
        for field in ("prior_recovery_confirmed", "original_stage_confirmed"):
            for value in (True, 0, None):
                bad = copy.deepcopy(baseline)
                bad[field] = value
                self.denied(lambda: self.check(bad, "verify"))
        for field in completion.SAFETY_KEYS:
            bad = copy.deepcopy(baseline)
            bad["safety"][field] = True
            self.denied(lambda: self.check(bad, "verify"))

    def test_scope_schema_command_and_exact_request_hash_cannot_be_substituted(self):
        baseline = self.actions.receipt("verify", self.actions.request)
        for field in ("schema", "completion_command_id", "release_id", "original_stage_command_id",
                      "prior_recovery_command_id", "request_sha256", "authorization_sha256",
                      "prior_recovery_manifest_sha256", "prior_recovery_host_journal_sha256",
                      "prior_recovery_intent_sha256", "prior_recovery_held_receipt_sha256"):
            bad = copy.deepcopy(baseline)
            bad[field] = "unbound"
            self.denied(lambda: self.check(bad, "verify"))
        bad = copy.deepcopy(baseline)
        bad["extra"] = True
        self.denied(lambda: self.check(bad, "verify"))

    def test_held_phase_and_intent_custody_are_exact_and_private(self):
        baseline = self.actions.receipt("complete", self.actions.request)
        for phase, sha in (
            ("unopened", None), ("absent", None), ("prepared", "a"*64),
            ("before:start:frontend", "a"*64), ("after:start:frontend", "a"*64),
            ("confirmed", "a"*64),
        ):
            value = copy.deepcopy(baseline)
            value.update(status="held", ready=False, completion_confirmed=False,
                phase=phase, completion_intent_sha256=sha, detail={"check_code": "READBACK"})
            self.check(value, "complete")
        for phase, sha in (("before:start:backend", "a"*64), ("prepared", None),
                           ("unopened", "a"*64), ("before:start:frontend", "bad")):
            value = copy.deepcopy(baseline)
            value.update(status="held", ready=False, completion_confirmed=False,
                phase=phase, completion_intent_sha256=sha, detail={"check_code": "READBACK"})
            self.denied(lambda: self.check(value, "complete"))
        value["phase"], value["completion_intent_sha256"] = "prepared", "a"*64
        value["detail"] = {"check_code": "READBACK", "private_detail": "not permitted"}
        self.denied(lambda: self.check(value, "complete"))

    def test_frontend_is_the_only_allowed_running_state_transition(self):
        for mode in ("preflight", "verify"):
            baseline = self.actions.receipt(mode, self.actions.request)
            for role in baseline["detail"]["container_roles"]:
                bad = copy.deepcopy(baseline)
                row = bad["detail"]["container_roles"][role]
                row["running"] = not row["running"]
                self.denied(lambda: self.check(bad, mode))
            bad = copy.deepcopy(baseline)
            bad["detail"]["container_roles"]["backend"]["running"] = 1
            self.denied(lambda: self.check(bad, mode))

    def test_every_container_config_image_mount_and_identity_is_terminal_pinned(self):
        baseline = self.actions.receipt("verify", self.actions.request)
        for role in baseline["detail"]["container_roles"]:
            for field, value in (("id", "0"*64), ("config_sha256", "0"*64),
                                 ("host_sha256", "0"*64), ("image", "sha256:"+"0"*64),
                                 ("mounts", [])):
                bad = copy.deepcopy(baseline)
                original = bad["detail"]["container_roles"][role].get(field)
                if original == value:
                    value = ["changed"] if field == "mounts" else "f"*64
                bad["detail"]["container_roles"][role][field] = value
                self.denied(lambda: self.check(bad, "verify"))

    def test_all_four_archives_have_exact_source_and_directory_inventory(self):
        baseline = self.actions.receipt("preflight", self.actions.request)
        for role in ("backend", "frontend", "scheduler", "agentic_governance_worker"):
            for key, value in (
                ("observed_file_count", 268), ("compiled_cache_count", 1),
                ("temporary_export_count", 1), ("method", "python"),
                ("archive_sha256", "invalid"), ("archive_bytes", True),
                ("archive_bytes", 513), ("archive_bytes", 16*1024*1024+512),
                ("directory_count", 999), ("directory_inventory_sha256", "0"*64),
            ):
                bad = copy.deepcopy(baseline)
                bad["detail"]["source_inventory"]["role_readbacks"][role][key] = value
                self.denied(lambda: self.check(bad, "preflight"))
        bad = copy.deepcopy(baseline)
        del bad["detail"]["source_inventory"]["role_readbacks"]["frontend"]
        self.denied(lambda: self.check(bad, "preflight"))

    def test_79_rows_all_preservation_flags_and_orphan_scope_remain_required(self):
        baseline = self.actions.receipt("verify", self.actions.request)
        changes = {
            "protected_row_count": 78, "before_rows_sha256": "0"*64,
            "after_rows_sha256": "0"*64, "source_inventory_sha256": "0"*64,
            "export_files_verified": False, "temporary_exports_removed": False,
            "runtime_source_inventory_verified": False, "sidebar_classification_retained": False,
            "orphan_scope_verified": False,
        }
        for key, value in changes.items():
            bad = copy.deepcopy(baseline)
            bad["detail"]["metadata_preservation"][key] = value
            self.denied(lambda: self.check(bad, "verify"))

    def test_preflight_requires_real_authenticated_native_service_user(self):
        baseline = self.actions.receipt("preflight", self.actions.request)
        for key, value in (("ready", False), ("status_code", 503), ("status_code", True),
                           ("service_user", "Administrator"), ("site", "other.example.test"),
                           ("native_uid", 0), ("response_sha256", "bad")):
            bad = copy.deepcopy(baseline)
            bad["detail"]["authenticated_identity"][key] = value
            self.denied(lambda: self.check(bad, "preflight"))
        bad = copy.deepcopy(baseline)
        bad["detail"]["authenticated_identity"] = None
        self.denied(lambda: self.check(bad, "preflight"))

    def test_preflight_and_final_require_current_worker_and_registration_proof(self):
        now = int(time.time())
        with patch.object(completion.time, "time", return_value=now):
            for mode in ("preflight", "verify"):
                baseline = self.actions.receipt(mode, self.actions.request)
                bad = copy.deepcopy(baseline)
                bad["detail"]["native_governance"] = None
                self.denied(lambda: self.check(bad, mode))
                bad = copy.deepcopy(baseline)
                bad["detail"]["native_governance"]["worker_observed_at_unix"] = (
                    now - release.ERP_WORKER_READBACK_MAX_AGE_SECONDS - 1)
                self.denied(lambda: self.check(bad, mode))

    def test_both_sites_final_configuration_and_all_old_containers_are_preserved(self):
        baseline = self.actions.receipt("preflight", self.actions.request)
        for site in ("erp.abit.ai", "megabuild.abit.ai"):
            bad = copy.deepcopy(baseline)
            bad["detail"]["site_config_sha256"][site] = "0"*64
            self.denied(lambda: self.check(bad, "preflight"))
        for role in baseline["detail"]["retained_original_app_containers"]:
            bad = copy.deepcopy(baseline)
            bad["detail"]["retained_original_app_containers"][role]["running"] = True
            self.denied(lambda: self.check(bad, "preflight"))

    def test_v1_and_four_rq_units_active_v2_inactive_without_pending_job(self):
        baseline = self.actions.receipt("preflight", self.actions.request)
        for name, row in baseline["detail"]["unit_states"].items():
            bad = copy.deepcopy(baseline)
            bad["detail"]["unit_states"][name]["ActiveState"] = (
                "active" if row["ActiveState"] == "inactive" else "inactive")
            self.denied(lambda: self.check(bad, "preflight"))
        for field, value in (("Job", "pending"), ("DropInPaths", "/unreviewed"),
                             ("ControlPID", "1234"), ("NeedDaemonReload", "yes")):
            bad = copy.deepcopy(baseline)
            bad["detail"]["unit_states"]["abit-erp-agentic-channel.service"][field] = value
            self.denied(lambda: self.check(bad, "preflight"))

    def test_native_guard206_proof_and_original_guard_backup_remain_required(self):
        baseline = self.actions.receipt("verify", self.actions.request)
        for key, value in (("host_verified", False), ("native_runtime_verified", False),
                           ("private_files_verified", 205), ("backend_id", "0"*64),
                           ("runtime_tree_manifest_sha256", "0"*64)):
            bad = copy.deepcopy(baseline)
            bad["detail"]["native_runtime"][key] = value
            self.denied(lambda: self.check(bad, "verify"))
        bad = copy.deepcopy(baseline)
        bad["detail"]["guard_backup"]["sha256"] = recovery.GUARD_AFTER_SHA
        self.denied(lambda: self.check(bad, "verify"))

class CompletionTransportTests(CompletionCase):
    def fixed(self):
        f = self.fixture
        actions = object.__new__(completion.FixedCompletionActions)
        actions.manifest, actions.original, actions.guest = f.manifest, f.original, f.guest
        actions.request = completion._delivered_request(f.manifest, f.authorize())
        actions.source_root, actions.read_only = f.source_root, False
        actions.route = SimpleNamespace(_ssh_argv=lambda command: ["fixture-ssh", command])
        return actions

    def route_hashes(self):
        return {
            completion.transport.SSH_CONFIG: self.fixture.manifest["ssh_config_sha256"],
            completion.transport.SSH_KNOWN_HOSTS: completion.transport.APPROVED_SSH_KNOWN_HOSTS_SHA256,
        }

    def test_transport_delivers_exact17_key_request_and_both_pinned_programs_over_stdin_only(self):
        actions = self.fixed()
        hashes = self.route_hashes()
        for mode, timeout in (("preflight", 900), ("complete", 2100), ("verify", 900)):
            with self.subTest(mode=mode), patch.object(
                    completion.transport, "_sha", side_effect=lambda path: hashes[path]),                     patch.object(completion.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stderr=b"", stdout=b"{}")) as run:
                self.assertEqual(actions.guest_call(mode, actions.request), {})
            run.assert_called_once()
            self.assertEqual(run.call_args.args, (["fixture-ssh", "sudo -n python3 -B -"],))
            self.assertEqual(run.call_args.kwargs["timeout"], timeout)
            payload = run.call_args.kwargs["input"]
            self.assertIn(base64.b64encode(canonical(actions.request)), payload)
            self.assertIn(b"predecessor_source=q", payload)
            self.assertEqual(len(actions.request), 17)
            self.assertNotIn(actions.request["authorization_sha256"],
                             " ".join(run.call_args.args[0]))

    def test_transport_timeout_and_nonzero_stderr_never_retry(self):
        actions, hashes = self.fixed(), self.route_hashes()
        with patch.object(completion.transport, "_sha", side_effect=lambda path: hashes[path]),                 patch.object(completion.subprocess, "run", side_effect=subprocess.TimeoutExpired(
                    ["fixture-ssh"], 2100)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                actions.guest_call("complete", actions.request)
        run.assert_called_once()
        for response in (
            SimpleNamespace(returncode=1, stderr=b"", stdout=b"{}"),
            SimpleNamespace(returncode=0, stderr=b"diagnostic", stdout=b"{}"),
            SimpleNamespace(returncode=0, stderr=b"", stdout=b"x"*262145),
            SimpleNamespace(returncode=0, stderr=b"", stdout=b'{"mode":1,"mode":2}'),
        ):
            with patch.object(completion.transport, "_sha", side_effect=lambda path: hashes[path]),                     patch.object(completion.subprocess, "run", return_value=response) as run:
                self.denied(lambda: actions.guest_call("complete", actions.request))
                run.assert_called_once()

    def test_readonly_adapter_and_request_match_prevent_effect_scope_substitution(self):
        actions = self.fixed()
        actions.read_only = True
        self.denied(lambda: actions.guest_call("complete", actions.request))
        actions.read_only = False
        bad = dict(actions.request, authorization_expires_at_unix=2**62)
        self.denied(lambda: actions.guest_call("complete", bad))
        for mode in ("recover", "install", "start:backend"):
            self.denied(lambda: actions.guest_call(mode, actions.request))

    def test_changed_predecessor_source_or_fixed_ssh_route_cannot_be_sent(self):
        actions = self.fixed()
        path = self.fixture.repository / completion.SOURCE_PATHS["recovery_operator"]
        raw = path.read_bytes()
        path.write_bytes(raw+b"\n")
        self.denied(lambda: actions.guest_call("complete", actions.request))
        path.write_bytes(raw)
        with patch.object(completion.transport, "_sha", return_value="0"*64):
            self.denied(lambda: actions.guest_call("complete", actions.request))

    def test_bootstrap_refuses_foreign_predecessor_and_never_calls_old_recovery(self):
        f = self.fixture
        program = (f.repository / completion.SOURCE_PATHS["completion_operator"]).read_bytes()
        prior = (f.repository / completion.SOURCE_PATHS["recovery_operator"]).read_bytes()
        request = completion._delivered_request(f.manifest, f.authorize())
        payload = completion._bootstrap(program, prior, request, "complete")
        self.assertIn(b"v=m.completion(", payload)
        self.assertNotIn(b"m.recovery(", payload)
        self.denied(lambda: completion._bootstrap(program, prior+b"\n", request, "complete"))
        self.denied(lambda: completion._bootstrap(program, prior, request, "recover"))

if __name__ == "__main__":
    unittest.main(verbosity=2)
