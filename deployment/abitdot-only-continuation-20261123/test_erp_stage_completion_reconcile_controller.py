"""Regressions for separately authorized read-only reconciliation.

Real isolated Git history and Ed25519 envelopes exercise both authorities.
Remote observations are simulated; the pure certificate boundary is exercised
with complete source/report fixtures and independently derived hashes. No production connection, signing key, guest effect or Azure call
is used.
"""
from __future__ import annotations

import base64
import copy
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

reconcile = load_module("isolated_completion_reconciliation",
                       HERE / "erp_stage_completion_reconcile_controller.py")
fixtures = load_module("isolated_reconciliation_completion_fixture",
                      HERE / "test_erp_stage_completion_controller.py")
fixtures.completion = reconcile.completion
fixtures.recovery = reconcile.recovery
fixtures.release = reconcile.release
fixtures.old_fixtures.recovery = reconcile.recovery
completion, release = reconcile.completion, reconcile.release

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()

def digest(value):
    return hashlib.sha256(value).hexdigest()

def private_write(path, data):
    path.write_bytes(data)
    path.chmod(0o600)

class FakeReadOnlyActions:
    def __init__(self, case):
        self.case = case
        self.manifest = copy.deepcopy(case.manifest)
        self.historical = copy.deepcopy(case.context)
        self.read_only = True
        self.calls = []
        self.primary_reads = 0
        self.fail_transport = self.fail_postcheck = False
        self.primary_failure_at = None
        self.alter = self.after_guest = None
        self.postcheck_input = None

    def read_primary(self):
        self.primary_reads += 1
        value = copy.deepcopy(self.manifest["old_primary_identity"])
        if self.primary_failure_at == self.primary_reads:
            value["pid"] += 1
        return value

    def verify_guest(self):
        self.calls.append("verify")
        if self.fail_transport:
            raise TimeoutError("private-token-must-never-be-printed")
        value = copy.deepcopy(self.case.raw)
        value["detail"]["native_governance"]["worker_observed_at_unix"] = int(time.time())
        if self.alter:
            self.alter(value)
        if self.after_guest:
            self.after_guest()
        return value

    def postcheck(self, raw_detail):
        self.calls.append("postcheck")
        self.postcheck_input = copy.deepcopy(raw_detail)
        if self.fail_postcheck:
            raise RuntimeError("private-postcheck-body")
        if raw_detail["container_roles"]["frontend"]["host_sha256"] != self.case.current_host_sha:
            raise AssertionError("postcheck received a normalized identity rather than raw Docker evidence")
        return {
            "passed": True, "old_primary_identity_preserved": True,
            "old_primary_identity": copy.deepcopy(self.manifest["old_primary_identity"]),
            "work_submitted": False, "runtime_changes_requested": False,
            "guest_file_writes_requested": False, "v2_activation_performed": False,
            "original_stage_confirmed": False, "v1_registration_proven": False,
            "production_acceptance_proven": False,
        }

class ReconciliationCase(fixtures.CompletionCase):
    def setUp(self):
        super().setUp()
        f = self.fixture
        # Created-state comparison uses False; the observed running state is None.
        # The signed original fixture already pins its complete running HostConfig.
        # Source-execution certificate tests below exercise the reverse-hash proof.
        self.before_host = {"NetworkMode": "fixture-network", "OomKillDisable": False,
                            "Memory": 536870912, "PortBindings": {"8080/tcp": []}}
        self.current_host = dict(self.before_host, OomKillDisable=None)
        self.old_host_sha = digest(canonical(self.before_host))
        self.current_host_sha = f.guest["containers"]["frontend"]["host_sha256"]
        f.terminal_value["guest"]["containers"]["frontend"]["identity"]["host_sha256"] = self.old_host_sha
        f.final_detail["container_roles"]["frontend"]["host_sha256"] = self.old_host_sha
        private_write(f.terminal_path, canonical(f.terminal_value))
        terminal_sha = digest(f.terminal_path.read_bytes())
        f.prior["terminal_evidence"]["sha256"] = terminal_sha
        f.request["terminal_evidence_sha256"] = terminal_sha
        f.manifest["prior_recovery"] = copy.deepcopy(f.prior)
        f.manifest["guest_request"] = copy.deepcopy(f.request)
        self.stack.enter_context(patch.object(completion, "TERMINAL_SHA", terminal_sha))
        f.reseal_manifest()

        self.historical_commit = f.commit
        old_auth = f.authorize()
        self.old_request = completion._delivered_request(f.manifest, old_auth)
        old_actions = fixtures.FakeCompletionActions(f)
        self.before = old_actions.receipt("preflight", self.old_request)
        self.before["detail"]["native_governance"]["worker_observed_at_unix"] = f.now
        self.before_path = f.receipts_dir / (completion.COMPLETION_COMMAND + ".completion-preflight.guest.json")
        private_write(self.before_path, canonical(self.before) + b"\n")
        opened_ns = (f.now + 5) * 1_000_000_000
        self.old_rows = [
            {"phase": "opened", "manifest_sha256": f.manifest_sha, "commit": f.commit,
             "release_id": f.release_id, "at_ns": opened_ns},
            {"phase": "completion_authorized", "completion_command_id": f.completion_command_id,
             "approval_sha256": old_auth["envelope_sha256"]["release_approval"],
             "request_sha256": digest(canonical(self.old_request)),
             "evidence_envelope_sha256": old_auth["envelope_sha256"],
             "prior_recovery_journal_sha256": f.prior["host_journal"]["sha256"],
             "prior_recovery_intent_sha256": f.prior_intent_sha, "at_ns": opened_ns + 1},
            {"phase": "completion_preflight_verified", "completion_command_id": f.completion_command_id,
             "saved_receipt_sha256": digest(self.before_path.read_bytes()),
             "guest_receipt_sha256": digest(canonical(self.before)),
             "proof_verified_at_unix": f.now + 5, "at_ns": opened_ns + 2},
            {"phase": "completion_intent", "completion_command_id": f.completion_command_id,
             "at_ns": opened_ns + 3},
            {"phase": "held_for_operator_reconciliation", "reason": "ReleaseBlocked",
             "at_ns": opened_ns + 4},
        ]
        self.old_journal = f.receipts_dir / (f.completion_command_id + ".erp-stage-completion.journal.jsonl")
        private_write(self.old_journal, b"".join(canonical(row) + b"\n" for row in self.old_rows))
        self.old_journal_sha = digest(self.old_journal.read_bytes())
        self.intent_sha = digest(b"fixture-confirmed-completion05-intent")
        self.raw = old_actions.receipt("verify", self.old_request)
        self.raw["completion_intent_sha256"] = self.intent_sha
        self.raw["detail"]["container_roles"]["frontend"]["host_sha256"] = self.current_host_sha
        self.historical = {
            "source_commit": self.historical_commit,
            "host_manifest": {"path": str(f.manifest_path), "sha256": f.manifest_sha},
            "host_journal": {"path": str(self.old_journal), "sha256": self.old_journal_sha},
            "saved_preflight": {"path": str(self.before_path), "sha256": digest(self.before_path.read_bytes())},
            "approval_sha256": old_auth["envelope_sha256"]["release_approval"],
            "request_sha256": digest(canonical(self.old_request)),
            "guest_intent_sha256": self.intent_sha,
            "envelope_sha256": copy.deepcopy(old_auth["envelope_sha256"]),
            "source_sha256": copy.deepcopy(f.source_hashes),
        }
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_COMMIT", self.historical_commit))
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_JOURNAL_SHA", self.old_journal_sha))
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_MANIFEST_SHA", f.manifest_sha))
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_APPROVAL_SHA", old_auth["envelope_sha256"]["release_approval"]))
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_REQUEST_SHA", self.historical["request_sha256"]))
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_PREFLIGHT_SHA", self.historical["saved_preflight"]["sha256"]))
        self.stack.enter_context(patch.object(reconcile, "CONFIRMED_COMPLETION_INTENT_SHA", self.intent_sha))
        self.stack.enter_context(patch.object(reconcile, "HISTORICAL_FRONTEND_HOST_SHA", self.old_host_sha))
        self.stack.enter_context(patch.object(reconcile, "CURRENT_FRONTEND_HOST_SHA", self.current_host_sha))
        self.stack.enter_context(patch.object(reconcile, "DRAFT_OPERATIONAL_BLOCK", False))

        relative = reconcile.SOURCE_PATHS["reconciliation_controller"]
        target = f.repository / relative
        # Parent directories already exist in the inherited isolated repository.
        shutil.copyfile(HERE / "erp_stage_completion_reconcile_controller.py", target)
        target.chmod(0o644)
        f.old.base.git("add", ".")
        self.commit = f.old.base.commit_source()
        source_hashes = {
            name: digest((f.repository / path).read_bytes())
            for name, path in reconcile.SOURCE_PATHS.items()
        }
        prefix = "erp-stage-reconciliation-" + reconcile.RECONCILIATION_COMMAND
        self.probe_path = f.receipts_dir / (prefix + ".normalization-probe.py")
        self.report_path = f.receipts_dir / (prefix + ".normalization-report.json")
        private_write(self.probe_path, b"# isolated source-execution boundary fixture\n")
        private_write(self.report_path, canonical({"fixture": "authenticated source execution"}))
        self.certificate = {
            "schema": reconcile.CERTIFICATE_SCHEMA,
            "release_id": f.release_id, "completion_command_id": f.completion_command_id,
            "frontend_container_id": f.frontend_id,
            "completion_manifest_sha256": f.manifest_sha,
            "completion_journal_sha256": self.old_journal_sha,
            "saved_preflight_sha256": digest(self.before_path.read_bytes()),
            "completion_request_sha256": digest(canonical(self.old_request)),
            "completion_intent_sha256": self.intent_sha,
            "historical_terminal_sha256": terminal_sha,
            "probe_source": {"path": str(self.probe_path), "sha256": digest(self.probe_path.read_bytes())},
            "raw_report": {"path": str(self.report_path), "sha256": digest(self.report_path.read_bytes())},
            "observed_at_unix": f.now + 6, "read_only": True,
            "field": "HostConfig.OomKillDisable", "observed_value": None, "comparison_value": False,
            "current_host_sha256": self.current_host_sha, "historical_host_sha256": self.old_host_sha,
            "canonicalization": "sha256-json-sorted-compact-utf8",
            "stable_observation": True, "protected_state_unchanged": True,
            "confirmed_completion_intent": True,
        }
        self.certificate_path = f.receipts_dir / (
            "erp-stage-reconciliation-" + reconcile.RECONCILIATION_COMMAND + ".normalization.json")
        private_write(self.certificate_path, canonical(self.certificate))
        self.manifest = {
            "schema": reconcile.SCHEMA, "purpose": reconcile.PURPOSE, "read_only": True,
            "ready_for_reconciliation": True, "ready_for_production": False,
            "release_id": f.release_id, "command_id": f.command_id,
            "recovery_command_id": f.recovery_command_id, "completion_command_id": f.completion_command_id,
            "reconciliation_command_id": reconcile.RECONCILIATION_COMMAND,
            "worktree": {"head": self.commit, "dirty": False},
            "source_sha256": source_hashes, "reconciliation_ci_sha256": digest(b"new-readonly-ci-artifact"),
            "historical_completion": copy.deepcopy(self.historical),
            "normalization_certificate": {
                "path": str(self.certificate_path), "sha256": digest(self.certificate_path.read_bytes())},
        }
        for key in reconcile.LINEAGE_FIELDS:
            self.manifest[key] = copy.deepcopy(f.manifest[key])
        self.receipts = {}
        self.write_manifest()
        for role in reconcile.ROLES:
            row = copy.deepcopy(f.receipts[role])
            row.update(schema=reconcile.RECEIPT_SCHEMA, purpose=reconcile.PURPOSE,
                manifest_sha256=self.manifest_sha, commit=self.commit,
                reconciliation_command_id=reconcile.RECONCILIATION_COMMAND,
                issued_at_unix=f.now - 5, expires_at_unix=f.now + 1800,
                normalization_probe_source_sha256=self.certificate["probe_source"]["sha256"],
                normalization_raw_report_sha256=self.certificate["raw_report"]["sha256"],
                **reconcile._common_receipt_fields(self.manifest))
            row.update({name: False for name in reconcile.PERMISSION_KEYS})
            self.receipts[role] = row
        self.receipts["operator_recovery"].update(
            mutation_scope=reconcile.PURPOSE, historical_authority_verified=True,
            original_journals_preserved=True)
        self.receipts["backup"].update(historical_backup_authority_verified=True)
        self.receipts["independent_review"].update(
            read_only_scope_reviewed=True, normalization_proof_reviewed=True,
            historical_authority_reviewed=True, raw_evidence_preserved=True)
        self.receipts["azure_ci"].update(
            source_commit=self.commit, artifact_sha256=self.manifest["reconciliation_ci_sha256"],
            erp_completion_reconciliation_tests_passed=True,
            reconciliation_source_sha256=copy.deepcopy(source_hashes))
        self.receipts["qa"]["artifact_sha256"] = self.manifest["reconciliation_ci_sha256"]
        self.seal_all()
        self.context = reconcile._load_historical_context(
            self.manifest, f.receipts_dir, f.trust_dir, f.source_root)
        self.authority = self.authorize()
        self.certified = copy.deepcopy(self.certificate)
        self.certified["_inspection"] = {
            "frontend_identity": copy.deepcopy(self.raw["detail"]["container_roles"]["frontend"]),
            "retained_original_identity": copy.deepcopy(
                self.raw["detail"]["retained_original_app_containers"]["frontend"]),
            "signed_original_host_sha256": self.current_host_sha,
            "full_hostconfig_equals_retained_original": True,
            "remote_probe_source_sha256": reconcile.AUTHENTICATED_REMOTE_SOURCE_SHA256,
        }
        self.actions = FakeReadOnlyActions(self)
        self.unchanged_calls = 0
        self.protected = {path: path.read_bytes() for path in (
            *f.prior_paths, f.manifest_path, self.before_path, self.old_journal,
            *(f.receipt_path(role) for role in completion.ROLES))}
        # The edited terminal fixture is now an immutable historical baseline.
        self.protected[f.terminal_path] = f.terminal_path.read_bytes()

    def write_manifest(self):
        raw = canonical(self.manifest)
        self.manifest_sha = digest(raw)
        self.manifest_path = self.fixture.receipts_dir / (
            "erp-stage-reconciliation-" + reconcile.RECONCILIATION_COMMAND
            + "-" + self.manifest_sha + ".manifest.json")
        private_write(self.manifest_path, raw)

    def seal(self, role, key=None):
        raw = canonical({"receipt": self.receipts[role], "signature": base64.b64encode(
            (key or self.fixture.keys[role]).sign(canonical(self.receipts[role]))).decode()})
        path = reconcile._receipt_path(self.fixture.receipts_dir, reconcile.RECONCILIATION_COMMAND, role)
        private_write(path, raw)
        return digest(raw)

    def seal_all(self):
        hashes = {}
        for role in reconcile.ROLES:
            if role == "release_approval":
                self.receipts[role]["evidence_envelope_sha256"] = dict(hashes)
            hashes[role] = self.seal(role)
        return hashes

    def authorize(self, now=None):
        f = self.fixture
        return reconcile.verify_reconciliation_authorization(
            self.manifest, self.manifest_sha, self.commit, f.receipts_dir, f.trust_dir,
            historical=self.context if hasattr(self, "context") else {
                "authority": f.authorize()},
            certificate=self.certificate, now=f.now if now is None else now)

    def load_new(self):
        return reconcile.load_reconciliation_manifest(
            self.manifest_path, self.manifest_sha, self.fixture.source_root)

    def unchanged(self):
        self.unchanged_calls += 1
        for path, raw in self.protected.items():
            if path.read_bytes() != raw:
                raise AssertionError("historical bytes changed")

    def run_readonly(self):
        return reconcile._run_readonly(self.manifest, self.manifest_sha, self.commit,
            self.authority, self.context, self.certified, self.actions, self.unchanged)

    def require_held(self, value):
        self.assertEqual(value["status"], "held")
        self.assertFalse(value["reconciliation_verified"])
        self.assertFalse(value["postdeployment_verified"])
        self.assert_no_effect_claims(value)

    def assert_no_effect_claims(self, value):
        for key in ("mutation_dispatched", "mutation_outcome_unknown", "mutation_performed",
                    "prefix_replayed", "migration_replayed", "original_journals_modified",
                    "v2_activation_performed", "original_completion_acknowledged",
                    "original_stage_confirmed", "prior_recovery_confirmed",
                    "production_acceptance_proven", "v1_registration_proven",
                    "automatic_retry_permitted"):
            self.assertIs(value[key], False)
        self.assertIs(value["read_only"], True)

class ReconciliationAuthorityTests(ReconciliationCase):
    def test_six_new_signatures_are_distinct_from_historical05(self):
        actual = self.authorize()
        self.assertEqual(set(actual["receipts"]), set(reconcile.ROLES))
        self.assertNotEqual(actual["envelope_sha256"], self.context["authority"]["envelope_sha256"])
        self.assertEqual(actual["receipts"]["operator_recovery"]["permitted_effects"], [])
        self.unchanged()

    def test_historical05_receipts_cannot_replace_new_scope(self):
        role = "operator_recovery"
        target = reconcile._receipt_path(self.fixture.receipts_dir, reconcile.RECONCILIATION_COMMAND, role)
        private_write(target, self.fixture.receipt_path(role).read_bytes())
        self.denied(self.authorize)

    def test_missing_new_role_has_no_historical_fallback(self):
        for role in reconcile.ROLES:
            with self.subTest(role=role):
                path = reconcile._receipt_path(self.fixture.receipts_dir, reconcile.RECONCILIATION_COMMAND, role)
                raw = path.read_bytes()
                path.unlink()
                self.denied(self.authorize)
                private_write(path, raw)

    def test_new_signature_tampering_is_rejected(self):
        path = reconcile._receipt_path(self.fixture.receipts_dir, reconcile.RECONCILIATION_COMMAND, "qa")
        value = json.loads(path.read_bytes())
        value["receipt"]["artifact_sha256"] = "f" * 64
        private_write(path, canonical(value))
        self.denied(self.authorize)

    def test_each_effect_permission_must_be_exact_false(self):
        for key in reconcile.PERMISSION_KEYS:
            for value in (True, 0, None):
                with self.subTest(key=key, value=value):
                    self.receipts["operator_recovery"][key] = value
                    self.seal_all()
                    self.denied(self.authorize)
            self.receipts["operator_recovery"][key] = False
        self.seal_all()

    def test_start_effect_cannot_be_added_to_new_receipt(self):
        self.receipts["operator_recovery"]["permitted_effects"] = ["start:frontend"]
        self.seal_all()
        self.denied(self.authorize)

    def test_current_ci_source_and_artifact_are_not_historical_authority(self):
        for key, value in (
            ("source_commit", self.historical_commit),
            ("artifact_sha256", self.fixture.ci_sha),
            ("reconciliation_source_sha256", self.fixture.source_hashes),
            ("erp_completion_reconciliation_tests_passed", False),
        ):
            with self.subTest(key=key):
                old = self.receipts["azure_ci"].get(key)
                self.receipts["azure_ci"][key] = value
                self.seal_all()
                self.denied(self.authorize)
                self.receipts["azure_ci"][key] = old
        self.seal_all()

    def test_release_approval_binds_raw_first_five_envelopes(self):
        self.receipts["qa"]["fixture_note"] = "different signed envelope"
        self.seal("qa")
        self.denied(self.authorize)

    def test_human_independence_cannot_be_invented(self):
        for role in ("independent_review", "qa", "release_approval"):
            with self.subTest(role=role):
                self.receipts[role]["independent_human_review_claimed"] = True
                self.seal_all()
                self.denied(self.authorize)
                self.receipts[role]["independent_human_review_claimed"] = False
        self.seal_all()

    def test_each_new_role_requires_fresh_strict_integer_expiry(self):
        for role in reconcile.ROLES:
            original = self.receipts[role]["expires_at_unix"]
            for expiry in (self.fixture.now, True, "9999999999"):
                with self.subTest(role=role, expiry=expiry):
                    self.receipts[role]["expires_at_unix"] = expiry
                    self.seal_all()
                    self.denied(self.authorize)
            self.receipts[role]["expires_at_unix"] = original
        self.seal_all()

    def test_source_and_report_pins_are_signed_by_every_new_role(self):
        for role in reconcile.ROLES:
            with self.subTest(role=role):
                original = self.receipts[role]["normalization_raw_report_sha256"]
                self.receipts[role]["normalization_raw_report_sha256"] = "1" * 64
                self.seal_all()
                self.denied(self.authorize)
                self.receipts[role]["normalization_raw_report_sha256"] = original
        self.seal_all()

    def test_distinct_role_names_cannot_share_one_public_identity(self):
        target, source = "qa", "independent_review"
        public_path = self.fixture.trust_dir / (target + ".pem")
        source_public = (self.fixture.trust_dir / (source + ".pem")).read_bytes()
        private_write(public_path, source_public)
        pins = dict(release.APPROVED_RECEIPT_KEY_SHA256)
        pins[target] = digest(source_public)
        self.fixture.keys[target] = self.fixture.keys[source]
        self.seal_all()
        with patch.object(release, "APPROVED_RECEIPT_KEY_SHA256", pins):
            self.denied(self.authorize)

    def test_no_cross_command_or_path_receipt_lookup(self):
        for command in ("../" + reconcile.RECONCILIATION_COMMAND, completion.COMPLETION_COMMAND,
                        "ORCH21-ERP-RECONCILE-20261205-06",
                        "ORCH21-ERP-RECONCILE-20261205-07",
                        reconcile.RECONCILIATION_COMMAND + "-OTHER"):
            self.denied(lambda command=command: reconcile._receipt_path(
                self.fixture.receipts_dir, command, "release_approval"))
        self.denied(lambda: reconcile._receipt_path(
            self.fixture.receipts_dir, reconcile.RECONCILIATION_COMMAND, "unknown"))

class ReconciliationHistoryTests(ReconciliationCase):
    def test_current_new_head_and_historical05_are_verified_separately(self):
        value, digest_value, commit = self.load_new()
        self.assertEqual(value, self.manifest)
        self.assertEqual(digest_value, self.manifest_sha)
        self.assertEqual(commit, self.commit)
        self.assertNotEqual(self.commit, self.historical_commit)
        # The unchanged old current-HEAD loader still rejects this new checkout.
        self.denied(lambda: completion.load_completion_manifest(
            self.fixture.manifest_path, self.fixture.manifest_sha, self.fixture.source_root))
        historical = reconcile._load_historical_context(
            self.manifest, self.fixture.receipts_dir, self.fixture.trust_dir, self.fixture.source_root)
        self.assertEqual(historical["request"], self.old_request)

    def test_historical05_expiry_does_not_rewrite_original_request(self):
        later = self.fixture.now + 4000
        for row in self.receipts.values():
            row.update(issued_at_unix=later - 5, expires_at_unix=later + 1800)
        self.seal_all()
        with patch.object(reconcile.time, "time", return_value=later):
            historical = reconcile._load_historical_context(
                self.manifest, self.fixture.receipts_dir, self.fixture.trust_dir, self.fixture.source_root)
            self.assertEqual(historical["request"], self.old_request)
            self.assertLess(historical["request"]["authorization_expires_at_unix"], later)
            self.assertEqual(set(self.authorize(now=later)["receipts"]), set(reconcile.ROLES))
        self.unchanged()

    def test_changed_historical_journal_is_rejected(self):
        self.old_journal.write_bytes(self.old_journal.read_bytes() + b"\n")
        self.denied(lambda: reconcile._load_historical_context(
            self.manifest, self.fixture.receipts_dir, self.fixture.trust_dir, self.fixture.source_root))

    def test_changed_saved_preflight_bytes_are_rejected(self):
        self.before_path.write_bytes(self.before_path.read_bytes() + b" ")
        self.denied(lambda: reconcile._load_historical_context(
            self.manifest, self.fixture.receipts_dir, self.fixture.trust_dir, self.fixture.source_root))

    def test_historical_authority_cannot_be_resealed_under_new_bytes(self):
        self.fixture.receipts["qa"]["new_annotation"] = "still signed but different original envelope"
        self.fixture.seal_all()
        self.denied(lambda: reconcile._load_historical_context(
            self.manifest, self.fixture.receipts_dir, self.fixture.trust_dir, self.fixture.source_root))

    def test_historical_helper_change_cannot_be_blessed_by_new_head(self):
        relative = completion.SOURCE_PATHS["completion_operator"]
        target = self.fixture.repository / relative
        target.write_bytes(target.read_bytes() + b"\n# unexpected change\n")
        self.fixture.old.base.git("add", ".")
        changed_commit = self.fixture.old.base.commit_source()
        altered = copy.deepcopy(self.manifest)
        altered["worktree"]["head"] = changed_commit
        altered["source_sha256"]["completion_operator"] = digest(target.read_bytes())
        self.denied(lambda: reconcile._verify_current_source(altered, self.fixture.source_root))

    def test_manifest_references_cannot_escape_protected_directory(self):
        altered = copy.deepcopy(self.manifest)
        altered["historical_completion"]["saved_preflight"]["path"] = "/tmp/foreign.json"
        self.denied(lambda: reconcile._manifest_shape(
            altered, self.manifest_sha, self.fixture.receipts_dir))

    def test_manifest_cannot_add_new_effect_or_use_old_filename(self):
        altered = copy.deepcopy(self.manifest)
        altered["guest_request"] = {"mode": "complete"}
        self.denied(lambda: reconcile._manifest_shape(
            altered, self.manifest_sha, self.fixture.receipts_dir))
        old_name = self.fixture.receipts_dir / ("erp-stage-reconciliation-" +
                                               reconcile.RECONCILIATION_COMMAND + ".manifest.json")
        private_write(old_name, canonical(self.manifest))
        self.denied(lambda: reconcile.load_reconciliation_manifest(
            old_name, self.manifest_sha, self.fixture.source_root))

    def test_draft_operational_guard_is_independent_of_manifest_validity(self):
        with patch.object(reconcile, "DRAFT_OPERATIONAL_BLOCK", True):
            self.denied(self.load_new)
            self.denied(lambda: reconcile.main([]))

class ReconciliationNormalizationTests(ReconciliationCase):
    def test_single_field_comparison_view_preserves_raw_evidence(self):
        raw_bytes = canonical(self.raw)
        view, proof = reconcile._normalization_view(self.raw, self.context, self.certified)
        self.assertEqual(canonical(self.raw), raw_bytes)
        self.assertEqual(proof["raw_receipt_sha256"], digest(raw_bytes))
        self.assertNotEqual(proof["raw_receipt_sha256"], proof["validation_view_sha256"])
        restored = copy.deepcopy(view)
        restored["detail"]["container_roles"]["frontend"]["host_sha256"] = self.current_host_sha
        self.assertEqual(canonical(restored), raw_bytes)
        completion._confirm_guest(view, self.fixture.manifest, self.old_request,
                                  self.fixture.original, self.fixture.guest, "verify")
        completion._inventory_equal(self.before, view)

    def test_unchanged_old_validator_still_rejects_raw_hash_mismatch(self):
        self.denied(lambda: completion._confirm_guest(
            self.raw, self.fixture.manifest, self.old_request,
            self.fixture.original, self.fixture.guest, "verify"))
        self.denied(lambda: completion._inventory_equal(self.before, self.raw))

    def test_unreviewed_current_host_hash_is_rejected(self):
        changed = copy.deepcopy(self.raw)
        changed["detail"]["container_roles"]["frontend"]["host_sha256"] = digest(b"other-host-config")
        self.denied(lambda: reconcile._normalization_view(changed, self.context, self.certified))

    def test_both_historical_hashes_must_match_the_reverse_proof(self):
        for branch in ("before", "terminal"):
            context = copy.deepcopy(self.context)
            row = (context["before"]["detail"]["container_roles"]["frontend"] if branch == "before"
                   else context["terminal"]["guest"]["containers"]["frontend"]["identity"])
            row["host_sha256"] = "3" * 64
            self.denied(lambda context=context: reconcile._normalization_view(
                self.raw, context, self.certified))

    def test_wrong_falsey_types_field_and_unchanged_hash_are_rejected(self):
        for key, value in (
            ("observed_value", 0), ("observed_value", False), ("comparison_value", None),
            ("comparison_value", 0),
            ("field", "HostConfig.Memory"), ("current_host_sha256", self.old_host_sha),
            ("read_only", 1), ("stable_observation", False),
        ):
            with self.subTest(key=key, value=value):
                altered = copy.deepcopy(self.certificate)
                altered[key] = value
                self.denied(lambda altered=altered: reconcile._certificate_shape(altered, self.manifest))

    def test_another_frontend_identity_change_is_not_normalized(self):
        for key, value in (
            ("config_sha256", "4" * 64), ("image", "sha256:" + "5" * 64),
            ("id", "6" * 64), ("network", "different-network"),
            ("mounts", ["unexpected-mount"]), ("running", False),
        ):
            with self.subTest(key=key):
                self.actions.alter = lambda raw, key=key, value=value: raw["detail"]["container_roles"]["frontend"].__setitem__(key, value)
                self.require_held(self.run_readonly())
                self.assertNotIn("postcheck", self.actions.calls)
                self.actions.calls.clear()

    def test_other_container_hash_changes_remain_rejected(self):
        self.actions.alter = lambda raw: raw["detail"]["container_roles"]["backend"].__setitem__(
            "host_sha256", "7" * 64)
        self.require_held(self.run_readonly())
        self.assertEqual(self.actions.calls, ["verify"])

    def test_only_confirmed_exact05_intent_can_be_normalized(self):
        for key, value in (
            ("completion_intent_sha256", "8" * 64), ("request_sha256", "9" * 64),
            ("phase", "after:start:frontend"), ("completion_confirmed", False), ("mode", "complete"),
        ):
            with self.subTest(key=key):
                raw = copy.deepcopy(self.raw)
                raw[key] = value
                self.denied(lambda raw=raw: reconcile._normalization_view(raw, self.context, self.certified))

    def test_stale_current_worker_and_missing_native_registration_still_fail(self):
        now = int(time.time())
        with patch.object(reconcile.time, "time", return_value=now):
            self.actions.alter = lambda raw: raw["detail"]["native_governance"].__setitem__(
                "worker_observed_at_unix", now - release.ERP_WORKER_READBACK_MAX_AGE_SECONDS - 1)
            self.require_held(self.run_readonly())
        self.actions.calls.clear()
        self.actions.alter = lambda raw: raw["detail"]["native_governance"].__setitem__(
            "request_queue_registered", False)
        self.require_held(self.run_readonly())
        self.assertNotIn("postcheck", self.actions.calls)

    def test_metadata_and_source_inventory_guards_are_unchanged(self):
        for branch, key, value in (
            ("metadata_preservation", "protected_row_count", 78),
            ("metadata_preservation", "orphan_scope_verified", False),
            ("source_inventory", "source_file_count", 268),
        ):
            self.actions.alter = lambda raw, branch=branch, key=key, value=value: raw["detail"][branch].__setitem__(key, value)
            self.require_held(self.run_readonly())
            self.assertNotIn("postcheck", self.actions.calls)
            self.actions.calls.clear()

    def test_authenticated_report_adapter_is_not_a_self_attested_boolean(self):
        # A signed wrapper cannot replace the exact reviewed source/report proof.
        self.denied(lambda: reconcile._load_certificate(self.manifest, self.fixture.receipts_dir))
        altered = copy.deepcopy(self.certificate)
        altered["_inspection"] = self.certified["_inspection"]
        self.denied(lambda: reconcile._certificate_shape(altered, self.manifest))

class ReconciliationReadOnlyFlowTests(ReconciliationCase):
    def test_positive_flow_returns_raw_receipt_and_raw_postcheck_identity(self):
        value = self.run_readonly()
        self.assertEqual(value["status"], "verified")
        self.assertIs(value["reconciliation_verified"], True)
        self.assertIs(value["guest_completion_confirmed"], True)
        self.assertEqual(self.actions.calls, ["verify", "postcheck"])
        self.assertEqual(value["guest_receipt"]["detail"]["container_roles"]["frontend"]["host_sha256"],
                         self.current_host_sha)
        self.assertEqual(self.actions.postcheck_input, value["guest_receipt"]["detail"])
        self.assertEqual(value["guest_receipt_sha256"], digest(canonical(value["guest_receipt"])))
        self.assertEqual(value["historical_journal_sha256"], self.old_journal_sha)
        self.assertEqual(value["historical_saved_preflight_sha256"], self.historical["saved_preflight"]["sha256"])
        self.assertEqual(value["normalization_certificate_sha256"], self.manifest["normalization_certificate"]["sha256"])
        self.assert_no_effect_claims(value)
        self.unchanged()

    def test_expired_new_authority_stops_before_any_guest_read(self):
        for row in self.authority["receipts"].values():
            row["expires_at_unix"] = int(time.time()) - 1
        value = self.run_readonly()
        self.require_held(value)
        self.assertEqual(self.actions.calls, [])
        self.assertIsNone(value["guest_receipt"])

    def test_new_authority_expiry_after_guest_stops_postcheck(self):
        def expire():
            for row in self.authority["receipts"].values():
                row["expires_at_unix"] = int(time.time()) - 1
        self.actions.after_guest = expire
        value = self.run_readonly()
        self.require_held(value)
        self.assertEqual(self.actions.calls, ["verify"])
        self.assertTrue(value["guest_completion_confirmed"])
        self.unchanged()

    def test_transport_failure_is_bound_held_without_retry_or_fabricated_receipt(self):
        self.actions.fail_transport = True
        value = self.run_readonly()
        self.require_held(value)
        self.assertEqual(self.actions.calls, ["verify"])
        self.assertIsNone(value["guest_receipt"])
        self.assertIsNone(value["guest_receipt_sha256"])
        self.assertNotIn("private-token", json.dumps(value))
        self.unchanged()

    def test_bound_guest_held_is_retained_without_normalization_or_postcheck(self):
        def held(raw):
            raw.update(status="held", phase="before:start:frontend", ready=False,
                       completion_confirmed=False, detail={"check_code": "ORIGINAL_COMPLETION_HELD"})
        self.actions.alter = held
        value = self.run_readonly()
        self.require_held(value)
        self.assertEqual(value["guest_receipt"]["detail"]["check_code"], "ORIGINAL_COMPLETION_HELD")
        self.assertIsNone(value["normalization_proof"])
        self.assertEqual(self.actions.calls, ["verify"])
        self.unchanged()

    def test_malformed_guest_held_is_not_accepted_as_bound(self):
        def bad(raw):
            raw.update(status="held", phase="confirmed", ready=False,
                       completion_confirmed=False, request_sha256="0" * 64,
                       detail={"check_code": "UNBOUND"})
        self.actions.alter = bad
        value = self.run_readonly()
        self.require_held(value)
        self.assertIsNotNone(value["host_failure"])
        self.assertEqual(self.actions.calls, ["verify"])

    def test_core_change_before_read_stops_all_guest_operations(self):
        self.actions.primary_failure_at = 1
        value = self.run_readonly()
        self.require_held(value)
        self.assertEqual(self.actions.calls, [])

    def test_core_change_after_read_blocks_postcheck(self):
        self.actions.primary_failure_at = 2
        value = self.run_readonly()
        self.require_held(value)
        self.assertEqual(self.actions.calls, ["verify"])

    def test_postcheck_failure_keeps_guest_confirmation_separate_from_acceptance(self):
        self.actions.fail_postcheck = True
        value = self.run_readonly()
        self.require_held(value)
        self.assertTrue(value["guest_completion_confirmed"])
        self.assertEqual(value["guest_receipt"]["status"], "confirmed")
        self.assertNotIn("private-postcheck-body", json.dumps(value))
        self.unchanged()

    def test_changed_history_at_final_readback_prevents_acceptance(self):
        def changed():
            raise ReconciliationBlockedForFixture("immutable history no longer matches")
        value = reconcile._run_readonly(self.manifest, self.manifest_sha, self.commit,
            self.authority, self.context, self.certified, self.actions, changed)
        self.require_held(value)
        self.assertTrue(value["guest_completion_confirmed"])
        self.assertEqual(self.actions.calls, ["verify", "postcheck"])

    def test_wrapper_uses_old_readonly_actions_without_changing_old_global(self):
        sentinel = completion.APPROVED_COMPLETION
        fake = Mock()
        fake.read_primary.return_value = copy.deepcopy(self.manifest["old_primary_identity"])
        with patch.object(completion, "FixedCompletionActions", return_value=fake) as factory:
            actions = reconcile.FixedReadonlyReconciliationActions(
                self.manifest, self.context, self.fixture.source_root)
            actions.verify_guest()
            fake.guest_call.assert_called_once_with("verify", self.old_request)
            self.assertTrue(factory.call_args.kwargs["read_only"])
            self.assertFalse(hasattr(actions, "guest_call"))
            self.assertFalse(hasattr(actions, "complete"))
            self.assertFalse(hasattr(actions, "write_journal"))
        self.assertIs(completion.APPROVED_COMPLETION, sentinel)
        self.unchanged()

    def test_long_postcheck_and_history_reads_do_not_refresh_guest_proof_time(self):
        captured = self.fixture.now + 10
        clock = [captured]
        original_postcheck = self.actions.postcheck
        def slow_postcheck(raw):
            clock[0] += 600
            return original_postcheck(raw)
        def slow_history():
            clock[0] += 60
            self.unchanged()
        self.actions.postcheck = slow_postcheck
        with patch.object(reconcile.time, "time", side_effect=lambda: clock[0]):
            value = reconcile._run_readonly(self.manifest, self.manifest_sha, self.commit,
                self.authority, self.context, self.certified, self.actions, slow_history)
        self.assertEqual(value["status"], "verified")
        self.assertEqual(value["guest_proof_verified_at_unix"], captured)
        self.assertEqual(value["normalization_proof"]["guest_proof_verified_at_unix"], captured)
        self.assertEqual(value["guest_receipt"]["detail"]["native_governance"]["worker_observed_at_unix"], captured)
        self.assertEqual(clock[0], captured + 660)
        self.assertGreater(clock[0] - captured, release.ERP_WORKER_READBACK_MAX_AGE_SECONDS)
        self.assertEqual(self.actions.calls, ["verify", "postcheck"])

    def test_stale_guest_at_capture_has_no_verified_timestamp(self):
        captured = self.fixture.now + 10
        self.actions.alter = lambda raw: raw["detail"]["native_governance"].__setitem__(
            "worker_observed_at_unix", captured - release.ERP_WORKER_READBACK_MAX_AGE_SECONDS - 1)
        with patch.object(reconcile.time, "time", return_value=captured):
            value = self.run_readonly()
        self.require_held(value)
        self.assertFalse(value["guest_completion_confirmed"])
        self.assertIsNone(value["guest_proof_verified_at_unix"])
        self.assertIsNone(value["normalization_proof"])
        self.assertEqual(self.actions.calls, ["verify"])

    def test_cli_string_source_root_reaches_real_source_and_authority_validation(self):
        output = io.StringIO()
        # Only the protected-context check and external observation boundary
        # are simulated. Manifest/Git/history/signature validators stay real.
        with patch.object(reconcile, "os",
                          SimpleNamespace(environ=os.environ, geteuid=lambda: 0)), \
             patch.object(release, "verify_source_identity",
                          wraps=release.verify_source_identity) as source_validator, \
             patch.object(reconcile, "_load_certificate", return_value=self.certified), \
             patch.object(reconcile, "FixedReadonlyReconciliationActions",
                          return_value=self.actions), redirect_stdout(output):
            result = reconcile.main([
                "--reconcile-completion", "--manifest", str(self.manifest_path),
                "--manifest-sha256", self.manifest_sha,
                "--receipts-dir", str(self.fixture.receipts_dir),
                "--trust-dir", str(self.fixture.trust_dir),
                "--source-root", str(self.fixture.source_root),
                "--guest-operator-manifest-copy", str(self.fixture.guest_path)])
        self.assertEqual(result, 0)
        value = json.loads(output.getvalue())
        self.assertIs(value["reconciliation_verified"], True)
        self.assertEqual(value["commit"], self.commit)
        self.assertEqual(value["reconciliation_command_id"], reconcile.RECONCILIATION_COMMAND)
        source_validator.assert_called()
        for call in source_validator.call_args_list:
            self.assertIsInstance(call.args[1], Path)
            self.assertEqual(call.args[1], self.fixture.source_root)
        self.assertEqual(self.actions.calls, ["verify", "postcheck"])
        self.assert_no_effect_claims(value)
        self.unchanged()

    def test_cli_string_source_root_still_rejects_dirty_source_before_guest_reads(self):
        path = self.fixture.repository / reconcile.SOURCE_PATHS["reconciliation_controller"]
        path.write_bytes(path.read_bytes() + b"\n# uncommitted fixture source drift\n")
        with patch.object(reconcile, "os",
                          SimpleNamespace(environ=os.environ, geteuid=lambda: 0)), \
             patch.object(release, "verify_source_identity",
                          wraps=release.verify_source_identity) as source_validator, \
             patch.object(reconcile, "_load_certificate") as certificate, \
             patch.object(reconcile, "FixedReadonlyReconciliationActions") as factory:
            self.denied(lambda: reconcile.main([
                "--reconcile-completion", "--manifest", str(self.manifest_path),
                "--manifest-sha256", self.manifest_sha,
                "--receipts-dir", str(self.fixture.receipts_dir),
                "--trust-dir", str(self.fixture.trust_dir),
                "--source-root", str(self.fixture.source_root),
                "--guest-operator-manifest-copy", str(self.fixture.guest_path)]))
        source_validator.assert_called_once()
        self.assertIsInstance(source_validator.call_args.args[1], Path)
        certificate.assert_not_called()
        factory.assert_not_called()
        self.assertEqual(self.actions.calls, [])
        self.unchanged()

    def test_cli_emits_explicit_held_and_nonzero_without_effect_switches(self):
        self.actions.fail_transport = True
        value = self.run_readonly()
        out = io.StringIO()
        with patch.object(reconcile, "reconcile_completion", return_value=value), redirect_stdout(out):
            result = reconcile.main([
                "--reconcile-completion", "--manifest", str(self.manifest_path),
                "--manifest-sha256", self.manifest_sha,
                "--receipts-dir", str(self.fixture.receipts_dir),
                "--trust-dir", str(self.fixture.trust_dir),
                "--source-root", str(self.fixture.source_root),
                "--guest-operator-manifest-copy", str(self.fixture.guest_path)])
        self.assertEqual(result, 2)
        self.assertEqual(json.loads(out.getvalue()), value)
        self.assert_no_effect_claims(value)



class PipelineReconciliationBindingTests(unittest.TestCase):
    """Run the actual YAML routing/summary fragments with isolated files only."""

    def setUp(self):
        yaml_source = (HERE.parents[1] / "azure-erp-stage.yml").read_text()
        marker = "      - bash: |\n"
        self.assertEqual(yaml_source.count(marker), 1)
        body = yaml_source.split(marker, 1)[1].split(
            "        displayName: Execute the exact signed ERP operation once", 1)[0]
        lines = body.splitlines()
        self.assertTrue(all(not line.strip() or line.startswith(" " * 10) for line in lines))
        script = "\n".join(line[10:] if line.startswith(" " * 10) else line for line in lines) + "\n"
        assembly_start = script.index("script=erp_stage_controller.py\n")
        assembly_end = script.index("evidence=/etc/abit-ai/orch21-release-trust\n")
        self.assembly = script[assembly_start:assembly_end]
        summary_start = script.index("python3 - <<'ERP_STAGE_RESULT'\n")
        summary_end = script.index("\nERP_STAGE_RESULT\n", summary_start) + len("\nERP_STAGE_RESULT\n")
        self.summary = script[summary_start:summary_end]
        self.assertNotIn("sudo ", self.assembly)
        self.assertNotIn("az ", self.assembly)
        self.manifest_sha = digest(b"isolated-pipeline-manifest")
        self.commit = "a" * 40

    def result(self, command, *, held=False):
        proof_time = 1700000000
        data = {
            "schema": reconcile.RESULT_SCHEMA, "purpose": reconcile.PURPOSE,
            "release_id": completion.ORIGINAL_RELEASE,
            "command_id": completion.ORIGINAL_COMMAND,
            "recovery_command_id": completion.PRIOR_COMMAND,
            "completion_command_id": completion.COMPLETION_COMMAND,
            "reconciliation_command_id": command, "commit": self.commit,
            "manifest_sha256": self.manifest_sha,
            "authorization_sha256": digest(b"isolated-authority"),
            "historical_commit": reconcile.HISTORICAL_COMMIT,
            "historical_manifest_sha256": reconcile.HISTORICAL_MANIFEST_SHA,
            "historical_authorization_sha256": reconcile.HISTORICAL_APPROVAL_SHA,
            "historical_journal_sha256": reconcile.HISTORICAL_JOURNAL_SHA,
            "historical_saved_preflight_sha256": reconcile.HISTORICAL_PREFLIGHT_SHA,
            "historical_request_sha256": reconcile.HISTORICAL_REQUEST_SHA,
            "normalization_certificate_sha256": digest(b"isolated-certificate"),
            "reconciliation_ci_sha256": digest(b"isolated-ci"),
            "read_only": True, "status": "held" if held else "verified",
            "reconciliation_verified": not held, "guest_completion_confirmed": not held,
            "postdeployment_verified": not held,
            "guest_proof_verified_at_unix": None if held else proof_time,
            "normalization_proof": None if held else {"guest_proof_verified_at_unix": proof_time},
            "postdeployment": None if held else {"passed": True},
            "host_failure": {"check_code": "READONLY_RECONCILIATION_HELD"} if held else None,
            "guest_receipt_sha256": None if held else digest(b"isolated-receipt"),
        }
        for key in (
            "original_completion_acknowledged", "original_stage_confirmed", "prior_recovery_confirmed",
            "mutation_dispatched", "mutation_outcome_unknown", "mutation_performed",
            "prefix_replayed", "migration_replayed", "original_journals_modified",
            "v2_activation_performed", "production_acceptance_proven",
            "v1_registration_proven", "automatic_retry_permitted"):
            data[key] = False
        return data

    def run_pipeline_fragments(self, command, data, *, controller_source=None, mismatch=False):
        with tempfile.TemporaryDirectory(prefix="orch21-pipeline-binding-") as directory:
            base = Path(directory)
            checkout, source_root = base / "checkout", base / "reviewed-source"
            artifacts, trust = base / "artifacts", base / "trust"
            for path in (checkout, source_root, artifacts, trust):
                path.mkdir(mode=0o700)
            relatives = (
                "deployment/abitdot-only-continuation-20261123/erp_stage_recovery_controller.py",
                "deployment/abitdot-only-continuation-20261123/erp_stage_recovery_postcheck.py",
                "deployment/linux/abit-ai/erp_postmigration_recovery_operator.py",
                "deployment/abitdot-only-continuation-20261123/erp_stage_completion_controller.py",
                "deployment/linux/abit-ai/erp_postmigration_completion_operator.py",
                "deployment/abitdot-only-continuation-20261123/erp_stage_completion_reconcile_controller.py",
            )
            declaration = (controller_source if controller_source is not None else
                "RECONCILIATION_COMMAND = " + repr(command) + "\n"
                "raise AssertionError('the pipeline must inspect the AST without importing this file')\n")
            for relative in relatives:
                content = declaration if relative == relatives[-1] else "# isolated compared source\n"
                for root in (checkout, source_root):
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(content)
            if mismatch:
                path = source_root / relatives[-1]
                path.write_text(path.read_text() + "# mismatched source bytes\n")
            basename = "erp-stage-reconciliation-" + command + "-" + self.manifest_sha + ".manifest.json"
            private_write(trust / basename, b"{}\n")
            raw_result = canonical(data) + b"\n"
            private_write(artifacts / "erp-stage-result.json", raw_result)
            environment = dict(os.environ,
                PIPELINE_FIXTURE_SOURCE_ROOT=str(source_root), PIPELINE_FIXTURE_TRUST=str(trust),
                ERP_STAGE_ACTION="completion-reconcile",
                ERP_STAGE_RELEASE_ID=completion.ORIGINAL_RELEASE,
                ERP_STAGE_MANIFEST_SHA256=self.manifest_sha,
                ERP_STAGE_EXPECTED_COMMIT=self.commit,
                # A preexisting environment value must never select the identity.
                ERP_RECONCILIATION_COMMAND="ORCH21-ERP-RECONCILE-20261205-06",
                BUILD_ARTIFACTSTAGINGDIRECTORY=str(artifacts), BUILD_BUILDID="12345",
                AGENT_ID="258", PYTHONDONTWRITEBYTECODE="1")
            capture = """python3 - "$script" "$operation" "$manifest_basename" <<'PIPELINE_BINDING_CAPTURE'
import json, os, sys
print(json.dumps({"script": sys.argv[1], "operation": sys.argv[2],
                  "manifest_basename": sys.argv[3],
                  "exported_command": os.environ.get("ERP_RECONCILIATION_COMMAND")}))
PIPELINE_BINDING_CAPTURE
"""
            script = ('set -euo pipefail\nsource_root="$PIPELINE_FIXTURE_SOURCE_ROOT"\n'
                      + self.assembly
                      + 'test -f "$PIPELINE_FIXTURE_TRUST/$manifest_basename"\n'
                      + capture + self.summary)
            observed = subprocess.run(["bash", "-c", script], cwd=checkout,
                env=environment, capture_output=True, text=True, timeout=30)
            summary_path = artifacts / "erp-stage-summary.json"
            summary = json.loads(summary_path.read_text()) if summary_path.exists() else None
            stdout_rows = [json.loads(line) for line in observed.stdout.splitlines() if line.startswith("{")]
            return {
                "returncode": observed.returncode, "stdout_rows": stdout_rows,
                "summary": summary, "expected_basename": basename,
                "raw_result_sha256": digest(raw_result),
            }

    def test_actual_yaml_uses_controller08_for_manifest_and_summary(self):
        command = reconcile.RECONCILIATION_COMMAND
        observed = self.run_pipeline_fragments(command, self.result(command))
        self.assertEqual(observed["returncode"], 0)
        binding = observed["stdout_rows"][0]
        self.assertEqual(binding, {
            "script": "erp_stage_completion_reconcile_controller.py",
            "operation": "--reconcile-completion",
            "manifest_basename": observed["expected_basename"], "exported_command": command})
        self.assertEqual(observed["summary"]["reconciliation_command_id"], command)
        self.assertEqual(observed["summary"]["result_sha256"], observed["raw_result_sha256"])
        self.assertTrue(observed["summary"]["reconciliation_verified"])

    def test_actual_yaml_propagates_a_future_controller_rotation_without_another_literal(self):
        command = "ORCH21-ERP-RECONCILE-20261206-09"
        observed = self.run_pipeline_fragments(command, self.result(command))
        self.assertEqual(observed["returncode"], 0)
        self.assertEqual(observed["stdout_rows"][0]["exported_command"], command)
        self.assertEqual(observed["stdout_rows"][0]["manifest_basename"], observed["expected_basename"])
        self.assertEqual(observed["summary"]["reconciliation_command_id"], command)

    def test_actual_summary_rejects_old06_old07_and_mutation_claims(self):
        command = reconcile.RECONCILIATION_COMMAND
        cases = [
            ("reconciliation_command_id", "ORCH21-ERP-RECONCILE-20261205-06"),
            ("reconciliation_command_id", "ORCH21-ERP-RECONCILE-20261205-07"),
            ("mutation_performed", True), ("read_only", False),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                data = self.result(command)
                data[key] = value
                observed = self.run_pipeline_fragments(command, data)
                self.assertNotEqual(observed["returncode"], 0)
                self.assertEqual(observed["stdout_rows"][0]["exported_command"], command)
                self.assertIsNone(observed["summary"])

    def test_actual_identity_extraction_rejects_missing_duplicate_or_unsafe_command(self):
        command = reconcile.RECONCILIATION_COMMAND
        declarations = (
            "OTHER_COMMAND = " + repr(command) + "\n",
            "RECONCILIATION_COMMAND = " + repr(command) + "\nRECONCILIATION_COMMAND = " + repr(command) + "\n",
            "RECONCILIATION_COMMAND = '../unapproved'\n",
            "RECONCILIATION_COMMAND = 8\n",
        )
        for declaration in declarations:
            with self.subTest(source=declaration):
                observed = self.run_pipeline_fragments(command, self.result(command),
                                                        controller_source=declaration)
                self.assertNotEqual(observed["returncode"], 0)
                self.assertEqual(observed["stdout_rows"], [])
                self.assertIsNone(observed["summary"])

    def test_actual_controller_cmp_rejects_drift_before_identity_or_summary(self):
        command = reconcile.RECONCILIATION_COMMAND
        observed = self.run_pipeline_fragments(command, self.result(command), mismatch=True)
        self.assertNotEqual(observed["returncode"], 0)
        self.assertEqual(observed["stdout_rows"], [])
        self.assertIsNone(observed["summary"])

    def test_actual_summary_preserves_held_without_claiming_completion(self):
        command = reconcile.RECONCILIATION_COMMAND
        observed = self.run_pipeline_fragments(command, self.result(command, held=True))
        self.assertEqual(observed["returncode"], 0)
        summary = observed["summary"]
        self.assertEqual(summary["status"], "held")
        self.assertFalse(summary["reconciliation_verified"])
        self.assertFalse(summary["guest_completion_confirmed"])
        self.assertFalse(summary["postdeployment_verified"])
        self.assertFalse(summary["mutation_performed"])
        self.assertIsNone(summary["guest_proof_verified_at_unix"])
        self.assertIsNone(summary["normalization_proof_sha256"])
        self.assertEqual(summary["reconciliation_command_id"], command)


class AuthenticatedInspectionTests(unittest.TestCase):
    """Exercise the complete finite certificate without production data or calls."""

    def setUp(self):
        self.current_host = {"NetworkMode": "fixture", "OomKillDisable": None,
                             "Memory": 1024, "PortBindings": {"8080/tcp": []}}
        self.created_host = dict(self.current_host, OomKillDisable=False)
        self.current_sha = digest(canonical(self.current_host))
        self.created_sha = digest(canonical(self.created_host))
        self.remote = "raise AssertionError('the reviewed probe must never execute in validation')\n"
        self.remote_sha = digest(self.remote.encode())
        self.source = ("REMOTE = " + repr(self.remote) + "\nREMOTE_SHA = "
                       + repr(self.remote_sha) + "\n").encode()
        self.source_sha = digest(self.source)
        paths = list(completion.SOURCE_PATHS.values())
        paths.extend("fixture/source-%02d.py" % n for n in range(20 - len(paths)))
        self.source_snapshot = {
            "commit": reconcile.HISTORICAL_COMMIT, "clean": True,
            "source_sha256": {path: digest(path.encode()) for path in paths}}
        self.protected = {
            "/etc/abit-ai/orch21-release-trust/fixture-protected-%02d.json" % n: {
                "sha256": digest(("protected-%d" % n).encode()), "bytes": 32 + n,
                "uid": 0, "gid": 0, "mode": 0o600, "nlink": 1, "matches_expected": True}
            for n in range(22)}
        self.core = {"cmdline_sha256": digest(b"fixture-command"),
                     "launcher_sha256": digest(b"fixture-launcher"),
                     "ledger_dev": 1, "ledger_ino": 2, "pid": 3, "start_ticks": 4}
        mounts = [["volume", "fixture-sites", "/home/frappe/frappe-bench/sites", True]]
        self.current = {
            "id": completion.FRONTEND_ID, "image": "sha256:" + digest(b"candidate-image"),
            "running": True, "config_sha256": digest(b"candidate-config"),
            "host_sha256": self.current_sha, "mounts": mounts, "network": "fixture"}
        self.retained = {
            "id": digest(b"retained-frontend"), "image": "sha256:" + digest(b"old-image"),
            "running": False, "config_sha256": digest(b"old-config"),
            "host_sha256": self.current_sha, "mounts": copy.deepcopy(mounts), "network": "fixture"}
        observation = {
            "identity": self.current, "identity_sha256": digest(canonical(self.current)),
            "host_config_sha256": self.current_sha, "reversed_host_config_sha256": self.created_sha,
            "observed_oom_kill_disable": {"type": "NoneType", "value": None},
            "retained_original_identity": self.retained,
            "retained_original_identity_sha256": digest(canonical(self.retained)),
            "signed_original_host_sha256": self.current_sha,
            "full_hostconfig_equals_retained_original": True}
        self.guest = {
            "schema": "abit.orch21.erp-frontend-hostconfig-readback.v1",
            "passed": True, "read_only": True, "runtime_changes_requested": False,
            "probe_source_sha256": self.remote_sha, "reverse_field": "OomKillDisable",
            "comparison_value": False, "request_sha256": reconcile.HISTORICAL_REQUEST_SHA,
            "authorization_sha256": reconcile.HISTORICAL_APPROVAL_SHA,
            "completion_intent_sha256": reconcile.CONFIRMED_COMPLETION_INTENT_SHA,
            "completion_phase": "confirmed", "completion_effects": ["start:frontend"],
            "completion_operator_sha256": reconcile.HISTORICAL_OPERATOR_SHA,
            "recovery_operator_sha256": completion.PRIOR_OPERATOR_SHA,
            "original_operator_sha256": reconcile.recovery.ORIGINAL_OPERATOR_SHA,
            "baseline_host_sha256": self.created_sha, "saved_preflight_host_sha256": self.created_sha,
            "before": copy.deepcopy(observation), "after": copy.deepcopy(observation),
            "global_lock_exclusive": True, "original_process_absent": True,
            "original_records_preserved": True, "stable_observation": True,
            "exact_single_field_normalization_proven": True}
        def ref(path, sha):
            return {"path": str(path), "sha256": sha}
        checkpoint = reconcile.CHECKPOINT
        trust = Path("/etc/abit-ai/orch21-release-trust")
        self.report = {
            "actual_evidence_preserved": True,
            "actual_receipt_host_sha256": self.current_sha, "after_wall_seconds": 120,
            "authorization_sha256": reconcile.HISTORICAL_APPROVAL_SHA,
            "baseline_host_sha256": self.created_sha,
            "bootstrap_bytes": 4096, "bootstrap_sha256": digest(b"fixture-bootstrap"),
            "certificate_verified": True, "comparison_value": False,
            "completion_intent_sha256": reconcile.CONFIRMED_COMPLETION_INTENT_SHA,
            "created_terminal": ref(trust / ("erp-stage-completion-" + completion.ORIGINAL_RELEASE
                                             + ".terminal-evidence.json"), completion.TERMINAL_SHA),
            "custody_helper": ref(checkpoint / "ORCH21_ERP_COMPLETION_R5_TRANSPORT_RECONCILIATION_20261205.py",
                                  reconcile.CUSTODY_HELPER_SHA),
            "errors": [], "finished_at_unix": 1700000067.5,
            "guest_calls_attempted": 1, "guest_proof": self.guest,
            "guest_proof_artifact": {}, "guest_timeout_seconds": 120,
            "journal_writes_requested": False, "main_wall_seconds": 600,
            "manifest_sha256": reconcile.HISTORICAL_MANIFEST_SHA,
            "old_primary_after": copy.deepcopy(self.core), "old_primary_before": copy.deepcopy(self.core),
            "old_primary_preserved": True, "passed": True,
            "payload_sha256": digest(b"fixture-payload"),
            "prior_failed_probe": ref(checkpoint / "ORCH21_ERP_COMPLETION_R5_HOSTCONFIG_PROOF_20261205.json",
                                      reconcile.PRIOR_FAILED_PROOF_SHA),
            "private_signing_key_bytes_read": False, "probe_source_sha256": self.remote_sha,
            "production_acceptance_proven": False,
            "protected_after": copy.deepcopy(self.protected), "protected_before": copy.deepcopy(self.protected),
            "protected_records_preserved": True,
            "raw_guest_receipt": ref(checkpoint / "ORCH21_ERP_COMPLETION_R5_TRANSPORT_RECONCILIATION_20261205_GUEST.json",
                                     reconcile.TRANSPORT_GUEST_SHA),
            "read_only": True, "request_sha256": reconcile.HISTORICAL_REQUEST_SHA,
            "reverse_field": "OomKillDisable", "runtime_changes_requested": False,
            "saved_preflight": ref(trust / (completion.COMPLETION_COMMAND + ".completion-preflight.guest.json"),
                                   reconcile.HISTORICAL_PREFLIGHT_SHA),
            "schema": reconcile.AUTHENTICATED_INSPECTION_SCHEMA,
            "script": ref(reconcile.PROBE_SOURCE_PATH, self.source_sha),
            "source_after": copy.deepcopy(self.source_snapshot),
            "source_before": copy.deepcopy(self.source_snapshot),
            "source_commit": reconcile.HISTORICAL_COMMIT, "source_preserved": True,
            "started_at_unix": 1700000000.0, "transport": {},
            "transport_reconciliation": ref(checkpoint / "ORCH21_ERP_COMPLETION_R5_TRANSPORT_RECONCILIATION_20261205_RESULT.json",
                                            reconcile.TRANSPORT_REPORT_SHA)}
        self.refresh_guest_parity(self.report)
        prefix = "erp-stage-reconciliation-" + reconcile.RECONCILIATION_COMMAND
        self.certificate = {
            "schema": reconcile.CERTIFICATE_SCHEMA,
            "release_id": completion.ORIGINAL_RELEASE,
            "completion_command_id": completion.COMPLETION_COMMAND,
            "frontend_container_id": completion.FRONTEND_ID,
            "completion_manifest_sha256": reconcile.HISTORICAL_MANIFEST_SHA,
            "completion_journal_sha256": reconcile.HISTORICAL_JOURNAL_SHA,
            "saved_preflight_sha256": reconcile.HISTORICAL_PREFLIGHT_SHA,
            "completion_request_sha256": reconcile.HISTORICAL_REQUEST_SHA,
            "completion_intent_sha256": reconcile.CONFIRMED_COMPLETION_INTENT_SHA,
            "historical_terminal_sha256": completion.TERMINAL_SHA,
            "probe_source": ref(trust / (prefix + ".normalization-probe.py"), self.source_sha),
            "raw_report": ref(trust / (prefix + ".normalization-report.json"),
                              digest(reconcile._artifact_json_bytes(self.report))),
            "observed_at_unix": int(self.report["finished_at_unix"]), "read_only": True,
            "field": "HostConfig.OomKillDisable", "observed_value": None, "comparison_value": False,
            "current_host_sha256": self.current_sha, "historical_host_sha256": self.created_sha,
            "canonicalization": "sha256-json-sorted-compact-utf8",
            "stable_observation": True, "protected_state_unchanged": True,
            "confirmed_completion_intent": True}

    def refresh_guest_parity(self, report):
        guest_file = reconcile._artifact_json_bytes(report["guest_proof"])
        stdout = canonical(report["guest_proof"]) + b"\n"
        report["guest_proof_artifact"] = {
            "path": str(reconcile.CHECKPOINT / (reconcile.PROBE_STEM + "_GUEST.json")),
            "sha256": digest(guest_file), "bytes": len(guest_file),
            "uid": 722237112, "gid": 988, "mode": 0o600, "nlink": 1}
        report["transport"] = {
            "returncode": 0, "stdout_bytes": len(stdout), "stdout_sha256": digest(stdout),
            "stderr_bytes": 0, "stderr_sha256": digest(b"")}

    def pins(self, report):
        # These patches model the reviewed immutable source-execution boundary.
        # Production pins remain fixed to the measured9db/0743/44f evidence.
        return {
            "AUTHENTICATED_INSPECTION_SOURCE_SHA256": self.source_sha,
            "AUTHENTICATED_REMOTE_SOURCE_SHA256": self.remote_sha,
            "AUTHENTICATED_REPORT_SHA256": digest(reconcile._artifact_json_bytes(report)),
            "AUTHENTICATED_GUEST_PROOF_SHA256": digest(reconcile._artifact_json_bytes(report["guest_proof"])),
            "AUTHENTICATED_SOURCE_SNAPSHOT_SHA256": digest(canonical(self.source_snapshot)),
            "AUTHENTICATED_PROTECTED_SNAPSHOT_SHA256": digest(canonical(self.protected)),
            "AUTHENTICATED_CORE_SHA256": digest(canonical(self.core)),
            "CURRENT_FRONTEND_HOST_SHA": self.current_sha,
            "HISTORICAL_FRONTEND_HOST_SHA": self.created_sha}

    def validate(self, report=None, certificate=None, source=None):
        actual = self.report if report is None else report
        cert = copy.deepcopy(self.certificate if certificate is None else certificate)
        cert["raw_report"]["sha256"] = digest(reconcile._artifact_json_bytes(actual))
        with patch.multiple(reconcile, **self.pins(actual)):
            return reconcile._validate_inspection_payload(
                cert, actual, self.source if source is None else source)

    def denied(self, callback):
        with self.assertRaises((RuntimeError, ValueError, OSError, KeyError, TypeError, SyntaxError)):
            callback()

    def changed(self, change):
        report = copy.deepcopy(self.report)
        change(report)
        return report

    def test_complete_source_bound_payload_returns_only_derived_identity(self):
        result = self.validate()
        self.assertEqual(result["frontend_identity"], self.current)
        self.assertEqual(result["retained_original_identity"], self.retained)
        self.assertEqual(result["signed_original_host_sha256"], self.current_sha)
        self.assertTrue(result["full_hostconfig_equals_retained_original"])
        self.assertEqual(result["probe_source_sha256"], self.source_sha)
        self.assertEqual(result["remote_probe_source_sha256"], self.remote_sha)
        self.assertEqual(result["observed_at_unix"], int(self.report["finished_at_unix"]))
        self.assertEqual(result["transport_report_sha256"], reconcile.TRANSPORT_REPORT_SHA)

    def test_pure_adapter_neither_reads_files_nor_executes_probe(self):
        with patch("builtins.open", side_effect=AssertionError("file read")), \
             patch.object(reconcile.subprocess, "run", side_effect=AssertionError("process")):
            self.assertEqual(self.validate()["frontend_identity"], self.current)

    def test_report_hash_and_whole_probe_hash_are_independent_required_pins(self):
        cert = copy.deepcopy(self.certificate)
        cert["raw_report"]["sha256"] = "1" * 64
        with patch.multiple(reconcile, **self.pins(self.report)):
            self.denied(lambda: reconcile._validate_inspection_payload(cert, self.report, self.source))
        self.denied(lambda: self.validate(source=self.source + b"# changed\n"))
        cert = copy.deepcopy(self.certificate)
        cert["probe_source"]["sha256"] = self.remote_sha
        self.denied(lambda: self.validate(certificate=cert))

    def test_remote_literal_and_declared_hash_cannot_substitute_host_source(self):
        for source in (
            b"REMOTE = 'pass\\n'\nREMOTE_SHA = '" + self.remote_sha.encode() + b"'\n",
            self.source + b"REMOTE = 'pass\\n'\n",
            self.source.replace(b"REMOTE_SHA = ", b"REMOTE_SHA_OTHER = "),
        ):
            with self.subTest(source=digest(source)):
                cert = copy.deepcopy(self.certificate)
                cert["probe_source"]["sha256"] = digest(source)
                pins = self.pins(self.report)
                pins["AUTHENTICATED_INSPECTION_SOURCE_SHA256"] = digest(source)
                with patch.multiple(reconcile, **pins):
                    self.denied(lambda: reconcile._validate_inspection_payload(cert, self.report, source))

    def test_report_shape_and_every_mutation_claim_fail_closed(self):
        changes = [lambda r: r.__setitem__("extra", True), lambda r: r.pop("read_only")]
        changes += [lambda r, key=key: r.__setitem__(key, True) for key in (
            "runtime_changes_requested", "journal_writes_requested",
            "private_signing_key_bytes_read", "production_acceptance_proven")]
        changes += [lambda r, key=key: r.__setitem__(key, 1) for key in (
            "passed", "read_only", "certificate_verified", "source_preserved",
            "protected_records_preserved", "old_primary_preserved")]
        for change in changes:
            self.denied(lambda change=change: self.validate(self.changed(change)))

    def test_failed_transport_or_incomplete_capture_cannot_be_relabelled_success(self):
        for key, value in (
            ("returncode", 1), ("returncode", False), ("stderr_bytes", 1),
            ("stderr_sha256", digest(b"warning")), ("stdout_bytes", 1),
            ("stdout_sha256", digest(b"truncated")), ("stderr_bytes", False),
        ):
            with self.subTest(key=key, value=value):
                self.denied(lambda key=key, value=value: self.validate(self.changed(
                    lambda r: r["transport"].__setitem__(key, value))))
        self.denied(lambda: self.validate(self.changed(lambda r: r.__setitem__("errors", ["FAILED"]))))

    def test_guest_artifact_and_actual_stdout_must_describe_identical_proof(self):
        for key, value in (
            ("sha256", "1" * 64), ("bytes", 1), ("uid", 0),
            ("mode", 0o644), ("nlink", 2), ("path", "/tmp/foreign.json"),
        ):
            self.denied(lambda key=key, value=value: self.validate(self.changed(
                lambda r: r["guest_proof_artifact"].__setitem__(key, value))))

    def test_actual_null_to_boolean_false_direction_is_strict(self):
        for change in (
            lambda r: r.__setitem__("comparison_value", 0),
            lambda r: r.__setitem__("comparison_value", None),
            lambda r: r["guest_proof"].__setitem__("comparison_value", 0),
            lambda r: r["guest_proof"]["before"]["observed_oom_kill_disable"].__setitem__("value", False),
            lambda r: r["guest_proof"]["before"]["observed_oom_kill_disable"].__setitem__("type", "bool"),
        ):
            self.denied(lambda change=change: self.validate(self.changed(change)))
        for key, value in (("comparison_value", 0), ("observed_value", False),
                           ("field", "HostConfig.Init")):
            cert = copy.deepcopy(self.certificate)
            cert[key] = value
            self.denied(lambda cert=cert: self.validate(certificate=cert))

    def test_reverse_hash_must_match_both_created_snapshots(self):
        for branch, key in (("before", "reversed_host_config_sha256"),
                            ("before", "host_config_sha256")):
            report = self.changed(lambda r: r["guest_proof"][branch].__setitem__(key, "2" * 64))
            report["guest_proof"]["after"] = copy.deepcopy(report["guest_proof"]["before"])
            self.refresh_guest_parity(report)
            self.denied(lambda report=report: self.validate(report))
        self.denied(lambda: self.validate(self.changed(
            lambda r: r["guest_proof"].__setitem__("saved_preflight_host_sha256", self.current_sha))))

    def test_complete_before_after_identity_is_required_and_stable(self):
        for key, value in (("network", "changed"), ("running", 1),
                           ("config_sha256", "2" * 64), ("mounts", [])):
            report = self.changed(lambda r: r["guest_proof"]["after"]["identity"].__setitem__(key, value))
            self.refresh_guest_parity(report)
            self.denied(lambda report=report: self.validate(report))
        report = self.changed(lambda r: r["guest_proof"]["before"]["identity"].__setitem__("extra", False))
        report["guest_proof"]["after"] = copy.deepcopy(report["guest_proof"]["before"])
        self.refresh_guest_parity(report)
        self.denied(lambda: self.validate(report))

    def test_retained_original_and_signed_running_host_must_match_exactly(self):
        for key, value in (
            ("signed_original_host_sha256", self.created_sha),
            ("full_hostconfig_equals_retained_original", 1),
        ):
            report = self.changed(lambda r: r["guest_proof"]["before"].__setitem__(key, value))
            report["guest_proof"]["after"] = copy.deepcopy(report["guest_proof"]["before"])
            self.refresh_guest_parity(report)
            self.denied(lambda report=report: self.validate(report))
        for key, value in (("running", True), ("host_sha256", self.created_sha),
                           ("id", completion.FRONTEND_ID), ("network", "other")):
            report = self.changed(lambda r: r["guest_proof"]["before"]["retained_original_identity"].__setitem__(key, value))
            row = report["guest_proof"]["before"]
            row["retained_original_identity_sha256"] = digest(canonical(row["retained_original_identity"]))
            report["guest_proof"]["after"] = copy.deepcopy(row)
            self.refresh_guest_parity(report)
            self.denied(lambda report=report: self.validate(report))

    def test_original_source_protected_records_and_core_cannot_drift(self):
        for key, change in (
            ("source_after", lambda value: value.__setitem__("clean", False)),
            ("protected_after", lambda value: value.pop(next(iter(value)))),
            ("old_primary_after", lambda value: value.__setitem__("pid", 99)),
        ):
            self.denied(lambda key=key, change=change: self.validate(self.changed(
                lambda r: change(r[key]))))
        report = copy.deepcopy(self.report)
        row = report["protected_before"][next(iter(report["protected_before"]))]
        row["mode"] = 0o644
        report["protected_after"] = copy.deepcopy(report["protected_before"])
        self.denied(lambda: self.validate(report))

    def test_all_historical_antecedent_refs_are_exact(self):
        for key in ("script", "custody_helper", "transport_reconciliation", "raw_guest_receipt",
                    "prior_failed_probe", "created_terminal", "saved_preflight"):
            for field, value in (("sha256", "3" * 64), ("path", "/tmp/another.json")):
                self.denied(lambda key=key, field=field, value=value: self.validate(self.changed(
                    lambda r: r[key].__setitem__(field, value))))

    def test_confirmed_original_intent_and_sole_original_effect_are_required(self):
        for key, value in (
            ("completion_phase", "after:start:frontend"),
            ("completion_intent_sha256", "4" * 64),
            ("completion_effects", ["start:frontend", "start:backend"]),
            ("original_process_absent", False), ("global_lock_exclusive", False),
            ("completion_operator_sha256", "5" * 64),
        ):
            report = self.changed(lambda r: r["guest_proof"].__setitem__(key, value))
            self.refresh_guest_parity(report)
            self.denied(lambda report=report: self.validate(report))

    def test_observation_time_is_original_and_cannot_be_refreshed(self):
        cert = copy.deepcopy(self.certificate)
        cert["observed_at_unix"] += 1
        self.denied(lambda: self.validate(certificate=cert))
        for key, value in (("guest_calls_attempted", True), ("guest_calls_attempted", 2),
                           ("guest_timeout_seconds", 121), ("bootstrap_bytes", False),
                           ("started_at_unix", True), ("finished_at_unix", 1700000900)):
            self.denied(lambda key=key, value=value: self.validate(self.changed(
                lambda r: r.__setitem__(key, value))))

    def test_private_boundary_enforces_fixed_names_and_checks_source_custody_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o700)
            prefix = "erp-stage-reconciliation-" + reconcile.RECONCILIATION_COMMAND
            source_path = root / (prefix + ".normalization-probe.py")
            report_path = root / (prefix + ".normalization-report.json")
            private_write(source_path, self.source)
            private_write(report_path, reconcile._artifact_json_bytes(self.report))
            cert = copy.deepcopy(self.certificate)
            cert["probe_source"]["path"] = str(source_path)
            cert["raw_report"]["path"] = str(report_path)
            with patch.multiple(reconcile, **self.pins(self.report)), \
                 patch.object(reconcile.stage, "_private_directory") as directory_check, \
                 patch.object(reconcile.transport, "_private_artifact_sha256",
                              return_value=self.source_sha) as source_custody, \
                 patch.object(reconcile, "_private_json",
                              return_value=(copy.deepcopy(self.report), cert["raw_report"]["sha256"])):
                actual = reconcile._authenticate_inspection_report(cert, root)
                self.assertEqual(actual["frontend_identity"], self.current)
                directory_check.assert_called_once_with(root)
                self.assertEqual(source_custody.call_count, 2)
                source_custody.assert_called_with(source_path, maximum=65536)
                cert["probe_source"]["path"] = str(root / "unscoped-probe.py")
                self.denied(lambda: reconcile._authenticate_inspection_report(cert, root))
                self.assertEqual(source_custody.call_count, 2)

    def test_private_source_change_after_validation_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o700)
            prefix = "erp-stage-reconciliation-" + reconcile.RECONCILIATION_COMMAND
            source_path = root / (prefix + ".normalization-probe.py")
            report_path = root / (prefix + ".normalization-report.json")
            private_write(source_path, self.source)
            private_write(report_path, reconcile._artifact_json_bytes(self.report))
            cert = copy.deepcopy(self.certificate)
            cert["probe_source"]["path"] = str(source_path)
            cert["raw_report"]["path"] = str(report_path)
            with patch.multiple(reconcile, **self.pins(self.report)), \
                 patch.object(reconcile.stage, "_private_directory"), \
                 patch.object(reconcile.transport, "_private_artifact_sha256",
                              side_effect=[self.source_sha, "f" * 64]), \
                 patch.object(reconcile, "_private_json",
                              return_value=(copy.deepcopy(self.report), cert["raw_report"]["sha256"])):
                self.denied(lambda: reconcile._authenticate_inspection_report(cert, root))

    def test_enriched_certificate_is_derived_in_memory_and_not_written(self):
        cert = copy.deepcopy(self.certificate)
        manifest = {
            "historical_completion": {
                "host_manifest": {"sha256": reconcile.HISTORICAL_MANIFEST_SHA},
                "host_journal": {"sha256": reconcile.HISTORICAL_JOURNAL_SHA},
                "saved_preflight": {"sha256": reconcile.HISTORICAL_PREFLIGHT_SHA},
                "request_sha256": reconcile.HISTORICAL_REQUEST_SHA,
                "guest_intent_sha256": reconcile.CONFIRMED_COMPLETION_INTENT_SHA,
                "source_sha256": {name: self.source_snapshot["source_sha256"][path]
                                 for name, path in completion.SOURCE_PATHS.items()}},
            "old_primary_identity": copy.deepcopy(self.core),
            "normalization_certificate": {"path": "/fixture/certificate.json", "sha256": digest(canonical(cert))}}
        inspection = self.validate()
        original = canonical(cert)
        with patch.multiple(reconcile, **self.pins(self.report)), \
             patch.object(reconcile, "_reference", return_value=cert), \
             patch.object(reconcile, "_authenticate_inspection_report", return_value=inspection):
            enriched = reconcile._load_certificate(manifest, "/fixture")
            self.assertEqual(enriched["_inspection"], inspection)
            self.assertEqual(canonical(cert), original)
            self.assertNotIn("_inspection", cert)
            manifest["old_primary_identity"]["pid"] += 1
            self.denied(lambda: reconcile._load_certificate(manifest, "/fixture"))


class ReconciliationBlockedForFixture(RuntimeError):
    pass

if __name__ == "__main__":
    unittest.main()
