"""Isolated signed ERP recovery and read-only postcheck regressions.

Real Ed25519 envelopes and private temporary evidence exercise authority.
Only the fixed guest/host observation boundaries are simulated. No production
service, ERP database, HTTP endpoint, or Azure operation is contacted.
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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


postcheck = load_module(
    "isolated_erp_recovery_postcheck", HERE / "erp_stage_recovery_postcheck.py")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def private_write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


class HTTPResponse:
    def __init__(self, body, status=200):
        self.raw = body if isinstance(body, bytes) else canonical(body)
        self.status = status
        self.read_limits = []

    def read(self, maximum):
        self.read_limits.append(maximum)
        return self.raw[:maximum]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class RecoveryPostcheckTests(unittest.TestCase):
    def observation(self):
        return {"container_roles": {
            role: {
                "id": digest(("replacement-" + role).encode()),
                "image": image, "running": True,
                "config_sha256": digest(("config-" + role).encode()),
                "host_sha256": digest(("host-" + role).encode()),
            } for role, image in postcheck.EXPECTED_IMAGES.items()
        }}

    def responses(self):
        return [
            HTTPResponse({"status": True}),
            HTTPResponse({"status": True, "version": "fixture"}),
            HTTPResponse({"ok": True, "ready": True,
                          "authenticated": True, "target_ready": True}),
        ]

    def health(self, responses):
        opener = SimpleNamespace(open=unittest.mock.Mock(side_effect=responses))
        with patch.object(postcheck.urllib.request, "build_opener", return_value=opener) as factory:
            value = postcheck.local_health()
        return value, opener, factory

    def test_postcheck_pins_only_exact_running_candidate_images(self):
        value = self.observation()
        pins = postcheck.observed_pins(value)
        self.assertEqual(set(pins), {"backend", "frontend"})
        self.assertEqual(pins["backend"]["name"], "erpnext-abit-backend-1")
        self.assertEqual(pins["frontend"]["name"], "erpnext-abit-frontend-1")
        for role in pins:
            self.assertEqual(pins[role]["id"], value["container_roles"][role]["id"])
            self.assertEqual(pins[role]["image"], postcheck.EXPECTED_IMAGES[role])

    def test_postcheck_rejects_missing_or_invalid_replacement_digests(self):
        for role in ("backend", "frontend"):
            for key in ("id", "config_sha256", "host_sha256"):
                for invalid in (None, "", "a" * 63, "A" * 64, True, 123):
                    with self.subTest(role=role, key=key, invalid=invalid):
                        value = self.observation()
                        value["container_roles"][role][key] = invalid
                        with self.assertRaises(postcheck.PostcheckDenied):
                            postcheck.observed_pins(value)

    def test_postcheck_rejects_stopped_and_substituted_images(self):
        for role in ("backend", "frontend"):
            for key, invalid in (("running", False), ("running", 1),
                                 ("image", "sha256:" + "0" * 64)):
                with self.subTest(role=role, key=key):
                    value = self.observation()
                    value["container_roles"][role][key] = invalid
                    with self.assertRaises(postcheck.PostcheckDenied):
                        postcheck.observed_pins(value)

    def test_postcheck_rejects_missing_inventory_and_roles(self):
        for value in (None, [], {}, {"container_roles": []},
                      {"container_roles": {}},
                      {"container_roles": {"backend": self.observation()["container_roles"]["backend"]}}):
            with self.subTest(value=value):
                with self.assertRaises(postcheck.PostcheckDenied):
                    postcheck.observed_pins(value)

    def test_postcheck_health_uses_only_bounded_fixed_gets_without_proxy_or_redirects(self):
        responses = self.responses()
        value, opener, factory = self.health(responses)
        self.assertEqual(set(value), {"core", "core_config", "relay"})
        expected = ["http://127.0.0.1:8888/health",
                    "http://127.0.0.1:8888/api/config",
                    "http://127.0.0.1:8810/health"]
        self.assertEqual(len(opener.open.call_args_list), 3)
        for call, url in zip(opener.open.call_args_list, expected):
            request = call.args[0]
            self.assertEqual(request.full_url, url)
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            self.assertEqual(call.kwargs, {"timeout": 5})
        self.assertEqual(factory.call_args.args[0].proxies, {})
        self.assertIsInstance(factory.call_args.args[1], postcheck.NoRedirect)
        self.assertTrue(all(row.read_limits == [1048577] for row in responses))
        self.assertEqual(value["relay"]["authenticated"], True)

    def test_postcheck_unhealthy_core_cannot_pass(self):
        for bad in (False, 1, "true", None):
            with self.subTest(status=bad):
                with self.assertRaises(postcheck.PostcheckDenied):
                    self.health([HTTPResponse({"status": bad})])

    def test_postcheck_requires_every_relay_health_flag_as_boolean_true(self):
        for key in ("ok", "ready", "authenticated", "target_ready"):
            for bad in (False, 1, "true", None):
                with self.subTest(key=key, bad=bad):
                    rows = self.responses()
                    body = {"ok": True, "ready": True, "authenticated": True, "target_ready": True}
                    body[key] = bad
                    rows[2] = HTTPResponse(body)
                    with self.assertRaises(postcheck.PostcheckDenied):
                        self.health(rows)

    def test_postcheck_rejects_non200_oversized_or_invalid_health_json(self):
        values = [
            HTTPResponse({"status": True}, status=503),
            HTTPResponse(b"x" * 1048577),
            HTTPResponse(b'{"status":true,"status":true}'),
            HTTPResponse(b'{"status":NaN}'),
            HTTPResponse([]),
        ]
        for row in values:
            with self.subTest(body_length=len(row.raw), status=row.status):
                with self.assertRaises((postcheck.PostcheckDenied, ValueError)):
                    self.health([row])

    def test_postcheck_transport_failure_is_not_reported_as_healthy(self):
        with self.assertRaises(TimeoutError):
            self.health([TimeoutError("simulated read-only health timeout")])

    def test_postcheck_redirect_handler_refuses_redirects(self):
        self.assertIsNone(postcheck.NoRedirect().redirect_request(
            None, None, 302, "Found", {}, "http://unapproved.example.test/"))


# Signed recovery controller fixtures and tests follow below.

recovery = load_module(
    "isolated_erp_recovery_controller", HERE / "erp_stage_recovery_controller.py")
stage_fixtures = load_module(
    "isolated_recovery_stage_fixture", HERE / "test_erp_stage_controller.py")


class RecoveryFixture:
    """Real signed evidence; historical live observations remain synthetic."""
    def __init__(self, root):
        self.root = root
        self.base = stage_fixtures.Fixture(root)
        f = self.base
        self.repository = f.repository
        self.source_root = f.source_root
        self.receipts_dir = f.receipts_dir
        self.trust_dir = f.trust_dir
        self.keys = f.keys
        self.fingerprints = f.fingerprints
        self.now = int(time.time())
        self.primary = copy.deepcopy(f.primary)
        self.original = copy.deepcopy(f.manifest)
        self.guest = copy.deepcopy(f.guest)
        old_release = self.original["release_id"]
        self.release_id = "ABIT-ORCH-21-20261205-v2-r3"
        self.command_id = "ORCH21-ERP-STAGE-20261205-03"
        self.recovery_command_id = "ORCH21-ERP-RECOVERY-FIXTURE-0001"
        self.original.update(release_id=self.release_id, command_id=self.command_id)
        self.guest["release_id"] = self.release_id
        self.guest["erp_stage"]["command_id"] = self.command_id
        legacy = self.guest["erp_stage"]["legacy_channel"]
        legacy["rollback_archive_path"] = legacy["rollback_archive_path"].replace(old_release, self.release_id)
        for entry in legacy["files"].values():
            entry["source_path"] = entry["source_path"].replace(old_release, self.release_id)
        actual_root = HERE.parents[1]
        guard_relative = "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_host_guard.py"
        self.guard_candidate = (actual_root / guard_relative).read_bytes()
        candidate_literal = b'RELEASE_ID = "ABIT-ORCH-21-20261205-v2-r3"'
        original_literal = b'RELEASE_ID = "ABIT-ORCH-21-20261204-v2"'
        if self.guard_candidate.count(candidate_literal) != 1:
            raise AssertionError("Fixture requires the exact reviewed R3 guard")
        self.guard_preimage = self.guard_candidate.replace(candidate_literal, original_literal)
        legacy["files"]["host_guard"]["candidate_sha256"] = digest(self.guard_preimage)
        self.original["source_sha256"]["legacy_host_guard"] = digest(self.guard_preimage)
        # Retain a genuine committed pre-correction source tree in this isolated
        # repository. The current source then adds only the recovery files and
        # exact guard delta, permitting real historical Git/source validation.
        private_write(self.repository / guard_relative, self.guard_preimage)
        (self.repository / guard_relative).chmod(0o644)
        f.git("add", ".")
        original_commit = f.commit_source()
        self.original["worktree"] = {"head": original_commit, "dirty": False}
        self.guest_path = self.receipts_dir / ("erp-stage-" + self.release_id + ".guest.json")
        private_write(self.guest_path, canonical(self.guest))
        self.original["guest_manifest_sha256"] = digest(self.guest_path.read_bytes())
        self.original_path = self.receipts_dir / ("erp-stage-" + self.release_id + ".manifest.json")
        private_write(self.original_path, canonical(self.original))
        f.manifest, f.guest, f.commit = self.original, self.guest, original_commit
        f.manifest_path = self.original_path
        f.manifest_sha = digest(self.original_path.read_bytes())
        for receipt in f.receipts.values():
            receipt.update(manifest_sha256=f.manifest_sha, commit=original_commit,
                           release_id=self.release_id, command_id=self.command_id,
                           issued_at_unix=self.now - 5, expires_at_unix=self.now + 1800)
        for role in ("operator_recovery", "release_approval"):
            f.receipts[role]["guest_manifest_sha256"] = self.original["guest_manifest_sha256"]
        f.receipts["release_approval"]["guest_stage_plan_sha256"] = digest(canonical(self.guest["erp_stage"]))
        f.receipts["azure_ci"]["source_commit"] = original_commit
        original_envelopes = f.seal_all()
        self.original_approval_sha = original_envelopes["release_approval"]
        self.original_stage_sha = digest(b"fixture-immutable-stage-intent")
        self.original_install_sha = digest(b"fixture-immutable-install-intent")
        self.original_rows = [
            {"phase": "opened", "manifest_sha256": f.manifest_sha,
             "commit": original_commit, "release_id": self.release_id,
             "at_ns": (self.now - 1) * 1_000_000_000},
            {"phase": "erp_stage_authorized", "command_id": self.command_id,
             "guest_manifest_sha256": self.original["guest_manifest_sha256"],
             "approval_sha256": self.original_approval_sha,
             "at_ns": self.now * 1_000_000_000},
            {"phase": "erp_stage_intent", "command_id": self.command_id,
             "at_ns": self.now * 1_000_000_000 + 1},
            {"phase": "held_for_operator_reconciliation", "reason": "StageBlocked",
             "at_ns": self.now * 1_000_000_000 + 2},
        ]
        self.original_journal = self.receipts_dir / (self.release_id + ".erp-stage.journal.jsonl")
        private_write(self.original_journal,
                      b"".join(canonical(row) + b"\n" for row in self.original_rows))
        self.terminal = root / "original-terminal.json"
        private_write(self.terminal, canonical({
            "schema": "abit.orch21.erp-stage-held-readonly-diagnostic.v1",
            "release_id": self.release_id, "read_only": True, "guest_writes": False,
            "host_journal_sha256": digest(self.original_journal.read_bytes()),
            "intent_file": {"sha256": self.original_stage_sha},
            "install": {"file": {"sha256": self.original_install_sha}},
            "intent": {
                "phase": recovery.EXPECTED_PHASE,
                "new_ids": copy.deepcopy(guest_contract.NEW_IDS),
                "migration": {"exit_code": 0, "search_index": {"exit_code": 0}},
                "metadata_preservation": {
                    "phase": "verified", "classification_applied": True,
                    "runtime_source_inventory_verified": True,
                    "temporary_exports_removed": True,
                },
                "original_request_replayed": False,
                "database_rollback_performed": False, "v2_activation_performed": False,
            },
            "pending_unit_jobs": [], "operation_lock": {"matching_proc_locks": []},
            "observed_at_unix": self.now + 1,
        }))
        source_hashes = {}
        for key, relative in recovery.SOURCE_PATHS.items():
            source = actual_root / relative
            target = self.repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            target.chmod(0o644)
            source_hashes[key] = digest(target.read_bytes())
        f.git("add", ".")
        self.commit = f.commit_source()
        self.ci_sha = digest(b"fixture-new-recovery-ci-artifact")
        self.request = {
            "schema": "abit.orch21.erp-postmigration-recovery-request.v1",
            "recovery_command_id": self.recovery_command_id,
            "release_id": self.release_id,
            "original_command_id": self.command_id,
            "original_guest_manifest_sha256": self.original["guest_manifest_sha256"],
            "original_stage_intent_sha256": self.original_stage_sha,
            "original_install_intent_sha256": self.original_install_sha,
            "original_operator_sha256": self.original["source_sha256"]["erp_eight_operator"],
            "terminal_evidence_sha256": digest(self.terminal.read_bytes()),
            "guard_preimage_sha256": digest(self.guard_preimage),
            "guard_candidate_sha256": digest(self.guard_candidate),
            "guard_candidate_base64": base64.b64encode(self.guard_candidate).decode("ascii"),
        }
        self.manifest = {
            "schema": recovery.SCHEMA, "purpose": recovery.PURPOSE,
            "ready_for_recovery": True, "ready_for_production": False,
            "release_id": self.release_id, "command_id": self.command_id,
            "recovery_command_id": self.recovery_command_id,
            "worktree": {"head": self.commit, "dirty": False},
            "source_sha256": source_hashes, "recovery_ci_sha256": self.ci_sha,
            "guest_request": copy.deepcopy(self.request),
            "original_stage": {
                "source_commit": self.original["worktree"]["head"],
                "host_manifest": {"path": str(self.original_path),
                                  "sha256": digest(self.original_path.read_bytes())},
                "guest_manifest": {"path": str(self.guest_path),
                                   "sha256": digest(self.guest_path.read_bytes())},
                "host_journal": {"path": str(self.original_journal),
                                 "sha256": digest(self.original_journal.read_bytes())},
                "approval_sha256": self.original_approval_sha,
                "stage_intent_sha256": self.original_stage_sha,
                "install_intent_sha256": self.original_install_sha,
                "operator_sha256": self.original["source_sha256"]["erp_eight_operator"],
                "terminal_evidence": {"path": str(self.terminal),
                                      "sha256": digest(self.terminal.read_bytes())},
            },
        }
        for key in ("native_erp_site_id", "native_governance_pr20_head",
                    "native_governance_pr22_head", "native_erp_source",
                    "native_erp_deployment", "old_primary_identity",
                    "ssh_config_sha256", "release_authorization"):
            self.manifest[key] = copy.deepcopy(self.original[key])
        self.write_manifest()
        self.receipts = {}
        policy = self.manifest["release_authorization"]["signoff_policy"]
        roles = recovery.ROLES
        for role in roles:
            receipt = copy.deepcopy(f.receipts[role])
            receipt.update(
                schema=recovery.RECEIPT_SCHEMA, purpose=recovery.PURPOSE,
                kind=role, manifest_sha256=self.manifest_sha, commit=self.commit,
                release_id=self.release_id, command_id=self.command_id,
                recovery_command_id=self.recovery_command_id, site_id="erp.abit.ai",
                status=roles[role] if isinstance(roles, dict) else f.receipts[role]["status"],
                issued_at_unix=self.now - 5, expires_at_unix=self.now + 1800,
                original_stage_manifest_sha256=self.manifest["original_stage"]["host_manifest"]["sha256"],
                original_stage_journal_sha256=self.manifest["original_stage"]["host_journal"]["sha256"],
                original_stage_intent_sha256=self.original_stage_sha,
                original_install_intent_sha256=self.original_install_sha,
                terminal_evidence_sha256=self.request["terminal_evidence_sha256"],
                guard_candidate_sha256=self.request["guard_candidate_sha256"],
                guest_request_sha256=digest(canonical(self.request)),
                v2_activation_permitted=False, database_rollback_permitted=False,
                migration_replay_permitted=False, index_replay_permitted=False,
                original_request_replayed=False,
            )
            self.receipts[role] = receipt
        self.receipts["operator_recovery"].update(
            old_primary_identity=copy.deepcopy(self.primary),
            mutation_scope=recovery.PURPOSE, terminal_effect_verified=True,
            original_journals_preserved=True)
        self.receipts["independent_review"].update(
            decision="ACCEPTED", recovery_only_reviewed=True,
            no_migration_replay_reviewed=True, guard_delta_reviewed=True)
        self.receipts["azure_ci"].update(
            source_commit=self.commit, artifact_sha256=self.ci_sha,
            erp_recovery_tests_passed=True,
            recovery_source_sha256=copy.deepcopy(source_hashes))
        self.receipts["qa"].update(decision="ACCEPTED", artifact_sha256=self.ci_sha)
        self.receipts["release_approval"].update(
            decision="ACCEPTED", approved_by=policy["operator_id"])
        self.seal_all()

    def write_manifest(self):
        raw = canonical(self.manifest)
        self.manifest_sha = digest(raw)
        self.manifest_path = self.receipts_dir / (
            "erp-stage-recovery-" + self.release_id + "-" + self.manifest_sha + ".manifest.json")
        private_write(self.manifest_path, raw)

    def receipt_path(self, role):
        return recovery._receipt_path(self.receipts_dir, self.recovery_command_id, role)

    def seal(self, role, key=None):
        receipt = self.receipts[role]
        raw = canonical({
            "receipt": receipt,
            "signature": base64.b64encode((key or self.keys[role]).sign(canonical(receipt))).decode("ascii"),
        })
        private_write(self.receipt_path(role), raw)
        return digest(raw)

    def seal_all(self):
        hashes = {}
        for role in recovery.ROLES:
            if role == "release_approval":
                self.receipts[role]["evidence_envelope_sha256"] = dict(hashes)
            hashes[role] = self.seal(role)
        return hashes

    def authorize(self, **kwargs):
        return recovery.verify_recovery_authorization(
            self.manifest, self.manifest_sha, self.commit,
            self.receipts_dir, self.trust_dir, now=kwargs.pop("now", self.now), **kwargs)

    def arguments(self):
        return (self.manifest_path, self.manifest_sha, self.receipts_dir,
                self.trust_dir, self.source_root)


class RecoveryAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="orch21-recovery-host-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.fixture = RecoveryFixture(Path(self.temp.name).resolve())
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(sys, "dont_write_bytecode", True))
        self.release = recovery.stage.release
        self.stack.enter_context(patch.object(
            self.release, "APPROVED_TRUST_DIR", self.fixture.trust_dir))
        self.stack.enter_context(patch.object(
            self.release, "APPROVED_RECEIPT_KEY_SHA256", self.fixture.fingerprints))
        self.stack.enter_context(patch.object(
            self.release, "APPROVED_TRUST_OWNER_UID", os.geteuid()))
        # Production constants remain immutable in the source. These fixtures
        # bind the same finite checks to actual private files and real Git
        # objects created for this test, never to production evidence.
        f = self.fixture
        fixed = {
            "ORIGINAL_COMMIT": f.original["worktree"]["head"],
            "ORIGINAL_HOST_SHA": digest(f.original_path.read_bytes()),
            "ORIGINAL_GUEST_SHA": digest(f.guest_path.read_bytes()),
            "ORIGINAL_JOURNAL_SHA": digest(f.original_journal.read_bytes()),
            "ORIGINAL_APPROVAL_SHA": f.original_approval_sha,
            "ORIGINAL_INTENT_SHA": f.original_stage_sha,
            "ORIGINAL_INSTALL_SHA": f.original_install_sha,
            "ORIGINAL_OPERATOR_SHA": f.original["source_sha256"]["erp_eight_operator"],
            "TERMINAL_SHA": digest(f.terminal.read_bytes()),
        }
        for name, value in fixed.items():
            self.stack.enter_context(patch.object(recovery, name, value))

    def denied(self, operation):
        with self.assertRaises((RuntimeError, ValueError, OSError)):
            operation()

    def test_fresh_six_real_role_signatures_authorize_only_recovery(self):
        f = self.fixture
        result = f.authorize()
        self.assertEqual(set(result["receipts"]), set(recovery.ROLES))
        self.assertEqual(set(result["envelope_sha256"]), set(recovery.ROLES))
        for role, receipt in result["receipts"].items():
            self.assertEqual(receipt["purpose"], recovery.PURPOSE)
            self.assertEqual(result["envelope_sha256"][role], digest(f.receipt_path(role).read_bytes()))
        self.assertFalse(any(f.receipts_dir.glob("*.erp-stage-recovery.journal.jsonl")))

    def test_recovery_receipt_address_rejects_path_injection_and_unknown_roles(self):
        f = self.fixture
        for bad in ("../RECOVERY", "/RECOVERY", "LOWER-case", "A.B-CDEF",
                    "A" * 101, "", True, None):
            with self.subTest(command=bad):
                self.denied(lambda: recovery._receipt_path(f.receipts_dir, bad, "release_approval"))
        for bad in ("../release_approval", "rollback-release_approval", "", None):
            with self.subTest(role=bad):
                self.denied(lambda: recovery._receipt_path(f.receipts_dir, f.recovery_command_id, bad))

    def test_recovery_receipts_do_not_fall_back_to_stage_or_other_recovery(self):
        f = self.fixture
        for role in recovery.ROLES:
            current = f.receipt_path(role)
            raw = current.read_bytes()
            current.unlink()
            alternatives = [
                f.receipts_dir / ("erp-stage-" + f.release_id + "." + role + ".json"),
                f.receipts_dir / ("erp-stage-" + role + ".json"),
                recovery._receipt_path(f.receipts_dir, "OTHER-RECOVERY-0001", role),
            ]
            before = {p: p.read_bytes() if p.exists() else None for p in alternatives}
            try:
                for p in alternatives:
                    private_write(p, raw)
                with self.subTest(role=role):
                    self.denied(f.authorize)
            finally:
                private_write(current, raw)
                for p, old in before.items():
                    if old is None:
                        p.unlink()
                    else:
                        private_write(p, old)

    def test_tampered_envelope_signature_is_denied(self):
        f = self.fixture
        value = json.loads(f.receipt_path("qa").read_bytes())
        value["receipt"]["status"] = "changed"
        private_write(f.receipt_path("qa"), canonical(value))
        self.denied(f.authorize)

    def test_release_approval_cannot_be_signed_by_another_role_key(self):
        f = self.fixture
        f.seal("release_approval", f.keys["backup"])
        self.denied(f.authorize)

    def test_old_stage_signature_domain_cannot_authorize_recovery(self):
        f = self.fixture
        f.receipts["release_approval"]["schema"] = "abit.orch21.erp-stage-receipt.v1"
        f.receipts["release_approval"]["purpose"] = "stage_erp_dependencies_only"
        f.seal_all()
        self.denied(f.authorize)

    def test_cross_release_command_source_and_manifest_bindings_are_denied(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["operator_recovery"])
        changes = {
            "release_id": "ABIT-ORCH-21-20261205-v2-r2",
            "command_id": "ORCH21-ERP-STAGE-20261205-02",
            "recovery_command_id": "OTHER-RECOVERY-0001",
            "commit": "0" * 40, "manifest_sha256": "0" * 64,
            "site_id": "other.example.test",
            "original_stage_manifest_sha256": "1" * 64,
            "original_stage_journal_sha256": "2" * 64,
            "original_stage_intent_sha256": "3" * 64,
            "original_install_intent_sha256": "4" * 64,
            "terminal_evidence_sha256": "5" * 64,
            "guard_candidate_sha256": "6" * 64,
            "guest_request_sha256": "7" * 64,
        }
        for key, bad in changes.items():
            with self.subTest(field=key):
                f.receipts["operator_recovery"] = {**original, key: bad}
                f.seal_all()
                self.denied(f.authorize)
        f.receipts["operator_recovery"] = original
        f.seal_all()

    def test_recovery_authority_must_not_permit_replay_restore_or_v2_activation(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["release_approval"])
        flags = ("v2_activation_permitted", "database_rollback_permitted",
                 "migration_replay_permitted", "index_replay_permitted",
                 "original_request_replayed")
        for field in flags:
            for value in (True, 0, "false", None):
                with self.subTest(field=field, value=value):
                    f.receipts["release_approval"] = {**original, field: value}
                    f.seal_all()
                    self.denied(f.authorize)
        f.receipts["release_approval"] = original
        f.seal_all()

    def test_expired_future_boolean_and_unbounded_authority_times_are_denied(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["release_approval"])
        for issued, expires in (
                (f.now - 120, f.now - 1), (f.now + 60, f.now + 300),
                (f.now - 5, f.now + 3601), (True, f.now + 30),
                (f.now - 5, True), (f.now + 1, f.now)):
            with self.subTest(issued=issued, expires=expires):
                f.receipts["release_approval"] = {
                    **original, "issued_at_unix": issued, "expires_at_unix": expires}
                f.seal_all()
                self.denied(f.authorize)
        f.receipts["release_approval"] = original
        f.seal_all()

    def test_approval_binds_actual_first_five_envelope_bytes(self):
        f = self.fixture
        f.receipts["qa"]["issued_at_unix"] -= 1
        f.seal("qa")
        self.denied(f.authorize)

    def test_recovery_ci_binds_exact_pipeline_source_agent_and_test_evidence(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["azure_ci"])
        changes = {
            "pipeline_id": 199, "pool_id": 120, "queue_id": 2441, "agent_id": 257,
            "source_commit": "0" * 40, "artifact_sha256": "0" * 64,
            "erp_recovery_tests_passed": False, "tests_passed": False,
            "recovery_source_sha256": {},
            "erp_app_commit": "0" * 40, "erp_app_tree": "0" * 40,
        }
        for key, bad in changes.items():
            with self.subTest(field=key):
                f.receipts["azure_ci"] = {**original, key: bad}
                f.seal_all()
                self.denied(f.authorize)
        f.receipts["azure_ci"] = original
        f.seal_all()

    def test_operator_requires_terminal_effect_and_original_journal_preservation(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["operator_recovery"])
        for key, bad in (("terminal_effect_verified", False),
                         ("original_journals_preserved", False),
                         ("mutation_scope", "stage_erp_dependencies_only"),
                         ("old_primary_identity", {})):
            with self.subTest(field=key):
                f.receipts["operator_recovery"] = {**original, key: bad}
                f.seal_all()
                self.denied(f.authorize)
        f.receipts["operator_recovery"] = original
        f.seal_all()

    def test_recovery_review_requires_all_three_specific_reviews(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["independent_review"])
        for key in ("recovery_only_reviewed", "no_migration_replay_reviewed", "guard_delta_reviewed"):
            with self.subTest(field=key):
                f.receipts["independent_review"] = {**original, key: False}
                f.seal_all()
                self.denied(f.authorize)
        f.receipts["independent_review"] = original
        f.seal_all()

    def test_backup_artifact_substitution_is_not_authorized_by_new_signatures(self):
        f = self.fixture
        row = f.receipts["backup"]["artifacts"]["isolated_restore_evidence"]
        path = Path(row["path"])
        private_write(path, canonical({"fixture": "changed restore evidence"}))
        f.seal_all()
        self.denied(f.authorize)

    def test_changed_backup_binding_to_original_guest_is_denied(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["backup"])
        for key in ("isolated_restore_verified", "stopped_writers_verified",
                    "schema_compatible_rollback_verified"):
            with self.subTest(flag=key):
                f.receipts["backup"] = {**original, key: False}
                f.seal_all()
                self.denied(f.authorize)
        f.receipts["backup"] = original
        f.seal_all()

    def test_world_readable_or_linked_recovery_envelope_is_denied(self):
        f = self.fixture
        path = f.receipt_path("qa")
        path.chmod(0o644)
        self.denied(f.authorize)
        path.chmod(0o600)
        linked = self.fixture.root / "linked-qa.json"
        os.link(path, linked)
        self.denied(f.authorize)

    def test_replaced_trust_key_does_not_become_authorized(self):
        f = self.fixture
        replacement = Ed25519PrivateKey.generate()
        public = replacement.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        private_write(f.trust_dir / "release_approval.pem", public)
        f.seal("release_approval", replacement)
        self.denied(f.authorize)

    def test_shared_role_key_is_denied_even_with_valid_signatures(self):
        f = self.fixture
        public = f.keys["operator_recovery"].public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        private_write(f.trust_dir / "backup.pem", public)
        f.keys["backup"] = f.keys["operator_recovery"]
        f.fingerprints["backup"] = digest(public)
        f.seal_all()
        self.denied(f.authorize)

    def test_unearned_independent_review_and_guard_waiver_are_denied(self):
        f = self.fixture
        for role in ("independent_review", "qa", "release_approval"):
            original = copy.deepcopy(f.receipts[role])
            with self.subTest(role=role):
                f.receipts[role]["independent_human_review_claimed"] = True
                f.seal_all()
                self.denied(f.authorize)
            f.receipts[role] = original
        f.seal_all()
        f.manifest["release_authorization"]["signoff_policy"]["runtime_guard_waiver_allowed"] = True
        self.denied(f.authorize)



    def load_manifest(self):
        f = self.fixture
        return recovery.load_recovery_manifest(f.manifest_path, f.manifest_sha, f.source_root)

    def test_real_clean_git_and_historical_artifacts_validate_without_boundary_mocks(self):
        f = self.fixture
        original_bytes = f.original_journal.read_bytes()
        value, actual, commit = self.load_manifest()
        self.assertEqual(value, f.manifest)
        self.assertEqual(actual, f.manifest_sha)
        self.assertEqual(commit, f.commit)
        old, guest, rows = recovery._load_original_lineage(value, f.source_root)
        authority = recovery._verify_original_authority(
            value, old, guest, rows, f.receipts_dir, f.trust_dir)
        self.assertEqual(authority["envelope_sha256"]["release_approval"], f.original_approval_sha)
        self.assertEqual(f.original_journal.read_bytes(), original_bytes)
        self.assertEqual(rows[-1]["phase"], "held_for_operator_reconciliation")

    def test_recovery_manifest_cannot_claim_final_production_or_another_scope(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest)
        for key, bad in (
                ("ready_for_production", True), ("ready_for_recovery", 1),
                ("purpose", "stage_erp_dependencies_only"),
                ("release_id", "ABIT-ORCH-21-20261205-v2-r2"),
                ("command_id", "ORCH21-ERP-STAGE-20261205-02")):
            with self.subTest(field=key):
                f.manifest = {**original, key: bad}
                f.write_manifest()
                self.denied(self.load_manifest)
        f.manifest = original
        f.write_manifest()

    def test_changed_manifest_bytes_do_not_match_the_signed_digest(self):
        f = self.fixture
        private_write(f.manifest_path, canonical({**f.manifest, "unexpected": True}))
        self.denied(self.load_manifest)

    def test_manifest_filename_and_original_reference_scope_are_fixed(self):
        f = self.fixture
        foreign = f.receipts_dir / "other-recovery.manifest.json"
        private_write(foreign, f.manifest_path.read_bytes())
        self.denied(lambda: recovery.load_recovery_manifest(foreign, f.manifest_sha, f.source_root))
        f.manifest["original_stage"]["host_manifest"]["path"] = str(foreign)
        f.write_manifest()
        self.denied(self.load_manifest)

    def test_dirty_or_wrong_head_source_is_denied_before_any_dispatch(self):
        f = self.fixture
        drift = f.repository / "unexpected-source.txt"
        drift.write_text("unreviewed fixture source\n")
        self.denied(self.load_manifest)
        drift.unlink()
        f.manifest["worktree"]["head"] = "0" * 40
        f.write_manifest()
        self.denied(self.load_manifest)

    def test_missing_extra_or_changed_recovery_source_pin_is_denied(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest["source_sha256"])
        changes = [
            {key: value for key, value in original.items() if key != "recovery_operator"},
            {**original, "unexpected_helper": "0" * 64},
            {**original, "recovery_postcheck": "0" * 64},
        ]
        for changed in changes:
            with self.subTest(keys=sorted(changed)):
                f.manifest["source_sha256"] = changed
                f.write_manifest()
                self.denied(self.load_manifest)
        f.manifest["source_sha256"] = original
        f.write_manifest()

    def test_clean_committed_helper_substitution_cannot_pass_current_source_verification(self):
        f = self.fixture
        path = f.repository / recovery.SOURCE_PATHS["recovery_controller"]
        path.write_bytes(path.read_bytes() + b"\n# substituted isolated controller\n")
        f.base.git("add", ".")
        f.manifest["worktree"]["head"] = f.base.commit_source()
        f.manifest["source_sha256"]["recovery_controller"] = digest(path.read_bytes())
        f.write_manifest()
        self.denied(self.load_manifest)

    def test_original_host_or_guest_bytes_remain_pinned(self):
        f = self.fixture
        for path in (f.original_path, f.guest_path):
            original = path.read_bytes()
            with self.subTest(path=path.name):
                private_write(path, original + b"\n")
                self.denied(self.load_manifest)
            private_write(path, original)

    def test_guard_delta_cannot_change_more_than_the_exact_reviewed_release_literal(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest["guest_request"])
        bad_candidates = [
            f.guard_preimage,
            f.guard_candidate + b"\n",
            f.guard_candidate.replace(b"GUEST_BACKEND_IDENTITY_CHANGED", b"RELAXED_BACKEND_IDENTITY"),
        ]
        for raw in bad_candidates:
            with self.subTest(size=len(raw)):
                f.manifest["guest_request"] = {
                    **original, "guard_candidate_base64": base64.b64encode(raw).decode("ascii"),
                    "guard_candidate_sha256": digest(raw)}
                f.write_manifest()
                self.denied(self.load_manifest)
        f.manifest["guest_request"] = original
        f.write_manifest()

    def test_guest_request_rejects_extra_authority_or_other_original_intents(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest["guest_request"])
        changes = [
            {**original, "authorization_sha256": "0" * 64},
            {**original, "authorization_expires_at_unix": f.now + 3600},
            {**original, "original_stage_intent_sha256": "0" * 64},
            {**original, "original_install_intent_sha256": "0" * 64},
            {**original, "guard_preimage_sha256": "0" * 64},
            {**original, "recovery_command_id": "OTHER-RECOVERY-0001"},
        ]
        for changed in changes:
            with self.subTest(keys=sorted(changed)):
                f.manifest["guest_request"] = changed
                f.write_manifest()
                self.denied(self.load_manifest)
        f.manifest["guest_request"] = original
        f.write_manifest()

    def test_historical_terminal_evidence_requires_finished_migration_and_preservation(self):
        f = self.fixture
        raw = f.terminal.read_bytes()
        original = json.loads(raw)
        changes = [
            ("migration_exit", lambda d: d["intent"]["migration"].update(exit_code=1)),
            ("index_exit", lambda d: d["intent"]["migration"]["search_index"].update(exit_code=True)),
            ("metadata_phase", lambda d: d["intent"]["metadata_preservation"].update(phase="unknown")),
            ("exports", lambda d: d["intent"]["metadata_preservation"].update(temporary_exports_removed=False)),
            ("pending_job", lambda d: d.update(pending_unit_jobs=[{"id": 1}])),
            ("held_lock", lambda d: d["operation_lock"].update(matching_proc_locks=[1])),
            ("old_observation", lambda d: d.update(observed_at_unix=f.now - 100)),
            ("replayed", lambda d: d["intent"].update(original_request_replayed=True)),
        ]
        for label, mutate in changes:
            with self.subTest(case=label):
                changed = copy.deepcopy(original)
                mutate(changed)
                private_write(f.terminal, canonical(changed))
                f.manifest["original_stage"]["terminal_evidence"]["sha256"] = digest(f.terminal.read_bytes())
                self.denied(lambda: recovery._load_original_lineage(f.manifest, f.source_root))
        private_write(f.terminal, raw)
        f.manifest["original_stage"]["terminal_evidence"]["sha256"] = digest(raw)

    def test_original_stage_journal_must_have_exactly_one_dispatch_and_remain_held(self):
        f = self.fixture
        original = f.original_journal.read_bytes()
        cases = [
            f.original_rows + [copy.deepcopy(f.original_rows[2]), copy.deepcopy(f.original_rows[-1])],
            f.original_rows[:-1] + [{"phase": "erp_stage_verified", "at_ns": f.now * 1_000_000_000 + 2}],
        ]
        for rows in cases:
            with self.subTest(phases=[row["phase"] for row in rows]):
                private_write(f.original_journal, b"".join(canonical(row) + b"\n" for row in rows))
                observed_sha = digest(f.original_journal.read_bytes())
                f.manifest["original_stage"]["host_journal"]["sha256"] = observed_sha
                with patch.object(recovery, "ORIGINAL_JOURNAL_SHA", observed_sha):
                    self.denied(lambda: recovery._load_original_lineage(f.manifest, f.source_root))
        private_write(f.original_journal, original)
        f.manifest["original_stage"]["host_journal"]["sha256"] = digest(original)

    def test_historical_approval_is_read_only_after_current_expiry_but_new_authority_is_not(self):
        f = self.fixture
        rows = recovery._load_original_lineage(f.manifest, f.source_root)[2]
        with patch.object(recovery.time, "time", return_value=f.now + 4000):
            value = recovery._verify_original_authority(
                f.manifest, f.original, f.guest, rows, f.receipts_dir, f.trust_dir)
            self.assertEqual(value["envelope_sha256"]["release_approval"], f.original_approval_sha)
            self.denied(lambda: f.authorize(now=f.now + 4000))

    def test_new_valid_signature_cannot_replace_the_historical_original_approval(self):
        f = self.fixture
        rows = recovery._load_original_lineage(f.manifest, f.source_root)[2]
        f.base.receipts["release_approval"]["issued_at_unix"] -= 1
        f.base.seal("release_approval")
        self.denied(lambda: recovery._verify_original_authority(
            f.manifest, f.original, f.guest, rows, f.receipts_dir, f.trust_dir))


    def fake_actions(self):
        if not hasattr(self, "actions"):
            self.actions = FakeRecoveryActions(self.fixture)
            self.stack.enter_context(patch.object(recovery, "APPROVED_RECOVERY", self.actions))
        return self.actions

    def run_recovery(self, actions=None):
        f = self.fixture
        return recovery.recover_erp_stage(
            *f.arguments(), guest_manifest_copy=f.guest_path,
            actions=actions if actions is not None else self.fake_actions())

    def read_recovery(self):
        f = self.fixture
        actions = self.fake_actions()
        actions.read_only = True
        return recovery.reconcile_recovery(
            *f.arguments(), guest_manifest_copy=f.guest_path, actions=actions)

    def run_preflight(self):
        f = self.fixture
        return recovery.preflight_recovery(
            *f.arguments(), guest_manifest_copy=f.guest_path, actions=self.fake_actions())

    def recovery_journal(self):
        return recovery._journal_path(self.fixture.receipts_dir, self.fixture.manifest)

    def confirm_receipt(self, receipt, mode="verify", **kwargs):
        f = self.fixture
        actions = self.fake_actions()
        return recovery._confirm_guest(
            receipt, f.manifest, actions.request, f.original, f.guest, mode, **kwargs)

    def test_read_only_preflight_proves_fence_without_any_recovery_dispatch(self):
        f = self.fixture
        before = f.original_journal.read_bytes()
        result = self.run_preflight()
        self.assertTrue(result["ready"])
        self.assertFalse(result["recovery_confirmed"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(self.actions.calls, ["preflight"])
        self.assertEqual(self.actions.mutations, 0)
        self.assertFalse(self.recovery_journal().exists())
        self.assertEqual(f.original_journal.read_bytes(), before)

    def test_held_preflight_returns_bound_nonready_evidence_without_dispatch(self):
        actions = self.fake_actions()
        actions.held_at = "preflight"
        result = self.run_preflight()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["ready"])
        self.assertFalse(result["recovery_confirmed"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)
        self.assertFalse(self.recovery_journal().exists())

    def test_recovery_executes_once_and_keeps_original_stage_held(self):
        f = self.fixture
        paths = [f.original_path, f.guest_path, f.original_journal]
        paths += [f.base.receipt_path(role) for role in recovery.ROLES]
        originals = {path: path.read_bytes() for path in paths}
        result = self.run_recovery()
        self.assertEqual(self.actions.calls, ["preflight", "recover", "verify"])
        self.assertEqual(self.actions.mutations, 1)
        self.assertTrue(result["recovery_completed"])
        self.assertTrue(result["recovery_confirmed"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["migration_replayed"])
        self.assertFalse(result["production_acceptance_proven"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertEqual(self.actions.postchecks, 0)
        self.assertEqual({path: path.read_bytes() for path in paths}, originals)
        rows = [json.loads(line) for line in self.recovery_journal().read_bytes().splitlines()]
        self.assertEqual(sum(row["phase"] == "recovery_intent" for row in rows), 1)
        self.assertEqual(rows[-1]["phase"], "recovery_verified")
        self.assertEqual(json.loads(f.original_journal.read_bytes().splitlines()[-1])["phase"],
                         "held_for_operator_reconciliation")

    def test_second_recovery_is_denied_without_a_second_preflight_or_effect(self):
        self.run_recovery()
        calls = list(self.actions.calls)
        raw = self.recovery_journal().read_bytes()
        self.denied(self.run_recovery)
        self.assertEqual(self.actions.calls, calls)
        self.assertEqual(self.actions.mutations, 1)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_lost_recover_acknowledgement_is_held_and_only_read_only_reconciliation_is_allowed(self):
        actions = self.fake_actions()
        actions.fail_at = "recover"
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight", "recover"])
        self.assertEqual(actions.mutations, 1)
        raw = self.recovery_journal().read_bytes()
        self.assertEqual(json.loads(raw.splitlines()[-1])["phase"], "held_for_operator_reconciliation")
        actions.fail_at = None
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight", "recover"])
        result = self.read_recovery()
        self.assertTrue(result["recovery_confirmed"])
        self.assertFalse(result["original_recovery_acknowledged"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(actions.calls, ["preflight", "recover", "verify"])
        self.assertEqual(actions.mutations, 1)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_lost_readback_does_not_resubmit_the_original_recovery(self):
        actions = self.fake_actions()
        actions.fail_at = "verify"
        self.denied(self.run_recovery)
        self.assertEqual(actions.mutations, 1)
        raw = self.recovery_journal().read_bytes()
        actions.fail_at = None
        result = self.read_recovery()
        self.assertTrue(result["recovery_confirmed"])
        self.assertEqual(actions.calls.count("recover"), 1)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_partial_guest_recovery_remains_held_without_postcheck_or_replay(self):
        actions = self.fake_actions()
        actions.held_at = "recover"
        self.denied(self.run_recovery)
        actions.held_at = "verify"
        raw = self.recovery_journal().read_bytes()
        result = self.read_recovery()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["recovery_confirmed"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(actions.mutations, 1)
        self.assertEqual(actions.postchecks, 0)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_confirmed_reconciliation_runs_postcheck_without_promoting_stage_or_wss(self):
        self.run_recovery()
        raw = self.recovery_journal().read_bytes()
        result = self.read_recovery()
        self.assertTrue(result["postdeployment_verified"])
        self.assertTrue(result["original_recovery_acknowledged"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["v1_registration_proven"])
        self.assertFalse(result["production_acceptance_proven"])
        self.assertEqual(self.actions.postchecks, 1)
        self.assertEqual(self.actions.calls.count("recover"), 1)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_expired_recovery_authority_allows_only_its_original_read_only_reconciliation(self):
        f = self.fixture
        self.run_recovery()
        raw = self.recovery_journal().read_bytes()
        original_request = copy.deepcopy(self.actions.call_requests[0])
        deadline = original_request["authorization_expires_at_unix"]
        self.assertEqual(len(original_request), 14)
        self.assertEqual(deadline, min(row["expires_at_unix"] for row in f.receipts.values()))
        with patch.object(recovery.time, "time", return_value=f.now + 4000):
            result = self.read_recovery()
        self.assertTrue(result["recovery_confirmed"])
        self.assertFalse(result["mutation_performed"])
        self.assertLess(deadline, f.now + 4000)
        self.assertTrue(all(request == original_request for request in self.actions.call_requests))
        grant = next(json.loads(line) for line in raw.splitlines()
                     if json.loads(line).get("phase") == "recovery_authorized")
        self.assertEqual(grant["request_sha256"], digest(canonical(original_request)))
        self.assertEqual(result["guest_receipt"]["request_sha256"], grant["request_sha256"])
        self.assertEqual(self.actions.calls.count("recover"), 1)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_expiry_during_read_only_preflight_prevents_mutation(self):
        f = self.fixture
        actions = self.fake_actions()
        clock = [f.now]
        actions.after_call = lambda mode: clock.__setitem__(0, f.now + 4000) if mode == "preflight" else None
        with patch.object(recovery.time, "time", side_effect=lambda: clock[0]):
            self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)
        self.assertFalse(self.recovery_journal().exists())

    def test_expiry_after_expensive_authorization_hashing_is_checked_again_before_dispatch(self):
        f = self.fixture
        actions = self.fake_actions()
        clock, calls = [f.now], [0]
        original = recovery.verify_recovery_authorization

        def verify(*args, **kwargs):
            value = original(*args, **kwargs)
            calls[0] += 1
            if calls[0] == 2:
                clock[0] = f.now + 4000
            return value

        with patch.object(recovery.time, "time", side_effect=lambda: clock[0]), \
                patch.object(recovery, "verify_recovery_authorization", side_effect=verify):
            self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)
        rows = [json.loads(line) for line in self.recovery_journal().read_bytes().splitlines()]
        self.assertEqual(sum(row["phase"] == "recovery_intent" for row in rows), 1)
        self.assertFalse(any(row["phase"] == "recovery_acknowledged" for row in rows))
        self.assertEqual(rows[-1]["phase"], "held_for_operator_reconciliation")

    def test_core_identity_change_after_preflight_blocks_remaining_effects(self):
        actions = self.fake_actions()
        actions.after_call = lambda mode: setattr(actions, "primary_changed", True) if mode == "preflight" else None
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)

    def test_original_journal_change_after_preflight_blocks_dispatch(self):
        f = self.fixture
        actions = self.fake_actions()

        def after(mode):
            if mode == "preflight":
                private_write(f.original_journal, f.original_journal.read_bytes() + b"\n")

        actions.after_call = after
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)

    def test_wrong_adapter_read_only_mode_or_substituted_request_has_no_remote_effect(self):
        actions = self.fake_actions()
        other = FakeRecoveryActions(self.fixture)
        self.denied(lambda: self.run_recovery(other))
        self.assertEqual(other.calls, [])
        actions.read_only = True
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, [])
        actions.read_only = False
        actions.request["authorization_sha256"] = "0" * 64
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, [])

    def test_reconciliation_requires_a_real_prior_single_dispatch_journal(self):
        self.fake_actions()
        self.denied(self.read_recovery)
        self.assertEqual(self.actions.calls, [])
        self.actions.read_only = False
        self.run_recovery()
        rows = [json.loads(line) for line in self.recovery_journal().read_bytes().splitlines()]
        rows.append(copy.deepcopy(next(row for row in rows if row["phase"] == "recovery_intent")))
        private_write(self.recovery_journal(), b"".join(canonical(row) + b"\n" for row in rows))
        calls = list(self.actions.calls)
        self.denied(self.read_recovery)
        self.assertEqual(self.actions.calls, calls)

    def test_reconciliation_rejects_replaced_authority_and_saved_preflight(self):
        f = self.fixture
        self.run_recovery()
        calls = list(self.actions.calls)
        old = f.receipt_path("release_approval").read_bytes()
        f.receipts["release_approval"]["issued_at_unix"] -= 1
        f.seal("release_approval")
        self.denied(self.read_recovery)
        self.assertEqual(self.actions.calls, calls)
        private_write(f.receipt_path("release_approval"), old)
        path = f.receipts_dir / (f.recovery_command_id + ".recovery-preflight.guest.json")
        private_write(path, path.read_bytes() + b"\n")
        self.denied(self.read_recovery)
        self.assertEqual(self.actions.calls, calls)

    def test_postdeployment_http_failure_never_replays_recovery_or_changes_the_journal(self):
        self.run_recovery()
        raw = self.recovery_journal().read_bytes()
        self.actions.postcheck_error = TimeoutError("simulated read-only native HTTP failure")
        self.denied(self.read_recovery)
        self.assertEqual(self.actions.calls.count("recover"), 1)
        self.assertEqual(self.actions.mutations, 1)
        self.assertEqual(self.recovery_journal().read_bytes(), raw)

    def test_confirmed_guest_receipt_cannot_promote_original_stage_or_report_replayed_work(self):
        actions = self.fake_actions()
        original = actions.receipt("verify", actions.request)
        values = []
        for key in ("original_stage_confirmed",):
            value = copy.deepcopy(original)
            value[key] = True
            values.append(value)
        for key in recovery.SAFETY_KEYS:
            value = copy.deepcopy(original)
            value["safety"][key] = True
            values.append(value)
        for value in values:
            with self.subTest(safety=value["safety"]):
                self.denied(lambda: self.confirm_receipt(value))

    def test_confirmed_guest_requires_full_native_identity_and_queue_proofs(self):
        actions = self.fake_actions()
        original = actions.receipt("verify", actions.request)
        changes = [
            ("authenticated_identity", "status_code", 503),
            ("authenticated_identity", "service_user", "other@example.test"),
            ("authenticated_identity", "native_uid", True),
            ("authenticated_identity", "response_sha256", ""),
            ("native_governance", "request_queue_registered", False),
            ("native_governance", "worker_heartbeat_verified", False),
            ("native_governance", "worker_count", 0),
            ("native_governance", "worker_observed_at_unix", self.fixture.now - 10000),
        ]
        for section, key, bad in changes:
            with self.subTest(section=section, field=key):
                value = copy.deepcopy(original)
                value["detail"][section][key] = bad
                self.denied(lambda: self.confirm_receipt(value))

    def test_confirmed_guest_requires_all_four_exact_runtime_source_inventories(self):
        actions = self.fake_actions()
        original = actions.receipt("verify", actions.request)
        for role in stage_fixtures.APP_IMAGE:
            for key, bad in (("observed_file_count", 268), ("compiled_cache_count", 1),
                             ("temporary_export_count", 1), ("source_inventory_sha256", "0" * 64),
                             ("cache_policy", "allow"), ("source_file_count", True)):
                with self.subTest(role=role, field=key):
                    value = copy.deepcopy(original)
                    value["detail"]["source_inventory"]["role_readbacks"][role][key] = bad
                    self.denied(lambda: self.confirm_receipt(value))

    def test_confirmed_guest_requires_preserved79_rows_and_exact_guard_backup(self):
        actions = self.fake_actions()
        original = actions.receipt("verify", actions.request)
        changes = [
            ("metadata_preservation", "protected_row_count", 78),
            ("metadata_preservation", "after_rows_sha256", "0" * 64),
            ("metadata_preservation", "temporary_exports_removed", False),
            ("metadata_preservation", "orphan_scope_verified", False),
            ("guard_backup", "sha256", "0" * 64),
            ("guard_backup", "verified", 1),
            ("guard_backup", "mode", 0o644),
            ("guard_backup", "path", "/root/other-guard.candidate"),
        ]
        for section, key, bad in changes:
            with self.subTest(section=section, field=key):
                value = copy.deepcopy(original)
                value["detail"][section][key] = bad
                self.denied(lambda: self.confirm_receipt(value))

    def test_confirmed_guest_requires_retained_originals_and_inactive_v2(self):
        actions = self.fake_actions()
        original = actions.receipt("verify", actions.request)
        values = []
        value = copy.deepcopy(original)
        value["detail"]["retained_original_app_containers"]["backend"]["running"] = True
        values.append(value)
        value = copy.deepcopy(original)
        value["detail"]["container_roles"]["db"]["id"] = "0" * 64
        values.append(value)
        value = copy.deepcopy(original)
        value["detail"]["unit_states"][guest_contract.V2]["ActiveState"] = "active"
        values.append(value)
        value = copy.deepcopy(original)
        value["detail"]["site_config_sha256"]["megabuild.abit.ai"] = "0" * 64
        values.append(value)
        value = copy.deepcopy(original)
        value["detail"]["legacy_connection_verified"] = True
        values.append(value)
        for value in values:
            with self.subTest(inventory=value["detail"]["container_roles"]["db"]["id"]):
                self.denied(lambda: self.confirm_receipt(value))

    def test_read_only_adapter_and_unreviewed_modes_fail_before_subprocess(self):
        f = self.fixture
        with patch.object(recovery.transport, "FixedV2OperatorCommandRoute", return_value=SimpleNamespace()):
            actions = recovery.FixedRecoveryActions(
                f.manifest, f.original, f.guest, f.source_root,
                self.fake_actions().request, read_only=True)
        with patch.object(recovery.subprocess, "run", side_effect=AssertionError("no subprocess permitted")) as run:
            for mode in ("recover", "stage", "stage-rollback", "migrate", "verify;id"):
                with self.subTest(mode=mode):
                    self.denied(lambda: actions.guest_call(mode, actions.request))
            run.assert_not_called()

    def test_recovery_id_must_be_distinct_from_original_stage_command(self):
        f = self.fixture
        f.manifest["recovery_command_id"] = f.command_id
        f.manifest["guest_request"]["recovery_command_id"] = f.command_id
        f.write_manifest()
        self.denied(self.load_manifest)


    def test_source_archive_evidence_requires_exact_method_bounds_and_derived_directories(self):
        actions = self.fake_actions()
        original = actions.receipt("verify", actions.request)
        changes = [
            ("method", "docker-exec"), ("archive_sha256", ""),
            ("archive_bytes", 0), ("archive_bytes", True),
            ("archive_bytes", 513), ("archive_bytes", 16 * 1024 * 1024 + 512),
            ("directory_count", 999), ("directory_count", True),
            ("directory_inventory_sha256", "0" * 64),
        ]
        for key, bad in changes:
            with self.subTest(field=key, value=bad):
                value = copy.deepcopy(original)
                value["detail"]["source_inventory"]["role_readbacks"]["frontend"][key] = bad
                self.denied(lambda: self.confirm_receipt(value))

    def test_preflight_requires_source_archive_readback_of_all_four_app_containers(self):
        actions = self.fake_actions()
        value = actions.receipt("preflight", actions.request)
        del value["detail"]["source_inventory"]["role_readbacks"]["frontend"]
        self.denied(lambda: self.confirm_receipt(value, "preflight"))
        self.assertEqual(actions.calls, [])
        self.assertFalse(self.recovery_journal().exists())

    def test_delivered_deadline_is_the_minimum_of_all_six_verified_receipts(self):
        f = self.fixture
        original_request = copy.deepcopy(f.manifest["guest_request"])
        self.assertEqual(len(original_request), 12)
        for earliest_role in recovery.ROLES:
            with self.subTest(earliest_role=earliest_role):
                for role, row in f.receipts.items():
                    row["expires_at_unix"] = f.now + (600 if role == earliest_role else 1800)
                f.seal_all()
                authorization = f.authorize()
                request = recovery._delivered_request(f.manifest, authorization)
                self.assertEqual(set(request), set(original_request) | {
                    "authorization_sha256", "authorization_expires_at_unix"})
                self.assertEqual(len(request), 14)
                self.assertIs(type(request["authorization_expires_at_unix"]), int)
                self.assertEqual(request["authorization_expires_at_unix"], f.now + 600)
                self.assertEqual(request["authorization_sha256"],
                                 authorization["envelope_sha256"]["release_approval"])
                self.assertEqual(f.manifest["guest_request"], original_request)
                for row in authorization["receipts"].values():
                    self.assertEqual(row["guest_request_sha256"],
                                     digest(canonical(original_request)))

    def test_delivered_deadline_rejects_missing_extra_or_invalid_authority_times(self):
        f = self.fixture
        verified = f.authorize()
        cases = []
        for missing in recovery.ROLES:
            changed = copy.deepcopy(verified)
            del changed["receipts"][missing]
            cases.append(("missing-" + missing, changed))
        changed = copy.deepcopy(verified)
        changed["receipts"]["unreviewed"] = copy.deepcopy(changed["receipts"]["qa"])
        cases.append(("extra-role", changed))
        for invalid in (None, False, True, 0, -1, 123.0, "123"):
            changed = copy.deepcopy(verified)
            changed["receipts"]["backup"]["expires_at_unix"] = invalid
            cases.append(("invalid-" + repr(invalid), changed))
        changed = copy.deepcopy(verified)
        changed["receipts"]["backup"] = []
        cases.append(("nonobject-role", changed))
        for name, changed in cases:
            with self.subTest(case=name):
                self.denied(lambda: recovery._delivered_request(f.manifest, changed))

    def test_caller_cannot_override_the_delivered_authorization_deadline(self):
        actions = self.fake_actions()
        original = copy.deepcopy(actions.request)
        for changed in (original["authorization_expires_at_unix"] + 3600, None, True,
                        str(original["authorization_expires_at_unix"])):
            with self.subTest(expiry=changed):
                actions.request = {**copy.deepcopy(original),
                                   "authorization_expires_at_unix": changed}
                self.denied(self.run_recovery)
                self.assertEqual(actions.calls, [])
                self.assertEqual(actions.mutations, 0)
                self.assertFalse(self.recovery_journal().exists())
        actions.request = {key: value for key, value in original.items()
                           if key != "authorization_expires_at_unix"}
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, [])
        actions.request = original

    def test_cli_does_not_accept_a_caller_selected_authorization_deadline(self):
        f = self.fixture
        argv = ["erp_stage_recovery_controller.py",
                "--manifest", str(f.manifest_path), "--manifest-sha256", f.manifest_sha,
                "--receipts-dir", str(f.receipts_dir), "--trust-dir", str(f.trust_dir),
                "--source-root", str(f.source_root),
                "--guest-operator-manifest-copy", str(f.guest_path), "--recover",
                "--authorization-expires-at-unix", str(f.now + 7200)]
        with patch.object(sys, "argv", argv), patch.object(
                recovery, "bind_recovery_actions",
                side_effect=AssertionError("invalid CLI must not bind authority")) as bind, \
                patch("sys.stderr"):
            with self.assertRaises(SystemExit) as stopped:
                recovery.main()
        self.assertEqual(stopped.exception.code, 2)
        bind.assert_not_called()
        self.assertFalse(self.recovery_journal().exists())

    def test_recover_internal_held_preflight_retains_code_without_journal_or_save(self):
        f = self.fixture
        actions = self.fake_actions()
        actions.held_at = "preflight"

        def heartbeat_held(mode, value):
            if mode == "preflight":
                value.update(phase="unopened", detail={"check_code": "NATIVE_WORKER_HEARTBEAT"})

        actions.alter = heartbeat_held
        original_journal = f.original_journal.read_bytes()
        original_files = {path.name: digest(path.read_bytes())
                          for path in f.receipts_dir.iterdir() if path.is_file()}
        with patch.object(recovery, "_save_observation",
                          side_effect=AssertionError("held preflight cannot save dispatch evidence")) as save, \
                patch.object(recovery.release, "ReleaseJournal",
                             side_effect=AssertionError("held preflight cannot open a journal")) as journal:
            result = self.run_recovery()
        save.assert_not_called()
        journal.assert_not_called()
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["guest_receipt"]["mode"], "preflight")
        self.assertEqual(result["guest_receipt"]["detail"],
                         {"check_code": "NATIVE_WORKER_HEARTBEAT"})
        for field in ("ready", "mutation_performed", "recovery_completed",
                      "recovery_confirmed", "original_stage_confirmed",
                      "automatic_retry_permitted", "production_acceptance_proven"):
            self.assertIs(result[field], False)
        self.assertEqual(result["authorization_sha256"], actions.request["authorization_sha256"])
        self.assertEqual(result["guest_preflight_sha256"],
                         digest(canonical(result["guest_receipt"])))
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)
        self.assertEqual(actions.postchecks, 0)
        self.assertGreaterEqual(actions.primary_reads, 2)
        self.assertFalse(self.recovery_journal().exists())
        self.assertEqual(f.original_journal.read_bytes(), original_journal)
        self.assertEqual({path.name: digest(path.read_bytes())
                          for path in f.receipts_dir.iterdir() if path.is_file()}, original_files)

    def test_recover_internal_held_preflight_rejects_malformed_or_unbound_receipts(self):
        actions = self.fake_actions()
        actions.held_at = "preflight"
        changes = [
            {"request_sha256": "0" * 64},
            {"authorization_sha256": "0" * 64},
            {"mode": "verify"},
            {"ready": True},
            {"recovery_confirmed": True},
            {"detail": {"check_code": "UNBOUNDED\nDETAIL"}},
            {"detail": {"check_code": "NATIVE_WORKER_HEARTBEAT", "unreviewed": True}},
            {"safety": {**guest_contract.SAFETY, "migration_replayed": True}},
        ]
        with patch.object(recovery, "_save_observation",
                          side_effect=AssertionError("malformed receipt cannot be saved")) as save, \
                patch.object(recovery.release, "ReleaseJournal",
                             side_effect=AssertionError("malformed receipt cannot open a journal")) as journal:
            for changed in changes:
                with self.subTest(fields=sorted(changed)):
                    actions.calls.clear()
                    actions.alter = lambda mode, value, patch_value=changed: value.update(
                        copy.deepcopy(patch_value))
                    self.denied(self.run_recovery)
                    self.assertEqual(actions.calls, ["preflight"])
                    self.assertEqual(actions.mutations, 0)
                    self.assertFalse(self.recovery_journal().exists())
        save.assert_not_called()
        journal.assert_not_called()

    def test_recover_internal_held_preflight_rechecks_core_before_return(self):
        actions = self.fake_actions()
        actions.held_at = "preflight"
        actions.after_call = lambda mode: setattr(actions, "primary_changed", True)
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight"])
        self.assertEqual(actions.mutations, 0)
        self.assertGreaterEqual(actions.primary_reads, 2)
        self.assertFalse(self.recovery_journal().exists())

    def test_postdispatch_held_remains_a_journaled_failure_without_read_only_claim(self):
        actions = self.fake_actions()
        actions.held_at = "recover"
        self.denied(self.run_recovery)
        self.assertEqual(actions.calls, ["preflight", "recover"])
        self.assertEqual(actions.mutations, 1)
        self.assertEqual(actions.postchecks, 0)
        rows = [json.loads(line) for line in self.recovery_journal().read_bytes().splitlines()]
        self.assertEqual(sum(row["phase"] == "recovery_intent" for row in rows), 1)
        self.assertEqual(rows[-1]["phase"], "held_for_operator_reconciliation")
        self.assertFalse(any(row["phase"] == "recovery_acknowledged" for row in rows))
        self.assertFalse(any(row["phase"] == "recovery_verified" for row in rows))

    def fixed_transport_actions(self):
        f = self.fixture
        route = SimpleNamespace(_ssh_argv=lambda command: ["fixture-ssh", command])
        with patch.object(recovery.transport, "FixedV2OperatorCommandRoute", return_value=route):
            return recovery.FixedRecoveryActions(
                f.manifest, f.original, f.guest, f.source_root, self.fake_actions().request)

    def test_fixed_transport_has_exact_mode_timeouts_and_delivers_deadline_only_in_stdin(self):
        actions = self.fixed_transport_actions()
        route_hashes = {
            recovery.transport.SSH_CONFIG: self.fixture.manifest["ssh_config_sha256"],
            recovery.transport.SSH_KNOWN_HOSTS: recovery.transport.APPROVED_SSH_KNOWN_HOSTS_SHA256,
        }
        response = SimpleNamespace(returncode=0, stderr=b"", stdout=b"{}")
        for mode, expected_timeout in (("preflight", 900), ("recover", 2100), ("verify", 900)):
            with self.subTest(mode=mode), patch.object(
                    recovery.transport, "_sha", side_effect=lambda path: route_hashes[path]), \
                    patch.object(recovery.subprocess, "run", return_value=response) as run:
                self.assertEqual(actions.guest_call(mode, actions.request), {})
                run.assert_called_once()
                self.assertEqual(run.call_args.args, (["fixture-ssh", "sudo -n python3 -B -"],))
                self.assertEqual(run.call_args.kwargs["timeout"], expected_timeout)
                self.assertIs(run.call_args.kwargs["capture_output"], True)
                self.assertIs(run.call_args.kwargs["check"], False)
                payload = run.call_args.kwargs["input"]
                self.assertIsInstance(payload, bytes)
                self.assertIn(base64.b64encode(canonical(actions.request)), payload)
                self.assertEqual(len(actions.request), 14)

    def test_fixed_transport_timeout_is_unknown_and_never_retries_the_guest(self):
        actions = self.fixed_transport_actions()
        route_hashes = {
            recovery.transport.SSH_CONFIG: self.fixture.manifest["ssh_config_sha256"],
            recovery.transport.SSH_KNOWN_HOSTS: recovery.transport.APPROVED_SSH_KNOWN_HOSTS_SHA256,
        }
        with patch.object(recovery.transport, "_sha", side_effect=lambda path: route_hashes[path]), \
                patch.object(recovery.subprocess, "run", side_effect=subprocess.TimeoutExpired(
                    ["fixture-ssh"], 2100)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                actions.guest_call("recover", actions.request)
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["timeout"], 2100)


    def test_digest_qualified_manifest_filename_validates_the_exact_current_bytes(self):
        f = self.fixture
        self.assertEqual(f.manifest_path.name,
                         "erp-stage-recovery-" + f.release_id + "-" + f.manifest_sha + ".manifest.json")
        self.assertEqual(digest(f.manifest_path.read_bytes()), f.manifest_sha)
        value, actual_sha, commit = self.load_manifest()
        self.assertEqual(value, f.manifest)
        self.assertEqual(actual_sha, f.manifest_sha)
        self.assertEqual(commit, f.commit)

    def test_manifest_filename_rejects_wrong_embedded_digest_and_legacy_alias(self):
        f = self.fixture
        raw = f.manifest_path.read_bytes()
        names = [
            "erp-stage-recovery-" + f.release_id + "-" + "0" * 64 + ".manifest.json",
            "erp-stage-recovery-" + f.release_id + ".manifest.json",
        ]
        for name in names:
            with self.subTest(name=name):
                foreign = f.receipts_dir / name
                private_write(foreign, raw)
                self.denied(lambda: recovery.load_recovery_manifest(
                    foreign, f.manifest_sha, f.source_root))
        self.assertEqual(f.manifest_path.read_bytes(), raw)


# The fixed remote boundary below never performs external calls.

guest_contract = load_module(
    "isolated_recovery_guest_contract",
    HERE.parents[1] / "deployment/linux/abit-ai/erp_postmigration_recovery_operator.py")


class FakeRecoveryActions:
    """Simulate only the fixed guest/continuity transport, never its authority."""
    def __init__(self, fixture):
        self.fixture = fixture
        self.manifest = copy.deepcopy(fixture.manifest)
        self.original = copy.deepcopy(fixture.original)
        self.original_manifest = self.original
        self.guest = copy.deepcopy(fixture.guest)
        self.request = {**copy.deepcopy(fixture.request),
                        "authorization_sha256": digest(fixture.receipt_path("release_approval").read_bytes()),
                        "authorization_expires_at_unix": min(
                            row["expires_at_unix"] for row in fixture.receipts.values())}
        self.read_only = False
        self.calls = []
        self.call_requests = []
        self.primary_reads = 0
        self.postchecks = 0
        self.mutations = 0
        self.recovered = False
        self.fail_at = None
        self.held_at = None
        self.alter = None
        self.after_call = None
        self.postcheck_error = None
        self.primary_changed = False

    def read_primary(self):
        self.primary_reads += 1
        value = copy.deepcopy(self.fixture.primary)
        if self.primary_changed:
            value["pid"] += 1
        return value

    def guest_call(self, mode, request):
        self.calls.append(mode)
        self.call_requests.append(copy.deepcopy(request))
        if mode == "recover":
            self.mutations += 1
            self.recovered = True
        if mode == self.fail_at:
            raise TimeoutError("simulated original recovery acknowledgement loss")
        value = self.receipt(mode, request)
        if mode == self.held_at:
            value.update(status="held", ready=False, recovery_confirmed=False,
                         phase="before:start-unit:abit-erp-agentic-channel.service",
                         detail={"check_code": "UNIT_START"})
        if self.alter:
            self.alter(mode, value)
        if self.after_call:
            self.after_call(mode)
        return value

    def postcheck(self, original_manifest, guest_observation):
        self.postchecks += 1
        if self.postcheck_error:
            raise self.postcheck_error
        if original_manifest != self.original:
            raise AssertionError("postcheck original manifest changed")
        return {
            "schema": "abit.orch21.erp-recovery-postdeploy-readonly.v1", "passed": True,
            "old_primary_identity_preserved": True, "old_primary_identity": copy.deepcopy(self.fixture.primary),
            "work_submitted": False,
            "runtime_changes_requested": False, "guest_file_writes_requested": False,
            "v2_activation_performed": False, "original_stage_confirmed": False,
            "v1_registration_proven": False, "production_acceptance_proven": False,
        }

    def receipt(self, mode, request):
        f = self.fixture
        final = mode in ("recover", "verify")
        containers = copy.deepcopy(f.guest["containers"])
        retained = {}
        for role, image_role in stage_fixtures.APP_IMAGE.items():
            retained[role] = {**containers[role], "running": False}
            containers[role].update(
                id=guest_contract.NEW_IDS[role],
                image=f.original["candidate_images"][image_role]["guest_image_id"],
                running=final or role in ("backend", "agentic_governance_worker"),
                config_sha256=digest(("fixture-new-config-" + role).encode()),
                host_sha256=digest(("fixture-new-host-" + role).encode()))
        metadata_plan = f.guest["erp_stage"]["metadata_preservation"]
        inventory_sha = digest(canonical(metadata_plan["source_inventory"]))
        directories = {"abit_ai_assistant"}
        for item in metadata_plan["source_inventory"]["files"]:
            directories.update(str(parent) for parent in Path(item["path"]).parents if str(parent) != ".")
        directory_sha = digest(canonical([
            {"path": name, "uid": 1000, "gid": 1000, "mode": 0o755}
            for name in sorted(directories)]))
        row = {
            "source_inventory_sha256": inventory_sha,
            "source_file_count": 269, "observed_file_count": 269,
            "temporary_export_count": 0, "compiled_cache_count": 0,
            "cache_policy": "forbid", "method": "docker-get-archive",
            "archive_sha256": digest(b"fixture-bounded-source-archive"),
            "archive_bytes": 524288, "directory_count": len(directories),
            "directory_inventory_sha256": directory_sha,
        }
        source_roles = tuple(stage_fixtures.APP_IMAGE)
        source_inventory = {
            "source_file_count": 269, "source_inventory_sha256": inventory_sha,
            "cache_policy": "forbid",
            "role_readbacks": {role: copy.deepcopy(row) for role in source_roles},
        }
        metadata = {
            "status": "verified", "plan_sha256": digest(canonical(metadata_plan)),
            "before_rows_sha256": metadata_plan["before_rows_sha256"],
            "after_rows_sha256": metadata_plan["after_rows_sha256"],
            "protected_row_count": 79, "export_files_verified": True,
            "temporary_exports_removed": True, "runtime_source_inventory_verified": True,
            "source_inventory_sha256": inventory_sha,
            "sidebar_classification_retained": True, "orphan_scope_verified": True,
        }
        units = {}
        for unit in guest_contract.UNITS + (guest_contract.V2,):
            active = final and unit != guest_contract.V2
            failed = not final and unit == guest_contract.V1
            units[unit] = {
                "Id": unit, "ActiveState": "active" if active else "failed" if failed else "inactive",
                "SubState": "running" if active else "failed" if failed else "dead",
                "Result": "exit-code" if failed else "success",
                "MainPID": "1234" if active else "0", "ControlPID": "0", "Job": "",
                "NeedDaemonReload": "no", "FragmentPath": "/etc/systemd/system/" + unit,
                "DropInPaths": "",
            }
        plan = f.guest["erp_stage"]
        configs = {
            "erp.abit.ai": plan["legacy_channel"]["files"]["site_config"]["candidate_sha256"],
            "megabuild.abit.ai": plan["site_config_preimages"]["megabuild.abit.ai"],
        }
        if not final:
            configs = {site: digest(("fixture-fenced-" + site).encode()) for site in configs}
        detail = {
            "container_roles": containers,
            "image_roles": copy.deepcopy(f.original["candidate_images"]),
            "metadata_preservation": metadata, "source_inventory": source_inventory,
            "native_runtime": {
                "host_verified": True, "release_id": f.release_id,
                "backend_id": guest_contract.NEW_IDS["backend"],
                "backend_image": containers["backend"]["image"],
                "native_runtime_verified": True, "private_files_verified": 206,
                "runtime_tree_manifest_sha256": plan["legacy_channel"]["files"]["runtime_manifest"]["candidate_sha256"],
                "fixed_client_sha256": plan["legacy_channel"]["files"]["client"]["candidate_sha256"],
            },
            "unit_states": units, "site_config_sha256": configs,
            "retained_original_app_containers": retained,
            "authenticated_identity": ({
                "ready": True, "status_code": 200, "site": "erp.abit.ai",
                "service_user": "ai-developer@abitcons.com", "native_uid": 1000,
                "response_sha256": digest(b"fixture-identity-response")} if final else None),
            "native_governance": f.base.queue() if final else None,
            "legacy_connection_verified": False, "original_process_absent": True,
            "global_lock_exclusive": True,
            "guard_backup": {"path": "/root/orch21-erp-stage-" + f.release_id + "-host_guard.candidate",
                             "sha256": digest(f.guard_preimage), "uid": 0, "gid": 0,
                             "mode": 0o600, "verified": True},
            "check_code": "VERIFIED_FINAL" if final else "VERIFIED_FENCED_PRECONDITIONS",
        }
        return {
            "schema": recovery.RECEIPT_SCHEMA, "mode": mode,
            "recovery_command_id": f.recovery_command_id, "release_id": f.release_id,
            "original_command_id": f.command_id, "request_sha256": digest(canonical(request)),
            "authorization_sha256": request["authorization_sha256"],
            "original_guest_manifest_sha256": f.manifest["original_stage"]["guest_manifest"]["sha256"],
            "original_stage_intent_sha256": f.original_stage_sha,
            "original_install_intent_sha256": f.original_install_sha,
            "status": "confirmed" if final else "ready",
            "phase": "confirmed" if final else "absent", "ready": not final,
            "recovery_confirmed": final, "original_stage_confirmed": False,
            "guard_sha256": digest(f.guard_candidate if final else f.guard_preimage),
            "recovery_intent_sha256": digest(b"fixture-recovery-intent") if final else None,
            "detail": detail, "safety": dict(guest_contract.SAFETY),
        }
