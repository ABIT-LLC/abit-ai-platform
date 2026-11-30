"""Isolated release gate and unknown-outcome tests; never touch live Core or ERP."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SOURCE = Path(__file__).with_name("release_controller.py")
spec = importlib.util.spec_from_file_location("orch21_release_controller", SOURCE)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def manifest(commit="a" * 40):
    return {
        "schema_version": 2, "release_id": "ABIT-ORCH-21-fixture-12345678",
        "core_service": release.CORE_SERVICE, "ready_for_production": True,
        "worktree": {"head": commit, "dirty": False},
        "release_authorization": {
            "new_architecture_is_material_scope_change": True,
            "new_explicit_release_approval_required": True,
            "previous_codex_release_approval_reused": False,
        },
        "execution_architecture": {"AI_executor": "ABiTdot only", "fallback_cli": None},
        "native_governance_pr20_head": "2" * 40,
        "native_governance_pr22_head": "3" * 40,
        "native_erp_site_id": "erp-fixture",
        "files": [], "preserved_runtime_lineage": {"schema_version": 1, "modules": []},
    }


class ReleaseControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def package(self, value):
        package = self.root / "package"
        package.mkdir(exist_ok=True)
        path = package / "manifest.json"
        path.write_text(json.dumps(value, sort_keys=True))
        return path, release.sha256_file(path)

    def files(self):
        source = self.root / "source"
        live = self.root / "live"
        package = self.root / "package"
        for root in (source, live, package / "preimages"):
            root.mkdir(parents=True, exist_ok=True)
        (source / "entry.py").write_bytes(b"candidate\n")
        (live / "entry.py").write_bytes(b"original\n")
        (package / "preimages" / "entry.py").write_bytes(b"original\n")
        value = manifest()
        value["runtime_root"] = str(live)
        value["files"] = [{
            "path": "entry.py", "operation": "replace",
            "before_sha256": hashlib.sha256(b"original\n").hexdigest(),
            "candidate_sha256": hashlib.sha256(b"candidate\n").hexdigest(),
            "candidate_mode": 0o640, "preimage_mode": 0o640,
        }]
        path, digest = self.package(value)
        return value, source, live, package, path, digest

    def test_detached_signature_binds_kind_digest_and_commit(self):
        private = Ed25519PrivateKey.generate()
        key = self.root / "release_approval.pem"
        key.write_bytes(private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        receipt = {"schema": "abit.dot-only.release-receipt.v1", "kind": "release_approval",
                   "status": "approved", "release_id": manifest()["release_id"],
                   "manifest_sha256": "b" * 64, "commit": "a" * 40}
        envelope = {"receipt": receipt,
                    "signature": base64.b64encode(private.sign(release.canonical_json(receipt))).decode()}
        path = self.root / "release_approval.json"
        path.write_text(json.dumps(envelope))
        self.assertEqual(release.verify_signed_receipt(path, key, kind="release_approval",
                         manifest_sha256="b" * 64, commit="a" * 40), receipt)
        with self.assertRaises(ValueError):
            release.verify_signed_receipt(path, key, kind="release_approval",
                                          manifest_sha256="c" * 64, commit="a" * 40)
        envelope["receipt"]["status"] = "rejected"
        path.write_text(json.dumps(envelope))
        with self.assertRaises(ValueError):
            release.verify_signed_receipt(path, key, kind="release_approval",
                                          manifest_sha256="b" * 64, commit="a" * 40)

    def test_manifest_refuses_embedded_self_approval_and_dirty_source(self):
        value = manifest()
        path, digest = self.package(value)
        self.assertEqual(release.load_manifest(path, digest)[0], value)
        value["release_authorization"]["manifest_sha256"] = digest
        path, digest = self.package(value)
        with self.assertRaises(release.ReleaseBlocked):
            release.load_manifest(path, digest)
        del value["release_authorization"]["manifest_sha256"]
        value["worktree"]["dirty"] = True
        path, digest = self.package(value)
        with self.assertRaises(release.ReleaseBlocked):
            release.load_manifest(path, digest)

    def test_native_erp_dependency_receipt_requires_exact_deployment_readback(self):
        value = manifest()
        self.assertIn("erp_dependencies", release.REQUIRED_RECEIPTS)
        receipt = {
            "pr20_head": value["native_governance_pr20_head"],
            "pr22_head": value["native_governance_pr22_head"],
            "pr20_deployed": True, "pr22_deployed": True,
            "migration_readback_verified": True, "site_id": "erp-fixture",
            "deployed_app_commit": "4" * 40,
            "deployment_readback_sha256": "5" * 64,
        }
        release.verify_erp_dependency_readback(receipt, value)
        for change in (
            {"pr20_head": "6" * 40},
            {"pr22_head": "7" * 40},
            {"pr20_deployed": False},
            {"pr22_deployed": False},
            {"migration_readback_verified": False},
            {"site_id": ""},
            {"site_id": "another-erp-site"},
            {"deployed_app_commit": "bad"},
            {"deployment_readback_sha256": "bad"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                release.verify_erp_dependency_readback({**receipt, **change}, value)
        del value["native_governance_pr20_head"]
        path, digest = self.package(value)
        with self.assertRaisesRegex(release.ReleaseBlocked, "dependency head"):
            release.load_manifest(path, digest)
        value = manifest()
        value["native_erp_site_id"] = None
        path, digest = self.package(value)
        with self.assertRaisesRegex(release.ReleaseBlocked, "site ID"):
            release.load_manifest(path, digest)

    def test_source_identity_requires_exact_clean_commit(self):
        repo = self.root / "repo"
        source = repo / "backend" / "open_webui"
        source.mkdir(parents=True)
        (source / "entry.py").write_text("candidate\n")
        for args in (("init", "-q"), ("add", "backend/open_webui/entry.py"),
                     ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                      "commit", "-qm", "fixture")):
            subprocess.run(("git", *args), cwd=repo, check=True, capture_output=True)
        commit = subprocess.check_output(("git", "rev-parse", "HEAD"), cwd=repo, text=True).strip()
        value = manifest(commit)
        self.assertEqual(release.verify_source_identity(value, source), commit)
        (repo / "untracked.txt").write_text("unexpected")
        with self.assertRaises(release.ReleaseBlocked):
            release.verify_source_identity(value, source)
        (repo / "untracked.txt").unlink()
        value["worktree"]["head"] = "a" * 40
        with self.assertRaises(release.ReleaseBlocked):
            release.verify_source_identity(value, source)

    def test_file_plan_rejects_duplicate_traversal_and_symlink(self):
        value, source, live, package, _, _ = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        value["files"].append(dict(value["files"][0]))
        with self.assertRaisesRegex(release.ReleaseBlocked, "duplicate"):
            applier.validate_plan()
        value["files"].pop()
        value["files"][0]["path"] = "../entry.py"
        with self.assertRaisesRegex(release.ReleaseBlocked, "normalized"):
            applier.validate_plan()
        value["files"][0]["path"] = "entry.py"
        (source / "entry.py").unlink()
        (source / "entry.py").symlink_to(self.root / "elsewhere")
        with self.assertRaisesRegex(release.ReleaseBlocked, "symlink"):
            applier.validate_plan()

    def test_file_plan_blocks_missing_live_import_before_a_stop(self):
        value, source, live, package, _, _ = self.files()
        (source / "utils").mkdir()
        (source / "utils" / "missing_helper.py").write_text("def run(): pass\n")
        body = b"from open_webui.utils.missing_helper import run\n"
        (source / "entry.py").write_bytes(body)
        value["files"][0]["candidate_sha256"] = hashlib.sha256(body).hexdigest()
        with self.assertRaisesRegex(release.ReleaseBlocked, "import closure"):
            release.ManifestFileApplier(value, source, package).validate_plan()

    def test_import_closure_accepts_conditional_live_exports(self):
        value, source, live, package, _, _ = self.files()
        (source / "utils").mkdir()
        (live / "utils").mkdir()
        (source / "utils" / "conditional.py").write_text("if True:\n    FLAG = 1\n")
        (live / "utils" / "conditional.py").write_text("if True:\n    FLAG = 1\n")
        kept = live / "utils" / "conditional.py"
        info = kept.stat()
        value["preserved_runtime_lineage"]["modules"] = [{
            "path": "utils/conditional.py", "sha256": release.sha256_file(kept),
            "size_bytes": info.st_size, "mode": oct(info.st_mode & 0o777),
            "uid": info.st_uid, "gid": info.st_gid,
        }]
        body = b"from open_webui.utils.conditional import FLAG\n"
        (source / "entry.py").write_bytes(body)
        value["files"][0]["candidate_sha256"] = hashlib.sha256(body).hexdigest()
        self.assertEqual(release.ManifestFileApplier(value, source, package).validate_plan(), 1)

    def test_expected_absence_and_retired_deletions_are_checked(self):
        value, source, live, package, _, _ = self.files()
        value["expected_absence"] = [{"expected": "absent", "path": "utils/retired.py"}]
        value["preserved_runtime_lineage"]["retired_live_only_modules"] = []
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        (live / "utils").mkdir()
        (live / "utils" / "retired.py").write_text("unexpected\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "expected-absent"):
            applier.validate_plan()
        (live / "utils" / "retired.py").unlink()
        value["preserved_runtime_lineage"]["retired_live_only_modules"] = [{
            "path": "utils/legacy.py", "before_sha256": "0" * 64,
        }]
        with self.assertRaisesRegex(release.ReleaseBlocked, "not sealed by a deletion"):
            applier.validate_plan()

    def test_preserved_runtime_lineage_is_sealed_before_a_stop(self):
        value, source, live, package, _, _ = self.files()
        (live / "utils").mkdir()
        preserved = live / "utils" / "kept.py"
        preserved.write_text("def answer(): return 42\n")
        info = preserved.stat()
        value["preserved_runtime_lineage"]["modules"] = [{
            "path": "utils/kept.py", "sha256": release.sha256_file(preserved),
            "size_bytes": info.st_size, "mode": oct(info.st_mode & 0o777),
            "uid": info.st_uid, "gid": info.st_gid,
        }]
        source_body = b"from open_webui.utils.kept import answer\n"
        (source / "entry.py").write_bytes(source_body)
        value["files"][0]["candidate_sha256"] = hashlib.sha256(source_body).hexdigest()
        applier = release.ManifestFileApplier(value, source, package)
        self.assertEqual(applier.validate_plan(), 1)
        extra = live / "utils" / "unsealed.py"
        extra.write_text("UNSEALED = True\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "inventory drift"):
            applier.validate_plan()
        extra.unlink()
        preserved.write_text("def answer(): return 43\n")
        with self.assertRaisesRegex(release.ReleaseBlocked, "lineage drift"):
            applier.validate_plan()
        preserved.write_text("def answer(): return 42\n")
        value["preserved_runtime_lineage"]["modules"] = []
        with self.assertRaisesRegex(release.ReleaseBlocked, "inventory drift"):
            applier.validate_plan()
        with self.assertRaisesRegex(release.ReleaseBlocked, "unsealed-live-only-dependency"):
            applier.validate_import_closure()
        value["preserved_runtime_lineage"]["modules"] = [{
            "path": "utils/kept.py", "sha256": release.sha256_file(preserved),
            "size_bytes": preserved.stat().st_size, "mode": oct(preserved.stat().st_mode & 0o777),
            "uid": preserved.stat().st_uid, "gid": preserved.stat().st_gid,
        }]
        preserved.write_text("from open_webui.entry import absent\n")
        value["preserved_runtime_lineage"]["modules"][0]["sha256"] = release.sha256_file(preserved)
        value["preserved_runtime_lineage"]["modules"][0]["size_bytes"] = preserved.stat().st_size
        with self.assertRaisesRegex(release.ReleaseBlocked, "entry.py:absent"):
            applier.validate_plan()

    def test_unknown_stop_is_never_retried_or_rolled_back(self):
        value, source, live, package, path, digest = self.files()
        receipts = self.root / "receipts"
        receipts.mkdir()
        class Actions:
            stops = starts = releases = 0
            def acquire_core_only(self, *args): return True
            def stop_core_only(self, *args):
                self.stops += 1
                raise TimeoutError("stop performed, acknowledgment lost")
            def start_core_only(self, *args): self.starts += 1
            def release_core_only(self, *args): self.releases += 1
        actions = Actions()
        with patch.object(release, "preflight", return_value={"ready": True, "commit": "a" * 40, "blockers": []}), \
             patch.object(release, "load_manifest", return_value=(value, digest)), \
             patch.object(release, "verify_signed_receipt", return_value={"owner_id": "operator", "maintenance_epoch": "epoch"}):
            with self.assertRaisesRegex(release.ReleaseBlocked, "operator reconciliation"):
                release.apply_release(path, digest, receipts, self.root, source, actions=actions,
                                      check_services=False)
        self.assertEqual((actions.stops, actions.starts, actions.releases), (1, 0, 0))
        self.assertEqual((live / "entry.py").read_bytes(), b"original\n")
        journal = receipts / (value["release_id"] + ".journal.jsonl")
        self.assertTrue(journal.is_file())
        self.assertIn("held_for_operator_reconciliation", journal.read_text())

    def test_unknown_replace_leaves_intent_and_candidate_for_reconciliation(self):
        value, source, live, package, _, digest = self.files()
        journal = release.ReleaseJournal(self.root / "file.journal", digest, "a" * 40, value["release_id"])
        self.addCleanup(journal.close)
        applier = release.ManifestFileApplier(value, source, package)
        replace = os.replace
        def uncertain(src, dst):
            replace(src, dst)
            raise TimeoutError("replace completed, acknowledgment lost")
        with patch.object(release.os, "replace", side_effect=uncertain):
            with self.assertRaises(TimeoutError):
                applier.apply(journal)
        self.assertEqual((live / "entry.py").read_bytes(), b"candidate\n")
        self.assertIn("file_intent", journal.path.read_text())
        self.assertNotIn("file_confirmed", journal.path.read_text())

    def test_post_release_acceptance_requires_one_erp_result_and_no_duplicate(self):
        value = manifest()
        path, digest = self.package(value)
        receipts = self.root / "receipts"
        trust = self.root / "trust"
        receipts.mkdir(); trust.mkdir()
        identity = {"release_id": value["release_id"], "commit": "a" * 40,
                    "manifest_sha256": digest}
        def sign(kind, fields):
            private = Ed25519PrivateKey.generate()
            (trust / (kind + ".pem")).write_bytes(private.public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            receipt = {"schema": "abit.dot-only.release-receipt.v1", "kind": kind,
                       "status": "accepted" if kind == "erp_readback" else "dispatched",
                       "release_id": value["release_id"], "manifest_sha256": digest,
                       "commit": "a" * 40, "deployed_commit": "a" * 40, **fields}
            (receipts / (kind + ".json")).write_text(json.dumps({
                "receipt": receipt,
                "signature": base64.b64encode(private.sign(release.canonical_json(receipt))).decode(),
            }))
        sign("erp_readback", {"task_id": "TASK-fixture-canary", "readback_verified": True,
                              "result_count": 1, "duplicate_count": 0, "original_run_id": "run-fixture"})
        sign("successor", {})
        self.assertEqual(release.verify_acceptance(path, digest, receipts, trust, identity)["duplicate_count"], 0)
        with self.assertRaisesRegex(release.ReleaseBlocked, "deployed identity"):
            release.verify_acceptance(path, digest, receipts, trust,
                                      {**identity, "commit": "b" * 40})
        sign("erp_readback", {"task_id": "TASK-fixture-canary", "readback_verified": True,
                              "result_count": 1, "duplicate_count": 1, "original_run_id": "run-fixture"})
        with self.assertRaisesRegex(release.ReleaseBlocked, "zero duplicate"):
            release.verify_acceptance(path, digest, receipts, trust, identity)

    def test_rollback_rejects_unknown_operation_without_clearing_state(self):
        value, source, live, package, _, _ = self.files()
        applier = release.ManifestFileApplier(value, source, package)
        applier.applied = [{"path": "entry.py", "operation": "mystery"}]
        with self.assertRaisesRegex(release.ReleaseBlocked, "unknown rollback"):
            applier.rollback()
        self.assertEqual(len(applier.applied), 1)


if __name__ == "__main__":
    unittest.main()
