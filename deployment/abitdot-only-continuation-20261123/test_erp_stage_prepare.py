"""Isolated signed-host and real remote-program preparation regressions."""
from __future__ import annotations

from contextlib import ExitStack
import base64
import copy
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_erp_stage_controller as core

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "isolated_erp_artifact_prepare", HERE / "erp_stage_artifact_prepare.py")
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)
stage = core.stage
release = core.release


class ERPArtifactPreparationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="orch21-prepare-fixture-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.fixture = core.Fixture(root)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for module, name, value in (
            (prepare, "stage", stage), (prepare, "release", release),
            (prepare, "transport", stage.transport),
            (release, "APPROVED_TRUST_DIR", self.fixture.trust_dir),
            (release, "APPROVED_RECEIPT_KEY_SHA256", self.fixture.fingerprints),
            (release, "APPROVED_TRUST_OWNER_UID", os.geteuid()),
        ):
            self.stack.enter_context(patch.object(module, name, value))
        self.stack.enter_context(patch.object(
            stage, "_guest_manifest",
            side_effect=lambda *_: copy.deepcopy(self.fixture.guest)))
        self.remote_root = root / "simulated-guest-root"
        self.remote_root.mkdir(mode=0o700)
        self.old_operator = b"# fixture old root operator\n"
        core.private_write(self.remote_root / "erp_eight_service_operator.py",
                           self.old_operator)
        self.namespace = {"__name__": "isolated_preparation_remote"}
        exec(compile(prepare.REMOTE_PROGRAM, "<isolated-fixed-remote-program>", "exec"),
             self.namespace)
        # Only the test namespace changes the physical root and uid. The shipped
        # fixed remote program has no caller-supplied filesystem-root override.
        self.namespace["ROOT"] = self.remote_root
        self.namespace["OWNER"] = os.geteuid()
        self.calls = []
        self.dispatch = self.stack.enter_context(
            patch.object(prepare, "_fixed_call", side_effect=self.fixed_call))
        self.configure_sources()

    def configure_sources(self):
        f = self.fixture
        prefix = "/root/orch21-erp-stage-" + f.manifest["release_id"] + "-"
        paths = {"operator": stage.transport.GUEST_OPERATOR_PATH,
                 "guest_manifest": "/root/orch21-erp-" + f.manifest["release_id"] + ".json",
                 "legacy_rollback": prefix + "legacy-rollback.tar"}
        paths.update({role: prefix + role + ".candidate" for role in prepare.ROLES[2:-1]})
        sources = {
            "operator": {
                "path": str(f.repository / stage.SOURCE_PATHS["erp_eight_operator"]),
                "sha256": f.manifest["source_sha256"]["erp_eight_operator"]},
        }
        for role in prepare.ROLES[2:]:
            raw = ("private fixture candidate " + role).encode()
            path = f.receipts_dir / ("prepare-" + role + ".bin")
            core.private_write(path, raw)
            sources[role] = {"path": str(path), "sha256": core.digest(raw)}
            if role == "legacy_rollback":
                f.guest["erp_stage"]["legacy_channel"]["rollback_archive_sha256"] = core.digest(raw)
            else:
                f.guest["erp_stage"]["legacy_channel"]["files"][role]["candidate_sha256"] = core.digest(raw)
        f.receipts["backup"]["artifacts"]["legacy_channel_rollback"] = copy.deepcopy(sources["legacy_rollback"])
        core.private_write(f.guest_path, release.canonical_json(f.guest))
        sources["guest_manifest"] = {
            "path": str(f.guest_path), "sha256": core.digest(f.guest_path.read_bytes())}
        f.manifest["guest_manifest_sha256"] = sources["guest_manifest"]["sha256"]
        f.manifest["erp_stage_artifact_preparation"] = {
            "schema": prepare.SCHEMA,
            "guest_preimages": {
                path: core.digest(self.old_operator) if role == "operator" else None
                for role, path in paths.items()},
            "host_sources": sources,
        }
        self.reseal()

    def reseal(self):
        f = self.fixture
        f.write_manifest()
        for receipt in f.receipts.values():
            receipt["manifest_sha256"] = f.manifest_sha
        for role in ("operator_recovery", "release_approval"):
            f.receipts[role]["guest_manifest_sha256"] = f.manifest["guest_manifest_sha256"]
        f.receipts["release_approval"]["guest_stage_plan_sha256"] = core.data_hash(f.guest["erp_stage"])
        f.seal_all()

    def fixed_call(self, manifest, mode, request):
        self.calls.append(mode)
        return self.namespace["handle"]({"mode": mode, "request": request})

    def request(self):
        f = self.fixture
        return prepare.load_preparation_request(
            f.manifest, f.manifest_sha, f.commit, f.guest, f.authorize(),
            f.source_root, f.guest_path, f.receipts_dir)

    def run_prepare(self, *, verify_only=False):
        f = self.fixture
        return prepare.prepare_artifacts(
            *f.arguments(), guest_manifest_copy=f.guest_path, verify_only=verify_only)

    def journal(self):
        return prepare._journal_path(self.fixture.receipts_dir, self.fixture.manifest)

    def snapshot(self):
        return {p.name: (stat.S_IMODE(p.lstat().st_mode), p.read_bytes())
                for p in self.remote_root.iterdir() if not p.is_symlink()}

    def assert_host_denied(self):
        before = self.snapshot()
        with self.assertRaises((stage.StageBlocked, OSError, ValueError,
                                stage.transport.OperatorRouteDenied)):
            self.run_prepare()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.journal().exists())

    def test_prepares_only_nine_bound_artifacts_and_preserves_old_helper(self):
        expected = self.request()
        result = self.run_prepare()
        self.assertTrue(result["artifacts_prepared"])
        self.assertTrue(result["mutation_performed"])
        self.assertFalse(result["production_acceptance_proven"])
        self.assertFalse(result["v2_activation_performed"])
        self.assertEqual(self.calls, ["prepare"])
        for item in expected["artifacts"].values():
            path = self.remote_root / Path(item["path"]).name
            self.assertEqual(core.digest(path.read_bytes()), item["sha256"])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        backup = self.remote_root / (
            "orch21-erp-stage-" + self.fixture.manifest["release_id"] + "-operator.preimage")
        self.assertEqual(backup.read_bytes(), self.old_operator)
        self.assertEqual(len(list(self.remote_root.iterdir())), 12)
        rows = [json.loads(line) for line in self.journal().read_text().splitlines()]
        self.assertEqual(rows[-1]["phase"], "erp_prepare_verified")

    def test_repeat_is_read_only_after_original_authority_expires(self):
        self.run_prepare()
        snapshot, journal = self.snapshot(), self.journal().read_bytes()
        with patch.object(stage.time, "time", return_value=self.fixture.now + 7200):
            result = self.run_prepare()
        self.assertTrue(result["artifacts_prepared"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(self.calls, ["prepare", "verify"])
        self.assertEqual(self.snapshot(), snapshot)
        self.assertEqual(self.journal().read_bytes(), journal)

    def test_preparation_preserves_coexisting_release_and_legacy_receipts(self):
        f = self.fixture
        own = {f.receipt_path(role): f.receipt_path(role).read_bytes()
               for role in stage.STAGE_RECEIPTS}
        legacy = f.global_receipt_copies()
        other = f.coexisting_release()
        self.assertTrue(self.run_prepare()["artifacts_prepared"])
        guest_before, journal_before = self.snapshot(), self.journal().read_bytes()
        with patch.object(stage.time, "time", return_value=f.now + 7200):
            observed = self.run_prepare(verify_only=True)
        self.assertTrue(observed["artifacts_prepared"])
        self.assertFalse(observed["mutation_performed"])
        self.assertEqual(self.calls, ["prepare", "verify"])
        self.assertEqual(self.snapshot(), guest_before)
        self.assertEqual(self.journal().read_bytes(), journal_before)
        for path, raw in {**own, **legacy, **other["raw_files"]}.items():
            self.assertEqual(path.read_bytes(), raw)

    def test_preparation_cannot_substitute_global_or_foreign_scoped_authority(self):
        f = self.fixture
        legacy = f.global_receipt_copies()
        other = f.coexisting_release()
        path = f.receipt_path("qa")
        original = path.read_bytes()
        path.unlink()
        self.assert_host_denied()
        core.private_write(path, other["paths"]["qa"].read_bytes())
        self.assert_host_denied()
        core.private_write(path, original)
        for path, raw in {**legacy, **other["raw_files"]}.items():
            self.assertEqual(path.read_bytes(), raw)

    def test_bad_signature_and_wrong_purpose_never_reach_guest(self):
        f = self.fixture
        original = f.receipt_path("release_approval").read_bytes()
        value = json.loads(original)
        value["signature"] = base64.b64encode(b"x" * 64).decode()
        core.private_write(f.receipt_path("release_approval"), release.canonical_json(value))
        self.assert_host_denied()
        core.private_write(f.receipt_path("release_approval"), original)
        f.receipts["release_approval"]["purpose"] = "activate_production"
        f.seal("release_approval")
        self.assert_host_denied()

    def test_source_identity_and_dirty_tree_fail_before_remote_effects(self):
        f = self.fixture
        path = f.repository / stage.SOURCE_PATHS["erp_eight_operator"]
        path.write_bytes(path.read_bytes() + b"\n# unapproved source\n")
        self.assert_host_denied()

    def test_extra_guest_target_or_unprotected_host_input_is_rejected(self):
        f = self.fixture
        section = f.manifest["erp_stage_artifact_preparation"]
        section["guest_preimages"]["/etc/systemd/system/unrelated.service"] = None
        self.reseal()
        self.assert_host_denied()
        del section["guest_preimages"]["/etc/systemd/system/unrelated.service"]
        self.reseal()
        Path(section["host_sources"]["site_config"]["path"]).chmod(0o644)
        self.assert_host_denied()

    def test_substituted_private_candidate_bytes_are_not_uploaded(self):
        item = self.fixture.manifest["erp_stage_artifact_preparation"]["host_sources"]["client"]
        core.private_write(Path(item["path"]), b"unreviewed replacement")
        self.assert_host_denied()

    def test_guest_preimage_drift_is_denied_before_any_guest_write(self):
        core.private_write(self.remote_root / "erp_eight_service_operator.py", b"changed operator")
        before = self.snapshot()
        with self.assertRaises(stage.StageBlocked):
            self.run_prepare()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.calls, ["prepare"])
        self.assertIn(b"held_for_operator_reconciliation", self.journal().read_bytes())

    def test_linked_guest_target_is_denied_without_touching_its_referent(self):
        target = self.remote_root / Path(self.request()["artifacts"]["client"]["path"]).name
        outside = self.remote_root.parent / "preserved-business-file"
        outside.write_bytes(b"preserve")
        target.symlink_to(outside)
        with self.assertRaises(stage.StageBlocked):
            self.run_prepare()
        self.assertEqual(outside.read_bytes(), b"preserve")
        self.assertEqual((self.remote_root / "erp_eight_service_operator.py").read_bytes(),
                         self.old_operator)
        self.assertFalse((self.remote_root / "orch21-erp-stage.operation.lock").exists())

    def test_lost_acknowledgement_reconciles_without_repeating_preparation(self):
        original = self.fixed_call
        def lost(manifest, mode, request):
            result = original(manifest, mode, request)
            if mode == "prepare":
                raise TimeoutError("simulated lost original acknowledgement")
            return result
        self.dispatch.side_effect = lost
        with self.assertRaises(stage.StageBlocked):
            self.run_prepare()
        snapshot, journal = self.snapshot(), self.journal().read_bytes()
        with patch.object(stage.time, "time", return_value=self.fixture.now + 7200):
            result = self.run_prepare(verify_only=True)
        self.assertTrue(result["artifacts_prepared"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(self.calls, ["prepare", "verify"])
        self.assertEqual(snapshot, self.snapshot())
        self.assertEqual(journal, self.journal().read_bytes())

    def test_partial_preparation_is_held_and_never_resumed(self):
        replace = self.namespace["replace_file"]
        guest_name = Path(self.request()["artifacts"]["guest_manifest"]["path"]).name
        def fail(directory, name, raw, **kwargs):
            if name == guest_name:
                raise OSError("simulated write interruption")
            return replace(directory, name, raw, **kwargs)
        self.namespace["replace_file"] = fail
        with self.assertRaises(stage.StageBlocked):
            self.run_prepare()
        snapshot, journal = self.snapshot(), self.journal().read_bytes()
        self.namespace["replace_file"] = replace
        result = self.run_prepare()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["artifacts_prepared"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(self.calls, ["prepare", "verify"])
        self.assertEqual(snapshot, self.snapshot())
        self.assertEqual(journal, self.journal().read_bytes())

    def test_reconcile_rejects_replaced_approval_or_original_dispatch(self):
        self.run_prepare()
        self.calls.clear()
        f = self.fixture
        original = f.receipt_path("release_approval").read_bytes()
        f.receipts["release_approval"]["issued_at_unix"] -= 1
        f.seal("release_approval")
        with self.assertRaises(stage.StageBlocked):
            self.run_prepare(verify_only=True)
        self.assertEqual(self.calls, [])
        core.private_write(f.receipt_path("release_approval"), original)
        rows = [json.loads(line) for line in self.journal().read_text().splitlines()]
        dispatch = next(row for row in rows if row["phase"] == "erp_prepare_intent")
        dispatch["command_id"] = "another-preparation-command"
        core.private_write(self.journal(), b"".join(
            release.canonical_json(row) + b"\n" for row in rows))
        with self.assertRaises(stage.StageBlocked):
            self.run_prepare(verify_only=True)
        self.assertEqual(self.calls, [])

    def test_remote_rejects_target_escape_before_creating_intent(self):
        request = self.request()
        request["artifacts"]["client"]["path"] = "/etc/erp/business-config.json"
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.namespace["handle"]({"mode": "prepare", "request": request})
        self.assertEqual(before, self.snapshot())

    def test_shared_stage_lock_prevents_artifact_mutation_during_another_operation(self):
        path = self.remote_root / "orch21-erp-stage.operation.lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = self.snapshot()
            with self.assertRaises(stage.StageBlocked):
                self.run_prepare()
            self.assertEqual(before, self.snapshot())
        finally:
            os.close(fd)

    def test_prepared_artifact_drift_is_reported_without_repair(self):
        self.run_prepare()
        path = self.remote_root / Path(self.request()["artifacts"]["client"]["path"]).name
        core.private_write(path, b"changed prepared candidate")
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.run_prepare(verify_only=True)
        self.assertEqual(self.calls, ["prepare", "verify"])
        self.assertEqual(before, self.snapshot())

    def test_fixed_ssh_program_receives_private_payload_only_on_stdin(self):
        f = self.fixture
        request = self.request()
        reply = self.fixed_call(f.manifest, "prepare", request)
        route = SimpleNamespace(_ssh_argv=lambda command: ["/fixed/ssh", command])
        with patch.object(prepare.transport, "FixedV2OperatorCommandRoute", return_value=route), \
             patch.object(prepare.os, "geteuid", return_value=0), \
             patch.object(prepare.subprocess, "run",
                          return_value=SimpleNamespace(returncode=0, stderr=b"",
                          stdout=release.canonical_json(reply))) as remote:
            # Call the unpatched function captured from the class module source.
            result = self.fixed_call_original(f.manifest, "prepare", request)
        self.assertEqual(result, reply)
        remote.assert_called_once()
        argv = remote.call_args.args[0]
        self.assertEqual(argv, ["/fixed/ssh",
                         "sudo -n python3 -B -c " + prepare.shlex.quote(prepare.REMOTE_PROGRAM)])
        self.assertNotIn("private fixture candidate", " ".join(argv))
        envelope = json.loads(remote.call_args.kwargs["input"])
        self.assertEqual(envelope, {"mode": "prepare", "request": request})
        self.assertEqual(remote.call_args.kwargs["timeout"], 300)

    fixed_call_original = staticmethod(prepare._fixed_call)


if __name__ == "__main__":
    unittest.main()
