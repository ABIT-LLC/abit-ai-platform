"""Azure release boundary tests; no runtime, signing keys or network are used."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "azure_canary_phase", Path(__file__).with_name("azure_canary_phase.py"))
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class AzureCanaryPhaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.trust = self.root / "trust"
        self.trust.mkdir(mode=0o700)
        self.artifacts = self.root / "a"
        self.artifacts.mkdir()
        self.manifest = self.trust / "manifest.json"
        self.manifest.write_text("{}")
        self.args = argparse.Namespace(
            expected_commit="a" * 40, release_id="ABIT-ORCH-21-canary",
            manifest_sha256="b" * 64, action="preflight",
            azure_run_id=1234, azure_agent_id=258,
            ci_source=self.root / "s", artifact_dir=self.artifacts)
        self.patchers = [
            mock.patch.object(entry, "TRUST", self.trust),
            mock.patch.object(entry, "PRIVATE_UID", os.geteuid()),
            mock.patch.object(entry, "AGENT_UID", os.geteuid()),
            mock.patch.object(entry, "verify_inputs", return_value=self.manifest),
            mock.patch.object(entry.os, "chown"),
        ]
        for p in self.patchers:
            p.start()
            self.addCleanup(p.stop)
        self.result = {
            "release_id": self.args.release_id, "commit": self.args.expected_commit,
            "manifest_sha256": self.args.manifest_sha256, "ready": True,
        }

    def process(self, data=None, code=0, timeout=False):
        def execute(command, **kwargs):
            self.assertIn("--canary-" + self.args.action, command)
            self.assertFalse(kwargs["check"])
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            kwargs["stdout"].write(json.dumps(data if data is not None else self.result).encode())
            kwargs["stderr"].write(b"original diagnostic")
            if timeout:
                raise subprocess.TimeoutExpired(command, 3600)
            return subprocess.CompletedProcess(command, code)
        return execute

    def summary(self):
        return json.loads((self.artifacts / "canary-phase-summary.json").read_text())

    def preparation_result(self):
        labels = ("watchdog", "backend", "primary", "chrome", "egress", "xvfb", "tunnel", "relay", "edge")
        processes = {label: {"pid": i + 100, "start_ticks": i + 1000, "identity": label}
                     for i, label in enumerate(labels)}
        plan = {"installed_sha256": {"fixture": "1" * 64}, "known_job_references": [],
                "processes_before": processes,
                "oauth_before": {"auth_source_sha256": "2" * 64,
                                 "auth_source_dev": 10, "auth_source_ino": 20}}
        self.manifest.write_text(json.dumps({"v2_preparation": {"relay_edge": plan}}))
        item = {
            "schema": "abit.orch21.relay-edge-preparation.v1.result", "installed": True,
            "installed_sha256": plan["installed_sha256"], "preimage_index_sha256": "3" * 64,
            "protected_processes_preserved": True, "backend_memory_preserved": True,
            "original_request_replayed": False, "native_mutations_performed": False,
            "activation_performed": False, "automatic_restore_permitted": False,
            "legacy_fallback_permitted": False, "job_registry_enumerated": False,
            "known_job_references": [], "job_reference_scope": "caller_known_ids_only_backend_memory_preserved",
            "protected_processes": {k: processes[k] for k in labels if k not in ("relay", "edge")},
            "oauth_source_custody": {
                "sha256": "2" * 64, "uid": 0, "gid": 0, "mode_before": 0o666, "mode_after": 0o644,
                "dev": 10, "ino": 20, "bytes_unchanged": True, "inode_unchanged": True},
        }
        for label in ("relay", "edge"):
            old = processes[label]
            item[label] = {"original": old, "replacement": {
                **old, "pid": old["pid"] + 1000, "start_ticks": old["start_ticks"] + 1000}}
        item["relay"].update(signal_count=1, graceful_original_drain=True, watchdog_restarted=False)
        item["edge"].update(restart_count=1, transport_interruption="bounded_interruption_preserve_backend",
                            graceful_drain_claimed=False, backend_preserved=True)
        return {**self.result, "prepared": True, "route_state": "held", "route_epoch": 1,
                "activation_performed": False, "production_accepted": False,
                "relay_edge_preparation": item, "readback": {"relay_edge_preparation": item}}

    def test_preparation_may_not_enable_route_or_claim_acceptance(self):
        self.args.action = "prepare"
        value = {**self.result, "prepared": True, "route_state": "enabled",
                 "route_epoch": 2, "activation_performed": True,
                 "production_accepted": False}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)) as run:
            self.assertEqual(entry.run_phase(self.args), 2)
        self.assertEqual(run.call_count, 1)
        self.assertTrue(self.summary()["mutation_outcome_requires_reconciliation"])
        self.assertFalse(self.summary()["production_acceptance_proven"])

    def test_preparation_success_remains_held(self):
        self.args.action = "prepare"
        value = self.preparation_result()
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)) as run:
            self.assertEqual(entry.run_phase(self.args), 0)
        self.assertEqual(run.call_count, 1)
        self.assertFalse(self.summary()["production_acceptance_proven"])

    def test_preparation_missing_actual_transport_result_is_held(self):
        self.args.action = "prepare"
        value = self.preparation_result()
        value.pop("relay_edge_preparation")
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)) as run:
            self.assertEqual(entry.run_phase(self.args), 2)
        self.assertEqual(run.call_count, 1)
        self.assertTrue(self.summary()["mutation_outcome_requires_reconciliation"])

    def test_transport_readback_rejects_drift_replay_or_false_graceful_claim(self):
        import copy
        original = self.preparation_result()
        changes = (
            lambda v: v["relay_edge_preparation"].__setitem__("installed_sha256", {}),
            lambda v: v["relay_edge_preparation"].__setitem__("protected_processes", {}),
            lambda v: v["relay_edge_preparation"].__setitem__("original_request_replayed", True),
            lambda v: v["relay_edge_preparation"]["edge"].__setitem__("graceful_drain_claimed", True),
            lambda v: v["relay_edge_preparation"]["relay"].__setitem__("watchdog_restarted", True),
            lambda v: v["relay_edge_preparation"]["oauth_source_custody"].__setitem__("inode_unchanged", False),
        )
        for mutate in changes:
            value = copy.deepcopy(original)
            mutate(value)
            with self.subTest(change=repr(mutate)), self.assertRaises(ValueError):
                entry.verify_transport_preparation(value, self.manifest)

    def test_successful_preflight_does_not_claim_acceptance(self):
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process()) as run:
            self.assertEqual(entry.run_phase(self.args), 0)
        self.assertEqual(run.call_count, 1)
        result = self.summary()
        self.assertFalse(result["production_acceptance_proven"])
        self.assertFalse(result["general_autonomous_governance_enabled"])
        self.assertFalse(result["approval_signing_performed"])
        self.assertEqual(result["status"], "succeeded")

    def test_nonzero_exit_preserves_original_without_retry(self):
        self.args.action = "enroll"
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(code=2)) as run:
            self.assertEqual(entry.run_phase(self.args), 2)
        self.assertEqual(run.call_count, 1)
        result = self.summary()
        self.assertTrue(result["mutation_outcome_requires_reconciliation"])
        self.assertFalse(result["automatic_retry_permitted"])
        originals = list(self.trust.glob("*.stdout"))
        self.assertEqual(len(originals), 1)
        self.assertEqual(json.loads(originals[0].read_bytes()), self.result)

    def test_timeout_retains_received_bytes_and_does_not_retry(self):
        self.args.action = "execute"
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(timeout=True)) as run:
            self.assertEqual(entry.run_phase(self.args), 2)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(self.summary()["failure_class"], "TimeoutExpired")
        self.assertTrue(self.summary()["mutation_outcome_requires_reconciliation"])
        self.assertEqual(list(self.trust.glob("*.stderr"))[0].read_bytes(), b"original diagnostic")

    def test_reusing_azure_run_cannot_invoke_again(self):
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process()) as run:
            self.assertEqual(entry.run_phase(self.args), 0)
            with self.assertRaises(FileExistsError):
                entry.run_phase(self.args)
        self.assertEqual(run.call_count, 1)

    def test_wrong_result_identity_is_held(self):
        value = {**self.result, "commit": "c" * 40}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)):
            self.assertEqual(entry.run_phase(self.args), 2)
        self.assertIsNone(self.summary()["phase_result"])
        self.assertFalse(self.summary()["production_acceptance_proven"])

    def test_enrollment_may_not_claim_production_accepted(self):
        self.args.action = "enroll"
        value = {**self.result, "acceptance_pending": True, "bounded_canary": True,
                 "production_accepted": True}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)):
            self.assertEqual(entry.run_phase(self.args), 2)

    def test_execution_may_not_claim_invocation_started(self):
        self.args.action = "execute"
        value = {**self.result, "phase": "execution", "acceptance_pending": True,
                 "original_invocation_started": True, "production_accepted": False,
                 "task_id": "TASK-original"}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)):
            self.assertEqual(entry.run_phase(self.args), 2)

    def test_acceptance_requires_original_result_without_duplicate(self):
        self.args.action = "accept"
        value = {**self.result, "accepted": True, "bounded_canary": True,
                 "general_autonomous_governance_enabled": False,
                 "result_count": 1, "duplicate_count": 1}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)):
            self.assertEqual(entry.run_phase(self.args), 2)
        self.assertFalse(self.summary()["production_acceptance_proven"])

    def test_valid_acceptance_remains_bounded(self):
        self.args.action = "accept"
        value = {**self.result, "accepted": True, "bounded_canary": True,
                 "general_autonomous_governance_enabled": False,
                 "result_count": 1, "duplicate_count": 0}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)):
            self.assertEqual(entry.run_phase(self.args), 0)
        self.assertTrue(self.summary()["production_acceptance_proven"])
        self.assertFalse(self.summary()["general_autonomous_governance_enabled"])

    def test_rollback_may_not_claim_erp_reversal(self):
        self.args.action = "rollback"
        value = {**self.result, "rollback_policy": "retain_verified_completed_erp",
                 "erp_stage_retained": True, "erp_rollback_performed": True,
                 "uncertain_native_rows_preserved": True}
        with mock.patch.object(entry.subprocess, "run", side_effect=self.process(value)):
            self.assertEqual(entry.run_phase(self.args), 2)

    def test_approved_azure_workspace_uses_exact_sibling_paths(self):
        work = self.root / "approved_work"
        source = work / "1" / "s"
        artifacts = work / "1" / "a"
        source.mkdir(parents=True)
        artifacts.mkdir()
        with mock.patch.object(entry, "AZURE_WORK", work):
            self.assertEqual(entry.azure_paths(source, artifacts), (source, artifacts))

    def test_different_or_guessed_agent_workspace_is_rejected(self):
        source = self.root / "unapproved" / "1" / "s"
        artifacts = source.with_name("a")
        source.mkdir(parents=True)
        artifacts.mkdir()
        with mock.patch.object(entry, "AZURE_WORK", self.root / "approved"):
            with self.assertRaises(ValueError):
                entry.azure_paths(source, artifacts)

    def test_artifacts_cannot_belong_to_another_build(self):
        work = self.root / "approved"
        source = work / "1" / "s"
        artifacts = work / "2" / "a"
        source.mkdir(parents=True)
        artifacts.mkdir(parents=True)
        with mock.patch.object(entry, "AZURE_WORK", work):
            with self.assertRaises(ValueError):
                entry.azure_paths(source, artifacts)

    def test_original_file_create_is_exclusive(self):
        path = self.trust / "original"
        entry.write_new(path, b"first")
        with self.assertRaises(FileExistsError):
            entry.write_new(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"first")

    def test_readback_rejects_symlinks_and_oversize(self):
        original = self.trust / "source"
        original.write_bytes(b"12345")
        link = self.trust / "link"
        link.symlink_to(original)
        with self.assertRaises(ValueError):
            entry.regular(link)
        with self.assertRaises(ValueError):
            entry.regular(original, maximum=4)


if __name__ == "__main__":
    unittest.main()
