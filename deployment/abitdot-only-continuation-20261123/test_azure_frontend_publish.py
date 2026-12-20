"""Offline filesystem/contract regressions. Execute only in approved Azure CI."""
from contextlib import ExitStack
import copy
import hashlib
import io
import json
import os
import re
from pathlib import Path
import stat
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import yaml

import azure_frontend_publish as publisher


class FrontendPublication(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="abit-frontend-publisher-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.private = self.root / "private"
        self.frontend = self.root / "frontend"
        self.static = self.root / "static"
        for path in (self.private, self.frontend, self.static):
            path.mkdir(mode=0o700)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for module, values in (
            (publisher, {"PRIVATE": self.private, "FRONTEND": self.frontend,
                         "STATIC": self.static, "PRIVATE_UID": os.getuid(),
                         "PRIVATE_GID": os.getgid(), "AGENT_UID": os.getuid(),
                         "GROUP_GID": os.getgid()}),
            (publisher.backup, {"PRIVATE": self.private, "PRIVATE_UID": os.getuid(),
                               "PRIVATE_GID": os.getgid()}),
        ):
            for name, value in values.items():
                self.stack.enter_context(patch.object(module, name, value))
        self.budget = SimpleNamespace(deadline=time.monotonic() + 60, check=Mock())
        self.old_index = self.html("old")
        self.write("index.html", self.old_index)
        self.write("_app/immutable/entry/old.js", b"old-immutable-entry")
        self.write("_app/version.json", b'{"version":"old"}')
        self.write("developer-ui/navigation.js", b"retained-developer-navigation")
        self.write("developer-ui/index.html", b"retained-developer-page")
        self.write("slack-ui/navigation.js", b"retained-slack-navigation")
        self.write("slack-ui/index.html", b"retained-slack-page")
        self.write("preserved-overlay.js", b"original-custom-overlay")
        self.write("favicon.png", b"branding", self.static)
        self.write("loader.js", b"static-loader", self.static)
        self.args = SimpleNamespace(
            action="publish", operation_id="fixture-operation",
            expected_commit="a" * 40, ci_run_id=100, ci_artifact_id=101,
            ci_artifact_sha256="b" * 64, backup_run_id=200,
            backup_result_sha256="c" * 64, azure_run_id=300, azure_agent_id=258,
            ci_source=self.root / "ci" / "s", artifact_dir=self.root / "a",
            plan_sha256="d" * 64, approval_sha256="e" * 64,
        )
        self.args.artifact_dir.mkdir()
        self.identity = {"commit": "a" * 40, "tree": "f" * 40,
                         "source_sha256": {path: publisher.sha(path.encode())
                                           for path in publisher.SOURCE_FILES}}
        for path in publisher.backup.SOURCE_FILES:
            self.identity["source_sha256"][path] = publisher.sha(path.encode())
        self.control = {"primary": {"pid": 123, "start_ticks": 456},
                        "runtime_reference": {"target": "fixed-existing-release"},
                        "backend_sha256": "f" * 64, "configuration_sha256": "a" * 64}
        self.serial = 0

    @staticmethod
    def html(version):
        return ('<!doctype html><html><head><link rel="modulepreload" '
                'href="/_app/immutable/entry/' + version + '.js">'
                '<script src="/static/loader.js"></script>'
                '</head><body><script>start("' + version + '")</script></body></html>').encode()

    def write(self, name, raw, root=None):
        path = (root or self.frontend) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def tree(self, root=None):
        return publisher.scan_tree(root or self.frontend, self.budget)

    def tar(self, entries=None):
        self.serial += 1
        path = self.root / ("candidate-" + str(self.serial) + ".tar.gz")
        entries = entries if entries is not None else [
            ("./", "directory", b""),
            ("./index.html", "file", self.html("new")),
            ("./_app/immutable/entry/new.js", "file", b"new-entry"),
            ("./_app/version.json", "file", b'{"version":"new"}'),
        ]
        with tarfile.open(path, "w:gz") as archive:
            for name, kind, raw in entries:
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                if kind == "directory":
                    member.type = tarfile.DIRTYPE
                elif kind == "symlink":
                    member.type, member.linkname = tarfile.SYMTYPE, "/outside"
                elif kind == "hardlink":
                    member.type, member.linkname = tarfile.LNKTYPE, "index.html"
                elif kind == "fifo":
                    member.type = tarfile.FIFOTYPE
                elif kind == "setid":
                    member.mode = 0o4644
                    member.size = len(raw)
                else:
                    member.size = len(raw)
                archive.addfile(member, io.BytesIO(raw) if member.isreg() else None)
        return path

    def candidate(self, entries=None):
        path = self.tar(entries)
        return path, publisher.candidate_inventory(path, self.budget)

    def planned(self):
        artifact, candidate = self.candidate()
        frontend, static = self.tree(), self.tree(self.static)
        changes, issues = publisher.make_changes(candidate, frontend, static)
        self.assertEqual(issues, [])
        plan = {
            "schema": publisher.SCHEMA + ".plan", "operation_id": self.args.operation_id,
            "created_at_unix": int(time.time()), "source": self.identity,
            "origin": {"ci": {"run_id": 100, "artifact_id": 101}, "backup": {"run_id": 200}},
            "backup": {"run_id": 200, "private_result_sha256": "c" * 64},
            "candidate": candidate, "frontend": frontend, "static": static,
            "control": self.control, "changes": changes, "issues": [],
            "frontend_sha256": publisher.sha(publisher.encoded(frontend)),
            "static_sha256": publisher.sha(publisher.encoded(static)),
            "control_sha256": publisher.sha(publisher.encoded(self.control)),
            "old_links": publisher.index_links(self.old_index),
            "new_links": publisher.index_links(self.html("new")),
            "http_before": {"api_config_sha256": "9" * 64},
        }
        return artifact, plan

    def effect_environment(self):
        stack = ExitStack()
        stack.enter_context(patch.object(publisher, "read_approval", return_value={"status": "approved"}))
        stack.enter_context(patch.object(publisher, "control_snapshot", return_value=self.control))
        stack.enter_context(patch.object(publisher, "source_identity", return_value=self.identity))
        stack.enter_context(patch.object(publisher, "http_readback", return_value={"health_ready": True}))
        return stack

    def journal(self, suffix="fixture.journal.jsonl"):
        return publisher.Journal(publisher.private_path(self.args.operation_id, suffix), self.budget)

    def signed(self, expected, now=1000):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        approval = {**expected, "issued_at_unix": now - 1, "expires_at_unix": now + 100}
        envelope = {"approval": approval,
                    "signature": publisher.base64.b64encode(
                        key.sign(publisher.canonical(approval))).decode()}
        return key, public, approval, envelope

    def injected(self, raw, frontend):
        tags = b""
        for name in publisher.NAVIGATION_PATHS:
            meta = frontend["files"][name]["metadata"]
            version = f"{meta['mtime_ns']:x}-{meta['size']:x}"
            tags += f'<script defer src="/{name}?v={version}"></script>'.encode()
        return raw.replace(b"</head>", tags + b"</head>")

    def frontend_attestation(self):
        counts = dict(publisher.FRONTEND_SUITES)
        hashes = {name: publisher.sha(name.encode()) for name in counts}
        native = {}
        for label, (minimum, paths) in publisher.NATIVE_SUITES.items():
            native[label] = {"source_paths": paths, "tests": minimum, "pass": minimum,
                             "fail": 0, "cancelled": 0, "skipped": 0, "todo": 0,
                             "log_sha256": "a" * 64}
            hashes.update({name: publisher.sha(name.encode()) for name in paths})
        return {
            "schema": "abit.orch21.frontend-tests.v1", "source_commit": "a" * 40,
            "azure_build_id": 100, "azure_agent_id": 258, "passed": True,
            "minimum_tests_by_source": counts, "test_counts_by_source": counts,
            "source_suites": len(counts), "tests": sum(counts.values()),
            "failed": 0, "skipped": 0, "pending": 0, "todo": 0,
            "native_suites": native, "source_sha256": hashes,
            "frontend_deployed": False, "production_acceptance_proven": False,
        }

    def backup_fixture(self):
        incoming = self.args.ci_source.parent / ("frontend-backup-" + str(self.args.azure_run_id))
        incoming.mkdir(parents=True)
        prefix = "core-backup-" + str(self.args.backup_run_id) + "-" + self.args.expected_commit
        artifacts = {}
        for label in publisher.backup.ARTIFACTS:
            raw = ("preserved-" + label).encode()
            if label in {"webui_db_wal", "webui_db_shm"}:
                raw = publisher.encoded({
                    "schema": "abit.orch21.core-backup.v1.forensic-companion",
                    "present": False, "raw_artifact": None,
                    "paired_with_online_backup": False,
                    "restore_with_online_backup_permitted": False,
                    "independent_forensic_capture_only": True,
                })
            path = self.private / (prefix + "." + label + ".original")
            publisher.backup.write_new(path, raw, self.budget)
            artifacts[label] = publisher.private_record(path, self.budget)
        proofs = {}
        for label in ("webui_db", "vector_db"):
            path = self.private / (prefix + "." + label + ".restore.sqlite")
            publisher.backup.write_new(path, b"verified-restore-fixture", self.budget)
            proofs[label] = {
                "method": "online_sqlite_backup_then_exclusive_copy_and_readonly_integrity_check",
                "integrity_check": "ok", "restore_check": "ok",
                "committed_wal_included": True, "raw_wal_paired_with_backup": False,
                "restore_artifact": publisher.private_record(path, self.budget),
            }
        source_hashes = {path: self.identity["source_sha256"][path]
                         for path in publisher.backup.SOURCE_FILES}
        common = {
            "schema": "abit.orch21.core-backup.v1", "commit": self.args.expected_commit,
            "tree": self.identity["tree"], "azure_run_id": self.args.backup_run_id,
            "azure_agent_id": 258, "source_sha256": source_hashes,
        }
        intent = {**common, "primary_before": self.control["primary"],
                  "runtime_reference": self.control["runtime_reference"]}
        result = {
            **common, "status": "verified", "finished_at_unix": int(time.time()),
            "primary_unchanged": True, "runtime_reference": self.control["runtime_reference"],
            "artifacts": artifacts, "sqlite_restore_proofs": proofs,
            "live_mounts_read_only": True, "unsigned_receipt_inputs_only": True,
            "services_restarted": False, "approval_signing_performed": False,
            "deployment_performed": False, "production_acceptance_proven": False,
            "automatic_retry_permitted": False,
        }
        result_path = self.private / (prefix + ".result.json")
        publisher.backup.write_new(self.private / (prefix + ".intent.json"),
                                    publisher.encoded(intent), self.budget)
        publisher.backup.write_new(result_path, publisher.encoded(result), self.budget)
        self.args.backup_result_sha256 = publisher.sha(result_path.read_bytes())
        summary = {
            **common, "schema": "abit.orch21.core-backup.v1.summary",
            "status": "succeeded", "backup_verified": True, "failure_code": None,
            "private_result_sha256": self.args.backup_result_sha256,
            "artifacts": {label: {"sha256": record["sha256"], "bytes": record["metadata"]["size"]}
                          for label, record in artifacts.items()},
            "live_mounts_read_only": True, "unsigned_receipt_inputs_only": True,
            "services_restarted": False, "approval_signing_performed": False,
            "deployment_performed": False, "production_acceptance_proven": False,
            "automatic_retry_permitted": False, "live_configuration_written": False,
            "raw_sidecars_paired_with_online_db": False,
        }
        summary_path = incoming / "core-backup-summary.json"
        summary_path.write_bytes(publisher.encoded(summary))
        return summary_path, summary, result_path, result

    def test_valid_dot_prefixed_tar_is_inventoried_without_extracting(self):
        path, candidate = self.candidate()
        self.assertEqual(candidate["files"]["index.html"]["sha256"], publisher.sha(self.html("new")))
        self.assertEqual(candidate["artifact_sha256"], publisher.sha(path.read_bytes()))
        self.assertEqual((self.frontend / "index.html").read_bytes(), self.old_index)
        self.assertFalse((self.frontend / "_app/immutable/entry/new.js").exists())

    def test_archive_traversal_and_aliases_are_rejected(self):
        for name in ("../outside", "/absolute", "./a/../outside", "a//b",
                     "a\\b", "a:%2e", "a?query", "a#fragment", "a\nb"):
            with self.subTest(name=name):
                path = self.tar([("index.html", "file", b"index"), (name, "file", b"bad")])
                with self.assertRaises(publisher.PublishBlocked):
                    publisher.candidate_inventory(path, self.budget)
        self.assertFalse((self.root.parent / "outside").exists())

    def test_duplicate_and_file_directory_archive_collisions_are_rejected(self):
        cases = [
            [("index.html", "file", b"1"), ("./index.html", "file", b"2")],
            [("index.html", "file", b"1"), ("a", "file", b"2"), ("a/x", "file", b"3")],
            [("index.html", "file", b"1"), ("a/", "directory", b""), ("a", "file", b"3")],
        ]
        for entries in cases:
            with self.subTest(entries=entries), self.assertRaises(publisher.PublishBlocked):
                publisher.candidate_inventory(self.tar(entries), self.budget)

    def test_archive_links_specials_and_setid_are_rejected(self):
        for kind in ("symlink", "hardlink", "fifo", "setid"):
            with self.subTest(kind=kind), self.assertRaisesRegex(
                    publisher.PublishBlocked, "UNSAFE_TAR_MEMBER"):
                publisher.candidate_inventory(self.tar([
                    ("index.html", "file", b"index"), ("unsafe", kind, b"value")]), self.budget)

    def test_archive_size_and_expansion_limits_fail_closed(self):
        path = self.tar([("index.html", "file", b"1234"), ("entry.js", "file", b"5678")])
        with patch.object(publisher, "MAX_FILE", 3), self.assertRaisesRegex(
                publisher.PublishBlocked, "TOO_LARGE"):
            publisher.candidate_inventory(path, self.budget)
        with patch.object(publisher, "MAX_TREE", 5), self.assertRaisesRegex(
                publisher.PublishBlocked, "EXPANSION_TOO_LARGE"):
            publisher.candidate_inventory(path, self.budget)
        with patch.object(publisher, "MAX_MEMBERS", 1), self.assertRaisesRegex(
                publisher.PublishBlocked, "UNSAFE_TAR_MEMBER"):
            publisher.candidate_inventory(path, self.budget)

    def test_tree_leaf_parent_symlinks_and_hardlinks_are_rejected(self):
        outside = self.write("outside", b"outside", self.root)
        link = self.frontend / "linked"
        link.symlink_to(outside)
        with self.assertRaises(publisher.PublishBlocked):
            self.tree()
        link.unlink()
        alias = self.root / "alias"
        alias.symlink_to(self.frontend, target_is_directory=True)
        with self.assertRaises(OSError):
            publisher.scan_tree(alias, self.budget)
        os.link(outside, link)
        with self.assertRaises(publisher.backup.BackupBlocked):
            self.tree()

    def test_static_mismatches_are_exact_and_never_proposed_for_write(self):
        _, candidate = self.candidate([
            ("index.html", "file", self.html("new")),
            ("static/favicon.png", "file", b"different"),
            ("static/missing.png", "file", b"new"),
            ("static/loader.js", "file", b"static-loader"),
        ])
        changes, issues = publisher.make_changes(candidate, self.tree(), self.tree(self.static))
        self.assertEqual([item["path"] for item in issues],
                         ["static/favicon.png", "static/missing.png"])
        self.assertTrue(all(item["code"] == "MOUNTED_STATIC_MISMATCH" for item in issues))
        self.assertTrue(all(not item["path"].startswith("static/") for item in changes))
        self.assertEqual((self.static / "favicon.png").read_bytes(), b"branding")

    def test_immutable_and_retained_module_collisions_hold(self):
        _, candidate = self.candidate([
            ("index.html", "file", self.html("new")),
            ("_app/immutable/entry/old.js", "file", b"replaced"),
            ("developer-ui/navigation.js", "file", b"replaced"),
            ("slack-ui/new.js", "file", b"unreviewed"),
        ])
        _, issues = publisher.make_changes(candidate, self.tree(), self.tree(self.static))
        self.assertEqual({item["code"] for item in issues},
                         {"IMMUTABLE_ASSET_COLLISION", "PRESERVED_OVERLAY_OR_MODULE_DIFFERS"})
        self.assertEqual(len(issues), 3)

    def test_absent_authored_css_is_allowed_but_existing_overlay_difference_is_held(self):
        _, candidate = self.candidate([
            ("index.html", "file", self.html("new")),
            ("abit-chat-presentation-20261107.css", "file", b".authored{display:block}"),
            ("preserved-overlay.js", "file", b"changed-existing-script"),
        ])
        changes, issues = publisher.make_changes(candidate, self.tree(), self.tree(self.static))
        self.assertIn("abit-chat-presentation-20261107.css", [item["path"] for item in changes])
        self.assertEqual(issues, [{"code": "PRESERVED_OVERLAY_OR_MODULE_DIFFERS",
                                   "path": "preserved-overlay.js"}])

    def test_plan_orders_assets_then_mutables_with_index_last(self):
        _, plan = self.planned()
        changes = plan["changes"]
        self.assertEqual(changes[-1]["path"], "index.html")
        self.assertEqual(changes[0]["kind"], "add")
        self.assertEqual([item["path"] for item in changes if item["kind"] == "replace"],
                         ["_app/version.json", "index.html"])

    def test_unreviewed_mutable_and_target_parent_file_are_held(self):
        self.write("custom.json", b"old")
        self.write("parent", b"file")
        _, candidate = self.candidate([
            ("index.html", "file", self.html("new")),
            ("custom.json", "file", b"new"),
            ("parent/child.js", "file", b"child"),
        ])
        _, issues = publisher.make_changes(candidate, self.tree(), self.tree(self.static))
        self.assertEqual({item["code"] for item in issues},
                         {"UNREVIEWED_MUTABLE_PATH", "TARGET_FILE_DIRECTORY_COLLISION"})

    def test_private_tree_archive_preserves_all_files_metadata_and_empty_directories(self):
        (self.frontend / "empty").mkdir()
        before = self.tree()
        path = self.private / "fixture.frontend.tar"
        record = publisher.archive_tree(path, before, self.budget)
        self.assertEqual(record["sha256"], publisher.sha(path.read_bytes()))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with tarfile.open(path) as archive:
            manifest = json.load(archive.extractfile("manifest.json"))
            self.assertEqual(manifest["snapshot"], before)
            self.assertIn("empty", manifest["snapshot"]["directories"])
            self.assertEqual(archive.extractfile("files/index.html").read(), self.old_index)
            self.assertEqual(set(archive.getnames()),
                             {"manifest.json"} | {"files/" + n for n in before["files"]})
        with self.assertRaises(FileExistsError):
            publisher.archive_tree(path, before, self.budget)

    def test_stale_archive_preimage_is_held_and_original_partial_file_retained(self):
        before = self.tree()
        self.write("index.html", b"changed-after-snapshot")
        path = self.private / "partial.frontend.tar"
        with self.assertRaises(publisher.backup.BackupBlocked):
            publisher.archive_tree(path, before, self.budget)
        self.assertTrue(path.exists())
        with self.assertRaises(FileExistsError):
            publisher.archive_tree(path, before, self.budget)

    def test_space_and_time_budget_hold_before_any_private_write(self):
        budget = publisher.Budget()
        with patch.object(publisher.shutil, "disk_usage",
                          return_value=SimpleNamespace(free=publisher.RESERVE - 1)):
            with self.assertRaisesRegex(publisher.PublishBlocked, "SPACE_INSUFFICIENT"):
                publisher.backup.write_new(self.private / "never", b"x", budget)
        self.assertFalse((self.private / "never").exists())
        budget.deadline = 0
        with self.assertRaisesRegex(publisher.PublishBlocked, "TIME_BUDGET"):
            budget.check()

    def test_changed_preimage_is_never_installed(self):
        _, plan = self.planned()
        change = next(item for item in plan["changes"] if item["path"] == "index.html")
        self.write("index.html", b"foreign-edit")
        journal = self.journal()
        with self.assertRaisesRegex(publisher.PublishBlocked, "PREIMAGE_CHANGED"):
            publisher.install_file(change, io.BytesIO(self.html("new")),
                                   self.args.operation_id, 0, journal, self.budget)
        self.assertEqual((self.frontend / "index.html").read_bytes(), b"foreign-edit")
        self.assertEqual(journal.path.read_bytes(), b"")

    def test_atomic_addition_does_not_overwrite_a_racing_file(self):
        _, plan = self.planned()
        change = next(item for item in plan["changes"] if item["kind"] == "add")
        journal = self.journal()
        original = publisher.rename_at

        def race(parent, source, destination, flag):
            self.assertEqual(flag, 1)
            self.write(change["path"], b"foreign-new-file")
            original(parent, source, destination, flag)

        with patch.object(publisher, "rename_at", side_effect=race), self.assertRaisesRegex(
                publisher.PublishBlocked, "ATOMIC_RENAME_FAILED"):
            publisher.install_file(change, io.BytesIO(b"new-entry"),
                                   self.args.operation_id, 0, journal, self.budget)
        self.assertEqual((self.frontend / change["path"]).read_bytes(), b"foreign-new-file")
        self.assertIn(b'"effect-intent"', journal.path.read_bytes())
        self.assertNotIn(b'"effect-observed"', journal.path.read_bytes())

    def test_exchange_race_preserves_and_restores_the_actual_foreign_preimage(self):
        _, plan = self.planned()
        change = next(item for item in plan["changes"] if item["path"] == "index.html")
        journal = self.journal()
        original = publisher.rename_at
        calls = []

        def race(parent, source, destination, flag):
            calls.append(flag)
            if len(calls) == 1:
                self.write("index.html", b"concurrent-author")
            original(parent, source, destination, flag)

        with patch.object(publisher, "rename_at", side_effect=race), self.assertRaisesRegex(
                publisher.PublishBlocked, "DISPLACED_PREIMAGE_CHANGED"):
            publisher.install_file(change, io.BytesIO(self.html("new")),
                                   self.args.operation_id, 0, journal, self.budget)
        self.assertEqual(calls, [2, 2])
        self.assertEqual((self.frontend / "index.html").read_bytes(), b"concurrent-author")
        self.assertIn(b'"exchange-reverted"', journal.path.read_bytes())
        self.assertNotIn(b'"effect-observed"', journal.path.read_bytes())

    def test_lost_observation_retains_original_journal_and_prevents_blind_replay(self):
        _, plan = self.planned()
        change = next(item for item in plan["changes"] if item["path"] == "index.html")
        preserved = self.private / "original.frontend.tar"
        publisher.archive_tree(preserved, plan["frontend"], self.budget)
        journal = self.journal()
        original = journal.append

        def fail_observation(event):
            if event["event"] == "effect-observed":
                raise OSError("fixture interruption")
            original(event)

        with patch.object(journal, "append", side_effect=fail_observation), self.assertRaises(OSError):
            publisher.install_file(change, io.BytesIO(self.html("new")),
                                   self.args.operation_id, 0, journal, self.budget)
        self.assertEqual((self.frontend / "index.html").read_bytes(), self.html("new"))
        self.assertIn(b'"effect-intent"', journal.path.read_bytes())
        self.assertNotIn(b'"effect-observed"', journal.path.read_bytes())
        with tarfile.open(preserved) as archive:
            self.assertEqual(archive.extractfile("files/index.html").read(), self.old_index)
        with self.assertRaisesRegex(publisher.PublishBlocked, "PREIMAGE_CHANGED"):
            publisher.install_file(change, io.BytesIO(self.html("new")),
                                   self.args.operation_id, 1, journal, self.budget)

    def test_full_publish_preserves_static_modules_old_assets_and_exclusive_intent(self):
        artifact, plan = self.planned()
        static_before = self.tree(self.static)
        with self.effect_environment():
            result = publisher.publish(self.args, plan, "d" * 64, artifact,
                                       self.identity, self.budget)
            self.assertEqual(result["status"], "published")
            after = self.tree()
            with self.assertRaises(FileExistsError):
                publisher.publish(self.args, plan, "d" * 64, artifact,
                                  self.identity, self.budget)
        self.assertEqual(self.tree(), after)
        self.assertEqual(self.tree(self.static), static_before)
        self.assertEqual((self.frontend / "index.html").read_bytes(), self.html("new"))
        self.assertTrue((self.frontend / "_app/immutable/entry/old.js").exists())
        self.assertEqual((self.frontend / "preserved-overlay.js").read_bytes(), b"original-custom-overlay")
        for name in publisher.NAVIGATION_PATHS:
            self.assertEqual(after["files"][name], plan["frontend"]["files"][name])
        journal = publisher.private_path(self.args.operation_id, "publish.journal.jsonl")
        events = [json.loads(line) for line in journal.read_text().splitlines()]
        intents = [item["path"] for item in events if item["event"] == "effect-intent"]
        self.assertEqual(intents[-1], "index.html")

    def test_known_applied_record_survives_http_failure_for_scoped_rollback(self):
        artifact, plan = self.planned()
        with self.effect_environment(), patch.object(publisher, "http_readback",
                side_effect=publisher.PublishBlocked("LIVE_HTTP_READ_FAILED")):
            with self.assertRaisesRegex(publisher.PublishBlocked, "LIVE_HTTP_READ_FAILED"):
                publisher.publish(self.args, plan, "d" * 64, artifact,
                                  self.identity, self.budget)
        self.assertTrue(publisher.private_path(self.args.operation_id, "publish.applied.json").exists())
        self.assertFalse(publisher.private_path(self.args.operation_id, "publish.result.json").exists())
        self.assertEqual((self.frontend / "index.html").read_bytes(), self.html("new"))

    def test_rollback_restores_only_known_mutables_and_retains_new_assets(self):
        artifact, plan = self.planned()
        with self.effect_environment():
            publisher.publish(self.args, plan, "d" * 64, artifact, self.identity, self.budget)
            self.args.action = "rollback"
            result = publisher.rollback(self.args, plan, "d" * 64, self.identity, self.budget)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual((self.frontend / "index.html").read_bytes(), self.old_index)
        self.assertEqual((self.frontend / "_app/version.json").read_bytes(), b'{"version":"old"}')
        self.assertEqual((self.frontend / "_app/immutable/entry/new.js").read_bytes(), b"new-entry")
        self.assertEqual(self.tree(self.static), plan["static"])
        events = [json.loads(line) for line in publisher.private_path(
            self.args.operation_id, "rollback.journal.jsonl").read_text().splitlines()]
        self.assertEqual([item["path"] for item in events if item["event"] == "effect-intent"][-1],
                         "index.html")

    def test_rollback_holds_if_candidate_prestate_drifted(self):
        artifact, plan = self.planned()
        with self.effect_environment():
            publisher.publish(self.args, plan, "d" * 64, artifact, self.identity, self.budget)
            self.write("index.html", b"later-unrelated-release")
            self.args.action = "rollback"
            with self.assertRaisesRegex(publisher.PublishBlocked, "ROLLBACK_FRONTEND_PRESTATE_CHANGED"):
                publisher.rollback(self.args, plan, "d" * 64, self.identity, self.budget)
        self.assertEqual((self.frontend / "index.html").read_bytes(), b"later-unrelated-release")
        self.assertFalse(publisher.private_path(self.args.operation_id, "rollback.intent.json").exists())

    def test_unknown_publish_without_applied_record_is_not_rolled_back(self):
        _, plan = self.planned()
        publisher.backup.write_new(publisher.private_path(self.args.operation_id, "publish.intent.json"),
                                    b'{"original":"unknown"}', self.budget)
        self.args.action = "rollback"
        before = self.tree()
        with self.effect_environment(), self.assertRaises(FileNotFoundError):
            publisher.rollback(self.args, plan, "d" * 64, self.identity, self.budget)
        self.assertEqual(self.tree(), before)
        self.assertFalse(publisher.private_path(self.args.operation_id, "rollback.intent.json").exists())

    def test_approval_is_separate_purpose_exact_plan_and_pinned_key(self):
        _, plan = self.planned()
        expected = publisher.approval_expected(plan, "d" * 64, "publish")
        key, public, approval, envelope = self.signed(expected)
        with patch.object(publisher, "KEY_SHA256", publisher.sha(public)):
            self.assertEqual(publisher.verify_approval(
                publisher.encoded(envelope), public, expected, 1000), approval)
            for field, value in (("plan_sha256", "f" * 64),
                                 ("purpose", publisher.SCHEMA + ".rollback"),
                                 ("ci_artifact_sha256", "0" * 64)):
                wrong = {**expected, field: value}
                with self.subTest(field=field), self.assertRaisesRegex(
                        publisher.PublishBlocked, "APPROVAL_BINDING_DIFFERS"):
                    publisher.verify_approval(publisher.encoded(envelope), public, wrong, 1000)
        with patch.object(publisher, "KEY_SHA256", "0" * 64), self.assertRaisesRegex(
                publisher.PublishBlocked, "KEY_DIFFERS"):
            publisher.verify_approval(publisher.encoded(envelope), public, expected, 1000)

    def test_expired_modified_duplicate_and_unknown_approval_fields_fail(self):
        _, plan = self.planned()
        expected = publisher.approval_expected(plan, "d" * 64, "publish")
        _, public, _, envelope = self.signed(expected)
        with patch.object(publisher, "KEY_SHA256", publisher.sha(public)):
            with self.assertRaisesRegex(publisher.PublishBlocked, "NOT_FRESH"):
                publisher.verify_approval(publisher.encoded(envelope), public, expected, 1200)
            altered = copy.deepcopy(envelope)
            altered["approval"]["extra_authority"] = True
            with self.assertRaisesRegex(publisher.PublishBlocked, "BINDING_DIFFERS"):
                publisher.verify_approval(publisher.encoded(altered), public, expected, 1000)
            altered = copy.deepcopy(envelope)
            altered["signature"] = "AAAA"
            with self.assertRaisesRegex(publisher.PublishBlocked, "SIGNATURE_INVALID"):
                publisher.verify_approval(publisher.encoded(altered), public, expected, 1000)
        with self.assertRaisesRegex(publisher.PublishBlocked, "DUPLICATE_JSON_KEY"):
            publisher.decoded(b'{"approval":1,"approval":2}')

    def test_exact_navigation_normalization_binds_inline_bootstrap(self):
        frontend = self.tree()
        served = self.injected(self.old_index, frontend)
        self.assertEqual(publisher.normalize_served_index(served, frontend), self.old_index)
        same_links_wrong_inline = served.replace(b'start("old")', b'start("wrong")')
        self.assertEqual(publisher.index_links(served), publisher.index_links(same_links_wrong_inline))
        with self.assertRaisesRegex(publisher.PublishBlocked, "SERVED_INDEX_BYTES_DIFFER"):
            publisher.normalize_served_index(same_links_wrong_inline, frontend)

    def test_missing_duplicate_wrong_version_and_extra_injection_fail(self):
        frontend = self.tree()
        served = self.injected(self.old_index, frontend)
        cases = [self.old_index,
                 served.replace(b"/developer-ui/navigation.js?v=", b"/developer-ui/navigation.js?v=0"),
                 served.replace(b"</head>", b'<script src="/extra.js"></script></head>'),
                 served.replace(b"</head>", served[served.index(b'<script defer'):served.index(b"</head>")] +
                                b"</head>")]
        for raw in cases:
            with self.subTest(size=len(raw)), self.assertRaises(publisher.PublishBlocked):
                publisher.normalize_served_index(raw, frontend)

    def test_only_evidenced_cache_queries_and_local_asset_paths_are_accepted(self):
        raw = (b'<script src="/project-title-link-20261107.js?v=35811d0ed94c"></script>'
               b'<script src="/developer-ui/navigation.js?v=abc-123"></script>')
        self.assertEqual(publisher.index_links(raw),
                         ["/developer-ui/navigation.js", "/project-title-link-20261107.js"])
        for value in ("https://other.invalid/x.js", "//other.invalid/x.js",
                      "/other.js?v=123", "/developer-ui/navigation.js?v=not-hex",
                      "/x.js?delete=true", "/../outside.js"):
            with self.subTest(value=value), self.assertRaises(publisher.PublishBlocked):
                publisher.index_links(('<script src="' + value + '"></script>').encode())

    def test_http_readback_binds_raw_normalized_index_and_retained_navigation_bytes(self):
        frontend, static = self.tree(), self.tree(self.static)
        served = self.injected(self.old_index, frontend)
        paths = {"/": served, "/health": b'{"status":true}', "/api/config": b'{"version":"0.11.4"}'}
        links = publisher.index_links(self.old_index)
        for url in set(links) | {"/" + p for p in publisher.NAVIGATION_PATHS}:
            record = publisher.asset_record(url, frontend, static)
            paths[url] = Path(record["path"]).read_bytes()
        with patch.object(publisher, "local_get", side_effect=lambda path, maximum=None: paths[path]):
            result = publisher.http_readback(frontend, static, links)
        self.assertEqual(result["served_index_sha256"], publisher.sha(served))
        self.assertEqual(result["normalized_index_sha256"], publisher.sha(self.old_index))
        self.assertIn("/developer-ui/navigation.js", result["assets_sha256"])
        paths["/"] = served.replace(b'start("old")', b'start("stale")')
        with patch.object(publisher, "local_get", side_effect=lambda path, maximum=None: paths[path]):
            with self.assertRaisesRegex(publisher.PublishBlocked, "SERVED_INDEX_BYTES_DIFFER"):
                publisher.http_readback(frontend, static, links)

    def test_successful_run_requires_exact_definition_commit_agent_and_task_success(self):
        run = {"id": 100, "definition": {"id": 191}, "sourceVersion": "a" * 40,
               "status": "completed", "result": "succeeded",
               "queue": {"id": 2442, "pool": {"id": 121}}}
        records = [
            {"type": "Job", "workerName": "ABIT-DEV-LINUX-ORCH21",
             "state": "completed", "result": "succeeded", "errorCount": 0},
            {"type": "Task", "state": "completed", "result": "succeeded", "errorCount": 0},
        ]
        publisher.validate_run(run, {"records": records}, 100, 191, "a" * 40)
        for modified in (
            {**run, "result": "partiallySucceeded"},
            {**run, "sourceVersion": "b" * 40},
            {**run, "definition": {"id": 201}},
        ):
            with self.assertRaises(publisher.PublishBlocked):
                publisher.validate_run(modified, {"records": records}, 100, 191, "a" * 40)
        records[1]["result"] = "skipped"
        with self.assertRaises(publisher.PublishBlocked):
            publisher.validate_run(run, {"records": records}, 100, 191, "a" * 40)

    def test_artifact_identity_requires_exact_original_id_and_omits_download_credentials(self):
        artifact = {"id": 10, "name": "candidate", "resource": {
            "type": "PipelineArtifact", "data": "dedup-manifest",
            "downloadUrl": "https://example.invalid/path?secret=must-not-export"}}
        observed = publisher.artifact_identity({"value": [artifact]}, "candidate", 10)
        self.assertEqual(observed["artifact_id"], 10)
        self.assertNotIn("secret", json.dumps(observed))
        with self.assertRaisesRegex(publisher.PublishBlocked, "ID_DIFFERS"):
            publisher.artifact_identity({"value": [artifact]}, "candidate", 11)
        with self.assertRaisesRegex(publisher.PublishBlocked, "AMBIGUOUS"):
            publisher.artifact_identity({"value": [artifact, artifact]}, "candidate", 10)

    def test_azure_client_rejects_arbitrary_endpoints_and_redirects(self):
        client = publisher.Azure("x" * 200)
        with patch.object(client.opener, "open") as network:
            for suffix in ("https://outside.invalid/", "../builds/1", "builds/1?url=outside",
                           "builds/1/queue", "builds/1/logs/1"):
                with self.subTest(suffix=suffix), self.assertRaisesRegex(
                        publisher.PublishBlocked, "ENDPOINT_REJECTED"):
                    client.get(suffix)
            network.assert_not_called()
        with self.assertRaisesRegex(publisher.PublishBlocked, "REDIRECT_REJECTED"):
            publisher.NoRedirect().redirect_request(None, None, 302, None, None,
                                                     "https://other.invalid/")
        self.assertNotIn("x" * 200, publisher.API_ROOT)

    def test_real_frontend_and_native_attestation_shapes_reject_skips_and_source_drift(self):
        value = self.frontend_attestation()
        source_hash = lambda name: publisher.sha(name.encode())
        publisher.verify_frontend_tests(value, "a" * 40, 100, source_hash)
        bad = copy.deepcopy(value)
        bad["native_suites"]["relay"]["skipped"] = 1
        with self.assertRaisesRegex(publisher.PublishBlocked, "NATIVE_TESTS_NOT_ALL_PASSED"):
            publisher.verify_frontend_tests(bad, "a" * 40, 100, source_hash)
        bad = copy.deepcopy(value)
        bad["pending"] = 1
        with self.assertRaisesRegex(publisher.PublishBlocked, "FRONTEND_TESTS_NOT_ALL_PASSED"):
            publisher.verify_frontend_tests(bad, "a" * 40, 100, source_hash)
        bad = copy.deepcopy(value)
        bad["source_sha256"][next(iter(publisher.FRONTEND_SUITES))] = "0" * 64
        with self.assertRaisesRegex(publisher.PublishBlocked, "SOURCE_CHANGED"):
            publisher.verify_frontend_tests(bad, "a" * 40, 100, source_hash)

    def test_core_backup_actual_seven_artifact_and_restore_schema_is_accepted(self):
        _, summary, _, _ = self.backup_fixture()
        observed = publisher.verify_backup(self.args, self.budget, self.identity, self.control)
        self.assertEqual(observed["private_result_sha256"], self.args.backup_result_sha256)
        self.assertEqual(observed["artifacts"], summary["artifacts"])
        self.assertEqual(set(observed["artifacts"]), set(publisher.backup.ARTIFACTS))

    def test_core_backup_failed_summary_wrong_commit_and_missing_artifact_hold(self):
        path, summary, _, _ = self.backup_fixture()
        changed = []
        for key, value in (("status", "held"), ("commit", "b" * 40),
                           ("backup_verified", False), ("live_configuration_written", True)):
            bad = copy.deepcopy(summary)
            bad[key] = value
            changed.append(bad)
        bad = copy.deepcopy(summary)
        del bad["artifacts"]["uploads"]
        changed.append(bad)
        for bad in changed:
            path.write_bytes(publisher.encoded(bad))
            with self.subTest(summary=bad), self.assertRaises(publisher.PublishBlocked):
                publisher.verify_backup(self.args, self.budget, self.identity, self.control)

    def test_core_backup_changed_private_bytes_and_foreign_primary_are_held(self):
        _, _, _, result = self.backup_fixture()
        changed_control = {**self.control, "primary": {"pid": 999, "start_ticks": 1}}
        with self.assertRaisesRegex(publisher.PublishBlocked, "PRIMARY_DIFFERS"):
            publisher.verify_backup(self.args, self.budget, self.identity, changed_control)
        path = Path(result["artifacts"]["uploads"]["path"])
        path.write_bytes(b"tampered-preservation")
        with self.assertRaisesRegex(publisher.PublishBlocked, "ARTIFACT_CHANGED"):
            publisher.verify_backup(self.args, self.budget, self.identity, self.control)

    def test_backup_freshness_is_required_for_publish_but_original_retention_supports_rollback(self):
        _, _, _, result = self.backup_fixture()
        expired_now = result["finished_at_unix"] + publisher.MAX_AGE + 1
        with patch.object(publisher.time, "time", return_value=expired_now):
            with self.assertRaisesRegex(publisher.PublishBlocked, "NOT_FRESH"):
                publisher.verify_backup(self.args, self.budget, self.identity, self.control)
            self.args.action = "rollback"
            observed = publisher.verify_backup(self.args, self.budget, self.identity, self.control)
        self.assertEqual(observed["private_result_sha256"], self.args.backup_result_sha256)

    def test_public_summary_excludes_private_evidence_and_never_claims_browser_or_governance(self):
        summary = publisher.summary_for(self.args, "published", changed_files=2,
                                         result_sha256="a" * 64)
        self.assertTrue(summary["frontend_published"])
        for key in ("authenticated_browser_parity_verified", "native_governance_activated",
                    "general_autonomous_governance_enabled", "services_restarted",
                    "backend_written", "mounted_static_written", "business_data_written",
                    "private_backups_uploaded", "automatic_retry_permitted"):
            self.assertIs(summary[key], False)
        raw = publisher.encoded(summary)
        self.assertNotIn(str(self.private).encode(), raw)
        self.assertNotIn(b"token", raw)
        self.assertNotIn(b"cmdline", raw)
        # The failure handler must not export into an arbitrary caller directory,
        # even when verify_execution rejected that invocation before publication.
        with self.assertRaisesRegex(publisher.PublishBlocked, "SUMMARY_DESTINATION_DIFFERS"):
            publisher.export_summary(self.args, summary)
        self.assertFalse((self.args.artifact_dir / "frontend-publication-summary.json").exists())

    def test_manual_yaml_is_exact_run_download_stdin_token_and_frontend_only_write_boundary(self):
        root = Path(__file__).resolve().parents[2]
        data = yaml.safe_load((root / "azure-frontend-publish.yml").read_text())
        self.assertEqual(data["trigger"], "none")
        self.assertEqual(data["pr"], "none")
        declared = {parameter["name"] for parameter in data["parameters"]}
        references = set(re.findall(r"\$\{\{\s*parameters\.([A-Za-z0-9_]+)\s*\}\}",
                                    (root / "azure-frontend-publish.yml").read_text()))
        self.assertEqual(references, declared)
        self.assertEqual(data["pool"]["name"], "ABIT-AI-PLATFORM-ABIT-DEV-LINUX")
        steps = data["jobs"][0]["steps"]
        expected_source = "/srv/abit-dev-linux/abit-ai-phase1-ci-validation"
        self.assertEqual(str(publisher.SOURCE), expected_source)
        bindings = [line.strip() for step in steps for line in step.get("bash", "").splitlines()
                    if line.strip().startswith("publish_source=")]
        self.assertEqual(bindings, ["publish_source=" + expected_source] * 2)
        contract = Path(__file__).with_name("frontend-publish-contract.md").read_text()
        self.assertIn("- Source: the existing " + expected_source + " checkout.", contract)
        downloads = [step["inputs"] for step in steps if step.get("task") == "DownloadPipelineArtifact@2"]
        self.assertEqual({str(item["definition"]) for item in downloads}, {"191", "201"})
        self.assertTrue(all(item["buildVersionToDownload"] == "specific"
                            and item["allowFailedBuilds"] is False
                            and item["allowPartiallySucceededBuilds"] is False for item in downloads))
        effect = next(step for step in steps if "PUBLISH_JOB_TOKEN" in step.get("env", {}))
        shell = effect["bash"]
        self.assertIn('printf \'%s\' "$PUBLISH_JOB_TOKEN" | sudo -n', shell)
        self.assertIn('plan) ;;', shell)
        self.assertIn('publish|rollback) publish_writable="$publish_writable $publish_frontend"', shell)
        self.assertIn('--property=ProtectSystem=strict', shell)
        self.assertNotIn("--setenv", shell)
        self.assertNotIn("systemctl restart", shell)
        self.assertNotIn("systemctl stop", shell)
        self.assertNotIn("npm run", shell)
        self.assertEqual(steps[-1]["publish"],
                         "$(Build.ArtifactStagingDirectory)/frontend-publication-summary.json")


if __name__ == "__main__":
    unittest.main()
