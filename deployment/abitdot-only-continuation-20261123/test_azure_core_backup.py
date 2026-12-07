"""Offline regressions for the backup boundary; run only in approved Azure CI."""
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import sqlite3
import shlex
import subprocess
import stat
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import azure_core_backup as backup


class CoreBackup(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="orch21-core-backup-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for name, value in (
            ("PRIVATE", self.private),
            ("PRIVATE_UID", os.getuid()),
            ("PRIVATE_GID", os.getgid()),
        ):
            self.stack.enter_context(patch.object(backup, name, value))
        self.budget = SimpleNamespace(deadline=time.monotonic() + 60, check=Mock())
        self.stack.enter_context(patch.dict(os.environ, {
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_COUNT": "0",
            "GIT_CONFIG_PARAMETERS": "",
        }))

    def source(self, name="input", raw=b"private fixture bytes"):
        path = self.root / name
        path.write_bytes(raw)
        return path

    def companion_fixture_custody(self, source):
        """Adapt only the fixture owner while asserting the production requirement."""
        original = backup.file_record

        def observe(path, budget, maximum=backup.MAX_FILE, custody=None):
            if Path(path) == source:
                self.assertEqual(custody, (999, 988, 0o664))
                custody = (os.getuid(), os.getgid(), 0o664)
            return original(path, budget, maximum, custody)

        return patch.object(backup, "file_record", side_effect=observe)

    def test_source_leaf_and_parent_symlinks_are_rejected(self):
        source = self.source()
        leaf = self.root / "linked"
        leaf.symlink_to(source)
        directory = self.root / "real-directory"
        directory.mkdir()
        (directory / "input").write_bytes(b"value")
        alias = self.root / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        for path in (leaf, alias / "input"):
            with self.subTest(path=path.name), self.assertRaises(OSError):
                backup.file_record(path, self.budget)

    def test_hardlinked_source_is_rejected(self):
        source = self.source()
        os.link(source, self.root / "second-name")
        with self.assertRaisesRegex(backup.BackupBlocked, "UNSAFE_REGULAR_FILE"):
            backup.file_record(source, self.budget)

    def test_private_outputs_are_exclusive_and_mode_0600(self):
        path = self.private / "original"
        backup.write_new(path, b"original", self.budget)
        with self.assertRaises(FileExistsError):
            backup.write_new(path, b"replacement", self.budget)
        self.assertEqual(path.read_bytes(), b"original")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_space_and_deadline_fail_before_output_creation(self):
        path = self.private / "never-created"
        budget = backup.Budget()
        with patch.object(backup.shutil, "disk_usage",
                          return_value=SimpleNamespace(free=backup.RESERVE - 1)):
            with self.assertRaisesRegex(backup.BackupBlocked, "SPACE_INSUFFICIENT"):
                backup.write_new(path, b"x", budget)
        self.assertFalse(path.exists())
        budget.deadline = 0
        with self.assertRaisesRegex(backup.BackupBlocked, "TIME_BUDGET_EXCEEDED"):
            backup.write_new(path, b"x", budget)
        self.assertFalse(path.exists())

    def test_archive_readback_preserves_bytes_and_manifest_without_extracting(self):
        tree = self.root / "uploads"
        tree.mkdir()
        (tree / "sample.txt").write_bytes(b"business-file fixture")
        empty = tree / "empty"
        empty.mkdir()
        snapshot = backup.scan_inputs({"uploads": tree}, {}, self.budget)
        target = self.private / "uploads.tar"
        record = backup.archive_new(target, snapshot, self.budget)
        self.assertEqual(record["sha256"], backup.sha(target.read_bytes()))
        with tarfile.open(target) as archive:
            self.assertEqual(set(archive.getnames()),
                             {"manifest.json", "files/uploads/sample.txt"})
            self.assertEqual(archive.extractfile("files/uploads/sample.txt").read(),
                             b"business-file fixture")
            manifest = json.load(archive.extractfile("manifest.json"))
        self.assertEqual(manifest["snapshot"], snapshot)
        self.assertIn("uploads/empty", manifest["snapshot"]["directories"])
        self.assertEqual(backup.scan_inputs({"uploads": tree}, {}, self.budget), snapshot)

    def test_changed_source_fails_archive_and_preserves_partial_original(self):
        tree = self.root / "uploads"
        tree.mkdir()
        source = tree / "same-size.txt"
        source.write_bytes(b"before")
        snapshot = backup.scan_inputs({"uploads": tree}, {}, self.budget)
        source.write_bytes(b"after!")
        # Same-size writes can share a timestamp on CI tmpfs. Select the
        # intended pre-read metadata boundary without weakening the hash guard.
        original_mtime = snapshot["files"]["uploads/same-size.txt"]["metadata"]["mtime_ns"]
        os.utime(source, ns=(source.stat().st_atime_ns, original_mtime + 1_000_000_000),
                 follow_symlinks=False)
        self.assertNotEqual(source.stat().st_mtime_ns, original_mtime)
        target = self.private / "partial.tar"
        with self.assertRaisesRegex(backup.BackupBlocked, "SOURCE_CHANGED_BEFORE_READ"):
            backup.archive_new(target, snapshot, self.budget)
        self.assertTrue(target.exists())
        self.assertEqual(source.read_bytes(), b"after!")
        with self.assertRaises(FileExistsError):
            backup.archive_new(target, snapshot, self.budget)

    def test_absent_companion_has_explicit_unpaired_descriptor(self):
        source = self.root / "database-wal"
        raw = self.private / "wal.raw"
        descriptor = self.private / "wal.json"
        backup.companion(source, raw, descriptor, self.budget, 1024)
        value = json.loads(descriptor.read_bytes())
        self.assertFalse(value["present"])
        self.assertIsNone(value["raw_artifact"])
        self.assertFalse(value["paired_with_online_backup"])
        self.assertFalse(value["restore_with_online_backup_permitted"])
        self.assertTrue(value["independent_forensic_capture_only"])
        self.assertFalse(raw.exists())

    def test_present_companion_preserves_raw_bytes_without_pairing_claim(self):
        source = self.source("database-wal", b"forensic sidecar fixture")
        source.chmod(0o664)
        raw, descriptor = self.private / "wal.raw", self.private / "wal.json"
        with self.companion_fixture_custody(source):
            backup.companion(source, raw, descriptor, self.budget, 1024)
        value = json.loads(descriptor.read_bytes())
        self.assertTrue(value["present"])
        self.assertEqual(raw.read_bytes(), source.read_bytes())
        self.assertEqual(value["raw_artifact"]["sha256"], backup.sha(raw.read_bytes()))
        self.assertFalse(value["paired_with_online_backup"])
        self.assertFalse(value["restore_with_online_backup_permitted"])

    def test_changed_companion_holds_without_descriptor_or_retry(self):
        source = self.source("database-shm", b"before")
        source.chmod(0o664)
        raw, descriptor = self.private / "shm.raw", self.private / "shm.json"
        original = backup.copy_new

        def change_after_copy(*args):
            result = original(*args)
            source.write_bytes(b"after!")
            return result

        with self.companion_fixture_custody(source):
            with patch.object(backup, "copy_new", side_effect=change_after_copy) as copied:
                with self.assertRaisesRegex(backup.BackupBlocked, "COMPANION_CHANGED"):
                    backup.companion(source, raw, descriptor, self.budget, 1024)
        self.assertEqual(copied.call_count, 1)
        self.assertTrue(raw.exists())
        self.assertFalse(descriptor.exists())

    def test_online_sqlite_backup_includes_committed_wal_and_restores(self):
        source = self.root / "live-fixture.sqlite"
        writer = sqlite3.connect(source)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE fixture(value TEXT)")
        writer.execute("INSERT INTO fixture VALUES ('committed-in-wal')")
        writer.commit()
        self.assertGreater(Path(str(source) + "-wal").stat().st_size, 0)
        target, restored = self.private / "snapshot.sqlite", self.private / "restore.sqlite"
        record, proof = backup.sqlite_backup(source, target, restored, self.budget)
        with sqlite3.connect(target.as_uri() + "?mode=ro", uri=True) as observed:
            self.assertEqual(observed.execute("SELECT value FROM fixture").fetchall(),
                             [("committed-in-wal",)])
        self.assertEqual(record["sha256"], backup.sha(restored.read_bytes()))
        self.assertEqual(proof["integrity_check"], "ok")
        self.assertEqual(proof["restore_check"], "ok")
        self.assertTrue(proof["committed_wal_included"])
        self.assertFalse(proof["raw_wal_paired_with_backup"])
        for path in (target, restored):
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(str(path) + suffix).exists())

    def test_existing_sqlite_destination_sidecar_is_never_overwritten(self):
        source = self.root / "source.sqlite"
        with sqlite3.connect(source) as database:
            database.execute("CREATE TABLE fixture(value TEXT)")
        target, restored = self.private / "snapshot.sqlite", self.private / "restore.sqlite"
        sidecar = Path(str(target) + "-wal")
        sidecar.write_bytes(b"original forensic bytes")
        with self.assertRaisesRegex(backup.BackupBlocked, "FAMILY_ALREADY_EXISTS"):
            backup.sqlite_backup(source, target, restored, self.budget)
        self.assertEqual(sidecar.read_bytes(), b"original forensic bytes")
        self.assertFalse(target.exists())
        self.assertFalse(restored.exists())

    def test_sqlite_busy_aborts_original_backup_without_retry(self):
        source = self.source("sqlite-fixture", b"fixture")
        target, restored = self.private / "snapshot.sqlite", self.private / "restore.sqlite"
        reader, writer = Mock(), Mock()
        reader.execute.return_value.fetchone.return_value = (4096,)
        writer.execute.return_value.fetchone.return_value = ("delete",)

        def busy(destination, *, pages, progress, sleep):
            self.assertEqual(sleep, 0)
            progress(sqlite3.SQLITE_BUSY, 1, 1)

        reader.backup.side_effect = busy
        with patch.object(backup.sqlite3, "connect", side_effect=[reader, writer]) as connect:
            with self.assertRaisesRegex(backup.BackupBlocked, "BUSY_OR_LOCKED_NO_RETRY"):
                backup.sqlite_backup(source, target, restored, self.budget)
        self.assertEqual(connect.call_count, 2)
        reader.backup.assert_called_once()
        self.assertTrue(target.exists())
        self.assertFalse(restored.exists())

    def test_wrong_or_dirty_source_is_rejected_before_backup(self):
        source, ci = self.root / "source", self.root / "ci"
        source.mkdir()
        ci.mkdir()
        commit = "a" * 40
        for wrong, dirty, reason in ((True, False, "SOURCE_COMMIT_DIFFERS"),
                                    (False, True, "SOURCE_NOT_CLEAN")):
            def git(root, *arguments):
                if arguments == ("rev-parse", "HEAD"):
                    return (("b" * 40 if wrong else commit) + "\n").encode()
                if arguments[0] == "status":
                    return b" M file.py\n" if dirty else b""
                self.fail("source gate continued after mismatch")
            with self.subTest(reason=reason), patch.object(backup, "SOURCE", source):
                with patch.object(backup, "git", side_effect=git):
                    with self.assertRaisesRegex(backup.BackupBlocked, reason):
                        backup.source_identity(commit, ci)
        self.assertEqual(list(self.private.iterdir()), [])

    def test_git_adapter_never_invokes_repository_fsmonitor_hook(self):
        repository = self.root / "repository"
        repository.mkdir()
        marker = self.root / "fsmonitor-was-executed"
        hook = self.root / "fsmonitor-hook"
        hook.write_text("#!/bin/sh\n: > " + shlex.quote(str(marker)) +
                        "\nprintf 'fixture-token\\000'\n")
        hook.chmod(0o700)

        def git(*arguments):
            return subprocess.run(["git", "-c", "safe.directory=" + str(repository),
                                   "-C", str(repository), *arguments],
                                  check=True, capture_output=True, timeout=15)

        git("init", "--quiet")
        (repository / "tracked.txt").write_text("tracked fixture")
        git("add", "tracked.txt")
        git("config", "core.fsmonitor", str(hook))
        git("config", "core.untrackedCache", "true")
        git("status", "--porcelain=v1", "--untracked-files=all")
        self.assertTrue(marker.exists(), "positive control did not invoke the fixture hook")
        marker.unlink()
        (repository / "untracked.txt").write_text("must be observed without cached status")
        status = backup.git(repository, "status", "--porcelain=v1", "--untracked-files=all")
        self.assertIn(b"?? untracked.txt", status)
        self.assertFalse(marker.exists())

    def test_git_adapter_rejects_clean_driver_before_status_can_execute_it(self):
        repository = self.root / "filtered-repository"
        repository.mkdir()
        marker = self.root / "clean-driver-was-executed"
        hook = self.root / "clean-driver"
        hook.write_text("#!/bin/sh\n: > " + shlex.quote(str(marker)) + "\ncat\n")
        hook.chmod(0o700)

        def git(*arguments):
            return subprocess.run(["git", "-c", "safe.directory=" + str(repository),
                                   "-C", str(repository), *arguments],
                                  check=True, capture_output=True, timeout=15)

        git("init", "--quiet")
        tracked = repository / "tracked.txt"
        tracked.write_bytes(b"alpha\n")
        (repository / ".gitattributes").write_text("tracked.txt filter=fixture\n")
        git("add", "tracked.txt", ".gitattributes")
        git("config", "filter.fixture.clean", shlex.quote(str(hook)))
        original = tracked.stat()
        tracked.write_bytes(b"bravo\n")
        os.utime(tracked, ns=(original.st_atime_ns, original.st_mtime_ns + 2000000000))
        git("status", "--porcelain=v1", "--untracked-files=all")
        self.assertTrue(marker.exists(), "positive control did not invoke the clean driver")
        marker.unlink()
        with self.assertRaisesRegex(backup.BackupBlocked, "GIT_FILTER_CONFIGURATION_REJECTED"):
            backup.git(repository, "status", "--porcelain=v1", "--untracked-files=all")
        self.assertFalse(marker.exists())

    def test_live_mount_must_be_read_only_without_fallback(self):
        with patch.object(backup.os, "statvfs", return_value=SimpleNamespace(f_flag=0)):
            with self.assertRaisesRegex(backup.BackupBlocked, "LIVE_SOURCE_MOUNT_WRITABLE"):
                backup.readonly(self.root)
        with patch.object(backup.os, "statvfs",
                          return_value=SimpleNamespace(f_flag=backup.os.ST_RDONLY)):
            backup.readonly(self.root)

    def test_public_summary_is_a_whitelist_of_hashes_not_private_metadata(self):
        identity = {"commit": "a" * 40, "tree": "b" * 40, "azure_run_id": 123,
                    "source_sha256": {"reviewed-source.py": "c" * 64}}
        record = {"path": "/private/SECRET-FILENAME", "sha256": "d" * 64,
                  "metadata": {"size": 42, "private_configuration": "SECRET-VALUE"}}
        value = backup.public_summary(identity, {"configuration": record,
                                                "unreviewed_secret": record}, "succeeded")
        raw = json.dumps(value)
        self.assertNotIn("SECRET", raw)
        self.assertNotIn("/private", raw)
        self.assertNotIn("unreviewed_secret", raw)
        self.assertEqual(value["artifacts"],
                         {"configuration": {"sha256": "d" * 64, "bytes": 42}})
        self.assertFalse(value["deployment_performed"])
        self.assertFalse(value["production_acceptance_proven"])
        self.assertFalse(value["approval_signing_performed"])
        self.assertFalse(backup.public_summary(identity, {}, "held")["backup_verified"])

    def test_export_creates_only_the_fixed_summary_and_never_overwrites(self):
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        value = {"schema": "hash-only-fixture", "sha256": "a" * 64}
        with patch.object(backup, "AGENT_UID", os.getuid()):
            with patch.object(backup, "SERVICE_GID", os.getgid()):
                digest = backup.export_summary(artifacts, value)
                with self.assertRaises(FileExistsError):
                    backup.export_summary(artifacts, {"different": True})
        self.assertEqual([path.name for path in artifacts.iterdir()],
                         ["core-backup-summary.json"])
        output = artifacts / "core-backup-summary.json"
        self.assertEqual(json.loads(output.read_bytes()), value)
        self.assertEqual(backup.sha(output.read_bytes()), digest)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    def test_cli_failure_output_never_contains_underlying_private_error(self):
        argv = ["azure_core_backup.py", "--expected-commit", "a" * 40,
                "--azure-run-id", "1", "--azure-agent-id", "258",
                "--ci-source", "/fixture/s", "--artifact-dir", "/fixture/a"]
        output = io.StringIO()
        previous = os.umask(0o077)
        try:
            with patch.object(backup.sys, "argv", argv), patch("sys.stdout", output):
                with patch.object(backup, "execute",
                                  side_effect=ValueError("SECRET /private/config/value")):
                    result = backup.main()
        finally:
            os.umask(previous)
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue()),
                         {"status": "held", "failure_code": "ValueError"})


if __name__ == "__main__":
    unittest.main()
