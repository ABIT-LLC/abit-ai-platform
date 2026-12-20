"""Create a private, source-pinned Core backup from the approved Azure agent.

This entry point reads the running application through read-only mounts. It does
not stop services, change configuration, sign receipts, deploy, or replay work.
Only a whitelist of hashes and verification flags may leave private custody.
"""
from __future__ import annotations

import argparse
import ast
from contextlib import closing, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import time

SOURCE = Path("/srv/abit-dev-linux/abit-ai-phase1-ci-validation")
RUNTIME = Path("/srv/abit-dev-linux/abit-ai")
DATA = RUNTIME / "data"
DATABASE = DATA / "webui.db"
PRIVATE = Path("/etc/abit-ai/orch21-release-trust")
PYTHON = RUNTIME / "venv/bin/python"
AZURE_WORK = Path("/dev/shm/orch21-azure-agent-5.282.0/_work")
RELATIVE = "deployment/abitdot-only-continuation-20261123"
CURRENT = RUNTIME / "current"
RELEASE = RUNTIME / "releases/20261031-live-0.11.4"
PRIMARY_UNIT = Path("/etc/systemd/system/abit-ai.service")
DROP_INS = (
    "/etc/systemd/system/abit-ai.service.d/40-agentic-gateway.conf",
    "/etc/systemd/system/abit-ai.service.d/erp-assignment.conf",
    "/run/systemd/system.control/abit-ai.service.d/50-CPUWeight.conf",
    "/run/systemd/system.control/abit-ai.service.d/50-IOWeight.conf",
)
CONFIG_FILES = {
    "main_launcher": RUNTIME / "deployment/run-production.py",
    "main_unit": PRIMARY_UNIT,
    "gateway_drop_in": Path(DROP_INS[0]),
    "erp_drop_in": Path(DROP_INS[1]),
    "cpu_weight_drop_in": Path(DROP_INS[2]),
    "io_weight_drop_in": Path(DROP_INS[3]),
    "relay_token": Path("/srv/abit-dev-linux/relay-runtime/secrets/relay.token"),
    "v2_environment": Path("/etc/abit-ai/orch21-owner-route-v2.env"),
    **{name: DATA / "owner-route-v2" / filename for name, filename in (
        ("v2_erp_configuration", "erp-config.json"),
        ("v2_erp_pre_configuration", "erp-config-pre-v2-20261204.json"),
        ("v2_control_token", "control-token-v2"),
        ("v2_edge_secret", "edge-secret"),
        ("v2_event_secret", "event-secret"),
        ("v2_signing_key", "signing-key.raw"),
    )},
}
ARTIFACTS = (
    "webui_db", "webui_db_wal", "webui_db_shm", "uploads", "vector_db",
    "configuration", "code_preimages",
)
SOURCE_FILES = (
    RELATIVE + "/azure_core_backup.py", "azure-core-backup.yml",
    RELATIVE + "/v2_operator_transport.py",
)
SCHEMA = "abit.orch21.core-backup.v1"
AGENT_UID = 722237112
PRIVATE_UID = 0
PRIVATE_GID = 0
SERVICE_UID = 999
SERVICE_GID = 988
RESERVE = 45 * 1024 ** 3
MAX_DB = 512 * 1024 ** 2
MAX_FILE = 256 * 1024 ** 2
MAX_TREE = 1024 ** 3
MAX_SECONDS = 600
CHUNK = 1024 ** 2


class BackupBlocked(Exception):
    """A fixed reason code, never a private path or underlying error message."""


def need(condition, code):
    if not condition:
        raise BackupBlocked(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def meta(info):
    return {
        "dev": info.st_dev, "ino": info.st_ino, "size": info.st_size,
        "uid": info.st_uid, "gid": info.st_gid,
        "mode": stat.S_IMODE(info.st_mode), "nlink": info.st_nlink,
        "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns,
    }


def open_path(path, flags=os.O_RDONLY):
    """Walk every component without following a symlink, including parents."""
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "NONCANONICAL_PATH")
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY |
                            os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(path.name, flags | os.O_NOFOLLOW | os.O_CLOEXEC,
                       dir_fd=parent)
    finally:
        os.close(parent)


def directory(path):
    fd = open_path(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def readonly(path):
    need(os.statvfs(path).f_flag & os.ST_RDONLY, "LIVE_SOURCE_MOUNT_WRITABLE")


class Budget:
    def __init__(self):
        self.deadline = time.monotonic() + MAX_SECONDS

    def check(self, extra=0):
        need(time.monotonic() < self.deadline, "TIME_BUDGET_EXCEEDED")
        need(shutil.disk_usage(PRIVATE).free >= RESERVE + extra,
             "PRESERVATION_SPACE_INSUFFICIENT")


def regular_info(fd, maximum):
    info = os.fstat(fd)
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
         and 0 <= info.st_size <= maximum, "UNSAFE_REGULAR_FILE")
    return meta(info)


class CheckedReader:
    def __init__(self, path, record, budget):
        self.path, self.record, self.budget = Path(path), record, budget
        self.fd = open_path(self.path)
        self.hash = hashlib.sha256()
        self.count = 0
        try:
            need(regular_info(self.fd, MAX_TREE) == record["metadata"],
                 "SOURCE_CHANGED_BEFORE_READ")
        except Exception:
            os.close(self.fd)
            raise

    def read(self, count=-1):
        self.budget.check()
        raw = os.read(self.fd, min(CHUNK, count) if count >= 0 else CHUNK)
        self.hash.update(raw)
        self.count += len(raw)
        return raw

    def finish(self):
        need(self.count == self.record["metadata"]["size"]
             and self.hash.hexdigest() == self.record["sha256"]
             and not os.read(self.fd, 1)
             and regular_info(self.fd, MAX_TREE) == self.record["metadata"],
             "SOURCE_CHANGED_DURING_READ")
        other = open_path(self.path)
        try:
            need(regular_info(other, MAX_TREE) == self.record["metadata"],
                 "SOURCE_PATH_REPLACED")
        finally:
            os.close(other)

    def close(self):
        os.close(self.fd)


def file_record(path, budget, maximum=MAX_FILE, custody=None):
    fd = open_path(path)
    try:
        before = regular_info(fd, maximum)
        if custody is not None:
            need((before["uid"], before["gid"], before["mode"]) == custody,
                 "SOURCE_CUSTODY_DIFFERS")
        digest = hashlib.sha256()
        count = 0
        while True:
            budget.check()
            raw = os.read(fd, CHUNK)
            if not raw:
                break
            count += len(raw)
            need(count <= maximum, "SOURCE_FILE_TOO_LARGE")
            digest.update(raw)
        need(count == before["size"] and regular_info(fd, maximum) == before,
             "SOURCE_CHANGED_DURING_HASH")
    finally:
        os.close(fd)
    other = open_path(path)
    try:
        need(regular_info(other, maximum) == before, "SOURCE_PATH_REPLACED")
    finally:
        os.close(other)
    return {"path": str(path), "metadata": before, "sha256": digest.hexdigest()}


def read_small(path, maximum=2 * CHUNK):
    fd = open_path(path)
    try:
        before = regular_info(fd, maximum)
        raw = b""
        while len(raw) <= maximum:
            part = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not part:
                break
            raw += part
        need(len(raw) == before["size"] and regular_info(fd, maximum) == before,
             "BOUNDED_SOURCE_CHANGED")
        return raw
    finally:
        os.close(fd)


@contextmanager
def new_file(path, budget):
    """Create one immutable-name private artifact; partial files are retained."""
    need(path.parent == PRIVATE, "OUTPUT_PATH_DIFFERS")
    parent = open_path(PRIVATE, os.O_RDONLY | os.O_DIRECTORY)
    fd = None
    try:
        parent_info = os.fstat(parent)
        need(parent_info.st_uid == PRIVATE_UID and parent_info.st_gid == PRIVATE_GID
             and stat.S_IMODE(parent_info.st_mode) == 0o700,
             "PRIVATE_DIRECTORY_CUSTODY_DIFFERS")
        budget.check()
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            try:
                yield stream
            finally:
                stream.flush()
                os.fsync(fd)
        info = os.fstat(fd)
        need(info.st_uid == PRIVATE_UID and info.st_gid == PRIVATE_GID
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
             "PRIVATE_ARTIFACT_CUSTODY_DIFFERS")
        need((directory(PRIVATE).st_dev, directory(PRIVATE).st_ino) ==
             (parent_info.st_dev, parent_info.st_ino), "OUTPUT_DIRECTORY_REPLACED")
        os.fsync(parent)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def write_new(path, raw, budget):
    budget.check(len(raw))
    with new_file(path, budget) as stream:
        stream.write(raw)


def private_record(path, budget):
    return file_record(path, budget, MAX_TREE, (PRIVATE_UID, PRIVATE_GID, 0o600))


def copy_new(source_record, destination, budget):
    reader = CheckedReader(source_record["path"], source_record, budget)
    try:
        with new_file(destination, budget) as target:
            while True:
                raw = reader.read(CHUNK)
                if not raw:
                    break
                budget.check(len(raw))
                target.write(raw)
            reader.finish()
    finally:
        reader.close()
    return private_record(destination, budget)


def scan_inputs(trees, files, budget, custody=None, absent_allowed=()):
    result = {"files": {}, "directories": {}, "absent": {}}
    custody = custody or {}

    def visit(root, relative):
        fd = open_path(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            before = meta(os.fstat(fd))
            result["directories"][relative] = {"path": str(root), "metadata": before}
            names = sorted(os.listdir(fd))
            for name in names:
                need(name not in (".", "..") and "/" not in name
                     and not any(ord(char) < 32 for char in name),
                     "UNSAFE_ARCHIVE_NAME")
                path, key = root / name, relative + "/" + name
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    visit(path, key)
                else:
                    need(stat.S_ISREG(info.st_mode), "TREE_CONTAINS_LINK_OR_SPECIAL_FILE")
                    result["files"][key] = file_record(path, budget)
            need(meta(os.fstat(fd)) == before and sorted(os.listdir(fd)) == names,
                 "DIRECTORY_CHANGED_DURING_SCAN")
        finally:
            os.close(fd)

    for label, root in sorted(trees.items()):
        visit(root, label)
    for label, path in sorted(files.items()):
        try:
            result["files"][label] = file_record(path, budget, custody=custody.get(label))
        except FileNotFoundError:
            need(label in absent_allowed, "REQUIRED_SOURCE_MISSING")
            directory(path.parent)
            result["absent"][label] = {"path": str(path), "present": False}
    need(sum(item["metadata"]["size"] for item in result["files"].values()) <= MAX_TREE,
         "SOURCE_TREE_TOO_LARGE")
    return result


def archive_new(path, snapshot, budget, extra=None, notes=None):
    extra = extra or {}
    manifest = {"schema": SCHEMA + ".archive", "snapshot": snapshot,
                "additional_files": extra, "notes": notes or {}}
    with new_file(path, budget) as output:
        with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
            raw = encoded(manifest)
            member = tarfile.TarInfo("manifest.json")
            member.size, member.mode = len(raw), 0o600
            archive.addfile(member, io.BytesIO(raw))
            for label, record in sorted({**snapshot["files"], **extra}.items()):
                need(not label.startswith("/") and ".." not in Path(label).parts,
                     "UNSAFE_ARCHIVE_MEMBER")
                reader = CheckedReader(record["path"], record, budget)
                try:
                    member = tarfile.TarInfo("files/" + label)
                    member.size, member.mode = record["metadata"]["size"], 0o600
                    archive.addfile(member, reader)
                    reader.finish()
                finally:
                    reader.close()
    # Reopen every archived member and verify the exact bytes without extracting.
    fd = open_path(path)
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            with tarfile.open(fileobj=stream, mode="r:") as archive:
                expected = {"manifest.json": sha(encoded(manifest)),
                            **{"files/" + name: rec["sha256"] for name, rec in
                               {**snapshot["files"], **extra}.items()}}
                seen = {}
                for member in archive:
                    need(member.isfile() and member.name in expected
                         and member.name not in seen, "ARCHIVE_MEMBER_DIFFERS")
                    source = archive.extractfile(member)
                    digest = hashlib.sha256()
                    with closing(source):
                        while True:
                            budget.check()
                            raw = source.read(CHUNK)
                            if not raw:
                                break
                            digest.update(raw)
                    seen[member.name] = digest.hexdigest()
                need(seen == expected, "ARCHIVE_RESTORE_READBACK_DIFFERS")
    finally:
        os.close(fd)
    return private_record(path, budget)


def sqlite_backup(source_path, backup_path, restore_path, budget, main=False):
    """The SQLite API includes committed WAL; raw sidecars are never attached."""
    fd = open_path(source_path)
    try:
        before = regular_info(fd, MAX_DB)
    finally:
        os.close(fd)
    if main:
        need((before["uid"], before["gid"], before["mode"]) == (999, 988, 0o664),
             "MAIN_DATABASE_CUSTODY_DIFFERS")
    budget.check(3 * before["size"] + 16 * CHUNK)
    for destination in (backup_path, restore_path):
        need(not any(os.path.lexists(str(destination) + suffix)
                     for suffix in ("", "-wal", "-shm", "-journal")),
             "SQLITE_DESTINATION_FAMILY_ALREADY_EXISTS")
    with new_file(backup_path, budget):
        pass
    empty = private_record(backup_path, budget)
    with closing(sqlite3.connect(source_path.as_uri() + "?mode=ro",
                                 uri=True, timeout=0)) as source:
        source.execute("PRAGMA query_only=ON")
        page_size = source.execute("PRAGMA page_size").fetchone()[0]
        need(type(page_size) is int and 512 <= page_size <= 65536
             and page_size & (page_size - 1) == 0, "SQLITE_PAGE_SIZE_DIFFERS")

        def progress(status, remaining, total):
            need(status in (sqlite3.SQLITE_OK, sqlite3.SQLITE_DONE),
                 "SQLITE_BUSY_OR_LOCKED_NO_RETRY")
            need(total * page_size <= MAX_DB, "SQLITE_BACKUP_TOO_LARGE")
            budget.check(remaining * page_size)

        with closing(sqlite3.connect(backup_path.as_uri() + "?mode=rw",
                                     uri=True, timeout=0)) as target:
            need(target.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                 "DESTINATION_JOURNAL_MODE_DIFFERS")
            source.backup(target, pages=128, progress=progress, sleep=0)
            need(target.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                 "DESTINATION_NOT_STANDALONE")
    need(not any(os.path.lexists(str(backup_path) + suffix)
                 for suffix in ("-wal", "-shm", "-journal")),
         "DESTINATION_HAS_UNRESOLVED_SIDECAR")
    after_fd = open_path(source_path)
    try:
        after = regular_info(after_fd, MAX_DB)
        need((before["dev"], before["ino"], before["uid"], before["gid"], before["mode"]) ==
             (after["dev"], after["ino"], after["uid"], after["gid"], after["mode"]),
             "DATABASE_IDENTITY_CHANGED")
    finally:
        os.close(after_fd)
    fd = open_path(backup_path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    snapshot = private_record(backup_path, budget)
    need((snapshot["metadata"]["dev"], snapshot["metadata"]["ino"]) ==
         (empty["metadata"]["dev"], empty["metadata"]["ino"]),
         "SQLITE_DESTINATION_REPLACED")
    restored = copy_new(snapshot, restore_path, budget)
    for path in (backup_path, restore_path):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro",
                                     uri=True, timeout=0)) as database:
            database.execute("PRAGMA query_only=ON")
            database.set_progress_handler(
                lambda: int(time.monotonic() >= budget.deadline), 1000)
            need(database.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                 "SQLITE_INTEGRITY_OR_RESTORE_CHECK_FAILED")
    need(private_record(backup_path, budget) == snapshot
         and private_record(restore_path, budget) == restored
         and snapshot["sha256"] == restored["sha256"], "SQLITE_RESTORE_BYTES_DIFFER")
    return snapshot, {
        "method": "online_sqlite_backup_then_exclusive_copy_and_readonly_integrity_check",
        "integrity_check": "ok", "restore_check": "ok",
        "committed_wal_included": True, "raw_wal_paired_with_backup": False,
        "restore_artifact": restored,
    }


def companion(source, destination, descriptor, budget, maximum):
    started = time.time_ns()
    try:
        observed = file_record(source, budget, maximum, (999, 988, 0o664))
    except FileNotFoundError:
        directory(source.parent)
        need(not os.path.lexists(source), "COMPANION_ABSENCE_CHANGED")
        value = {"present": False, "raw_artifact": None}
    else:
        raw = copy_new(observed, destination, budget)
        need(file_record(source, budget, maximum, (999, 988, 0o664)) == observed,
             "COMPANION_CHANGED_DURING_CAPTURE")
        value = {"present": True, "raw_artifact": raw}
    value.update({
        "schema": SCHEMA + ".forensic-companion",
        "captured_after_ns": started, "captured_before_ns": time.time_ns(),
        "paired_with_online_backup": False,
        "restore_with_online_backup_permitted": False,
        "independent_forensic_capture_only": True,
    })
    write_new(descriptor, encoded(value), budget)
    return private_record(descriptor, budget)


def current_reference():
    directory(CURRENT.parent)
    before = os.lstat(CURRENT)
    need(stat.S_ISLNK(before.st_mode), "CURRENT_REFERENCE_IS_NOT_EXPECTED_LINK")
    target = os.readlink(CURRENT)
    need(target in ("releases/20261031-live-0.11.4", str(RELEASE))
         and CURRENT.resolve(strict=True) == RELEASE,
         "CURRENT_RELEASE_REFERENCE_CHANGED")
    directory(RELEASE)
    need(meta(os.lstat(CURRENT)) == meta(before), "CURRENT_REFERENCE_CHANGED_DURING_READ")
    return {"path": str(CURRENT), "target": target, "metadata": meta(before),
            "reference_only": True, "runtime_tree_copied": False}


def git(root, *arguments):
    command = [
        "git", "--no-optional-locks", "-c", "safe.directory=" + str(root),
        "-c", "gc.auto=0", "-c", "core.fsmonitor=false",
        "-c", "core.untrackedCache=false", "-C", str(root),
    ]
    if arguments and arguments[0] == "status":
        # Local/global/includes are outside the reviewed source tree. A clean
        # driver can execute while status hashes a file, even without a diff.
        probe = subprocess.run(
            command + ["config", "--includes", "--null", "--name-only",
                       "--get-regexp", r"^filter\..*\.(clean|smudge|process)$"],
            stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=30)
        need(probe.returncode in (0, 1), "GIT_CONFIGURATION_PROBE_FAILED")
        need(not probe.stdout, "GIT_FILTER_CONFIGURATION_REJECTED")
    result = subprocess.run(
        command + list(arguments), stdin=subprocess.DEVNULL,
        capture_output=True, check=True, timeout=30)
    return result.stdout


def source_identity(commit, ci_source):
    trees = []
    for root in (SOURCE, ci_source):
        directory(root)
        need(git(root, "rev-parse", "HEAD").decode().strip() == commit,
             "SOURCE_COMMIT_DIFFERS")
        need(not git(root, "status", "--porcelain=v1", "--untracked-files=all").strip(),
             "SOURCE_NOT_CLEAN")
        trees.append(git(root, "rev-parse", "HEAD^{tree}").decode().strip())
    need(trees[0] == trees[1], "SOURCE_TREES_DIFFER")
    hashes = {}
    for relative in SOURCE_FILES:
        original = git(ci_source, "show", commit + ":" + relative)
        need(read_small(SOURCE / relative) == original
             and read_small(ci_source / relative) == original,
             "PINNED_SOURCE_BYTES_DIFFER")
        hashes[relative] = sha(original)
    return {"commit": commit, "tree": trees[0], "source_sha256": hashes}


def installed_inventory():
    raw = read_small(SOURCE / RELATIVE / "v2_operator_transport.py")
    values = [ast.literal_eval(node.value) for node in ast.parse(raw).body
              if isinstance(node, ast.Assign)
              and any(isinstance(name, ast.Name) and name.id == "CORE_INSTALLED_FILES"
                      for name in node.targets)]
    need(len(values) == 1 and isinstance(values[0], dict) and len(values[0]) == 25,
         "CODE_PREIMAGE_INVENTORY_DIFFERS")
    files, custody = {}, {}
    for label, value in values[0].items():
        need(re.fullmatch(r"core_[a-z_]+", label) is not None
             and isinstance(value, tuple) and len(value) == 2 and value[1] in (0, 999),
             "CODE_PREIMAGE_ENTRY_DIFFERS")
        path = Path(value[0])
        allowed = (
            path.is_relative_to(RUNTIME / "releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui"),
            path in (RUNTIME / "deployment/run-owner-route-v2.py",
                     RUNTIME / "deployment/run-owner-worker-v2.py",
                     RUNTIME / "deployment/owner-route-v2-core-operator.py"),
            path in (Path("/etc/systemd/system/abit-ai-owner-route-v2.service"),
                     Path("/etc/systemd/system/abit-ai-owner-worker-v2.service")),
        )
        need(any(allowed), "CODE_PREIMAGE_PATH_DIFFERS")
        files[label] = path
        custody[label] = (0, 0, 0o644) if value[1] == 0 else (999, 988, 0o640)
    need("core_canary_policy" in files and "core_sandbox_budget" in files
         and len(set(files.values())) == 25,
         "CODE_PREIMAGE_PATH_SET_DIFFERS")
    return files, custody


def primary_identity():
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "abit-ai.service",
         "--property=MainPID,ActiveState,SubState,FragmentPath,DropInPaths,EnvironmentFiles"],
        stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10)
    fields = dict(line.split("=", 1) for line in result.stdout.decode().splitlines())
    need(fields.get("ActiveState") == "active" and fields.get("SubState") == "running"
         and fields.get("FragmentPath") == str(PRIMARY_UNIT)
         and set(fields.get("DropInPaths", "").split()) == set(DROP_INS)
         and not fields.get("EnvironmentFiles"), "PRIMARY_RUNTIME_CONFIGURATION_DIFFERS")
    need(re.fullmatch(r"[1-9][0-9]*", fields.get("MainPID", "")) is not None,
         "PRIMARY_PID_INVALID")
    pid = int(fields["MainPID"])
    process = Path("/proc") / str(pid)
    ticks = int((process / "stat").read_text().rsplit(")", 1)[1].split()[19])
    command = (process / "cmdline").read_bytes()
    need(0 < len(command) <= CHUNK, "PRIMARY_COMMAND_LINE_INVALID")
    db = os.stat(DATABASE, follow_symlinks=False)
    need(stat.S_ISREG(db.st_mode) and db.st_nlink == 1, "PRIMARY_DATABASE_DIFFERS")
    return {"pid": pid, "start_ticks": ticks, "cmdline_sha256": sha(command),
            "database_dev": db.st_dev, "database_ino": db.st_ino}


def verify_execution(args):
    need(os.geteuid() == 0 and Path(sys.executable) == PYTHON, "EXECUTION_IDENTITY_DIFFERS")
    need(args.azure_agent_id == 258 and args.azure_run_id > 0,
         "AZURE_IDENTITY_DIFFERS")
    need(re.fullmatch(r"[0-9a-f]{40}", args.expected_commit) is not None,
         "EXACT_COMMIT_REQUIRED")
    source, artifacts = args.ci_source, args.artifact_dir
    for path in (source, artifacts):
        directory(path)
    need(source.name == "s" and artifacts.name == "a"
         and source.parent == artifacts.parent and source.parent.parent == AZURE_WORK
         and re.fullmatch(r"[1-9][0-9]*", source.parent.name) is not None,
         "AZURE_PATHS_DIFFER")
    need(directory(artifacts).st_uid == AGENT_UID and not any(artifacts.iterdir()),
         "AZURE_ARTIFACT_DIRECTORY_DIFFERS")
    private = directory(PRIVATE)
    need((private.st_uid, private.st_gid, stat.S_IMODE(private.st_mode)) == (0, 0, 0o700),
         "PRIVATE_DIRECTORY_CUSTODY_DIFFERS")
    group = "/system.slice/abit-orch21-core-backup-" + str(args.azure_run_id) + ".service"
    need(("0::" + group) in Path("/proc/self/cgroup").read_text().splitlines(),
         "BACKUP_SERVICE_CGROUP_DIFFERS")
    for namespace in ("mnt", "net"):
        need(os.readlink("/proc/self/ns/" + namespace) !=
             os.readlink("/proc/1/ns/" + namespace), "BACKUP_NAMESPACE_NOT_ISOLATED")
    return source_identity(args.expected_commit, source)


def public_summary(identity, artifacts, status, private_result_sha256=None, failure=None):
    """Strict whitelist: no private path, member name, configuration or DB bytes."""
    return {
        "schema": SCHEMA + ".summary", "status": status,
        "commit": identity["commit"], "tree": identity["tree"],
        "azure_run_id": identity["azure_run_id"], "azure_agent_id": 258,
        "source_sha256": identity["source_sha256"],
        "artifacts": {label: {"sha256": record["sha256"],
                              "bytes": record["metadata"]["size"]}
                      for label, record in artifacts.items() if label in ARTIFACTS},
        "private_result_sha256": private_result_sha256, "failure_code": failure,
        "backup_verified": status == "succeeded",
        "live_mounts_read_only": True, "services_restarted": False,
        "live_configuration_written": False, "raw_sidecars_paired_with_online_db": False,
        "approval_signing_performed": False, "unsigned_receipt_inputs_only": True,
        "deployment_performed": False, "production_acceptance_proven": False,
        "automatic_retry_permitted": False,
    }


def export_summary(artifact_dir, summary):
    path = artifact_dir / "core-backup-summary.json"
    raw = encoded(summary)
    need(len(raw) <= 65536, "PUBLIC_SUMMARY_TOO_LARGE")
    parent = open_path(artifact_dir, os.O_RDONLY | os.O_DIRECTORY)
    fd = None
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fchown(fd, AGENT_UID, SERVICE_GID)
            os.fsync(fd)
        os.fsync(parent)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
    return sha(raw)


def execute(args):
    identity = verify_execution(args)
    identity.update({"schema": SCHEMA, "azure_run_id": args.azure_run_id,
                     "azure_agent_id": args.azure_agent_id,
                     "started_at_unix": int(time.time())})
    prefix = "core-backup-" + str(args.azure_run_id) + "-" + args.expected_commit
    path = lambda suffix: PRIVATE / (prefix + "." + suffix)
    budget = Budget()
    code_files, code_custody = installed_inventory()
    trees = {
        "uploads": {"uploads": DATA / "uploads"},
        "vector_db": {"vector_db": DATA / "vector_db"},
        "configuration": {"configuration": RUNTIME / "config"},
        "code_preimages": {},
    }
    files = {"uploads": {}, "vector_db": {}, "configuration": CONFIG_FILES,
             "code_preimages": code_files}
    live_paths = [DATABASE, DATA, SOURCE, args.ci_source, RELEASE,
                  *CONFIG_FILES.values(), *code_files.values()]
    for tree in trees.values():
        live_paths.extend(tree.values())
    for live in live_paths:
        readonly(live if os.path.lexists(live) else live.parent)
    primary = primary_identity()
    reference = current_reference()

    def snapshot(label):
        return scan_inputs(trees[label], files[label], budget,
                           custody=code_custody if label == "code_preimages" else None,
                           absent_allowed=("core_canary_policy",) if label == "code_preimages" else ())

    before = {label: snapshot(label) for label in trees}
    total = sum(item["metadata"]["size"] for group in before.values()
                for item in group["files"].values())
    db_size = os.stat(DATABASE, follow_symlinks=False).st_size
    need(0 < db_size <= MAX_DB, "MAIN_DATABASE_SIZE_DIFFERS")
    budget.check(3 * db_size + 2 * total + 256 * CHUNK)
    intent = {**identity, "primary_before": primary, "runtime_reference": reference,
              "input_snapshot_sha256": {key: sha(encoded(value)) for key, value in before.items()},
              "required_artifacts": list(ARTIFACTS),
              "automatic_retry_permitted": False, "approval_signing_performed": False}
    write_new(path("intent.json"), encoded(intent), budget)
    artifacts, proofs = {}, {}
    stage = "online-main-database"
    try:
        artifacts["webui_db"], proofs["webui_db"] = sqlite_backup(
            DATABASE, path("webui.sqlite"), path("webui.restore.sqlite"), budget, main=True)
        stage = "independent-forensic-companions"
        for key, suffix, maximum in (("webui_db_wal", "-wal", 128 * CHUNK),
                                     ("webui_db_shm", "-shm", 8 * CHUNK)):
            artifacts[key] = companion(
                Path(str(DATABASE) + suffix), path(key + ".raw"),
                path(key + ".json"), budget, maximum)
        stage = "online-vector-database"
        vector_snapshot, proofs["vector_db"] = sqlite_backup(
            DATA / "vector_db/chroma.sqlite3", path("chroma.sqlite"),
            path("chroma.restore.sqlite"), budget)
        for label in trees:
            stage = "archive-" + label
            notes = {"stable_input_snapshot_required": True}
            extra = {}
            if label == "vector_db":
                extra = {"sqlite-snapshot/chroma.sqlite3": vector_snapshot}
                notes.update({"restore_database_member": "files/sqlite-snapshot/chroma.sqlite3",
                              "raw_database_and_sidecars_are_forensic_only": True,
                              "restore_uses_online_sqlite_without_raw_wal_or_shm": True})
            if label == "configuration":
                notes["runtime_reference"] = reference
            artifacts[label] = archive_new(path(label + ".tar"), before[label],
                                           budget, extra=extra, notes=notes)
        stage = "stable-final-readback"
        need(all(snapshot(label) == before[label] for label in trees),
             "INPUT_TREE_CHANGED_DURING_BACKUP")
        need(primary_identity() == primary, "PRIMARY_IDENTITY_CHANGED")
        need(current_reference() == reference, "CURRENT_RUNTIME_REFERENCE_CHANGED")
        need(source_identity(args.expected_commit, args.ci_source) ==
             {key: identity[key] for key in ("commit", "tree", "source_sha256")},
             "REVIEWED_SOURCE_CHANGED")
        for live in live_paths:
            readonly(live if os.path.lexists(live) else live.parent)
        need(set(artifacts) == set(ARTIFACTS), "BACKUP_ARTIFACT_SET_INCOMPLETE")
        references = list(artifacts.values()) + [vector_snapshot]
        references.extend(value["restore_artifact"] for value in proofs.values())
        for key in ("webui_db_wal", "webui_db_shm"):
            descriptor = json.loads(read_small(Path(artifacts[key]["path"])))
            if descriptor["present"]:
                references.append(descriptor["raw_artifact"])
        for record in references:
            need(private_record(Path(record["path"]), budget) == record,
                 "PRIVATE_BACKUP_CHANGED")
        need(read_small(path("intent.json")) == encoded(intent), "BACKUP_INTENT_CHANGED")
        result = {
            **identity, "finished_at_unix": int(time.time()), "status": "verified",
            "artifacts": artifacts, "sqlite_restore_proofs": proofs,
            "stable_input_snapshot_sha256": intent["input_snapshot_sha256"],
            "primary_unchanged": True, "runtime_reference": reference,
            "live_mounts_read_only": True, "services_restarted": False,
            "approval_signing_performed": False, "unsigned_receipt_inputs_only": True,
            "automatic_retry_permitted": False, "deployment_performed": False,
            "production_acceptance_proven": False,
        }
        write_new(path("result.json"), encoded(result), budget)
        result_sha = private_record(path("result.json"), budget)["sha256"]
        summary = public_summary(identity, artifacts, "succeeded", result_sha)
    except Exception as error:
        code = str(error) if isinstance(error, BackupBlocked) else type(error).__name__
        # Failure metadata contains only fixed stage/reason codes. Originals remain.
        failure = {**identity, "stage": stage, "failure_code": code,
                   "partial_private_files_retained": True, "automatic_retry_permitted": False}
        try:
            write_new(path("failure.json"), encoded(failure), budget)
        except Exception:
            pass
        export_summary(args.artifact_dir, public_summary(identity, artifacts, "held", failure=code))
        raise BackupBlocked(code) from None
    summary_sha = export_summary(args.artifact_dir, summary)
    return {"status": "succeeded", "commit": args.expected_commit,
            "azure_run_id": args.azure_run_id, "summary_sha256": summary_sha}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--azure-run-id", required=True, type=int)
    parser.add_argument("--azure-agent-id", required=True, type=int)
    parser.add_argument("--ci-source", required=True, type=Path)
    parser.add_argument("--artifact-dir", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = execute(args)
    except Exception as error:
        code = str(error) if isinstance(error, BackupBlocked) else type(error).__name__
        print(json.dumps({"status": "held", "failure_code": code}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
