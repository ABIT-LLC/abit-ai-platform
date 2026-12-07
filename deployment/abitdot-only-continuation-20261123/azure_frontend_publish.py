"""Exact-artifact frontend publication on the existing ABIT-DEV-LINUX runtime.

Only the fixed frontend tree is writable. Plan is read-only to the runtime.
Publication and rollback consume separate purpose-bound release approvals;
successful CI and an unsigned backup do not themselves authorize a write.
Original private plans, backups, intents, journals and uncertain outcomes remain.
All tests and execution belong in the approved Azure pipelines.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
from html.parser import HTMLParser
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

_HELPER = Path(__file__).with_name("azure_core_backup.py")
_spec = importlib.util.spec_from_file_location("frontend_backup_primitives", _HELPER)
backup = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(backup)

SOURCE = backup.SOURCE
PRIVATE = backup.PRIVATE
AZURE_WORK = backup.AZURE_WORK
RELATIVE = backup.RELATIVE
PACKAGE = backup.RELEASE / "runtime/open_webui"
FRONTEND = PACKAGE / "frontend"
STATIC = PACKAGE / "static"
RUNTIME_CONFIG = backup.RUNTIME / "config"
SCHEMA = "abit.orch21.frontend-publication.v1"
APPROVAL_SCHEMA = "abit.orch21.frontend-publication-approval.v1"
KEY_SHA256 = "47faa6ae87933e92f41886e1241b320de1b04f1049a53084c96e3be6e1506ac5"
API_ROOT = "https://dev.azure.com/abit-consulting/Common/_apis/build/"
AGENT_UID = 722237112
GROUP_GID = 988
PRIVATE_UID = 0
PRIVATE_GID = 0
RESERVE = 45 * 1024 ** 3
CHUNK = 1024 ** 2
MAX_FILE = 256 * CHUNK
MAX_ARCHIVE = 1024 ** 3
MAX_TREE = 3 * 1024 ** 3
MAX_MEMBERS = 50000
MAX_JSON = 64 * CHUNK
MAX_AGE = 24 * 3600
MAX_APPROVAL_AGE = 3600
SOURCE_FILES = (
    RELATIVE + "/azure_frontend_publish.py",
    RELATIVE + "/test_azure_frontend_publish.py",
    RELATIVE + "/frontend-publish-contract.md",
    RELATIVE + "/azure_core_backup.py",
    "azure-frontend-publish.yml",
)
MUTABLE = frozenset((
    "index.html", "200.html", "404.html", "manifest.json",
    "manifest.webmanifest", "service-worker.js", "_app/version.json",
))
PROTECTED_PREFIXES = ("developer-ui/", "slack-ui/")
LEGACY_QUERY_ASSETS = frozenset((
    "daily-activity-20261107.js", "project-title-link-20261107.js",
    "relay-sandbox-controls-20261107.js", "agent-card-play-20261107.js",
    "agent-card-delete-20261115.js", "agent-activity.js",
))
NAVIGATION_PATHS = ("developer-ui/navigation.js", "slack-ui/navigation.js")
FRONTEND_SUITES = {
    "src/developer/session.test.ts": 13,
    "src/lib/apis/telegram/index.test.ts": 3,
    "src/lib/utils/automations/groupByFolder.test.ts": 5,
    "src/lib/utils/automations/mapActions.test.ts": 20,
    "src/lib/utils/automations/presentation.test.ts": 14,
    "src/lib/utils/developer.test.ts": 24,
    "src/lib/utils/projectConnector.test.ts": 8,
}
NATIVE_SUITES = {
    "relay": (77, [
        "deployment/windows/aibit-relay/tests/aibit_dot_feed.test.cjs",
        "deployment/windows/aibit-relay/tests/aibit_dot_feed_binding.test.cjs",
        "deployment/windows/aibit-relay/tests/chat_thread_tabs.test.cjs",
    ]),
    "erp-sidebar": (3, [
        "deployment/erp-task-sidebar-controls-20261112/tests/task_sidebar.test.cjs",
    ]),
    "agent-run": (5, ["scripts/tests/test_agent_run_link.cjs"]),
}


class PublishBlocked(Exception):
    """A fixed, non-sensitive reason code."""


def need(condition, code):
    if not condition:
        raise PublishBlocked(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def encoded(value):
    return canonical(value) + b"\n"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def decoded(raw):
    def invalid(_):
        raise PublishBlocked("NONFINITE_JSON")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def digest_string(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def private_path(operation, suffix):
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}", operation) is not None,
         "OPERATION_ID_INVALID")
    need(re.fullmatch(r"[a-z][a-z0-9.-]+", suffix) is not None, "PRIVATE_SUFFIX_INVALID")
    return PRIVATE / ("frontend-" + operation + "." + suffix)


def private_record(path, budget, maximum=MAX_TREE + 32 * CHUNK):
    need(Path(path).parent == PRIVATE, "PRIVATE_ARTIFACT_PATH_DIFFERS")
    return backup.file_record(path, budget, maximum, (PRIVATE_UID, PRIVATE_GID, 0o600))


def private_json(path, budget):
    private_record(path, budget, MAX_JSON)
    return decoded(backup.read_small(path, MAX_JSON))


class Budget:
    def __init__(self):
        self.deadline = time.monotonic() + 900

    def check(self, extra=0):
        need(time.monotonic() < self.deadline, "TIME_BUDGET_EXCEEDED")
        need(shutil.disk_usage(PRIVATE).free >= RESERVE + extra,
             "PRESERVATION_SPACE_INSUFFICIENT")


def source_identity(commit, ci_source):
    result = backup.source_identity(commit, ci_source)
    hashes = dict(result["source_sha256"])
    for relative in SOURCE_FILES:
        raw = backup.git(ci_source, "show", commit + ":" + relative)
        need(backup.read_small(SOURCE / relative) == raw
             and backup.read_small(ci_source / relative) == raw,
             "PUBLISHER_SOURCE_BYTES_DIFFER")
        hashes[relative] = sha(raw)
    return {"commit": commit, "tree": result["tree"], "source_sha256": hashes}


def scan_tree(root, budget, *, skip=None):
    """Reject links/specials and record bytes plus stable inode/custody metadata."""
    files, directories, total = {}, {}, 0

    def visit(path, relative):
        nonlocal total
        fd = backup.open_path(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            before = backup.meta(os.fstat(fd))
            names = sorted(os.listdir(fd))
            directories[relative] = {"path": str(path), "metadata": before}
            for name in names:
                key = name if not relative else relative + "/" + name
                need(name not in (".", "..") and "/" not in name
                     and not any(ord(c) < 32 or ord(c) == 127 for c in name),
                     "UNSAFE_TREE_NAME")
                if skip is not None and skip(key):
                    continue
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                child = path / name
                if stat.S_ISDIR(info.st_mode):
                    visit(child, key)
                else:
                    need(stat.S_ISREG(info.st_mode), "TREE_LINK_OR_SPECIAL_FILE")
                    record = backup.file_record(child, budget, MAX_FILE)
                    total += record["metadata"]["size"]
                    need(total <= MAX_TREE and len(files) < MAX_MEMBERS,
                         "TREE_INVENTORY_BOUND_EXCEEDED")
                    files[key] = record
            need(backup.meta(os.fstat(fd)) == before
                 and sorted(os.listdir(fd)) == names, "TREE_CHANGED_DURING_SCAN")
        finally:
            os.close(fd)

    visit(Path(root), "")
    return {"files": files, "directories": directories, "absent": {}}


def control_snapshot(budget):
    def skip(relative):
        parts = PurePosixPath(relative).parts
        return parts[0] in {"frontend", "static", "data"} or \
            "__pycache__" in parts or relative.endswith((".pyc", ".pyo"))

    backend = scan_tree(PACKAGE, budget, skip=skip)
    configuration = scan_tree(RUNTIME_CONFIG, budget)
    files = {
        "launcher": backup.RUNTIME / "deployment/run-production.py",
        "unit": backup.PRIMARY_UNIT,
        **{"drop_in_" + str(i): Path(path) for i, path in enumerate(backup.DROP_INS)},
    }
    records = {key: backup.file_record(path, budget) for key, path in files.items()}
    # Hash persisted settings without exporting values or opening an application.
    with sqlite3.connect(backup.DATABASE.as_uri() + "?mode=ro",
                         uri=True, timeout=0) as connection:
        connection.execute("PRAGMA query_only=ON")
        rows = connection.execute(
            "SELECT key, value, updated_at FROM config ORDER BY key").fetchall()
    return {
        "primary": backup.primary_identity(),
        "runtime_reference": backup.current_reference(),
        "backend_sha256": sha(encoded(backend)),
        "configuration_sha256": sha(encoded(configuration)),
        "config_table_sha256": sha(encoded(rows)),
        "launch_files": records,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PublishBlocked("HTTP_REDIRECT_REJECTED")


class Azure:
    def __init__(self, token):
        need(isinstance(token, str) and 100 <= len(token) <= 16384
             and all(33 <= ord(c) < 127 for c in token), "AZURE_TOKEN_UNAVAILABLE")
        self.token = token
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect())

    def get(self, suffix):
        need(re.fullmatch(r"(?:builds/[1-9][0-9]*(?:/(?:timeline|artifacts))?|"
                          r"definitions/[1-9][0-9]*)", suffix) is not None,
             "AZURE_ENDPOINT_REJECTED")
        request = urllib.request.Request(
            API_ROOT + suffix + "?api-version=7.1",
            headers={"Authorization": "Bearer " + self.token,
                     "Accept": "application/json",
                     "X-TFS-FedAuthRedirect": "Suppress",
                     "User-Agent": "ABIT-Azure-Frontend-Publisher/1"}, method="GET")
        try:
            with self.opener.open(request, timeout=30) as response:
                need(response.status == 200, "AZURE_READ_FAILED")
                raw = response.read(8 * CHUNK + 1)
        except (urllib.error.HTTPError, urllib.error.URLError):
            raise PublishBlocked("AZURE_READ_ACCESS_OR_RESPONSE_FAILED") from None
        need(len(raw) <= 8 * CHUNK, "AZURE_RESPONSE_TOO_LARGE")
        return decoded(raw)


def validate_run(run, timeline, run_id, definition_id, commit):
    need((run.get("id"), run.get("definition", {}).get("id"),
          run.get("sourceVersion"), run.get("status"), run.get("result")) ==
         (run_id, definition_id, commit, "completed", "succeeded"),
         "AZURE_SUCCESSFUL_EXACT_RUN_REQUIRED")
    need(run.get("queue", {}).get("id") == 2442
         and run["queue"].get("pool", {}).get("id") == 121,
         "AZURE_POOL_DIFFERS")
    jobs = [record for record in timeline.get("records", []) if record.get("type") == "Job"]
    tasks = [record for record in timeline.get("records", []) if record.get("type") == "Task"]
    need(len(jobs) == 1 and jobs[0].get("workerName") == "ABIT-DEV-LINUX-ORCH21"
         and tasks, "AZURE_AGENT_OR_TASKS_DIFFER")
    need(all(record.get("state") == "completed" and record.get("result") == "succeeded"
             and record.get("errorCount", 0) == 0 and not record.get("issues")
             for record in jobs + tasks), "AZURE_TASK_NOT_SUCCEEDED")


def artifact_identity(artifacts, name, expected_id=None):
    values = artifacts.get("value", []) if isinstance(artifacts, dict) else artifacts
    matches = [value for value in values if value.get("name") == name]
    need(len(matches) == 1, "AZURE_ARTIFACT_ORIGIN_AMBIGUOUS")
    value = matches[0]
    need(type(value.get("id")) is int and value["id"] > 0
         and (expected_id is None or value["id"] == expected_id),
         "AZURE_ARTIFACT_ID_DIFFERS")
    resource = value.get("resource", {})
    need(resource.get("type") == "PipelineArtifact"
         and isinstance(resource.get("data"), str) and resource["data"],
         "AZURE_ARTIFACT_TYPE_DIFFERS")
    # Never preserve a download URL, redirect, bearer token or SAS query.
    return {"artifact_id": value["id"], "name": name,
            "resource_data_sha256": sha(resource["data"].encode())}


def azure_origins(azure, args):
    current = azure.get("builds/" + str(args.azure_run_id))
    need(current.get("id") == args.azure_run_id
         and current.get("sourceVersion") == args.expected_commit
         and current.get("status") == "inProgress"
         and current.get("queue", {}).get("id") == 2442
         and current["queue"].get("pool", {}).get("id") == 121,
         "CURRENT_AZURE_RUN_DIFFERS")
    definition_id = current.get("definition", {}).get("id")
    need(type(definition_id) is int and definition_id > 0, "CURRENT_DEFINITION_INVALID")
    definition = azure.get("definitions/" + str(definition_id))
    need(definition.get("process", {}).get("yamlFilename") == "azure-frontend-publish.yml",
         "CURRENT_PIPELINE_SOURCE_DIFFERS")
    current_jobs = [item for item in
                    azure.get("builds/" + str(args.azure_run_id) + "/timeline").get("records", [])
                    if item.get("type") == "Job"]
    need(len(current_jobs) == 1
         and current_jobs[0].get("workerName") == "ABIT-DEV-LINUX-ORCH21",
         "CURRENT_AZURE_AGENT_DIFFERS")
    result = {}
    for label, run_id, definition_id, artifact_name in (
        ("ci", args.ci_run_id, 191, "orch21-exact-sha-test-evidence"),
        ("backup", args.backup_run_id, 201, "orch21-core-backup-hashes"),
    ):
        run = azure.get("builds/" + str(run_id))
        timeline = azure.get("builds/" + str(run_id) + "/timeline")
        validate_run(run, timeline, run_id, definition_id, args.expected_commit)
        artifact = artifact_identity(
            azure.get("builds/" + str(run_id) + "/artifacts"), artifact_name,
            args.ci_artifact_id if label == "ci" else None)
        result[label] = {
            "run_id": run_id, "definition_id": definition_id,
            "commit": args.expected_commit, "source_branch": run.get("sourceBranch"),
            "finish_time": run.get("finishTime"), **artifact,
        }
    return result


def safe_member_name(name, directory=False):
    need(isinstance(name, str) and len(name) <= 1024 and "\\" not in name
         and not name.startswith("/") and not any(ord(c) < 32 or ord(c) == 127 for c in name),
         "UNSAFE_TAR_PATH")
    while name.startswith("./"):
        name = name[2:]
    if directory:
        name = name.rstrip("/")
    if name in ("", "."):
        need(directory, "UNSAFE_TAR_ROOT")
        return ""
    parts = name.split("/")
    need(all(part not in ("", ".", "..") for part in parts)
         and ":" not in name and "?" not in name and "#" not in name
         and "%" not in name, "UNSAFE_TAR_PATH")
    return "/".join(parts)


def candidate_inventory(path, budget):
    before = backup.file_record(path, budget, MAX_ARCHIVE)
    files, directories, seen, total = {}, set(), set(), 0
    fd = backup.open_path(path)
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                for member in archive:
                    budget.check()
                    need(len(seen) < MAX_MEMBERS and (member.isdir() or member.isreg())
                         and not member.issparse() and not member.mode & 0o7000,
                         "UNSAFE_TAR_MEMBER")
                    name = safe_member_name(member.name, member.isdir())
                    need(name not in seen, "DUPLICATE_TAR_MEMBER")
                    seen.add(name)
                    if member.isdir():
                        directories.add(name)
                        continue
                    need(0 <= member.size <= MAX_FILE, "TAR_MEMBER_TOO_LARGE")
                    total += member.size
                    need(total <= MAX_TREE, "TAR_EXPANSION_TOO_LARGE")
                    digest = hashlib.sha256()
                    with archive.extractfile(member) as source:
                        count = 0
                        while True:
                            raw = source.read(CHUNK)
                            if not raw:
                                break
                            budget.check()
                            count += len(raw)
                            need(count <= member.size, "TAR_MEMBER_SIZE_DIFFERS")
                            digest.update(raw)
                    need(count == member.size, "TAR_MEMBER_SIZE_DIFFERS")
                    files[name] = {"sha256": digest.hexdigest(), "bytes": member.size,
                                   "archive_name": member.name}
    finally:
        os.close(fd)
    need("index.html" in files and files["index.html"]["bytes"] > 0, "CANDIDATE_INDEX_MISSING")
    for name in files:
        parts = PurePosixPath(name).parts
        need(all("/".join(parts[:i]) not in files for i in range(1, len(parts))),
             "TAR_FILE_DIRECTORY_COLLISION")
    need(not (set(files) & directories), "TAR_FILE_DIRECTORY_COLLISION")
    need(backup.file_record(path, budget, MAX_ARCHIVE) == before, "CANDIDATE_ARCHIVE_CHANGED")
    return {"artifact_sha256": before["sha256"], "artifact_bytes": before["metadata"]["size"],
            "files": files, "directories": sorted(directories), "bytes": total}


def verify_frontend_tests(value, commit, run_id, source_hash):
    need(value.get("schema") == "abit.orch21.frontend-tests.v1"
         and value.get("source_commit") == commit and value.get("azure_build_id") == run_id
         and value.get("azure_agent_id") == 258 and value.get("passed") is True,
         "FRONTEND_TEST_IDENTITY_DIFFERS")
    need(value.get("minimum_tests_by_source") == FRONTEND_SUITES
         and value.get("source_suites") == len(FRONTEND_SUITES),
         "FRONTEND_TEST_INVENTORY_DIFFERS")
    counts = value.get("test_counts_by_source", {})
    need(set(counts) == set(FRONTEND_SUITES)
         and all(type(counts[path]) is int and counts[path] >= minimum
                 for path, minimum in FRONTEND_SUITES.items())
         and value.get("tests") == sum(counts.values())
         and all(value.get(key) == 0 for key in ("failed", "skipped", "pending", "todo")),
         "FRONTEND_TESTS_NOT_ALL_PASSED")
    native = value.get("native_suites", {})
    need(set(native) == set(NATIVE_SUITES), "NATIVE_TEST_INVENTORY_DIFFERS")
    for label, (minimum, paths) in NATIVE_SUITES.items():
        record = native[label]
        need(record.get("source_paths") == paths and type(record.get("tests")) is int
             and record["tests"] >= minimum and record.get("pass") == record["tests"]
             and all(record.get(key) == 0 for key in ("fail", "cancelled", "skipped", "todo"))
             and digest_string(record.get("log_sha256")), "NATIVE_TESTS_NOT_ALL_PASSED")
    hashes = value.get("source_sha256", {})
    required = set(FRONTEND_SUITES) | {p for _, paths in NATIVE_SUITES.values() for p in paths}
    need(required <= set(hashes), "FRONTEND_TEST_SOURCE_HASHES_MISSING")
    for relative, digest in hashes.items():
        need(safe_member_name(relative) == relative and digest_string(digest)
             and source_hash(relative) == digest, "FRONTEND_TEST_SOURCE_CHANGED")
    need(value.get("frontend_deployed") is False
         and value.get("production_acceptance_proven") is False,
         "CI_IS_NOT_DEPLOYMENT_EVIDENCE")


def read_ci_inputs(args, budget, identity):
    incoming = args.ci_source.parent / ("frontend-ci-" + str(args.azure_run_id)) / "orch21"
    get = lambda name: decoded(backup.read_small(incoming / name, 8 * CHUNK))
    need(backup.read_small(incoming / "commit.txt").decode().strip() == args.expected_commit
         and backup.read_small(incoming / "azure-build-id.txt").decode().strip() == str(args.ci_run_id)
         and backup.read_small(incoming / "azure-agent-id.txt").decode().strip() == "258"
         and not backup.read_small(incoming / "status.txt").strip(),
         "CI_IDENTITY_FILES_DIFFER")
    build = get("frontend-build-summary.json")
    artifact = incoming / "frontend-production.tar.gz"
    inventory = candidate_inventory(artifact, budget)
    need(build.get("schema") == "abit.orch21.frontend-production-build.v1"
         and build.get("source_commit") == args.expected_commit
         and build.get("azure_run_id") == args.ci_run_id and build.get("azure_agent_id") == 258
         and build.get("build_succeeded") is True
         and build.get("artifact_sha256") == inventory["artifact_sha256"] == args.ci_artifact_sha256
         and build.get("artifact_bytes") == inventory["artifact_bytes"]
         and build.get("index_sha256") == inventory["files"]["index.html"]["sha256"]
         and digest_string(build.get("log_sha256")), "FRONTEND_BUILD_ARTIFACT_DIFFERS")
    need(all(build.get(key) is False for key in (
        "live_customization_parity_verified", "frontend_deployed", "production_acceptance_proven")),
        "CI_IS_NOT_DEPLOYMENT_EVIDENCE")
    source_hash = lambda name: sha(backup.git(args.ci_source, "show", args.expected_commit + ":" + name))
    verify_frontend_tests(get("frontend-test-summary.json"), args.expected_commit,
                          args.ci_run_id, source_hash)
    boundary = get("frontend-publisher-boundary-summary.json")
    need(boundary.get("schema") == "abit.orch21.frontend-publisher-boundary-tests.v1"
         and boundary.get("source_commit") == args.expected_commit
         and boundary.get("azure_run_id") == args.ci_run_id
         and boundary.get("azure_agent_id") == 258
         and boundary.get("passed") is True and type(boundary.get("tests")) is int
         and boundary["tests"] >= 39
         and boundary.get("skipped") == 0 and boundary.get("failed") == 0,
         "PUBLISHER_BOUNDARY_TESTS_MISSING")
    need(all(boundary.get("source_sha256", {}).get(path) == identity["source_sha256"][path]
             for path in SOURCE_FILES), "PUBLISHER_BOUNDARY_SOURCE_DIFFERS")
    return artifact, inventory


def verify_backup(args, budget, identity, control):
    incoming = args.ci_source.parent / ("frontend-backup-" + str(args.azure_run_id))
    summary = decoded(backup.read_small(incoming / "core-backup-summary.json", 8 * CHUNK))
    prefix = "core-backup-" + str(args.backup_run_id) + "-" + args.expected_commit
    result_path = PRIVATE / (prefix + ".result.json")
    intent_path = PRIVATE / (prefix + ".intent.json")
    result_record = private_record(result_path, budget, 8 * CHUNK)
    result = private_json(result_path, budget)
    intent = private_json(intent_path, budget)
    need(summary.get("schema") == "abit.orch21.core-backup.v1.summary"
         and summary.get("status") == "succeeded" and summary.get("backup_verified") is True
         and summary.get("failure_code") is None
         and summary.get("commit") == result.get("commit") == intent.get("commit") == args.expected_commit
         and summary.get("tree") == result.get("tree") == identity["tree"]
         and summary.get("azure_run_id") == result.get("azure_run_id") == args.backup_run_id
         and summary.get("azure_agent_id") == result.get("azure_agent_id") == 258
         and summary.get("private_result_sha256") == result_record["sha256"] == args.backup_result_sha256,
         "CORE_BACKUP_IDENTITY_DIFFERS")
    need(result.get("schema") == intent.get("schema") == "abit.orch21.core-backup.v1"
         and result.get("status") == "verified" and result.get("primary_unchanged") is True
         and intent.get("primary_before") == control["primary"]
         and result.get("runtime_reference") == intent.get("runtime_reference") ==
         control["runtime_reference"], "CORE_BACKUP_PRIMARY_DIFFERS")
    need(type(result.get("finished_at_unix")) is int
         and 0 <= int(time.time()) - result["finished_at_unix"]
         and (args.action == "rollback" or int(time.time()) - result["finished_at_unix"] <= MAX_AGE),
         "CORE_BACKUP_NOT_FRESH")
    for value in (summary, result):
        need(value.get("live_mounts_read_only") is True
             and value.get("unsigned_receipt_inputs_only") is True
             and all(value.get(key) is False for key in (
                 "services_restarted", "approval_signing_performed",
                 "deployment_performed", "production_acceptance_proven",
                 "automatic_retry_permitted")), "CORE_BACKUP_FLAGS_DIFFER")
    need(summary.get("live_configuration_written") is False
         and summary.get("raw_sidecars_paired_with_online_db") is False,
         "CORE_BACKUP_FLAGS_DIFFER")
    expected_sources = {path: identity["source_sha256"][path] for path in backup.SOURCE_FILES}
    need(summary.get("source_sha256") == result.get("source_sha256") == expected_sources,
         "CORE_BACKUP_SOURCE_DIFFERS")
    need(set(result.get("artifacts", {})) == set(summary.get("artifacts", {})) ==
         set(backup.ARTIFACTS), "CORE_BACKUP_INCOMPLETE")
    for label in backup.ARTIFACTS:
        record = result["artifacts"][label]
        path = Path(record.get("path", ""))
        need(path.parent == PRIVATE and path.name.startswith(prefix + "."),
             "CORE_BACKUP_ARTIFACT_PATH_DIFFERS")
        need(private_record(path, budget) == record
             and summary["artifacts"][label] ==
             {"sha256": record["sha256"], "bytes": record["metadata"]["size"]},
             "CORE_BACKUP_ARTIFACT_CHANGED")
    # Raw sidecars and restore proofs remain independent; verify their genuine originals.
    records = []
    for label in ("webui_db_wal", "webui_db_shm"):
        descriptor = private_json(Path(result["artifacts"][label]["path"]), budget)
        need(descriptor.get("schema") == "abit.orch21.core-backup.v1.forensic-companion"
             and type(descriptor.get("present")) is bool
             and descriptor.get("paired_with_online_backup") is False
             and descriptor.get("restore_with_online_backup_permitted") is False
             and descriptor.get("independent_forensic_capture_only") is True,
             "CORE_BACKUP_COMPANION_PROOF_DIFFERS")
        if descriptor["present"]:
            records.append(descriptor.get("raw_artifact"))
        else:
            need(descriptor.get("raw_artifact") is None, "CORE_BACKUP_COMPANION_PROOF_DIFFERS")
    proofs = result.get("sqlite_restore_proofs", {})
    need(set(proofs) == {"webui_db", "vector_db"}, "CORE_BACKUP_RESTORE_PROOFS_MISSING")
    for proof in proofs.values():
        need(proof.get("method") ==
             "online_sqlite_backup_then_exclusive_copy_and_readonly_integrity_check"
             and proof.get("integrity_check") == "ok" and proof.get("restore_check") == "ok"
             and proof.get("committed_wal_included") is True
             and proof.get("raw_wal_paired_with_backup") is False,
             "CORE_BACKUP_RESTORE_PROOF_DIFFERS")
        records.append(proof.get("restore_artifact"))
    for record in records:
        need(isinstance(record, dict) and Path(record.get("path", "")).parent == PRIVATE
             and Path(record["path"]).name.startswith(prefix + "."), "CORE_BACKUP_PROOF_DIFFERS")
        need(private_record(Path(record["path"]), budget) == record,
             "CORE_BACKUP_PROOF_CHANGED")
    return {"run_id": args.backup_run_id, "private_result_sha256": result_record["sha256"],
            "summary_sha256": sha(backup.read_small(incoming / "core-backup-summary.json")),
            "artifacts": summary["artifacts"]}


def make_changes(candidate, frontend, static):
    changes, issues = [], []
    for name, record in sorted(candidate["files"].items()):
        if name.startswith("static/"):
            mounted = static["files"].get(name[7:])
            if mounted is None or mounted["sha256"] != record["sha256"]:
                issues.append({"code": "MOUNTED_STATIC_MISMATCH", "path": name,
                               "candidate_sha256": record["sha256"],
                               "current_sha256": mounted["sha256"] if mounted else None})
            continue
        old = frontend["files"].get(name)
        if name in frontend["directories"]:
            issues.append({"code": "TARGET_FILE_DIRECTORY_COLLISION", "path": name})
            continue
        parts = PurePosixPath(name).parts
        if any("/".join(parts[:i]) in frontend["files"] for i in range(1, len(parts))):
            issues.append({"code": "TARGET_FILE_DIRECTORY_COLLISION", "path": name})
            continue
        if old and old["sha256"] == record["sha256"]:
            continue
        protected = name.startswith(PROTECTED_PREFIXES) or (
            old is not None and "/" not in name and name.endswith((".js", ".css")) and name not in MUTABLE)
        if protected:
            issues.append({"code": "PRESERVED_OVERLAY_OR_MODULE_DIFFERS", "path": name})
        elif old and name.startswith("_app/immutable/"):
            issues.append({"code": "IMMUTABLE_ASSET_COLLISION", "path": name})
        elif old and name not in MUTABLE:
            issues.append({"code": "UNREVIEWED_MUTABLE_PATH", "path": name})
        else:
            changes.append({"path": name, "kind": "replace" if old else "add",
                            "before": old, "candidate": record})
    changes.sort(key=lambda item: (item["path"] == "index.html",
                                  item["kind"] == "replace", item["path"]))
    need(any(item["path"] == "index.html" for item in changes) or
         candidate["files"]["index.html"]["sha256"] == frontend["files"].get("index.html", {}).get("sha256"),
         "INDEX_PLAN_INVALID")
    return changes, issues


class AssetLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        value = attrs.get("src") if tag in {"script", "img"} else None
        if tag == "link" and any(rel in attrs.get("rel", "").split()
                                 for rel in ("stylesheet", "icon", "manifest", "modulepreload")):
            value = attrs.get("href")
        if value:
            parsed = urllib.parse.urlsplit(value)
            need(not parsed.scheme and not parsed.netloc and not parsed.fragment,
                 "NONLOCAL_INDEX_ASSET")
            query_path = parsed.path.lstrip("/")
            if parsed.query:
                allowed = (
                    query_path in LEGACY_QUERY_ASSETS
                    and re.fullmatch(r"v=[A-Za-z0-9_.-]{1,100}", parsed.query)
                ) or (
                    query_path in NAVIGATION_PATHS
                    and re.fullmatch(r"v=[0-9a-f]+-[0-9a-f]+", parsed.query)
                )
                need(allowed, "INDEX_QUERY_REJECTED")
            path = parsed.path
            if path.startswith("./"):
                path = path[2:]
            path = path.lstrip("/")
            path = safe_member_name(path)
            self.links.add("/" + path)


def index_links(raw):
    parser = AssetLinks()
    parser.feed(raw.decode("utf-8"))
    need(0 < len(parser.links) <= 256, "INDEX_ASSET_INVENTORY_INVALID")
    return sorted(parser.links)


def read_archive_member(path, candidate, name):
    record = candidate["files"][name]
    with tarfile.open(path, "r:gz") as archive:
        member = archive.getmember(record["archive_name"])
        with archive.extractfile(member) as stream:
            raw = stream.read(MAX_FILE + 1)
    need(len(raw) == record["bytes"] and sha(raw) == record["sha256"],
         "CANDIDATE_MEMBER_CHANGED")
    return raw


def asset_record(url, frontend, static):
    name = url.lstrip("/")
    record = static["files"].get(name[7:]) if name.startswith("static/") else frontend["files"].get(name)
    need(record is not None, "REFERENCED_ASSET_MISSING")
    return record


def local_get(path, maximum=MAX_FILE):
    need(path.startswith("/") and not path.startswith("//")
         and "?" not in path and "#" not in path, "LOCAL_READ_PATH_INVALID")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request("http://127.0.0.1:8888" +
        urllib.parse.quote(path, safe="/-._~@+,"), headers={
            "Host": "abit.ai", "Accept-Encoding": "identity",
            "Cache-Control": "no-cache", "User-Agent": "ABIT-Azure-Frontend-Publisher/1"}, method="GET")
    try:
        with opener.open(request, timeout=15) as response:
            need(response.status == 200, "LIVE_HTTP_READ_FAILED")
            raw = response.read(maximum + 1)
    except (urllib.error.HTTPError, urllib.error.URLError):
        raise PublishBlocked("LIVE_HTTP_READ_FAILED") from None
    need(len(raw) <= maximum, "LIVE_HTTP_RESPONSE_TOO_LARGE")
    return raw


def normalize_served_index(raw, frontend):
    """Only the two evidenced live wrappers may transform the source index."""
    tags = []
    for name in NAVIGATION_PATHS:
        record = frontend["files"].get(name)
        need(record is not None, "RETAINED_NAVIGATION_MISSING")
        metadata = record["metadata"]
        version = f"{metadata['mtime_ns']:x}-{metadata['size']:x}"
        tag = f'<script defer src="/{name}?v={version}"></script>'.encode()
        need(raw.count(tag) == 1, "RETAINED_NAVIGATION_INJECTION_DIFFERS")
        tags.append(tag)
    head = re.search(rb"</head\s*>", raw, re.IGNORECASE)
    combined = b"".join(tags)
    need(head is not None and raw[:head.start()].endswith(combined),
         "NAVIGATION_INJECTION_POSITION_DIFFERS")
    normalized = raw[:head.start() - len(combined)] + raw[head.start():]
    need(sha(normalized) == frontend["files"]["index.html"]["sha256"],
         "SERVED_INDEX_BYTES_DIFFER")
    return normalized


def http_readback(frontend, static, required_links, old_links=(), config_sha256=None):
    health = decoded(local_get("/health", CHUNK))
    need(isinstance(health, dict) and health.get("status") is True, "LIVE_HEALTH_NOT_READY")
    config_raw = local_get("/api/config", 8 * CHUNK)
    need(isinstance(decoded(config_raw), dict), "LIVE_CONFIG_INVALID")
    if config_sha256 is not None:
        need(sha(config_raw) == config_sha256, "LIVE_API_CONFIG_CHANGED")
    served = local_get("/", 8 * CHUNK)
    normalized = normalize_served_index(served, frontend)
    served_links = set(index_links(served))
    navigation_links = {"/" + name for name in NAVIGATION_PATHS}
    need(set(required_links) | navigation_links <= served_links,
         "SERVED_INDEX_DOES_NOT_REFERENCE_CANDIDATE")
    probes = {}
    for url in sorted(set(required_links) | set(old_links) | navigation_links):
        expected = asset_record(url, frontend, static)
        raw = local_get(url)
        need(sha(raw) == expected["sha256"], "SERVED_ASSET_BYTES_DIFFER")
        probes[url] = sha(raw)
    return {"health_ready": True, "api_config_sha256": sha(config_raw),
            "served_index_sha256": sha(served), "normalized_index_sha256": sha(normalized),
            "assets_sha256": probes}


def plan_snapshot(args, artifact, candidate, origin, identity, backup_result, budget):
    frontend, static = scan_tree(FRONTEND, budget), scan_tree(STATIC, budget)
    control = control_snapshot(budget)
    changes, issues = make_changes(candidate, frontend, static)
    old_index = backup.read_small(FRONTEND / "index.html", 8 * CHUNK)
    old_links = index_links(old_index)
    new_links = index_links(read_archive_member(artifact, candidate, "index.html"))
    # A candidate reference must exist in its artifact or in a deliberately retained tree.
    for url in new_links:
        name = url.lstrip("/")
        if name.startswith("static/"):
            if name[7:] not in static["files"]:
                issues.append({"code": "REFERENCED_STATIC_MISSING", "path": name})
        elif name not in candidate["files"] and name not in frontend["files"]:
            issues.append({"code": "REFERENCED_ASSET_MISSING", "path": name})
    before_http = http_readback(frontend, static, old_links)
    return {
        "schema": SCHEMA + ".plan", "operation_id": args.operation_id,
        "created_at_unix": int(time.time()), "source": identity,
        "plan_azure_run_id": args.azure_run_id, "azure_agent_id": 258,
        "origin": origin, "backup": backup_result,
        "candidate": candidate, "frontend": frontend, "static": static, "control": control,
        "frontend_sha256": sha(encoded(frontend)), "static_sha256": sha(encoded(static)),
        "control_sha256": sha(encoded(control)), "changes": changes, "issues": issues,
        "old_links": old_links, "new_links": new_links, "http_before": before_http,
        "runtime_writes_performed": False, "automatic_retry_permitted": False,
        "static_writes_permitted": False, "backend_writes_permitted": False,
        "service_restart_permitted": False, "general_autonomous_governance_enabled": False,
    }


def approval_expected(plan, plan_sha256, action, applied_sha256=None):
    value = {
        "schema": APPROVAL_SCHEMA, "purpose": SCHEMA + "." + action,
        "status": "approved", "operation_id": plan["operation_id"],
        "source_commit": plan["source"]["commit"], "plan_sha256": plan_sha256,
        "ci_run_id": plan["origin"]["ci"]["run_id"],
        "ci_artifact_id": plan["origin"]["ci"]["artifact_id"],
        "ci_artifact_sha256": plan["candidate"]["artifact_sha256"],
        "backup_run_id": plan["backup"]["run_id"],
        "backup_result_sha256": plan["backup"]["private_result_sha256"],
        "publisher_source_sha256": plan["source"]["source_sha256"],
        "control_sha256": plan["control_sha256"],
        "frontend_sha256": plan["frontend_sha256"], "static_sha256": plan["static_sha256"],
        "allowed_mutable_paths": sorted(item["path"] for item in plan["changes"]
                                        if item["kind"] == "replace"),
        "automatic_retry_permitted": False, "static_writes_permitted": False,
        "backend_writes_permitted": False, "service_restart_permitted": False,
        "general_autonomous_governance_enabled": False,
    }
    if action == "rollback":
        need(digest_string(applied_sha256), "APPLIED_RECORD_DIGEST_REQUIRED")
        value["applied_sha256"] = applied_sha256
    return value


def verify_approval(raw, public_key_raw, expected, now):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    need(sha(public_key_raw) == KEY_SHA256, "RELEASE_APPROVAL_KEY_DIFFERS")
    envelope = decoded(raw)
    need(isinstance(envelope, dict) and set(envelope) == {"approval", "signature"},
         "APPROVAL_ENVELOPE_DIFFERS")
    approval = envelope["approval"]
    need(isinstance(approval, dict)
         and set(approval) == set(expected) | {"issued_at_unix", "expires_at_unix"}
         and all(approval.get(key) == value for key, value in expected.items()),
         "APPROVAL_BINDING_DIFFERS")
    issued, expires = approval["issued_at_unix"], approval["expires_at_unix"]
    need(type(issued) is int and type(expires) is int
         and issued <= now < expires <= issued + MAX_APPROVAL_AGE,
         "APPROVAL_NOT_FRESH")
    key = load_pem_public_key(public_key_raw)
    need(isinstance(key, Ed25519PublicKey), "APPROVAL_KEY_TYPE_DIFFERS")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        key.verify(signature, canonical(approval))
    except Exception:
        raise PublishBlocked("APPROVAL_SIGNATURE_INVALID") from None
    return approval


def read_approval(args, plan, plan_sha256, budget, applied_sha256=None):
    need(digest_string(args.approval_sha256), "EXACT_APPROVAL_DIGEST_REQUIRED")
    path = private_path(args.operation_id, args.action + ".approval.json")
    record = private_record(path, budget, 2 * CHUNK)
    need(record["sha256"] == args.approval_sha256, "APPROVAL_ENVELOPE_DIGEST_DIFFERS")
    key_path = PRIVATE / "release_approval.pem"
    key_record = backup.file_record(key_path, budget, 8192)
    metadata = key_record["metadata"]
    need(metadata["uid"] == PRIVATE_UID and metadata["gid"] == PRIVATE_GID
         and not metadata["mode"] & 0o022, "APPROVAL_KEY_CUSTODY_DIFFERS")
    return verify_approval(backup.read_small(path), backup.read_small(key_path, 8192),
                           approval_expected(plan, plan_sha256, args.action, applied_sha256),
                           int(time.time()))


def archive_tree(path, snapshot, budget):
    """Private exclusive full-tree backup; metadata and empty dirs are in manifest."""
    manifest = {"schema": SCHEMA + ".tree-backup", "snapshot": snapshot}
    with backup.new_file(path, budget) as output:
        with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
            raw = encoded(manifest)
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mode = len(raw), 0o600
            archive.addfile(info, io.BytesIO(raw))
            for name, record in sorted(snapshot["files"].items()):
                reader = backup.CheckedReader(record["path"], record, budget)
                try:
                    info = tarfile.TarInfo("files/" + name)
                    info.size, info.mode = record["metadata"]["size"], 0o600
                    archive.addfile(info, reader)
                    reader.finish()
                finally:
                    reader.close()
    with tarfile.open(path, "r:") as archive:
        names = set()
        for member in archive:
            need(member.isfile() and member.name not in names, "PRIVATE_ARCHIVE_DIFFERS")
            names.add(member.name)
            if member.name == "manifest.json":
                expected = sha(encoded(manifest))
            else:
                need(member.name.startswith("files/") and member.name[6:] in snapshot["files"],
                     "PRIVATE_ARCHIVE_DIFFERS")
                expected = snapshot["files"][member.name[6:]]["sha256"]
            digest = hashlib.sha256()
            with archive.extractfile(member) as source:
                while True:
                    raw = source.read(CHUNK)
                    if not raw:
                        break
                    budget.check()
                    digest.update(raw)
            need(digest.hexdigest() == expected, "PRIVATE_ARCHIVE_READBACK_DIFFERS")
        need(names == {"manifest.json"} | {"files/" + name for name in snapshot["files"]},
             "PRIVATE_ARCHIVE_INCOMPLETE")
    return private_record(path, budget)


@contextmanager
def operation_lock(budget):
    path = PRIVATE / "frontend-publication.lock"
    parent = backup.open_path(PRIVATE, os.O_RDONLY | os.O_DIRECTORY)
    fd = None
    try:
        budget.check()
        try:
            fd = os.open(path.name, os.O_RDWR | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
            os.fsync(fd)
            os.fsync(parent)
        except FileExistsError:
            fd = backup.open_path(path, os.O_RDWR)
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
             (PRIVATE_UID, PRIVATE_GID, 0o600),
             "PUBLICATION_LOCK_CUSTODY_DIFFERS")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PublishBlocked("OTHER_PUBLICATION_IN_PROGRESS") from None
        yield
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


class Journal:
    def __init__(self, path, budget):
        backup.write_new(path, b"", budget)
        self.path, self.budget = path, budget
        self.identity = private_record(path, budget)["metadata"]
        self.sequence = 0

    def append(self, event):
        self.budget.check()
        fd = backup.open_path(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            info = backup.regular_info(fd, 16 * CHUNK)
            need(all(info[key] == self.identity[key] for key in ("dev", "ino", "uid", "gid", "mode")),
                 "JOURNAL_REPLACED")
            raw = encoded({"sequence": self.sequence, **event})
            need(os.write(fd, raw) == len(raw), "JOURNAL_WRITE_INCOMPLETE")
            os.fsync(fd)
            self.sequence += 1
        finally:
            os.close(fd)


def rename_at(parent, source, destination, flag):
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    need(function is not None, "ATOMIC_RENAME_UNAVAILABLE")
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    if function(parent, os.fsencode(source), parent, os.fsencode(destination), flag) != 0:
        raise PublishBlocked("ATOMIC_RENAME_FAILED")


def stable_after_rename(record):
    # Linux rename changes ctime. Everything else, including inode and bytes, is exact.
    return {"sha256": record["sha256"],
            "metadata": {key: value for key, value in record["metadata"].items() if key != "ctime_ns"}}


def parent_for(name, budget, create):
    parts = PurePosixPath(name).parts
    current = FRONTEND
    fd = backup.open_path(current, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in parts[:-1]:
            try:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                need(create, "PUBLISH_PARENT_MISSING")
                budget.check()
                os.mkdir(component, 0o755, dir_fd=fd)
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.fchown(child, AGENT_UID, GROUP_GID)
                os.fchmod(child, 0o755)
                os.fsync(child)
                os.fsync(fd)
            os.close(fd)
            fd = child
            current /= component
        # Bind the opened parent to the same canonical, non-link path.
        expected = backup.directory(current)
        actual = os.fstat(fd)
        need((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino),
             "PUBLISH_PARENT_REPLACED")
        return fd
    except Exception:
        os.close(fd)
        raise


def install_file(change, source_stream, operation, number, journal, budget):
    name, before, candidate = change["path"], change["before"], change["candidate"]
    need(safe_member_name(name) == name and not name.startswith("static/")
         and not name.startswith(PROTECTED_PREFIXES), "WRITE_PATH_REJECTED")
    destination = FRONTEND / name
    parent = parent_for(name, budget, create=before is None)
    stage = ".orch21-frontend-" + operation + "-" + str(number) + ".pending"
    fd = None
    exchanged = False
    try:
        if before is None:
            try:
                os.stat(destination.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise PublishBlocked("ADDED_PATH_ALREADY_EXISTS")
        else:
            need(backup.file_record(destination, budget, MAX_FILE) == before,
                 "MUTABLE_PREIMAGE_CHANGED")
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        digest, count = hashlib.sha256(), 0
        while True:
            raw = source_stream.read(CHUNK)
            if not raw:
                break
            count += len(raw)
            need(count <= candidate["bytes"], "INSTALL_SOURCE_TOO_LARGE")
            budget.check(len(raw))
            digest.update(raw)
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                need(written > 0, "INSTALL_WRITE_INCOMPLETE")
                view = view[written:]
        need(count == candidate["bytes"] and digest.hexdigest() == candidate["sha256"],
             "INSTALL_SOURCE_CHANGED")
        custody = (before["metadata"]["uid"], before["metadata"]["gid"],
                   before["metadata"]["mode"]) if before else (AGENT_UID, GROUP_GID, 0o644)
        os.fchown(fd, custody[0], custody[1])
        os.fchmod(fd, custody[2])
        os.fsync(fd)
        os.close(fd)
        fd = None
        staged = backup.file_record(destination.parent / stage, budget, MAX_FILE)
        if before is not None:
            need(backup.file_record(destination, budget, MAX_FILE) == before,
                 "MUTABLE_PREIMAGE_CHANGED")
        journal.append({"event": "effect-intent", "path": name,
                        "kind": change["kind"], "before": before,
                        "candidate": candidate, "stage_name": stage})
        # NOREPLACE for additions; EXCHANGE retains the exact displaced inode.
        rename_at(parent, stage, destination.name, 1 if before is None else 2)
        exchanged = True
        os.fsync(parent)
        installed = backup.file_record(destination, budget, MAX_FILE)
        need(stable_after_rename(installed) == stable_after_rename(staged),
             "INSTALLED_FILE_CHANGED")
        if before is not None:
            displaced_path = destination.parent / stage
            displaced = backup.file_record(displaced_path, budget, MAX_FILE)
            if stable_after_rename(displaced) != stable_after_rename(before):
                # A racing writer is never discarded. Revert only this known
                # exchange while both exact inodes still match the readback.
                need(backup.file_record(destination, budget, MAX_FILE) == installed
                     and backup.file_record(displaced_path, budget, MAX_FILE) == displaced,
                     "EXCHANGE_RACE_REQUIRES_RECONCILIATION")
                rename_at(parent, stage, destination.name, 2)
                os.fsync(parent)
                journal.append({"event": "exchange-reverted", "path": name,
                                "reason": "DISPLACED_PREIMAGE_CHANGED"})
                raise PublishBlocked("DISPLACED_PREIMAGE_CHANGED")
            # The full original is already in the verified private archive.
            need(backup.file_record(displaced_path, budget, MAX_FILE) == displaced,
                 "DISPLACED_PREIMAGE_CHANGED")
            os.unlink(stage, dir_fd=parent)
            os.fsync(parent)
        journal.append({"event": "effect-observed", "path": name, "installed": installed})
        return installed
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
        # Never remove a pending name after an exception: it is original evidence.
        _ = exchanged


def verify_frontend_after(before, after, changed):
    expected_names = set(before["files"]) | set(changed)
    need(set(after["files"]) == expected_names, "UNEXPECTED_FRONTEND_FILE_CHANGE")
    for name in expected_names:
        need(after["files"][name] == changed.get(name, before["files"].get(name)),
             "FRONTEND_FILE_CHANGED_OUTSIDE_PLAN")
    need(set(before["directories"]) <= set(after["directories"]),
         "FRONTEND_DIRECTORY_REMOVED")
    allowed_dirs = set(before["directories"])
    for name in changed:
        parts = PurePosixPath(name).parts
        allowed_dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    need(set(after["directories"]) <= allowed_dirs, "UNEXPECTED_FRONTEND_DIRECTORY")
    for name, record in before["directories"].items():
        actual = after["directories"][name]["metadata"]
        need(all(actual[key] == record["metadata"][key]
                 for key in ("dev", "ino", "uid", "gid", "mode")),
             "FRONTEND_DIRECTORY_IDENTITY_CHANGED")


def copy_candidate(source, destination, budget):
    record = backup.file_record(source, budget, MAX_ARCHIVE)
    reader = backup.CheckedReader(source, record, budget)
    try:
        with backup.new_file(destination, budget) as output:
            while True:
                raw = reader.read(CHUNK)
                if not raw:
                    break
                budget.check(len(raw))
                output.write(raw)
            reader.finish()
    finally:
        reader.close()
    copied = private_record(destination, budget, MAX_ARCHIVE)
    need(copied["sha256"] == record["sha256"], "PRIVATE_CANDIDATE_COPY_DIFFERS")
    return copied


def verify_execution(args):
    need(os.geteuid() == PRIVATE_UID and Path(sys.executable) == backup.PYTHON,
         "EXECUTION_IDENTITY_DIFFERS")
    need(args.azure_agent_id == 258 and args.azure_run_id > 0
         and args.ci_run_id > 0 and args.backup_run_id > 0 and args.ci_artifact_id > 0,
         "AZURE_IDENTITY_DIFFERS")
    need(re.fullmatch(r"[0-9a-f]{40}", args.expected_commit) is not None
         and digest_string(args.ci_artifact_sha256)
         and digest_string(args.backup_result_sha256), "EXACT_INPUT_IDENTITIES_REQUIRED")
    private_path(args.operation_id, "plan.json")
    for path in (args.ci_source, args.artifact_dir, PRIVATE, FRONTEND, STATIC):
        backup.directory(path)
    need(args.ci_source.name == "s" and args.artifact_dir.name == "a"
         and args.ci_source.parent == args.artifact_dir.parent
         and args.ci_source.parent.parent == AZURE_WORK
         and re.fullmatch(r"[1-9][0-9]*", args.ci_source.parent.name) is not None,
         "AZURE_PATHS_DIFFER")
    info = backup.directory(PRIVATE)
    need((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
         (PRIVATE_UID, PRIVATE_GID, 0o700),
         "PRIVATE_DIRECTORY_CUSTODY_DIFFERS")
    frontend = backup.directory(FRONTEND)
    need((frontend.st_uid, frontend.st_gid, stat.S_IMODE(frontend.st_mode)) ==
         (AGENT_UID, GROUP_GID, 0o2770), "FRONTEND_DIRECTORY_CUSTODY_DIFFERS")
    need(backup.directory(args.artifact_dir).st_uid == AGENT_UID
         and not any(args.artifact_dir.iterdir()), "AZURE_ARTIFACT_DIRECTORY_DIFFERS")
    group = "0::/system.slice/abit-orch21-frontend-" + str(args.azure_run_id) + ".service"
    need(group in Path("/proc/self/cgroup").read_text().splitlines(),
         "PUBLISHER_SERVICE_CGROUP_DIFFERS")
    need(os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt"),
         "PUBLISHER_MOUNT_NAMESPACE_NOT_ISOLATED")
    for path in (STATIC, PACKAGE, backup.DATA, RUNTIME_CONFIG, SOURCE,
                 args.ci_source, backup.PRIMARY_UNIT):
        backup.readonly(path)
    writable = not bool(os.statvfs(FRONTEND).f_flag & os.ST_RDONLY)
    need(writable == (args.action in {"publish", "rollback"}),
         "FRONTEND_MOUNT_WRITE_BOUNDARY_DIFFERS")
    return source_identity(args.expected_commit, args.ci_source)


def summary_for(args, status, **fields):
    return {
        "schema": SCHEMA + ".summary", "status": status, "action": args.action,
        "operation_id": args.operation_id, "source_commit": args.expected_commit,
        "azure_run_id": args.azure_run_id, "azure_agent_id": 258,
        "ci_run_id": args.ci_run_id, "backup_run_id": args.backup_run_id,
        "frontend_published": status == "published",
        "frontend_rolled_back": status == "rolled_back",
        "authenticated_browser_parity_verified": False,
        "services_restarted": False, "backend_written": False,
        "mounted_static_written": False, "business_data_written": False,
        "native_governance_activated": False,
        "general_autonomous_governance_enabled": False,
        "approval_signing_performed": False, "private_backups_uploaded": False,
        "automatic_retry_permitted": False, **fields,
    }


def export_summary(args, summary):
    # This guard also applies when an earlier execution check failed.
    need(args.artifact_dir.name == "a" and args.ci_source.name == "s"
         and args.artifact_dir.parent == args.ci_source.parent
         and args.artifact_dir.parent.parent == AZURE_WORK
         and re.fullmatch(r"[1-9][0-9]*", args.artifact_dir.parent.name) is not None,
         "PUBLIC_SUMMARY_DESTINATION_DIFFERS")
    need(backup.directory(args.artifact_dir).st_uid == AGENT_UID,
         "PUBLIC_SUMMARY_DIRECTORY_OWNER_DIFFERS")
    raw = encoded(summary)
    need(len(raw) <= 16 * CHUNK, "PUBLIC_SUMMARY_TOO_LARGE")
    path = args.artifact_dir / "frontend-publication-summary.json"
    parent = backup.open_path(args.artifact_dir, os.O_RDONLY | os.O_DIRECTORY)
    fd = None
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb", closefd=False) as output:
            output.write(raw)
            output.flush()
            os.fchown(fd, AGENT_UID, GROUP_GID)
            os.fsync(fd)
        os.fsync(parent)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
    return sha(raw)


def fresh_plan_inputs(args, plan, identity, origins, candidate, backup_result, budget):
    need(plan.get("schema") == SCHEMA + ".plan"
         and plan.get("operation_id") == args.operation_id and not plan.get("issues")
         and plan.get("source") == identity and plan.get("origin") == origins
         and plan.get("candidate") == candidate and plan.get("backup") == backup_result,
         "ORIGINAL_PLAN_INPUTS_DIFFER")
    need(type(plan.get("created_at_unix")) is int
         and 0 <= int(time.time()) - plan["created_at_unix"] <= MAX_AGE,
         "ORIGINAL_PLAN_NOT_FRESH")
    need(scan_tree(FRONTEND, budget) == plan["frontend"], "FRONTEND_PRESTATE_CHANGED")
    need(scan_tree(STATIC, budget) == plan["static"], "STATIC_PRESTATE_CHANGED")
    need(control_snapshot(budget) == plan["control"], "PRIMARY_CONTROL_PRESTATE_CHANGED")


def publish(args, plan, plan_sha256, artifact, identity, budget):
    approval = read_approval(args, plan, plan_sha256, budget)
    intent_path = private_path(args.operation_id, "publish.intent.json")
    intent = {
        "schema": SCHEMA + ".intent", "action": "publish", "operation_id": args.operation_id,
        "azure_run_id": args.azure_run_id, "source": identity, "plan_sha256": plan_sha256,
        "approval_sha256": args.approval_sha256, "started_at_unix": int(time.time()),
        "automatic_retry_permitted": False,
    }
    backup.write_new(intent_path, encoded(intent), budget)
    total = sum(record["metadata"]["size"] for tree in (plan["frontend"], plan["static"])
                for record in tree["files"].values())
    budget.check(total + plan["candidate"]["bytes"] + MAX_FILE * 2 + 64 * CHUNK)
    backups = {
        "frontend": archive_tree(private_path(args.operation_id, "frontend.tar"),
                                 plan["frontend"], budget),
        "static": archive_tree(private_path(args.operation_id, "static.tar"),
                               plan["static"], budget),
        "candidate": copy_candidate(artifact, private_path(args.operation_id, "candidate.tar.gz"), budget),
    }
    # Backups are verified and exact before the first served-tree change.
    need(scan_tree(FRONTEND, budget) == plan["frontend"]
         and scan_tree(STATIC, budget) == plan["static"], "PRESTATE_CHANGED_DURING_PRESERVATION")
    need(control_snapshot(budget) == plan["control"], "PRIMARY_CHANGED_DURING_PRESERVATION")
    need(source_identity(args.expected_commit, args.ci_source) == identity, "SOURCE_CHANGED")
    read_approval(args, plan, plan_sha256, budget)
    journal = Journal(private_path(args.operation_id, "publish.journal.jsonl"), budget)
    changed = {}
    candidate_path = Path(backups["candidate"]["path"])
    with tarfile.open(candidate_path, "r:gz") as archive:
        for number, change in enumerate(plan["changes"]):
            if change["path"] == "index.html":
                need(control_snapshot(budget) == plan["control"], "PRIMARY_CHANGED_BEFORE_INDEX")
                need(scan_tree(STATIC, budget) == plan["static"], "STATIC_CHANGED_BEFORE_INDEX")
                read_approval(args, plan, plan_sha256, budget)
            member = archive.getmember(change["candidate"]["archive_name"])
            with archive.extractfile(member) as stream:
                changed[change["path"]] = install_file(
                    change, stream, args.operation_id, number, journal, budget)
    after = scan_tree(FRONTEND, budget)
    verify_frontend_after(plan["frontend"], after, changed)
    need(scan_tree(STATIC, budget) == plan["static"]
         and control_snapshot(budget) == plan["control"], "PRESERVED_RUNTIME_CHANGED")
    need(source_identity(args.expected_commit, args.ci_source) == identity, "SOURCE_CHANGED")
    need(backup.read_small(intent_path) == encoded(intent), "ORIGINAL_INTENT_CHANGED")
    applied = {
        "schema": SCHEMA + ".applied", "operation_id": args.operation_id,
        "plan_sha256": plan_sha256, "approval_sha256": args.approval_sha256,
        "azure_run_id": args.azure_run_id, "source": identity, "backups": backups,
        "changed": changed, "frontend_after": after,
        "frontend_after_sha256": sha(encoded(after)),
        "journal_sha256": private_record(journal.path, budget)["sha256"],
        "all_file_effects_observed": True, "automatic_retry_permitted": False,
    }
    applied_path = private_path(args.operation_id, "publish.applied.json")
    backup.write_new(applied_path, encoded(applied), budget)
    readback = http_readback(after, plan["static"], plan["new_links"], plan["old_links"],
                             plan["http_before"]["api_config_sha256"])
    need(control_snapshot(budget) == plan["control"], "PRIMARY_CHANGED_DURING_HTTP_READBACK")
    result = {
        "schema": SCHEMA + ".result", "status": "published",
        "operation_id": args.operation_id, "azure_run_id": args.azure_run_id,
        "plan_sha256": plan_sha256, "applied_sha256": sha(encoded(applied)),
        "http_readback": readback, "source_commit": args.expected_commit,
        "authenticated_browser_parity_verified": False,
        "general_autonomous_governance_enabled": False,
    }
    backup.write_new(private_path(args.operation_id, "publish.result.json"), encoded(result), budget)
    return summary_for(args, "published", plan_sha256=plan_sha256,
        applied_sha256=sha(encoded(applied)), result_sha256=sha(encoded(result)),
        changed_files=len(changed),
        retained_old_asset_count=len(plan["frontend"]["files"]),
        approval_sha256=args.approval_sha256, http_readback=readback)


def rollback(args, plan, plan_sha256, identity, budget):
    applied_path = private_path(args.operation_id, "publish.applied.json")
    applied_record = private_record(applied_path, budget, MAX_JSON)
    applied = private_json(applied_path, budget)
    need(applied.get("schema") == SCHEMA + ".applied"
         and applied.get("operation_id") == args.operation_id
         and applied.get("source") == identity and applied.get("plan_sha256") == plan_sha256
         and applied.get("all_file_effects_observed") is True,
         "PUBLISH_OUTCOME_REQUIRES_RECONCILIATION")
    journal_record = private_record(private_path(args.operation_id, "publish.journal.jsonl"), budget)
    need(journal_record["sha256"] == applied.get("journal_sha256"), "ORIGINAL_PUBLISH_JOURNAL_CHANGED")
    for record in applied["backups"].values():
        need(private_record(Path(record["path"]), budget) == record, "ORIGINAL_PRIVATE_BACKUP_CHANGED")
    need(scan_tree(FRONTEND, budget) == applied["frontend_after"], "ROLLBACK_FRONTEND_PRESTATE_CHANGED")
    need(scan_tree(STATIC, budget) == plan["static"]
         and control_snapshot(budget) == plan["control"], "ROLLBACK_PRESERVED_RUNTIME_CHANGED")
    read_approval(args, plan, plan_sha256, budget, applied_record["sha256"])
    intent = {
        "schema": SCHEMA + ".intent", "action": "rollback", "operation_id": args.operation_id,
        "azure_run_id": args.azure_run_id, "source": identity, "plan_sha256": plan_sha256,
        "applied_sha256": applied_record["sha256"], "approval_sha256": args.approval_sha256,
        "automatic_retry_permitted": False,
    }
    backup.write_new(private_path(args.operation_id, "rollback.intent.json"), encoded(intent), budget)
    journal = Journal(private_path(args.operation_id, "rollback.journal.jsonl"), budget)
    replaced = [change for change in plan["changes"] if change["kind"] == "replace"]
    replaced.sort(key=lambda item: (item["path"] == "index.html", item["path"]))
    restored = {}
    archive_path = Path(applied["backups"]["frontend"]["path"])
    with tarfile.open(archive_path, "r:") as archive:
        for number, change in enumerate(replaced):
            original = change["before"]
            reverse = {
                "path": change["path"], "kind": "replace",
                "before": applied["changed"][change["path"]],
                "candidate": {"sha256": original["sha256"], "bytes": original["metadata"]["size"]},
            }
            if change["path"] == "index.html":
                need(control_snapshot(budget) == plan["control"], "ROLLBACK_PRIMARY_CHANGED")
                read_approval(args, plan, plan_sha256, budget, applied_record["sha256"])
            with archive.extractfile("files/" + change["path"]) as stream:
                restored[change["path"]] = install_file(
                    reverse, stream, args.operation_id + "-rollback", number, journal, budget)
    after = scan_tree(FRONTEND, budget)
    verify_frontend_after(applied["frontend_after"], after, restored)
    need(scan_tree(STATIC, budget) == plan["static"]
         and control_snapshot(budget) == plan["control"], "ROLLBACK_PRESERVED_RUNTIME_CHANGED")
    readback = http_readback(after, plan["static"], plan["old_links"], plan["new_links"],
                             plan["http_before"]["api_config_sha256"])
    result = {
        "schema": SCHEMA + ".result", "status": "rolled_back",
        "operation_id": args.operation_id, "source_commit": args.expected_commit,
        "azure_run_id": args.azure_run_id, "plan_sha256": plan_sha256,
        "applied_sha256": applied_record["sha256"], "restored": restored,
        "new_assets_retained": True, "http_readback": readback,
        "automatic_retry_permitted": False,
    }
    backup.write_new(private_path(args.operation_id, "rollback.result.json"), encoded(result), budget)
    return summary_for(args, "rolled_back", plan_sha256=plan_sha256,
        applied_sha256=applied_record["sha256"], result_sha256=sha(encoded(result)),
        restored_mutable_files=len(restored), new_assets_retained=True, http_readback=readback)


def execute(args, azure):
    identity = verify_execution(args)
    budget = Budget()
    origins = azure_origins(azure, args)
    artifact, candidate = read_ci_inputs(args, budget, identity)
    control = control_snapshot(budget)
    backup_result = verify_backup(args, budget, identity, control)
    with operation_lock(budget):
        if args.action == "plan":
            plan = plan_snapshot(args, artifact, candidate, origins, identity, backup_result, budget)
            need(plan["control"] == control, "PRIMARY_CHANGED_DURING_PLAN")
            path = private_path(args.operation_id, "plan.json")
            backup.write_new(path, encoded(plan), budget)
            digest = sha(encoded(plan))
            fields = {
                "plan_sha256": digest, "frontend_sha256": plan["frontend_sha256"],
                "static_sha256": plan["static_sha256"], "control_sha256": plan["control_sha256"],
                "candidate_sha256": candidate["artifact_sha256"],
                "changes": [{"path": change["path"], "kind": change["kind"],
                             "before_sha256": change["before"]["sha256"] if change["before"] else None,
                             "candidate_sha256": change["candidate"]["sha256"]}
                            for change in plan["changes"]],
                "mismatches": plan["issues"], "runtime_writes_performed": False,
            }
            if not plan["issues"]:
                fields["approval_input"] = {
                    **approval_expected(plan, digest, "publish"),
                    "issued_at_unix": None, "expires_at_unix": None,
                }
                fields["approval_input_is_unsigned"] = True
            return summary_for(args, "planned" if not plan["issues"] else "held", **fields)
        need(digest_string(args.plan_sha256), "EXACT_PLAN_DIGEST_REQUIRED")
        path = private_path(args.operation_id, "plan.json")
        plan_record = private_record(path, budget, MAX_JSON)
        need(plan_record["sha256"] == args.plan_sha256, "ORIGINAL_PLAN_DIGEST_DIFFERS")
        plan = private_json(path, budget)
        if args.action == "publish":
            fresh_plan_inputs(args, plan, identity, origins, candidate, backup_result, budget)
            return publish(args, plan, args.plan_sha256, artifact, identity, budget)
        need(plan.get("source") == identity and plan.get("origin") == origins
             and plan.get("candidate") == candidate and plan.get("backup") == backup_result,
             "ROLLBACK_ORIGINAL_INPUTS_DIFFER")
        return rollback(args, plan, args.plan_sha256, identity, budget)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--action", required=True, choices=("plan", "publish", "rollback"))
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--ci-run-id", required=True, type=int)
    parser.add_argument("--ci-artifact-id", required=True, type=int)
    parser.add_argument("--ci-artifact-sha256", required=True)
    parser.add_argument("--backup-run-id", required=True, type=int)
    parser.add_argument("--backup-result-sha256", required=True)
    parser.add_argument("--azure-run-id", required=True, type=int)
    parser.add_argument("--azure-agent-id", required=True, type=int)
    parser.add_argument("--ci-source", required=True, type=Path)
    parser.add_argument("--artifact-dir", required=True, type=Path)
    parser.add_argument("--plan-sha256", default="")
    parser.add_argument("--approval-sha256", default="")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        # Existing job credential only. Never argv, environment inheritance, file or output.
        raw_token = sys.stdin.buffer.read(16385)
        need(len(raw_token) <= 16384, "AZURE_TOKEN_UNAVAILABLE")
        azure = Azure(raw_token.decode("ascii").strip())
        del raw_token
        summary = execute(args, azure)
        azure.token = ""
        digest = export_summary(args, summary)
        print(json.dumps({"status": summary["status"], "summary_sha256": digest}, sort_keys=True))
        return 0 if summary["status"] in {"planned", "published", "rolled_back"} else 1
    except Exception as error:
        code = str(error) if isinstance(error, (PublishBlocked, backup.BackupBlocked)) else type(error).__name__
        if not re.fullmatch(r"[A-Za-z0-9_]{1,100}", code):
            code = "PUBLISHER_HELD"
        summary = summary_for(args, "held", failure_code=code, unknown_outcome_not_retried=True)
        try:
            failure = private_path(args.operation_id, args.action + ".failure-" +
                                   str(args.azure_run_id) + ".json")
            backup.write_new(failure, encoded(summary), Budget())
        except Exception:
            pass
        try:
            export_summary(args, summary)
        except Exception:
            pass
        print(json.dumps({"status": "held", "failure_code": code,
                          "automatic_retry_permitted": False}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
