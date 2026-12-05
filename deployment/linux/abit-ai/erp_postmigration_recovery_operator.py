#!/usr/bin/env python3
"""One purpose-signed recovery of the exact held R3 post-migration state.

The original operator, manifests and before:* journals are immutable evidence.
This module cannot migrate, index, replace containers, replay stage, or activate
v2. The host verifies fresh six-role authority and the exact module bytes before
delivering the finite request over its fixed SSH route.
"""
from __future__ import annotations

import base64
import copy
from contextlib import contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import sys
import tarfile
import time
import types

REQUEST_SCHEMA = "abit.orch21.erp-postmigration-recovery-request.v1"
RECEIPT_SCHEMA = "abit.orch21.erp-postmigration-recovery-receipt.v1"
INTENT_SCHEMA = "abit.orch21.erp-postmigration-recovery-intent.v1"
RELEASE = "ABIT-ORCH-21-20261205-v2-r3"
ORIGINAL_COMMAND = "ORCH21-ERP-STAGE-20261205-03"
ORIGINAL_PHASE = "before:start-unit:abit-erp-agentic-channel.service"
MANIFEST_SHA = "27807c6d2021f140b3cb8625bf08b40c35be4756e4c75ee517dd5e6ee3fd1ce0"
OPERATOR_SHA = "9c3459c1f923224cc766c28d2ddb8fec0248b5d7156aaecf57f3dbd9ab3cc1b6"
STAGE_SHA = "f0bfc57eab404cb86e5409f6a1123d4fd60a4894af5184c5674a45758df7af79"
INSTALL_SHA = "f6d536c2eb82c2b57840387063e82b3aadf899716aaeab5c9a7d8c30f3a58ae0"
TERMINAL_SHA = "977e5ad47983f1b9b6bdd22f9767aedbbd8abc7a87ae9f25b6e320da56a6da83"
OLD_GUARD_SHA = "a22bd9e2852623b43d63ce52d2df1e3c5b3814fd32042999dbdfd73c676459dd"
NEW_GUARD_SHA = "cdf4476c15cdfa62473b696f815e456e646c70a3870a9c16f8f78d807558fb0e"
METADATA_SHA = "433b2ee36651b8b2c67c5cf2f9377ce31dafdc9bf0d80aea3c50240c1eb9ab11"
SOURCE_INVENTORY_SHA = "9e0bcbd04f448ffa34de73ace5bf513e2d0b51460b075061f78c23245a89f1fb"
MANIFEST_PATH = Path("/root/orch21-erp-" + RELEASE + ".json")
OPERATOR_PATH = Path("/root/erp_eight_service_operator.py")
STAGE_PATH = Path("/root/orch21-erp-" + RELEASE + "-stage.intent.json")
INSTALL_PATH = Path("/root/orch21-erp-" + RELEASE + "-install.intent.json")
RECOVERY_PATH = Path("/root/orch21-erp-" + RELEASE + "-postmigration-recovery.intent.json")
LOCK_PATH = Path("/root/orch21-erp-stage.operation.lock")
GUARD_PATH = Path("/usr/local/libexec/abit-erp-agentic-channel/orch21_v1_candidate_guard.py")
PREFIX = "/root/orch21-erp-stage-" + RELEASE + "-"
V1 = "abit-erp-agentic-channel.service"
V2 = "abit-erp-agentic-channel-v2.service"
RQ_UNITS = ("erp-abit-queue-default.service", "erp-abit-queue-short-long.service",
            "erp-abit-queue-webhook-a.service", "erp-abit-queue-webhook-b.service")
UNITS = (V1,) + RQ_UNITS
SITES = ("erp.abit.ai", "megabuild.abit.ai")
REQUEST_KEYS = frozenset((
    "schema", "recovery_command_id", "release_id", "original_command_id",
    "original_guest_manifest_sha256", "original_stage_intent_sha256",
    "original_install_intent_sha256", "original_operator_sha256",
    "terminal_evidence_sha256", "guard_preimage_sha256", "guard_candidate_sha256",
    "guard_candidate_base64", "authorization_sha256", "authorization_expires_at_unix"))
SAFETY = {"stage_replayed": False, "migration_replayed": False,
          "search_index_replayed": False, "containers_replaced": False,
          "original_journals_modified": False, "v2_activated": False}
MAX_REQUEST = 65536
MAX_RECEIPT = 262144
MAX_SOURCE_ARCHIVE = 16 * 1024 * 1024
NATIVE_WORKER_POLL_SECONDS = 450
NATIVE_WORKER_PAUSE_SECONDS = 5
PACKAGE_ROOT = "/home/frappe/frappe-bench/apps/abit_ai_assistant/abit_ai_assistant"
GUARD_BACKUP = {"path": PREFIX + "host_guard.candidate", "sha256": OLD_GUARD_SHA,
                "uid": 0, "gid": 0, "mode": 0o600, "verified": True}
SHA_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
COMMAND_PATTERN = re.compile(r"[A-Z0-9-]{8,100}\Z")
NEW_IDS = {
    "backend": "812bc32ce90462a80eb1d6dc868cde6ee12c78ff9aae6f79fe3ef0dce2be644e",
    "agentic_governance_worker": "928eca8bb9ffa2bd73c0ff0a6456fff25e8f0e3e9af1b56b846c8342d052bc65",
    "frontend": "3661059ffdcea78d0d82f92a047c516db0dcfd5ae9b86bb9e21a79e9d0c89a1b",
    "scheduler": "aa329a5461e81c88e26176966820a3056fb7a0640539d90e958850feae2a2dfb",
}
EFFECTS = ("replace-guard",) + tuple("start-unit:" + u for u in UNITS) + (
    "start:scheduler", "maintenance-off:erp.abit.ai",
    "maintenance-off:megabuild.abit.ai", "start:frontend")
UNIT_PROPERTIES = ("Id", "ActiveState", "SubState", "Result", "MainPID",
                   "ControlPID", "Job", "NeedDaemonReload", "FragmentPath",
                   "DropInPaths")


class CheckFailure(RuntimeError):
    """The message is a bounded code selected by this module, never tool stderr."""


def need(value, code):
    if not value:
        raise CheckFailure(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(canonical(value))


def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, "DUPLICATE_JSON_KEY")
        value[key] = item
    return value


def decode_json(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(CheckFailure("NONFINITE_JSON")))


def validate_request(request):
    need(type(request) is dict and set(request) == REQUEST_KEYS, "REQUEST_SHAPE")
    need(len(canonical(request)) <= MAX_REQUEST, "REQUEST_LIMIT")
    fixed = {
        "schema": REQUEST_SCHEMA, "release_id": RELEASE,
        "original_command_id": ORIGINAL_COMMAND,
        "original_guest_manifest_sha256": MANIFEST_SHA,
        "original_stage_intent_sha256": STAGE_SHA,
        "original_install_intent_sha256": INSTALL_SHA,
        "original_operator_sha256": OPERATOR_SHA,
        "terminal_evidence_sha256": TERMINAL_SHA,
        "guard_preimage_sha256": OLD_GUARD_SHA,
        "guard_candidate_sha256": NEW_GUARD_SHA,
    }
    need(all(type(request[k]) is str and request[k] == v for k, v in fixed.items()),
         "REQUEST_FIXED_SCOPE")
    need(type(request["recovery_command_id"]) is str
         and COMMAND_PATTERN.fullmatch(request["recovery_command_id"]) is not None
         and request["recovery_command_id"] != ORIGINAL_COMMAND, "RECOVERY_COMMAND")
    need(type(request["authorization_sha256"]) is str
         and SHA_PATTERN.fullmatch(request["authorization_sha256"]) is not None,
         "RECOVERY_AUTHORIZATION")
    need(type(request["authorization_expires_at_unix"]) is int
         and 0 < request["authorization_expires_at_unix"] <= 2 ** 63 - 1,
         "RECOVERY_AUTHORIZATION_EXPIRY")
    need(type(request["guard_candidate_base64"]) is str, "GUARD_ENCODING")
    try:
        guard = base64.b64decode(request["guard_candidate_base64"], validate=True)
    except (ValueError, TypeError):
        raise CheckFailure("GUARD_ENCODING") from None
    need(len(guard) == 8526 and sha(guard) == NEW_GUARD_SHA
         and base64.b64encode(guard).decode() == request["guard_candidate_base64"],
         "GUARD_CANDIDATE")
    return guard


def regular(path, *, uid=0, modes=(0o600,), limit=2 * 1024 * 1024):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "FILE_CANONICAL_PATH")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == uid
         and stat.S_IMODE(info.st_mode) in modes and 0 < info.st_size <= limit,
         "FILE_CUSTODY")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        raw = bytearray()
        while len(raw) <= limit:
            block = os.read(fd, min(65536, limit + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        after = os.fstat(fd)
        need(len(raw) == info.st_size and all(
            getattr(before, field) == getattr(after, field) == getattr(info, field)
            for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
            "FILE_CHANGED_DURING_READ")
        return bytes(raw), info
    finally:
        os.close(fd)


def verify_source_archive(raw, source_inventory):
    """Verify Docker's merged package tar entirely in memory, without extraction."""
    need(type(raw) is bytes and 0 < len(raw) <= MAX_SOURCE_ARCHIVE
         and len(raw) % 512 == 0, "SOURCE_ARCHIVE_SIZE")
    need(type(source_inventory) is dict and source_inventory.get("count") == 269
         and type(source_inventory.get("files")) is list
         and len(source_inventory["files"]) == 269, "SOURCE_EXPECTED_INVENTORY")
    expected = {}
    expected_dirs = {"abit_ai_assistant"}
    for item in source_inventory["files"]:
        name = item["path"]
        need(type(name) is str and name.startswith("abit_ai_assistant/")
             and PurePosixPath(name).as_posix() == name
             and ".." not in name.split("/") and "." not in name.split("/")
             and "\\" not in name and "\x00" not in name
             and len(name.encode()) <= 512 and name not in expected
             and type(item["bytes"]) is int and 0 <= item["bytes"] <= 4 * 1024 * 1024
             and item["mode"] == "100644"
             and type(item["sha256"]) is str and SHA_PATTERN.fullmatch(item["sha256"]) is not None,
             "SOURCE_EXPECTED_FILE")
        expected[name] = item
        parent = PurePosixPath(name).parent
        while parent.as_posix() != ".":
            expected_dirs.add(parent.as_posix())
            parent = parent.parent
    need(sum(item["bytes"] for item in expected.values()) <= 8 * 1024 * 1024
         and len(expected_dirs) <= 512, "SOURCE_EXPECTED_LIMIT")
    observed, directories, seen = {}, {}, set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                need(len(seen) < 1024, "SOURCE_ARCHIVE_MEMBER_LIMIT")
                name = member.name[:-1] if member.isdir() and member.name.endswith("/") else member.name
                need(type(name) is str and name and not name.startswith("/")
                     and PurePosixPath(name).as_posix() == name
                     and not ({"..", ".", ""} & set(name.split("/")))
                     and "\\" not in name and "\x00" not in name
                     and len(name.encode()) <= 512 and name not in seen
                     and (name == "abit_ai_assistant" or name.startswith("abit_ai_assistant/")),
                     "SOURCE_ARCHIVE_PATH")
                seen.add(name)
                need("__pycache__" not in name.split("/") and not name.endswith(".pyc"),
                     "SOURCE_COMPILED_CACHE")
                need(not member.linkname and not member.issym() and not member.islnk()
                     and not member.issparse(), "SOURCE_ARCHIVE_LINK_OR_SPARSE")
                if member.isdir():
                    need(name in expected_dirs and member.uid == member.gid == 1000
                         and member.mode == 0o755 and member.size == 0,
                         "SOURCE_DIRECTORY_IDENTITY")
                    directories[name] = {"path": name, "uid": member.uid,
                                         "gid": member.gid, "mode": member.mode}
                    continue
                need(member.isfile() and name in expected, "SOURCE_EXTRA_OR_SPECIAL_FILE")
                pin = expected[name]
                need(member.uid == member.gid == 1000 and member.mode == 0o644
                     and member.size == pin["bytes"], "SOURCE_FILE_CUSTODY")
                stream = archive.extractfile(member)
                need(stream is not None, "SOURCE_ARCHIVE_FILE")
                data = stream.read(pin["bytes"] + 1)
                need(len(data) == pin["bytes"] and sha(data) == pin["sha256"], "SOURCE_FILE_BYTES")
                observed[name] = True
            need(len(raw) - archive.offset >= 1024 and not any(raw[archive.offset:]),
                 "SOURCE_ARCHIVE_TRAILER")
    except CheckFailure:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError):
        raise CheckFailure("SOURCE_ARCHIVE_FORMAT") from None
    need(set(observed) == set(expected) and set(directories) == expected_dirs,
         "SOURCE_ARCHIVE_INCOMPLETE")
    return {"source_inventory_sha256": digest(source_inventory),
            "source_file_count": len(expected), "observed_file_count": len(observed),
            "temporary_export_count": 0, "compiled_cache_count": 0, "cache_policy": "forbid",
            "method": "docker-get-archive", "archive_sha256": sha(raw), "archive_bytes": len(raw),
            "directory_count": len(directories),
            "directory_inventory_sha256": digest([directories[name] for name in sorted(directories)])}


# This is an authenticated read-only native identity request. Credentials never
# leave the container and are neither printed nor included in exception text.
IDENTITY_PROBE = r'''
import hashlib,json,os,re,stat,sys,urllib.request,urllib.error
from pathlib import Path
BASE=Path("/home/frappe/frappe-bench/sites/erp.abit.ai/private/agentic-governance")
def private(name):
    p=BASE/name
    if p.resolve()!=p:raise ValueError("PROFILE_PATH")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=1000 or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1 or not 0<s.st_size<=16384:raise ValueError("PROFILE_CUSTODY")
        raw=os.read(fd,16385);e=os.fstat(fd)
        if len(raw)!=s.st_size or any(getattr(s,k)!=getattr(e,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns")):raise ValueError("PROFILE_CHANGED")
        return json.loads(raw)
    finally:os.close(fd)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
try:
    if os.geteuid()!=1000:raise ValueError("NATIVE_USER")
    expected={"bridge_id":"erp-abit-ai-agentic-v1-20261114","local_base":"http://127.0.0.1:8000","native_token_file":str(BASE/"api-credentials.json"),"control_token_file":str(BASE/"control-token"),"site":"erp.abit.ai","service_user":"ai-developer@abitcons.com"}
    if private("channel-client-config.json")!=expected:raise ValueError("FIXED_PROFILE")
    v=private("api-credentials.json")
    if type(v) is not dict or set(v)!={"schema_version","erp_user","api_key","api_secret"} or type(v["schema_version"]) is not int or v["schema_version"]!=1 or v["erp_user"]!="ai-developer@abitcons.com" or any(type(v[k]) is not str or re.fullmatch(r"[A-Za-z0-9_-]{8,256}",v[k]) is None for k in ("api_key","api_secret")):raise ValueError("NATIVE_IDENTITY")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    req=urllib.request.Request("http://127.0.0.1:8000/api/method/frappe.auth.get_logged_user",method="GET",headers={"Authorization":"token "+v["api_key"]+":"+v["api_secret"],"Host":"erp.abit.ai","Accept":"application/json"})
    try:response=opener.open(req,timeout=10)
    except urllib.error.HTTPError as e:
        if e.code==503:print(json.dumps({"ready":False,"status_code":503}));sys.exit(0)
        raise ValueError("HTTP_REJECTED") from None
    with response:
        if response.status!=200:raise ValueError("HTTP_STATUS")
        raw=response.read(16385)
    if len(raw)>16384 or json.loads(raw).get("message")!="ai-developer@abitcons.com":raise ValueError("HTTP_IDENTITY")
    print(json.dumps({"ready":True,"status_code":200,"site":"erp.abit.ai","service_user":"ai-developer@abitcons.com","native_uid":os.geteuid(),"response_sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True))
except Exception:
    print(json.dumps({"ready":False,"check_code":"NATIVE_IDENTITY_REJECTED"}))
    sys.exit(78)
'''


class Runtime:
    def __init__(self, request, guard):
        self.request = request
        self.capture_authorization()
        self.guard = guard
        self.check_code = "BOOTSTRAP"
        self.phase = "unopened"
        self.intent = None
        self.intent_sha = None
        self.guard_sha = None
        self.final_configs = {}
        self.config_info = {}
        self.locked = False
        need(os.geteuid() == 0 and socket.gethostname() == "UBUNTU-CODEX",
             "GUEST_IDENTITY")
        need(stat.S_IMODE(Path("/root").stat().st_mode) == 0o700,
             "PRIVATE_PARENT")
        raw, _ = regular(OPERATOR_PATH)
        need(sha(raw) == OPERATOR_SHA, "ORIGINAL_OPERATOR")
        self.op = types.ModuleType("orch21_original_recovery_read_primitives")
        self.op.__file__ = str(OPERATOR_PATH)
        exec(compile(raw, str(OPERATOR_PATH), "exec"), self.op.__dict__)
        self.manifest_raw, _ = regular(MANIFEST_PATH)
        need(sha(self.manifest_raw) == MANIFEST_SHA, "ORIGINAL_MANIFEST")
        self.manifest = decode_json(self.manifest_raw)
        self.plan = self.op.validate_erp_stage_plan(self.manifest)
        need(self.manifest["command_sha256"] == OPERATOR_SHA
             and self.manifest["release_id"] == RELEASE
             and self.plan["command_id"] == ORIGINAL_COMMAND
             and digest(self.plan["metadata_preservation"]) == METADATA_SHA
             and digest(self.plan["metadata_preservation"]["source_inventory"]) == SOURCE_INVENTORY_SHA,
             "ORIGINAL_PLAN")
        self.api = self.check("DOCKER_LOCAL_ENGINE", self._api)
        self.stage_intent = None
        self.install_intent = None
        self.images = None
        self.originals = None

    def capture_authorization(self):
        # Capture the original remaining lease once. Checking both clocks prevents
        # a wall-clock rollback from extending the signed authorization.
        started = time.monotonic()
        remaining = self.request["authorization_expires_at_unix"] - time.time()
        self.authorization_deadline = started + max(0, remaining)
        self.historical_verify = False

    def authorization_fresh(self):
        if self.historical_verify:
            return
        need(time.time() < self.request["authorization_expires_at_unix"]
             and time.monotonic() < self.authorization_deadline,
             "RECOVERY_AUTHORIZATION_EXPIRED")

    def authorize_effect(self):
        need(not self.historical_verify, "HISTORICAL_VERIFY_READ_ONLY")
        self.authorization_fresh()

    def wait_native_worker(self):
        """Observe a natural RQ heartbeat; never refresh or restart the worker."""
        deadline = time.monotonic() + NATIVE_WORKER_POLL_SECONDS
        while True:
            self.authorization_fresh()
            need(time.monotonic() < deadline, "NATIVE_WORKER_HEARTBEAT_TIMEOUT")
            try:
                value = self.op._stage_native_readback(
                    NEW_IDS["backend"], self.manifest, require_worker=True)
            except self.op._StageWorkerPending:
                self.authorization_fresh()
                remaining = deadline - time.monotonic()
                need(remaining > 0, "NATIVE_WORKER_HEARTBEAT_TIMEOUT")
                pause = min(NATIVE_WORKER_PAUSE_SECONDS, remaining)
                if not self.historical_verify:
                    pause = min(pause, self.authorization_deadline - time.monotonic(),
                                self.request["authorization_expires_at_unix"] - time.time())
                    need(pause > 0, "RECOVERY_AUTHORIZATION_EXPIRED")
                time.sleep(pause)
                continue
            # The unchanged original read command can take up to 90 seconds.
            # A fresh reply arriving after either budget is not admissible.
            self.authorization_fresh()
            need(time.monotonic() < deadline, "NATIVE_WORKER_HEARTBEAT_TIMEOUT")
            return value

    def check(self, code, call):
        self.check_code = code
        try:
            return call()
        except CheckFailure:
            raise
        except Exception:
            raise CheckFailure(code) from None

    def _api(self):
        import docker
        api = docker.APIClient(base_url="unix:///var/run/docker.sock", version="1.52", timeout=30)
        need(api.version().get("ApiVersion") == "1.52", "DOCKER_API_VERSION")
        return api

    @contextmanager
    def lock(self):
        self.check_code = "ORIGINAL_OPERATION_LOCK"
        info = LOCK_PATH.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
             and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
             "ORIGINAL_LOCK_CUSTODY")
        fd = os.open(LOCK_PATH, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            current = os.fstat(fd)
            need((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino),
                 "ORIGINAL_LOCK_CHANGED")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CheckFailure("ORIGINAL_OPERATION_ACTIVE") from None
            self.locked = True
            yield
        finally:
            self.locked = False
            os.close(fd)

    def original_bindings(self):
        self.check_code = "ORIGINAL_EVIDENCE"
        for path, expected in ((OPERATOR_PATH, OPERATOR_SHA), (MANIFEST_PATH, MANIFEST_SHA),
                               (STAGE_PATH, STAGE_SHA), (INSTALL_PATH, INSTALL_SHA)):
            raw, _ = regular(path)
            need(sha(raw) == expected, "ORIGINAL_EVIDENCE_CHANGED")
        stage_raw, _ = regular(STAGE_PATH)
        install_raw, _ = regular(INSTALL_PATH)
        stage = decode_json(stage_raw)
        installed = decode_json(install_raw)
        need(stage.get("phase") == installed.get("phase") == ORIGINAL_PHASE
             and stage.get("new_ids") == installed.get("new_ids") == NEW_IDS
             and stage.get("original_request_replayed") is False
             and stage.get("v2_activation_performed") is False
             and stage.get("database_rollback_performed") is False
             and installed.get("stage_command_id") == ORIGINAL_COMMAND
             and installed.get("old_ids") == {r: self.manifest["containers"][r]["id"]
                                             for r in self.op.APP_ROLES},
             "ORIGINAL_HELD_STATE")
        need(self.op._stage_load_rollback(self.manifest, MANIFEST_SHA, OPERATOR_SHA) is None,
             "ORIGINAL_ROLLBACK_PRESENT")
        loaded, loaded_sha = self.op._stage_load_intent(self.manifest, MANIFEST_SHA, OPERATOR_SHA)
        need(loaded == stage and loaded_sha == STAGE_SHA, "ORIGINAL_STAGE_BINDING")
        self.stage_intent, self.install_intent = stage, installed
        migration = stage.get("migration")
        need(type(migration) is dict and type(migration.get("exit_code")) is int
             and migration["exit_code"] == 0 and type(migration.get("search_index")) is dict
             and type(migration["search_index"].get("exit_code")) is int
             and migration["search_index"]["exit_code"] == 0, "MIGRATION_EVIDENCE")
        base = ["/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
                "/home/frappe/frappe-bench", NEW_IDS["backend"], "bench", "--site", SITES[0]]
        need(migration["command_sha256"] == digest(base + ["migrate", "--skip-search-index"])
             and migration["search_index"]["command_sha256"] == digest(base + ["build-search-index"]),
             "MIGRATION_COMMAND_EVIDENCE")
        for stream in ("stdout", "stderr"):
            raw, _ = regular(PREFIX + "migration." + stream)
            expected = migration[stream + "_sha256"]
            need(sha(raw) == expected or (expected == sha(b"") and raw == b"\n"),
                 "MIGRATION_LOG_EVIDENCE")
        need(stage.get("drain", {}).get("status") == "idle"
             and stage["drain"].get("queue_readback", {}).get("idle") is True,
             "ORIGINAL_DRAIN_EVIDENCE")

    def no_original_process(self):
        self.check_code = "ORIGINAL_PROCESS_TERMINAL"
        for _ in range(2):
            for path in Path("/proc").iterdir():
                if not path.name.isdigit() or int(path.name) == os.getpid():
                    continue
                try:
                    raw = (path / "cmdline").read_bytes()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                need(len(raw) <= 1024 * 1024, "PROCESS_ARGUMENT_LIMIT")
                tokens = raw.split(b"\x00")
                original = str(OPERATOR_PATH).encode() in tokens
                bench = any(Path(os.fsdecode(t)).name == "bench" for t in tokens if t)
                migration = bench and b"erp.abit.ai" in tokens and (
                    b"migrate" in tokens or b"build-search-index" in tokens)
                need(not original and not migration, "ORIGINAL_PROCESS_ACTIVE")
            time.sleep(0.1)

    def read_recovery(self):
        self.check_code = "RECOVERY_INTENT"
        if not RECOVERY_PATH.exists() and not RECOVERY_PATH.is_symlink():
            self.intent, self.intent_sha, self.phase = None, None, "absent"
            return None
        raw, _ = regular(RECOVERY_PATH, limit=MAX_RECEIPT)
        value = decode_json(raw)
        expected = self.intent_identity()
        need(type(value) is dict and all(value.get(k) == v for k, v in expected.items())
             and set(value) == set(expected) | {"phase", "effects", "completion_sha256"}
             and type(value["phase"]) is str and type(value["effects"]) is list
             and value["effects"] == list(EFFECTS[:len(value["effects"])])
             and len(value["effects"]) <= len(EFFECTS)
             and (value["completion_sha256"] is None or type(value["completion_sha256"]) is str
                  and SHA_PATTERN.fullmatch(value["completion_sha256"]) is not None),
             "RECOVERY_INTENT_BINDING")
        self.intent, self.intent_sha, self.phase = value, sha(raw), value["phase"]
        return value

    def intent_identity(self):
        return {"schema": INTENT_SCHEMA, "recovery_command_id": self.request["recovery_command_id"],
                "release_id": RELEASE, "original_command_id": ORIGINAL_COMMAND,
                "request_sha256": digest(self.request),
                "authorization_sha256": self.request["authorization_sha256"],
                "original_guest_manifest_sha256": MANIFEST_SHA,
                "original_stage_intent_sha256": STAGE_SHA,
                "original_install_intent_sha256": INSTALL_SHA,
                "original_operator_sha256": OPERATOR_SHA,
                "terminal_evidence_sha256": TERMINAL_SHA,
                "guard_preimage_sha256": OLD_GUARD_SHA,
                "guard_candidate_sha256": NEW_GUARD_SHA, "guard_backup": dict(GUARD_BACKUP)}

    def write_intent(self, *, first=False):
        need(self.locked, "RECOVERY_LOCK_REQUIRED")
        self.original_bindings()
        if not first:
            raw, _ = regular(RECOVERY_PATH, limit=MAX_RECEIPT)
            need(sha(raw) == self.intent_sha, "RECOVERY_INTENT_CHANGED")
        if first:
            self.authorize_effect()
        # Completion/held evidence remains writable after expiry; no subsequent
        # runtime effect is authorized by this audit write.
        self.op.atomic_intent(RECOVERY_PATH, self.intent, first=first)
        raw, _ = regular(RECOVERY_PATH, limit=MAX_RECEIPT)
        need(decode_json(raw) == self.intent, "RECOVERY_INTENT_READBACK")
        self.intent_sha, self.phase = sha(raw), self.intent["phase"]

    def open_intent(self):
        need(self.locked and self.read_recovery() is None, "RECOVERY_ALREADY_OPENED")
        self.authorize_effect()
        self.intent = {**self.intent_identity(), "phase": "prepared",
                       "effects": [], "completion_sha256": None}
        self.write_intent(first=True)

    def effect(self, name, call):
        need(self.locked and self.intent is not None
             and len(self.intent["effects"]) < len(EFFECTS)
             and name == EFFECTS[len(self.intent["effects"])], "RECOVERY_EFFECT_ORDER")
        self.authorize_effect()
        self.intent["phase"] = "before:" + name
        self.write_intent()
        self.authorize_effect()
        self.check(name.upper().replace("-", "_").replace(":", "_").replace(".", "_"), call)
        self.intent["effects"].append(name)
        self.intent["phase"] = "after:" + name
        self.write_intent()

    def unit_state(self, unit):
        need(unit in UNITS + (V2,), "UNIT_SCOPE")
        argv = ["/usr/bin/systemctl", "show", "--no-pager"]
        for key in UNIT_PROPERTIES:
            argv += ["-p", key]
        argv.append(unit)
        result = self.op._stage_run(argv, timeout=15)
        need(not result["stderr"], "UNIT_READBACK")
        fields = dict(line.split("=", 1) for line in result["stdout"].decode().splitlines() if "=" in line)
        need(set(fields) == set(UNIT_PROPERTIES) and fields["Id"] == unit
             and fields["FragmentPath"] == "/etc/systemd/system/" + unit
             and fields["DropInPaths"] == "" and fields["NeedDaemonReload"] == "no"
             and fields["Job"] == "" and fields["ControlPID"] == "0", "UNIT_EFFECTIVE_STATE")
        return fields

    def units(self, *, final):
        self.check_code = "UNIT_INVENTORY"
        files = {}
        states = {}
        for unit in UNITS:
            raw, info = regular(self.op.STAGE_UNIT_DIR / unit, modes=(0o644,), limit=32768)
            original, _ = regular(PREFIX + unit + ".preimage", limit=32768)
            need(sha(original) == self.plan["legacy_channel"]["unit_preimages"][unit]
                 and sha(raw) == self.stage_intent["unit_sha256"][unit]
                 and raw == self.op._stage_render_unit(
                     unit, original, self.manifest["containers"]["backend"]["id"], NEW_IDS["backend"])
                 and info.st_gid == 0, "UNIT_BYTES")
            files[unit] = (raw, info)
            state = self.unit_state(unit)
            if final:
                need(state["ActiveState"] == "active" and state["SubState"] == "running"
                     and state["MainPID"].isdigit() and int(state["MainPID"]) > 0,
                     "UNIT_NOT_ACTIVE")
            else:
                expected = "failed" if unit == V1 else "inactive"
                need(state["ActiveState"] == expected
                     and state["SubState"] == ("failed" if unit == V1 else "dead")
                     and state["MainPID"] == "0"
                     and state["Result"] == ("exit-code" if unit == V1 else "success"),
                     "UNIT_NOT_TERMINAL")
            states[unit] = state
        self.op._stage_supervisor_readback(files)
        v2 = self.unit_state(V2)
        need(v2["ActiveState"] == "inactive" and v2["SubState"] == "dead"
             and v2["MainPID"] == "0", "V2_HOLD_CHANGED")
        states[V2] = v2
        # The existing v2 source/runtime inventory remains pinned and untouched.
        self.op.runtime_read(self.manifest, MANIFEST_SHA, OPERATOR_SHA)
        return states

    def guard_and_files(self, *, corrected):
        self.check_code = "LEGACY_CHANNEL_FILES"
        files = self.plan["legacy_channel"]["files"]
        need(files["host_guard"]["target_path"] == str(GUARD_PATH)
             and files["host_guard"]["candidate_sha256"] == OLD_GUARD_SHA,
             "GUARD_ORIGINAL_PLAN")
        old_guard, backup_info = regular(files["host_guard"]["source_path"])
        need(files["host_guard"]["source_path"] == GUARD_BACKUP["path"]
             and backup_info.st_gid == 0, "GUARD_BACKUP_CUSTODY")
        old_line = b'RELEASE_ID = "ABIT-ORCH-21-20261204-v2"'
        new_line = b'RELEASE_ID = "ABIT-ORCH-21-20261205-v2-r3"'
        need(sha(old_guard) == OLD_GUARD_SHA and old_guard.count(old_line) == 1
             and old_guard.replace(old_line, new_line, 1) == self.guard,
             "GUARD_ONLY_RELEASE_LITERAL")
        for role, item in files.items():
            candidate, _ = regular(item["source_path"])
            need(sha(candidate) == item["candidate_sha256"], "STAGED_CHANNEL_BYTES")
            if role == "site_config":
                continue
            raw, info = regular(item["target_path"], uid=0 if role == "host_guard" else 1000,
                                modes=(0o644,) if role == "host_guard" else (0o600,))
            expected = NEW_GUARD_SHA if role == "host_guard" and corrected else item["candidate_sha256"]
            need(sha(raw) == expected and self.stage_intent["channel_files"][role] == item["candidate_sha256"],
                 "INSTALLED_CHANNEL_BYTES")
            if role == "host_guard":
                need(info.st_gid == 0, "GUARD_CUSTODY")
                self.guard_sha = sha(raw)
            else:
                metadata = self.stage_intent["preimage_metadata"]["runtime:" + role]
                need(info.st_gid == metadata["gid"], "CHANNEL_FILE_CUSTODY")
        return self.guard_sha

    def guard_proof(self):
        namespace = {"__name__": "orch21_recovery_corrected_guard", "__file__": str(GUARD_PATH)}
        self.check("GUARD_SOURCE_LOAD", lambda: exec(compile(self.guard, str(GUARD_PATH), "exec"), namespace))
        backend = self.check("GUARD_BACKEND", namespace["read_backend"])
        need(backend["id"] == NEW_IDS["backend"], "GUARD_BACKEND_ID")
        self.check("GUARD_UNIT", lambda: namespace["verify_unit"](backend["id"]))
        proof = self.check("GUARD_NATIVE_RUNTIME", lambda: namespace["verify_native_runtime"](backend["id"]))
        need(proof.get("native_runtime_verified") is True
             and type(proof.get("private_files_verified")) is int
             and proof["private_files_verified"] == 206, "GUARD_NATIVE_206")
        return {"host_verified": True, "release_id": RELEASE,
                "backend_id": backend["id"], "backend_image": backend["image"], **proof}

    def configs(self, *, final):
        self.check_code = "SITE_CONFIGURATION"
        observed = {}
        self.final_configs = {}
        self.config_info = {}
        for site in SITES:
            old, _ = regular(PREFIX + site + ".preimage")
            need(sha(old) == self.plan["site_config_preimages"][site], "SITE_CONFIG_PREIMAGE")
            if site == SITES[0]:
                spec = self.plan["legacy_channel"]["files"]["site_config"]
                target, _ = regular(spec["source_path"])
                need(sha(target) == spec["candidate_sha256"], "SITE_CONFIG_CANDIDATE")
            else:
                target = old
            path = self.op.STAGE_SITES / site / "site_config.json"
            current, info = regular(path, uid=1000, modes=(0o600, 0o644))
            metadata = self.stage_intent["preimage_metadata"]["config:" + site]
            need(metadata == {"uid": info.st_uid, "gid": info.st_gid,
                              "mode": stat.S_IMODE(info.st_mode)}, "SITE_CONFIG_CUSTODY")
            need(current == (target if final else self.op._stage_fenced_config(target)),
                 "SITE_CONFIG_STATE")
            self.final_configs[site] = target
            self.config_info[site] = info
            observed[site] = sha(current)
        return observed

    def containers(self, *, final):
        self.check_code = "EIGHT_CONTAINER_IDENTITY"
        self.images = self.op.check_images(self.api, self.manifest)
        mtls = self.op.check_mtls_files(self.manifest)
        originals = {}
        retained = {}
        result = {}
        for role, name in self.op.NAMES.items():
            current = self.api.inspect_container(name)
            result[role] = self.op.container_identity(current)
            if role not in self.op.APP_ROLES:
                need(result[role] == self.manifest["containers"][role],
                     "INFRASTRUCTURE_CHANGED")
                originals[role] = current
                continue
            old = self.api.inspect_container(self.manifest["containers"][role]["id"])
            old_identity = self.op.container_identity(old)
            expected_old = {**self.manifest["containers"][role], "running": False}
            need(old_identity == expected_old
                 and old["Name"] == "/" + name + ".orch21-hold-" + RELEASE,
                 "RETAINED_ORIGINAL_CHANGED")
            retained[role] = old_identity
            originals[role] = old
            expected_running = final or role in ("backend", "agentic_governance_worker")
            need(current["Id"] == NEW_IDS[role] and current["Name"] == "/" + name
                 and current["State"]["Running"] is expected_running,
                 "CANDIDATE_CONTAINER_STATE")
            image = self.images[self.op.IMAGE_ROLE[role]]
            need(current["Image"] == image["guest_image_id"], "CANDIDATE_IMAGE")
            expected = self.op._stage_expected_config(old["Config"], self.plan)
            for key in set(current["Config"]) | set(expected):
                if key not in ("Image", "Labels"):
                    need(current["Config"].get(key) == expected.get(key), "CANDIDATE_CONFIG")
            image_config = self.api.inspect_image(image["guest_image_id"])["Config"]
            labels = {k: v for k, v in (old["Config"].get("Labels") or {}).items()
                      if not k.startswith("org.abit.orch21.erp.")}
            labels.update({k: v for k, v in (image_config.get("Labels") or {}).items()
                           if k.startswith("org.abit.orch21.erp.")})
            labels["org.abit.orch21.erp.release_id"] = RELEASE
            if "com.docker.compose.image" in labels:
                labels["com.docker.compose.image"] = image["guest_image_id"]
            need(current["Config"].get("Labels") == labels, "CANDIDATE_LABELS")
            expected_host = copy.deepcopy(old["HostConfig"])
            if role in ("backend", "agentic_governance_worker"):
                expected_host["Binds"] = [src + ":" + dst + ":ro" for src, dst in mtls]
            for key in set(current["HostConfig"]) | set(expected_host):
                actual, wanted = current["HostConfig"].get(key), expected_host.get(key)
                need(actual in (None, False) and wanted in (None, False)
                     if key == "OomKillDisable" else actual == wanted,
                     "CANDIDATE_HOST_CONFIG")
            mounts = self.op.mount_identity(old)
            if role in ("backend", "agentic_governance_worker"):
                mounts += [("bind", src, dst, False) for src, dst in mtls]
            need(self.op.mount_identity(current) == sorted(mounts)
                 and set(current["NetworkSettings"]["Networks"]) == set(old["NetworkSettings"]["Networks"])
                 and self.op.NETWORK in current["NetworkSettings"]["Networks"],
                 "CANDIDATE_MOUNTS_NETWORK")
            old_aliases = old["NetworkSettings"]["Networks"][self.op.NETWORK].get("Aliases") or []
            aliases = current["NetworkSettings"]["Networks"][self.op.NETWORK].get("Aliases") or []
            need(set(old_aliases) <= set(aliases), "CANDIDATE_ALIASES")
        self.originals = originals
        return result, retained

    def metadata_and_source(self, *, final):
        self.check_code = "METADATA_79_SOURCE_269"
        metadata = self.op._stage_metadata_completed(NEW_IDS["backend"], self.manifest, self.stage_intent)
        need(metadata["protected_row_count"] == 79 and metadata["plan_sha256"] == METADATA_SHA
             and metadata["source_inventory_sha256"] == SOURCE_INVENTORY_SHA,
             "METADATA_PINNED_RESULT")
        # The same 269-file contract applies to all four actual filesystems.
        # Archive readback also works while frontend/scheduler are stopped and
        # never assumes either image contains Python or imports application code.
        inventories = {}
        for role in self.op.APP_ROLES:
            self.check_code = "SOURCE_ARCHIVE_" + role.upper()
            stream, path_stat = self.api.get_archive(NEW_IDS[role], PACKAGE_ROOT, chunk_size=65536)
            data = bytearray()
            deadline = time.monotonic() + 45
            try:
                need(type(path_stat) is dict and path_stat.get("name") == "abit_ai_assistant"
                     and path_stat.get("linkTarget", "") == "", "SOURCE_ARCHIVE_ROOT")
                for block in stream:
                    need(type(block) is bytes and time.monotonic() <= deadline
                         and len(data) + len(block) <= MAX_SOURCE_ARCHIVE,
                         "SOURCE_ARCHIVE_STREAM_LIMIT")
                    data.extend(block)
            finally:
                close = getattr(stream, "close", None)
                if close is not None:
                    close()
            observed = verify_source_archive(bytes(data), self.plan["metadata_preservation"]["source_inventory"])
            inventories[role] = self.op._stage_metadata_inventory(
                observed, self.plan["metadata_preservation"])
        return metadata, {"source_file_count": 269, "source_inventory_sha256": SOURCE_INVENTORY_SHA,
                          "cache_policy": "forbid", "role_readbacks": inventories}

    def identity_readback(self):
        self.check_code = "AUTHENTICATED_NATIVE_IDENTITY"
        deadline = time.monotonic() + 45
        argv = ["/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
                "/home/frappe/frappe-bench", NEW_IDS["backend"],
                "/home/frappe/frappe-bench/env/bin/python", "-B", "-c", IDENTITY_PROBE]
        while True:
            result = self.op._stage_run(argv, timeout=15)
            need(not result["stderr"], "NATIVE_IDENTITY_STDERR")
            value = decode_json(result["stdout"])
            if value == {"ready": False, "status_code": 503} and time.monotonic() < deadline:
                time.sleep(1)
                continue
            need(type(value) is dict and set(value) == {
                "ready", "status_code", "site", "service_user", "native_uid", "response_sha256"}
                and value["ready"] is True and type(value["status_code"]) is int
                and value["status_code"] == 200 and value["site"] == SITES[0]
                and value["service_user"] == "ai-developer@abitcons.com"
                and type(value["native_uid"]) is int and value["native_uid"] == 1000
                and type(value["response_sha256"]) is str
                and SHA_PATTERN.fullmatch(value["response_sha256"]) is not None,
                "NATIVE_IDENTITY_READBACK")
            return value

    def http_and_governance(self):
        identity = self.identity_readback()
        native = self.check("NATIVE_WORKER_HEARTBEAT", self.wait_native_worker)
        http = self.check("NATIVE_GOVERNANCE_HTTP", lambda: self.op._stage_http_queue_readback(
            NEW_IDS["backend"], native))
        governance = self.check("NATIVE_GOVERNANCE_RECEIPT", lambda: self.op._stage_governance_receipt(
            native, self.manifest, http))
        return identity, governance

    def proof(self, *, final):
        need(self.locked, "RECOVERY_LOCK_REQUIRED")
        self.original_bindings()
        self.no_original_process()
        roles, retained = self.containers(final=final)
        units = self.units(final=final)
        self.guard_and_files(corrected=final)
        configs = self.configs(final=final)
        native_runtime = self.guard_proof()
        metadata, source = self.metadata_and_source(final=final)
        if final:
            identity, governance = self.http_and_governance()
        else:
            native = self.check("NATIVE_WORKER_HEARTBEAT", self.wait_native_worker)
            queues = self.check("FENCED_QUEUE_READBACK", lambda: self.op._stage_queues(
                self.api, require_workers=False))
            need(queues.get("idle") is True, "FENCED_QUEUE_NOT_IDLE")
            identity, governance = None, None
        self.original_bindings()
        self.authorization_fresh()
        self.check_code = "VERIFIED_FINAL" if final else "VERIFIED_FENCED_PRECONDITIONS"
        return {"container_roles": roles, "image_roles": self.images,
                "metadata_preservation": metadata, "source_inventory": source,
                "native_runtime": native_runtime, "guard_backup": dict(GUARD_BACKUP), "unit_states": units,
                "site_config_sha256": configs, "retained_original_app_containers": retained,
                "authenticated_identity": identity, "native_governance": governance,
                "legacy_connection_verified": False,
                "original_process_absent": True, "global_lock_exclusive": True,
                "check_code": self.check_code}

    def target_write(self, path, raw, *, uid, gid, mode, expected_sha):
        """Original anchored CAS replacement, with the recovery lease at writes."""
        path = Path(path)
        allowed = (GUARD_PATH,) + tuple(
            self.op.STAGE_SITES / site / "site_config.json" for site in SITES)
        need(self.locked and path in allowed, "RECOVERY_TARGET_SCOPE")
        directory = self.op._stage_open_parent(path)
        temp = path.name + ".orch21-recovery-" + str(os.getpid())
        temp_created = False

        def read_current():
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(fd)
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                     and info.st_uid == uid and 0 < info.st_size <= 2 * 1024 * 1024,
                     "RECOVERY_TARGET_CUSTODY")
                value = b""
                while len(value) <= 2 * 1024 * 1024:
                    block = os.read(fd, 65536)
                    if not block:
                        break
                    value += block
                after = os.fstat(fd)
                need(len(value) == info.st_size
                     and all(getattr(info, key) == getattr(after, key)
                             for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
                     "RECOVERY_TARGET_CHANGED_DURING_READ")
                return sha(value), info
            finally:
                os.close(fd)

        try:
            current_sha, original = read_current()
            need(expected_sha is not None and current_sha == expected_sha,
                 "RECOVERY_TARGET_PREIMAGE")
            self.authorize_effect()
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            temp_created = True
            with os.fdopen(fd, "wb") as stream:
                self.authorize_effect()
                stream.write(raw)
                stream.flush()
                os.fchown(stream.fileno(), uid, gid)
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            current_sha, observed = read_current()
            need(current_sha == expected_sha
                 and (observed.st_dev, observed.st_ino) == (original.st_dev, original.st_ino),
                 "RECOVERY_TARGET_DRIFTED_BEFORE_RENAME")
            self.authorize_effect()
            os.replace(temp, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            temp_created = False
            os.fsync(directory)
        finally:
            if temp_created:
                os.unlink(temp, dir_fd=directory)
            os.close(directory)

    def replace_guard(self):
        need(self.locked, "RECOVERY_LOCK_REQUIRED")
        self.guard_and_files(corrected=False)
        self.target_write(GUARD_PATH, self.guard, uid=0, gid=0,
                                    mode=0o644, expected_sha=OLD_GUARD_SHA)
        raw, _ = regular(GUARD_PATH, modes=(0o644,))
        need(sha(raw) == NEW_GUARD_SHA, "GUARD_WRITE_READBACK")
        self.guard_sha = NEW_GUARD_SHA

    def start_unit(self, unit):
        need(self.locked and unit in UNITS, "UNIT_START_SCOPE")
        state = self.unit_state(unit)
        expected = "failed" if unit == V1 else "inactive"
        need(state["ActiveState"] == expected and state["MainPID"] == "0",
             "UNIT_START_PREIMAGE")
        self.authorize_effect()
        self.op._stage_run(["/usr/bin/systemctl", "start", unit], timeout=60)

    def start_container(self, role):
        need(self.locked and role in ("scheduler", "frontend"), "CONTAINER_START_SCOPE")
        current = self.api.inspect_container(NEW_IDS[role])
        need(current["Id"] == NEW_IDS[role]
             and current["Name"] == "/" + self.op.NAMES[role]
             and current["State"]["Running"] is False
             and current["Image"] == self.images[self.op.IMAGE_ROLE[role]]["guest_image_id"],
             "CONTAINER_START_PREIMAGE")
        self.authorize_effect()
        self.api.start(NEW_IDS[role])

    def restore_config(self, site):
        need(self.locked and site in SITES, "CONFIG_RESTORE_SCOPE")
        raw = self.final_configs[site]
        info = self.config_info[site]
        self.target_write(self.op.STAGE_SITES / site / "site_config.json", raw,
            uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode),
            expected_sha=sha(self.op._stage_fenced_config(raw)))

    def finish(self, detail):
        need(self.intent["effects"] == list(EFFECTS), "RECOVERY_EFFECTS_INCOMPLETE")
        self.intent["completion_sha256"] = digest(detail)
        self.intent["phase"] = "confirmed"
        self.write_intent()

    def completed(self):
        value = self.read_recovery()
        need(value is not None and value["phase"] == "confirmed"
             and value["effects"] == list(EFFECTS)
             and type(value["completion_sha256"]) is str
             and SHA_PATTERN.fullmatch(value["completion_sha256"]) is not None,
             "RECOVERY_NOT_CONFIRMED")


def make_receipt(request, mode, runtime, *, status, detail):
    receipt = {
        "schema": RECEIPT_SCHEMA, "mode": mode,
        "recovery_command_id": request["recovery_command_id"], "release_id": RELEASE,
        "original_command_id": ORIGINAL_COMMAND, "request_sha256": digest(request),
        "authorization_sha256": request["authorization_sha256"],
        "original_guest_manifest_sha256": MANIFEST_SHA,
        "original_stage_intent_sha256": STAGE_SHA,
        "original_install_intent_sha256": INSTALL_SHA,
        "status": status, "phase": runtime.phase if runtime else "unopened",
        "ready": status == "ready", "recovery_confirmed": status == "confirmed",
        "original_stage_confirmed": False,
        "guard_sha256": runtime.guard_sha if runtime else None,
        "recovery_intent_sha256": runtime.intent_sha if runtime else None,
        "detail": detail, "safety": dict(SAFETY)}
    need(len(canonical(receipt)) + 1 <= MAX_RECEIPT, "RECEIPT_LIMIT")
    return receipt


def recovery(request, mode="preflight"):
    guard = validate_request(request)
    need(type(mode) is str and mode in ("preflight", "recover", "verify"), "RECOVERY_MODE")
    runtime = None
    try:
        if mode != "verify":
            need(time.time() < request["authorization_expires_at_unix"],
                 "RECOVERY_AUTHORIZATION_EXPIRED")
        runtime = Runtime(request, guard)
        runtime.historical_verify = mode == "verify"
        runtime.authorization_fresh()
        with runtime.lock():
            runtime.original_bindings()
            intent = runtime.read_recovery()
            if mode == "verify":
                runtime.completed()
                detail = runtime.proof(final=True)
                return make_receipt(request, mode, runtime, status="confirmed", detail=detail)
            need(intent is None, "RECOVERY_ALREADY_OPENED")
            detail = runtime.proof(final=False)
            runtime.authorization_fresh()
            if mode == "preflight":
                return make_receipt(request, mode, runtime, status="ready", detail=detail)
            runtime.authorize_effect()
            runtime.open_intent()
            runtime.effect("replace-guard", runtime.replace_guard)
            runtime.guard_proof()
            for unit in UNITS:
                runtime.effect("start-unit:" + unit, lambda u=unit: runtime.start_unit(u))
            runtime.effect("start:scheduler", lambda: runtime.start_container("scheduler"))
            runtime.units(final=True)
            runtime.guard_and_files(corrected=True)
            runtime.guard_proof()
            # Prove the actual post-migration source/config preservation before
            # releasing either site's exact fence. Frontend remains stopped.
            runtime.metadata_and_source(final=False)
            for site in SITES:
                runtime.effect("maintenance-off:" + site, lambda s=site: runtime.restore_config(s))
            runtime.configs(final=True)
            runtime.http_and_governance()
            runtime.effect("start:frontend", lambda: runtime.start_container("frontend"))
            detail = runtime.proof(final=True)
            runtime.finish(detail)
            return make_receipt(request, mode, runtime, status="confirmed", detail=detail)
    except Exception as error:
        code = str(error) if isinstance(error, CheckFailure) else (
            runtime.check_code if runtime else "BOOTSTRAP")
        if not re.fullmatch(r"[A-Z0-9_]{1,120}", code):
            code = "RECOVERY_HELD"
        return make_receipt(request, mode, runtime, status="held", detail={"check_code": code})


def main():
    # The signed host bootstrap calls recovery directly. This finite stdin entry
    # exists for the same reviewed envelope, never a shell command or file path.
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        need(0 < len(raw) <= MAX_REQUEST, "REQUEST_LIMIT")
        envelope = decode_json(raw)
        need(type(envelope) is dict and set(envelope) == {"mode", "request"},
             "DELIVERY_ENVELOPE")
        value = recovery(envelope["request"], envelope["mode"])
    except Exception as error:
        code = str(error) if isinstance(error, CheckFailure) else "INVALID_DELIVERY"
        if not re.fullmatch(r"[A-Z0-9_]{1,120}", code):
            code = "INVALID_DELIVERY"
        value = {"schema": RECEIPT_SCHEMA, "status": "held",
                 "detail": {"check_code": code}}
    encoded = canonical(value)
    need(len(encoded) + 1 <= MAX_RECEIPT, "RECEIPT_LIMIT")
    sys.stdout.buffer.write(encoded + b"\n")


if __name__ == "__main__":
    main()
