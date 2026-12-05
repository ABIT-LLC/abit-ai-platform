#!/usr/bin/env python3
"""Prepare the nine signed ERP stage artifacts through the fixed guest SSH route.

This operation only installs private input artifacts. It does not restart a
service, replace a live configuration, migrate ERP, or activate the v2 route.
An original preparation intent is exclusive; subsequent calls only observe it.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "orch21_artifact_stage_controller", HERE / "erp_stage_controller.py")
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)
release = stage.release
transport = stage.transport
SCHEMA = "abit.orch21.erp-stage-artifact-preparation.v1"
ROLES = ("operator", "guest_manifest", "client", "launcher", "native_guard",
         "runtime_manifest", "host_guard", "site_config", "legacy_rollback")
MAX_FILE = 64 * 1024 * 1024
MAX_INPUT = 100 * 1024 * 1024

REMOTE_PROGRAM = r'''
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path("/root")
OWNER = 0
MAX_FILE = 64 * 1024 * 1024
MAX_INPUT = 100 * 1024 * 1024
ROLES = ("operator", "guest_manifest", "client", "launcher", "native_guard",
         "runtime_manifest", "host_guard", "site_config", "legacy_rollback")
SHA = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[A-Za-z0-9_.-]{8,80}\Z")
SCHEMA = "abit.orch21.erp-stage-artifact-preparation.v1"

def require(value, reason):
    if not value:
        raise ValueError(reason)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def decode_request(request):
    require(type(request) is dict and set(request) == {
        "schema", "release_id", "command_id", "manifest_sha256", "commit",
        "approval_sha256", "preparer_sha256", "artifacts"},
        "preparation request shape differs")
    require(request["schema"] == SCHEMA
            and type(request["release_id"]) is str and ID.fullmatch(request["release_id"])
            and type(request["command_id"]) is str and ID.fullmatch(request["command_id"])
            and type(request["commit"]) is str
            and re.fullmatch(r"[0-9a-f]{40}", request["commit"])
            and all(type(request[key]) is str and SHA.fullmatch(request[key])
                    for key in ("manifest_sha256", "approval_sha256", "preparer_sha256"))
            and type(request["artifacts"]) is dict
            and set(request["artifacts"]) == set(ROLES),
            "preparation identity differs")
    release_id = request["release_id"]
    prefix = "/root/orch21-erp-stage-" + release_id + "-"
    paths = {"operator": "/root/erp_eight_service_operator.py",
             "guest_manifest": "/root/orch21-erp-" + release_id + ".json",
             "legacy_rollback": prefix + "legacy-rollback.tar"}
    paths.update({role: prefix + role + ".candidate" for role in ROLES[2:-1]})
    blobs, inventory = {}, {}
    for role in ROLES:
        item = request["artifacts"][role]
        require(type(item) is dict and set(item) == {
            "path", "sha256", "preimage_sha256", "content_base64"}
            and item["path"] == paths[role]
            and type(item["sha256"]) is str and SHA.fullmatch(item["sha256"])
            and (item["preimage_sha256"] is None
                 or type(item["preimage_sha256"]) is str
                 and SHA.fullmatch(item["preimage_sha256"]))
            and type(item["content_base64"]) is str,
            "preparation target differs")
        require(role != "operator" or item["preimage_sha256"] is not None,
                "installed operator preimage is required")
        raw = base64.b64decode(item["content_base64"], validate=True)
        limit = MAX_FILE if role == "legacy_rollback" else 4 * 1024 * 1024
        require(0 < len(raw) <= limit and sha(raw) == item["sha256"],
                "preparation artifact bytes differ")
        blobs[role] = raw
        inventory[role] = {key: item[key] for key in ("path", "sha256", "preimage_sha256")}
    guest = json.loads(blobs["guest_manifest"], object_pairs_hook=unique)
    require(type(guest) is dict and guest.get("release_id") == release_id
            and guest.get("command_sha256") == inventory["operator"]["sha256"]
            and type(guest.get("erp_stage")) is dict
            and guest["erp_stage"].get("command_id") == request["command_id"]
            and guest["erp_stage"].get("site_id") == "erp.abit.ai"
            and guest["erp_stage"].get("shared_sites") == ["erp.abit.ai", "megabuild.abit.ai"],
            "private guest manifest scope differs")
    channel = guest["erp_stage"].get("legacy_channel")
    require(type(channel) is dict and type(channel.get("files")) is dict
            and set(channel["files"]) == set(ROLES[2:-1])
            and channel.get("rollback_archive_path") == paths["legacy_rollback"]
            and channel.get("rollback_archive_sha256") ==
                inventory["legacy_rollback"]["sha256"], "rollback archive binding differs")
    for role in ROLES[2:-1]:
        require(channel["files"][role].get("source_path") == paths[role]
                and channel["files"][role].get("candidate_sha256") ==
                    inventory[role]["sha256"], "private candidate binding differs")
    identity = {key: request[key] for key in request if key != "artifacts"}
    identity["artifacts"] = inventory
    return identity, blobs

def root_fd():
    require(os.geteuid() == OWNER and ROOT.resolve(strict=True) == ROOT,
            "preparation requires root custody")
    info = ROOT.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER
            and stat.S_IMODE(info.st_mode) in {0o000, 0o700}, "guest root custody differs")
    return os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

def read_file(directory, name, *, public=False, limit=MAX_FILE):
    require(Path(name).name == name and name not in {".", ".."},
            "preparation file is outside root")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(fd)
        allowed = {0o600, 0o644, 0o700, 0o755} if public else {0o600}
        require(stat.S_ISREG(before.st_mode) and before.st_uid == OWNER
                and stat.S_IMODE(before.st_mode) in allowed and before.st_nlink == 1
                and 0 < before.st_size <= limit, "preparation file custody differs")
        raw = b""
        while len(raw) <= limit:
            block = os.read(fd, min(1024 * 1024, limit + 1 - len(raw)))
            if not block:
                break
            raw += block
        after = os.fstat(fd)
        require(len(raw) == before.st_size and all(
            getattr(before, key) == getattr(after, key)
            for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
            "preparation file changed during read")
        return raw, before
    finally:
        os.close(fd)

def check_preimages(directory, identity):
    result = {}
    for role, item in identity["artifacts"].items():
        found = read_file(directory, Path(item["path"]).name, public=role == "operator")
        observed = sha(found[0]) if found else None
        require(observed == item["preimage_sha256"], "guest artifact preimage changed")
        result[role] = found
    return result

def replace_file(directory, name, raw, *, previous):
    temp = name + ".prepare-" + str(os.getpid())
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    created = True
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
        current = read_file(directory, name, public=name == "erp_eight_service_operator.py")
        require((sha(current[0]) if current else None) == previous,
                "artifact changed before atomic replacement")
        if previous is None:
            os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
            os.unlink(temp, dir_fd=directory)
        else:
            os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
        created = False
        os.fsync(directory)
    finally:
        if created:
            os.unlink(temp, dir_fd=directory)

def intent_name(identity):
    return "orch21-erp-" + identity["release_id"] + "-prepare.intent.json"

def read_intent(directory, identity):
    found = read_file(directory, intent_name(identity), limit=262144)
    if found is None:
        return None
    value = json.loads(found[0], object_pairs_hook=unique)
    require(type(value) is dict and set(value) == {
        "schema", "identity", "request_sha256", "phase", "prepared_artifacts",
        "operator_backup_sha256"}
        and value["schema"] == SCHEMA
        and value["identity"] == identity
        and value["request_sha256"] == sha(canonical(identity))
        and type(value["prepared_artifacts"]) is dict
        and set(value["prepared_artifacts"]) <= set(ROLES),
        "preparation original intent differs")
    return value, sha(found[0])

def observe(directory, identity):
    found = read_intent(directory, identity)
    observed = {}
    for role, item in identity["artifacts"].items():
        current = read_file(directory, Path(item["path"]).name, public=role == "operator")
        observed[role] = sha(current[0]) if current else None
    prepared = found is not None and found[0]["phase"] == "prepared"
    expected = {role: item["sha256"] for role, item in identity["artifacts"].items()}
    backup_name = "orch21-erp-stage-" + identity["release_id"] + "-operator.preimage"
    backup = read_file(directory, backup_name)
    if prepared:
        require(observed == expected
                and found[0]["prepared_artifacts"] == expected
                and found[0]["operator_backup_sha256"] ==
                    identity["artifacts"]["operator"]["preimage_sha256"]
                and backup is not None
                and sha(backup[0]) == found[0]["operator_backup_sha256"],
                "prepared artifacts or operator backup drifted")
        require(read_intent(directory, identity)[1] == found[1],
                "preparation intent changed during readback")
    return {"schema": SCHEMA, "release_id": identity["release_id"],
            "command_id": identity["command_id"], "manifest_sha256": identity["manifest_sha256"],
            "commit": identity["commit"], "request_sha256": sha(canonical(identity)),
            "status": "prepared" if prepared else "held" if found else "absent",
            "artifacts_prepared": prepared, "mutation_performed": False,
            "artifact_sha256": observed, "intent_sha256": found[1] if found else None,
            "v2_activation_performed": False, "production_acceptance_proven": False,
            "automatic_retry_permitted": False}

def handle(envelope):
    require(type(envelope) is dict and set(envelope) == {"mode", "request"}
            and envelope["mode"] in {"prepare", "verify"}, "preparation mode differs")
    identity, blobs = decode_request(envelope["request"])
    directory = root_fd()
    lock_fd = None
    try:
        existing = read_intent(directory, identity)
        if envelope["mode"] == "verify" or existing is not None:
            return observe(directory, identity)
        before = check_preimages(directory, identity)
        prefix = "orch21-erp-" + identity["release_id"]
        for suffix in ("-stage.intent.json", "-install.intent.json", "-stage-rollback.intent.json"):
            require(read_file(directory, prefix + suffix, limit=262144) is None,
                    "an ERP stage already owns this release")
        backup_name = "orch21-erp-stage-" + identity["release_id"] + "-operator.preimage"
        require(read_file(directory, backup_name) is None, "operator backup already exists")
        lock_fd = os.open("orch21-erp-stage.operation.lock",
                          os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        info = os.fstat(lock_fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == OWNER
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                "ERP operation lock custody differs")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Check again under the same lock used by stage and compensation.
        require(read_intent(directory, identity) is None,
                "original preparation intent already exists")
        before = check_preimages(directory, identity)
        for suffix in ("-stage.intent.json", "-install.intent.json", "-stage-rollback.intent.json"):
            require(read_file(directory, prefix + suffix, limit=262144) is None,
                    "an ERP stage already owns this release")
        state = {"schema": SCHEMA, "identity": identity,
                 "request_sha256": sha(canonical(identity)), "phase": "authorized",
                 "prepared_artifacts": {}, "operator_backup_sha256": None}
        raw_intent = canonical(state) + b"\n"
        replace_file(directory, intent_name(identity), raw_intent, previous=None)
        def record(phase):
            nonlocal raw_intent
            state["phase"] = phase
            new = canonical(state) + b"\n"
            replace_file(directory, intent_name(identity), new, previous=sha(raw_intent))
            raw_intent = new
        record("before:operator-backup")
        old_operator = before["operator"][0]
        replace_file(directory, backup_name, old_operator, previous=None)
        state["operator_backup_sha256"] = sha(old_operator)
        record("after:operator-backup")
        for role in ROLES:
            item = identity["artifacts"][role]
            record("before:" + role)
            replace_file(directory, Path(item["path"]).name, blobs[role],
                         previous=item["preimage_sha256"])
            state["prepared_artifacts"][role] = item["sha256"]
            record("after:" + role)
        record("prepared")
        result = observe(directory, identity)
        result["mutation_performed"] = True
        return result
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(directory)

if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        require(0 < len(raw) <= MAX_INPUT, "preparation input is unbounded")
        print(json.dumps(handle(json.loads(raw, object_pairs_hook=unique)), sort_keys=True))
    except Exception as error:
        print(json.dumps({"status": "held", "error_type": type(error).__name__,
                          "mutation_performed": None,
                          "automatic_retry_permitted": False}, sort_keys=True))
        sys.exit(78)
'''


def _identity(request):
    value = {key: request[key] for key in request if key != "artifacts"}
    value["artifacts"] = {
        role: {key: item[key] for key in ("path", "sha256", "preimage_sha256")}
        for role, item in request["artifacts"].items()}
    return value


def _private_bytes(path: Path, expected_sha: str, maximum: int) -> bytes:
    before = transport._private_artifact_sha256(path, maximum=maximum)
    raw = release._read_regular(path, maximum)
    stage.require(before == expected_sha == release.sha256_bytes(raw)
                  == transport._private_artifact_sha256(path, maximum=maximum),
                  "preparation private source changed during read")
    return raw


def load_preparation_request(manifest, manifest_sha, commit, guest, authorization,
                             source_root, guest_manifest_copy, receipts_dir):
    """Bind every copied byte to both source review and the six signed grants."""
    section = manifest.get("erp_stage_artifact_preparation")
    stage.require(type(section) is dict and set(section) ==
                  {"schema", "guest_preimages", "host_sources"}
                  and section["schema"] == SCHEMA
                  and type(section["host_sources"]) is dict
                  and set(section["host_sources"]) == set(ROLES),
                  "ERP artifact preparation contract is incomplete")
    stage.require(release._v2_regular_sha256(Path(__file__).resolve()) ==
                  manifest["source_sha256"].get("stage_artifact_preparer"),
                  "executing artifact preparer differs from approved source")
    stage._private_directory(receipts_dir)
    release_id = manifest["release_id"]
    prefix = "/root/orch21-erp-stage-" + release_id + "-"
    destinations = {"operator": transport.GUEST_OPERATOR_PATH,
                    "guest_manifest": "/root/orch21-erp-" + release_id + ".json",
                    "legacy_rollback": prefix + "legacy-rollback.tar"}
    destinations.update({role: prefix + role + ".candidate" for role in ROLES[2:-1]})
    preimages = section["guest_preimages"]
    stage.require(type(preimages) is dict and set(preimages) == set(destinations.values())
                  and all(value is None or type(value) is str
                          and stage.HASH.fullmatch(value) for value in preimages.values())
                  and preimages[destinations["operator"]] is not None,
                  "ERP artifact preparation guest preimage inventory differs")
    source_path = (source_root.parents[1] /
                   stage.SOURCE_PATHS["erp_eight_operator"]).resolve(strict=True)
    plan = guest["erp_stage"]
    expected = {
        "operator": manifest["source_sha256"]["erp_eight_operator"],
        "guest_manifest": manifest["guest_manifest_sha256"],
        "legacy_rollback": plan["legacy_channel"]["rollback_archive_sha256"],
        **{role: plan["legacy_channel"]["files"][role]["candidate_sha256"]
           for role in ROLES[2:-1]},
    }
    stage.require(plan["legacy_channel"]["rollback_archive_path"] ==
                  destinations["legacy_rollback"]
                  and all(plan["legacy_channel"]["files"][role]["source_path"] ==
                          destinations[role] for role in ROLES[2:-1]),
                  "ERP candidate destinations differ from the fixed guest plan")
    artifacts = {}
    for role in ROLES:
        item = section["host_sources"][role]
        stage.require(type(item) is dict and set(item) == {"path", "sha256"}
                      and type(item["path"]) is str and Path(item["path"]).is_absolute()
                      and item["sha256"] == expected[role],
                      "ERP preparation source identity differs")
        path = Path(item["path"])
        stage.require(path.resolve(strict=True) == path,
                      "ERP preparation source path is not canonical")
        if role == "operator":
            stage.require(path == source_path,
                          "ERP helper must come from the exact reviewed source")
            raw = release._read_regular(path, 4 * 1024 * 1024)
            stage.require(release.sha256_bytes(raw) == expected[role]
                          == release._v2_regular_sha256(path),
                          "ERP helper source bytes changed")
        elif role == "guest_manifest":
            stage.require(path == guest_manifest_copy,
                          "ERP private guest manifest copy differs")
            raw = _private_bytes(path, expected[role], 4 * 1024 * 1024)
        else:
            stage.require(path.parent == receipts_dir,
                          "ERP preparation input must remain in private evidence custody")
            raw = _private_bytes(path, expected[role],
                                 MAX_FILE if role == "legacy_rollback" else 2 * 1024 * 1024)
        artifacts[role] = {"path": destinations[role], "sha256": expected[role],
                           "preimage_sha256": preimages[destinations[role]],
                           "content_base64": base64.b64encode(raw).decode("ascii")}
    request = {"schema": SCHEMA, "release_id": release_id,
               "command_id": manifest["command_id"], "manifest_sha256": manifest_sha,
               "commit": commit,
               "approval_sha256": authorization["envelope_sha256"]["release_approval"],
               "preparer_sha256": manifest["source_sha256"]["stage_artifact_preparer"],
               "artifacts": artifacts}
    stage.require(len(release.canonical_json({"mode": "prepare", "request": request}))
                  <= MAX_INPUT, "ERP preparation input is unbounded")
    return request


def _fixed_call(manifest, mode, request):
    """The remote program and SSH destination are source-pinned, never caller selected."""
    stage.require(os.geteuid() == 0 and mode in {"prepare", "verify"},
                  "ERP artifact preparation requires root operator custody")
    route = transport.FixedV2OperatorCommandRoute(
        core_helper_sha256=manifest["source_sha256"]["core_operator"],
        ssh_config_sha256=manifest["ssh_config_sha256"])
    argv = route._ssh_argv("sudo -n python3 -B -c " + shlex.quote(REMOTE_PROGRAM))
    payload = release.canonical_json({"mode": mode, "request": request})
    stage.require(len(payload) <= MAX_INPUT, "ERP preparation input is unbounded")
    result = subprocess.run(argv, input=payload, capture_output=True,
                            timeout=300, check=False)
    stage.require(result.returncode == 0 and not result.stderr
                  and len(result.stdout) <= 262144,
                  "ERP preparation outcome is unknown; no original command is retried")
    return json.loads(result.stdout, object_pairs_hook=release._unique_object)


def _journal_path(receipts_dir, manifest):
    return receipts_dir / (manifest["release_id"] + ".erp-stage-prepare.journal.jsonl")


def _historical_inputs(manifest_path, expected_sha256, source_root,
                       guest_manifest_copy, receipts_dir, trust_dir):
    manifest, digest, commit = stage.load_stage_manifest(
        manifest_path, expected_sha256, source_root)
    guest = stage._guest_manifest(manifest, source_root, guest_manifest_copy)
    raw = release._read_release_journal(_journal_path(receipts_dir, manifest))
    rows = [json.loads(line, object_pairs_hook=release._unique_object)
            for line in raw.splitlines()]
    stage.require(rows and all(type(row) is dict for row in rows)
                  and rows[0].get("phase") == "opened"
                  and rows[0].get("manifest_sha256") == digest
                  and rows[0].get("commit") == commit
                  and rows[0].get("release_id") == manifest["release_id"]
                  and type(rows[0].get("at_ns")) is int and rows[0]["at_ns"] > 0,
                  "ERP preparation journal has different original bindings")
    grants = [row for row in rows if row.get("phase") == "erp_prepare_authorized"]
    dispatch = [row for row in rows if row.get("phase") == "erp_prepare_intent"]
    stage.require(len(grants) == 1 and len(dispatch) == 1
                  and grants[0].get("command_id") == manifest["command_id"]
                  and dispatch[0].get("command_id") == manifest["command_id"],
                  "ERP preparation journal lacks one exact original dispatch")
    authorization = stage.verify_erp_stage_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, guest,
        now=rows[0]["at_ns"] // 1_000_000_000)
    stage.require(grants[0].get("approval_sha256") ==
                  authorization["envelope_sha256"]["release_approval"],
                  "ERP preparation original signed approval changed")
    return manifest, digest, commit, guest, authorization, grants[0]


def _validate_observation(value, request, *, read_only):
    identity = _identity(request)
    expected = {role: item["sha256"] for role, item in identity["artifacts"].items()}
    stage.require(type(value) is dict and set(value) == {
        "schema", "release_id", "command_id", "manifest_sha256", "commit",
        "request_sha256", "status", "artifacts_prepared", "mutation_performed",
        "artifact_sha256", "intent_sha256", "v2_activation_performed",
        "production_acceptance_proven", "automatic_retry_permitted"}
        and value["schema"] == SCHEMA
        and all(value[key] == request[key] for key in
                ("release_id", "command_id", "manifest_sha256", "commit"))
        and value["request_sha256"] == stage.hashed(identity)
        and value["status"] in {"prepared", "held", "absent"}
        and type(value["artifacts_prepared"]) is bool
        and type(value["mutation_performed"]) is bool
        and (not read_only or value["mutation_performed"] is False)
        and value["v2_activation_performed"] is False
        and value["production_acceptance_proven"] is False
        and value["automatic_retry_permitted"] is False
        and type(value["artifact_sha256"]) is dict
        and set(value["artifact_sha256"]) == set(ROLES)
        and all(item is None or type(item) is str and stage.HASH.fullmatch(item)
                for item in value["artifact_sha256"].values())
        and (value["intent_sha256"] is None or type(value["intent_sha256"]) is str
             and stage.HASH.fullmatch(value["intent_sha256"])),
        "ERP preparation observation is not the exact original request")
    stage.require(value["artifacts_prepared"] is (value["status"] == "prepared"),
                  "ERP preparation readiness contradicts its intent")
    if value["artifacts_prepared"]:
        stage.require(value["artifact_sha256"] == expected
                      and value["intent_sha256"] is not None,
                      "ERP prepared artifact inventory differs")
    return value


def prepare_artifacts(manifest_path: Path, expected_sha256: str, receipts_dir: Path,
                      trust_dir: Path, source_root: Path, *,
                      guest_manifest_copy: Path, verify_only: bool = False):
    """First preparation dispatches once; every later invocation is read-only."""
    # Load identity to select only a private release-scoped journal.
    manifest, digest, commit = stage.load_stage_manifest(
        manifest_path, expected_sha256, source_root)
    journal_path = _journal_path(receipts_dir, manifest)
    existing = journal_path.exists() or journal_path.is_symlink()
    if verify_only or existing:
        manifest, digest, commit, guest, authorization, original = _historical_inputs(
            manifest_path, expected_sha256, source_root, guest_manifest_copy,
            receipts_dir, trust_dir)
        request = load_preparation_request(
            manifest, digest, commit, guest, authorization, source_root,
            guest_manifest_copy, receipts_dir)
        stage.require(original.get("request_sha256") == stage.hashed(_identity(request)),
                      "ERP preparation original artifact request changed")
        result = _validate_observation(
            _fixed_call(manifest, "verify", request), request, read_only=True)
        return {**result, "journal": str(journal_path)}
    manifest, digest, commit, guest, authorization = stage._stage_inputs(
        manifest_path, expected_sha256, source_root, guest_manifest_copy,
        receipts_dir, trust_dir)
    request = load_preparation_request(
        manifest, digest, commit, guest, authorization, source_root,
        guest_manifest_copy, receipts_dir)
    journal = release.ReleaseJournal(journal_path, digest, commit, manifest["release_id"])
    try:
        # Recheck freshness and exact executable source immediately before dispatch.
        fresh = stage._stage_inputs(
            manifest_path, expected_sha256, source_root, guest_manifest_copy,
            receipts_dir, trust_dir)
        stage.require(fresh[:4] == (manifest, digest, commit, guest)
                      and fresh[4]["envelope_sha256"] == authorization["envelope_sha256"],
                      "ERP preparation authority changed before dispatch")
        journal.record("erp_prepare_authorized", command_id=manifest["command_id"],
                       approval_sha256=authorization["envelope_sha256"]["release_approval"],
                       request_sha256=stage.hashed(_identity(request)))
        journal.record("erp_prepare_intent", command_id=manifest["command_id"])
        result = _validate_observation(
            _fixed_call(manifest, "prepare", request), request, read_only=False)
        stage.require(result["artifacts_prepared"],
                      "ERP preparation remains held; no original write may be repeated")
        journal.record("erp_prepare_verified", guest_receipt_sha256=stage.hashed(result),
                       guest_intent_sha256=result["intent_sha256"])
        return {**result, "journal": str(journal_path)}
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise stage.StageBlocked(
            "ERP artifact preparation outcome held for read-only reconciliation; "
            "no original write is retried; journal=" + str(journal_path)) from error
    finally:
        journal.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--receipts-dir", type=Path, required=True)
    parser.add_argument("--trust-dir", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--guest-operator-manifest-copy", type=Path, required=True)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--prepare-artifacts", action="store_true")
    operation.add_argument("--verify-artifacts", action="store_true")
    args = parser.parse_args()
    stage.require(os.geteuid() == 0, "ERP artifact preparation requires root custody")
    result = prepare_artifacts(
        args.manifest, args.manifest_sha256, args.receipts_dir, args.trust_dir,
        args.source_root, guest_manifest_copy=args.guest_operator_manifest_copy,
        verify_only=args.verify_artifacts)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
