#!/usr/bin/env python3
"""Held ORCH-21 guest ERP image switch; run only from signed release controller.

The eight-container preimage and three candidate image contents are CAS-pinned by
the manifest. No install or rollback command is retried after an intent exists.
Original containers and all volumes remain available for explicit rollback.
"""
from __future__ import annotations

import argparse
import copy
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile

NAMES = {
    "agentic_governance_worker": "erpnext-abit-agentic-governance-worker-1",
    "backend": "erpnext-abit-backend-1",
    "db": "erpnext-abit-db-1",
    "frontend": "erpnext-abit-frontend-1",
    "redis_cache": "erpnext-abit-redis-cache-1",
    "redis_queue": "erpnext-abit-redis-queue-1",
    "scheduler": "erpnext-abit-scheduler-1",
    "websocket": "erpnext-abit-websocket-1",
}
APP_ROLES = ("agentic_governance_worker", "scheduler", "frontend", "backend")
START_ROLES = ("backend", "frontend", "scheduler", "agentic_governance_worker")
IMAGE_ROLE = {
    "agentic_governance_worker": "backend_worker",
    "backend": "backend_worker",
    "scheduler": "scheduler",
    "frontend": "frontend",
}
NETWORK = "erpnext-abit_default"
JOURNAL = Path("/var/lib/abit-erp-agentic-channel-v2/post.sqlite")
EXPECTED_JOURNAL_SCHEMA_SHA256 = "4aa320ef038837fe8c60fe1172d6a6a3fef845f9cbcf5209b0781cde4e569411"
MTLS_FILES = {
    "cert": ("/root/orch21-erp-v2-client-cert.pem", "/run/secrets/orch21-erp-v2-client-cert.pem"),
    "key": ("/root/orch21-erp-v2-client-key.pem", "/run/secrets/orch21-erp-v2-client-key.pem"),
    "server_ca": ("/root/orch21-erp-v2-server-ca.pem", "/run/secrets/orch21-erp-v2-server-ca.pem"),
}
RUNTIME_FILES = {
    "module": "/srv/erp/channel-v2-separate/erp_channel_client_v2.py",
    "launcher": "/srv/erp/channel-v2-separate/run_client_v2.py",
    "stop": "/srv/erp/channel-v2-separate/stop_client_v2.py",
    "unit": "/etc/systemd/system/abit-erp-agentic-channel-v2.service",
    "bridge": "/opt/abit-erp-agentic-channel-v2/guest_bridge_forwarder_v2.py",
    "bridge_unit": "/etc/systemd/system/abit-erp-owner-route-v2-forwarder.service",
}
RUNTIME_OWNER_UID = 0
SCHEMA = "abit.orch21.erp-eight-service-operator.v1"
ID = re.compile(r"[A-Za-z0-9_.-]{8,80}\Z")


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(part)
    return h.hexdigest()


def atomic_intent(path, data, *, first=False):
    require(path.parent == Path("/root"), "Intent must use pre-existing private /root")
    require(os.geteuid() == 0, "Operator requires root for private intent and journal readback")
    require(stat.S_IMODE(path.parent.stat().st_mode) == 0o700, "Private intent parent mode changed")
    encoded = canonical(data) + b"\n"
    if first:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    else:
        require(path.is_file() and not path.is_symlink(), "Original intent unavailable")
        require(path.stat().st_uid == 0 and stat.S_IMODE(path.stat().st_mode) == 0o600,
                "Intent custody changed")
        tmp = path.with_name(path.name + ".next." + str(os.getpid()))
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                tmp.unlink()
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def require_runtime_pins(manifest):
    pins = manifest.get("runtime_files")
    require(type(pins) is dict and set(pins) == set(RUNTIME_FILES)
            and all(type(value) is str
                    and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in pins.values()),
            "Guest runtime source inventory incomplete")
    return pins


def load_manifest(args):
    path = Path(args.manifest)
    require(path.is_absolute() and path.parent == Path("/root"), "Manifest path must be private /root")
    require(not path.is_symlink() and path.is_file(), "Manifest unavailable")
    require(path.stat().st_uid == 0 and stat.S_IMODE(path.stat().st_mode) == 0o600, "Manifest custody changed")
    sha = file_sha(path)
    require(sha == args.manifest_sha256, "Manifest SHA changed")
    manifest = json.loads(path.read_text())
    require(manifest.get("schema") == SCHEMA, "Manifest schema changed")
    require(isinstance(manifest.get("release_id"), str) and ID.fullmatch(manifest["release_id"]), "Release ID invalid")
    require(manifest.get("source_commit") and manifest.get("source_tree"), "Source pin missing")
    require(set(manifest.get("containers", {})) == set(NAMES), "Eight-container preimage incomplete")
    require(set(manifest.get("images", {})) == {"backend_worker", "scheduler", "frontend"}, "Three image pins incomplete")
    require(manifest.get("journal_path") == str(JOURNAL), "Guest journal path pin changed")
    require(set(manifest.get("mtls", {})) == set(MTLS_FILES), "mTLS file pins incomplete")
    require_runtime_pins(manifest)
    command_sha = file_sha(Path(__file__))
    require(command_sha == manifest.get("command_sha256"), "Operator source SHA changed")
    return manifest, sha, command_sha


def api_client():
    import docker
    api = docker.from_env().api
    require(api.version().get("ApiVersion") == "1.52", "Guest Docker Engine API changed")
    return api


def container_identity(item):
    return {
        "id": item["Id"],
        "image": item["Image"],
        "running": item["State"]["Running"] is True,
        "config_sha256": digest(item["Config"]),
        "host_sha256": digest(item["HostConfig"]),
        "mounts": sorted(
            [m["Type"], m.get("Name") or m.get("Source"), m["Destination"], m["RW"]]
            for m in item["Mounts"]
        ),
        "network": NETWORK if NETWORK in item["NetworkSettings"]["Networks"] else None,
    }


def inventory(api):
    return {role: container_identity(api.inspect_container(name))
            for role, name in NAMES.items()}


def mount_identity(item):
    return sorted((m["Type"], m.get("Name") or m.get("Source"),
                   m["Destination"], m["RW"]) for m in item["Mounts"])


def validate_original_mount_sources(item):
    """Every live volume must have an exact reusable HostConfig source."""
    configured = []
    for mount in item["HostConfig"].get("Mounts") or []:
        require(mount.get("Type") in {"volume", "bind"}
                and isinstance(mount.get("Source"), str)
                and isinstance(mount.get("Target"), str),
                "Original Docker HostConfig mount cannot be reconstructed")
        configured.append((mount["Type"], mount["Source"], mount["Target"],
                           not mount.get("ReadOnly", False)))
    for bind in item["HostConfig"].get("Binds") or []:
        parts = bind.split(":")
        require(len(parts) == 3 and parts[2] in {"rw", "ro"},
                "Original Docker bind option cannot be reconstructed")
        source, target, mode = parts
        configured.append(("bind" if source.startswith("/") else "volume",
                           source, target, mode == "rw"))
    require(sorted(configured) == mount_identity(item),
            "Original live mounts differ from reusable HostConfig sources")
    require(set(item["Config"].get("Volumes") or {}) <=
            {mount[2] for mount in configured},
            "Image-declared volume lacks explicit original source")



def _stage_expected_config(original, stage_plan=None):
    """The signed metadata phase permits one explicit Env change; all else is exact."""
    result = copy.deepcopy(original)
    if stage_plan is None:
        return result
    settings = stage_plan["metadata_preservation"]["bytecode_environment"]
    require(settings == {"PYTHONDONTWRITEBYTECODE": "1"}, "ERP stage bytecode policy differs")
    source = original.get("Env")
    require(source is None or type(source) is list, "ERP stage original environment differs")
    updated, seen, found = [], set(), False
    for entry in source or []:
        require(type(entry) is str and "=" in entry and "\x00" not in entry,
                "ERP stage original environment contains an invalid entry")
        key = entry.split("=", 1)[0]
        require(bool(key) and key not in seen, "ERP stage original environment has duplicate keys")
        seen.add(key)
        if key == "PYTHONDONTWRITEBYTECODE":
            updated.append("PYTHONDONTWRITEBYTECODE=1")
            found = True
        else:
            updated.append(entry)
    if not found:
        updated.append("PYTHONDONTWRITEBYTECODE=1")
    result["Env"] = updated
    return result

def verify_staged_mounts(role, old, staged, mtls, image_id, release_id, stage_plan=None):
    """Check exact old volume names before starting any replacement process."""
    require(staged["State"]["Running"] is False and staged["Image"] == image_id,
            "Staged replacement identity changed: " + role)
    require(staged["Config"].get("Labels", {}).get("org.abit.orch21.erp.release_id") == release_id,
            "Staged replacement release custody changed: " + role)
    if stage_plan is not None:
        require(staged["Config"].get("Env") == _stage_expected_config(old["Config"], stage_plan)["Env"],
                "ERP staged bytecode environment differs")
    expected = mount_identity(old)
    if role in ("backend", "agentic_governance_worker"):
        expected += [("bind", source, target, False) for source, target in mtls]
        expected_binds = [source + ":" + target + ":ro" for source, target in mtls]
    else:
        expected_binds = old["HostConfig"].get("Binds")
    require(mount_identity(staged) == sorted(expected),
            "Staged replacement volume name or mTLS bind changed: " + role)
    require(staged["HostConfig"].get("Mounts") == old["HostConfig"].get("Mounts")
            and staged["HostConfig"].get("Binds") == expected_binds
            and staged["Config"].get("Volumes") == old["Config"].get("Volumes"),
            "Staged replacement volume config changed: " + role)


def check_preimage(manifest, actual):
    expected = manifest["containers"]
    for role in NAMES:
        for field in ("id", "image", "running", "config_sha256", "host_sha256", "mounts", "network"):
            require(actual[role][field] == expected[role][field], "Eight-container preimage changed: " + role + ":" + field)
        require(actual[role]["running"], "Preimage container is not running: " + role)
    require(canonical(expected) == canonical(actual),
            "Eight-container preimage shape changed")
    return digest(actual)


def check_images(api, manifest):
    result = {}
    for role, pin in manifest["images"].items():
        image = api.inspect_image(pin["tag"])
        require(digest(image["Config"]) == pin["config_sha256"], "Candidate Config changed: " + role)
        require(digest(image["RootFS"]) == pin["rootfs_sha256"], "Candidate layers changed: " + role)
        labels = image["Config"].get("Labels") or {}
        require(labels.get("org.abit.orch21.erp.source_commit") == manifest["source_commit"], "Candidate source commit changed")
        require(labels.get("org.abit.orch21.erp.source_tree") == manifest["source_tree"], "Candidate source tree changed")
        require(labels.get("org.abit.orch21.erp.role") == pin["label_role"], "Candidate role changed")
        if "erp_stage" in manifest:
            source = validate_erp_stage_plan(manifest)["metadata_preservation"]["source_inventory"]
            require(labels.get("org.abit.orch21.erp.source_package_tree") == source["package_tree"],
                    "ERP stage candidate source package tree changed")
        result[role] = {
            "tag": pin["tag"], "guest_image_id": image["Id"],
            "config_sha256": pin["config_sha256"], "rootfs_sha256": pin["rootfs_sha256"],
        }
    return result


def receipt(mode, manifest, manifest_sha, command_sha, preimage_sha, result, images, *, journal=None):
    return {
        "schema": SCHEMA,
        "mode": mode,
        "release_id": manifest["release_id"],
        "manifest_sha256": manifest_sha,
        "command_sha256": command_sha,
        "preimage_sha256": preimage_sha,
        "result_sha256": digest(result),
        "original_request_replayed": False,
        "image_roles": images,
        "container_roles": result,
        "journal": journal or {},
    }


def action(api, intent_path, intent, name, call):
    intent["phase"] = "before:" + name
    atomic_intent(intent_path, intent)
    result = call()
    intent["phase"] = "after:" + name
    atomic_intent(intent_path, intent)
    return result


def check_mtls_files(manifest):
    require(stat.S_IMODE(Path("/root").stat().st_mode) == 0o700, "Guest /root mode changed")
    result = []
    for role, (source, target) in MTLS_FILES.items():
        pin = manifest["mtls"][role]
        require(pin.get("source") == source and pin.get("target") == target,
                "Guest mTLS path changed: " + role)
        path = Path(source)
        require(path.is_file() and not path.is_symlink(), "Guest mTLS file missing: " + role)
        info = path.stat()
        require(info.st_uid == 1000 and info.st_gid == 1000
                and stat.S_IMODE(info.st_mode) == 0o600, "Guest mTLS ownership changed: " + role)
        require(file_sha(path) == pin.get("sha256"), "Guest mTLS digest changed: " + role)
        result.append((source, target))
    return result


def replacement_payload(old, image_id, image_labels, role, mtls, release_id, stage_plan=None):
    config = _stage_expected_config(old["Config"], stage_plan)
    config["Image"] = image_id
    old_labels = config.get("Labels") or {}
    labels = {k: v for k, v in old_labels.items() if not k.startswith("org.abit.orch21.erp.")}
    labels.update({k: v for k, v in (image_labels or {}).items() if k.startswith("org.abit.orch21.erp.")})
    labels["org.abit.orch21.erp.release_id"] = release_id
    if "com.docker.compose.image" in labels:
        labels["com.docker.compose.image"] = image_id
    config["Labels"] = labels
    config["HostConfig"] = copy.deepcopy(old["HostConfig"])
    if role in ("backend", "agentic_governance_worker"):
        require(not config["HostConfig"].get("Binds"), "Original app binds changed")
        config["HostConfig"]["Binds"] = [source + ":" + target + ":ro" for source, target in mtls]
    endpoint = old["NetworkSettings"]["Networks"][NETWORK]
    aliases = endpoint.get("Aliases") or []
    require(NAMES_BY_NAME.get(old["Name"].lstrip("/")) == role and role in IMAGE_ROLE,
            "Unexpected replacement role")
    require(len(aliases) >= 1, "Service DNS aliases unavailable")
    config["NetworkingConfig"] = {
        "EndpointsConfig": {NETWORK: {"Aliases": aliases}}
    }
    return config


NAMES_BY_NAME = {v: k for k, v in NAMES.items()}


def verify_replacements(api, originals, images, result, mtls, release_id, stage_plan=None):
    for role in APP_ROLES:
        new = api.inspect_container(NAMES[role])
        old = originals[role]
        expected_config = _stage_expected_config(old["Config"], stage_plan)
        require(new["Id"] != old["Id"] and new["State"]["Running"] is True, "Replacement not running: " + role)
        require(new["Image"] == images[IMAGE_ROLE[role]]["guest_image_id"], "Replacement image changed: " + role)
        require(new["Config"].get("Labels", {}).get("org.abit.orch21.erp.release_id") == release_id,
                "Replacement release custody changed: " + role)
        for field in set(new["Config"]) | set(old["Config"]):
            if field not in {"Image", "Labels"}:
                require(new["Config"].get(field) == expected_config.get(field),
                        "Replacement Config changed: " + role + ":" + field)
        expected_host = copy.deepcopy(old["HostConfig"])
        if role in ("backend", "agentic_governance_worker"):
            expected_host["Binds"] = [source + ":" + target + ":ro" for source, target in mtls]
        for field in set(new["HostConfig"]) | set(expected_host):
            actual_value = new["HostConfig"].get(field)
            expected_value = expected_host.get(field)
            if field == "OomKillDisable":
                require(actual_value in (None, False) and expected_value in (None, False),
                        "Replacement OOM policy changed: " + role)
            else:
                require(actual_value == expected_value,
                        "Replacement HostConfig changed: " + role + ":" + field)
        for field in ("Env", "Cmd", "Entrypoint", "User", "WorkingDir", "Volumes", "ExposedPorts", "Healthcheck"):
            require(new["Config"].get(field) == expected_config.get(field), "Replacement runtime Config changed: " + role + ":" + field)
        old_mounts = sorted((m["Type"], m.get("Name") or m.get("Source"), m["Destination"], m["RW"]) for m in old["Mounts"])
        new_mounts = sorted((m["Type"], m.get("Name") or m.get("Source"), m["Destination"], m["RW"]) for m in new["Mounts"])
        expected_mounts = old_mounts + ([("bind", source, target, False) for source, target in mtls]
                                        if role in ("backend", "agentic_governance_worker") else [])
        require(new_mounts == sorted(expected_mounts), "Replacement volumes or mTLS binds changed: " + role)
        require(NETWORK in new["NetworkSettings"]["Networks"], "Replacement network changed: " + role)
        old_aliases = old["NetworkSettings"]["Networks"][NETWORK].get("Aliases") or []
        new_aliases = new["NetworkSettings"]["Networks"][NETWORK].get("Aliases") or []
        require(set(old_aliases) <= set(new_aliases), "Replacement DNS aliases changed: " + role)
    for role in set(NAMES) - set(APP_ROLES):
        require(result[role]["id"] == originals[role]["Id"] and result[role]["running"], "Infrastructure container changed: " + role)


def install(api, manifest, manifest_sha, command_sha):
    require("erp_stage" not in manifest,
            "ERP stage manifests require the purpose-signed stage operation")
    before = inventory(api)
    before_sha = check_preimage(manifest, before)
    images = check_images(api, manifest)
    mtls = check_mtls_files(manifest)
    originals = {role: api.inspect_container(NAMES[role]) for role in NAMES}
    for role in APP_ROLES:
        validate_original_mount_sources(originals[role])
    release_id = manifest["release_id"]
    intent_path = Path("/root/orch21-erp-" + release_id + "-install.intent.json")
    intent = {"schema": SCHEMA, "mode": "install", "release_id": release_id,
              "manifest_sha256": manifest_sha, "command_sha256": command_sha,
              "preimage_sha256": before_sha, "phase": "prepared", "old_ids": {
                  role: originals[role]["Id"] for role in APP_ROLES}, "new_ids": {}}
    atomic_intent(intent_path, intent, first=True)
    for role in APP_ROLES:
        action(api, intent_path, intent, "stop:" + role, lambda r=role: api.stop(originals[r]["Id"], timeout=30))
    for role in APP_ROLES:
        hold = NAMES[role] + ".orch21-hold-" + release_id
        action(api, intent_path, intent, "rename-old:" + role,
               lambda r=role, h=hold: api.rename(originals[r]["Id"], h))
    for role in APP_ROLES:
        image = images[IMAGE_ROLE[role]]
        image_labels = api.inspect_image(manifest["images"][IMAGE_ROLE[role]]["tag"])["Config"].get("Labels")
        payload = replacement_payload(originals[role], image["guest_image_id"], image_labels, role, mtls, release_id)
        created = action(api, intent_path, intent, "create:" + role,
                         lambda p=payload, r=role: api.create_container_from_config(p, name=NAMES[r]))
        intent["new_ids"][role] = created["Id"]
        atomic_intent(intent_path, intent)
        verify_staged_mounts(role, originals[role],
                             api.inspect_container(created["Id"]), mtls,
                             image["guest_image_id"], release_id)
    for role in START_ROLES:
        action(api, intent_path, intent, "start:" + role,
               lambda r=role: api.start(intent["new_ids"][r]))
    after = inventory(api)
    verify_replacements(api, originals, images, after, mtls, release_id)
    intent["phase"] = "confirmed"
    intent["result_sha256"] = digest(after)
    atomic_intent(intent_path, intent)
    return receipt("install", manifest, manifest_sha, command_sha, before_sha, after, images)


def readback(api, manifest, manifest_sha, command_sha):
    """Prove current names are the original one-shot replacements."""
    release_id = manifest["release_id"]
    intent_path = Path("/root/orch21-erp-" + release_id + "-install.intent.json")
    intent, _ = load_install_intent(intent_path)
    original = manifest["containers"]
    old_ids = intent.get("old_ids")
    new_ids = intent.get("new_ids")
    require(intent.get("schema") == SCHEMA and intent.get("mode") == "install"
            and intent.get("release_id") == release_id
            and intent.get("manifest_sha256") == manifest_sha
            and intent.get("command_sha256") == command_sha
            and intent.get("preimage_sha256") == digest(original)
            and intent.get("phase") == "confirmed"
            and type(old_ids) is dict and set(old_ids) == set(APP_ROLES)
            and type(new_ids) is dict and set(new_ids) == set(APP_ROLES)
            and all(type(old_ids[role]) is str
                    and old_ids[role] == original[role]["id"]
                    and type(new_ids[role]) is str
                    and new_ids[role] != old_ids[role]
                    for role in APP_ROLES)
            and len(set(new_ids.values())) == len(APP_ROLES),
            "Original install intent differs")
    originals = {role: api.inspect_container(old_ids[role])
                 for role in APP_ROLES}
    for role, item in originals.items():
        before = container_identity(item)
        require(before["running"] is False
                and {**before, "running": True} == original[role],
                "Preserved original container differs: " + role)
    current = inventory(api)
    require(all(current[role]["id"] == new_ids[role] for role in APP_ROLES)
            and all(current[role] == original[role]
                    for role in set(NAMES) - set(APP_ROLES))
            and intent.get("result_sha256") == digest(current),
            "Installed eight-container result differs")
    # The shared verifier checks all eight roles. Preserve the exact infrastructure
    # entries already compared with the manifest instead of omitting their IDs.
    originals.update({role: api.inspect_container(original[role]["id"])
                      for role in set(NAMES) - set(APP_ROLES)})
    images = check_images(api, manifest)
    mtls = check_mtls_files(manifest)
    verify_replacements(api, originals, images, current, mtls, release_id,
                        stage_plan=manifest.get("erp_stage"))
    return receipt("readback", manifest, manifest_sha, command_sha,
                   digest(original), current, images)


def optional_container(api, name):
    import docker
    try:
        return api.inspect_container(name)
    except docker.errors.NotFound:
        return None


def verify_partial_candidate(role, current, old, images, release_id, stage_plan=None):
    expected_config = _stage_expected_config(old["Config"], stage_plan)
    require(current["Image"] == images[IMAGE_ROLE[role]]["guest_image_id"],
            "Partial replacement image changed: " + role)
    require(current["Config"].get("Labels", {}).get("org.abit.orch21.erp.release_id") == release_id,
            "Partial replacement release custody changed: " + role)
    for field in ("Env", "Cmd", "Entrypoint", "User", "WorkingDir", "Volumes",
                  "ExposedPorts", "Healthcheck"):
        require(current["Config"].get(field) == expected_config.get(field),
                "Partial replacement runtime Config changed: " + role + ":" + field)
    # A failed staged-mount check must not prevent explicit rollback. The new
    # container is stopped and retained without deleting its volumes.
    require(NETWORK in current["NetworkSettings"]["Networks"],
            "Partial replacement network changed: " + role)


def load_install_intent(path):
    require(path.is_file() and not path.is_symlink(), "Original install intent unavailable")
    require(path.stat().st_uid == 0 and
            stat.S_IMODE(path.stat().st_mode) == 0o600,
            "Original install intent custody changed")
    return json.loads(path.read_text()), file_sha(path)


def rollback(api, manifest, manifest_sha, command_sha, *, _stage_context=None,
             _stage_before_frontend=None, _stage_after_backend=None):
    release_id = manifest["release_id"]
    install_path = Path("/root/orch21-erp-" + release_id + "-install.intent.json")
    installed, install_sha = load_install_intent(install_path)
    require(not installed.get("stage_command_id") or _stage_context is _STAGE_ROLLBACK_CONTEXT,
            "ERP staged install requires separately authorized stage-aware rollback")
    require((_stage_before_frontend is None and _stage_after_backend is None)
            or _stage_context is _STAGE_ROLLBACK_CONTEXT,
            "Only stage-aware rollback may defer original frontend ingress")
    require(installed.get("manifest_sha256") == manifest_sha and
            installed.get("command_sha256") == command_sha,
            "Install intent binding changed")
    require(installed.get("old_ids") and set(installed["old_ids"]) == set(APP_ROLES),
            "Install preimage incomplete")
    images = check_images(api, manifest)
    observed = {}
    for role in set(NAMES) - set(APP_ROLES):
        item = api.inspect_container(NAMES[role])
        pin = manifest["containers"][role]
        require(item["Id"] == pin["id"] and item["State"]["Running"] is True,
                "Infrastructure preimage changed: " + role)
        observed[role] = {"id": item["Id"], "running": True}
    for role in APP_ROLES:
        name = NAMES[role]
        old_id = installed["old_ids"][role]
        old = api.inspect_container(old_id)
        pin = manifest["containers"][role]
        require(old["Image"] == pin["image"] and digest(old["Config"]) == pin["config_sha256"]
                and digest(old["HostConfig"]) == pin["host_sha256"],
                "Retained original preimage changed: " + role)
        require(old["Name"].lstrip("/") in
                {name, name + ".orch21-hold-" + release_id},
                "Retained original name changed: " + role)
        current = optional_container(api, name)
        if current is not None and current["Id"] != old_id:
            recorded = installed.get("new_ids", {}).get(role)
            require(recorded is None or current["Id"] == recorded,
                    "Original replacement identity changed: " + role)
            verify_partial_candidate(role, current, old, images, release_id,
                                     stage_plan=manifest.get("erp_stage"))
            require(optional_container(api, name + ".orch21-postrollback-" + release_id) is None,
                    "Postrollback retention name already exists: " + role)
        else:
            require(current is None or current["Id"] == old_id,
                    "Original name occupied by unknown container: " + role)
        observed[role] = {"original_id": old_id, "original_name": old["Name"],
                          "current_id": current["Id"] if current else None,
                          "current_running": current["State"]["Running"] if current else None,
                          "current_mounts_sha256": digest(mount_identity(current)) if current else None}
    before_sha = digest(observed)
    intent_path = Path("/root/orch21-erp-" + release_id + "-rollback.intent.json")
    intent = {"schema": SCHEMA, "mode": "rollback", "release_id": release_id,
              "manifest_sha256": manifest_sha, "command_sha256": command_sha,
              "preimage_sha256": before_sha, "phase": "prepared",
              "install_intent_sha256": install_sha}
    atomic_intent(intent_path, intent, first=True)
    for role in APP_ROLES:
        name = NAMES[role]
        current = optional_container(api, name)
        old_id = installed["old_ids"][role]
        if current is not None and current["Id"] != old_id:
            if current["State"]["Running"]:
                action(api, intent_path, intent, "stop-new:" + role,
                       lambda i=current["Id"]: api.stop(i, timeout=30))
            action(api, intent_path, intent, "retain-new:" + role,
                   lambda i=current["Id"], r=role: api.rename(
                       i, NAMES[r] + ".orch21-postrollback-" + release_id))
    for role in APP_ROLES:
        old_id = installed["old_ids"][role]
        old = api.inspect_container(old_id)
        if old["Name"].lstrip("/") != NAMES[role]:
            action(api, intent_path, intent, "restore-name:" + role,
                   lambda i=old_id, r=role: api.rename(i, NAMES[r]))
    start_roles = (("backend", "scheduler", "agentic_governance_worker", "frontend")
                   if _stage_before_frontend is not None else START_ROLES)
    for role in start_roles:
        if role == "frontend" and _stage_before_frontend is not None:
            action(api, intent_path, intent, "prepare-original-ingress", _stage_before_frontend)
        old_id = installed["old_ids"][role]
        if not api.inspect_container(old_id)["State"]["Running"]:
            action(api, intent_path, intent, "start-old:" + role,
                   lambda i=old_id: api.start(i))
        if role == "backend" and _stage_after_backend is not None:
            action(api, intent_path, intent, "verify-original-metadata", _stage_after_backend)
    after = inventory(api)
    check_preimage(manifest, after)
    intent["phase"] = "confirmed"
    intent["result_sha256"] = digest(after)
    atomic_intent(intent_path, intent)
    return receipt("rollback", manifest, manifest_sha, command_sha,
                   before_sha, after, images)



def private_journal_file(manifest):
    path = JOURNAL
    parent = path.parent
    require(parent.is_dir() and not parent.is_symlink(), "Private journal parent unavailable")
    parent_stat = parent.stat()
    require(stat.S_IMODE(parent_stat.st_mode) == 0o700 and
            parent_stat.st_uid == manifest.get("journal_owner_uid"),
            "Private journal parent custody changed")
    require(path.is_file() and not path.is_symlink(), "Private journal file unavailable")
    file_stat = path.stat()
    require(stat.S_IMODE(file_stat.st_mode) == 0o600 and
            file_stat.st_uid == parent_stat.st_uid,
            "Private journal file custody changed")
    return path


def journal_read(manifest, manifest_sha, command_sha):
    """Read a consistent committed snapshot while the channel writer may be active."""
    path = private_journal_file(manifest)
    initial_parent = path.parent.stat()
    initial_file = path.stat()
    db = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True, timeout=5)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        schema_rows = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
        require(len(schema_rows) == 2 and schema_rows[0][0] == "index" and
                schema_rows[0][1] == "sqlite_autoindex_guest_post_v2_1" and
                schema_rows[0][2] == "guest_post_v2" and schema_rows[0][3] is None and
                schema_rows[1][:3] == ("table", "guest_post_v2", "guest_post_v2"),
                "Guest journal schema objects changed")
        schema_sha = hashlib.sha256(schema_rows[1][3].encode()).hexdigest()
        require(schema_sha == EXPECTED_JOURNAL_SCHEMA_SHA256,
                "Guest journal SQL schema changed")
        columns = [row[1] for row in db.execute("PRAGMA table_info(guest_post_v2)")]
        require(columns == ["request_id", "target_id", "route_epoch", "owner_id",
                            "fingerprint", "body_sha256", "phase", "status",
                            "response_headers", "response_body"],
                "Guest journal columns changed")
        counts = {key: 0 for key in ("prepared", "sent", "confirmed", "uncertain")}
        rows_hash = hashlib.sha256()
        for row in db.execute("SELECT request_id,target_id,route_epoch,owner_id,fingerprint,"
                              "body_sha256,phase,status,response_headers,hex(response_body) "
                              "FROM guest_post_v2 ORDER BY request_id"):
            require(row[6] in counts, "Guest journal phase changed")
            counts[row[6]] += 1
            rows_hash.update(canonical(row) + b"\n")
        db.execute("COMMIT")
    finally:
        db.close()
    private_journal_file(manifest)
    final_parent = path.parent.stat()
    final_file = path.stat()
    require((initial_parent.st_dev, initial_parent.st_ino) ==
            (final_parent.st_dev, final_parent.st_ino) and
            (initial_file.st_dev, initial_file.st_ino) ==
            (final_file.st_dev, final_file.st_ino),
            "Guest journal inode changed during readback")
    detail = {"path": str(path), "rows_sha256": rows_hash.hexdigest(),
              "row_counts": counts, "private_verified": True,
              "schema_sha256": schema_sha}
    return receipt("journal-read", manifest, manifest_sha, command_sha,
                   digest(manifest["containers"]), {}, {}, journal=detail)


def snapshot_journal(manifest, manifest_sha, command_sha):
    path = JOURNAL
    unit = manifest.get("journal_writer_unit")
    require(unit == "abit-erp-agentic-channel-v2.service", "Journal writer unit pin changed")
    state = subprocess.check_output(
        ["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState"],
        text=True, timeout=10
    ).strip().splitlines()
    require(state == ["LoadState=loaded", "ActiveState=inactive"],
            "Journal writer service is not installed and stopped")
    parent = path.parent
    require(not parent.is_symlink() and parent.is_dir(), "Private journal parent unavailable")
    parent_stat = parent.stat()
    file_stat = path.stat()
    require(stat.S_IMODE(parent_stat.st_mode) == 0o700, "Private journal parent mode changed")
    require(parent_stat.st_uid == manifest.get("journal_owner_uid"), "Private journal owner changed")
    require(not path.is_symlink() and stat.S_ISREG(file_stat.st_mode), "Journal file changed")
    require(stat.S_IMODE(file_stat.st_mode) == 0o600 and file_stat.st_uid == parent_stat.st_uid,
            "Private journal file custody changed")
    watched = {(os.stat(p).st_dev, os.stat(p).st_ino) for p in
               (path, Path(str(path) + "-wal"), Path(str(path) + "-shm")) if p.exists()}
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            for fd in (proc / "fd").iterdir():
                try:
                    info = fd.stat()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                require((info.st_dev, info.st_ino) not in watched,
                        "Journal remains open by PID " + proc.name)
        except (FileNotFoundError, ProcessLookupError):
            continue
    source = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True, timeout=5)
    fd, tmpname = tempfile.mkstemp(prefix=".orch21-post-snapshot-", suffix=".sqlite", dir=parent)
    tmp = Path(tmpname)
    try:
        dest = sqlite3.connect(str(tmp))
        try:
            source.backup(dest)
            dest.commit()
            require(dest.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "Snapshot integrity check failed")
            columns = [row[1] for row in dest.execute("PRAGMA table_info(guest_post_v2)")]
            require(columns == ["request_id","target_id","route_epoch","owner_id","fingerprint",
                                "body_sha256","phase","status","response_headers","response_body"],
                    "Guest journal schema changed")
            counts = {phase: 0 for phase in ("prepared", "sent", "confirmed", "uncertain")}
            observed = dict(dest.execute("SELECT phase,COUNT(*) FROM guest_post_v2 GROUP BY phase").fetchall())
            require(set(observed) <= set(counts), "Guest journal phase changed")
            counts.update(observed)
            rows_hash = hashlib.sha256()
            for row in dest.execute("SELECT request_id,target_id,route_epoch,owner_id,fingerprint,"
                                    "body_sha256,phase,status,response_headers,hex(response_body) "
                                    "FROM guest_post_v2 ORDER BY request_id"):
                rows_hash.update(canonical(row) + b"\n")
        finally:
            dest.close()
            source.close()
        with open(tmp, "rb") as stream:
            os.fsync(stream.fileno())
        artifact_sha = file_sha(tmp)
        detail = {
            "path": str(path), "artifact_sha256": artifact_sha,
            "rows_sha256": rows_hash.hexdigest(), "row_counts": counts,
            "private_verified": True, "stopped_writer_verified": True,
        }
        result = receipt("snapshot-journal", manifest, manifest_sha, command_sha,
                         digest(manifest["containers"]), {}, {}, journal=detail)
        sys.stderr.write("ORCH21_SNAPSHOT_RECEIPT=" + json.dumps(result, sort_keys=True) + "\n")
        sys.stderr.flush()
        with open(tmp, "rb") as stream:
            for part in iter(lambda: stream.read(1024 * 1024), b""):
                sys.stdout.buffer.write(part)
        sys.stdout.buffer.flush()
    finally:
        source.close()
        tmp.unlink(missing_ok=True)


def runtime_read(manifest, manifest_sha, command_sha):
    """Prove the installed v2 client/bridge bytes directly on the guest."""
    pins = require_runtime_pins(manifest)
    observed = {}
    for name, absolute in RUNTIME_FILES.items():
        path = Path(absolute)
        expected = pins[name]
        require(type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected),
                "Guest runtime source hash pin missing: " + name)
        require(path.resolve(strict=True) == path, "Guest runtime source path changed: " + name)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == RUNTIME_OWNER_UID
                and info.st_nlink == 1 and not (stat.S_IMODE(info.st_mode) & 0o022)
                and 0 < info.st_size <= 1024 * 1024,
                "Guest runtime source custody changed: " + name)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            require((before.st_dev, before.st_ino, before.st_size) ==
                    (info.st_dev, info.st_ino, info.st_size),
                    "Guest runtime source changed before read: " + name)
            raw = b""
            while len(raw) < before.st_size:
                block = os.read(fd, min(65536, before.st_size - len(raw)))
                require(bool(block), "Guest runtime source read was incomplete: " + name)
                raw += block
            after = os.fstat(fd)
            require((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) ==
                    (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns),
                    "Guest runtime source changed during read: " + name)
        finally:
            os.close(fd)
        actual = hashlib.sha256(raw).hexdigest()
        require(actual == expected, "Guest runtime source digest changed: " + name)
        observed[name] = {
            "path": str(path), "sha256": actual,
            "owner_uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode),
        }
    return receipt("runtime-read", manifest, manifest_sha, command_sha,
                   digest(manifest["containers"]), {}, {},
                   journal={"runtime_files": observed})



# The ERP stage is a different, purpose-signed operation from final owner-route
# activation. Only the host controller verifies that signature; this fixed guest
# operation verifies every private manifest input again before its first effect.
STAGE_SCHEMA = "abit.orch21.erp-stage-plan.v1"
STAGE_SITE = "erp.abit.ai"
STAGE_SHARED_SITES = ("erp.abit.ai", "megabuild.abit.ai")
STAGE_SITES = Path("/var/lib/docker/volumes/erpnext-abit_sites/_data")
STAGE_RUNTIME = STAGE_SITES / (
    "erp.abit.ai/private/agentic-governance/channel-runtime/"
    "pm-pickup-1417dc43-20261117-v1")
STAGE_UNIT_DIR = Path("/etc/systemd/system")
# Existing codex-owned worker supervisor, observed on the exact live guest.
# It resolves the fixed backend NAME after replacement; its bytes stay untouched.
STAGE_RQ_SUPERVISOR = Path("/home/codex/erp-abit-worker-recovery/worker_service.py")
STAGE_RQ_SUPERVISOR_SHA256 = "49998c6fc236448604720acbd154754d017a1131b0a6d363a17636fca03ce522"
STAGE_CHANNEL = "abit-erp-agentic-channel.service"
STAGE_RQ_UNITS = (
    "erp-abit-queue-default.service", "erp-abit-queue-short-long.service",
    "erp-abit-queue-webhook-a.service", "erp-abit-queue-webhook-b.service",
)
STAGE_UNITS = (STAGE_CHANNEL,) + STAGE_RQ_UNITS
STAGE_TARGETS = {
    "client": STAGE_RUNTIME / "erp_channel_client.py",
    "launcher": STAGE_RUNTIME / "run_client.py",
    "native_guard": STAGE_RUNTIME / "native_guard.py",
    "runtime_manifest": STAGE_RUNTIME / "runtime-file-manifest.json",
    "host_guard": Path("/usr/local/libexec/abit-erp-agentic-channel/orch21_v1_candidate_guard.py"),
    "site_config": STAGE_SITES / STAGE_SITE / "site_config.json",
}
STAGE_NATIVE_FILES = frozenset(("agentic_control.py", "agentic_assignment_trigger.py", "hooks.py"))
STAGE_MODES = frozenset(("stage-preflight", "stage", "stage-readback", "stage-reconcile",
                         "stage-rollback", "stage-rollback-readback"))
_STAGE_ROLLBACK_CONTEXT = object()
STAGE_MAX_AGE = 86400
STAGE_MAX_OUTPUT = 262144
STAGE_SHA = re.compile(r"[0-9a-f]{64}\Z")


STAGE_METADATA_SCHEMA = "abit.orch21.erp-metadata-preservation.v1"
STAGE_METADATA_PACKAGE = "/home/frappe/frappe-bench/apps/abit_ai_assistant/abit_ai_assistant"
STAGE_METADATA_EXPORTS = {
    "ABIT CRM": "workspace/abit_crm/abit_crm.json",
    "ABiT Sales Intelligence": "workspace/abit_sales_intelligence/abit_sales_intelligence.json",
    "ABIT.AI": "workspace/abit.ai/abit.ai.json",
    "BIG AI Chat Workspace Backup": "workspace/big_ai_chat_workspace_backup/big_ai_chat_workspace_backup.json",
    "Team Chat": "workspace/team_chat/team_chat.json",
}
STAGE_METADATA_COUNTS = {
    "Workspace": 5, "Workspace Chart": 4, "Workspace Custom Block": 4,
    "Workspace Link": 22, "Workspace Number Card": 10, "Workspace Quick List": 4,
    "Workspace Shortcut": 26, "Has Role": 2, "Workspace Sidebar": 1,
    "Workspace Sidebar Item": 1,
}


def _stage_validate_metadata(manifest, value):
    require(_stage_exact(value, (
        "schema", "before_rows_sha256", "after_rows_sha256", "row_counts",
        "sidebar", "exports", "source_inventory", "cache_policy", "bytecode_environment",
    )) and value["schema"] == STAGE_METADATA_SCHEMA
            and _stage_hash(value["before_rows_sha256"])
            and _stage_hash(value["after_rows_sha256"])
            and value["before_rows_sha256"] != value["after_rows_sha256"]
            and value["row_counts"] == STAGE_METADATA_COUNTS
            and all(type(n) is int for n in value["row_counts"].values())
            and value["cache_policy"] == "forbid"
            and value["bytecode_environment"] == {"PYTHONDONTWRITEBYTECODE": "1"},
            "ERP metadata preservation policy differs")
    sidebar = value["sidebar"]
    require(_stage_exact(sidebar, ("name", "for_user"))
            and type(sidebar["for_user"]) is str
            and re.fullmatch(r"[A-Za-z0-9_.+%-]{1,128}@[A-Za-z0-9.-]{1,128}", sidebar["for_user"])
            and sidebar["name"] == "My Workspaces-" + sidebar["for_user"],
            "ERP personal sidebar scope differs")
    exports = value["exports"]
    require(type(exports) is list and len(exports) == 5
            and all(type(item) is dict for item in exports)
            and [item.get("name") for item in exports] == sorted(STAGE_METADATA_EXPORTS),
            "ERP metadata export inventory differs")
    for item in exports:
        require(_stage_exact(item, (
            "name", "path", "sha256", "bytes", "uid", "gid", "mode", "preimage_sha256",
        )) and item["path"] == STAGE_METADATA_EXPORTS[item["name"]]
                and _stage_hash(item["sha256"])
                and type(item["bytes"]) is int and 0 < item["bytes"] <= 131072
                and type(item["uid"]) is int and item["uid"] == 1000
                and type(item["gid"]) is int and item["gid"] == 1000
                and type(item["mode"]) is int and item["mode"] == 0o644
                and item["preimage_sha256"] is None,
                "ERP metadata export path or pinned bytes differ")
    source = value["source_inventory"]
    require(_stage_exact(source, ("commit", "tree", "package_tree", "count", "files"))
            and source["commit"] == manifest["source_commit"]
            and source["tree"] == manifest["source_tree"]
            and type(source["package_tree"]) is str
            and re.fullmatch(r"[0-9a-f]{40}", source["package_tree"])
            and type(source["count"]) is int and source["count"] == 269
            and type(source["files"]) is list and len(source["files"]) == 269,
            "ERP metadata source inventory identity differs")
    paths = []
    for item in source["files"]:
        require(_stage_exact(item, ("path", "sha256", "bytes", "mode"))
                and type(item["path"]) is str and len(item["path"]) <= 256
                and re.fullmatch(r"abit_ai_assistant/[A-Za-z0-9_./-]+", item["path"])
                and all(part not in {"", ".", "..", "__pycache__"} for part in item["path"].split("/"))
                and not item["path"].endswith(".pyc")
                and item["path"].removeprefix("abit_ai_assistant/") not in STAGE_METADATA_EXPORTS.values()
                and _stage_hash(item["sha256"])
                and type(item["bytes"]) is int and 0 <= item["bytes"] <= 4 * 1024 * 1024
                and item["mode"] == "100644",
                "ERP metadata source file inventory differs")
        paths.append(item["path"])
    require(paths == sorted(set(paths)) and len(canonical(value)) <= 131072,
            "ERP metadata source inventory is unsorted, duplicate or oversized")
    native = {item["path"]: item["sha256"] for item in source["files"]}
    require(all(native.get("abit_ai_assistant/" + name) == manifest["erp_stage"]["native_source_sha256"][name]
                for name in STAGE_NATIVE_FILES), "ERP metadata inventory disagrees with native source pins")
    return value


# Executed verbatim by the isolated rehearsal and the signed fixed guest stage.
# The plan arrives on bounded stdin. No document bytes or private identities
# appear in command-line arguments, diagnostics, or source constants.
_STAGE_METADATA_PROGRAM = r'''
import base64, contextlib, hashlib, io, json, os, pathlib, stat, sys
ROOT = pathlib.Path("/home/frappe/frappe-bench/apps/abit_ai_assistant/abit_ai_assistant")
SITES = pathlib.Path("/home/frappe/frappe-bench/sites")
SITE = "erp.abit.ai"
EXPORTS = {
    "ABIT CRM": "workspace/abit_crm/abit_crm.json",
    "ABiT Sales Intelligence": "workspace/abit_sales_intelligence/abit_sales_intelligence.json",
    "ABIT.AI": "workspace/abit.ai/abit.ai.json",
    "BIG AI Chat Workspace Backup": "workspace/big_ai_chat_workspace_backup/big_ai_chat_workspace_backup.json",
    "Team Chat": "workspace/team_chat/team_chat.json",
}
COUNTS = {"Workspace":5, "Workspace Chart":4, "Workspace Custom Block":4,
          "Workspace Link":22, "Workspace Number Card":10, "Workspace Quick List":4,
          "Workspace Shortcut":26, "Has Role":2, "Workspace Sidebar":1,
          "Workspace Sidebar Item":1}
def need(value):
    if not value:
        raise RuntimeError("ERP metadata preservation check failed")
def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
def sha(value):
    return hashlib.sha256(canon(value)).hexdigest()
def plan_sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False).encode()).hexdigest()
def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result)
        result[key] = value
    return result
def regular(path, limit=4*1024*1024):
    need(path.resolve(strict=True) == path)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 <= info.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size) == (info.st_dev,info.st_ino,info.st_size))
        raw = b""
        while len(raw) < before.st_size:
            block = os.read(fd, min(65536, before.st_size-len(raw)))
            need(block)
            raw += block
        after = os.fstat(fd)
        need(all(getattr(after,k) == getattr(before,k) == getattr(info,k)
                 for k in ("st_dev","st_ino","st_size","st_mtime_ns")))
        return raw, info
    finally:
        os.close(fd)
def file_item(path):
    raw, info = regular(path)
    return {"path":path.relative_to(ROOT).as_posix(), "bytes":len(raw),
            "sha256":hashlib.sha256(raw).hexdigest(), "uid":info.st_uid,
            "gid":info.st_gid, "mode":stat.S_IMODE(info.st_mode)}, raw
def assert_file(item, expected):
    need(all(item[key] == expected[key] for key in ("path","bytes","sha256","uid","gid","mode")))
def export_dirs():
    return {"workspace", *(str(pathlib.PurePosixPath(p).parent) for p in EXPORTS.values())}
def dirs_present():
    result = {}
    for rel in sorted(export_dirs()):
        path = ROOT / rel
        if path.exists() or path.is_symlink():
            need(path.resolve(strict=True) == path)
            st = path.lstat()
            need(stat.S_ISDIR(st.st_mode))
            result[rel] = {"path":rel,"uid":st.st_uid,"gid":st.st_gid,"mode":stat.S_IMODE(st.st_mode)}
    return result
def package_inventory(plan, allow_exports=False):
    expected = {r["path"].removeprefix("abit_ai_assistant/"):r
                for r in plan["source_inventory"]["files"]}
    need(len(expected) == 269 and plan["cache_policy"] == "forbid")
    need(ROOT.resolve(strict=True) == ROOT)
    observed = {}
    for parent, directories, files in os.walk(ROOT, followlinks=False):
        for name in directories:
            p = pathlib.Path(parent) / name
            need(not p.is_symlink() and name != "__pycache__")
        for name in files:
            p = pathlib.Path(parent) / name
            item, raw = file_item(p)
            need(not name.endswith(".pyc"))
            observed[item["path"]] = item
    extras = {r["path"]:r for r in plan["exports"]} if allow_exports else {}
    need(set(expected) <= set(observed) and set(observed) <= set(expected) | set(extras))
    for rel, item in observed.items():
        if rel in expected:
            want = expected[rel]
            need(item["sha256"] == want["sha256"] and item["bytes"] == want["bytes"]
                 and item["uid"] == item["gid"] == 1000 and item["mode"] == 0o644)
        else:
            assert_file(item, extras[rel])
    return {"source_inventory_sha256":plan_sha(plan["source_inventory"]),
            "source_file_count":len(expected),"observed_file_count":len(observed),
            "temporary_export_count":len(set(observed)-set(expected)),
            "compiled_cache_count":0, "cache_policy":"forbid"}
def snapshot(db, sidebar, for_update=False):
    names = sorted(EXPORTS)
    result = {}
    for table in sorted(COUNTS):
        if table == "Workspace":
            condition = "name in (" + ",".join(["%s"]*5) + ")"
            params = names
        elif table == "Workspace Sidebar":
            condition, params = "name=%s", [sidebar["name"]]
        elif table == "Workspace Sidebar Item":
            condition, params = "parent=%s and parenttype=%s", [sidebar["name"],"Workspace Sidebar"]
        else:
            condition = "parent in (" + ",".join(["%s"]*5) + ") and parenttype=%s"
            params = names + ["Workspace"]
        rows = db.sql("SELECT * FROM \u0060tab" + table + "\u0060 WHERE " + condition +
                      (" FOR UPDATE" if for_update else ""), tuple(params), as_dict=True)
        result[table] = sorted([dict(row) for row in rows], key=lambda row:row["name"])
    need({table:len(rows) for table,rows in result.items()} == COUNTS)
    need([r["name"] for r in result["Workspace"]] == sorted(EXPORTS))
    sb = result["Workspace Sidebar"][0]
    need(sb["name"] == sidebar["name"] and sb.get("for_user") == sidebar["for_user"]
         and sb.get("app") == "frappe" and not sb.get("module"))
    return json.loads(canon(result))
def rows_result(value):
    raw = canon(value)
    return {"rows_sha256":hashlib.sha256(raw).hexdigest(), "protected_row_count":79,
            "row_counts":dict(COUNTS), "snapshot_b64":base64.b64encode(raw).decode()}
def expected_after(value):
    result = json.loads(canon(value))
    need(result["Workspace Sidebar"][0]["standard"] == 1)
    result["Workspace Sidebar"][0]["standard"] = 0
    return result
def verify_rows(value, plan, after):
    need(sha(value) == plan["after_rows_sha256" if after else "before_rows_sha256"])
    need(value["Workspace Sidebar"][0]["standard"] == (0 if after else 1))

CLEANUP_SOURCES = {
    "model/sync.py": "1e1ace64c92e59e13035135f5d9e40a5a48a2e1eea086b5423e90106cdad2073",
    "modules/import_file.py": "521628bbfc45a71d468105d491202ffbd6cd71eca3c1d31a4c67e70090b20f0c",
}
def orphan_scope(frappe, plan, expected_workspaces, expected_sidebar):
    framework = pathlib.Path("/home/frappe/frappe-bench/apps/frappe/frappe")
    for rel, expected in CLEANUP_SOURCES.items():
        raw, _ = regular(framework / rel)
        need(hashlib.sha256(raw).hexdigest() == expected)
    from frappe.model.sync import create_entity_file_map, check_if_record_exists
    installed = frappe.get_installed_apps()
    need(set(installed) == {"frappe","erpnext","hrms","abit_ai_assistant"})
    entities = ["Workspace","Dashboard","Page","Report","Notification"]
    mapping = create_entity_file_map(entities)
    predicates = {
        "Workspace": "public=1 AND IFNULL(module,'')!='' AND IFNULL(app,'')!=''",
        "Dashboard": "is_standard=1", "Page": "standard='Yes'",
        "Report": "is_standard='Yes'", "Notification": "is_standard=1",
    }
    candidates = {entity:[] for entity in entities+["Workspace Sidebar","Desktop Icon"]}
    for entity in entities:
        rows = frappe.db.sql("SELECT name FROM \u0060tab"+entity+"\u0060 WHERE "+predicates[entity],
                             as_dict=True)
        need(len(rows) <= 10000)
        candidates[entity] = [r["name"] for r in rows if r["name"] not in mapping[entity]]
    def app_file_exists(entity, row):
        app = row.get("app")
        if not app:
            return True
        if app not in installed:
            return False
        try:
            path = frappe.get_app_path(app)
            return check_if_record_exists("app", path, entity, row["name"])
        except ModuleNotFoundError:
            return False
    for entity in ("Workspace Sidebar","Desktop Icon"):
        rows = frappe.db.sql("SELECT name,app FROM \u0060tab"+entity+"\u0060 WHERE standard=1",
                             as_dict=True)
        need(len(rows) <= 10000)
        candidates[entity] = [r["name"] for r in rows if not app_file_exists(entity,r)]
    # Native migrate also calls delete_duplicate_icons after orphan deletion.
    # Evaluate survivors so custom duplicate App icons cannot be lost outside
    # the reviewed prospective-deletion set.
    for app in installed:
        rows = frappe.db.sql("SELECT name,app FROM \u0060tabDesktop Icon\u0060 "
                             "WHERE icon_type=%s AND app=%s", ("App",app), as_dict=True)
        rows = [r for r in rows if r["name"] not in candidates["Desktop Icon"]]
        if len(rows) > 1:
            candidates["Desktop Icon"].extend(r["name"] for r in rows
                                             if not app_file_exists("Desktop Icon",r))
    candidates = {key:sorted(set(value)) for key,value in candidates.items()}
    expected = {key:[] for key in candidates}
    expected["Workspace"] = sorted(expected_workspaces)
    expected["Workspace Sidebar"] = [plan["sidebar"]["name"]] if expected_sidebar else []
    need(candidates == expected)
    return {"orphan_scope_verified":True, "orphan_set_sha256":sha(candidates),
            "prospective_deletion_count":sum(len(v) for v in candidates.values()),
            "cleanup_source_sha256":dict(CLEANUP_SOURCES)}
def existing_pinned_exports(plan):
    present = set()
    for item in plan["exports"]:
        path = ROOT/item["path"]
        if path.exists() or path.is_symlink():
            assert_file(file_item(path)[0], item)
            present.add(item["name"])
    return present

def preview_exports(frappe):
    from frappe.modules.export_file import strip_default_fields
    result = []
    for name in sorted(EXPORTS):
        doc = frappe.get_doc("Workspace", name)
        need(doc.name == doc.title == doc.label == name and doc.public == 1)
        exported = doc.as_dict(no_nulls=True, ignore_computed_child_tables=True)
        doc.run_method("before_export", exported)
        exported = strip_default_fields(doc, exported)
        raw = (frappe.as_json(exported) + "\n").encode()
        result.append({"name":name,"path":EXPORTS[name],"bytes":len(raw),
                       "sha256":hashlib.sha256(raw).hexdigest(),"uid":1000,"gid":1000,
                       "mode":0o644,"preimage_sha256":None})
    return result
def export_one(frappe, plan, index):
    from frappe.model.sync import create_entity_file_map
    from frappe.modules.export_file import export_to_files
    from frappe.modules.import_file import import_file_by_path
    from frappe.utils import get_datetime
    need(type(index) is int and 0 <= index < 5)
    item = plan["exports"][index]
    need(item["name"] == sorted(EXPORTS)[index] and item["path"] == EXPORTS[item["name"]])
    package_inventory(plan, allow_exports=True)
    orphan_scope(frappe, plan, sorted(EXPORTS)[index:], True)
    for i, pin in enumerate(plan["exports"]):
        path = ROOT / pin["path"]
        if i < index:
            assert_file(file_item(path)[0], pin)
        else:
            need(not path.exists() and not path.is_symlink())
    need(create_entity_file_map(["Workspace"])["Workspace"].get(item["name"]) is None)
    before_dirs = dirs_present()
    before = snapshot(frappe.db, plan["sidebar"])
    verify_rows(before, plan, False)
    doc = frappe.get_doc("Workspace", item["name"])
    need(doc.name == doc.title == doc.label == item["name"] and doc.public == 1)
    modified, module, app = str(doc.modified), doc.module, doc.app
    export_to_files(record_list=[["Workspace",item["name"]]],
                    record_module="ABIT AI Assistant",create_init=False)
    observed, raw = file_item(ROOT / item["path"])
    assert_file(observed, item)
    exported = json.loads(raw, object_pairs_hook=unique)
    need(exported["doctype"] == "Workspace" and exported["name"] == item["name"]
         and exported["module"] == module and exported["app"] == app and exported["public"] == 1
         and get_datetime(exported["modified"]) == get_datetime(modified))
    file_map = create_entity_file_map(["Workspace"])["Workspace"]
    need(pathlib.Path(file_map[item["name"]]).resolve() == ROOT / item["path"])
    need(import_file_by_path(str(ROOT / item["path"])) is False)
    verify_rows(snapshot(frappe.db, plan["sidebar"]), plan, False)
    orphan_scope(frappe, plan, sorted(EXPORTS)[index+1:], True)
    after_dirs = dirs_present()
    return {"file":observed,"file_b64":base64.b64encode(raw).decode(),
            "native_import_skipped":True,"native_file_map_verified":True,
            "created_directories":[after_dirs[key] for key in sorted(set(after_dirs)-set(before_dirs))]}
def remove_one(plan, index):
    need(type(index) is int and 0 <= index < 5)
    pin = plan["exports"][index]
    need(pin["name"] == sorted(EXPORTS)[index] and pin["path"] == EXPORTS[pin["name"]])
    package_inventory(plan, allow_exports=True)
    path = ROOT / pin["path"]
    assert_file(file_item(path)[0], pin)
    parent = path.parent
    need(parent.resolve(strict=True) == parent)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        raw, checked = regular(path)
        need(hashlib.sha256(raw).hexdigest() == pin["sha256"]
             and (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns) ==
                 (checked.st_dev,checked.st_ino,checked.st_size,checked.st_mtime_ns))
        again = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        need((again.st_dev,again.st_ino,again.st_size,again.st_mtime_ns) ==
             (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns))
        os.unlink(path.name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"removed":True,"verified_sha256":pin["sha256"]}
def remove_dirs(receipt):
    need(type(receipt) is list and len(receipt) <= 6)
    need(len({r["path"] for r in receipt}) == len(receipt))
    removed = []
    for row in sorted(receipt, key=lambda r:(len(pathlib.PurePosixPath(r["path"]).parts),r["path"]),
                      reverse=True):
        need(set(row) == {"path","uid","gid","mode"} and row["path"] in export_dirs())
        path = ROOT / row["path"]
        need(path.resolve(strict=True) == path)
        st = path.lstat()
        need(stat.S_ISDIR(st.st_mode) and not any(path.iterdir())
             and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)) ==
                 (row["uid"],row["gid"],row["mode"]))
        path.rmdir()
        removed.append(row["path"])
    return {"removed_directory_count":len(removed)}
def run(payload):
    plan, mode = payload["plan"], payload["mode"]
    need(mode in {"preview","before","export","classify","verify","after",
                  "source","cleanup","cleanup-directories","rollback-before","rollback-after","observe",
                  "rollback-current-before","rollback-current-after"})
    sidebar = plan["sidebar"]
    need(set(sidebar) == {"name","for_user"} and
         sidebar["name"] == "My Workspaces-" + sidebar["for_user"])
    if mode == "source":
        return package_inventory(plan)
    if mode == "cleanup":
        return remove_one(plan, payload["index"])
    if mode == "cleanup-directories":
        return remove_dirs(payload["directories"])
    if mode == "observe":
        found = []
        for item in plan["exports"]:
            path = ROOT / item["path"]
            if path.exists() or path.is_symlink():
                row, _ = file_item(path)
                found.append({"path":item["path"],"matches_pin":all(
                    row[k] == item[k] for k in ("sha256","bytes","uid","gid","mode"))})
        return {"observed_exports":found}
    if mode in {"export","classify","verify","rollback-current-before","rollback-current-after"}:
        package_inventory(plan, allow_exports=True)
    elif mode == "after":
        package_inventory(plan)
    import frappe
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        frappe.init(site=SITE, sites_path=str(SITES))
        frappe.connect()
        try:
            if mode != "classify":
                frappe.db.sql("START TRANSACTION READ ONLY")
            else:
                frappe.db.begin()
            value = snapshot(frappe.db, sidebar, for_update=mode == "classify")
            if mode == "preview":
                need(value["Workspace Sidebar"][0]["standard"] == 1)
                scope = orphan_scope(frappe, plan, sorted(EXPORTS), True)
                return {"before":{**rows_result(value), **scope},
                        "after_rows_sha256":sha(expected_after(value)),
                        "exports":preview_exports(frappe)}
            if mode == "export":
                verify_rows(value, plan, False)
                return export_one(frappe, plan, payload["index"])
            if mode == "classify":
                verify_rows(value, plan, False)
                orphan_scope(frappe, plan, [], True)
                for item in plan["exports"]:
                    assert_file(file_item(ROOT / item["path"])[0], item)
                frappe.db.set_value("Workspace Sidebar", sidebar["name"], "standard", 0,
                                    update_modified=False)
                after = snapshot(frappe.db, sidebar)
                verify_rows(after, plan, True)
                need(canon(expected_after(value)) == canon(after))
                scope = orphan_scope(frappe, plan, [], False)
                frappe.db.commit()
                return {**rows_result(after), **scope}
            after = mode in {"verify","after","rollback-after","rollback-current-after"}
            verify_rows(value, plan, after)
            if mode == "verify":
                for item in plan["exports"]:
                    assert_file(file_item(ROOT / item["path"])[0], item)
                expected_workspaces = []
            elif mode.startswith("rollback-current-"):
                expected_workspaces = sorted(set(EXPORTS)-existing_pinned_exports(plan))
            else:
                expected_workspaces = sorted(EXPORTS)
            scope = orphan_scope(frappe, plan, expected_workspaces, not after)
            result = {**rows_result(value), **scope}
            if mode == "after":
                result["inventory"] = package_inventory(plan)
            return result
        finally:
            frappe.db.rollback()
            frappe.destroy()
def main():
    raw = sys.stdin.buffer.read(1024*1024+1)
    need(0 < len(raw) <= 1024*1024)
    payload = json.loads(raw, object_pairs_hook=unique)
    result = run(payload)
    sys.stdout.write(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n")
if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.stderr.write("ERP metadata operation failed; reconcile original intent\n")
        raise SystemExit(1)
'''

def _stage_hash(value):
    return type(value) is str and STAGE_SHA.fullmatch(value) is not None


def _stage_exact(value, keys):
    return type(value) is dict and set(value) == set(keys)


def validate_erp_stage_plan(manifest):
    """Pure validation shared by the signed host controller and fixed guest."""
    plan = manifest.get("erp_stage") if type(manifest) is dict else None
    require(_stage_exact(plan, (
        "schema", "command_id", "site_id", "shared_sites", "source_ci_sha256",
        "backup", "rollback", "native_source_sha256", "site_config_preimages",
        "legacy_channel", "metadata_preservation",
    )), "ERP stage plan shape differs")
    release_id = manifest.get("release_id")
    require(type(release_id) is str and ID.fullmatch(release_id)
            and plan["schema"] == STAGE_SCHEMA
            and type(plan["command_id"]) is str and ID.fullmatch(plan["command_id"])
            and plan["site_id"] == STAGE_SITE
            and plan["shared_sites"] == list(STAGE_SHARED_SITES)
            and _stage_hash(plan["source_ci_sha256"]),
            "ERP stage scope or command identity differs")
    backup = plan["backup"]
    require(_stage_exact(backup, (
        "guest_path", "sha256", "created_at_unix", "max_age_seconds",
        "restore_probe_sha256", "offguest_copy_sha256",
    )) and type(backup["guest_path"]) is str
            and re.fullmatch(r"/root/orch21-site-cold-snapshot-[0-9]{8}\.tar\.zst",
                             backup["guest_path"]) is not None
            and all(_stage_hash(backup[key]) for key in (
                "sha256", "restore_probe_sha256", "offguest_copy_sha256"))
            and type(backup["created_at_unix"]) is int and backup["created_at_unix"] > 0
            and type(backup["max_age_seconds"]) is int
            and 0 < backup["max_age_seconds"] <= STAGE_MAX_AGE,
            "ERP stage current backup binding differs")
    rollback = plan["rollback"]
    require(_stage_exact(rollback, (
        "policy", "compatibility_evidence_sha256", "compatible_sites",
    )) and rollback["policy"] == "schema_compatible_images_only"
            and _stage_hash(rollback["compatibility_evidence_sha256"])
            and rollback["compatible_sites"] == list(STAGE_SHARED_SITES),
            "ERP stage schema-compatible rollback must cover both shared sites")
    for key, expected in (("native_source_sha256", STAGE_NATIVE_FILES),
                          ("site_config_preimages", STAGE_SHARED_SITES)):
        require(_stage_exact(plan[key], expected)
                and all(_stage_hash(value) for value in plan[key].values()),
                "ERP stage source/config preimage inventory differs")
    channel = plan["legacy_channel"]
    require(_stage_exact(channel, (
        "service", "unit_preimages", "files",
        "rollback_archive_path", "rollback_archive_sha256",
    )) and channel["service"] == STAGE_CHANNEL
            and _stage_exact(channel["unit_preimages"], STAGE_UNITS)
            and all(_stage_hash(value) for value in channel["unit_preimages"].values())
            and _stage_exact(channel["files"], STAGE_TARGETS)
            and channel["rollback_archive_path"] ==
                "/root/orch21-erp-stage-" + release_id + "-legacy-rollback.tar"
            and _stage_hash(channel["rollback_archive_sha256"]),
            "ERP stage legacy channel or worker-unit inventory differs")
    for role, target in STAGE_TARGETS.items():
        item = channel["files"][role]
        require(_stage_exact(item, (
            "source_path", "target_path", "preimage_sha256", "candidate_sha256",
        )) and item["source_path"] ==
                    "/root/orch21-erp-stage-" + release_id + "-" + role + ".candidate"
                and item["target_path"] == str(target)
                and _stage_hash(item["candidate_sha256"])
                and (_stage_hash(item["preimage_sha256"])
                     or role == "host_guard" and item["preimage_sha256"] is None),
                "ERP stage fixed file binding differs: " + role)
    require(channel["files"]["site_config"]["preimage_sha256"] ==
            plan["site_config_preimages"][STAGE_SITE],
            "ERP stage site-config preimages disagree")
    _stage_validate_metadata(manifest, plan["metadata_preservation"])
    return plan


def _stage_regular(path, *, uid=None, modes=None, limit=2 * 1024 * 1024):
    """Read one exact non-linked file without following mutable path aliases."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "ERP stage artifact path is not canonical")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and 0 < info.st_size <= limit
            and (uid is None or info.st_uid == uid)
            and (modes is None or stat.S_IMODE(info.st_mode) in modes),
            "ERP stage file custody differs")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        raw = b""
        while len(raw) <= limit:
            block = os.read(fd, min(65536, limit + 1 - len(raw)))
            if not block:
                break
            raw += block
        after = os.fstat(fd)
        require(len(raw) == info.st_size
                and all(getattr(before, field) == getattr(after, field)
                        == getattr(info, field)
                        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
                "ERP stage file changed during read")
        return raw, info
    finally:
        os.close(fd)


def _stage_private_sha(path):
    """Large backup hash with custody and before/after identity checks."""
    path = Path(path)
    require(path.parent == Path("/root") and path.resolve(strict=True) == path,
            "ERP stage private artifact path changed")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
            and info.st_size > 0, "ERP stage private artifact custody changed")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        result = hashlib.sha256()
        while True:
            data = os.read(fd, 1024 * 1024)
            if not data:
                break
            result.update(data)
        after = os.fstat(fd)
        require(all(getattr(info, key) == getattr(before, key) == getattr(after, key)
                    for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
                "ERP stage private artifact changed during read")
        return result.hexdigest()
    finally:
        os.close(fd)


def _stage_run(argv, *, timeout=60, check=True, input_bytes=None):
    """Fixed argv, bounded stdin/output; timeout leaves remote effects unknown."""
    import selectors
    import time
    require(input_bytes is None or type(input_bytes) is bytes and len(input_bytes) <= 1024 * 1024,
            "ERP stage command input exceeds its finite bound")
    process = subprocess.Popen(argv, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    selector = selectors.DefaultSelector()
    output = {"stdout": bytearray(), "stderr": bytearray()}
    offset = 0
    deadline = time.monotonic() + timeout
    try:
        for label, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, label)
        if process.stdin is not None:
            if input_bytes:
                os.set_blocking(process.stdin.fileno(), False)
                selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
            else:
                process.stdin.close()
        while selector.get_map():
            remaining = deadline - time.monotonic()
            require(remaining > 0, "ERP stage command outcome is unknown: timeout")
            for key, _ in selector.select(min(remaining, 1)):
                if key.data == "stdin":
                    sent = os.write(key.fileobj.fileno(), input_bytes[offset:offset + 65536])
                    require(sent > 0, "ERP stage command input was incomplete")
                    offset += sent
                    if offset == len(input_bytes):
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    continue
                block = os.read(key.fileobj.fileno(), 65536)
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                output[key.data].extend(block)
                require(sum(len(value) for value in output.values()) <= STAGE_MAX_OUTPUT,
                        "ERP stage command outcome is unknown: output limit")
        code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        require(input_bytes is None or offset == len(input_bytes),
                "ERP stage command input was incomplete")
        require(not check or code == 0, "ERP stage command outcome is unknown")
        return {"returncode": code, "stdout": bytes(output["stdout"]),
                "stderr": bytes(output["stderr"])}
    finally:
        selector.close()
        if process.poll() is None:
            process.kill()
            process.wait()
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None and not pipe.closed:
                pipe.close()


def _stage_unit_state(unit):
    require(unit in STAGE_UNITS + ("abit-erp-agentic-channel-v2.service",),
            "ERP stage unit is outside the fixed scope")
    result = _stage_run(["/usr/bin/systemctl", "is-active", unit], check=False)
    value = result["stdout"].decode("utf-8").strip()
    require(not result["stderr"] and value in ("active", "inactive")
            and result["returncode"] == (0 if value == "active" else 3),
            "ERP stage unit state is unavailable")
    return value



def _stage_supervised_unit(unit, raw):
    """Recognize only the observed existing supervisor run/stop contract."""
    if unit not in STAGE_RQ_UNITS or str(STAGE_RQ_SUPERVISOR).encode() not in raw:
        return False
    mode = unit.removeprefix("erp-abit-queue-").removesuffix(".service")
    text = raw.decode("utf-8")
    lines = text.splitlines()
    expected = (
        "User=codex",
        "WorkingDirectory=/home/codex/erp-abit-worker-recovery",
        "ExecStart=/usr/bin/python3 " + str(STAGE_RQ_SUPERVISOR) + " run " + mode,
        "ExecStop=/usr/bin/python3 " + str(STAGE_RQ_SUPERVISOR) + " stop " + mode,
    )
    require(all(lines.count(line) == 1 for line in expected)
            and text.count(str(STAGE_RQ_SUPERVISOR)) == 2,
            "ERP stage existing worker supervisor command differs")
    return True


def _stage_supervisor_readback(units):
    supervised = [_stage_supervised_unit(unit, units[unit][0]) for unit in STAGE_RQ_UNITS]
    if not any(supervised):
        return None
    require(all(supervised), "ERP stage existing worker supervisor inventory is mixed")
    raw, info = _stage_regular(STAGE_RQ_SUPERVISOR, uid=1000, modes={0o700}, limit=65536)
    require(hashlib.sha256(raw).hexdigest() == STAGE_RQ_SUPERVISOR_SHA256
            and info.st_gid == 1001,
            "ERP stage existing name-bound worker supervisor changed")
    return {"path": str(STAGE_RQ_SUPERVISOR), "sha256": STAGE_RQ_SUPERVISOR_SHA256,
            "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode)}


def _stage_unit_files(plan):
    result = {}
    for unit in STAGE_UNITS:
        path = STAGE_UNIT_DIR / unit
        raw, info = _stage_regular(path, uid=0, modes={0o600, 0o644}, limit=32768)
        require(hashlib.sha256(raw).hexdigest() ==
                plan["legacy_channel"]["unit_preimages"][unit],
                "ERP stage original worker/channel unit changed")
        live = _stage_run([
            "/usr/bin/systemctl", "show", "-p", "FragmentPath", "-p", "DropInPaths",
            "--no-pager", unit,
        ])
        fields = dict(line.split("=", 1) for line in
                      live["stdout"].decode().splitlines() if "=" in line)
        require(not live["stderr"] and fields ==
                {"FragmentPath": str(path), "DropInPaths": ""},
                "ERP stage effective unit has an unreviewed drop-in")
        result[unit] = (raw, info)
    _stage_supervisor_readback(result)
    return result


def _stage_redis(api, argv):
    identity = api.inspect_container(NAMES["redis_queue"])["Id"]
    result = _stage_run(["/usr/bin/docker", "exec", identity, "redis-cli", "--raw", *argv])
    require(not result["stderr"], "ERP stage queue readback failed")
    return result["stdout"].decode("utf-8").strip()


def _stage_queues(api, *, require_workers=True):
    """Observe work separately from RQ 2.6.1's expiring first-seen metadata."""
    import math
    lengths, states, active = {}, {}, {}
    first_seen, expired_metadata, unstable = {}, [], []
    for pattern in ("rq:queue:*", "rq:wip:*", "rq:started:*", "rq:worker:*"):
        keys = _stage_redis(api, ["--scan", "--pattern", pattern]).splitlines()
        require(len(keys) <= 4096 and len(set(keys)) == len(keys),
                "ERP stage queue inventory is unbounded")
        for key in keys:
            require(key.startswith(pattern[:-1]) and 0 < len(key) <= 512,
                    "ERP stage queue key differs")
            if pattern == "rq:worker:*":
                state = _stage_redis(api, ["HGET", key, "state"])
                job = _stage_redis(api, ["HGET", key, "current_job"])
                states[key] = state
                if job:
                    active[key] = 1
            else:
                kind = _stage_redis(api, ["TYPE", key])
                metadata_key = (pattern == "rq:queue:*" and re.fullmatch(
                    r"rq:queue:.+:intermediate:first_seen:.+", key) is not None)
                if metadata_key:
                    # Installed RQ IntermediateQueue.set_first_seen stores a
                    # Unix float timestamp with NX and a 24-hour expiry. It is
                    # not a work item; the separate :intermediate list is.
                    if kind == "none":
                        expired_metadata.append(key)
                        continue
                    require(kind == "string",
                            "ERP stage intermediate metadata type differs")
                    value = _stage_redis(api, ["GET", key])
                    ttl = _stage_redis(api, ["PTTL", key])
                    if not value or ttl == "-2":
                        # GET/PTTL may cross legitimate expiry. Only an actual
                        # absence confirms it; a changed/recreated key is held.
                        require(_stage_redis(api, ["TYPE", key]) == "none",
                                "ERP stage intermediate metadata changed during read")
                        expired_metadata.append(key)
                        continue
                    require(len(value) <= 64 and ttl.isdigit()
                            and 0 < int(ttl) <= 86400000,
                            "ERP stage intermediate metadata expiry differs")
                    try:
                        timestamp = float(value)
                    except (ValueError, OverflowError) as exc:
                        raise RuntimeError(
                            "ERP stage intermediate metadata timestamp differs") from exc
                    require(math.isfinite(timestamp) and timestamp > 0,
                            "ERP stage intermediate metadata timestamp differs")
                    first_seen[key] = {"first_seen_unix": timestamp, "pttl_ms": int(ttl)}
                    continue
                if kind == "none":
                    # A last job can move to a newly created intermediate list
                    # after SCAN. Absence of the old work key is not idle proof.
                    unstable.append(key)
                    continue
                require(kind in ("list", "zset"), "ERP stage queue key type differs")
                size = _stage_redis(api, ["LLEN" if kind == "list" else "ZCARD", key])
                require(size.isdigit(), "ERP stage queue length differs")
                lengths[key] = int(size)
                if lengths[key] == 0:
                    # Redis removes empty lists/zsets. A zero after TYPE can
                    # therefore be the same in-transit disappearance race.
                    unstable.append(key)
    idle = (not unstable and all(value == 0 for value in lengths.values())
            and all(value == "idle" for value in states.values()) and not active
            and (bool(states) or not require_workers))
    return {"idle": idle, "queue_lengths": lengths, "worker_states": states,
            "inflight_count": sum(active.values()),
            "queued_jobs": sum(lengths.values()),
            "intermediate_first_seen": first_seen,
            "expired_metadata_keys": sorted(expired_metadata),
            "unstable_keys": sorted(unstable)}


def _stage_file_inputs(plan):
    result = {}
    for role, item in plan["legacy_channel"]["files"].items():
        candidate, _ = _stage_regular(item["source_path"], uid=0, modes={0o600})
        require(hashlib.sha256(candidate).hexdigest() == item["candidate_sha256"],
                "ERP stage candidate file changed: " + role)
        target = Path(item["target_path"])
        if item["preimage_sha256"] is None:
            require(role == "host_guard" and not target.exists() and not target.is_symlink(),
                    "ERP stage new guard target already exists")
            old, info = None, None
        else:
            old, info = _stage_regular(target, uid=1000 if role != "host_guard" else 0,
                                       modes={0o600, 0o644})
            require(hashlib.sha256(old).hexdigest() == item["preimage_sha256"],
                    "ERP stage runtime preimage changed: " + role)
        result[role] = (candidate, old, info)

    # Only the reviewed governance queue registration may change site settings.
    # Database credentials, connection details and unrelated queues are retained.
    old_config = json.loads(result["site_config"][1], object_pairs_hook=_stage_unique)
    new_config = json.loads(result["site_config"][0], object_pairs_hook=_stage_unique)
    require(type(old_config) is dict and type(new_config) is dict
            and {k: v for k, v in old_config.items() if k != "workers"} ==
                {k: v for k, v in new_config.items() if k != "workers"},
            "ERP stage site-config candidate changes unrelated settings")
    old_workers = old_config.get("workers", {})
    new_workers = new_config.get("workers")
    require(type(old_workers) is dict and type(new_workers) is dict
            and {k: v for k, v in old_workers.items() if k != "agentic-governance"} ==
                {k: v for k, v in new_workers.items() if k != "agentic-governance"}
            and type(new_workers.get("agentic-governance")) is dict
            and set(new_workers["agentic-governance"]) == {"timeout"}
            and type(new_workers["agentic-governance"]["timeout"]) is int
            and new_workers["agentic-governance"]["timeout"] >= 600,
            "ERP stage queue config changes unrelated workers or lacks a valid timeout")
    return result


def _stage_config_inputs(plan):
    result = {}
    for site in STAGE_SHARED_SITES:
        path = STAGE_SITES / site / "site_config.json"
        raw, info = _stage_regular(path, uid=1000, modes={0o600, 0o644})
        require(hashlib.sha256(raw).hexdigest() == plan["site_config_preimages"][site],
                "ERP stage shared site configuration changed")
        config = json.loads(raw, object_pairs_hook=_stage_unique)
        require(type(config) is dict and config.get("maintenance_mode", 0) in (0, False)
                and type(config.get("pause_scheduler", 0)) in (int, bool)
                and config.get("pause_scheduler", 0) in (0, 1),
                "ERP stage site is already owned by another maintenance operation")
        result[site] = (raw, info)
    return result


def _stage_unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate key in ERP stage evidence")
        result[key] = value
    return result


def _stage_fenced_config(raw):
    value = json.loads(raw, object_pairs_hook=_stage_unique)
    require(type(value) is dict, "ERP stage site configuration differs")
    return canonical({**value, "maintenance_mode": 1, "pause_scheduler": 1}) + b"\n"


def _stage_open_parent(path):
    """Anchor every path component with openat/O_NOFOLLOW, including writable site dirs."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts,
            "ERP stage target path is not absolute")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parent.parts[1:]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                dir_fd=fd)
            os.close(fd)
            fd = following
        return fd
    except BaseException:
        os.close(fd)
        raise


def _stage_target_write(path, raw, *, uid, gid, mode, expected_sha=None, absent=False):
    path = Path(path)
    directory = _stage_open_parent(path)
    temp = path.name + ".orch21-stage-" + str(os.getpid())
    temp_created = False

    def read_current():
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == uid and 0 < info.st_size <= 2 * 1024 * 1024,
                    "ERP stage target custody changed")
            value = b""
            while len(value) <= 2 * 1024 * 1024:
                block = os.read(fd, 65536)
                if not block:
                    break
                value += block
            after = os.fstat(fd)
            require(len(value) == info.st_size
                    and all(getattr(info, key) == getattr(after, key)
                            for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns")),
                    "ERP stage target changed during read")
            return hashlib.sha256(value).hexdigest(), info
        finally:
            os.close(fd)

    try:
        original = None
        if absent:
            try:
                os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise RuntimeError("ERP stage target already exists")
        else:
            current_sha, original = read_current()
            require(expected_sha is not None and current_sha == expected_sha,
                    "ERP stage file changed before atomic replacement")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        temp_created = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if absent:
            # linkat is exclusive for a new target; a raced-in path is never
            # overwritten. Both names are within the already anchored directory.
            os.link(temp, path.name, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
            os.unlink(temp, dir_fd=directory)
            temp_created = False
        else:
            current_sha, observed = read_current()
            require(current_sha == expected_sha
                    and (observed.st_dev, observed.st_ino) ==
                        (original.st_dev, original.st_ino),
                    "ERP stage file drifted before rename")
            os.replace(temp, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            temp_created = False
        os.fsync(directory)
    finally:
        if temp_created:
            os.unlink(temp, dir_fd=directory)
        os.close(directory)


def _stage_private_write(path, raw):
    require(Path(path).parent == Path("/root"), "ERP stage evidence path differs")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    dfd = os.open("/root", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _stage_paths(manifest):
    prefix = "/root/orch21-erp-" + manifest["release_id"]
    return Path(prefix + "-stage.intent.json"), Path(prefix + "-install.intent.json")


def _stage_base_detail(manifest, plan):
    return {"command_id": plan["command_id"], "site_id": STAGE_SITE,
            "source_commit": manifest["source_commit"], "plan_sha256": digest(plan),
            "v2_activation_performed": False, "database_rollback_performed": False}


def stage_preflight(api, manifest, manifest_sha, command_sha):
    import time
    plan = validate_erp_stage_plan(manifest)
    now = int(time.time())
    backup = plan["backup"]
    require(backup["created_at_unix"] <= now + 30
            and backup["created_at_unix"] >= now - backup["max_age_seconds"],
            "ERP stage stopped-writer backup is stale or future-dated")
    require(_stage_private_sha(backup["guest_path"]) == backup["sha256"]
            and _stage_private_sha(plan["legacy_channel"]["rollback_archive_path"])
                == plan["legacy_channel"]["rollback_archive_sha256"],
            "ERP stage backup or legacy rollback bytes changed")
    require(all(not path.exists() and not path.is_symlink()
                for path in _stage_paths(manifest)),
            "ERP stage original intent already exists; read-only reconciliation required")
    before = inventory(api)
    before_sha = check_preimage(manifest, before)
    images = check_images(api, manifest)
    check_mtls_files(manifest)
    for role in APP_ROLES:
        original = api.inspect_container(NAMES[role])
        validate_original_mount_sources(original)
        _stage_expected_config(original["Config"], plan)
    units = _stage_unit_files(plan)
    for unit, (raw, _) in units.items():
        _stage_render_unit(unit, raw, manifest["containers"]["backend"]["id"], "0" * 64)
    _stage_file_inputs(plan)
    _stage_config_inputs(plan)
    require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS)
            and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage original workers or v2 hold state differs")
    metadata_before = _stage_metadata_call(manifest["containers"]["backend"]["id"], manifest, "before")
    _stage_metadata_rows(metadata_before, plan["metadata_preservation"], after=False)
    queues = _stage_queues(api)
    detail = {**_stage_base_detail(manifest, plan), "status": "ready", "ready": True,
              "mutation_performed": False, "intent_phase": "absent",
              "intent_sha256": None, "queues": queues, "drain_required": not queues["idle"],
              "metadata_preservation": {"status": "ready", "mutation_performed": False,
                  "plan_sha256": digest(plan["metadata_preservation"]),
                  "before_rows_sha256": metadata_before["rows_sha256"], "protected_row_count": 79,
                  "orphan_scope_verified": True}}
    return receipt("stage-preflight", manifest, manifest_sha, command_sha,
                   before_sha, before, images, journal={"erp_stage": detail})


def _stage_metadata_call(backend_id, manifest, mode, **fields):
    plan = validate_erp_stage_plan(manifest)["metadata_preservation"]
    require(mode in {"before", "source", "export", "classify", "verify", "cleanup",
                     "cleanup-directories", "after", "rollback-before", "rollback-after", "observe",
                     "rollback-current-before", "rollback-current-after"},
            "ERP metadata operation is outside the signed finite lifecycle")
    payload = {"plan": plan, "mode": mode, **fields}
    argv = ["/usr/bin/docker", "exec", "-i", "--user", "frappe", "--workdir",
            "/home/frappe/frappe-bench/sites", backend_id,
            "/home/frappe/frappe-bench/env/bin/python", "-B", "-c", _STAGE_METADATA_PROGRAM]
    result = _stage_run(argv, timeout=120, input_bytes=canonical(payload))
    value = json.loads(result["stdout"], object_pairs_hook=_stage_unique)
    require(type(value) is dict, "ERP metadata readback is not an object")
    return value


def _stage_metadata_rows(value, plan, *, after):
    import base64
    require(type(value) is dict
            and value.get("rows_sha256") == plan["after_rows_sha256" if after else "before_rows_sha256"]
            and value.get("protected_row_count") == 79
            and value.get("row_counts") == STAGE_METADATA_COUNTS
            and value.get("orphan_scope_verified") is True
            and _stage_hash(value.get("orphan_set_sha256"))
            and type(value.get("snapshot_b64")) is str,
            "ERP metadata protected rows differ")
    raw = base64.b64decode(value["snapshot_b64"], validate=True)
    require(0 < len(raw) <= 196608
            and hashlib.sha256(raw).hexdigest() == value["rows_sha256"],
            "ERP metadata private preimage bytes differ")
    rows = json.loads(raw, object_pairs_hook=_stage_unique)
    require(_stage_exact(rows, STAGE_METADATA_COUNTS)
            and all(type(rows[key]) is list and len(rows[key]) == count
                    for key, count in STAGE_METADATA_COUNTS.items()),
            "ERP metadata protected row inventory differs")
    return raw


def _stage_metadata_inventory(value, plan):
    require(type(value) is dict
            and value.get("source_inventory_sha256") == digest(plan["source_inventory"])
            and value.get("source_file_count") == value.get("observed_file_count") == 269
            and value.get("temporary_export_count") == 0
            and value.get("compiled_cache_count") == 0
            and value.get("cache_policy") == "forbid",
            "ERP metadata full source inventory differs")
    return value


def _stage_metadata_prepare(backend_id, manifest, current, effect, prefix):
    import base64
    plan = manifest["erp_stage"]["metadata_preservation"]
    metadata = current["metadata_preservation"]
    _stage_metadata_inventory(_stage_metadata_call(backend_id, manifest, "source"), plan)
    # This second protected-row check is under the producer/site fence, directly
    # before native exports; preflight alone cannot authorize stale live bytes.
    before = _stage_metadata_call(backend_id, manifest, "before")
    before_raw = _stage_metadata_rows(before, plan, after=False)
    effect("save-metadata-preimage",
           lambda: _stage_private_write(prefix + "metadata.before.json", before_raw))
    metadata["before_rows_sha256"] = plan["before_rows_sha256"]
    metadata["phase"] = "exporting"
    for index, pin in enumerate(plan["exports"]):
        value = effect("metadata-export:" + str(index),
                       lambda i=index: _stage_metadata_call(backend_id, manifest, "export", index=i))
        require(value.get("native_import_skipped") is True
                and value.get("native_file_map_verified") is True
                and type(value.get("file")) is dict
                and all(value["file"].get(key) == pin[key]
                        for key in ("path", "sha256", "bytes", "uid", "gid", "mode")),
                "ERP metadata native export proof differs")
        raw = base64.b64decode(value["file_b64"], validate=True)
        require(len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"],
                "ERP metadata native export bytes differ")
        effect("save-metadata-export:" + str(index),
               lambda i=index, b=raw: _stage_private_write(prefix + "metadata.export-" + str(i) + ".json", b))
        metadata["exports"][str(index)] = {"sha256": pin["sha256"], "native_import_skipped": True}
        for row in value.get("created_directories", []):
            require(type(row) is dict and set(row) == {"path", "uid", "gid", "mode"}
                    and row["path"] in {"workspace", *(str(Path(p).parent)
                                                       for p in STAGE_METADATA_EXPORTS.values())}
                    and row["uid"] == row["gid"] == 1000
                    and type(row["mode"]) is int and row["mode"] in {0o755, 0o775},
                    "ERP metadata created-directory custody differs")
            require(not any(existing["path"] == row["path"]
                            for existing in metadata["created_directories"]),
                    "ERP metadata created-directory receipt was repeated")
            metadata["created_directories"].append(row)
    corrected = effect("metadata-classify-sidebar",
                       lambda: _stage_metadata_call(backend_id, manifest, "classify"))
    after_raw = _stage_metadata_rows(corrected, plan, after=True)
    metadata["classification_applied"] = True
    metadata["phase"] = "prepared_for_migration"
    effect("save-metadata-classification",
           lambda: _stage_private_write(prefix + "metadata.classified.json", after_raw))
    ready = _stage_metadata_call(backend_id, manifest, "verify")
    _stage_metadata_rows(ready, plan, after=True)
    require(ready.get("prospective_deletion_count") == 0,
            "ERP metadata unreviewed orphan deletion remains before migration")
    proof = {key: ready[key] for key in (
        "orphan_scope_verified", "orphan_set_sha256", "prospective_deletion_count",
        "cleanup_source_sha256")}
    metadata["pre_migration_orphan_scope_verified"] = True
    metadata["pre_migration_orphan_set_sha256"] = proof["orphan_set_sha256"]
    metadata["orphan_proof_sha256"] = digest(proof)
    effect("save-metadata-orphan-proof",
           lambda: _stage_private_write(prefix + "metadata.orphan-proof.json", canonical(proof)))


def _stage_metadata_finish(backend_id, manifest, current, effect, prefix):
    plan = manifest["erp_stage"]["metadata_preservation"]
    metadata = current["metadata_preservation"]
    verified = _stage_metadata_call(backend_id, manifest, "verify")
    after_raw = _stage_metadata_rows(verified, plan, after=True)
    effect("save-metadata-after",
           lambda: _stage_private_write(prefix + "metadata.after.json", after_raw))
    metadata["phase"] = "verified_before_cleanup"
    for index, pin in enumerate(plan["exports"]):
        require(_stage_private_sha(prefix + "metadata.export-" + str(index) + ".json") ==
                pin["sha256"], "ERP metadata private native export copy differs")
        result = effect("metadata-cleanup:" + str(index),
                        lambda i=index: _stage_metadata_call(backend_id, manifest, "cleanup", index=i))
        require(result.get("removed") is True and result.get("verified_sha256") == pin["sha256"],
                "ERP metadata transient export cleanup differs")
    effect("metadata-cleanup-directories",
           lambda: _stage_metadata_call(backend_id, manifest, "cleanup-directories",
                                       directories=metadata["created_directories"]))
    observed = _stage_metadata_call(backend_id, manifest, "after")
    _stage_metadata_rows(observed, plan, after=True)
    _stage_metadata_inventory(observed.get("inventory"), plan)
    metadata["phase"] = "verified"
    metadata["after_rows_sha256"] = plan["after_rows_sha256"]
    metadata["temporary_exports_removed"] = True
    metadata["runtime_source_inventory_verified"] = True


def _stage_metadata_completed(backend_id, manifest, intent):
    plan = manifest["erp_stage"]["metadata_preservation"]
    metadata = intent.get("metadata_preservation")
    require(type(metadata) is dict and metadata.get("phase") == "verified"
            and metadata.get("classification_applied") is True
            and metadata.get("temporary_exports_removed") is True
            and metadata.get("runtime_source_inventory_verified") is True
            and metadata.get("pre_migration_orphan_scope_verified") is True
            and _stage_hash(metadata.get("pre_migration_orphan_set_sha256"))
            and _stage_hash(metadata.get("orphan_proof_sha256"))
            and set(metadata.get("exports", {})) == {str(i) for i in range(5)},
            "ERP metadata original preservation outcome is not verified")
    prefix = "/root/orch21-erp-stage-" + manifest["release_id"] + "-"
    require(_stage_private_sha(prefix + "metadata.before.json") == plan["before_rows_sha256"]
            and _stage_private_sha(prefix + "metadata.after.json") == plan["after_rows_sha256"]
            and _stage_private_sha(prefix + "metadata.orphan-proof.json") == metadata["orphan_proof_sha256"],
            "ERP metadata private preservation evidence drifted")
    for index, pin in enumerate(plan["exports"]):
        require(metadata["exports"][str(index)] ==
                {"sha256": pin["sha256"], "native_import_skipped": True}
                and _stage_private_sha(prefix + "metadata.export-" + str(index) + ".json") == pin["sha256"],
                "ERP metadata retained export evidence drifted")
    observed = _stage_metadata_call(backend_id, manifest, "after")
    _stage_metadata_rows(observed, plan, after=True)
    _stage_metadata_inventory(observed.get("inventory"), plan)
    return {"status": "verified", "plan_sha256": digest(plan),
            "before_rows_sha256": plan["before_rows_sha256"],
            "after_rows_sha256": plan["after_rows_sha256"],
            "protected_row_count": 79, "export_files_verified": True,
            "temporary_exports_removed": True, "runtime_source_inventory_verified": True,
            "source_inventory_sha256": digest(plan["source_inventory"]),
            "sidebar_classification_retained": True, "orphan_scope_verified": True}



def _stage_metadata_classification_retained(manifest, original):
    metadata = original.get("metadata_preservation") or {}
    if metadata.get("classification_applied") is True:
        return True
    if original.get("phase") != "after:metadata-classify-sidebar":
        return False
    # effect() has durably acknowledged the successful helper before the caller
    # records its returned state. This exact crash window is known, not a retry.
    expected = {str(index): {"sha256": item["sha256"], "native_import_skipped": True}
                for index, item in enumerate(manifest["erp_stage"]["metadata_preservation"]["exports"])}
    require(metadata.get("classification_applied") is False
            and metadata.get("phase") == "exporting"
            and metadata.get("exports") == expected
            and original.get("migration") is None,
            "ERP metadata classification acknowledgement is not the exact known window")
    return True


def _stage_metadata_rollback_readback(backend_id, manifest, original, *, candidate=False):
    plan = manifest["erp_stage"]["metadata_preservation"]
    metadata = original.get("metadata_preservation") or {}
    retained = _stage_metadata_classification_retained(manifest, original)
    mode = ("rollback-current-after" if retained else "rollback-current-before") if candidate else (
        "rollback-after" if retained else "rollback-before")
    observed = _stage_metadata_call(backend_id, manifest, mode)
    _stage_metadata_rows(observed, plan, after=retained)
    return {"status": "verified", "plan_sha256": digest(plan),
            "observed_rows_sha256": plan["after_rows_sha256" if retained else "before_rows_sha256"],
            "protected_row_count": 79, "protected_rows_verified": True,
            "sidebar_classification_retained": retained, "orphan_scope_verified": True}


def _stage_render_unit(unit, original, old_id, new_id):
    text = original.decode("utf-8")
    require(text.count("[Service]") == 1 and "ExecStart=" in text,
            "ERP stage worker unit shape differs")
    if _stage_supervised_unit(unit, original):
        require(old_id not in text, "ERP stage name-bound worker unexpectedly pins an old ID")
        return original
    for line in text.splitlines():
        if old_id in line:
            require(line.startswith(("ExecStart=", "ExecStop=", "ExecStartPre=")),
                    "ERP stage old backend occurs outside fixed command fields")
    if unit == STAGE_CHANNEL:
        old_pre = ("ExecStartPre=/usr/bin/python3 "
                   "/usr/local/libexec/abit-erp-agentic-channel/host_guard.py")
        new_pre = ("ExecStartPre=/usr/bin/python3 -B "
                   + str(STAGE_TARGETS["host_guard"]))
        require(text.count(old_pre) == 1 and text.count(old_id) == 2,
                "ERP stage original v1 channel command differs")
        text = text.replace(old_pre, new_pre)
    elif old_id not in text:
        # An existing fixed backend name may be retained; never accept an
        # unrelated container or shell-chosen runtime as a worker substitute.
        require("erpnext-abit-backend-1" in text
                and "/usr/bin/docker exec " in text,
                "ERP stage worker is not bound to the approved backend")
    changed = text.replace(old_id, new_id)
    require(old_id not in changed and
            ("erpnext-abit-backend-1" in changed or new_id in changed),
            "ERP stage rendered worker backend differs")
    return changed.encode()


_STAGE_NATIVE_PROBE = r'''
import hashlib,json,time
from pathlib import Path
import frappe,abit_ai_assistant
from frappe.utils.background_jobs import get_queue,get_queues_timeout,generate_qname
from rq.utils import utcparse
site="erp.abit.ai"
frappe.init(site=site,sites_path="/home/frappe/frappe-bench/sites")
frappe.connect()
try:
    root=Path(abit_ai_assistant.__file__).resolve().parent
    files={name:hashlib.sha256((root/name).read_bytes()).hexdigest()
           for name in ("agentic_control.py","agentic_assignment_trigger.py","hooks.py")}
    workers=frappe.conf.get("workers") or {}
    configured=(workers.get("agentic-governance") or {}).get("timeout")
    effective=get_queues_timeout().get("agentic-governance")
    q=get_queue("agentic-governance")
    now=int(time.time()); serving=[]
    keys=q.connection.smembers("rq:workers")
    if len(keys)>1024:raise ValueError("WORKER_REGISTRY_LIMIT")
    for key in sorted(keys):
        if not isinstance(key,bytes) or not key.startswith(b"rq:worker:") or len(key)>512:
            raise ValueError("WORKER_REGISTRY_IDENTITY")
        # RQ Worker.all() removes stale registrations. These direct Redis reads
        # deliberately preserve every missing/stale registry entry.
        raw=q.connection.hgetall(key)
        if not raw:continue
        if len(raw)>64 or sum(len(k)+len(v) for k,v in raw.items())>32768:
            raise ValueError("WORKER_READBACK_LIMIT")
        names=raw.get(b"queues",b"").decode().split(",")
        heartbeat=raw.get(b"last_heartbeat",b"").decode()
        stamp=int(utcparse(heartbeat).timestamp()) if heartbeat else 0
        if generate_qname("agentic-governance") in names and now-120<=stamp<=now+30:
            serving.append({"name":key.decode(),"queues":names,"heartbeat":stamp})
    metadata=all(frappe.db.exists("DocType",name) for name in
                 ("AI Governance Record","AI Project Agent Binding","AI Project SRS Revision"))
    print(json.dumps({"site_id":str(frappe.local.site),"source_sha256":files,
        "app_installed":"abit_ai_assistant" in frappe.get_installed_apps(),
        "metadata_ready":metadata,"queue_name":str(q.name),
        "expected_queue_name":generate_qname("agentic-governance"),
        "queue_timeout_seconds":configured,"effective_timeout_seconds":effective,
        "worker_count":len(serving),"workers":serving,"observed_at_unix":now},
        sort_keys=True))
finally:
    frappe.db.rollback()
    frappe.destroy()
'''


class _StageWorkerPending(RuntimeError):
    pass


def _stage_native_readback(backend_id, manifest, *, require_worker):
    plan = validate_erp_stage_plan(manifest)
    result = _stage_run([
        "/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
        "/home/frappe/frappe-bench/sites", backend_id,
        "/home/frappe/frappe-bench/env/bin/python", "-B", "-c", _STAGE_NATIVE_PROBE,
    ], timeout=90)
    require(not result["stderr"], "ERP stage native readback emitted diagnostics")
    value = json.loads(result["stdout"], object_pairs_hook=_stage_unique)
    require(type(value) is dict and value.get("site_id") == STAGE_SITE
            and value.get("source_sha256") == plan["native_source_sha256"]
            and value.get("app_installed") is True and value.get("metadata_ready") is True
            and type(value.get("queue_timeout_seconds")) is int
            and value["queue_timeout_seconds"] >= 600
            and value.get("effective_timeout_seconds") == value["queue_timeout_seconds"]
            and value.get("queue_name") == value.get("expected_queue_name")
            and type(value.get("worker_count")) is int
            and value["worker_count"] >= 0,
            "ERP stage native dependency, source or worker readback differs")
    if require_worker and value["worker_count"] == 0:
        raise _StageWorkerPending("ERP governance worker heartbeat is not ready")
    require(require_worker or value["worker_count"] == 0,
            "ERP governance worker escaped the migration fence")
    return value



def _stage_wait_worker(backend_id, manifest):
    """Bounded read-only heartbeat warmup; the start command is never repeated."""
    import time
    deadline = time.monotonic() + 45
    while True:
        try:
            return _stage_native_readback(backend_id, manifest, require_worker=True)
        except _StageWorkerPending:
            require(time.monotonic() < deadline,
                    "ERP governance worker heartbeat unavailable after original start")
            time.sleep(1)



_STAGE_HTTP_QUEUE_PROBE = r'''
import hashlib,json,os,re,stat,sys
from pathlib import Path
import urllib.request,urllib.error
BASE=Path("/home/frappe/frappe-bench/sites/erp.abit.ai/private/agentic-governance")
def private(name):
    path=BASE/name
    if path.resolve()!=path:raise ValueError("PRIVATE_PROFILE_PATH")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1 or not 0<info.st_size<=16384:
            raise ValueError("PRIVATE_PROFILE_CUSTODY")
        raw=os.read(fd,16385)
        after=os.fstat(fd)
        if len(raw)!=info.st_size or any(getattr(info,k)!=getattr(after,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns")):
            raise ValueError("PRIVATE_PROFILE_CHANGED")
        return json.loads(raw)
    finally:os.close(fd)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):return None
try:
    if os.geteuid()!=1000:raise ValueError("NATIVE_USER")
    expected={"bridge_id":"erp-abit-ai-agentic-v1-20261114","local_base":"http://127.0.0.1:8000",
        "native_token_file":str(BASE/"api-credentials.json"),"control_token_file":str(BASE/"control-token"),
        "site":"erp.abit.ai","service_user":"ai-developer@abitcons.com"}
    if private("channel-client-config.json")!=expected:raise ValueError("FIXED_PROFILE")
    value=private("api-credentials.json")
    if not isinstance(value,dict) or set(value)!={"schema_version","erp_user","api_key","api_secret"} or type(value["schema_version"]) is not int or value["schema_version"]!=1 or value["erp_user"]!="ai-developer@abitcons.com" or any(type(value[k]) is not str or re.fullmatch(r"[A-Za-z0-9_-]{8,256}",value[k]) is None for k in ("api_key","api_secret")):
        raise ValueError("NATIVE_API_IDENTITY")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    url="http://127.0.0.1:8000/api/method/abit_ai_assistant.agentic_control.governance_queue_request_readback?expected_site_id=erp.abit.ai"
    request=urllib.request.Request(url,method="GET",headers={
        "Authorization":"token "+value["api_key"]+":"+value["api_secret"],
        "Host":"erp.abit.ai","Accept":"application/json"})
    try:
        response=opener.open(request,timeout=10)
    except urllib.error.HTTPError as error:
        if error.code==503:
            print(json.dumps({"ready":False,"status_code":503}));sys.exit(0)
        raise ValueError("AUTHENTICATED_READBACK_REJECTED") from None
    with response:
        if response.status!=200:raise ValueError("HTTP_STATUS")
        raw=response.read(16385)
    if len(raw)>16384:raise ValueError("HTTP_LIMIT")
    result=json.loads(raw)
    message=result.get("message") if isinstance(result,dict) else None
    if not isinstance(message,dict) or set(message)!={"site_id","queue_name","queue_timeout_seconds","observed_at_unix"}:
        raise ValueError("HTTP_SCHEMA")
    if message["site_id"]!="erp.abit.ai" or message["queue_name"]!="agentic-governance" or type(message["queue_timeout_seconds"]) is not int or message["queue_timeout_seconds"]<600 or type(message["observed_at_unix"]) is not int:
        raise ValueError("HTTP_IDENTITY")
    print(json.dumps({**message,"ready":True,"authenticated_request":True,
                      "response_sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True))
except Exception as error:
    print(json.dumps({"ready":False,"error_type":type(error).__name__},sort_keys=True))
    sys.exit(78)
'''


def _stage_http_queue_readback(backend_id, native):
    """Only bounded authenticated GETs; never enqueues, signs in or writes ERP."""
    import time
    deadline = time.monotonic() + 45
    while True:
        result = _stage_run([
            "/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
            "/home/frappe/frappe-bench", backend_id,
            "/home/frappe/frappe-bench/env/bin/python", "-B", "-c", _STAGE_HTTP_QUEUE_PROBE,
        ], timeout=20)
        require(not result["stderr"], "ERP serving HTTP readback emitted diagnostics")
        value = json.loads(result["stdout"], object_pairs_hook=_stage_unique)
        if value == {"ready": False, "status_code": 503}:
            require(time.monotonic() < deadline, "ERP serving HTTP readback is still in maintenance")
            time.sleep(1)
            continue
        now = int(time.time())
        require(_stage_exact(value, (
            "site_id", "queue_name", "queue_timeout_seconds", "observed_at_unix",
            "ready", "authenticated_request", "response_sha256",
        )) and value["ready"] is True and value["authenticated_request"] is True
                and value["site_id"] == STAGE_SITE
                and value["queue_name"] == "agentic-governance"
                and value["queue_timeout_seconds"] == native["queue_timeout_seconds"]
                and type(value["observed_at_unix"]) is int
                and now - 60 <= value["observed_at_unix"] <= now + 30
                and _stage_hash(value["response_sha256"]),
                "ERP serving authenticated HTTP queue readback differs")
        return value


def _stage_governance_receipt(native, manifest, http):
    require(http.get("authenticated_request") is True
            and http.get("queue_timeout_seconds") == native["queue_timeout_seconds"],
            "ERP queue receipt requires actual serving HTTP request evidence")
    return {"site_id": STAGE_SITE, "deployed_app_commit": manifest["source_commit"],
            "queue_name": "agentic-governance",
            "queue_timeout_seconds": native["queue_timeout_seconds"],
            "request_queue_registered": True, "worker_count": native["worker_count"],
            "worker_subscription_verified": True, "worker_heartbeat_verified": True,
            "worker_observed_at_unix": native["observed_at_unix"],
            "queue_config_sha256": digest({
                "name": native["queue_name"], "timeout": native["queue_timeout_seconds"],
                "serving_request": http}),
            "worker_readback_sha256": digest(native)}



class _StageDrainTimeout(RuntimeError):
    def __init__(self, queues):
        super().__init__("ERP stage drain timed out; original workers retained for signed cancellation")
        self.queues = queues


def _stage_wait_for_drain(api):
    """Wait only on reads; producers are fenced and original workers stay alive."""
    import time
    deadline = time.monotonic() + 300
    while True:
        queues = _stage_queues(api)
        if queues["idle"]:
            return queues
        if time.monotonic() >= deadline:
            raise _StageDrainTimeout(queues)
        time.sleep(2)


def _stage_once(api, manifest, manifest_sha, command_sha):
    """One original stage. Any uncertain effect remains held for reconciliation."""
    before = stage_preflight(api, manifest, manifest_sha, command_sha)
    plan = validate_erp_stage_plan(manifest)
    units = _stage_unit_files(plan)
    files = _stage_file_inputs(plan)
    configs = _stage_config_inputs(plan)
    originals = {role: api.inspect_container(NAMES[role]) for role in NAMES}
    images = before["image_roles"]
    mtls = check_mtls_files(manifest)
    stage_path, install_path = _stage_paths(manifest)
    current = {**_stage_base_detail(manifest, plan), "schema": STAGE_SCHEMA,
               "release_id": manifest["release_id"], "manifest_sha256": manifest_sha,
               "command_sha256": command_sha, "phase": "prepared",
               "preimage_sha256": before["preimage_sha256"], "new_ids": {},
               "migration": None, "channel_files": {}, "unit_sha256": {},
               "metadata_preservation": {"phase": "not_started", "classification_applied": False,
                                          "exports": {}, "created_directories": []},
               "preimage_metadata": {
                   **{"config:" + site: {"uid": info.st_uid, "gid": info.st_gid,
                                        "mode": stat.S_IMODE(info.st_mode)}
                      for site, (_, info) in configs.items()},
                   **{"unit:" + unit: {"uid": info.st_uid, "gid": info.st_gid,
                                      "mode": stat.S_IMODE(info.st_mode)}
                      for unit, (_, info) in units.items()},
                   **{"runtime:" + role: ({"uid": info.st_uid, "gid": info.st_gid,
                                          "mode": stat.S_IMODE(info.st_mode)}
                                         if info is not None else None)
                      for role, (_, _, info) in files.items()},
               },
               "original_request_replayed": False}
    install_intent = {"schema": SCHEMA, "mode": "install",
                      "release_id": manifest["release_id"], "manifest_sha256": manifest_sha,
                      "command_sha256": command_sha, "preimage_sha256": before["preimage_sha256"],
                      "phase": "prepared",
                      "old_ids": {role: originals[role]["Id"] for role in APP_ROLES},
                      "new_ids": {}, "stage_command_id": plan["command_id"]}
    atomic_intent(stage_path, current, first=True)
    atomic_intent(install_path, install_intent, first=True)

    def effect(name, call):
        current["phase"] = "before:" + name
        atomic_intent(stage_path, current)
        value = action(api, install_path, install_intent, name, call)
        current["phase"] = "after:" + name
        atomic_intent(stage_path, current)
        return value

    prefix = "/root/orch21-erp-stage-" + manifest["release_id"] + "-"
    # Capture exact private preimages once before editing. Never print their
    # contents; site configuration can contain credentials.
    for site, (raw, _) in configs.items():
        effect("save-config:" + site,
               lambda s=site, b=raw: _stage_private_write(prefix + s + ".preimage", b))
    for unit, (raw, _) in units.items():
        effect("save-unit:" + unit,
               lambda u=unit, b=raw: _stage_private_write(prefix + u + ".preimage", b))
    for role, (_, old, _) in files.items():
        if old is not None:
            effect("save-runtime:" + role,
                   lambda r=role, b=old: _stage_private_write(prefix + r + ".preimage", b))
    # Site maintenance fences apply to both sites sharing the application
    # containers; native database migration remains restricted to erp.abit.ai.
    effective_configs = {}
    for site, (raw, info) in configs.items():
        candidate = files["site_config"][0] if site == STAGE_SITE else raw
        effective = _stage_fenced_config(candidate)
        effective_configs[site] = effective
        effect("maintenance-on:" + site, lambda s=site, b=effective, st=info, old=raw:
               _stage_target_write(STAGE_SITES / s / "site_config.json", b,
                   uid=st.st_uid, gid=st.st_gid, mode=stat.S_IMODE(st.st_mode),
                   expected_sha=hashlib.sha256(old).hexdigest()))
    # Stop producers before the second idle proof. No queued item is removed.
    effect("stop-v1-channel",
           lambda: _stage_run(["/usr/bin/systemctl", "stop", STAGE_CHANNEL], timeout=60))
    for role in ("frontend", "scheduler"):
        effect("stop:" + role, lambda r=role: api.stop(originals[r]["Id"], timeout=30))
    import time
    current["phase"] = "drain_wait"
    current["drain"] = {"status": "waiting", "timeout_seconds": 300,
                        "started_at_unix": int(time.time())}
    atomic_intent(stage_path, current)
    try:
        queues = _stage_wait_for_drain(api)
    except _StageDrainTimeout as exc:
        current["phase"] = "drain_timeout"
        current["drain"].update(status="timed_out",
                                observed_at_unix=int(time.time()),
                                queue_readback=exc.queues)
        atomic_intent(stage_path, current)
        raise
    current["phase"] = "drain_idle"
    current["drain"].update(status="idle", observed_at_unix=int(time.time()),
                            queue_readback=queues)
    atomic_intent(stage_path, current)
    for unit in STAGE_RQ_UNITS:
        effect("stop-unit:" + unit,
               lambda u=unit: _stage_run(["/usr/bin/systemctl", "stop", u], timeout=60))
    for role in ("agentic_governance_worker", "backend"):
        effect("stop:" + role, lambda r=role: api.stop(originals[r]["Id"], timeout=30))
    require(_stage_queues(api, require_workers=False)["idle"],
            "ERP stage in-flight work remains; held without migration")
    require(all(_stage_unit_state(unit) == "inactive" for unit in STAGE_UNITS)
            and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage service fence was lost")
    for role in APP_ROLES:
        hold = NAMES[role] + ".orch21-hold-" + manifest["release_id"]
        effect("rename-old:" + role,
               lambda r=role, h=hold: api.rename(originals[r]["Id"], h))
    for role in APP_ROLES:
        image = images[IMAGE_ROLE[role]]
        labels = api.inspect_image(manifest["images"][IMAGE_ROLE[role]]["tag"])["Config"].get("Labels")
        payload = replacement_payload(originals[role], image["guest_image_id"], labels,
                                      role, mtls, manifest["release_id"], stage_plan=plan)
        created = effect("create:" + role,
                         lambda p=payload, r=role: api.create_container_from_config(p, name=NAMES[r]))
        install_intent["new_ids"][role] = created["Id"]
        current["new_ids"][role] = created["Id"]
        atomic_intent(install_path, install_intent)
        atomic_intent(stage_path, current)
        verify_staged_mounts(role, originals[role], api.inspect_container(created["Id"]),
                             mtls, image["guest_image_id"], manifest["release_id"], stage_plan=plan)
    backend_id = current["new_ids"]["backend"]
    effect("start:backend", lambda: api.start(backend_id))
    _stage_metadata_prepare(backend_id, manifest, current, effect, prefix)
    migration_cmd = ["/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
                     "/home/frappe/frappe-bench", backend_id,
                     "bench", "--site", STAGE_SITE, "migrate", "--skip-search-index"]
    migrated = effect("native-migration", lambda: _stage_run(migration_cmd, timeout=600))
    current["migration"] = {
        "command_sha256": digest(migration_cmd), "exit_code": migrated["returncode"],
        "stdout_sha256": hashlib.sha256(migrated["stdout"]).hexdigest(),
        "stderr_sha256": hashlib.sha256(migrated["stderr"]).hexdigest(),
    }
    effect("save-migration-stdout",
           lambda: _stage_private_write(prefix + "migration.stdout", migrated["stdout"] or b"\n"))
    effect("save-migration-stderr",
           lambda: _stage_private_write(prefix + "migration.stderr", migrated["stderr"] or b"\n"))
    # Frappe's migration can update its maintenance flags. Re-establish the
    # exact planned fence before checking dependencies or starting any worker.
    for site, expected in effective_configs.items():
        path = STAGE_SITES / site / "site_config.json"
        raw, info = _stage_regular(path, uid=1000, modes={0o600, 0o644})
        require(json.loads(_stage_fenced_config(raw), object_pairs_hook=_stage_unique) ==
                json.loads(expected, object_pairs_hook=_stage_unique),
                "ERP migration changed unapproved site configuration")
        if raw != expected:
            effect("maintenance-reassert:" + site, lambda p=path, b=expected, st=info, old=raw:
                   _stage_target_write(p, b, uid=st.st_uid, gid=st.st_gid,
                       mode=stat.S_IMODE(st.st_mode),
                       expected_sha=hashlib.sha256(old).hexdigest()))
    native = _stage_native_readback(backend_id, manifest, require_worker=False)
    current["migration"]["native_readback_sha256"] = digest(native)
    index_cmd = ["/usr/bin/docker", "exec", "--user", "frappe", "--workdir",
                 "/home/frappe/frappe-bench", backend_id,
                 "bench", "--site", STAGE_SITE, "build-search-index"]
    indexed = effect("search-index", lambda: _stage_run(index_cmd, timeout=600))
    current["migration"]["search_index"] = {
        "command_sha256": digest(index_cmd), "exit_code": indexed["returncode"],
        "stdout_sha256": hashlib.sha256(indexed["stdout"]).hexdigest(),
        "stderr_sha256": hashlib.sha256(indexed["stderr"]).hexdigest(),
    }
    _stage_metadata_finish(backend_id, manifest, current, effect, prefix)
    require(_stage_queues(api, require_workers=False)["idle"],
            "ERP migration enqueued work; stage held for original queue reconciliation")
    for role, (candidate, old, info) in files.items():
        if role == "site_config":
            continue
        item = plan["legacy_channel"]["files"][role]
        effect("install-channel:" + role, lambda r=role, b=candidate, st=info, old=old, it=item:
               _stage_target_write(it["target_path"], b,
                   uid=0 if r == "host_guard" else 1000,
                   gid=0 if r == "host_guard" else st.st_gid,
                   mode=0o644 if r == "host_guard" else 0o600,
                   expected_sha=hashlib.sha256(old).hexdigest() if old is not None else None,
                   absent=old is None))
        current["channel_files"][role] = item["candidate_sha256"]
    for unit, (original, info) in units.items():
        rendered = _stage_render_unit(unit, original, originals["backend"]["Id"], backend_id)
        if rendered != original:
            effect("install-unit:" + unit, lambda u=unit, b=rendered, old=original:
                   _stage_target_write(STAGE_UNIT_DIR / u, b, uid=0, gid=0, mode=0o644,
                                       expected_sha=hashlib.sha256(old).hexdigest()))
        current["unit_sha256"][unit] = hashlib.sha256(rendered).hexdigest()
    effect("daemon-reload", lambda: _stage_run(["/usr/bin/systemctl", "daemon-reload"]))
    # Workers start only after the exact migration and queue configuration were
    # verified. The shared site maintenance fence and frontend stop still hold.
    effect("start:agentic_governance_worker",
           lambda: api.start(current["new_ids"]["agentic_governance_worker"]))
    native = _stage_wait_worker(backend_id, manifest)
    # Start and prove all legacy worker/channel units while the site fence
    # still holds. Frontend ingress is restored only after authenticated proof.
    for unit in STAGE_UNITS:
        effect("start-unit:" + unit,
               lambda u=unit: _stage_run(["/usr/bin/systemctl", "start", u], timeout=60))
    effect("start:scheduler", lambda: api.start(current["new_ids"]["scheduler"]))
    require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS),
            "ERP stage workers/channel are not ready before releasing maintenance")
    # Restore only the two explicitly pinned site configurations. Existing
    # unrelated secrets/settings stay in the reviewed bytes.
    for site, (original, info) in configs.items():
        final = files["site_config"][0] if site == STAGE_SITE else original
        effect("maintenance-off:" + site, lambda s=site, b=final, st=info:
               _stage_target_write(STAGE_SITES / s / "site_config.json", b,
                   uid=st.st_uid, gid=st.st_gid, mode=stat.S_IMODE(st.st_mode),
                   expected_sha=hashlib.sha256(effective_configs[s]).hexdigest()))
    current["channel_files"]["site_config"] = plan["legacy_channel"]["files"]["site_config"]["candidate_sha256"]
    http = _stage_http_queue_readback(backend_id, native)
    current["http_queue_readback"] = http
    current["governance_queue_readback"] = _stage_governance_receipt(native, manifest, http)
    effect("start:frontend", lambda: api.start(current["new_ids"]["frontend"]))
    after = inventory(api)
    verify_replacements(api, originals, images, after, mtls, manifest["release_id"],
                        stage_plan=plan)
    require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS)
            and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage final worker/channel or v2 hold state differs")
    install_intent["phase"] = "confirmed"
    install_intent["result_sha256"] = digest(after)
    atomic_intent(install_path, install_intent)
    current["phase"] = "confirmed"
    current["result_sha256"] = digest(after)
    current["migration_verified"] = True
    current["legacy_channel_verified"] = True
    atomic_intent(stage_path, current)
    return stage_readback(api, manifest, manifest_sha, command_sha, mode="stage")


def _stage_load_intent(manifest, manifest_sha, command_sha):
    path, _ = _stage_paths(manifest)
    raw, _ = _stage_regular(path, uid=0, modes={0o600})
    value = json.loads(raw, object_pairs_hook=_stage_unique)
    plan = validate_erp_stage_plan(manifest)
    require(type(value) is dict and value.get("schema") == STAGE_SCHEMA
            and value.get("release_id") == manifest["release_id"]
            and value.get("manifest_sha256") == manifest_sha
            and value.get("command_sha256") == command_sha
            and value.get("command_id") == plan["command_id"]
            and value.get("plan_sha256") == digest(plan)
            and value.get("preimage_sha256") == digest(manifest["containers"])
            and value.get("original_request_replayed") is False,
            "ERP stage original intent binding differs")
    return value, hashlib.sha256(raw).hexdigest()


def stage_readback(api, manifest, manifest_sha, command_sha, *, mode="stage-readback"):
    plan = validate_erp_stage_plan(manifest)
    intent, intent_sha = _stage_load_intent(manifest, manifest_sha, command_sha)
    require(intent.get("phase") == "confirmed"
            and intent.get("migration_verified") is True
            and intent.get("legacy_channel_verified") is True,
            "ERP stage original outcome is not confirmed")
    require(_stage_load_rollback(manifest, manifest_sha, command_sha) is None,
            "ERP stage rollback has begun; use read-only reconciliation")
    installed = readback(api, manifest, manifest_sha, command_sha)
    require(installed["result_sha256"] == intent.get("result_sha256"),
            "ERP stage installed result drifted")
    for role, item in plan["legacy_channel"]["files"].items():
        raw, _ = _stage_regular(item["target_path"],
                               uid=0 if role == "host_guard" else 1000,
                               modes={0o644} if role == "host_guard" else {0o600, 0o644})
        require(hashlib.sha256(raw).hexdigest() == item["candidate_sha256"]
                == intent["channel_files"].get(role),
                "ERP stage installed channel bytes drifted")
    observed_units = {}
    for unit in STAGE_UNITS:
        raw, info = _stage_regular(STAGE_UNIT_DIR / unit, uid=0, modes={0o600, 0o644})
        observed_units[unit] = (raw, info)
        require(hashlib.sha256(raw).hexdigest() == intent["unit_sha256"].get(unit)
                and _stage_unit_state(unit) == "active",
                "ERP stage installed worker/channel unit drifted")
    for site in STAGE_SHARED_SITES:
        raw, _ = _stage_regular(STAGE_SITES / site / "site_config.json",
                               uid=1000, modes={0o600, 0o644})
        expected = (plan["legacy_channel"]["files"]["site_config"]["candidate_sha256"]
                    if site == STAGE_SITE else plan["site_config_preimages"][site])
        require(hashlib.sha256(raw).hexdigest() == expected,
                "ERP stage shared site configuration drifted")
    require(_stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage cannot claim v2 route activation")
    metadata = _stage_metadata_completed(intent["new_ids"]["backend"], manifest, intent)
    for role in APP_ROLES:
        if role != "backend":
            _stage_metadata_inventory(_stage_metadata_call(intent["new_ids"][role], manifest, "source"),
                                      plan["metadata_preservation"])
    native = _stage_native_readback(intent["new_ids"]["backend"], manifest, require_worker=True)
    http = _stage_http_queue_readback(intent["new_ids"]["backend"], native)
    detail = {**_stage_base_detail(manifest, plan), "status": "completed",
              "ready": False, "mutation_performed": mode == "stage",
              "intent_phase": "confirmed", "intent_sha256": intent_sha,
              "migration_verified": True, "legacy_channel_verified": True,
              "migration_readback": intent["migration"], "metadata_preservation": metadata,
              "drain_readback": intent.get("drain"),
              "legacy_channel_readback": {"files": intent["channel_files"],
                                          "units": intent["unit_sha256"],
                                          "worker_supervisor": _stage_supervisor_readback(observed_units)},
              "native_queue_registration_verified": True,
              "http_queue_readback": http,
              "governance_queue_readback": _stage_governance_receipt(native, manifest, http)}
    return receipt(mode, manifest, manifest_sha, command_sha,
                   digest(manifest["containers"]), installed["container_roles"],
                   installed["image_roles"], journal={"erp_stage": detail})


def stage_reconcile(api, manifest, manifest_sha, command_sha):
    """Observe only. An incomplete original intent never resumes effects."""
    plan = validate_erp_stage_plan(manifest)
    intent, intent_sha = _stage_load_intent(manifest, manifest_sha, command_sha)
    rollback_value = _stage_load_rollback(manifest, manifest_sha, command_sha)
    if rollback_value is not None and rollback_value[0].get("phase") == "confirmed":
        return stage_rollback_readback(api, manifest, manifest_sha, command_sha,
                                       mode="stage-reconcile")
    if rollback_value is None and intent.get("phase") == "confirmed":
        return stage_readback(api, manifest, manifest_sha, command_sha, mode="stage-reconcile")
    # Partial replacement may leave fixed names absent. Report only the roles
    # actually observed; host reconciliation cannot promote this to completion.
    observed = {}
    for role, name in NAMES.items():
        item = optional_container(api, name)
        if item is not None:
            observed[role] = container_identity(item)
    detail = {**_stage_base_detail(manifest, plan), "status": "held",
              "ready": False, "mutation_performed": False,
              "intent_phase": intent.get("phase"), "intent_sha256": intent_sha,
              "migration_verified": False, "legacy_channel_verified": False,
              "drain_readback": intent.get("drain"),
              "metadata_preservation": {
                  "status": "held", "plan_sha256": digest(plan["metadata_preservation"]),
                  "phase": (intent.get("metadata_preservation") or {}).get("phase", "not_started"),
                  "classification_applied": (intent.get("metadata_preservation") or {}).get("classification_applied", False)}}
    backend = optional_container(api, NAMES["backend"])
    if backend is not None and backend["State"]["Running"]:
        try:
            detail["metadata_preservation"]["observed"] = _stage_metadata_call(
                backend["Id"], manifest, "observe")
            if intent.get("phase") == "after:metadata-classify-sidebar":
                detail["metadata_preservation"]["classification_retained_readback"] = (
                    _stage_metadata_rollback_readback(backend["Id"], manifest, intent,
                        candidate=backend["Id"] != manifest["containers"]["backend"]["id"]))
        except Exception:
            detail["metadata_preservation"]["observation_unavailable"] = True
    if rollback_value is not None:
        detail.update(rollback_intent_phase=rollback_value[0].get("phase"),
                      rollback_intent_sha256=rollback_value[1],
                      rollback_command_id=rollback_value[0]["rollback_command_id"],
                      original_stage_intent_sha256=rollback_value[0]["original_stage_intent_sha256"])
    return receipt("stage-reconcile", manifest, manifest_sha, command_sha,
                   digest(manifest["containers"]), observed, {},
                   journal={"erp_stage": detail})



def _stage_operation_lock_path(manifest):
    return Path("/root/orch21-erp-stage.operation.lock")


@contextmanager
def _stage_operation_lock(manifest):
    """One active mutator; persistent intents remain the replay boundary."""
    path = _stage_operation_lock_path(manifest)
    require(path.parent == Path("/root") and os.geteuid() == 0,
            "ERP stage operation lock requires private root custody")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o600,
                "ERP stage operation lock custody differs")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Original ERP stage operation is still running") from exc
        yield
    finally:
        os.close(fd)


def stage(api, manifest, manifest_sha, command_sha):
    validate_erp_stage_plan(manifest)
    with _stage_operation_lock(manifest):
        return _stage_once(api, manifest, manifest_sha, command_sha)


def _stage_rollback_path(manifest):
    return Path("/root/orch21-erp-" + manifest["release_id"] + "-stage-rollback.intent.json")


def _stage_optional_regular(path, **kwargs):
    try:
        return _stage_regular(path, **kwargs)
    except FileNotFoundError:
        require(not Path(path).is_symlink(), "ERP stage path became a broken symlink")
        return None


def _stage_load_rollback(manifest, manifest_sha, command_sha):
    found = _stage_optional_regular(_stage_rollback_path(manifest), uid=0, modes={0o600})
    if found is None:
        return None
    raw, _ = found
    value = json.loads(raw, object_pairs_hook=_stage_unique)
    plan = validate_erp_stage_plan(manifest)
    require(type(value) is dict and value.get("schema") == STAGE_SCHEMA
            and value.get("mode") == "stage-rollback"
            and value.get("release_id") == manifest["release_id"]
            and value.get("manifest_sha256") == manifest_sha
            and value.get("command_sha256") == command_sha
            and value.get("command_id") == plan["command_id"]
            and value.get("plan_sha256") == digest(plan)
            and type(value.get("rollback_command_id")) is str
            and ID.fullmatch(value["rollback_command_id"])
            and value["rollback_command_id"] != plan["command_id"]
            and _stage_hash(value.get("original_stage_intent_sha256"))
            and value.get("database_rollback_performed") is False
            and value.get("v2_activation_performed") is False
            and value.get("original_request_replayed") is False,
            "ERP stage rollback intent binding differs")
    return value, hashlib.sha256(raw).hexdigest()


def _stage_restore_inputs(manifest, stage_intent):
    """Validate every pinned preimage before admitting the rollback mutation."""
    plan = validate_erp_stage_plan(manifest)
    prefix = "/root/orch21-erp-stage-" + manifest["release_id"] + "-"
    metadata = stage_intent.get("preimage_metadata")
    require(type(metadata) is dict, "ERP stage preimage metadata unavailable")
    specs = []
    for site in STAGE_SHARED_SITES:
        specs.append(("config:" + site, str(STAGE_SITES / site / "site_config.json"),
                      prefix + site + ".preimage", plan["site_config_preimages"][site], 1000))
    for unit in STAGE_UNITS:
        specs.append(("unit:" + unit, str(STAGE_UNIT_DIR / unit),
                      prefix + unit + ".preimage",
                      plan["legacy_channel"]["unit_preimages"][unit], 0))
    for role, item in plan["legacy_channel"]["files"].items():
        if role != "site_config":
            specs.append(("runtime:" + role, item["target_path"],
                          prefix + role + ".preimage", item["preimage_sha256"],
                          0 if role == "host_guard" else 1000))
    result = {}
    for key, target, source, pin, uid in specs:
        info = metadata.get(key)
        current = _stage_optional_regular(target, uid=uid, modes={0o600, 0o644})
        if pin is None:
            require(key == "runtime:host_guard" and info is None,
                    "ERP stage absent preimage differs")
            if current is not None:
                require(hashlib.sha256(current[0]).hexdigest() ==
                        plan["legacy_channel"]["files"]["host_guard"]["candidate_sha256"],
                        "ERP stage new guard changed before rollback")
            result[key] = {"target": target, "raw": None, "metadata": None,
                           "current": current[0] if current else None}
            continue
        require(_stage_exact(info, ("uid", "gid", "mode")) and info["uid"] == uid
                and type(info["gid"]) is int and 0 <= info["gid"] <= 65535
                and type(info["mode"]) is int and info["mode"] in {0o600, 0o644},
                "ERP stage original file metadata differs")
        saved = _stage_optional_regular(source, uid=0, modes={0o600})
        original = saved[0] if saved else current[0] if current else None
        require(original is not None and hashlib.sha256(original).hexdigest() == pin,
                "ERP stage exact original file bytes unavailable")
        require(current is not None, "ERP stage restore target unexpectedly disappeared")
        raw = current[0]
        if key.startswith("config:"):
            site = key.split(":", 1)[1]
            allowed = {_stage_fenced_config(original)}
            if site == STAGE_SITE:
                candidate, _ = _stage_regular(
                    plan["legacy_channel"]["files"]["site_config"]["source_path"],
                    uid=0, modes={0o600})
                require(hashlib.sha256(candidate).hexdigest() ==
                        plan["legacy_channel"]["files"]["site_config"]["candidate_sha256"],
                        "ERP stage site config candidate changed before rollback")
                allowed.add(_stage_fenced_config(candidate))
            require(_stage_fenced_config(raw) in allowed,
                    "ERP stage site config contains unrelated drift before rollback")
        elif key.startswith("unit:"):
            unit = key.split(":", 1)[1]
            allowed = {pin}
            backend_id = stage_intent.get("new_ids", {}).get("backend")
            if backend_id:
                rendered = _stage_render_unit(unit, original,
                            manifest["containers"]["backend"]["id"], backend_id)
                allowed.add(hashlib.sha256(rendered).hexdigest())
            require(hashlib.sha256(raw).hexdigest() in allowed,
                    "ERP stage unit changed outside the original operation")
        else:
            role = key.split(":", 1)[1]
            require(hashlib.sha256(raw).hexdigest() in {
                pin, plan["legacy_channel"]["files"][role]["candidate_sha256"]},
                "ERP stage runtime file changed outside the original operation")
        result[key] = {"target": target, "raw": original, "metadata": info, "current": raw}
    return result


def _stage_retire_new_guard(path, expected_sha, release_id):
    """Keep the new guard as evidence while restoring its original absence."""
    path = Path(path)
    directory = _stage_open_parent(path)
    retained = path.name + ".orch21-postrollback-" + release_id
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                    and stat.S_IMODE(info.st_mode) == 0o644
                    and 0 < info.st_size <= 2 * 1024 * 1024,
                    "ERP stage new guard custody changed")
            raw = b""
            while len(raw) <= 2 * 1024 * 1024:
                block = os.read(fd, 65536)
                if not block:
                    break
                raw += block
            require(hashlib.sha256(raw).hexdigest() == expected_sha,
                    "ERP stage new guard bytes changed")
            current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            require((current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) ==
                    (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns),
                    "ERP stage new guard changed before retention")
            os.link(path.name, retained, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
            os.unlink(path.name, dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _stage_verify_restored_files(manifest, stage_intent):
    plan = validate_erp_stage_plan(manifest)
    restored = _stage_restore_inputs(manifest, stage_intent)
    for key, item in restored.items():
        if item["raw"] is None:
            require(item["current"] is None, "ERP stage new guard was not retained away")
            continue
        require(item["current"] == item["raw"],
                "ERP stage original file bytes were not restored: " + key)
        _, info = _stage_regular(item["target"], uid=item["metadata"]["uid"],
                                 modes={item["metadata"]["mode"]})
        require(info.st_gid == item["metadata"]["gid"],
                "ERP stage original file group was not restored")
    _stage_unit_files(plan)
    return restored


def _stage_rollback_containers(api, manifest, stage_intent, images):
    """Validate retained originals and each current name without starting any."""
    plan = validate_erp_stage_plan(manifest)
    observed = {}
    for role, pin in manifest["containers"].items():
        old = api.inspect_container(pin["id"])
        identity = container_identity(old)
        if role not in APP_ROLES:
            require(identity == pin and old["Name"].lstrip("/") == NAMES[role],
                    "ERP stage infrastructure changed before rollback")
        else:
            require({**identity, "running": True} == pin
                    and old["Name"].lstrip("/") in {
                        NAMES[role], NAMES[role] + ".orch21-hold-" + manifest["release_id"]},
                    "ERP stage retained original identity changed")
            current = optional_container(api, NAMES[role])
            if current is not None and current["Id"] != pin["id"]:
                require(current["Id"] == stage_intent.get("new_ids", {}).get(role),
                        "ERP stage current replacement was not recorded")
                verify_partial_candidate(role, current, old, images, manifest["release_id"],
                                         stage_plan=plan)
                require(optional_container(api, NAMES[role] + ".orch21-postrollback-" +
                                           manifest["release_id"]) is None,
                        "ERP stage replacement retention name already exists")
        observed[role] = identity
    return observed



def _stage_cancel_drain(api, manifest, manifest_sha, command_sha,
                        original, original_sha, rollback_command_id):
    """Cancel only a proven pre-cutover drain; busy original workers are untouched."""
    plan = validate_erp_stage_plan(manifest)
    phase = original.get("phase")
    require(phase in {"drain_wait", "drain_timeout"}
            and original.get("new_ids") == {}
            and original.get("migration") is None
            and original.get("channel_files") == {}
            and original.get("unit_sha256") == {}
            and original.get("drain", {}).get("status") ==
                ("waiting" if phase == "drain_wait" else "timed_out"),
            "ERP stage drain cancellation is not a proven pre-cutover phase")
    installed, _ = load_install_intent(_stage_paths(manifest)[1])
    require(installed.get("schema") == SCHEMA and installed.get("mode") == "install"
            and installed.get("manifest_sha256") == manifest_sha
            and installed.get("command_sha256") == command_sha
            and installed.get("release_id") == manifest["release_id"]
            and installed.get("stage_command_id") == plan["command_id"]
            and installed.get("old_ids") ==
                {role: manifest["containers"][role]["id"] for role in APP_ROLES}
            and installed.get("new_ids") == {}
            and installed.get("phase") == "after:stop:scheduler",
            "ERP stage drain install journal crossed the original producer fence")
    require(_stage_load_rollback(manifest, manifest_sha, command_sha) is None,
            "ERP stage rollback intent already exists; read-only reconciliation required")
    _stage_metadata_rollback_readback(manifest["containers"]["backend"]["id"], manifest, original)
    after = inventory(api)
    expected = copy.deepcopy(manifest["containers"])
    for role in ("frontend", "scheduler"):
        expected[role]["running"] = False
    require(after == expected,
            "ERP stage drain cancellation requires all eight exact original identities")
    for role in APP_ROLES:
        require(optional_container(api, NAMES[role] + ".orch21-hold-" +
                                   manifest["release_id"]) is None
                and optional_container(api, NAMES[role] + ".orch21-postrollback-" +
                                       manifest["release_id"]) is None,
                "ERP stage drain cancellation found a renamed container")
    require(_stage_unit_state(STAGE_CHANNEL) == "inactive"
            and all(_stage_unit_state(unit) == "active" for unit in STAGE_RQ_UNITS)
            and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage drain cancellation found changed worker or v2 state")
    require(_stage_private_sha(plan["legacy_channel"]["rollback_archive_path"]) ==
            plan["legacy_channel"]["rollback_archive_sha256"],
            "ERP stage drain cancellation rollback archive changed")
    restore = _stage_restore_inputs(manifest, original)
    require(all(entry["current"] == entry["raw"] for key, entry in restore.items()
                if not key.startswith("config:")),
            "ERP stage drain cancellation found changed runtime or unit bytes")
    images = check_images(api, manifest)
    queues = _stage_queues(api)  # busy queues are observed and retained, not cleared.
    path = _stage_rollback_path(manifest)
    current = {**_stage_base_detail(manifest, plan), "schema": STAGE_SCHEMA,
               "mode": "stage-rollback", "kind": "drain_cancellation",
               "release_id": manifest["release_id"],
               "manifest_sha256": manifest_sha, "command_sha256": command_sha,
               "rollback_command_id": rollback_command_id,
               "original_stage_intent_sha256": original_sha,
               "phase": "prepared", "queue_readback_before": queues,
               "original_request_replayed": False}
    atomic_intent(path, current, first=True)

    def effect(name, call):
        current["phase"] = "before:" + name
        atomic_intent(path, current)
        value = call()
        current["phase"] = "after:" + name
        atomic_intent(path, current)
        return value

    for site in STAGE_SHARED_SITES:
        entry = restore["config:" + site]
        info = entry["metadata"]
        effect("restore-drain-config:" + site, lambda e=entry, st=info:
               _stage_target_write(e["target"], e["raw"], uid=st["uid"], gid=st["gid"],
                   mode=st["mode"], expected_sha=hashlib.sha256(e["current"]).hexdigest()))
    _stage_verify_restored_files(manifest, original)
    # No worker/backend stop, restart, image replacement, migration or queue
    # mutation occurs in this compensation branch.
    effect("start-original-v1",
           lambda: _stage_run(["/usr/bin/systemctl", "start", STAGE_CHANNEL], timeout=60))
    effect("start-original-scheduler",
           lambda: api.start(manifest["containers"]["scheduler"]["id"]))
    require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS),
            "ERP stage original producers/workers are not ready for ingress")
    effect("start-original-frontend",
           lambda: api.start(manifest["containers"]["frontend"]["id"]))
    after = inventory(api)
    check_preimage(manifest, after)
    _stage_verify_restored_files(manifest, original)
    require(_stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage v2 hold changed during drain cancellation")
    current["phase"] = "confirmed"
    current["result_sha256"] = digest(after)
    current["legacy_preimages_verified"] = True
    atomic_intent(path, current)
    return stage_rollback_readback(api, manifest, manifest_sha, command_sha,
                                   mode="stage-rollback")


def stage_rollback(api, manifest, manifest_sha, command_sha, *,
                   rollback_command_id, stage_intent_sha256):
    """Separately authorized compensation; never replays an uncertain stage."""
    plan = validate_erp_stage_plan(manifest)
    require(type(rollback_command_id) is str and ID.fullmatch(rollback_command_id)
            and rollback_command_id != plan["command_id"]
            and _stage_hash(stage_intent_sha256),
            "ERP stage rollback command binding differs")
    with _stage_operation_lock(manifest):
        original, original_sha = _stage_load_intent(manifest, manifest_sha, command_sha)
        require(original_sha == stage_intent_sha256,
                "ERP stage original intent changed before rollback")
        phase = original.get("phase")
        if phase in {"drain_wait", "drain_timeout"}:
            return _stage_cancel_drain(api, manifest, manifest_sha, command_sha,
                                       original, original_sha, rollback_command_id)
        require(type(phase) is str and
                (phase == "confirmed" or phase == "prepared" or phase.startswith("after:")),
                "ERP stage original effect is uncertain; rollback remains held")
        # A docker-exec timeout may leave migration/index running inside the
        # guest. Its before:* marker is deliberately not resumable or compensable.
        require(_stage_load_rollback(manifest, manifest_sha, command_sha) is None,
                "ERP stage rollback intent already exists; read-only reconciliation required")
        require(_stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
                "ERP stage rollback cannot undo an activated v2 route")
        require(_stage_private_sha(plan["legacy_channel"]["rollback_archive_path"]) ==
                plan["legacy_channel"]["rollback_archive_sha256"],
                "ERP stage legacy rollback archive changed")
        metadata = original.get("metadata_preservation") or {}
        current_backend = optional_container(api, NAMES["backend"])
        if current_backend is not None and current_backend["State"]["Running"]:
            _stage_metadata_rollback_readback(current_backend["Id"], manifest, original,
                candidate=current_backend["Id"] != manifest["containers"]["backend"]["id"])
        else:
            require(metadata.get("classification_applied") is not True
                    and original.get("migration") is None,
                    "ERP metadata cannot be verified before rollback")
        restore = _stage_restore_inputs(manifest, original)
        images = check_images(api, manifest)
        _stage_rollback_containers(api, manifest, original, images)
        require(_stage_queues(api, require_workers=False)["idle"],
                "ERP stage rollback queues are busy; no mutation performed")
        path = _stage_rollback_path(manifest)
        current = {**_stage_base_detail(manifest, plan), "schema": STAGE_SCHEMA,
                   "mode": "stage-rollback", "release_id": manifest["release_id"],
                   "manifest_sha256": manifest_sha, "command_sha256": command_sha,
                   "rollback_command_id": rollback_command_id,
                   "original_stage_intent_sha256": original_sha,
                   "phase": "prepared", "original_request_replayed": False}
        atomic_intent(path, current, first=True)

        def effect(name, call):
            current["phase"] = "before:" + name
            atomic_intent(path, current)
            value = call()
            current["phase"] = "after:" + name
            atomic_intent(path, current)
            return value

        for site in STAGE_SHARED_SITES:
            entry = restore["config:" + site]
            raw, info = _stage_regular(entry["target"], uid=1000, modes={0o600, 0o644})
            fence = _stage_fenced_config(raw)
            if raw != fence:
                effect("maintenance-on:" + site, lambda e=entry, b=fence, old=raw, st=info:
                       _stage_target_write(e["target"], b, uid=st.st_uid, gid=st.st_gid,
                           mode=stat.S_IMODE(st.st_mode),
                           expected_sha=hashlib.sha256(old).hexdigest()))
        effect("stop-v1-channel",
               lambda: _stage_run(["/usr/bin/systemctl", "stop", STAGE_CHANNEL], timeout=60))
        for role in ("frontend", "scheduler"):
            running = optional_container(api, NAMES[role])
            if running is not None and running["State"]["Running"]:
                effect("stop-current:" + role,
                       lambda i=running["Id"]: api.stop(i, timeout=30))
        require(_stage_queues(api, require_workers=False)["idle"],
                "ERP stage rollback work arrived after fencing; held without replay")
        for unit in STAGE_RQ_UNITS:
            effect("stop-unit:" + unit,
                   lambda u=unit: _stage_run(["/usr/bin/systemctl", "stop", u], timeout=60))
        for role in ("agentic_governance_worker", "backend"):
            running = optional_container(api, NAMES[role])
            if running is not None and running["State"]["Running"]:
                effect("stop-current:" + role,
                       lambda i=running["Id"]: api.stop(i, timeout=30))
        require(all(_stage_unit_state(unit) == "inactive" for unit in STAGE_UNITS)
                and _stage_queues(api, require_workers=False)["idle"],
                "ERP stage rollback service/queue fence was lost")
        # Restore every file and unit before the first original container start.
        # Site configs are restored last, while all application containers and
        # legacy producers are still stopped.
        ordered = sorted(restore, key=lambda key: key.startswith("config:"))
        for key in ordered:
            entry = restore[key]
            found = _stage_optional_regular(entry["target"],
                     uid=0 if key.startswith("unit:") or key == "runtime:host_guard" else 1000,
                     modes={0o600, 0o644})
            if entry["raw"] is None:
                if found is not None:
                    effect("retain-new-guard", lambda e=entry, raw=found[0]:
                           _stage_retire_new_guard(e["target"],
                               hashlib.sha256(raw).hexdigest(), manifest["release_id"]))
                continue
            require(found is not None, "ERP stage rollback target disappeared")
            raw = found[0]
            info = entry["metadata"]
            if raw != entry["raw"] or stat.S_IMODE(found[1].st_mode) != info["mode"]:
                effect("restore-file:" + key, lambda e=entry, old=raw, st=info:
                       _stage_target_write(e["target"], e["raw"], uid=st["uid"], gid=st["gid"],
                           mode=st["mode"], expected_sha=hashlib.sha256(old).hexdigest()))
        effect("daemon-reload", lambda: _stage_run(["/usr/bin/systemctl", "daemon-reload"]))
        _stage_verify_restored_files(manifest, original)
        def verify_original_metadata():
            _stage_metadata_rollback_readback(manifest["containers"]["backend"]["id"], manifest, original)

        def prepare_original_ingress():
            _stage_verify_restored_files(manifest, original)
            for unit in STAGE_UNITS:
                _stage_run(["/usr/bin/systemctl", "start", unit], timeout=60)
            require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS)
                    and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
                    "ERP stage original worker/channel units are not ready for ingress")

        effect("restore-original-containers",
               lambda: rollback(api, manifest, manifest_sha, command_sha,
                                _stage_context=_STAGE_ROLLBACK_CONTEXT,
                                _stage_before_frontend=prepare_original_ingress))
        after = inventory(api)
        check_preimage(manifest, after)
        _stage_verify_restored_files(manifest, original)
        require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS)
                and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
                "ERP stage restored services or v2 hold state differs")
        current["phase"] = "confirmed"
        current["result_sha256"] = digest(after)
        current["legacy_preimages_verified"] = True
        atomic_intent(path, current)
        return stage_rollback_readback(api, manifest, manifest_sha, command_sha,
                                       mode="stage-rollback")


def stage_rollback_readback(api, manifest, manifest_sha, command_sha, *,
                            mode="stage-rollback-readback"):
    plan = validate_erp_stage_plan(manifest)
    rollback_value = _stage_load_rollback(manifest, manifest_sha, command_sha)
    require(rollback_value is not None, "ERP stage rollback intent unavailable")
    current, current_sha = rollback_value
    original, original_sha = _stage_load_intent(manifest, manifest_sha, command_sha)
    require(current.get("phase") == "confirmed"
            and current.get("original_stage_intent_sha256") == original_sha
            and current.get("legacy_preimages_verified") is True,
            "ERP stage rollback original outcome is not confirmed")
    after = inventory(api)
    check_preimage(manifest, after)
    require(current.get("result_sha256") == digest(after),
            "ERP stage rollback container result drifted")
    _stage_verify_restored_files(manifest, original)
    require(all(_stage_unit_state(unit) == "active" for unit in STAGE_UNITS)
            and _stage_unit_state("abit-erp-agentic-channel-v2.service") == "inactive",
            "ERP stage restored services or v2 hold state drifted")
    images = check_images(api, manifest)
    detail = {**_stage_base_detail(manifest, plan), "status": "rolled_back",
              "ready": False, "mutation_performed": mode == "stage-rollback",
              "rollback_intent_phase": "confirmed", "rollback_intent_sha256": current_sha,
              "rollback_command_id": current["rollback_command_id"],
              "original_stage_intent_sha256": original_sha,
              "legacy_preimages_verified": True,
              "drain_cancelled": current.get("kind") == "drain_cancellation",
              "metadata_preservation": _stage_metadata_rollback_readback(
                  manifest["containers"]["backend"]["id"], manifest, original)}
    return receipt(mode, manifest, manifest_sha, command_sha,
                   digest(manifest["containers"]), after, images,
                   journal={"erp_stage": detail})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("preflight", "install", "rollback", "readback", "snapshot-journal", "journal-read", "runtime-read", *sorted(STAGE_MODES)))
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--rollback-command-id")
    parser.add_argument("--stage-intent-sha256")
    args = parser.parse_args()
    require((args.mode == "stage-rollback" and args.rollback_command_id is not None
             and args.stage_intent_sha256 is not None)
            or (args.mode != "stage-rollback" and args.rollback_command_id is None
                and args.stage_intent_sha256 is None),
            "Only the signed stage rollback accepts its separate command and intent binding")
    require(os.geteuid() == 0, "Guest operator must run under sudo -n")
    manifest, manifest_sha, command_sha = load_manifest(args)
    if args.mode == "snapshot-journal":
        snapshot_journal(manifest, manifest_sha, command_sha)
        return
    if args.mode == "journal-read":
        print(json.dumps(journal_read(manifest, manifest_sha, command_sha), sort_keys=True))
        return
    if args.mode == "runtime-read":
        print(json.dumps(runtime_read(manifest, manifest_sha, command_sha), sort_keys=True))
        return
    api = api_client()
    if args.mode == "stage-rollback":
        result = stage_rollback(api, manifest, manifest_sha, command_sha,
                                rollback_command_id=args.rollback_command_id,
                                stage_intent_sha256=args.stage_intent_sha256)
    elif args.mode in STAGE_MODES:
        handler = {"stage-preflight": stage_preflight, "stage": stage,
                   "stage-readback": stage_readback, "stage-reconcile": stage_reconcile,
                   "stage-rollback-readback": stage_rollback_readback}[args.mode]
        result = handler(api, manifest, manifest_sha, command_sha)
    elif args.mode == "preflight":
        before = inventory(api)
        before_sha = check_preimage(manifest, before)
        images = check_images(api, manifest)
        check_mtls_files(manifest)
        result = receipt("preflight", manifest, manifest_sha, command_sha,
                         before_sha, before, images)
    elif args.mode == "install":
        result = install(api, manifest, manifest_sha, command_sha)
    elif args.mode == "rollback":
        result = rollback(api, manifest, manifest_sha, command_sha)
    else:
        result = readback(api, manifest, manifest_sha, command_sha)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
