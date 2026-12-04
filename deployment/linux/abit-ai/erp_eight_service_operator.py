#!/usr/bin/env python3
"""Held ORCH-21 guest ERP image switch; run only from signed release controller.

The eight-container preimage and three candidate image contents are CAS-pinned by
the manifest. No install or rollback command is retried after an intent exists.
Original containers and all volumes remain available for explicit rollback.
"""
from __future__ import annotations

import argparse
import copy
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


def verify_staged_mounts(role, old, staged, mtls, image_id, release_id):
    """Check exact old volume names before starting any replacement process."""
    require(staged["State"]["Running"] is False and staged["Image"] == image_id,
            "Staged replacement identity changed: " + role)
    require(staged["Config"].get("Labels", {}).get("org.abit.orch21.erp.release_id") == release_id,
            "Staged replacement release custody changed: " + role)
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


def replacement_payload(old, image_id, image_labels, role, mtls, release_id):
    config = copy.deepcopy(old["Config"])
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


def verify_replacements(api, originals, images, result, mtls, release_id):
    for role in APP_ROLES:
        new = api.inspect_container(NAMES[role])
        old = originals[role]
        require(new["Id"] != old["Id"] and new["State"]["Running"] is True, "Replacement not running: " + role)
        require(new["Image"] == images[IMAGE_ROLE[role]]["guest_image_id"], "Replacement image changed: " + role)
        require(new["Config"].get("Labels", {}).get("org.abit.orch21.erp.release_id") == release_id,
                "Replacement release custody changed: " + role)
        for field in set(new["Config"]) | set(old["Config"]):
            if field not in {"Image", "Labels"}:
                require(new["Config"].get(field) == old["Config"].get(field),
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
            require(new["Config"].get(field) == old["Config"].get(field), "Replacement runtime Config changed: " + role + ":" + field)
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
    images = check_images(api, manifest)
    mtls = check_mtls_files(manifest)
    verify_replacements(api, originals, images, current, mtls, release_id)
    return receipt("readback", manifest, manifest_sha, command_sha,
                   digest(original), current, images)


def optional_container(api, name):
    import docker
    try:
        return api.inspect_container(name)
    except docker.errors.NotFound:
        return None


def verify_partial_candidate(role, current, old, images, release_id):
    require(current["Image"] == images[IMAGE_ROLE[role]]["guest_image_id"],
            "Partial replacement image changed: " + role)
    require(current["Config"].get("Labels", {}).get("org.abit.orch21.erp.release_id") == release_id,
            "Partial replacement release custody changed: " + role)
    for field in ("Env", "Cmd", "Entrypoint", "User", "WorkingDir", "Volumes",
                  "ExposedPorts", "Healthcheck"):
        require(current["Config"].get(field) == old["Config"].get(field),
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


def rollback(api, manifest, manifest_sha, command_sha):
    release_id = manifest["release_id"]
    install_path = Path("/root/orch21-erp-" + release_id + "-install.intent.json")
    installed, install_sha = load_install_intent(install_path)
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
            verify_partial_candidate(role, current, old, images, release_id)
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
    for role in START_ROLES:
        old_id = installed["old_ids"][role]
        if not api.inspect_container(old_id)["State"]["Running"]:
            action(api, intent_path, intent, "start-old:" + role,
                   lambda i=old_id: api.start(i))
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("preflight", "install", "rollback", "readback", "snapshot-journal", "journal-read", "runtime-read"))
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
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
    if args.mode == "preflight":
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
