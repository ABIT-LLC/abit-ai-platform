"""Fixed, original Relay/Edge preparation under the signed Core preparation plan.

This module has no CLI or import-time effects. It cannot sign, enable a route,
invoke a business tool, restart the MCP backend/watchdog/primary, retry an
uncertain effect, or restore legacy routing. Private preimages remain available
for separately reviewed reconciliation. All mutations use the existing host
preparation journal and the same unexpired preparation authority.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import shutil
import sqlite3
import stat
import subprocess
import time
import urllib.request
import urllib.error

SCHEMA = "abit.orch21.relay-edge-preparation.v1"
RELAY = Path("/srv/abit-dev-linux/relay-runtime")
EDGE = Path("/opt/abit-dev-linux-mcp/src")
STATE = RELAY / "state"
MARKER = STATE / "owner-route-v2-prepared.json"
CORE_SECRET = Path("/srv/abit-dev-linux/abit-ai/data/owner-route-v2/edge-secret")
CORE_SECRET_SHA = "f968eef8a1802013504ffce610b2f93f711aa0460f6d46caa8841af0d2aa3748"
LEGACY_SECRET = Path("/var/lib/abit-ai-agentic-gateway/edge-token")
LEGACY_SECRET_SHA = "6a21a230eaf8b58258817c65f1917f620dfc3a365535bba555facd811ceb1c4b"
WATCHDOG = "aibit-linux-relay-watchdog.service"
EDGE_SERVICE = "abit-dev-linux-mcp-auth.service"
BACKEND = "abit-dev-linux-mcp.service"
PRIMARY = "abit-ai.service"
MAX_FILE = 1024 * 1024
AUTH_SOURCE = Path("/opt/abit-dev-linux-mcp/src/auth.js")
AUTH_SOURCE_SHA = "c84e51577d55cbd238587c3ab707eddd017f1842fdd1a816c23941885fdd31e5"
AUTH_DATABASE = Path("/var/lib/abit-dev-linux-mcp-auth/auth.sqlite")
MAX_AUTH_DATABASE = 64 * 1024 * 1024
# path, uid, gid, mode, original sha256 (None means necessarily absent).
FILES = {
    "relay_runtime": (RELAY / "service/aibit_relay.cjs", 999, 988, 0o644,
        "ea69efdd4d4abfcd384b54415b72fd3666fd0532dd54e76de2bd138ce075fe45"),
    "relay_module": (RELAY / "service/agentic-gateway/relay.cjs", 999, 988, 0o600,
        "88308fee2b56d8fecd9625b9f9e915164771887caa71d531be45ce1dbddbd603"),
    "relay_wire": (RELAY / "service/agentic-gateway/wire.cjs", 999, 988, 0o600,
        "14b1be3703e17d2fcb9c070ceb55ef34d6cb24272dd875cc7ecb1820cdf24887"),
    "relay_route": (RELAY / "service/agentic-gateway/route_v2.cjs", 999, 988, 0o600, None),
    "relay_config": (RELAY / "service/agentic-gateway/route_config_v2.cjs", 999, 988, 0o600, None),
    "relay_boundary": (RELAY / "service/agentic-gateway/send_boundary_v2.cjs", 999, 988, 0o600, None),
    "edge_runtime": (EDGE / "gateway.js", 0, 0, 0o644,
        "db10fe4c7ee217c2d8a94d8f93678b70547cca9c0fa2c2582d2a6e9f8fffb223"),
    "edge_module": (EDGE / "agentic-gateway/edge.mjs", 0, 0, 0o644,
        "2386fdf95ab9c4c6d1327ea7cc708776a5d75b9d1bd389ec218ec566da474ac7"),
    "edge_wire": (EDGE / "agentic-gateway/wire.cjs", 0, 0, 0o644,
        "14b1be3703e17d2fcb9c070ceb55ef34d6cb24272dd875cc7ecb1820cdf24887"),
    "edge_route": (EDGE / "agentic-gateway/route_v2.cjs", 0, 0, 0o644, None),
    "edge_config": (EDGE / "agentic-gateway/route_config_v2.cjs", 0, 0, 0o644, None),
    "relay_launcher": (RELAY / "service/start-relay.sh", 999, 988, 0o770,
        "0040069c1e74eff24e3e2d5c6fd3d412bab298a089bdefe81930c6004e148080"),
    "edge_unit": (Path("/etc/systemd/system") / EDGE_SERVICE, 0, 0, 0o644,
        "c62377d11edf15446bcb0e57df833304356c19de0d105afd011ed13dfe4311b4"),
    "relay_pin": (STATE / "owner-route-v2.json", 999, 988, 0o600, None),
    "edge_pin": (Path("/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json"), 997, 987, 0o600, None),
    "edge_secret": (Path("/var/lib/abit-ai-agentic-gateway/edge-token-v2"), 997, 987, 0o600, None),
    "ready_marker": (MARKER, 0, 0, 0o444, None),
    "auth_source": (AUTH_SOURCE, 0, 0, 0o666, AUTH_SOURCE_SHA),
}
MODULES = {
    "relay_module": "relay_module", "edge_module": "edge_module",
    "relay_wire": "wire_module", "edge_wire": "wire_module",
    "relay_route": "route_verifier", "edge_route": "route_verifier",
    "relay_config": "route_config", "edge_config": "route_config",
    "relay_boundary": "send_boundary",
}
SERVICE_LABELS = {
    "watchdog": WATCHDOG, "edge": EDGE_SERVICE, "backend": BACKEND, "primary": PRIMARY,
}
PROCESS_LABELS = frozenset((*SERVICE_LABELS, "relay", "chrome", "egress", "xvfb", "tunnel"))
PROTECTED = PROCESS_LABELS - {"relay", "edge"}
DROPINS = {
    WATCHDOG: (
        "/etc/systemd/system/aibit-linux-relay-watchdog.service.d/20-abit-xvfb-private-tmp.conf",
        "/run/systemd/system.control/aibit-linux-relay-watchdog.service.d/50-CPUWeight.conf",
        "/run/systemd/system.control/aibit-linux-relay-watchdog.service.d/50-IOWeight.conf"),
    EDGE_SERVICE: (),
    BACKEND: (
        "/etc/systemd/system/abit-dev-linux-mcp.service.d/90-abit-mcp-sudo-managed.conf",
        "/etc/systemd/system/abit-dev-linux-mcp.service.d/99-jimran-identity.conf"),
    PRIMARY: (
        "/etc/systemd/system/abit-ai.service.d/40-agentic-gateway.conf",
        "/run/systemd/system.control/abit-ai.service.d/50-CPUWeight.conf",
        "/run/systemd/system.control/abit-ai.service.d/50-IOWeight.conf",
        "/etc/systemd/system/abit-ai.service.d/erp-assignment.conf"),
}
PROCESS_KEYS = {"pid", "start_ticks", "uid", "gid", "exe", "cmdline_sha256", "cgroup"}
META_KEYS = {"sha256", "uid", "gid", "mode", "size"}
INTERRUPTION = {
    "relay": "graceful_original_pidfd_sigterm",
    "edge": "bounded_interruption_preserve_backend",
    "watchdog_restart_permitted": False, "backend_restart_permitted": False,
    "primary_restart_permitted": False, "native_replay_permitted": False,
}
JOB_SCOPE = "caller_known_ids_only_backend_memory_preserved"
STATUS_COUNTS = ("active_http_handlers", "active_relay_turns", "erp_active_turns", "erp_inspections")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(condition, detail):
    if not condition:
        raise ValueError("Relay/Edge preparation: " + detail)


def is_hash(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def validate_plan(manifest, value):
    """Validate reviewed inputs, never produce an observation or approval."""
    need(type(value) is dict and set(value) == {
        "schema", "observed_at_unix", "files_before", "installed_sha256",
        "processes_before", "services_before", "relay_status_before",
        "known_job_references", "job_reference_scope", "interruption", "oauth_before",
        "live_difference_review_sha256",
    } and value["schema"] == SCHEMA, "exact transport preparation plan required")
    need(type(value["observed_at_unix"]) is int and value["observed_at_unix"] > 0
         and is_hash(value["live_difference_review_sha256"]), "observation/review identity invalid")
    need(type(value["files_before"]) is dict and set(value["files_before"]) == set(FILES)
         and type(value["installed_sha256"]) is dict
         and set(value["installed_sha256"]) == set(FILES)
         and all(is_hash(x) for x in value["installed_sha256"].values()),
         "fixed write/preimage inventory differs")
    for label, (_, uid, gid, mode, old_hash) in FILES.items():
        item = value["files_before"][label]
        need(type(item) is dict and set(item) == META_KEYS
             and all(type(item[k]) is int for k in ("uid", "gid", "mode", "size"))
             and (item["uid"], item["gid"], item["mode"]) == (uid, gid, mode)
             and item["sha256"] == old_hash
             and ((item["size"] == 0) if old_hash is None else 0 < item["size"] <= MAX_FILE),
             "unreviewed preimage or custody: " + label)
    oauth = value["oauth_before"]
    need(type(oauth) is dict and set(oauth) == {
        "database_dev", "database_ino", "auth_source_sha256", "auth_source_dev",
        "auth_source_ino", "auth_source_mode_before", "auth_source_mode_after"}
         and all(type(oauth[k]) is int and oauth[k] > 0 for k in (
             "database_dev", "database_ino", "auth_source_dev", "auth_source_ino"))
         and type(oauth["auth_source_mode_before"]) is int and oauth["auth_source_mode_before"] == 0o666
         and type(oauth["auth_source_mode_after"]) is int and oauth["auth_source_mode_after"] == 0o644
         and oauth["auth_source_sha256"] == AUTH_SOURCE_SHA,
         "persistent OAuth source/database identity is missing")
    processes = value["processes_before"]
    need(type(processes) is dict and set(processes) == PROCESS_LABELS,
         "exact original process inventory required")
    for label, item in processes.items():
        service = SERVICE_LABELS.get(label, WATCHDOG)
        uid, gid = ((997, 987) if label == "edge" else
                    (722237112, 988) if label == "backend" else (999, 988))
        need(type(item) is dict and set(item) == PROCESS_KEYS
             and all(type(item[k]) is int and item[k] > 0 for k in ("pid", "start_ticks"))
             and type(item["uid"]) is int and type(item["gid"]) is int
             and (item["uid"], item["gid"]) == (uid, gid)
             and item["cgroup"] == "0::/system.slice/" + service
             and is_hash(item["cmdline_sha256"])
             and type(item["exe"]) is str and item["exe"].startswith("/")
             and not item["exe"].endswith(" (deleted)"), "process identity invalid: " + label)
        if label in ("relay", "edge", "backend", "egress"):
            need(item["exe"] == "/usr/local/bin/node", "unexpected Node executable")
    need(len({p["pid"] for p in processes.values()}) == len(PROCESS_LABELS),
         "protected and restarted processes overlap")
    services = value["services_before"]
    need(type(services) is dict and set(services) == set(SERVICE_LABELS.values()),
         "fixed service inventory differs")
    for service, item in services.items():
        need(type(item) is dict and set(item) == {"unit_sha256", "dropins"}
             and is_hash(item["unit_sha256"]) and type(item["dropins"]) is dict
             and set(item["dropins"]) == set(DROPINS[service])
             and all(is_hash(x) for x in item["dropins"].values()),
             "effective unit preimage differs: " + service)
    need(services[EDGE_SERVICE]["unit_sha256"] == FILES["edge_unit"][4],
         "Edge effective unit differs from replacement preimage")
    status = value["relay_status_before"]
    validate_relay_status(status, processes["relay"]["pid"])
    need(value["interruption"] == INTERRUPTION and value["job_reference_scope"] == JOB_SCOPE,
         "restart authority or job-inventory scope differs")
    references = value["known_job_references"]
    need(type(references) is list and len(references) <= 64, "known job references invalid")
    ids = set()
    for item in references:
        need(type(item) is dict and set(item) == {
            "job_id", "state", "readback_sha256", "observed_at_unix"}
             and type(item["job_id"]) is str
             and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", item["job_id"])
             and item["job_id"] not in ids
             and item["state"] in ("completed", "acknowledgement_uncertain")
             and is_hash(item["readback_sha256"])
             and type(item["observed_at_unix"]) is int
             and 0 <= value["observed_at_unix"] - item["observed_at_unix"] <= 300,
             "known live/invalid job requires reconciliation before interruption")
        ids.add(item["job_id"])
    route = manifest["owner_route_v2"]["relay_edge"]
    need(route["edge_secret_path"] == str(FILES["edge_secret"][0])
         and route["edge_secret_sha256"] == CORE_SECRET_SHA
         and route["relay_preimage_sha256"] == FILES["relay_runtime"][4]
         and route["edge_gateway_preimage_sha256"] == FILES["edge_runtime"][4],
         "fixed v2 secret or runtime lineage differs")
    return value


def validate_relay_status(value, pid):
    need(type(value) is dict and set(value) == {
        "ok", "protocol", "pid", "draining", "server_closed", *STATUS_COUNTS}
         and value["ok"] is True and value["protocol"] == "v1_graceful_relay_drain"
         and type(value["pid"]) is int and value["pid"] == pid
         and value["draining"] is False and value["server_closed"] is False
         and all(type(value[k]) is int and value[k] == 0 for k in STATUS_COUNTS),
         "Relay has active work or lacks the original graceful-drain boundary")


def exact_patch(original, patch):
    """Apply only exact, nonoverlapping unified hunks; no fuzz, offsets or subprocess."""
    source, lines = original.decode("utf-8").splitlines(True), patch.decode("utf-8").splitlines(True)
    need(len(lines) >= 3 and lines[0].startswith("--- ") and lines[1].startswith("+++ "),
         "reviewed unified patch header invalid")
    output, cursor, index, hunks = [], 0, 2, 0
    while index < len(lines):
        match = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@[^\n]*\n", lines[index])
        need(match is not None, "unexpected patch record")
        old_start, old_count, new_start, new_count = (
            int(match[1]), int(match[2] or 1), int(match[3]), int(match[4] or 1))
        start = old_start - 1 if old_start else 0
        need(cursor <= start <= len(source), "patch overlap or missing context")
        output.extend(source[cursor:start])
        need(len(output) == (new_start - 1 if new_start else 0), "patch target offset differs")
        cursor, old_seen, new_seen = start, 0, 0
        index += 1
        while index < len(lines) and not lines[index].startswith("@@ "):
            line = lines[index]
            need(line and line[0] in " +-", "unsupported patch record")
            if line[0] in " -":
                need(cursor < len(source) and source[cursor] == line[1:],
                     "patch preimage context differs")
                cursor += 1
                old_seen += 1
            if line[0] in " +":
                output.append(line[1:])
                new_seen += 1
            index += 1
        need((old_seen, new_seen) == (old_count, new_count), "patch line counts differ")
        hunks += 1
    need(hunks > 0, "empty patch")
    output.extend(source[cursor:])
    return "".join(output).encode()


def edge_unit_candidate(original):
    need(sha(original) == FILES["edge_unit"][4]
         and original.count(b"[Unit]\n") == 1 and original.count(b"[Service]\n") == 1
         and b"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL" not in original
         and b"ConditionPathExists=" not in original, "Edge unit is not the reviewed original")
    return original.replace(
        b"[Unit]\n", b"[Unit]\nConditionPathExists=" + str(MARKER).encode() + b"\n", 1
    ).replace(b"[Service]\n", b"[Service]\nEnvironment=ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2\n", 1)


def launcher_candidate(original, marker_bytes):
    need(sha(original) == FILES["relay_launcher"][4]
         and original.count(b"umask 077\n") == 1
         and b"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL" not in original,
         "Relay launcher is not the reviewed live customization")
    # Only the readiness block is inserted. Token/Dot/browser configuration stays byte-for-byte.
    guard = """# Signed preparation readiness fence; preserves the existing watchdog process.
    /usr/bin/python3 -I -B - <<'ABIT_OWNER_ROUTE_READY'
import hashlib, json, os, stat
p = %r
fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
try:
    s = os.fstat(fd)
    assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == 0
    assert stat.S_IMODE(s.st_mode) == 0o444 and s.st_nlink == 1 and 0 < s.st_size < 65536
    raw = os.read(fd, 65536)
    assert len(raw) == s.st_size and hashlib.sha256(raw).hexdigest() == %r
finally:
    os.close(fd)
v = json.loads(raw)
for label, item in v['files'].items():
    if not label.startswith('relay_'):
        continue
    f = os.open(item['path'], os.O_RDONLY | os.O_NOFOLLOW)
    try:
        s = os.fstat(f)
        assert stat.S_ISREG(s.st_mode) and s.st_nlink == 1
        assert (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) == (item['uid'], item['gid'], item['mode'])
        b = os.read(f, 1048577)
        assert 0 < len(b) == s.st_size <= 1048576 and hashlib.sha256(b).hexdigest() == item['sha256']
    finally:
        os.close(f)
ABIT_OWNER_ROUTE_READY
export ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2
""" % (str(MARKER), sha(marker_bytes))
    return original.replace(b"umask 077\n", b"umask 077\n" + guard.encode(), 1)


def candidate_bytes(manifest, originals, read_source):
    plan = manifest["owner_route_v2"]
    route, core = plan["relay_edge"], plan["core"]
    result = {}
    for label, source_label in MODULES.items():
        raw = read_source(source_label)
        need(sha(raw) == plan["source_sha256"][source_label], "module source changed: " + label)
        result[label] = raw
    for label, patch_key, expected in (
            ("relay_runtime", "relay_live_patch", route["relay_candidate_sha256"]),
            ("edge_runtime", "edge_live_patch", route["edge_gateway_candidate_sha256"])):
        patch = read_source(patch_key)
        need(sha(patch) == plan["source_sha256"][patch_key]
             and sha(originals[label]) == FILES[label][4], "runtime patch lineage differs")
        result[label] = exact_patch(originals[label], patch)
        need(sha(result[label]) == expected, "exact runtime candidate differs")
    result["relay_pin"] = canonical({
        "owner": core["owner_id"], "connectionHash": core["connection_hash"],
        "targetId": core["target_id"], "coreUrl": route["core_url"],
        "publicKeyRawHex": route["public_key_raw_hex"]})
    result["edge_pin"] = canonical({
        "connections": {core["connection_hash"]: core["owner_id"]},
        "targets": {core["target_id"]: {
            "coreUrl": route["core_url"], "secretFile": str(FILES["edge_secret"][0]),
            "publicKeyRawHex": route["public_key_raw_hex"]}}})
    need(sha(result["relay_pin"]) == route["relay_pin_sha256"]
         and sha(result["edge_pin"]) == route["edge_pin_sha256"], "exact pin serialization differs")
    need(sha(originals["core_secret"]) == CORE_SECRET_SHA, "existing Core secret changed")
    result["edge_secret"] = originals["core_secret"]
    result["edge_unit"] = edge_unit_candidate(originals["edge_unit"])
    need(sha(originals["auth_source"]) == AUTH_SOURCE_SHA, "OAuth source preimage changed")
    result["auth_source"] = originals["auth_source"]
    marker = {
        "schema": SCHEMA + ".ready", "release_id": manifest["release_id"],
        "commit": manifest["worktree"]["head"],
        "files": {label: {"path": str(FILES[label][0]), "sha256": sha(raw),
                          "uid": FILES[label][1], "gid": FILES[label][2],
                          "mode": 0o644 if label == "auth_source" else FILES[label][3]}
                  for label, raw in result.items()},
    }
    result["ready_marker"] = canonical(marker) + b"\n"
    result["relay_launcher"] = launcher_candidate(originals["relay_launcher"], result["ready_marker"])
    need(set(result) == set(FILES), "candidate inventory incomplete")
    return result


def regular(path, uid, gid, mode, *, maximum=MAX_FILE, absent=False):
    """Stable descriptor/path read; secret bytes remain inside the adapter."""
    need(path.parent.resolve(strict=True) == path.parent, "parent symlink rejected")
    parent = path.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid in (0, 999, uid)
         and not stat.S_IMODE(parent.st_mode) & 0o002, "parent custody differs")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        need(absent, "required preimage is absent")
        return None, {"sha256": None, "uid": uid, "gid": gid, "mode": mode, "size": 0}
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) == (uid, gid, mode)
             and 0 < before.st_size <= maximum, "file custody/size differs")
        raw = os.read(fd, maximum + 1)
        after, live = os.fstat(fd), path.lstat()
        attrs = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                 "st_size", "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == before.st_size
             and all(getattr(before, k) == getattr(after, k) == getattr(live, k) for k in attrs),
             "file changed during read")
        return raw, {"sha256": sha(raw), "uid": uid, "gid": gid, "mode": mode, "size": len(raw)}
    finally:
        os.close(fd)


def process_identity(pid):
    need(type(pid) is int and pid > 1, "invalid process id")
    root = Path("/proc") / str(pid)
    before = (root / "stat").read_text()
    status = dict(line.split(":", 1) for line in (root / "status").read_text().splitlines() if ":" in line)
    uid, gid = [int(x) for x in status["Uid"].split()], [int(x) for x in status["Gid"].split()]
    need(len(set(uid)) == len(set(gid)) == 1, "process credential transition")
    cmdline = (root / "cmdline").read_bytes()
    need(0 < len(cmdline) <= 65536, "process command line unavailable")
    identity = {
        "pid": pid, "start_ticks": int(before[before.rfind(")") + 2:].split()[19]),
        "uid": uid[0], "gid": gid[0], "exe": os.readlink(root / "exe"),
        "cmdline_sha256": sha(cmdline), "cgroup": (root / "cgroup").read_text().strip(),
    }
    after = (root / "stat").read_text()
    need(int(after[after.rfind(")") + 2:].split()[19]) == identity["start_ticks"],
         "process identity changed during read")
    return identity


def protocol_environment(pid):
    raw = (Path("/proc") / str(pid) / "environ").read_bytes()
    need(len(raw) <= 262144, "process environment exceeds bound")
    values = [x.split(b"=", 1)[1] for x in raw.split(b"\0")
              if x.startswith(b"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=")]
    need(len(values) <= 1, "duplicate protocol environment")
    return values[0].decode("ascii") if values else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        raise ValueError("Relay/Edge preparation: health redirects are forbidden")


class FixedRelayEdgePreparation:
    """The only live adapter: exact paths and two separately bounded process changes."""

    def __init__(self, runtime):
        self.runtime, self.rc = runtime, runtime.rc
        self.manifest, self.plan = runtime.manifest, runtime.plan["relay_edge"]
        validate_plan(self.manifest, self.plan)
        self.expected_files = {k: dict(v) for k, v in self.plan["files_before"].items()}
        self.expected_processes = {k: dict(v) for k, v in self.plan["processes_before"].items()}
        self.expected_services = {k: {"unit_sha256": v["unit_sha256"], "dropins": dict(v["dropins"])}
                                  for k, v in self.plan["services_before"].items()}
        self.daemon_pending = False
        self.sources = None
        self.backup_index = None

    def source(self, label):
        path = self.rc._safe_release_path(self.runtime.repo, self.rc.V2_SOURCE_PATHS[label])
        raw = self.rc._read_regular(path, MAX_FILE)
        need(sha(raw) == self.manifest["owner_route_v2"]["source_sha256"][label],
             "reviewed source changed")
        return raw

    def files(self):
        return {label: regular(path, uid, gid, self.expected_files[label]["mode"], absent=old is None)[1]
                for label, (path, uid, gid, mode, old) in FILES.items()}

    def command(self, argv, *, timeout=30):
        result = subprocess.run(argv, input=b"", capture_output=True, check=False, timeout=timeout,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"})
        need(result.returncode == 0 and not result.stderr and len(result.stdout) <= 65536,
             "original command acknowledgement unavailable")
        return result.stdout

    def service_observation(self, service):
        need(service in DROPINS, "service outside fixed read inventory")
        keys = ("MainPID", "ActiveState", "SubState", "User", "Group", "ControlGroup",
                "FragmentPath", "DropInPaths", "NeedDaemonReload", "KillMode")
        raw = self.command(["/usr/bin/systemctl", "show", "--no-pager",
                            *[x for k in keys for x in ("-p", k)], service])
        lines = raw.decode("ascii").splitlines()
        props = dict(line.split("=", 1) for line in lines)
        user, group = (("mcpauth", "mcpauth") if service == EDGE_SERVICE else
                       ("jimran@abitcons.com", "mcpdev") if service == BACKEND else ("mcpdev", "mcpdev"))
        need(len(lines) == len(keys) and set(props) == set(keys)
             and props["ActiveState"] == "active" and props["SubState"] == "running"
             and props["User"] == user and props["Group"] == group
             and props["ControlGroup"] == "/system.slice/" + service
             and props["KillMode"] == "control-group"
             and props["FragmentPath"] == "/etc/systemd/system/" + service
             and tuple(props["DropInPaths"].split()) == DROPINS[service]
             and props["NeedDaemonReload"] == (
                 "yes" if self.daemon_pending and service == EDGE_SERVICE else "no"),
             "effective service impact differs: " + service)
        unit = regular(Path(props["FragmentPath"]), 0, 0, 0o644)[1]
        dropins = {p: regular(Path(p), 0, 0, 0o644)[1]["sha256"] for p in DROPINS[service]}
        return int(props["MainPID"]), {"unit_sha256": unit["sha256"], "dropins": dropins}

    def processes(self, *, omit=()):
        result = {}
        for label, service in SERVICE_LABELS.items():
            if label in omit:
                continue
            pid, observation = self.service_observation(service)
            need(observation == self.expected_services[service], "effective unit bytes changed")
            result[label] = process_identity(pid)
        for label in ("relay", "chrome", "egress", "xvfb", "tunnel"):
            if label in omit:
                continue
            raw, _ = regular(STATE / (label + ".pid"), 999, 988, 0o660, maximum=32)
            need(re.fullmatch(rb"[1-9][0-9]*\n?", raw) is not None, "pidfile format differs")
            result[label] = process_identity(int(raw))
        return result

    def http(self, url):
        need(url in ("http://127.0.0.1:8810/runtime-status", "http://127.0.0.1:8810/health",
                     "http://127.0.0.1:8794/healthz"), "HTTP endpoint outside read-only health scope")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(url, timeout=5) as response:
            need(response.status == 200 and response.geturl() == url,
                 "health status or exact localhost response URL differs")
            raw = response.read(16385)
        need(len(raw) <= 16384, "health response exceeds bound")
        return json.loads(raw, object_pairs_hook=unique_object)

    def backend_quiet(self):
        """Preserve the Map-owning backend; no debug/memory/job API is invented."""
        base = Path("/sys/fs/cgroup/system.slice")
        backend_pid = self.expected_processes["backend"]["pid"]
        members = {int(x) for x in (base / BACKEND / "cgroup.procs").read_text().split()}
        edge_members = {int(x) for x in (base / EDGE_SERVICE / "cgroup.procs").read_text().split()}
        need(members == {backend_pid}, "active MCP backend child requires completion before interruption")
        need(edge_members == {self.expected_processes["edge"]["pid"]},
             "Edge unit contains other work; its restart is not isolated")
        return {"backend_cgroup_members": sorted(members), "edge_cgroup_members": sorted(edge_members),
                "job_registry_enumerated": False, "job_reference_scope": JOB_SCOPE}

    def secrets_unchanged(self):
        core, _ = regular(CORE_SECRET, 999, 988, 0o600, maximum=128)
        need(sha(core) == CORE_SECRET_SHA, "Core edge-secret changed")
        legacy, _ = regular(LEGACY_SECRET, 999, 987, 0o640, maximum=128)
        need(sha(legacy) == LEGACY_SECRET_SHA, "legacy Edge token changed")

    def oauth_identity(self):
        raw, _ = regular(AUTH_SOURCE, 0, 0, self.expected_files["auth_source"]["mode"])
        source = AUTH_SOURCE.lstat()
        need(sha(raw) == AUTH_SOURCE_SHA and (source.st_dev, source.st_ino) == (
            self.plan["oauth_before"]["auth_source_dev"], self.plan["oauth_before"]["auth_source_ino"]),
            "OAuth source bytes/inode changed")
        need(AUTH_DATABASE.resolve(strict=True) == AUTH_DATABASE, "OAuth database symlink")
        info = AUTH_DATABASE.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
             and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (997, 987, 0o600)
             and 0 < info.st_size <= MAX_AUTH_DATABASE
             and (info.st_dev, info.st_ino) == (
                 self.plan["oauth_before"]["database_dev"], self.plan["oauth_before"]["database_ino"]),
             "persistent OAuth database identity/custody changed")
        raw = (Path("/proc") / str(self.expected_processes["edge"]["pid"]) / "environ").read_bytes()
        need(len(raw) <= 262144, "Edge environment exceeds bound")
        values = [x.split(b"=", 1)[1] for x in raw.split(b"\0") if x.startswith(b"AUTH_DB=")]
        need(len(values) <= 1 and (not values or values[0] == str(AUTH_DATABASE).encode()),
             "Edge does not use the preserved OAuth database")
        return info

    def backup_oauth_database(self):
        self.runtime.fresh()
        original = self.oauth_identity()
        # Existing WAL/SHM must be present; never use immutable=1 or create a
        # substitute source database. SQLite's online backup includes committed WAL.
        for suffix in ("-wal", "-shm"):
            regular(Path(str(AUTH_DATABASE) + suffix), 997, 987, 0o600,
                    maximum=MAX_AUTH_DATABASE)
        target = self.runtime._artifact("transport-oauth.sqlite")
        restore = self.runtime._artifact("transport-oauth.restore-check.sqlite")
        for path in (target, restore):
            for suffix in ("", "-wal", "-shm", "-journal"):
                candidate = Path(str(path) + suffix)
                need(not candidate.exists() and not candidate.is_symlink(),
                     "original OAuth backup or companion already exists")
        need(shutil.disk_usage(target.parent).free >=
             2 * MAX_AUTH_DATABASE + 128 * 1024 * 1024, "OAuth preservation space unavailable")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        end = min(time.monotonic() + 30, self.runtime.verified["deadline"])
        with closing(sqlite3.connect(AUTH_DATABASE.as_uri() + "?mode=ro", uri=True, timeout=2)) as source:
            source.execute("PRAGMA query_only=ON")
            page_size = source.execute("PRAGMA page_size").fetchone()[0]
            need(type(page_size) is int and 512 <= page_size <= 65536
                 and page_size & (page_size - 1) == 0, "OAuth database page size differs")
            def progress(status, remaining, total):
                self.runtime.fresh()
                need(time.monotonic() < end and total * page_size <= MAX_AUTH_DATABASE,
                     "OAuth backup budget exceeded")
            with closing(sqlite3.connect(target, timeout=2)) as destination:
                source.backup(destination, pages=128, progress=progress, sleep=0.01)
                destination.set_progress_handler(lambda: int(time.monotonic() >= end), 1000)
                need(destination.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
                     and destination.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                     "OAuth private snapshot integrity failed")
        now = self.oauth_identity()
        need((original.st_dev, original.st_ino) == (now.st_dev, now.st_ino),
             "OAuth database replaced during preservation")
        raw, observation = regular(target, 0, 0, 0o600, maximum=MAX_AUTH_DATABASE)
        self.runtime._write(restore, raw)
        with closing(sqlite3.connect(restore.as_uri() + "?mode=ro", uri=True, timeout=2)) as check:
            check.execute("PRAGMA query_only=ON")
            check.set_progress_handler(lambda: int(time.monotonic() >= end), 1000)
            need(check.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                 "OAuth restore copy integrity failed")
        need(regular(restore, 0, 0, 0o600, maximum=MAX_AUTH_DATABASE)[1]["sha256"] ==
             observation["sha256"], "OAuth restore bytes differ")
        for path in (target, restore):
            for suffix in ("-wal", "-shm", "-journal"):
                need(not Path(str(path) + suffix).exists(), "OAuth snapshot is not standalone")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        self.rc._fsync_directory(target.parent)
        return {"name": target.name, "restore_name": restore.name, "sha256": observation["sha256"],
                "source_dev": original.st_dev, "source_ino": original.st_ino,
                "committed_wal_included": True, "restore_copy_verified": True}

    def before(self):
        self.runtime.fresh()
        now = int(time.time())
        need(-30 <= now - self.plan["observed_at_unix"] <= 300,
             "initial transport observation is stale")
        need(self.files() == self.expected_files, "reviewed transport preimages changed")
        need(self.processes() == self.expected_processes, "original process identity changed")
        need(protocol_environment(self.expected_processes["relay"]["pid"]) in (None, "1")
             and protocol_environment(self.expected_processes["edge"]["pid"]) in (None, "1"),
             "original processes already selected another protocol")
        status = self.http("http://127.0.0.1:8810/runtime-status")
        validate_relay_status(status, self.expected_processes["relay"]["pid"])
        need(status == self.plan["relay_status_before"], "Relay prestate changed")
        need(self.http("http://127.0.0.1:8794/healthz").get("status") == "ok", "Edge is not healthy")
        self.secrets_unchanged()
        self.oauth_identity()
        originals = {label: regular(path, uid, gid, mode)[0]
                     for label, (path, uid, gid, mode, old) in FILES.items() if old is not None}
        originals["core_secret"] = regular(CORE_SECRET, 999, 988, 0o600, maximum=128)[0]
        self.sources = candidate_bytes(self.manifest, originals, self.source)
        need({label: sha(raw) for label, raw in self.sources.items()} == self.plan["installed_sha256"],
             "signed candidate inventory differs")
        self.runtime.fresh()

    def backup(self):
        need(self.sources is not None and self.backup_index is None, "backup boundary not initialized")
        need(self.files() == self.expected_files, "preimages changed before private backup")
        result = {}
        for label, (path, uid, gid, mode, old) in FILES.items():
            before = self.expected_files[label]
            if old is None:
                result[label] = {"was_absent": True, "original_custody": before}
                continue
            raw, observation = regular(path, uid, gid, mode)
            need(observation == before, "preimage changed during backup")
            saved = self.runtime._write(self.runtime._artifact("transport-" + label + ".preimage"), raw)
            result[label] = {**saved, "was_absent": False, "original_custody": before}
        oauth = self.backup_oauth_database()
        index = {
            "schema": SCHEMA + ".preimages", "release_id": self.manifest["release_id"],
            "commit": self.runtime.commit, "manifest_sha256": self.runtime.digest,
            "files": result, "oauth_backup": oauth, "automatic_restore_permitted": False,
            "legacy_fallback_permitted": False,
        }
        self.backup_index = self.runtime._write(
            self.runtime._artifact("transport-preimages.json"), canonical(index) + b"\n")
        self.verify_backups()
        return {"preimage_index_sha256": self.backup_index["sha256"],
                "existing_preimages": sum(v["was_absent"] is False for v in result.values()),
                "preserved_absence_records": sum(v["was_absent"] is True for v in result.values()),
                "oauth_backup_sha256": oauth["sha256"],
                "automatic_restore_permitted": False}

    def verify_backups(self):
        need(self.backup_index is not None, "private preservation is missing")
        path = self.runtime._artifact("transport-preimages.json")
        raw, _ = regular(path, 0, 0, 0o600)
        need(sha(raw) == self.backup_index["sha256"], "private preimage index changed")
        index = json.loads(raw, object_pairs_hook=unique_object)
        oauth = index["oauth_backup"]
        for suffix in ("transport-oauth.sqlite", "transport-oauth.restore-check.sqlite"):
            data, _ = regular(self.runtime._artifact(suffix), 0, 0, 0o600, maximum=MAX_AUTH_DATABASE)
            need(sha(data) == oauth["sha256"], "OAuth backup/restore bytes changed")
        for label, record in index["files"].items():
            if record["was_absent"]:
                continue
            raw, _ = regular(self.runtime._artifact("transport-" + label + ".preimage"), 0, 0, 0o600)
            need(sha(raw) == record["sha256"] == self.plan["files_before"][label]["sha256"],
                 "private original preimage changed")

    def guard(self, *, omit=()):
        self.runtime.effect_prestate(prepared=True)
        need(self.runtime.route.read_new_v2_services() == {
            service: "active" for service in self.runtime.transport.FixedV2NewServiceStopper.STOP_ORDER},
             "private services are not active behind the held route")
        self.secrets_unchanged()
        self.oauth_identity()
        need(self.files() == self.expected_files, "transport bytes/custody drifted")
        need(self.processes(omit=omit) ==
             {k: v for k, v in self.expected_processes.items() if k not in omit},
             "protected or original process changed")
        self.verify_backups()

    def narrow_auth_source(self):
        """Explicitly approved removal of write bits, preserving bytes and inode."""
        self.guard()
        need(self.expected_files["auth_source"] == self.plan["files_before"]["auth_source"],
             "original OAuth source custody effect cannot repeat")
        fd = os.open(AUTH_SOURCE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            raw = os.read(fd, MAX_FILE + 1)
            expected = self.plan["oauth_before"]
            need((before.st_dev, before.st_ino) == (expected["auth_source_dev"], expected["auth_source_ino"])
                 and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                 and (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) == (0, 0, 0o666)
                 and len(raw) == before.st_size and sha(raw) == AUTH_SOURCE_SHA,
                 "OAuth source changed before explicit custody narrowing")
            self.guard()
            os.fchmod(fd, 0o644)
            os.fsync(fd)
            after, live = os.fstat(fd), AUTH_SOURCE.lstat()
            need((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino) == (live.st_dev, live.st_ino)
                 and (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (0, 0, 0o644),
                 "OAuth source narrowing acknowledgement differs")
        finally:
            os.close(fd)
        self.expected_files["auth_source"]["mode"] = 0o644
        self.rc._fsync_directory(AUTH_SOURCE.parent)
        self.guard()
        return {"sha256": AUTH_SOURCE_SHA, "uid": 0, "gid": 0, "mode_before": 0o666,
                "mode_after": 0o644, "dev": after.st_dev, "ino": after.st_ino,
                "bytes_unchanged": True, "inode_unchanged": True}

    def install(self, label):
        need(label in FILES and label != "auth_source" and self.sources is not None,
             "file outside original replacement inventory")
        self.guard()
        before, raw = self.expected_files[label], self.sources[label]
        path, uid, gid, mode, _ = FILES[label]
        need(before == self.plan["files_before"][label], "original install cannot be repeated")
        temporary = path.with_name("." + path.name + "." + self.manifest["release_id"] + ".prepared")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                need(written > 0, "candidate write incomplete")
                view = view[written:]
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        self.guard()
        # The global guard reads several files/backups. Recheck this exact target
        # after those reads, immediately before its original link/rename.
        _, current = regular(path, uid, gid, before["mode"], absent=before["sha256"] is None)
        need(current == before, "target changed after the broad before-effect check")
        if before["sha256"] is None:
            os.link(temporary, path, follow_symlinks=False)
            os.unlink(temporary)
        else:
            os.replace(temporary, path)
        self.rc._fsync_directory(path.parent)
        self.expected_files[label] = {**before, "sha256": sha(raw), "size": len(raw)}
        if label == "edge_unit":
            self.expected_services[EDGE_SERVICE]["unit_sha256"] = sha(raw)
            self.daemon_pending = True
        need(self.files() == self.expected_files, "installed file acknowledgement differs")

    def daemon_reload(self):
        need(self.daemon_pending, "daemon reload cannot repeat")
        self.guard()
        need(not self.command(["/usr/bin/systemctl", "daemon-reload"]),
             "daemon reload acknowledgement differs")
        self.daemon_pending = False
        self.guard()

    def wait_relay_replacement(self, old, pidfd):
        end = min(time.monotonic() + 120, self.runtime.verified["deadline"])
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        while not poller.poll(0):
            self.runtime.fresh()
            need(time.monotonic() < end, "original Relay drain outcome is unresolved")
            self.guard(omit={"relay"})
            time.sleep(0.25)
        # The already-running watchdog alone creates the replacement.
        while time.monotonic() < end:
            self.runtime.fresh()
            self.guard(omit={"relay"})
            try:
                observed = self.processes()["relay"]
                if observed["pid"] != old["pid"]:
                    need({k: v for k, v in observed.items() if k not in ("pid", "start_ticks")} ==
                         {k: v for k, v in old.items() if k not in ("pid", "start_ticks")}
                         and observed["start_ticks"] > old["start_ticks"],
                         "watchdog replacement identity differs")
                    need(protocol_environment(observed["pid"]) == "2", "replacement Relay protocol differs")
                    health = self.http("http://127.0.0.1:8810/health")
                    if not all(health.get(k) is True for k in ("ok", "ready", "authenticated", "target_ready")):
                        time.sleep(0.25)
                        continue
                    validate_relay_status(self.http("http://127.0.0.1:8810/runtime-status"), observed["pid"])
                    self.expected_processes["relay"] = observed
                    return observed
            except (ValueError, FileNotFoundError, ProcessLookupError, ConnectionError, urllib.error.URLError):
                # Read-only readiness observation may race the watchdog pidfile
                # update or browser startup. No effect is repeated while waiting.
                pass
            time.sleep(0.25)
        raise ValueError("Relay/Edge preparation: replacement Relay acknowledgement unresolved")

    def drain_relay_once(self):
        self.guard()
        old = self.expected_processes["relay"]
        validate_relay_status(self.http("http://127.0.0.1:8810/runtime-status"), old["pid"])
        fd = os.pidfd_open(old["pid"], 0)
        try:
            need(process_identity(old["pid"]) == old, "Relay changed before original PIDFD signal")
            signal.pidfd_send_signal(fd, signal.SIGTERM, None, 0)
            new = self.wait_relay_replacement(old, fd)
        finally:
            os.close(fd)
        self.guard()
        return {"original": old, "replacement": new, "signal_count": 1,
                "graceful_original_drain": True, "watchdog_restarted": False}

    def restart_edge_once(self):
        self.guard()
        quiet = self.backend_quiet()
        old = self.expected_processes["edge"]
        need(self.http("http://127.0.0.1:8794/healthz").get("status") == "ok",
             "original Edge health changed")
        self.guard()
        self.backend_quiet()
        need(not self.command(["/usr/bin/systemctl", "restart", "--", EDGE_SERVICE], timeout=60),
             "original Edge restart acknowledgement unavailable")
        pid, unit = self.service_observation(EDGE_SERVICE)
        need(unit == self.expected_services[EDGE_SERVICE], "replacement Edge unit changed")
        new = process_identity(pid)
        need(new["pid"] != old["pid"] and new["start_ticks"] > old["start_ticks"]
             and {k: v for k, v in new.items() if k not in ("pid", "start_ticks")} ==
                 {k: v for k, v in old.items() if k not in ("pid", "start_ticks")}
             and protocol_environment(pid) == "2", "replacement Edge identity/protocol differs")
        self.expected_processes["edge"] = new
        end = min(time.monotonic() + 20, self.runtime.verified["deadline"])
        while True:
            self.guard()
            try:
                need(self.http("http://127.0.0.1:8794/healthz").get("status") == "ok",
                     "replacement Edge health differs")
                break
            except (ConnectionError, urllib.error.URLError):
                need(time.monotonic() < end, "replacement Edge acknowledgement unresolved")
                time.sleep(0.25)
        self.backend_quiet()
        return {"original": old, "replacement": new, "restart_count": 1,
                "transport_interruption": "bounded_interruption_preserve_backend",
                "graceful_drain_claimed": False, "backend_preserved": True,
                "quiet_boundary": quiet}

    def execute(self, journal):
        return execute(self, journal)


def execute(adapter, journal):
    """One journaled sequence. Exceptions deliberately leave all originals intact."""
    adapter.guard()
    need(adapter.backup_index is not None, "preserved preimages required before transport effects")
    journal.record("transport_auth_source_custody_narrow_intent",
                   original=adapter.plan["oauth_before"])
    oauth_source = adapter.narrow_auth_source()
    journal.record("transport_auth_source_custody_narrow_verified", readback=oauth_source)
    for label in ("relay_launcher", "edge_unit"):
        journal.record("transport_file_install_intent", label=label)
        adapter.install(label)
        journal.record("transport_file_install_verified", label=label)
    journal.record("transport_daemon_reload_intent")
    adapter.daemon_reload()
    journal.record("transport_daemon_reload_verified")
    for label in sorted(set(FILES) - {"relay_launcher", "edge_unit", "ready_marker", "auth_source"}):
        journal.record("transport_file_install_intent", label=label)
        adapter.install(label)
        journal.record("transport_file_install_verified", label=label)
    journal.record("transport_readiness_marker_intent")
    adapter.install("ready_marker")
    journal.record("transport_readiness_marker_verified")
    journal.record("transport_relay_original_sigterm_intent",
                   original_process=adapter.plan["processes_before"]["relay"])
    relay = adapter.drain_relay_once()
    journal.record("transport_relay_original_drain_verified", readback=relay)
    journal.record("transport_edge_original_restart_intent",
                   original_process=adapter.plan["processes_before"]["edge"],
                   transport_interruption=INTERRUPTION["edge"],
                   known_job_references=adapter.plan["known_job_references"],
                   job_reference_scope=JOB_SCOPE)
    edge = adapter.restart_edge_once()
    journal.record("transport_edge_original_restart_verified", readback=edge)
    adapter.guard()
    need(adapter.expected_processes.keys() == adapter.plan["processes_before"].keys()
         and all(adapter.expected_processes[label] == adapter.plan["processes_before"][label]
                 for label in PROTECTED), "protected processes changed")
    value = {
        "schema": SCHEMA + ".result", "installed": True,
        "installed_sha256": adapter.plan["installed_sha256"],
        "preimage_index_sha256": adapter.backup_index["sha256"],
        "relay": relay, "edge": edge, "oauth_source_custody": oauth_source,
        "protected_processes_preserved": True,
        "protected_processes": {k: adapter.expected_processes[k] for k in sorted(PROTECTED)},
        "known_job_references": adapter.plan["known_job_references"],
        "job_reference_scope": JOB_SCOPE, "job_registry_enumerated": False,
        "backend_memory_preserved": True, "original_request_replayed": False,
        "native_mutations_performed": False, "automatic_restore_permitted": False,
        "legacy_fallback_permitted": False, "activation_performed": False,
    }
    journal.record("transport_preparation_verified", readback_sha256=sha(canonical(value)))
    return value
