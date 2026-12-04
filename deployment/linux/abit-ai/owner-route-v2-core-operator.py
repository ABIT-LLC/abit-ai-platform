"""Fixed Core operator readbacks and CAS for the separate protocol-2 ledger.

This helper is inert until reviewed source pins are filled. It runs as the Core
service UID through sudo -n, reads one bounded command on stdin, and fences the
original command ID on disk before invoking OwnerRouteRegistry.operator_cas.
It also reads the serving primary process, distinct private WebUI DB, and backup
without mutation. It never signs a receipt or retries an uncertain CAS.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

APPROVED_LEDGER_PATH = '/srv/abit-dev-linux/abit-ai/data/owner-route-v2/agentic-governance.sqlite'
APPROVED_OWNER_UID = 999
APPROVED_OWNER_ID = '03519eef-e01d-4c45-8e07-266b35d0ac91'
APPROVED_TARGET_ID = 'E28408DAF224F95B58BB722955E18119'
APPROVED_CONNECTION_HASH = 'c82b30d513a54c8eae59692a88b55272e8dd58634db661420ef37b3b0aa61d10'
APPROVED_KEY_SHA256 = '6d65550158b7ed851fc3f52c2a91e27f24816d302ccc3a7a12311e0ab1628dda'
APPROVED_HELD_EPOCH = 1
APPROVED_FINAL_EPOCH = 2
APPROVED_RELEASE_ID = 'ABIT-ORCH-21-20261204-v2'
APPROVED_OLD_LEDGER_PATH = '/srv/abit-dev-linux/abit-ai/data/agentic-governance.sqlite'
OLD_PRIMARY_UNIT = "abit-ai.service"
OLD_PRIMARY_LAUNCHER = Path("/srv/abit-dev-linux/abit-ai/deployment/run-production.py")
OLD_PRIMARY_PYTHON = Path("/srv/abit-dev-linux/abit-ai/venv/bin/python")
PROC_ROOT = Path("/proc")

_COMMAND = re.compile(r"orch21-v2-(?:(?:hold|prepare)-)?[0-9a-f]{64}\Z")
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9_.@:-]{1,160}\Z")


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate operator command key")
        value[key] = item
    return value


def _private_ledger() -> Path:
    values = (APPROVED_LEDGER_PATH, APPROVED_OWNER_UID, APPROVED_OWNER_ID,
              APPROVED_TARGET_ID, APPROVED_CONNECTION_HASH, APPROVED_KEY_SHA256,
              APPROVED_HELD_EPOCH, APPROVED_FINAL_EPOCH, APPROVED_RELEASE_ID)
    if any(value is None for value in values):
        raise ValueError("reviewed Core operator source pins are unavailable")
    if (type(APPROVED_OWNER_UID) is not int or os.geteuid() != APPROVED_OWNER_UID
            or type(APPROVED_HELD_EPOCH) is not int or APPROVED_HELD_EPOCH < 1
            or type(APPROVED_FINAL_EPOCH) is not int
            or APPROVED_FINAL_EPOCH != APPROVED_HELD_EPOCH + 1
            or type(APPROVED_LEDGER_PATH) is not str
            or not APPROVED_LEDGER_PATH.startswith("/")
            or Path(APPROVED_LEDGER_PATH).resolve() != Path(APPROVED_LEDGER_PATH)
            or not _ID.fullmatch(APPROVED_OWNER_ID)
            or not _ID.fullmatch(APPROVED_TARGET_ID)
            or not _HEX64.fullmatch(APPROVED_CONNECTION_HASH)
            or not _HEX64.fullmatch(APPROVED_KEY_SHA256)
            or not re.fullmatch(r"ABIT-ORCH-21-[A-Za-z0-9-]{8,80}", APPROVED_RELEASE_ID)):
        raise ValueError("invalid Core operator source pins")
    ledger = Path(APPROVED_LEDGER_PATH)
    parent = ledger.parent.lstat()
    info = ledger.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) != 0o700
            or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("private Core operator ledger identity differs")
    return ledger


def _route(command: dict) -> dict:
    expected_keys = {"schema", "release_id", "manifest_sha256", "commit",
                     "operator_id", "maintenance_epoch", "route"}
    if type(command) is not dict or set(command) not in (
            expected_keys, expected_keys | {"activation_journal_sha256"}):
        raise ValueError("operator command shape differs")
    if (command["schema"] != "abit.orch21.owner-route-v2.operator-command.v1"
            or command["release_id"] != APPROVED_RELEASE_ID
            or type(command["manifest_sha256"]) is not str
            or not _HEX64.fullmatch(command["manifest_sha256"])
            or type(command["commit"]) is not str
            or not _HEX40.fullmatch(command["commit"])
            or type(command["operator_id"]) is not str
            or not _ID.fullmatch(command["operator_id"])
            or type(command["maintenance_epoch"]) is not int
            or command["maintenance_epoch"] < 1):
        raise ValueError("operator command release identity differs")
    route = command["route"]
    rollback = (type(route) is dict
                and (route.get("state"), route.get("expected_epoch"))
                    == ("held", APPROVED_FINAL_EPOCH))
    if ("activation_journal_sha256" in command) != rollback:
        raise ValueError("operator rollback journal binding differs")
    if "activation_journal_sha256" in command and (
            type(command["activation_journal_sha256"]) is not str or
            not _HEX64.fullmatch(command["activation_journal_sha256"])):
        raise ValueError("operator rollback journal digest differs")
    if (type(route) is not dict or set(route) != {
            "owner", "connection_hash", "target_id", "key_sha256",
            "state", "expected_epoch", "command_id"}):
        raise ValueError("operator route command shape differs")
    if (route["owner"] != APPROVED_OWNER_ID
            or route["connection_hash"] != APPROVED_CONNECTION_HASH
            or route["target_id"] != APPROVED_TARGET_ID
            or route["key_sha256"] != APPROVED_KEY_SHA256
            or not (
                (route["state"], route["expected_epoch"]) in (
                    ("enabled", APPROVED_HELD_EPOCH),
                    ("held", APPROVED_FINAL_EPOCH))
                or (APPROVED_HELD_EPOCH == 1
                    and (route["state"], route["expected_epoch"]) == ("held", 0)))):
        raise ValueError("operator route identity or epoch differs")
    command_id = route["command_id"]
    if type(command_id) is not str or not _COMMAND.fullmatch(command_id):
        raise ValueError("operator route command ID differs")
    prefix = ("orch21-v2-prepare-" if route["expected_epoch"] == 0
              else "orch21-v2-hold-" if route["state"] == "held"
              else "orch21-v2-")
    unsigned = {key: value for key, value in command.items() if key != "schema"}
    unsigned["route"] = {key: value for key, value in route.items()
                         if key != "command_id"}
    if command_id != prefix + hashlib.sha256(_canonical(unsigned)).hexdigest():
        raise ValueError("operator route command digest differs")
    return route


def _fence(ledger: Path, command_id: str, digest: str) -> None:
    path = ledger.parent / ("operator-" + command_id + ".intent")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        raw = (digest + "\n").encode("ascii")
        if os.write(fd, raw) != len(raw):
            raise OSError("operator intent write was incomplete")
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(ledger.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def execute(command: dict, *, registry_factory=None) -> dict:
    ledger = _private_ledger()
    route = _route(command)
    os.environ["DATA_DIR"] = str(ledger.parent)
    os.environ["ABIT_ORCH21_OWNER_ROUTE_PROTOCOL"] = "2"
    if registry_factory is None:
        from open_webui.utils.agentic_owner_route_protocol import OwnerRouteRegistry
        registry_factory = OwnerRouteRegistry
    registry = registry_factory(ledger)
    before = registry.get(APPROVED_OWNER_ID)
    expected_before = None if route["expected_epoch"] == 0 else {
        "owner": APPROVED_OWNER_ID,
        "connection_hash": APPROVED_CONNECTION_HASH,
        "target_id": APPROVED_TARGET_ID,
        "key_sha256": APPROVED_KEY_SHA256,
        "epoch": route["expected_epoch"],
        "state": "held" if route["state"] == "enabled" else "enabled",
    }
    if before != expected_before:
        raise ValueError("operator route preimage differs")
    _fence(ledger, route["command_id"], hashlib.sha256(_canonical(command)).hexdigest())
    after = registry.operator_cas(**route)
    expected_after = {
        "owner": APPROVED_OWNER_ID, "connection_hash": APPROVED_CONNECTION_HASH,
        "target_id": APPROVED_TARGET_ID, "key_sha256": APPROVED_KEY_SHA256,
        "epoch": route["expected_epoch"] + 1, "state": route["state"],
    }
    if type(after) is not dict or after != expected_after:
        raise ValueError("operator route CAS result differs")
    return after


def read_route(*, registry_factory=None, allow_absent=False) -> dict | None:
    ledger = _private_ledger()
    os.environ["DATA_DIR"] = str(ledger.parent)
    os.environ["ABIT_ORCH21_OWNER_ROUTE_PROTOCOL"] = "2"
    if registry_factory is None:
        from open_webui.utils.agentic_owner_route_protocol import OwnerRouteRegistry
        registry_factory = OwnerRouteRegistry
    row = registry_factory(ledger).get(APPROVED_OWNER_ID)
    if row is None and allow_absent:
        return None
    if type(row) is not dict or set(row) != {
            "owner", "connection_hash", "target_id", "key_sha256", "epoch", "state"}:
        raise ValueError("operator route readback differs")
    return row


def read_old_primary_identity() -> dict:
    """Read the serving process and its exact ledger inode without mutation."""
    _private_ledger()
    old = APPROVED_OLD_LEDGER_PATH
    if (type(old) is not str or not old.startswith("/")
            or Path(old).resolve(strict=True) != Path(old)
            or old == APPROVED_LEDGER_PATH):
        raise ValueError("reviewed old primary ledger path is unavailable")
    try:
        result = subprocess.run(
            ["systemctl", "show", OLD_PRIMARY_UNIT, "-p", "MainPID",
             "-p", "ActiveState", "--no-pager"],
            capture_output=True, text=True, timeout=3, check=True,
        )
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines()
                      if line.count("=") == 1)
        if (result.stderr or len(result.stdout) > 256
                or set(fields) != {"MainPID", "ActiveState"}
                or fields["ActiveState"] != "active"):
            raise ValueError("old primary service is not active")
        pid = int(fields["MainPID"])
        if pid <= 1:
            raise ValueError("old primary process is unavailable")
        proc = PROC_ROOT / str(pid)
        status = (proc / "status").read_text()
        uids = [line for line in status.splitlines() if line.startswith("Uid:")]
        if (len(uids) != 1
                or [int(item) for item in uids[0].split()[1:]]
                   != [APPROVED_OWNER_UID] * 4):
            raise ValueError("old primary user changed")
        python = str(OLD_PRIMARY_PYTHON)
        launcher = OLD_PRIMARY_LAUNCHER
        cmdline = (proc / "cmdline").read_bytes()
        if cmdline != (python + "\0" + str(launcher) + "\0").encode():
            raise ValueError("old primary command changed")
        stat_fields = (proc / "stat").read_text().rpartition(") ")[2].split()
        if len(stat_fields) < 20 or not stat_fields[19].isdigit():
            raise ValueError("old primary start time is unavailable")
        script = launcher.lstat()
        if (not stat.S_ISREG(script.st_mode)
                or script.st_uid != APPROVED_OWNER_UID
                or stat.S_IMODE(script.st_mode) & 0o002
                or not 0 < script.st_size <= 1024 * 1024):
            raise ValueError("old primary launcher changed")
        old_info = Path(old).lstat()
        mounted = (proc / "root" / Path(old).relative_to("/")).stat()
        if (not stat.S_ISREG(old_info.st_mode)
                or old_info.st_uid != APPROVED_OWNER_UID
                or stat.S_IMODE(old_info.st_mode) != 0o600
                or (old_info.st_dev, old_info.st_ino)
                   != (mounted.st_dev, mounted.st_ino)):
            raise ValueError("old primary ledger inode changed")
        return {
            "pid": pid,
            "start_ticks": int(stat_fields[19]),
            "cmdline_sha256": hashlib.sha256(cmdline).hexdigest(),
            "launcher_sha256": hashlib.sha256(launcher.read_bytes()).hexdigest(),
            "ledger_dev": old_info.st_dev,
            "ledger_ino": old_info.st_ino,
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("old primary process or ledger identity is unavailable") from None


def read_private_webui_db() -> dict:
    """Prove separate private/old DB inodes and the sealed private backup."""
    ledger = _private_ledger()
    primary = read_old_primary_identity()
    private = ledger.parent / "webui.db"
    old = Path(APPROVED_OLD_LEDGER_PATH).parent / "webui.db"
    backup = ledger.parent / "webui.db.backup"
    private_info = private.lstat()
    old_info = old.lstat()
    mounted = (PROC_ROOT / str(primary["pid"]) / "root"
               / old.relative_to("/")).stat()
    backup_info = backup.lstat()
    if (not stat.S_ISREG(private_info.st_mode)
            or private_info.st_uid != APPROVED_OWNER_UID
            or stat.S_IMODE(private_info.st_mode) != 0o600
            or not stat.S_ISREG(old_info.st_mode)
            or old_info.st_uid != APPROVED_OWNER_UID
            or (old_info.st_dev, old_info.st_ino)
               != (mounted.st_dev, mounted.st_ino)
            or (private_info.st_dev, private_info.st_ino)
               == (old_info.st_dev, old_info.st_ino)
            or not stat.S_ISREG(backup_info.st_mode)
            or backup_info.st_uid != APPROVED_OWNER_UID
            or stat.S_IMODE(backup_info.st_mode) != 0o600
            or backup_info.st_nlink != 1
            or backup_info.st_size <= 0
            or (backup_info.st_dev, backup_info.st_ino)
               in {(private_info.st_dev, private_info.st_ino),
                   (old_info.st_dev, old_info.st_ino)}):
        raise ValueError("private WebUI database or backup identity differs")
    digest = hashlib.sha256()
    fd = os.open(backup, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if (before.st_dev != backup_info.st_dev
                or before.st_ino != backup_info.st_ino
                or before.st_uid != backup_info.st_uid
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_nlink != 1):
            raise ValueError("private WebUI backup changed before read")
        for block in iter(lambda: os.read(fd, 1024 * 1024), b""):
            digest.update(block)
        after = os.fstat(fd)
        if (before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ino != after.st_ino):
            raise ValueError("private WebUI backup changed during read")
    finally:
        os.close(fd)
    if (read_old_primary_identity() != primary
            or (private.stat().st_dev, private.stat().st_ino)
               != (private_info.st_dev, private_info.st_ino)
            or (old.stat().st_dev, old.stat().st_ino)
               != (old_info.st_dev, old_info.st_ino)
            or (backup.stat().st_dev, backup.stat().st_ino)
               != (backup_info.st_dev, backup_info.st_ino)):
        raise ValueError("old primary or private database changed during proof")
    return {
        "path": str(private), "old_primary_path": str(old),
        "owner_uid": APPROVED_OWNER_UID, "mode": 0o600,
        "private_dev": private_info.st_dev, "private_ino": private_info.st_ino,
        "old_primary_dev": old_info.st_dev, "old_primary_ino": old_info.st_ino,
        "owner_user_verified": True, "distinct_inode_verified": True,
        "backup_sha256": digest.hexdigest(),
    }


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in (
            "route-read", "route-absent", "route-cas", "primary-read", "private-db-read"):
        raise SystemExit("fixed operator action required")
    if sys.argv[1] == "route-read":
        result = read_route()
    elif sys.argv[1] == "route-absent":
        result = read_route(allow_absent=True)
    elif sys.argv[1] == "primary-read":
        result = read_old_primary_identity()
    elif sys.argv[1] == "private-db-read":
        result = read_private_webui_db()
    else:
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096 or not raw or sys.stdin.buffer.read(1):
            raise SystemExit("bounded operator command required")
        command = json.loads(raw, object_pairs_hook=_unique)
        if raw != _canonical(command):
            raise SystemExit("canonical operator command required")
        result = execute(command)
    sys.stdout.buffer.write(_canonical(result) + b"\n")


if __name__ == "__main__":
    main()
