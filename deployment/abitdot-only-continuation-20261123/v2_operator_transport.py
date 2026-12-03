"""Fixed ABIT-DEV-LINUX Core CAS and Laldin guest command route.

Source-only operator transport. The release controller remains held until a
reviewed action object supplies all signed receipt and readback methods. This
module cannot sign acknowledgements, switch images, or replay an uncertain
command. It accepts no caller-selected host, binary, helper or shell command.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess

CORE_HELPER = Path("/srv/abit-dev-linux/abit-ai/deployment/linux/abit-ai/owner-route-v2-core-operator.py")
CORE_PYTHON = "/srv/abit-dev-linux/abit-ai/venv/bin/python"
CORE_RUNTIME = "/srv/abit-dev-linux/abit-ai/current/runtime"
SSH_CONFIG = Path("/srv/abit-dev-linux/.orch21-laldin-route/ssh_config")
SSH_HOST = "orch21-laldin-erp-guest"
SSH_KNOWN_HOSTS = Path("/srv/abit-dev-linux/abit-ai/deployment/agentic-orchestration-recovery-20261123/PROMPT_22_PRESERVATION_20261128T165901Z/ORCH21_LALDIN_GUEST_DISCOVERY_20261202/known_hosts")
APPROVED_SSH_KNOWN_HOSTS_SHA256 = "0941f9e7cb2bf4cb4a93fef2a9acd23f23bede29dab21842cfb4d359b141d38b"
APPROVED_SSH_CONFIG_SHA256 = "fc10802b61a46aca46083b870af43d84f98678dc3bfc4ee1e15bdca5a44e5cb9"
GUEST_OPERATOR_PATH = "/root/erp_eight_service_operator.py"
GUEST_OPERATOR_SCHEMA = "abit.orch21.erp-eight-service-operator.v1"
GUEST_OPERATOR_MODES = frozenset(("preflight", "install", "readback", "rollback", "journal-read"))
GUEST_JOURNAL_PATH = "/var/lib/abit-erp-agentic-channel-v2/post.sqlite"
GUEST_JOURNAL_SCHEMA_SHA256 = "4aa320ef038837fe8c60fe1172d6a6a3fef845f9cbcf5209b0781cde4e569411"
MAX_GUEST_SNAPSHOT_BYTES = 64 * 1024 * 1024
GUEST_IMAGE_ROLES = frozenset(("backend_worker", "scheduler", "frontend"))
GUEST_CONTAINER_ROLES = frozenset((
    "backend", "agentic_governance_worker", "scheduler", "frontend",
    "db", "redis_cache", "redis_queue", "websocket",
))
_RELEASE_ID = re.compile(r"ABIT-ORCH-21-[A-Za-z0-9-]{8,80}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class OperatorRouteDenied(RuntimeError):
    pass


def _sha(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            raise OperatorRouteDenied("operator route file is not bounded and regular")
        chunks = []
        remaining = info.st_size
        while remaining:
            item = os.read(fd, min(65536, remaining))
            if not item:
                raise OperatorRouteDenied("operator route file changed while reading")
            chunks.append(item)
            remaining -= len(item)
        return hashlib.sha256(b"".join(chunks)).hexdigest()
    finally:
        os.close(fd)


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise OperatorRouteDenied("duplicate guest operator receipt field")
        value[key] = item
    return value


class FixedV2OperatorCommandRoute:
    def __init__(self, *, core_helper_sha256: str, ssh_config_sha256: str):
        if (type(core_helper_sha256) is not str or len(core_helper_sha256) != 64
                or type(ssh_config_sha256) is not str or len(ssh_config_sha256) != 64
                or ssh_config_sha256 != APPROVED_SSH_CONFIG_SHA256
                or _sha(CORE_HELPER) != core_helper_sha256
                or _sha(SSH_CONFIG) != ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("fixed Core/SSH operator source identity differs")
        for path in (SSH_CONFIG, SSH_KNOWN_HOSTS):
            info = path.lstat()
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise OperatorRouteDenied("pinned guest SSH trust file is not private to operator")
        self.core_helper_sha256 = core_helper_sha256
        self.ssh_config_sha256 = ssh_config_sha256

    def _core(self, operation: str, payload: bytes = b"") -> dict:
        if operation not in ("route-read", "route-cas"):
            raise OperatorRouteDenied("unreviewed Core operator operation")
        if _sha(CORE_HELPER) != self.core_helper_sha256:
            raise OperatorRouteDenied("installed Core operator helper changed")
        argv = ["/usr/bin/sudo", "-n", "-u", "mcpdev", "/usr/bin/env",
                "PYTHONPATH=" + CORE_RUNTIME, "PYTHON_DOTENV_DISABLED=1",
                "ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2", CORE_PYTHON,
                str(CORE_HELPER), operation]
        result = subprocess.run(argv, input=payload, capture_output=True,
                                timeout=20, check=False)
        if result.returncode != 0 or len(result.stdout) > 4096 or result.stderr:
            raise OperatorRouteDenied("fixed Core operator command outcome is unknown")
        try:
            row = json.loads(result.stdout)
        except (UnicodeDecodeError, ValueError) as error:
            raise OperatorRouteDenied("fixed Core operator readback is invalid") from error
        if type(row) is not dict or set(row) != {
                "owner", "connection_hash", "target_id", "key_sha256",
                "epoch", "state"}:
            raise OperatorRouteDenied("fixed Core operator readback shape differs")
        return row

    def read_owner_route(self) -> dict:
        return self._core("route-read")

    def original_cas(self, command: dict) -> dict:
        if type(command) is not dict or command.get("schema") != (
                "abit.orch21.owner-route-v2.operator-command.v1"):
            raise OperatorRouteDenied("fixed Core operator command schema differs")
        raw = _canonical(command)
        if len(raw) > 4096:
            raise OperatorRouteDenied("fixed Core operator command is unbounded")
        return self._core("route-cas", raw)

    def guest_legacy_channel_status(self) -> str:
        """Read only: no guest service or container mutation is exposed here."""
        if (_sha(SSH_CONFIG) != self.ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("guest SSH route changed")
        argv = ["/usr/bin/ssh", "-F", str(SSH_CONFIG), "-T",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "StrictHostKeyChecking=yes", SSH_HOST,
                "sudo -n systemctl show -p ActiveState -p MainPID "
                "abit-erp-agentic-channel.service"]
        result = subprocess.run(argv, input=b"", capture_output=True,
                                timeout=20, check=False)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 256:
            raise OperatorRouteDenied("fixed guest status outcome is unknown")
        try:
            lines = result.stdout.decode("ascii").splitlines()
        except UnicodeDecodeError as error:
            raise OperatorRouteDenied("fixed guest status readback is invalid") from error
        fields = dict(item.split("=", 1) for item in lines if item.count("=") == 1)
        if (len(lines) != 2 or set(fields) != {"ActiveState", "MainPID"}
                or fields["ActiveState"] != "active"
                or not fields["MainPID"].isdigit()
                or int(fields["MainPID"]) < 2):
            raise OperatorRouteDenied("legacy ERP channel is not proven active")
        return "active"


    def guest_operator(self, mode: str, *, release_id: str,
                       manifest_sha256: str, operator_sha256: str) -> dict:
        """One fixed Laldin operator call; timeout or malformed receipt is unknown.

        The guest source performs its own O_EXCL intent fencing for install and
        rollback. This transport never retries a command after ambiguity.
        """
        if (type(mode) is not str or mode not in GUEST_OPERATOR_MODES
                or type(release_id) is not str or _RELEASE_ID.fullmatch(release_id) is None
                or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None
                or type(operator_sha256) is not str or _SHA256.fullmatch(operator_sha256) is None):
            raise OperatorRouteDenied("unreviewed guest operator command identity")
        if (_sha(SSH_CONFIG) != self.ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("guest SSH route changed")
        for path in (SSH_CONFIG, SSH_KNOWN_HOSTS):
            info = path.lstat()
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise OperatorRouteDenied("guest SSH trust file custody changed")
        guest_manifest = "/root/orch21-erp-" + release_id + ".json"
        remote = (
            "sudo -n python3 -B " + GUEST_OPERATOR_PATH + " " + mode
            + " --manifest " + guest_manifest
            + " --manifest-sha256 " + manifest_sha256
        )
        argv = ["/usr/bin/ssh", "-F", str(SSH_CONFIG), "-T",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "StrictHostKeyChecking=yes", SSH_HOST, remote]
        result = subprocess.run(argv, input=b"", capture_output=True,
                                timeout=900 if mode in ("install", "rollback") else 90,
                                check=False)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 262144:
            raise OperatorRouteDenied("guest operator outcome is unknown")
        try:
            receipt = json.loads(result.stdout, object_pairs_hook=_unique)
        except (UnicodeDecodeError, ValueError, TypeError) as error:
            raise OperatorRouteDenied("guest operator receipt is invalid") from error
        expected = {"schema", "mode", "release_id", "manifest_sha256",
                    "command_sha256", "preimage_sha256", "result_sha256",
                    "original_request_replayed", "image_roles",
                    "container_roles", "journal"}
        if (type(receipt) is not dict or set(receipt) != expected
                or receipt["schema"] != GUEST_OPERATOR_SCHEMA
                or receipt["mode"] != mode
                or receipt["release_id"] != release_id
                or receipt["manifest_sha256"] != manifest_sha256
                or receipt["command_sha256"] != operator_sha256
                or receipt["original_request_replayed"] is not False
                or type(receipt["preimage_sha256"]) is not str
                or _SHA256.fullmatch(receipt["preimage_sha256"]) is None
                or type(receipt["result_sha256"]) is not str
                or _SHA256.fullmatch(receipt["result_sha256"]) is None
                or type(receipt["image_roles"]) is not dict
                or type(receipt["container_roles"]) is not dict):
            raise OperatorRouteDenied("guest operator receipt identity differs")
        if mode == "journal-read":
            detail = receipt["journal"]
            counts = detail.get("row_counts") if type(detail) is dict else None
            if (receipt["image_roles"] != {} or receipt["container_roles"] != {}
                    or type(detail) is not dict
                    or set(detail) != {"path", "rows_sha256", "row_counts",
                                       "private_verified", "schema_sha256"}
                    or detail["path"] != GUEST_JOURNAL_PATH
                    or detail["schema_sha256"] != GUEST_JOURNAL_SCHEMA_SHA256
                    or type(detail["rows_sha256"]) is not str
                    or _SHA256.fullmatch(detail["rows_sha256"]) is None
                    or detail["private_verified"] is not True
                    or type(counts) is not dict
                    or set(counts) != {"prepared", "sent", "confirmed", "uncertain"}
                    or any(type(value) is not int or value < 0 for value in counts.values())):
                raise OperatorRouteDenied("guest operator journal readback differs")
        elif (set(receipt["image_roles"]) != GUEST_IMAGE_ROLES
              or set(receipt["container_roles"]) != GUEST_CONTAINER_ROLES
              or receipt["journal"] != {}):
            raise OperatorRouteDenied("guest operator receipt identity differs")
        return receipt


    def snapshot_guest_journal(self, *, release_id: str, manifest_sha256: str,
                               operator_sha256: str, preimage_sha256: str,
                               artifact_dir: Path) -> dict:
        """Preserve one stopped-writer guest SQLite snapshot without retry.

        The guest emits binary SQLite on stdout and a bounded receipt on stderr.
        An exclusive private local artifact survives any ambiguous outcome for
        operator reconciliation. This method never reissues the guest command.
        """
        if (type(release_id) is not str or _RELEASE_ID.fullmatch(release_id) is None
                or any(type(value) is not str or _SHA256.fullmatch(value) is None
                       for value in (manifest_sha256, operator_sha256, preimage_sha256))
                or not isinstance(artifact_dir, Path) or not artifact_dir.is_absolute()):
            raise OperatorRouteDenied("unreviewed guest snapshot identity")
        if (_sha(SSH_CONFIG) != self.ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("guest SSH route changed")
        for path in (SSH_CONFIG, SSH_KNOWN_HOSTS):
            info = path.lstat()
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise OperatorRouteDenied("guest SSH trust file custody changed")
        parent = artifact_dir.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) != 0o700):
            raise OperatorRouteDenied("guest snapshot artifact directory is not private")
        artifact = artifact_dir / (release_id + ".guest-post-journal.sqlite")
        receipt_artifact = artifact_dir / (release_id + ".guest-post-journal.receipt")
        remote = (
            "sudo -n python3 -B " + GUEST_OPERATOR_PATH + " snapshot-journal"
            + " --manifest /root/orch21-erp-" + release_id + ".json"
            + " --manifest-sha256 " + manifest_sha256
        )
        argv = ["/usr/bin/ssh", "-F", str(SSH_CONFIG), "-T",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "StrictHostKeyChecking=yes", SSH_HOST, remote]
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(artifact, flags, 0o600)
        except OSError as error:
            raise OperatorRouteDenied("guest snapshot artifact already exists or is unavailable") from error
        try:
            try:
                receipt_fd = os.open(receipt_artifact, flags, 0o600)
            except OSError as error:
                artifact.unlink()
                raise OperatorRouteDenied("guest snapshot receipt artifact already exists or is unavailable") from error
            try:
                def limit_output() -> None:
                    resource.setrlimit(resource.RLIMIT_FSIZE,
                                       (MAX_GUEST_SNAPSHOT_BYTES, MAX_GUEST_SNAPSHOT_BYTES))
                try:
                    result = subprocess.run(argv, input=b"", stdout=fd,
                                            stderr=receipt_fd, timeout=90,
                                            check=False, preexec_fn=limit_output)
                except (OSError, subprocess.TimeoutExpired) as error:
                    raise OperatorRouteDenied("guest snapshot outcome is unknown") from error
                info = os.fstat(fd)
                receipt_info = os.fstat(receipt_fd)
                if (result.returncode != 0 or receipt_info.st_size > 4096
                        or info.st_size < 1
                        or info.st_size > MAX_GUEST_SNAPSHOT_BYTES
                        or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or not stat.S_ISREG(receipt_info.st_mode)
                        or receipt_info.st_nlink != 1
                        or receipt_info.st_uid != os.geteuid()
                        or stat.S_IMODE(receipt_info.st_mode) != 0o600):
                    raise OperatorRouteDenied("guest snapshot outcome is unknown")
                os.fsync(receipt_fd)
                os.lseek(receipt_fd, 0, os.SEEK_SET)
                receipt_raw = os.read(receipt_fd, receipt_info.st_size)
                if len(receipt_raw) != receipt_info.st_size:
                    raise OperatorRouteDenied("guest snapshot receipt changed during read")
                prefix = b"ORCH21_SNAPSHOT_RECEIPT="
                if (not receipt_raw.startswith(prefix) or
                        not receipt_raw.endswith(b"\n") or
                        receipt_raw.count(b"\n") != 1):
                    raise OperatorRouteDenied("guest snapshot receipt is invalid")
                try:
                    receipt = json.loads(receipt_raw[len(prefix):-1],
                                         object_pairs_hook=_unique)
                except (UnicodeDecodeError, ValueError, TypeError) as error:
                    raise OperatorRouteDenied("guest snapshot receipt is invalid") from error
            finally:
                os.close(receipt_fd)
            expected = {"schema", "mode", "release_id", "manifest_sha256",
                        "command_sha256", "preimage_sha256", "result_sha256",
                        "original_request_replayed", "image_roles",
                        "container_roles", "journal"}
            detail = receipt.get("journal") if type(receipt) is dict else None
            counts = detail.get("row_counts") if type(detail) is dict else None
            if (type(receipt) is not dict or set(receipt) != expected
                    or receipt["schema"] != GUEST_OPERATOR_SCHEMA
                    or receipt["mode"] != "snapshot-journal"
                    or receipt["release_id"] != release_id
                    or receipt["manifest_sha256"] != manifest_sha256
                    or receipt["command_sha256"] != operator_sha256
                    or receipt["preimage_sha256"] != preimage_sha256
                    or receipt["result_sha256"] != hashlib.sha256(b"{}").hexdigest()
                    or receipt["original_request_replayed"] is not False
                    or receipt["image_roles"] != {}
                    or receipt["container_roles"] != {}
                    or type(detail) is not dict
                    or set(detail) != {"path", "artifact_sha256", "rows_sha256",
                                       "row_counts", "private_verified",
                                       "stopped_writer_verified"}
                    or detail["path"] != GUEST_JOURNAL_PATH
                    or type(detail["artifact_sha256"]) is not str
                    or _SHA256.fullmatch(detail["artifact_sha256"]) is None
                    or type(detail["rows_sha256"]) is not str
                    or _SHA256.fullmatch(detail["rows_sha256"]) is None
                    or detail["private_verified"] is not True
                    or detail["stopped_writer_verified"] is not True
                    or type(counts) is not dict
                    or set(counts) != {"prepared", "sent", "confirmed", "uncertain"}
                    or any(type(value) is not int or value < 0
                           for value in counts.values())):
                raise OperatorRouteDenied("guest snapshot receipt identity differs")
            os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            digest = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                block = os.read(fd, min(1024 * 1024, remaining))
                if not block:
                    raise OperatorRouteDenied("guest snapshot artifact changed during read")
                digest.update(block)
                remaining -= len(block)
            after = os.fstat(fd)
            if (after.st_size != info.st_size or after.st_mtime_ns != info.st_mtime_ns
                    or digest.hexdigest() != detail["artifact_sha256"]):
                raise OperatorRouteDenied("guest snapshot artifact digest differs")
            directory = os.open(artifact_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return {**detail, "artifact_path": str(artifact)}
        finally:
            os.close(fd)
