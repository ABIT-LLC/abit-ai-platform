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
