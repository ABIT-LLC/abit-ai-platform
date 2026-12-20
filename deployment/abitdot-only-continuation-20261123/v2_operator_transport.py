"""Fixed ABIT-DEV-LINUX Core readback/CAS and Laldin guest command route.

Source-only operator transport. The release controller remains held until a
reviewed action object supplies all signed receipt and readback methods. This
module signs only the one-shot Core CAS acknowledgement after exact route
readback. It cannot switch images or replay an uncertain command. It accepts
no caller-selected host, binary, helper or shell command.
"""
from __future__ import annotations

import base64
import copy
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import sqlite3
import stat
import subprocess
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, load_pem_private_key,
)

CORE_HELPER = Path("/srv/abit-dev-linux/abit-ai/deployment/owner-route-v2-core-operator.py")
CORE_PYTHON = "/srv/abit-dev-linux/abit-ai/venv/bin/python"
CORE_WEBUI_ENVFILE = Path("/etc/abit-ai/orch21-owner-route-v2.env")
CORE_RUNTIME = "/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime"
CORE_PRIVATE_DATA_DIR = "/srv/abit-dev-linux/abit-ai/data/owner-route-v2"
CORE_OWNER_UID = 999
CORE_INSTALLED_FILES = {
    "core_canary_policy": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_canary_policy.py", 999),
    "core_governance": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_governance.py", 999),
    "core_events": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_events.py", 999),
    "core_executor": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_executor.py", 999),
    "core_gateway_sessions": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_gateway_sessions.py", 999),
    "core_gateway_operations": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_gateway_operations.py", 999),
    "core_sandbox_budget": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_sandbox_budget.py", 999),
    "core_erp_channel": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_erp_channel.py", 999),
    "core_bridge": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_bridge.py", 999),
    "core_control_intents": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_control_intents.py", 999),
    "core_onboarding": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_onboarding.py", 999),
    "core_contract_validator": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_contracts/validator.py", 999),
    "core_app": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/owner_route_only.py", 999),
    "core_gateway": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/routers/agentic_owner_gateway.py", 999),
    "core_primary": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_relay_scope_v2.py", 999),
    "core_relay_scope": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_relay_scope.py", 999),
    "core_erp_runtime": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_erp_runtime.py", 999),
    "core_worker_runtime": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_owner_worker.py", 999),
    "core_recovery": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/agentic_recovery.py", 999),
    "core_dot_execution": ("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime/open_webui/utils/erp_dot_execution.py", 999),
    "core_launcher": ("/srv/abit-dev-linux/abit-ai/deployment/run-owner-route-v2.py", 999),
    "core_worker_launcher": ("/srv/abit-dev-linux/abit-ai/deployment/run-owner-worker-v2.py", 999),
    "core_operator": ("/srv/abit-dev-linux/abit-ai/deployment/owner-route-v2-core-operator.py", 999),
    "core_unit": ("/etc/systemd/system/abit-ai-owner-route-v2.service", 0),
    "core_worker_unit": ("/etc/systemd/system/abit-ai-owner-worker-v2.service", 0),
}
SSH_CONFIG = Path("/srv/abit-dev-linux/.orch21-laldin-route/ssh_config")
SSH_HOST = "orch21-laldin-erp-guest"
SSH_OPERATOR_UID = 722237112
SSH_OPERATOR_USER = "jimran@abitcons.com"
SSH_KNOWN_HOSTS = Path("/srv/abit-dev-linux/abit-ai/deployment/agentic-orchestration-recovery-20261123/PROMPT_22_PRESERVATION_20261128T165901Z/ORCH21_LALDIN_GUEST_DISCOVERY_20261202/known_hosts")
APPROVED_SSH_KNOWN_HOSTS_SHA256 = "0941f9e7cb2bf4cb4a93fef2a9acd23f23bede29dab21842cfb4d359b141d38b"
APPROVED_SSH_CONFIG_SHA256 = "fc10802b61a46aca46083b870af43d84f98678dc3bfc4ee1e15bdca5a44e5cb9"
OPERATOR_SIGNER_PATH = Path("/etc/abit-ai/orch21-release-signers/operator_recovery.key")
OPERATOR_SIGNER_OWNER_UID = 0
OPERATOR_SIGNER_PUBLIC_SHA256 = "9e624a8de177b899f5576df191b61a285bc046229b217d16309b5c9d8ef85b3e"
GUEST_OPERATOR_PATH = "/root/erp_eight_service_operator.py"
GUEST_OPERATOR_SCHEMA = "abit.orch21.erp-eight-service-operator.v1"
GUEST_STAGE_MODES = frozenset(("stage-preflight", "stage", "stage-readback", "stage-reconcile",
                               "stage-rollback", "stage-rollback-readback"))
GUEST_OPERATOR_MODES = frozenset(("preflight", "install", "readback", "rollback", "journal-read", "runtime-read")) | GUEST_STAGE_MODES
GUEST_JOURNAL_PATH = "/var/lib/abit-erp-agentic-channel-v2/post.sqlite"
GUEST_JOURNAL_SCHEMA_SHA256 = "4aa320ef038837fe8c60fe1172d6a6a3fef845f9cbcf5209b0781cde4e569411"
CORE_V2_SERVICES = ("abit-ai-owner-route-v2.service", "abit-ai-owner-worker-v2.service")
CORE_TUNNEL_SERVICE = "abit-ai-owner-route-v2-ssh-tunnel.service"
GUEST_V2_SERVICE = "abit-erp-agentic-channel-v2.service"
GUEST_BRIDGE_SERVICE = "abit-erp-owner-route-v2-forwarder.service"
RELAY_SERVICE = "aibit-linux-relay-watchdog.service"
EDGE_SERVICE = "abit-dev-linux-mcp-auth.service"
RELAY_RUNTIME_FILE = Path("/srv/abit-dev-linux/relay-runtime/service/aibit_relay.cjs")
EDGE_RUNTIME_FILE = Path("/opt/abit-dev-linux-mcp/src/gateway.js")
RELAY_PIN_FILE = Path("/srv/abit-dev-linux/relay-runtime/state/owner-route-v2.json")
EDGE_PIN_FILE = Path("/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json")
RELAY_EDGE_INSTALLED_FILES = {
    "relay_runtime": "/srv/abit-dev-linux/relay-runtime/service/aibit_relay.cjs",
    "edge_runtime": "/opt/abit-dev-linux-mcp/src/gateway.js",
    "relay_module": "/srv/abit-dev-linux/relay-runtime/service/agentic-gateway/relay.cjs",
    "relay_route": "/srv/abit-dev-linux/relay-runtime/service/agentic-gateway/route_v2.cjs",
    "relay_config": "/srv/abit-dev-linux/relay-runtime/service/agentic-gateway/route_config_v2.cjs",
    "relay_boundary": "/srv/abit-dev-linux/relay-runtime/service/agentic-gateway/send_boundary_v2.cjs",
    "relay_wire": "/srv/abit-dev-linux/relay-runtime/service/agentic-gateway/wire.cjs",
    "edge_module": "/opt/abit-dev-linux-mcp/src/agentic-gateway/edge.mjs",
    "edge_route": "/opt/abit-dev-linux-mcp/src/agentic-gateway/route_v2.cjs",
    "edge_config": "/opt/abit-dev-linux-mcp/src/agentic-gateway/route_config_v2.cjs",
    "edge_wire": "/opt/abit-dev-linux-mcp/src/agentic-gateway/wire.cjs",
}
GUEST_RUNTIME_FILES = {
    "module": "/srv/erp/channel-v2-separate/erp_channel_client_v2.py",
    "launcher": "/srv/erp/channel-v2-separate/run_client_v2.py",
    "stop": "/srv/erp/channel-v2-separate/stop_client_v2.py",
    "unit": "/etc/systemd/system/abit-erp-agentic-channel-v2.service",
    "bridge": "/opt/abit-erp-agentic-channel-v2/guest_bridge_forwarder_v2.py",
    "bridge_unit": "/etc/systemd/system/abit-erp-owner-route-v2-forwarder.service",
}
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


def _core_webui_secret() -> str:
    """Pass the separate Core service secret to its restricted route operator.

    The package import needs this setting. Keep the value out of argv and
    require the exact private EnvironmentFile used by the v2 Core unit.
    """
    path = CORE_WEBUI_ENVFILE
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_nlink != 1 or not 0 < before.st_size <= 128):
            raise OperatorRouteDenied("private Core service environment changed")
        raw = os.read(fd, 129)
        after = os.fstat(fd)
        if (len(raw) != before.st_size or before.st_ino != after.st_ino
                or before.st_dev != after.st_dev
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_size != after.st_size):
            raise OperatorRouteDenied("private Core service environment changed during read")
    finally:
        os.close(fd)
    match = re.fullmatch(rb"WEBUI_SECRET_KEY=([A-Za-z0-9_-]{64})\n?", raw)
    if match is None:
        raise OperatorRouteDenied("private Core service secret format changed")
    return match.group(1).decode("ascii")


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
        self._check_ssh_custody()
        self.core_helper_sha256 = core_helper_sha256
        self.ssh_config_sha256 = ssh_config_sha256

    @staticmethod
    def _check_ssh_custody() -> None:
        if os.geteuid() not in (0, SSH_OPERATOR_UID):
            raise OperatorRouteDenied("fixed guest SSH operator identity differs")
        for path in (SSH_CONFIG, SSH_KNOWN_HOSTS):
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode)
                    or info.st_uid != SSH_OPERATOR_UID
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise OperatorRouteDenied("pinned guest SSH trust file is not private to operator")

    @staticmethod
    def _ssh_argv(remote: str) -> list[str]:
        FixedV2OperatorCommandRoute._check_ssh_custody()
        argv = ["/usr/bin/ssh", "-F", str(SSH_CONFIG), "-T",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "StrictHostKeyChecking=yes", SSH_HOST, remote]
        # The signed release controller runs as root. OpenSSH rejects a user
        # owned config in that identity, so only this fixed guest command runs
        # as the pinned unprivileged SSH owner. Signing remains root-custodied.
        if os.geteuid() == 0:
            return ["/usr/bin/sudo", "-n", "-u", SSH_OPERATOR_USER, *argv]
        return argv

    def _core(self, operation: str, payload: bytes = b"") -> dict:
        if operation not in ("route-read", "route-absent", "route-cas",
                             "primary-read", "private-db-read"):
            raise OperatorRouteDenied("unreviewed Core operator operation")
        if _sha(CORE_HELPER) != self.core_helper_sha256:
            raise OperatorRouteDenied("installed Core operator helper changed")
        secret = _core_webui_secret()
        argv = ["/usr/bin/sudo", "-n", "--preserve-env=WEBUI_SECRET_KEY",
                "-u", "mcpdev", "/usr/bin/env",
                "PYTHONPATH=" + CORE_RUNTIME, "PYTHON_DOTENV_DISABLED=1",
                "ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2", CORE_PYTHON,
                str(CORE_HELPER), operation]
        env = {**os.environ, "WEBUI_SECRET_KEY": secret}
        result = subprocess.run(argv, input=payload, capture_output=True,
                                timeout=20, check=False, env=env)
        if result.returncode != 0 or len(result.stdout) > 4096 or result.stderr:
            raise OperatorRouteDenied("fixed Core operator command outcome is unknown")
        try:
            row = json.loads(result.stdout)
        except (UnicodeDecodeError, ValueError) as error:
            raise OperatorRouteDenied("fixed Core operator readback is invalid") from error
        if row is None and operation == "route-absent":
            return None
        if type(row) is not dict:
            raise OperatorRouteDenied("fixed Core operator readback shape differs")
        if operation in ("route-read", "route-absent", "route-cas"):
            if set(row) != {"owner", "connection_hash", "target_id",
                            "key_sha256", "epoch", "state"}:
                raise OperatorRouteDenied("fixed Core route readback shape differs")
        elif operation == "primary-read":
            if (set(row) != {"pid", "start_ticks", "cmdline_sha256",
                             "launcher_sha256", "ledger_dev", "ledger_ino"}
                    or any(type(row[key]) is not int or row[key] <= 0
                           for key in ("pid", "start_ticks", "ledger_dev", "ledger_ino"))
                    or any(type(row[key]) is not str or _SHA256.fullmatch(row[key]) is None
                           for key in ("cmdline_sha256", "launcher_sha256"))):
                raise OperatorRouteDenied("fixed old primary identity differs")
        else:
            if (set(row) != {"path", "old_primary_path", "owner_uid", "mode",
                             "private_dev", "private_ino", "old_primary_dev",
                             "old_primary_ino", "owner_user_verified",
                             "distinct_inode_verified", "backup_sha256"}
                    or row["path"] != CORE_PRIVATE_DATA_DIR + "/webui.db"
                    or type(row["old_primary_path"]) is not str
                    or not row["old_primary_path"].startswith("/")
                    or row["old_primary_path"] == row["path"]
                    or row["owner_uid"] != CORE_OWNER_UID
                    or row["mode"] != 0o600
                    or row["owner_user_verified"] is not True
                    or row["distinct_inode_verified"] is not True
                    or any(type(row[key]) is not int or row[key] <= 0
                           for key in ("private_dev", "private_ino",
                                       "old_primary_dev", "old_primary_ino"))
                    or type(row["backup_sha256"]) is not str
                    or _SHA256.fullmatch(row["backup_sha256"]) is None):
                raise OperatorRouteDenied("fixed private WebUI readback differs")
        return row

    def read_owner_route(self) -> dict:
        return self._core("route-read")

    def read_owner_route_optional(self) -> dict | None:
        return self._core("route-absent")

    def read_old_primary_identity(self) -> dict:
        return self._core("primary-read")

    def read_private_webui_db(self) -> dict:
        return self._core("private-db-read")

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
        argv = self._ssh_argv(
            "sudo -n systemctl show -p ActiveState -p MainPID "
            "abit-erp-agentic-channel.service")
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


    @staticmethod
    def _unit_status(argv: list[str]) -> str:
        result = subprocess.run(argv, input=b"", capture_output=True,
                                timeout=20, check=False)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 256:
            raise OperatorRouteDenied("fixed v2 service status outcome is unknown")
        try:
            lines = result.stdout.decode("ascii").splitlines()
            fields = dict(item.split("=", 1) for item in lines if item.count("=") == 1)
        except (UnicodeDecodeError, ValueError) as error:
            raise OperatorRouteDenied("fixed v2 service status readback is invalid") from error
        if len(lines) != 2 or set(fields) != {"ActiveState", "MainPID"}:
            raise OperatorRouteDenied("fixed v2 service status shape differs")
        state, pid = fields["ActiveState"], fields["MainPID"]
        if (state not in ("active", "inactive") or not pid.isdigit()
                or (state == "active" and int(pid) < 2)
                or (state == "inactive" and int(pid) != 0)):
            raise OperatorRouteDenied("fixed v2 service status differs")
        return state

    def read_new_v2_services(self) -> dict[str, str]:
        """Read the new route, worker, tunnel, channel and guest bridge units."""
        result = {}
        for service in (*CORE_V2_SERVICES, CORE_TUNNEL_SERVICE):
            result[service] = self._unit_status(
                ["/usr/bin/systemctl", "show", "-p", "ActiveState",
                 "-p", "MainPID", "--no-pager", service])
        if (_sha(SSH_CONFIG) != self.ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("guest SSH route changed")
        for service in (GUEST_V2_SERVICE, GUEST_BRIDGE_SERVICE):
            result[service] = self._unit_status(self._ssh_argv(
                "sudo -n systemctl show -p ActiveState -p MainPID "
                + service))
        return result

    def guest_operator(self, mode: str, *, release_id: str,
                       manifest_sha256: str, operator_sha256: str,
                       rollback_command_id: str | None = None,
                       stage_intent_sha256: str | None = None) -> dict:
        """One fixed Laldin operator call; timeout or malformed receipt is unknown.

        The guest source performs its own O_EXCL intent fencing for install and
        rollback. This transport never retries a command after ambiguity.
        """
        if (type(mode) is not str or mode not in GUEST_OPERATOR_MODES
                or type(release_id) is not str or _RELEASE_ID.fullmatch(release_id) is None
                or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None
                or type(operator_sha256) is not str or _SHA256.fullmatch(operator_sha256) is None):
            raise OperatorRouteDenied("unreviewed guest operator command identity")
        if mode == "stage-rollback":
            if (type(rollback_command_id) is not str
                    or re.fullmatch(r"[A-Za-z0-9_.-]{8,80}", rollback_command_id) is None
                    or type(stage_intent_sha256) is not str
                    or _SHA256.fullmatch(stage_intent_sha256) is None):
                raise OperatorRouteDenied("ERP stage rollback command binding is incomplete")
        elif rollback_command_id is not None or stage_intent_sha256 is not None:
            raise OperatorRouteDenied("rollback arguments cannot change another guest operation")
        if (_sha(SSH_CONFIG) != self.ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("guest SSH route changed")
        self._check_ssh_custody()
        guest_manifest = "/root/orch21-erp-" + release_id + ".json"
        remote = (
            "sudo -n python3 -B " + GUEST_OPERATOR_PATH + " " + mode
            + " --manifest " + guest_manifest
            + " --manifest-sha256 " + manifest_sha256
        )
        if mode == "stage-rollback":
            remote += (" --rollback-command-id " + rollback_command_id
                       + " --stage-intent-sha256 " + stage_intent_sha256)
        argv = self._ssh_argv(remote)
        result = subprocess.run(argv, input=b"", capture_output=True,
                                timeout=2700 if mode == "stage" else
                                    900 if mode in ("install", "rollback", "stage-rollback") else 90,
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
        try:
            actual_result_sha256 = hashlib.sha256(
                _canonical(receipt["container_roles"])).hexdigest()
        except (TypeError, ValueError) as error:
            raise OperatorRouteDenied("guest operator result digest is invalid") from error
        if receipt["result_sha256"] != actual_result_sha256:
            raise OperatorRouteDenied("guest operator result digest differs")
        if mode in GUEST_STAGE_MODES:
            detail = receipt["journal"]
            stage = detail.get("erp_stage") if type(detail) is dict else None
            if (type(detail) is not dict or set(detail) != {"erp_stage"}
                    or type(stage) is not dict
                    or type(stage.get("command_id")) is not str
                    or re.fullmatch(r"[A-Za-z0-9_.-]{8,80}", stage["command_id"]) is None
                    or stage.get("site_id") != "erp.abit.ai"
                    or type(stage.get("source_commit")) is not str
                    or re.fullmatch(r"[0-9a-f]{40}", stage["source_commit"]) is None
                    or type(stage.get("plan_sha256")) is not str
                    or _SHA256.fullmatch(stage["plan_sha256"]) is None
                    or stage.get("v2_activation_performed") is not False
                    or not set(receipt["image_roles"]) <= GUEST_IMAGE_ROLES
                    or not set(receipt["container_roles"]) <= GUEST_CONTAINER_ROLES):
                raise OperatorRouteDenied("guest ERP stage receipt identity differs")
            if mode != "stage-reconcile" and (
                    set(receipt["image_roles"]) != GUEST_IMAGE_ROLES
                    or set(receipt["container_roles"]) != GUEST_CONTAINER_ROLES):
                raise OperatorRouteDenied("guest ERP stage inventory is incomplete")
            if mode in ("stage-preflight", "stage-readback", "stage-reconcile", "stage-rollback-readback") and (
                    stage.get("mutation_performed") is not False):
                raise OperatorRouteDenied("guest ERP stage observation is not read-only")
            if mode in ("stage-rollback", "stage-rollback-readback"):
                if (type(stage.get("rollback_command_id")) is not str
                        or re.fullmatch(r"[A-Za-z0-9_.-]{8,80}", stage["rollback_command_id"]) is None
                        or any(type(stage.get(key)) is not str
                               or _SHA256.fullmatch(stage[key]) is None
                               for key in ("original_stage_intent_sha256", "rollback_intent_sha256"))
                        or stage.get("database_rollback_performed") is not False):
                    raise OperatorRouteDenied("guest ERP stage rollback result is unbound")
                if mode == "stage-rollback" and (
                        stage["rollback_command_id"] != rollback_command_id
                        or stage["original_stage_intent_sha256"] != stage_intent_sha256):
                    raise OperatorRouteDenied("guest ERP stage rollback command differs")
        elif mode == "journal-read":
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
        elif mode == "runtime-read":
            detail = receipt["journal"]
            files = detail.get("runtime_files") if type(detail) is dict else None
            if (receipt["image_roles"] != {} or receipt["container_roles"] != {}
                    or receipt["result_sha256"] != hashlib.sha256(b"{}").hexdigest()
                    or type(detail) is not dict or set(detail) != {"runtime_files"}
                    or type(files) is not dict or set(files) != set(GUEST_RUNTIME_FILES)):
                raise OperatorRouteDenied("guest runtime source readback differs")
            for name, path in GUEST_RUNTIME_FILES.items():
                item = files[name]
                if (type(item) is not dict
                        or set(item) != {"path", "sha256", "owner_uid", "mode"}
                        or item["path"] != path or item["owner_uid"] != 0
                        or type(item["mode"]) is not int
                        or item["mode"] & 0o022 or not 0 < item["mode"] <= 0o777
                        or type(item["sha256"]) is not str
                        or _SHA256.fullmatch(item["sha256"]) is None):
                    raise OperatorRouteDenied("guest runtime source readback differs")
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
        self._check_ssh_custody()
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
        argv = self._ssh_argv(remote)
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


class SignedV2RouteCas:
    """One fenced original CAS with a root-owned role-signed acknowledgement.

    This supplies only the final Core route CAS. It is not a release adapter or
    permission to install services. The release controller must have already
    verified its exact manifest and pre-release receipts and written its own
    private activation intent. A lost acknowledgement leaves this intent in
    place, so a second call never repeats the original command.
    """

    def __init__(self, *, route, release_id: str, manifest_sha256: str,
                 commit: str, receipts_dir: Path):
        if (type(release_id) is not str or _RELEASE_ID.fullmatch(release_id) is None
                or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None
                or type(commit) is not str or re.fullmatch(r"[0-9a-f]{40}\Z", commit) is None
                or not isinstance(receipts_dir, Path) or not receipts_dir.is_absolute()
                or receipts_dir.resolve(strict=True) != receipts_dir):
            raise OperatorRouteDenied("signed CAS release identity is invalid")
        info = receipts_dir.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise OperatorRouteDenied("signed CAS receipt directory is not private")
        self.route = route
        self.release_id = release_id
        self.manifest_sha256 = manifest_sha256
        self.commit = commit
        self.receipts_dir = receipts_dir
        self.signer = self._load_signer()

    @staticmethod
    def _load_signer() -> Ed25519PrivateKey:
        path = OPERATOR_SIGNER_PATH
        if path.resolve(strict=True) != path:
            raise OperatorRouteDenied("operator signer has a symlink component")
        parent = path.parent.lstat()
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0))
        try:
            info = os.fstat(fd)
            if (not stat.S_ISDIR(parent.st_mode)
                    or parent.st_uid != OPERATOR_SIGNER_OWNER_UID
                    or stat.S_IMODE(parent.st_mode) != 0o700
                    or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != OPERATOR_SIGNER_OWNER_UID
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size < 1 or info.st_size > 8192):
                raise OperatorRouteDenied("operator signer custody differs")
            raw = os.read(fd, info.st_size)
            if len(raw) != info.st_size or os.fstat(fd).st_mtime_ns != info.st_mtime_ns:
                raise OperatorRouteDenied("operator signer changed during read")
        finally:
            os.close(fd)
        try:
            signer = load_pem_private_key(raw, password=None)
        except (TypeError, ValueError) as error:
            raise OperatorRouteDenied("operator signer is invalid") from error
        if not isinstance(signer, Ed25519PrivateKey):
            raise OperatorRouteDenied("operator signer must be Ed25519")
        public = signer.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        if hashlib.sha256(public).hexdigest() != OPERATOR_SIGNER_PUBLIC_SHA256:
            raise OperatorRouteDenied("operator signer public fingerprint differs")
        return signer

    def _write_once(self, path: Path, data: bytes) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            if os.write(fd, data) != len(data):
                raise OperatorRouteDenied("signed CAS artifact write is incomplete")
            os.fsync(fd)
        finally:
            os.close(fd)
        directory = os.open(self.receipts_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def _cas(self, command: dict, phase: str) -> bool:
        if phase not in ("prepare", "enable", "hold") or type(command) is not dict:
            raise OperatorRouteDenied("signed CAS operation is unavailable")
        expected_keys = {"schema", "release_id", "manifest_sha256", "commit",
                         "operator_id", "maintenance_epoch", "route"}
        if phase == "hold":
            expected_keys.add("activation_journal_sha256")
        route = command.get("route")
        prefix = ("orch21-v2-prepare-" if phase == "prepare"
                  else "orch21-v2-hold-" if phase == "hold" else "orch21-v2-")
        if (set(command) != expected_keys
                or command.get("schema") != "abit.orch21.owner-route-v2.operator-command.v1"
                or command.get("release_id") != self.release_id
                or command.get("manifest_sha256") != self.manifest_sha256
                or command.get("commit") != self.commit
                or type(command.get("operator_id")) is not str
                or type(command.get("maintenance_epoch")) is not int
                or command["maintenance_epoch"] < 1
                or type(route) is not dict
                or set(route) != {"owner", "connection_hash", "target_id",
                                  "key_sha256", "state", "expected_epoch", "command_id"}
                or route.get("state") != ("enabled" if phase == "enable" else "held")
                or type(route.get("expected_epoch")) is not int
                or route["expected_epoch"] < (0 if phase == "prepare" else 1)
                or (phase == "prepare" and route["expected_epoch"] != 0)
                or type(route.get("command_id")) is not str
                or not re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}\Z", route["command_id"])
                or any(type(route.get(key)) is not str for key in (
                    "owner", "connection_hash", "target_id", "key_sha256"))
                or any(_SHA256.fullmatch(route[key]) is None for key in (
                    "connection_hash", "key_sha256"))):
            raise OperatorRouteDenied("signed CAS command identity differs")
        if phase == "hold" and (type(command["activation_journal_sha256"]) is not str
                                 or _SHA256.fullmatch(command["activation_journal_sha256"]) is None):
            raise OperatorRouteDenied("signed CAS rollback journal binding differs")
        identity = {key: value for key, value in command.items() if key != "schema"}
        identity["route"] = {key: value for key, value in route.items()
                             if key != "command_id"}
        if route["command_id"] != prefix + hashlib.sha256(_canonical(identity)).hexdigest():
            raise OperatorRouteDenied("signed CAS original command ID differs")
        raw = _canonical(command)
        if len(raw) > 4096:
            raise OperatorRouteDenied("signed CAS command is unbounded")
        base = {key: route[key] for key in ("owner", "connection_hash",
                                            "target_id", "key_sha256")}
        before = (None if phase == "prepare" else {
            **base, "epoch": route["expected_epoch"],
            "state": "held" if phase == "enable" else "enabled",
        })
        after = {**base, "epoch": route["expected_epoch"] + 1,
                 "state": route["state"]}
        stem = self.release_id + ".v2-" + phase
        intent_path = self.receipts_dir / (stem + ".intent.json")
        ack_path = self.receipts_dir / (stem + ".json")
        if intent_path.exists() or ack_path.exists():
            raise OperatorRouteDenied("original signed CAS intent already exists; reconcile without replay")
        observed_before = (self.route.read_owner_route_optional()
                           if phase == "prepare" else self.route.read_owner_route())
        if observed_before != before:
            raise OperatorRouteDenied("signed CAS route preimage differs")
        intent = {"schema": "abit.orch21.v2-cas-intent.v1", "phase": phase,
                  "release_id": self.release_id, "manifest_sha256": self.manifest_sha256,
                  "commit": self.commit, "command_sha256": hashlib.sha256(raw).hexdigest(),
                  "command_id": route["command_id"]}
        self._write_once(intent_path, _canonical(intent) + b"\n")
        observed = self.route.original_cas(command)
        if observed != after or self.route.read_owner_route() != after:
            raise OperatorRouteDenied("original signed CAS result is unknown")
        receipt = {"schema": "abit.dot-only.release-receipt.v1",
                   "kind": "operator_recovery", "status": "accepted",
                   "manifest_sha256": self.manifest_sha256, "commit": self.commit,
                   "release_id": self.release_id,
                   "attestation_type": "v2_owner_route_" + phase + "_ack",
                   "command_sha256": hashlib.sha256(raw).hexdigest(),
                   "command_id": route["command_id"], "resulting_route": after,
                   "original_request_replayed": False}
        signature = self.signer.sign(_canonical(receipt))
        import base64
        envelope = {"receipt": receipt, "signature": base64.b64encode(signature).decode("ascii")}
        self._write_once(ack_path, _canonical(envelope) + b"\n")
        return True

    def prepare_owner_route(self, command: dict) -> bool:
        return self._cas(command, "prepare")

    def enable_owner_route(self, command: dict) -> bool:
        return self._cas(command, "enable")

    def hold_owner_route(self, command: dict) -> bool:
        return self._cas(command, "hold")


def _private_artifact_sha256(path: Path, *, maximum: int = MAX_GUEST_SNAPSHOT_BYTES) -> str:
    """Read an operator-owned backup once without following links or accepting drift."""
    if (not isinstance(path, Path) or not path.is_absolute()
            or path.resolve(strict=True) != path):
        raise OperatorRouteDenied("private operator artifact path is unavailable")
    parent = path.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) != 0o700):
        raise OperatorRouteDenied("private operator artifact directory custody differs")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or not 0 < before.st_size <= maximum):
            raise OperatorRouteDenied("private operator artifact custody differs")
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            block = os.read(fd, min(1024 * 1024, remaining))
            if not block:
                raise OperatorRouteDenied("private operator artifact changed during read")
            digest.update(block)
            remaining -= len(block)
        after = os.fstat(fd)
        if (before.st_size != after.st_size or before.st_ino != after.st_ino
                or before.st_mtime_ns != after.st_mtime_ns):
            raise OperatorRouteDenied("private operator artifact changed during read")
        return digest.hexdigest()
    finally:
        os.close(fd)


class FixedV2GuestJournalReadback:
    """Direct read of the guest's committed rows and the private stopped-writer backup."""

    def __init__(self, *, route: FixedV2OperatorCommandRoute,
                 release_id: str, manifest_sha256: str, operator_sha256: str,
                 preimage_sha256: str, backup_path: Path, backup_sha256: str):
        if (not isinstance(route, FixedV2OperatorCommandRoute)
                or type(release_id) is not str
                or _RELEASE_ID.fullmatch(release_id) is None
                or any(type(value) is not str or _SHA256.fullmatch(value) is None
                       for value in (manifest_sha256, operator_sha256,
                                     preimage_sha256, backup_sha256))
                or _private_artifact_sha256(backup_path) != backup_sha256):
            raise OperatorRouteDenied("fixed guest journal release identity differs")
        self.route = route
        self.release_id = release_id
        self.manifest_sha256 = manifest_sha256
        self.operator_sha256 = operator_sha256
        self.preimage_sha256 = preimage_sha256
        self.backup_path = backup_path
        self.backup_sha256 = backup_sha256

    def _journal(self) -> dict:
        receipt = self.route.guest_operator(
            "journal-read", release_id=self.release_id,
            manifest_sha256=self.manifest_sha256,
            operator_sha256=self.operator_sha256)
        if (receipt["preimage_sha256"] != self.preimage_sha256
                or receipt["result_sha256"] != hashlib.sha256(b"{}").hexdigest()
                or _private_artifact_sha256(self.backup_path) != self.backup_sha256):
            raise OperatorRouteDenied("fixed guest journal or backup readback differs")
        return receipt["journal"]

    def read_guest_post_journal_rows(self) -> dict:
        journal = self._journal()
        return {"rows_sha256": journal["rows_sha256"],
                "row_counts": dict(journal["row_counts"])}

    def read_guest_post_journal(self) -> dict:
        journal = self._journal()
        counts = journal["row_counts"]
        if any(counts[phase] != 0 for phase in
               ("prepared", "sent", "confirmed", "uncertain")):
            raise OperatorRouteDenied("prepared guest journal is not empty")
        return {
            "path": journal["path"], "private_verified": True,
            "schema_sha256": journal["schema_sha256"],
            "backup_readback_sha256": self.backup_sha256,
            "prepared_count": counts["prepared"], "sent_count": counts["sent"],
            "confirmed_count": counts["confirmed"],
            "uncertain_count": counts["uncertain"],
        }


class FixedV2GuestContainerReadback:
    """Bind the guest's one-shot installed inventory to the approved preimage.

    The guest operator reopens its original install intent, preserved old
    containers, current eight roles, image labels, mounts and mTLS files. This
    boundary checks that returned data is the manifest inventory rather than
    accepting a self-consistent but unrelated guest receipt.
    """

    _APP_IMAGE_ROLE = {
        "backend": "backend_worker",
        "agentic_governance_worker": "backend_worker",
        "scheduler": "scheduler",
        "frontend": "frontend",
    }
    _CONTAINER_FIELDS = frozenset((
        "id", "image", "running", "config_sha256", "host_sha256",
        "mounts", "network",
    ))
    _IMAGE_FIELDS = frozenset((
        "tag", "guest_image_id", "config_sha256", "rootfs_sha256",
    ))

    def __init__(self, *, route: FixedV2OperatorCommandRoute,
                 release_id: str, manifest_sha256: str, operator_sha256: str,
                 preimage: dict, candidate_images: dict,
                 release_images: dict, release_containers: dict):
        if (not isinstance(route, FixedV2OperatorCommandRoute)
                or type(release_id) is not str
                or _RELEASE_ID.fullmatch(release_id) is None
                or any(type(value) is not str or _SHA256.fullmatch(value) is None
                       for value in (manifest_sha256, operator_sha256))
                or type(preimage) is not dict
                or set(preimage) != GUEST_CONTAINER_ROLES
                or type(candidate_images) is not dict
                or set(candidate_images) != GUEST_IMAGE_ROLES
                or type(release_images) is not dict
                or set(release_images) != GUEST_IMAGE_ROLES
                or type(release_containers) is not dict
                or set(release_containers) != GUEST_CONTAINER_ROLES):
            raise OperatorRouteDenied("fixed guest image release identity differs")
        for role, value in preimage.items():
            if (type(value) is not dict
                    or set(value) != self._CONTAINER_FIELDS
                    or type(value["id"]) is not str
                    or _SHA256.fullmatch(value["id"]) is None
                    or type(value["image"]) is not str
                    or not value["image"].startswith("sha256:")
                    or _SHA256.fullmatch(value["image"][7:]) is None
                    or value["running"] is not True
                    or any(type(value[key]) is not str
                           or _SHA256.fullmatch(value[key]) is None
                           for key in ("config_sha256", "host_sha256"))
                    or type(value["mounts"]) is not list
                    or type(value["network"]) is not str):
                raise OperatorRouteDenied("fixed guest container preimage differs: " + role)
        for role, value in candidate_images.items():
            if (type(value) is not dict
                    or set(value) != self._IMAGE_FIELDS
                    or any(type(value[key]) is not str for key in value)
                    or not value["guest_image_id"].startswith("sha256:")
                    or _SHA256.fullmatch(value["guest_image_id"][7:]) is None
                    or any(_SHA256.fullmatch(value[key]) is None
                           for key in ("config_sha256", "rootfs_sha256"))):
                raise OperatorRouteDenied("fixed guest image pin differs: " + role)
        for role, item in release_images.items():
            if (type(item) is not dict
                    or any(type(item.get(key)) is not str
                           or _SHA256.fullmatch(item[key]) is None
                           for key in ("base_sha256", "candidate_sha256",
                                       "rollback_sha256"))
                    or item["candidate_sha256"] !=
                       candidate_images[role]["guest_image_id"][7:]):
                raise OperatorRouteDenied("fixed guest release image differs: " + role)
        for role, item in release_containers.items():
            if (type(item) is not dict
                    or type(item.get("preimage_id")) is not str
                    or item["preimage_id"] != preimage[role]["id"]
                    or type(item.get("preimage_image_sha256")) is not str
                    or item["preimage_image_sha256"] != preimage[role]["image"][7:]):
                raise OperatorRouteDenied("fixed guest release container differs: " + role)
            app_image_role = self._APP_IMAGE_ROLE.get(role)
            if app_image_role is None:
                expected_candidate = item["preimage_image_sha256"]
                expected_rollback = item["preimage_image_sha256"]
                if item.get("preserved") is not True:
                    raise OperatorRouteDenied("fixed guest infrastructure preservation differs")
            else:
                expected_candidate = release_images[app_image_role]["candidate_sha256"]
                expected_rollback = release_images[app_image_role]["rollback_sha256"]
                if (item.get("preserved") is not False
                        or item["preimage_image_sha256"] !=
                           release_images[app_image_role]["base_sha256"]):
                    raise OperatorRouteDenied("fixed guest app preimage differs")
            if (item.get("candidate_image_sha256") != expected_candidate
                    or item.get("rollback_image_sha256") != expected_rollback):
                raise OperatorRouteDenied("fixed guest release candidate differs: " + role)
        self.route = route
        self.release_id = release_id
        self.manifest_sha256 = manifest_sha256
        self.operator_sha256 = operator_sha256
        self.preimage = copy.deepcopy(preimage)
        self.candidate_images = copy.deepcopy(candidate_images)
        self.release_images = copy.deepcopy(release_images)
        self.release_containers = copy.deepcopy(release_containers)
        self.preimage_sha256 = hashlib.sha256(_canonical(self.preimage)).hexdigest()

    def read_installed(self) -> dict:
        receipt = self.route.guest_operator(
            "readback", release_id=self.release_id,
            manifest_sha256=self.manifest_sha256,
            operator_sha256=self.operator_sha256)
        return self._validate_installed(receipt)

    def _validate_installed(self, receipt: dict) -> dict:
        current = receipt["container_roles"]
        images = receipt["image_roles"]
        if (receipt["preimage_sha256"] != self.preimage_sha256
                or type(current) is not dict
                or set(current) != GUEST_CONTAINER_ROLES
                or type(images) is not dict
                or set(images) != GUEST_IMAGE_ROLES
                or _canonical(images) != _canonical(self.candidate_images)):
            raise OperatorRouteDenied("fixed guest installed image identity differs")
        for role, value in current.items():
            if type(value) is not dict or set(value) != self._CONTAINER_FIELDS:
                raise OperatorRouteDenied("fixed guest installed container shape differs")
            before = self.preimage[role]
            if role in self._APP_IMAGE_ROLE:
                image = self.candidate_images[self._APP_IMAGE_ROLE[role]]
                if (type(value["id"]) is not str
                        or _SHA256.fullmatch(value["id"]) is None
                        or value["id"] == before["id"]
                        or value["image"] != image["guest_image_id"]
                        or value["running"] is not True
                        or value["network"] != before["network"]):
                    raise OperatorRouteDenied("fixed guest replacement differs: " + role)
            elif _canonical(value) != _canonical(before):
                raise OperatorRouteDenied("fixed guest preserved role differs: " + role)
        if receipt["result_sha256"] != hashlib.sha256(_canonical(current)).hexdigest():
            raise OperatorRouteDenied("fixed guest installed result digest differs")
        return {"image_roles": images, "container_roles": current,
                "result_sha256": receipt["result_sha256"]}


class FixedV2CompletedERPReadback(FixedV2GuestContainerReadback):
    """Fresh observation of a separately signed, reconciled ERP baseline.

    No raw install readback is used: its original journal remains uncertain.
    The three read-only programs are source-pinned, sent only over the fixed
    SSH route, and receive no caller-selected command, host or path.
    """

    def __init__(self, *, authority: dict, source_root: Path, source_sha256: dict,
                 history_dir: Path, **kwargs):
        super().__init__(**kwargs)
        self.authority = copy.deepcopy(authority)
        self.source_root = Path(source_root).resolve(strict=True)
        self.source_sha256 = copy.deepcopy(source_sha256)
        self.history_dir = Path(history_dir)
        self._programs = {
            "probe_source_sha256": self.source_root /
                "deployment/abitdot-only-continuation-20261123/completed_erp_baseline.py",
            "completion_operator_sha256": self.source_root /
                "deployment/linux/abit-ai/erp_postmigration_completion_operator.py",
            "recovery_operator_sha256": self.source_root /
                "deployment/linux/abit-ai/erp_postmigration_recovery_operator.py",
        }
        self.baseline_sha256 = self.authority.get("baseline_sha256")
        self._helper().validate(
            self.authority, release_id=self.authority.get("release_id"),
            erp_stage_release_id=self.release_id, site_id="erp.abit.ai",
            deployed_app_commit=self.authority.get("deployed_app_commit"),
            guest_manifest_sha256=self.manifest_sha256,
            guest_operator_sha256=self.operator_sha256,
            source_sha256=self.source_sha256)
        self._verify_history()
        baseline = self.authority["baseline"]
        self._validate_installed({
            "preimage_sha256": self.preimage_sha256,
            "container_roles": baseline["container_roles"],
            "image_roles": baseline["image_roles"],
            "result_sha256": hashlib.sha256(
                _canonical(baseline["container_roles"])).hexdigest(),
        })
        expected_retained = {
            role: {**self.preimage[role], "running": False}
            for role in self._APP_IMAGE_ROLE
        }
        if _canonical(baseline["retained_original_app_containers"]) != _canonical(expected_retained):
            raise OperatorRouteDenied("completed ERP retained original inventory differs")

    def _sources(self):
        result = {}
        for key, path in self._programs.items():
            raw = path.read_bytes()
            if (not 0 < len(raw) <= 131072
                    or hashlib.sha256(raw).hexdigest() != self.authority[key]
                    or _sha(path) != self.authority[key]):
                raise OperatorRouteDenied("completed ERP read-only source changed")
            result[key] = raw
        return result

    def _helper(self):
        raw = self._sources()["probe_source_sha256"]
        spec = importlib.util.spec_from_loader("orch21_completed_erp_readback", loader=None)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, "<source-pinned-completed-erp-baseline>", "exec"), module.__dict__)
        return module

    def _verify_history(self):
        def read(name):
            path = self.history_dir / name
            expected = _private_artifact_sha256(path, maximum=4 * 1024 * 1024)
            raw = path.read_bytes()
            if (hashlib.sha256(raw).hexdigest() != expected
                    or _private_artifact_sha256(path, maximum=4 * 1024 * 1024) != expected):
                raise OperatorRouteDenied("completed ERP historical evidence changed during read")
            return raw
        self._helper().verify_history(self.authority, read)

    def _observe(self, v2_state):
        if v2_state not in ("active", "inactive"):
            raise OperatorRouteDenied("completed ERP release phase is invalid")
        self._verify_history()
        if (_sha(SSH_CONFIG) != self.route.ssh_config_sha256
                or _sha(SSH_KNOWN_HOSTS) != APPROVED_SSH_KNOWN_HOSTS_SHA256):
            raise OperatorRouteDenied("completed ERP fixed SSH route changed")
        sources = self._sources()
        challenge = secrets.token_hex(32)
        payload = _canonical({"authority": self.authority, "challenge": challenge,
                              "v2_state": v2_state})
        def encoded(raw):
            return repr(base64.b64encode(raw).decode("ascii"))
        program = (
            "import base64,hashlib,json,os,sys,types\n"
            "assert os.geteuid()==0\n"
            "p=base64.b64decode(" + encoded(sources["probe_source_sha256"]) + ",validate=True)\n"
            "c=base64.b64decode(" + encoded(sources["completion_operator_sha256"]) + ",validate=True)\n"
            "r=base64.b64decode(" + encoded(sources["recovery_operator_sha256"]) + ",validate=True)\n"
            "a=base64.b64decode(" + encoded(payload) + ",validate=True)\n"
            "assert hashlib.sha256(p).hexdigest()==" + repr(self.authority["probe_source_sha256"]) + "\n"
            "assert hashlib.sha256(a).hexdigest()==" + repr(hashlib.sha256(payload).hexdigest()) + "\n"
            "m=types.ModuleType('orch21_completed_erp_baseline')\n"
            "exec(compile(p,'<signed-readonly-baseline>','exec'),m.__dict__)\n"
            "q=json.loads(a)\n"
            "v=m.observe(q['authority'],challenge=q['challenge'],v2_state=q['v2_state'],"
            "completion_source=c,recovery_source=r)\n"
            "out=m.canonical(v)\n"
            "assert len(out)<=262144\n"
            "sys.stdout.buffer.write(out+b'\\n')\n"
        ).encode()
        started = time.monotonic()
        result = subprocess.run(
            self.route._ssh_argv("sudo -n python3 -B -"), input=program,
            capture_output=True, timeout=900, check=False)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 262144:
            raise OperatorRouteDenied("completed ERP read-only observation failed")
        try:
            def unique(pairs):
                value = {}
                for key, item in pairs:
                    if key in value:
                        raise ValueError("duplicate observation field")
                    value[key] = item
                return value
            observation = json.loads(result.stdout, object_pairs_hook=unique)
            self._helper().validate_observation(
                observation, self.authority, challenge=challenge, v2_state=v2_state)
        except (ValueError, TypeError, KeyError, RuntimeError) as error:
            raise OperatorRouteDenied("completed ERP live baseline is not verified") from error
        if time.monotonic() - started > 900:
            raise OperatorRouteDenied("completed ERP read-only observation exceeded its bound")
        self._verify_history()
        self._sources()
        return observation

    def read_completed_baseline(self, *, v2_state):
        return self._observe(v2_state)["baseline_sha256"]

    def read_installed(self):
        observed = self._observe("active")
        baseline = observed["baseline"]
        return self._validate_installed({
            "preimage_sha256": self.preimage_sha256,
            "container_roles": baseline["container_roles"],
            "image_roles": baseline["image_roles"],
            "result_sha256": hashlib.sha256(_canonical(baseline["container_roles"])).hexdigest(),
        })

    def read_retained(self):
        return self._observe("inactive")


class FixedV2CompletedERPRetention:
    """Verify retained ERP after v2-only rollback; no ERP mutation method exists."""

    def __init__(self, *, route, installed):
        if (not isinstance(route, FixedV2OperatorCommandRoute)
                or not isinstance(installed, FixedV2CompletedERPReadback)
                or installed.route is not route):
            raise OperatorRouteDenied("completed ERP retention requires the fixed baseline reader")
        self.route = route
        self.installed = installed

    def verify_retained_erp_baseline(self, release_images):
        if _canonical(release_images) != _canonical(self.installed.release_images):
            raise OperatorRouteDenied("completed ERP retained image plan differs")
        self.installed.read_retained()
        return True

    def read_retained(self):
        return self.installed.read_retained()


class FixedV2GuestRuntimeReadback:
    """Compare direct guest file identities to the exact source-reviewed plan."""

    _SOURCE_LABELS = {
        "module": "erp_client",
        "launcher": "erp_launcher",
        "stop": "erp_stop",
        "unit": "erp_unit",
        "bridge": "guest_bridge_forwarder",
        "bridge_unit": "guest_bridge_forwarder_unit",
    }

    def __init__(self, *, route: FixedV2OperatorCommandRoute,
                 release_id: str, manifest_sha256: str, operator_sha256: str,
                 preimage_sha256: str, source_sha256: dict):
        if (not isinstance(route, FixedV2OperatorCommandRoute)
                or type(release_id) is not str
                or _RELEASE_ID.fullmatch(release_id) is None
                or any(type(value) is not str or _SHA256.fullmatch(value) is None
                       for value in (manifest_sha256, operator_sha256,
                                     preimage_sha256))
                or type(source_sha256) is not dict
                or any(type(source_sha256.get(label)) is not str
                       or _SHA256.fullmatch(source_sha256[label]) is None
                       for label in self._SOURCE_LABELS.values())):
            raise OperatorRouteDenied("fixed guest runtime release identity differs")
        self.route = route
        self.release_id = release_id
        self.manifest_sha256 = manifest_sha256
        self.operator_sha256 = operator_sha256
        self.preimage_sha256 = preimage_sha256
        self.source_sha256 = dict(source_sha256)

    def read_installed_files(self) -> dict:
        receipt = self.route.guest_operator(
            "runtime-read", release_id=self.release_id,
            manifest_sha256=self.manifest_sha256,
            operator_sha256=self.operator_sha256)
        if receipt["preimage_sha256"] != self.preimage_sha256:
            raise OperatorRouteDenied("fixed guest runtime preimage differs")
        observed = receipt["journal"]["runtime_files"]
        for name, label in self._SOURCE_LABELS.items():
            if observed[name]["sha256"] != self.source_sha256[label]:
                raise OperatorRouteDenied("fixed guest runtime source differs: " + name)
        return observed


class FixedV2CoreRuntimeReadback:
    """Read only exact installed Core route/worker source with fixed paths."""

    def __init__(self, *, source_sha256: dict):
        if (type(source_sha256) is not dict
                or any(type(source_sha256.get(label)) is not str
                       or _SHA256.fullmatch(source_sha256[label]) is None
                       for label in CORE_INSTALLED_FILES)):
            raise OperatorRouteDenied("fixed Core runtime source pins are incomplete")
        self.source_sha256 = {label: source_sha256[label]
                              for label in CORE_INSTALLED_FILES}

    def read_installed_files(self) -> dict:
        result = {}
        for label, (name, expected_uid) in CORE_INSTALLED_FILES.items():
            path = Path(name)
            try:
                if (not path.is_absolute() or path.resolve(strict=True) != path):
                    raise OperatorRouteDenied("fixed Core runtime path has a symlink: " + label)
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_CLOEXEC", 0))
                try:
                    before = os.fstat(fd)
                    mode = stat.S_IMODE(before.st_mode)
                    if (not stat.S_ISREG(before.st_mode)
                            or before.st_uid != expected_uid
                            or before.st_nlink != 1
                            or mode & 0o022
                            or not 0 < mode <= 0o777
                            or not 0 < before.st_size <= 1024 * 1024):
                        raise OperatorRouteDenied("fixed Core runtime file custody differs: " + label)
                    digest = hashlib.sha256()
                    remaining = before.st_size
                    while remaining:
                        block = os.read(fd, min(65536, remaining))
                        if not block:
                            raise OperatorRouteDenied("fixed Core runtime file read changed: " + label)
                        digest.update(block)
                        remaining -= len(block)
                    after = os.fstat(fd)
                    if ((before.st_dev, before.st_ino, before.st_size,
                         before.st_mtime_ns, before.st_mode, before.st_uid)
                            != (after.st_dev, after.st_ino, after.st_size,
                                after.st_mtime_ns, after.st_mode, after.st_uid)
                            or digest.hexdigest() != self.source_sha256[label]):
                        raise OperatorRouteDenied("fixed Core runtime source differs: " + label)
                    result[label] = {
                        "path": name, "sha256": digest.hexdigest(),
                        "owner_uid": before.st_uid, "mode": mode,
                    }
                finally:
                    os.close(fd)
            except (OSError, RuntimeError) as error:
                if isinstance(error, OperatorRouteDenied):
                    raise
                raise OperatorRouteDenied(
                    "fixed Core runtime file is unavailable: " + label) from error
        return result



class FixedV2DeploymentReadback:
    """Assemble the deployed identity only after independent live boundaries agree.

    The release controller still compares this result with its exact manifest
    and separately verifies signed ERP canary evidence. This reader never
    starts a service, changes a route, or constructs a success receipt.
    """

    def __init__(self, *, route: FixedV2OperatorCommandRoute,
                 core_runtime: FixedV2CoreRuntimeReadback,
                 guest_runtime: FixedV2GuestRuntimeReadback,
                 guest_containers: FixedV2GuestContainerReadback,
                 guest_journal: FixedV2GuestJournalReadback,
                 expected_identity: dict, expected_private_db: dict,
                 relay_edge: dict):
        if (not isinstance(route, FixedV2OperatorCommandRoute)
                or not isinstance(core_runtime, FixedV2CoreRuntimeReadback)
                or not isinstance(guest_runtime, FixedV2GuestRuntimeReadback)
                or not isinstance(guest_containers, FixedV2GuestContainerReadback)
                or not isinstance(guest_journal, FixedV2GuestJournalReadback)
                or type(expected_identity) is not dict
                or type(expected_private_db) is not dict
                or type(relay_edge) is not dict):
            raise OperatorRouteDenied("fixed deployed readback inputs differ")
        expected_relay = {
            "relay_candidate_sha256", "edge_gateway_candidate_sha256",
            "relay_pin_sha256", "edge_pin_sha256", "relay_uid", "edge_uid",
            "installed_files",
        }
        installed = relay_edge.get("installed_files")
        if (set(relay_edge) != expected_relay
                or type(installed) is not dict
                or set(installed) != set(RELAY_EDGE_INSTALLED_FILES.values())
                or any(type(value) is not str or _SHA256.fullmatch(value) is None
                       for value in installed.values())
                or any(type(relay_edge[key]) is not str
                       or _SHA256.fullmatch(relay_edge[key]) is None
                       for key in expected_relay if key.endswith("sha256"))
                or any(type(relay_edge[key]) is not int
                       or relay_edge[key] < 1
                       for key in ("relay_uid", "edge_uid"))):
            raise OperatorRouteDenied("fixed Relay/Edge release pins differ")
        self.route = route
        self.core_runtime = core_runtime
        self.guest_runtime = guest_runtime
        self.guest_containers = guest_containers
        self.guest_journal = guest_journal
        self.expected_identity = copy.deepcopy(expected_identity)
        self.expected_private_db = copy.deepcopy(expected_private_db)
        self.relay_edge = copy.deepcopy(relay_edge)

    @staticmethod
    def _owned_sha(path: Path, uid: int, mode: int) -> str:
        if path.resolve(strict=True) != path:
            raise OperatorRouteDenied("fixed Relay/Edge pin path has a symlink")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid
                    or stat.S_IMODE(before.st_mode) != mode
                    or before.st_nlink != 1 or not 0 < before.st_size <= 1024 * 1024):
                raise OperatorRouteDenied("fixed Relay/Edge pin custody differs")
            data = os.read(fd, before.st_size)
            after = os.fstat(fd)
            if (len(data) != before.st_size
                    or (before.st_dev, before.st_ino, before.st_size,
                        before.st_mtime_ns, before.st_mode)
                       != (after.st_dev, after.st_ino, after.st_size,
                           after.st_mtime_ns, after.st_mode)):
                raise OperatorRouteDenied("fixed Relay/Edge pin changed during read")
            return hashlib.sha256(data).hexdigest()
        finally:
            os.close(fd)

    def read_deployed_v2_identity(self) -> dict:
        expected = self.expected_identity
        if (not _canonical(self.route.read_owner_route()) ==
                _canonical(expected["owner_route"])
                or not _canonical(self.route.read_old_primary_identity()) ==
                       _canonical(expected["old_primary_identity"])
                or not _canonical(self.route.read_private_webui_db()) ==
                       _canonical(self.expected_private_db)
                or self.route.guest_legacy_channel_status() != "active"):
            raise OperatorRouteDenied("fixed deployed Core/legacy identity differs")
        statuses = self.route.read_new_v2_services()
        if (set(statuses) != {
                expected["core_service"], expected["core_worker_service"],
                expected["guest_service"], CORE_TUNNEL_SERVICE,
                GUEST_BRIDGE_SERVICE}
                or any(state != "active" for state in statuses.values())):
            raise OperatorRouteDenied("fixed deployed v2 services are not all active")
        for service in (RELAY_SERVICE, EDGE_SERVICE):
            if self.route._unit_status([
                    "/usr/bin/systemctl", "show", "-p", "ActiveState",
                    "-p", "MainPID", "--no-pager", service]) != "active":
                raise OperatorRouteDenied("fixed deployed Core/Relay service differs")
        core_files = self.core_runtime.read_installed_files()
        if any(core_files[label]["sha256"] != expected["source_sha256"][label]
               for label in CORE_INSTALLED_FILES):
            raise OperatorRouteDenied("fixed deployed Core source differs")
        guest_files = self.guest_runtime.read_installed_files()
        if set(guest_files) != set(GUEST_RUNTIME_FILES):
            raise OperatorRouteDenied("fixed deployed guest source differs")
        installed = self.guest_containers.read_installed()
        if (set(installed) != {"image_roles", "container_roles", "result_sha256"}
                or self.guest_journal.read_guest_post_journal_rows()[
                    "row_counts"]["uncertain"] != 0):
            raise OperatorRouteDenied("fixed deployed guest inventory differs")
        pins = self.relay_edge
        if (any(_sha(Path(path)) != pins["installed_files"][path]
                for path in RELAY_EDGE_INSTALLED_FILES.values())
                or pins["installed_files"][str(RELAY_RUNTIME_FILE)] !=
                   pins["relay_candidate_sha256"]
                or pins["installed_files"][str(EDGE_RUNTIME_FILE)] !=
                   pins["edge_gateway_candidate_sha256"]
                or self._owned_sha(RELAY_PIN_FILE, pins["relay_uid"], 0o600)
                   != pins["relay_pin_sha256"]
                or self._owned_sha(EDGE_PIN_FILE, pins["edge_uid"], 0o600)
                   != pins["edge_pin_sha256"]):
            raise OperatorRouteDenied("fixed deployed Relay/Edge source differs")
        return copy.deepcopy(expected)



class FixedV2GuestImageRollback:
    """One original guest rollback command and a separate read-only result."""

    def __init__(self, *, route: FixedV2OperatorCommandRoute,
                 installed: FixedV2GuestContainerReadback):
        if (not isinstance(route, FixedV2OperatorCommandRoute)
                or not isinstance(installed, FixedV2GuestContainerReadback)
                or installed.route is not route):
            raise OperatorRouteDenied("fixed guest rollback route differs")
        self.route = route
        self.installed = installed

    def _receipt(self, mode: str) -> dict:
        item = self.installed
        receipt = self.route.guest_operator(
            mode, release_id=item.release_id,
            manifest_sha256=item.manifest_sha256,
            operator_sha256=item.operator_sha256)
        if (receipt["result_sha256"] != item.preimage_sha256
                or _canonical(receipt["container_roles"]) !=
                   _canonical(item.preimage)
                or _canonical(receipt["image_roles"]) !=
                   _canonical(item.candidate_images)
                or (mode == "preflight"
                    and receipt["preimage_sha256"] != item.preimage_sha256)):
            raise OperatorRouteDenied("fixed guest rollback result differs")
        return receipt

    def restore_erp_images(self, release_images: dict) -> bool:
        if (type(release_images) is not dict
                or _canonical(release_images) !=
                   _canonical(self.installed.release_images)):
            raise OperatorRouteDenied("fixed guest rollback image plan differs")
        self._receipt("rollback")
        return True

    def read_restored(self) -> dict:
        receipt = self._receipt("preflight")
        return {
            "preimage_sha256": self.installed.preimage_sha256,
            "result_sha256": receipt["result_sha256"],
            "image_roles": receipt["image_roles"],
            "container_roles": receipt["container_roles"],
        }



class FixedV2NewServiceStopper:
    """Stop only five new v2 units after the signed route is held.

    A private exclusive intent precedes the first systemd command. An unknown
    command outcome leaves that intent in place and never retries the stop.
    """

    STOP_ORDER = (
        CORE_V2_SERVICES[1], GUEST_V2_SERVICE, GUEST_BRIDGE_SERVICE,
        CORE_TUNNEL_SERVICE, CORE_V2_SERVICES[0],
    )

    def __init__(self, *, cas: SignedV2RouteCas,
                 held_route: dict, old_primary: dict):
        if (not isinstance(cas, SignedV2RouteCas)
                or type(held_route) is not dict
                or held_route.get("state") != "held"
                or type(old_primary) is not dict):
            raise OperatorRouteDenied("fixed v2 service stop identity differs")
        self.cas = cas
        self.route = cas.route
        self.held_route = copy.deepcopy(held_route)
        self.old_primary = copy.deepcopy(old_primary)

    @staticmethod
    def _original_stop(argv: list[str]) -> None:
        try:
            result = subprocess.run(argv, input=b"", capture_output=True,
                                    timeout=60, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise OperatorRouteDenied("original v2 service stop outcome is unknown") from error
        if (result.returncode != 0 or result.stdout or result.stderr):
            raise OperatorRouteDenied("original v2 service stop outcome is unknown")

    def stop_new_v2_services(self, services) -> bool:
        if (os.geteuid() != 0 or type(services) not in (tuple, list)
                or tuple(services) != self.STOP_ORDER
                or _canonical(self.route.read_owner_route()) !=
                   _canonical(self.held_route)
                or _canonical(self.route.read_old_primary_identity()) !=
                   _canonical(self.old_primary)
                or self.route.guest_legacy_channel_status() != "active"):
            raise OperatorRouteDenied("fixed v2 service stop starting identity differs")
        before = self.route.read_new_v2_services()
        if (set(before) != set(self.STOP_ORDER)
                or any(state != "active" for state in before.values())):
            raise OperatorRouteDenied("fixed v2 service stop preimage differs")
        path = self.cas.receipts_dir / (
            self.cas.release_id + ".v2-service-stop.intent.json")
        intent = {
            "schema": "abit.orch21.v2-service-stop-intent.v1",
            "release_id": self.cas.release_id,
            "manifest_sha256": self.cas.manifest_sha256,
            "commit": self.cas.commit,
            "services": list(self.STOP_ORDER),
            "held_route_sha256": hashlib.sha256(
                _canonical(self.held_route)).hexdigest(),
            "old_primary_sha256": hashlib.sha256(
                _canonical(self.old_primary)).hexdigest(),
        }
        try:
            self.cas._write_once(path, _canonical(intent) + b"\n")
        except OSError as error:
            raise OperatorRouteDenied(
                "original v2 service stop intent already exists; reconcile without replay"
            ) from error
        for service in self.STOP_ORDER:
            if service in (GUEST_V2_SERVICE, GUEST_BRIDGE_SERVICE):
                argv = self.route._ssh_argv(
                    "sudo -n systemctl stop -- " + service)
            else:
                argv = ["/usr/bin/systemctl", "stop", "--", service]
            self._original_stop(argv)
        after = self.route.read_new_v2_services()
        if (set(after) != set(self.STOP_ORDER)
                or any(state != "inactive" for state in after.values())
                or _canonical(self.route.read_old_primary_identity()) !=
                   _canonical(self.old_primary)
                or self.route.guest_legacy_channel_status() != "active"):
            raise OperatorRouteDenied(
                "original v2 service stop readback differs; reconcile without replay")
        return True




class FixedV2CanaryPermitStore:
    """Install only a reviewed signed permit at fixed public-policy paths.

    Each phase has an immutable exclusive intent before any file write.
    Unknown outcomes require read-only reconciliation; install never retries,
    creates a key, changes directory custody, or enables a route.
    """

    PERMIT = Path(CORE_PRIVATE_DATA_DIR) / "canary-permit.json"
    PUBLIC_KEY = Path(CORE_PRIVATE_DATA_DIR) / "release-approval-public.pem"
    IDENTITY = Path(CORE_PRIVATE_DATA_DIR) / "canary-runtime-identity.json"

    def __init__(self, *, policy, runtime_files, public_key_bytes,
                 release_id, manifest_sha256, commit, intent_dir):
        if (not _RELEASE_ID.fullmatch(release_id)
                or not _SHA256.fullmatch(manifest_sha256)
                or not re.fullmatch(r"[0-9a-f]{40}", commit)
                or not isinstance(intent_dir, Path) or not intent_dir.is_absolute()
                or policy.PERMIT_PATH != self.PERMIT
                or policy.PUBLIC_KEY_PATH != self.PUBLIC_KEY
                or policy.RUNTIME_IDENTITY_PATH != self.IDENTITY
                or str(policy.APPROVED_RUNTIME_ROOT) != CORE_RUNTIME
                or policy.APPROVED_OWNER_UID != CORE_OWNER_UID
                or hashlib.sha256(public_key_bytes).hexdigest() !=
                   policy.PUBLIC_KEY_SHA256
                or set(runtime_files) != set(policy.RUNTIME_FILES)):
            raise OperatorRouteDenied("fixed canary policy bindings differ")
        self.policy = policy
        self.runtime_files = copy.deepcopy(runtime_files)
        self.public_key_bytes = bytes(public_key_bytes)
        self.release_id, self.manifest_sha256, self.commit = (
            release_id, manifest_sha256, commit)
        self.intent_dir = intent_dir
        self.identity = {
            "schema_version": 1, "policy_version": policy.POLICY_VERSION,
            "release_id": release_id, "source_commit": commit,
            "manifest_sha256": manifest_sha256,
            "enforcement_sha256": policy.digest(runtime_files),
            "runtime_root": CORE_RUNTIME,
        }
        self.identity_raw = policy.canonical(self.identity) + b"\n"
        policy.verify_runtime_identity_bytes(
            self.identity_raw, runtime_files=self.runtime_files)
        self._attempted = False

    def _parent(self):
        parent = self.PERMIT.parent
        if parent.resolve(strict=True) != parent:
            raise OperatorRouteDenied("fixed canary directory is a symlink")
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != CORE_OWNER_UID
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise OperatorRouteDenied("fixed canary directory custody differs")
        return info

    def _runtime(self):
        if self.policy.installed_runtime_files() != self.runtime_files:
            raise OperatorRouteDenied("installed canary enforcement source differs")

    def _bytes(self, path):
        return self.policy._protected_bytes(
            path, owner=0, exact_mode=0o444,
            limit=32768 if path == self.PERMIT else 8192)

    def _verify(self, raw, *, now=None):
        return self.policy.verify_permit_bytes(
            raw, self.public_key_bytes, runtime_files=self.runtime_files,
            now=now, expected_release_id=self.release_id,
            expected_source_commit=self.commit,
            expected_manifest_sha256=self.manifest_sha256)

    def read_state(self, *, observed_at_unix=None):
        """Forensic historical time may validate an expired permit, never install it."""
        before = self._parent()
        self._runtime()
        if self._bytes(self.PUBLIC_KEY) != self.public_key_bytes:
            raise OperatorRouteDenied("installed canary approval public key differs")
        identity_raw = self._bytes(self.IDENTITY)
        identity = self.policy.verify_runtime_identity_bytes(
            identity_raw, runtime_files=self.runtime_files)
        if identity != self.identity:
            raise OperatorRouteDenied("installed canary runtime identity differs")
        raw = self._bytes(self.PERMIT)
        permit = self._verify(raw, now=observed_at_unix)
        after = self._parent()
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise OperatorRouteDenied("canary directory changed during read")
        return {
            "phase": permit.phase, "permit_sha256": permit.envelope_sha256,
            "runtime_identity_sha256": hashlib.sha256(identity_raw).hexdigest(),
            "public_key_sha256": hashlib.sha256(self.public_key_bytes).hexdigest(),
            "enforcement_sha256": permit.enforcement_sha256,
            "runtime_files": copy.deepcopy(self.runtime_files),
        }


    def read_event(self, raw, *, observed_at_unix):
        """Read the persisted original pin and inbox in one query-only snapshot."""
        permit = self._verify(raw, now=observed_at_unix)
        self._parent()
        self._runtime()
        if self._bytes(self.PUBLIC_KEY) != self.public_key_bytes:
            raise OperatorRouteDenied("canary event approval key differs")
        if self._bytes(self.IDENTITY) != self.identity_raw:
            raise OperatorRouteDenied("canary event runtime identity differs")
        path = self.PERMIT.parent / "agentic-governance.sqlite"
        if path.resolve(strict=True) != path:
            raise OperatorRouteDenied("canary event ledger path differs")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != CORE_OWNER_UID
                    or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600):
                raise OperatorRouteDenied("canary event ledger custody differs")
            with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                self.policy._route(db, permit)
                event = self.policy.bound_event(db, permit, processed=True)
                pins = self.policy.bound_events(db)
                pin = pins.get(permit.phase)
                if (pin is None or pin["event_id"] != event["event_id"]
                        or pin["sha256"] != self.policy.digest(event)
                        or pin["permit_sha256"] != permit.envelope_sha256
                        or pin["state"] != "processed"):
                    raise OperatorRouteDenied("canary original event pin differs")
                observed = {"phase": permit.phase, **{
                    key: value for key, value in pin.items() if key != "state"}}
            after = path.lstat()
            if ((before.st_dev, before.st_ino, before.st_uid, before.st_mode, before.st_nlink)
                    != (after.st_dev, after.st_ino, after.st_uid, after.st_mode, after.st_nlink)):
                raise OperatorRouteDenied("canary event ledger identity changed")
            self._runtime()
            return observed
        finally:
            os.close(fd)

    @staticmethod
    def _write_new(path, raw, mode):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            if os.write(fd, raw) != len(raw):
                raise OperatorRouteDenied("canary durable write was incomplete")
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY
                            | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def install(self, raw, *, expected_previous_sha256):
        if os.geteuid() != 0 or self._attempted:
            raise OperatorRouteDenied("canary install requires one fresh root-custody attempt")
        self._attempted = True
        before = self._parent()
        self._runtime()
        permit = self._verify(raw)  # Always current; forensic time is not accepted here.
        if ((permit.phase == "enrollment" and expected_previous_sha256 is not None)
                or (permit.phase == "execution" and (
                    type(expected_previous_sha256) is not str
                    or _SHA256.fullmatch(expected_previous_sha256) is None))):
            raise OperatorRouteDenied("canary permit phase transition differs")
        current = None
        try:
            current = hashlib.sha256(self._bytes(self.PERMIT)).hexdigest()
        except FileNotFoundError:
            pass
        if current != expected_previous_sha256:
            raise OperatorRouteDenied("canary permit preimage differs")
        for path, expected in ((self.PUBLIC_KEY, self.public_key_bytes),
                               (self.IDENTITY, self.identity_raw)):
            try:
                if self._bytes(path) != expected:
                    raise OperatorRouteDenied("existing canary public identity differs")
            except FileNotFoundError:
                if permit.phase != "enrollment":
                    raise OperatorRouteDenied("canary execution lacks original public identity") from None
        directory = self.intent_dir
        if directory.resolve(strict=True) != directory:
            raise OperatorRouteDenied("canary intent directory has a symlink")
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise OperatorRouteDenied("canary intent directory is not private root custody")
        intent = {
            "schema": "abit.orch21.canary-permit-install-intent.v1",
            "release_id": self.release_id, "manifest_sha256": self.manifest_sha256,
            "commit": self.commit, "phase": permit.phase,
            "permit_sha256": permit.envelope_sha256,
            "expected_previous_sha256": expected_previous_sha256,
            "runtime_identity_sha256": hashlib.sha256(self.identity_raw).hexdigest(),
            "enforcement_sha256": permit.enforcement_sha256,
            "original_request_replayed": False,
        }
        intent_raw = _canonical(intent) + b"\n"
        intent_path = directory / (
            self.release_id + ".v2-canary-" + permit.phase + ".install-intent.json")
        self._write_new(intent_path, intent_raw, 0o600)
        # No original intent is edited or deleted on any later failure.
        for path, expected in ((self.PUBLIC_KEY, self.public_key_bytes),
                               (self.IDENTITY, self.identity_raw)):
            try:
                self._bytes(path)
            except FileNotFoundError:
                self._write_new(path, expected, 0o444)
        temporary = self.PERMIT.with_name(
            ".canary-permit-" + permit.envelope_sha256 + ".prepared")
        self._write_new(temporary, raw, 0o444)
        current = None
        try:
            current = hashlib.sha256(self._bytes(self.PERMIT)).hexdigest()
        except FileNotFoundError:
            pass
        after = self._parent()
        self._runtime()
        self._verify(raw)
        if (current != expected_previous_sha256
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
            raise OperatorRouteDenied("canary permit preimage changed before replace")
        if expected_previous_sha256 is None:
            # link is an atomic create-if-absent; no existing permit is replaced.
            os.link(temporary, self.PERMIT, follow_symlinks=False)
            os.unlink(temporary)
        else:
            os.replace(temporary, self.PERMIT)
        parent_fd = os.open(self.PERMIT.parent, os.O_RDONLY | os.O_DIRECTORY
                            | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        observed = self.read_state()
        if observed["permit_sha256"] != permit.envelope_sha256:
            raise OperatorRouteDenied("installed canary permit differs")
        return {**observed, "install_intent_sha256": hashlib.sha256(intent_raw).hexdigest()}


class FixedV2ReleaseActions:
    """One pinned release action object for controller activation and rollback.

    Construction is inert. The controller must first verify the detached
    manifest and signed pre-release receipts, then bind this object from its
    source-reviewed fixed package. Each effect keeps its own exclusive intent;
    unknown outcomes never trigger an automatic second command.
    """

    def __init__(self, *, cas: SignedV2RouteCas,
                 journal: FixedV2GuestJournalReadback,
                 deployed: FixedV2DeploymentReadback,
                 guest_rollback: FixedV2CompletedERPRetention,
                 stopper: FixedV2NewServiceStopper,
                 snapshot_dir: Path, canary_store=None):
        route = cas.route
        if (not isinstance(cas, SignedV2RouteCas)
                or not isinstance(journal, FixedV2GuestJournalReadback)
                or not isinstance(deployed, FixedV2DeploymentReadback)
                or not isinstance(guest_rollback, FixedV2CompletedERPRetention)
                or not isinstance(stopper, FixedV2NewServiceStopper)
                or any(item.route is not route for item in
                       (journal, deployed, guest_rollback, stopper))
                or stopper.cas is not cas
                or guest_rollback.installed is not deployed.guest_containers
                or not isinstance(snapshot_dir, Path)
                or not snapshot_dir.is_absolute()):
            raise OperatorRouteDenied("fixed release action components differ")
        self.cas = cas
        self.route = route
        self.journal = journal
        self.deployed = deployed
        self.guest_rollback = guest_rollback
        self.stopper = stopper
        self.snapshot_dir = snapshot_dir
        self._latest_snapshot = None
        if canary_store is not None and not isinstance(canary_store, FixedV2CanaryPermitStore):
            raise OperatorRouteDenied("fixed canary policy store differs")
        self.canary_store = canary_store

    def read_canary_policy(self, *, observed_at_unix=None):
        if self.canary_store is None:
            raise OperatorRouteDenied("signed canary policy store is not bound")
        return self.canary_store.read_state(observed_at_unix=observed_at_unix)

    def read_canary_event(self, raw, *, observed_at_unix):
        if self.canary_store is None:
            raise OperatorRouteDenied("signed canary policy store is not bound")
        return self.canary_store.read_event(raw, observed_at_unix=observed_at_unix)

    def install_canary_policy(self, raw, *, expected_previous_sha256):
        if self.canary_store is None:
            raise OperatorRouteDenied("signed canary policy store is not bound")
        return self.canary_store.install(raw, expected_previous_sha256=expected_previous_sha256)

    def read_owner_route(self) -> dict:
        return self.route.read_owner_route()

    def read_old_primary_identity(self) -> dict:
        return self.route.read_old_primary_identity()

    def read_private_webui_db(self) -> dict:
        return self.route.read_private_webui_db()

    def read_guest_post_journal(self) -> dict:
        return self.journal.read_guest_post_journal()

    def read_guest_post_journal_rows(self) -> dict:
        return self.journal.read_guest_post_journal_rows()

    def read_new_v2_services(self) -> dict:
        return self.route.read_new_v2_services()

    def enable_owner_route(self, command: dict) -> bool:
        return self.cas.enable_owner_route(command)

    def hold_owner_route(self, command: dict) -> bool:
        return self.cas.hold_owner_route(command)

    def read_deployed_v2_identity(self) -> dict:
        return self.deployed.read_deployed_v2_identity()

    def stop_new_v2_services(self, services) -> bool:
        return self.stopper.stop_new_v2_services(services)

    def snapshot_latest_guest_post_journal(self) -> dict:
        if self._latest_snapshot is not None:
            raise OperatorRouteDenied(
                "original guest post journal snapshot already attempted")
        self._latest_snapshot = "unknown"
        item = self.guest_rollback.installed
        observed = self.route.snapshot_guest_journal(
            release_id=item.release_id,
            manifest_sha256=item.manifest_sha256,
            operator_sha256=item.operator_sha256,
            preimage_sha256=item.preimage_sha256,
            artifact_dir=self.snapshot_dir)
        self._latest_snapshot = observed
        return observed

    def read_completed_erp_baseline(self, *, v2_state) -> str:
        return self.guest_rollback.installed.read_completed_baseline(v2_state=v2_state)

    def verify_retained_erp_baseline(self, release_images: dict) -> bool:
        if type(self._latest_snapshot) is not dict:
            raise OperatorRouteDenied(
                "guest post journal preservation is not acknowledged")
        return self.guest_rollback.verify_retained_erp_baseline(release_images)

    def read_v2_rollback_state(self) -> dict:
        snapshot = self._latest_snapshot
        if type(snapshot) is not dict:
            raise OperatorRouteDenied("guest rollback snapshot is unavailable")
        if (_canonical(self.route.read_owner_route()) !=
                _canonical(self.stopper.held_route)
                or _canonical(self.route.read_old_primary_identity()) !=
                   _canonical(self.stopper.old_primary)
                or self.route.guest_legacy_channel_status() != "active"):
            raise OperatorRouteDenied("guest rollback preserved primary differs")
        statuses = self.route.read_new_v2_services()
        if (set(statuses) != set(FixedV2NewServiceStopper.STOP_ORDER)
                or any(state != "inactive" for state in statuses.values())):
            raise OperatorRouteDenied("guest rollback new services remain active")
        retained = self.guest_rollback.read_retained()
        current_rows = self.journal.read_guest_post_journal_rows()
        if (current_rows.get("rows_sha256") != snapshot.get("rows_sha256")
                or _canonical(current_rows.get("row_counts")) !=
                   _canonical(snapshot.get("row_counts"))):
            raise OperatorRouteDenied("guest rollback post journal changed")
        installed = self.guest_rollback.installed
        return {
            "owner_route": copy.deepcopy(self.stopper.held_route),
            "old_primary_identity": copy.deepcopy(self.stopper.old_primary),
            "primary_running": True,
            "legacy_channel_running": True,
            "images": {role: image["candidate_sha256"] for role, image in
                       installed.release_images.items()},
            "containers": {role: item["candidate_image_sha256"] for role, item in
                           installed.release_containers.items()},
            "rollback_policy": "retain_verified_completed_erp",
            "completed_erp_baseline_sha256": retained["baseline_sha256"],
            "erp_stage_retained": True, "erp_rollback_performed": False,
            # Fresh readback rechecked protected records, site config, source,
            # every container and all immutable historical intents.
            "site_records_preserved": True,
            "guest_post_journal_rows_sha256": snapshot["rows_sha256"],
        }
