"""Manifest-bound, Core-only ABiTdot release gate and operator hold controller.

This controller is intentionally fail-closed. It will not deploy until a fresh
signed release approval, operator recovery, independent review, Azure CI, Dot
scope/MCP, namespace, native ERP dependency readback, backup, QA and ERP receipts all bind to the exact manifest
and commit. Relay, browser, Independent QA and historical ledgers are never
restarted or rewritten by this controller.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tempfile
import time

REQUIRED_RECEIPTS = {
    "operator_recovery": {"accepted"},
    "backup": {"verified"},
    "independent_review": {"accepted"},
    "azure_ci": {"passed"},
    "dot_scope": {"accepted"},
    "mcp_action": {"accepted"},
    "namespace_canary": {"passed"},
    "erp_dependencies": {"verified"},
    "erp_channel_client": {"verified"},
    "qa": {"accepted"},
    "release_approval": {"approved"},
}
POST_RELEASE_RECEIPTS = {
    "erp_readback": {"accepted"},
    "successor": {"dispatched", "idle_verified"},
}
ALL_RECEIPTS = {**REQUIRED_RECEIPTS, **POST_RELEASE_RECEIPTS}
CORE_SERVICE = "abit-ai.service"
PROTECTED_SERVICES = ("aibit-linux-relay-watchdog.service", "abit-ai-erp-review-qa.service")
CHANNEL_CLIENT_SOURCE = "deployment/linux/abit-ai/agentic-gateway/erp_channel_client.py"
ERP_GOVERNANCE_QUEUE = "agentic-governance"
ERP_GOVERNANCE_QUEUE_MIN_TIMEOUT = 600
ERP_WORKER_READBACK_MAX_AGE_SECONDS = 300
ERP_WORKER_READBACK_FUTURE_SKEW_SECONDS = 30
CANONICAL_ERP_REPOSITORY = "ABIT-LLC/AI_ERPNEXT"
CANONICAL_ERP_REPOSITORY_ID = 1480614709


def canonical_erp_source(manifest: dict) -> dict:
    """Pin the migrated ERP repository and the two reviewed dependency PRs."""
    return {
        "repository": CANONICAL_ERP_REPOSITORY,
        "repository_id": CANONICAL_ERP_REPOSITORY_ID,
        "pull_requests": {
            "pm_autonomous_pickup": {
                "number": 17, "head_ref": "fix/pm-autonomous-pickup-20261117",
                "head_sha": manifest["native_governance_pr20_head"],
            },
            "governance_runtime_truth": {
                "number": 19, "head_ref": "fix/governance-runtime-truth-20261121",
                "head_sha": manifest["native_governance_pr22_head"],
            },
        },
    }


def valid_canonical_erp_deployment(manifest: dict) -> bool:
    """Require an exact approved app commit and sealed build/source ancestry evidence."""
    value = manifest.get("native_erp_deployment")
    return (isinstance(value, dict)
            and set(value) == {"repository", "repository_id", "app_commit",
                               "source_readback_sha256", "artifact_sha256",
                               "ancestry_readback_sha256",
                               "pm_autonomous_pickup_ancestor",
                               "governance_runtime_truth_ancestor"}
            and value.get("repository") == CANONICAL_ERP_REPOSITORY
            and type(value.get("repository_id")) is int
            and value["repository_id"] == CANONICAL_ERP_REPOSITORY_ID
            and type(value.get("app_commit")) is str
            and re.fullmatch(r"[0-9a-f]{40}", value["app_commit"]) is not None
            and all(type(value.get(key)) is str
                    and re.fullmatch(r"[0-9a-f]{64}", value[key]) is not None
                    for key in ("source_readback_sha256", "artifact_sha256",
                                "ancestry_readback_sha256"))
            and value["pm_autonomous_pickup_ancestor"] is True
            and value["governance_runtime_truth_ancestor"] is True)

# IT must pin the operator-owned trust location and every role key fingerprint
# in reviewed source. A caller-selected directory or environment variable is
# not a release trust anchor. Values remain unset until the operator route is
# approved for this exact release.
APPROVED_TRUST_DIR: Path | None = None
APPROVED_TRUST_OWNER_UID = 0
APPROVED_RECEIPT_KEY_SHA256: dict[str, str] = {}
APPROVED_CORE_ACTIVATION = None


class ReleaseBlocked(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _read_regular(path: Path, limit: int = 65536) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("receipt/key is not a bounded regular file")
        chunks, remaining = [], limit + 1
        while remaining:
            part = os.read(fd, min(8192, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        data = b"".join(chunks)
        if len(data) != info.st_size:
            raise ValueError("receipt/key changed during read")
        return data
    finally:
        os.close(fd)


def verify_signed_receipt(path: Path, public_key_path: Path, *, kind: str, manifest_sha256: str, commit: str,
                          include_envelope_sha256: bool = False) -> dict | tuple[dict, str]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    raw_envelope = _read_regular(path)
    envelope = json.loads(raw_envelope, object_pairs_hook=_unique_object)
    if not isinstance(envelope, dict) or set(envelope) != {"receipt", "signature"}:
        raise ValueError(f"{kind}: invalid signed receipt envelope")
    receipt = envelope["receipt"]
    if not isinstance(receipt, dict) or receipt.get("schema") != "abit.dot-only.release-receipt.v1":
        raise ValueError(f"{kind}: unsupported receipt schema")
    if receipt.get("kind") != kind or receipt.get("manifest_sha256") != manifest_sha256 or receipt.get("commit") != commit:
        raise ValueError(f"{kind}: receipt is not bound to this exact manifest and commit")
    signature = base64.b64decode(envelope["signature"], validate=True)
    public_key = load_pem_public_key(_read_regular(public_key_path, 8192))
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("release receipt public key must be Ed25519")
    try:
        public_key.verify(signature, canonical_json(receipt))
    except InvalidSignature as error:
        raise ValueError(f"{kind}: invalid signature") from error
    if receipt.get("status") not in ALL_RECEIPTS[kind]:
        raise ValueError(f"{kind}: receipt status is not accepted")
    if include_envelope_sha256:
        return receipt, sha256_bytes(raw_envelope)
    return receipt


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key in signed receipt")
        result[key] = value
    return result


def load_manifest(path: Path, expected_sha256: str) -> tuple[dict, str]:
    raw = _read_regular(path, 4 * 1024 * 1024)
    actual = sha256_bytes(raw)
    if actual != expected_sha256:
        raise ReleaseBlocked("release manifest digest does not match the approved digest")
    manifest = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 2:
        raise ReleaseBlocked("unsupported release manifest")
    if manifest.get("core_service") != CORE_SERVICE:
        raise ReleaseBlocked("only the approved Core service may be controlled")
    if manifest.get("ready_for_production") is not True:
        raise ReleaseBlocked("manifest is not marked ready for production")
    release_id = manifest.get("release_id")
    if not isinstance(release_id, str) or not re.fullmatch(r"ABIT-ORCH-21-[A-Za-z0-9-]{8,80}", release_id):
        raise ReleaseBlocked("release ID is missing or invalid")
    worktree = manifest.get("worktree") or {}
    if worktree.get("dirty") is not False or not re.fullmatch(r"[0-9a-f]{40}", str(worktree.get("head", ""))):
        raise ReleaseBlocked("release source must bind a clean exact Git commit")
    auth = manifest.get("release_authorization") or {}
    if (auth.get("new_architecture_is_material_scope_change") is not True
            or auth.get("new_explicit_release_approval_required") is not True
            or auth.get("previous_codex_release_approval_reused") is not False
            or "approved" in auth or "manifest_sha256" in auth):
        raise ReleaseBlocked("authorization must come from a fresh detached signed release receipt")
    for name in ("native_governance_pr20_head", "native_governance_pr22_head"):
        head = manifest.get(name)
        if type(head) is not str or re.fullmatch(r"[0-9a-f]{40}", head) is None:
            raise ReleaseBlocked("exact ERPNext dependency head is missing: " + name)
    if manifest.get("native_erp_source") != canonical_erp_source(manifest):
        raise ReleaseBlocked("canonical ABIT-LLC ERP repository and PR mapping are missing or changed")
    if not valid_canonical_erp_deployment(manifest):
        raise ReleaseBlocked("exact canonical ERP deployment source and ancestry proof are missing")
    site_id = manifest.get("native_erp_site_id")
    if not isinstance(site_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{3,200}", site_id):
        raise ReleaseBlocked("exact ERPNext site ID is missing from release manifest")
    verify_erp_channel_client_manifest(manifest)
    architecture = manifest.get("execution_architecture") or {}
    if architecture.get("AI_executor") != "ABiTdot only" or architecture.get("fallback_cli") is not None:
        raise ReleaseBlocked("manifest does not describe the approved Dot-only execution architecture")
    return manifest, actual


def _trusted_key(trust_dir: Path, kind: str) -> Path:
    pinned = APPROVED_TRUST_DIR
    fingerprints = APPROVED_RECEIPT_KEY_SHA256
    if (not isinstance(pinned, Path) or not pinned.is_absolute()
            or not isinstance(fingerprints, dict)
            or set(fingerprints) != set(ALL_RECEIPTS)
            or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                   for value in fingerprints.values())):
        raise ReleaseBlocked("operator-protected release trust anchor is not pinned in reviewed source")
    if trust_dir != pinned or kind not in ALL_RECEIPTS:
        raise ReleaseBlocked("caller-selected release trust directory or receipt role is not approved")
    try:
        if pinned.resolve(strict=True) != pinned:
            raise ReleaseBlocked("release trust directory has a symlink component")
        directory = pinned.lstat()
        key = pinned / (kind + ".pem")
        info = key.lstat()
        if (not stat.S_ISDIR(directory.st_mode)
                or directory.st_uid != APPROVED_TRUST_OWNER_UID
                or directory.st_mode & 0o022
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != APPROVED_TRUST_OWNER_UID
                or info.st_mode & 0o022):
            raise ReleaseBlocked("release trust directory or role key is not operator-protected")
        if sha256_bytes(_read_regular(key, 8192)) != fingerprints[kind]:
            raise ReleaseBlocked("release receipt role key differs from its pinned fingerprint")
        return key
    except ReleaseBlocked:
        raise
    except (OSError, RuntimeError) as error:
        raise ReleaseBlocked("approved release trust directory or role key is unavailable") from error


def operator_binding(receipt: dict) -> tuple[str, int]:
    """Reject untyped owner/epoch data before any Core maintenance intent."""
    owner, epoch = receipt.get("owner_id"), receipt.get("maintenance_epoch")
    if (not isinstance(owner, str)
            or not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,160}", owner)
            or type(epoch) is not int or not 0 < epoch < 2**63
            or receipt.get("original_request_replayed") is not False):
        raise ValueError("operator recovery must bind an exact owner/epoch and prohibit original-request replay")
    return owner, epoch


def _remote_absolute_path(value) -> bool:
    return (isinstance(value, str) and 2 <= len(value) <= 512
            and value.startswith("/") and "\\" not in value and "\x00" not in value
            and str(PurePosixPath(value)) == value
            and all(part not in ("", ".", "..") for part in value[1:].split("/")))


def verify_erp_channel_client_manifest(manifest: dict) -> dict:
    """Pin the separate native-channel artifact and its approved remote route."""
    client = manifest.get("erp_channel_client")
    required = {"source_sha256", "remote_host_id", "remote_unit", "remote_path",
                "remote_owner_uid", "remote_owner_gid", "preimage_sha256",
                "rollback_artifact_path", "rollback_artifact_sha256"}
    if not isinstance(client, dict) or set(client) != required:
        raise ReleaseBlocked("exact remote ERP channel client plan is missing")
    hashes = ("source_sha256", "preimage_sha256", "rollback_artifact_sha256")
    if (any(not isinstance(client[key], str)
            or not re.fullmatch(r"[0-9a-f]{64}", client[key]) for key in hashes)
            or not isinstance(client["remote_host_id"], str)
            or not re.fullmatch(r"[A-Za-z0-9._:-]{3,160}", client["remote_host_id"])
            or not isinstance(client["remote_unit"], str)
            or not re.fullmatch(r"[A-Za-z0-9_.@-]{3,160}\.service", client["remote_unit"])
            or not _remote_absolute_path(client["remote_path"])
            or not _remote_absolute_path(client["rollback_artifact_path"])
            or client["remote_path"] == client["rollback_artifact_path"]
            or client["rollback_artifact_sha256"] != client["preimage_sha256"]
            or type(client["remote_owner_uid"]) is not int
            or type(client["remote_owner_gid"]) is not int
            or not 0 <= client["remote_owner_uid"] < 2**31
            or not 0 <= client["remote_owner_gid"] < 2**31):
        raise ReleaseBlocked("exact remote ERP channel client plan is invalid")
    return client


def verify_erp_channel_client_source(manifest: dict, source_root: Path) -> None:
    """The separately deployed client must come from this clean platform commit."""
    client = verify_erp_channel_client_manifest(manifest)
    source = source_root.resolve(strict=True)
    repo = source.parents[1]
    staged = _safe_release_path(repo, CHANNEL_CLIENT_SOURCE)
    if not staged.is_file() or sha256_file(staged) != client["source_sha256"]:
        raise ReleaseBlocked("staged ERP channel client differs from the exact manifest")


def verify_erp_channel_client_readback(receipt: dict, manifest: dict) -> None:
    """Accept only an independently signed confirmed remote install and rollback."""
    client = verify_erp_channel_client_manifest(manifest)
    expected = {"site_id": manifest["native_erp_site_id"],
                "host_id": client["remote_host_id"],
                "unit": client["remote_unit"],
                "path": client["remote_path"],
                "owner_uid": client["remote_owner_uid"],
                "owner_gid": client["remote_owner_gid"],
                "preimage_sha256": client["preimage_sha256"],
                "deployed_sha256": client["source_sha256"],
                "rollback_artifact_path": client["rollback_artifact_path"],
                "rollback_artifact_sha256": client["rollback_artifact_sha256"]}
    if (not isinstance(receipt, dict)
            or any(receipt.get(key) != value for key, value in expected.items())
            or receipt.get("deployment_readback_verified") is not True
            or receipt.get("rollback_readback_verified") is not True
            or receipt.get("channel_connected") is not True
            or receipt.get("v2_rpc_parity_verified") is not True
            or type(receipt.get("uncertain_actions")) is not int
            or receipt["uncertain_actions"] != 0
            or type(receipt.get("owner_uid")) is not int
            or type(receipt.get("owner_gid")) is not int):
        raise ValueError("remote ERP channel client install/readback/rollback is incomplete or changed")


def verify_erp_governance_queue_readback(receipt: dict, manifest: dict) -> None:
    """Require a signed site/request/worker readback before Core activation.

    A migrated app without the custom request queue rejects run.started before
    the original can be submitted. A worker must also subscribe to that queue
    before release; the later one-result canary remains a separate proof.
    """
    queue = receipt.get("governance_queue_readback")
    expected_keys = {
        "site_id", "deployed_app_commit", "queue_name", "queue_timeout_seconds",
        "request_queue_registered", "worker_count", "worker_subscription_verified",
        "worker_heartbeat_verified", "worker_observed_at_unix",
        "queue_config_sha256", "worker_readback_sha256",
    }
    if (type(queue) is not dict or set(queue) != expected_keys
            or queue["site_id"] != manifest["native_erp_site_id"]
            or queue["deployed_app_commit"] != receipt.get("deployed_app_commit")
            or queue["queue_name"] != ERP_GOVERNANCE_QUEUE
            or type(queue["queue_timeout_seconds"]) is not int
            or queue["queue_timeout_seconds"] < ERP_GOVERNANCE_QUEUE_MIN_TIMEOUT
            or queue["request_queue_registered"] is not True
            or type(queue["worker_count"]) is not int or queue["worker_count"] <= 0
            or queue["worker_subscription_verified"] is not True
            or queue["worker_heartbeat_verified"] is not True
            or type(queue["worker_observed_at_unix"]) is not int
            or queue["worker_observed_at_unix"] <= 0
            or type(queue["queue_config_sha256"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", queue["queue_config_sha256"])
            or type(queue["worker_readback_sha256"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", queue["worker_readback_sha256"])):
        raise ValueError("ERPNext governance request queue and serving worker readback are incomplete or changed")


def verify_erp_governance_worker_freshness(receipt: dict, *, now_unix: int | None = None) -> None:
    """Require a recent signed worker observation immediately before activation.

    Acceptance rechecks the original signed receipt without aging it out after
    deployment; the post-release ERP result remains the live end-to-end proof.
    """
    now = int(time.time()) if now_unix is None else now_unix
    observed = receipt["governance_queue_readback"]["worker_observed_at_unix"]
    if (type(now) is not int
            or observed < now - ERP_WORKER_READBACK_MAX_AGE_SECONDS
            or observed > now + ERP_WORKER_READBACK_FUTURE_SKEW_SECONDS):
        raise ValueError("ERPNext governance serving worker readback is stale or future-dated")


def verify_azure_ci_source_readback(receipt: dict, manifest: dict) -> None:
    """Bind the signed CI artifact to the canonical ERP PRs tested for this release."""
    if (not receipt.get("pipeline_run_id") or not receipt.get("agent_id")
            or type(receipt.get("artifact_sha256")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", receipt["artifact_sha256"]) is None
            or receipt.get("tests_passed") is not True):
        raise ValueError("Azure receipt must prove a real run, assigned agent, artifact and passing tests")
    try:
        expected_source = canonical_erp_source(manifest)
    except (KeyError, TypeError) as error:
        raise ValueError("Azure receipt lacks canonical ERP source mapping") from error
    if (manifest.get("native_erp_source") != expected_source
            or receipt.get("native_erp_source") != expected_source
            or type(receipt.get("erp_repository_id")) is not int
            or receipt["erp_repository_id"] != CANONICAL_ERP_REPOSITORY_ID
            or receipt.get("erp_repository") != CANONICAL_ERP_REPOSITORY
            or receipt.get("erp_pr17_head") != manifest["native_governance_pr20_head"]
            or receipt.get("erp_pr19_head") != manifest["native_governance_pr22_head"]
            or receipt.get("tested_pm_autonomous_pickup_head")
            != manifest["native_governance_pr20_head"]
            or receipt.get("tested_governance_runtime_truth_head")
            != manifest["native_governance_pr22_head"]
            or type(receipt.get("source_route_readback_sha256")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", receipt["source_route_readback_sha256"]) is None):
        raise ValueError("Azure receipt is not bound to the canonical ERP repository and PR heads")


def verify_erp_dependency_readback(receipt: dict, manifest: dict) -> None:
    """Require independent site readback of the two exact native dependency heads."""
    if (receipt.get("pr20_head") != manifest["native_governance_pr20_head"]
            or receipt.get("pr22_head") != manifest["native_governance_pr22_head"]):
        raise ValueError("ERPNext dependency readback does not match exact PR heads")
    try:
        expected_source = canonical_erp_source(manifest)
    except (KeyError, TypeError) as error:
        raise ValueError("ERPNext manifest lacks canonical ABIT-LLC source binding") from error
    if (manifest.get("native_erp_source") != expected_source
            or receipt.get("native_erp_source") != expected_source):
        raise ValueError("ERPNext dependency receipt lacks canonical ABIT-LLC source binding")
    if (not valid_canonical_erp_deployment(manifest)
            or receipt.get("deployment_provenance") != manifest["native_erp_deployment"]
            or receipt.get("deployed_app_commit") != manifest["native_erp_deployment"]["app_commit"]):
        raise ValueError("ERPNext deployment provenance is not bound to the approved exact source")
    if (receipt.get("pr20_deployed") is not True
            or receipt.get("pr22_deployed") is not True
            or receipt.get("migration_readback_verified") is not True):
        raise ValueError("ERPNext dependency deployment and migration readback are incomplete")
    if receipt.get("site_id") != manifest["native_erp_site_id"]:
        raise ValueError("ERPNext dependency readback is for a different site")
    if (type(receipt.get("deployed_app_commit")) is not str
            or not re.fullmatch(r"[0-9a-f]{40}", receipt["deployed_app_commit"])
            or type(receipt.get("deployment_readback_sha256")) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", receipt["deployment_readback_sha256"])):
        raise ValueError("ERPNext dependency readback lacks deployed commit or evidence digest")
    verify_erp_governance_queue_readback(receipt, manifest)


def verify_source_identity(manifest: dict, source_root: Path) -> str:
    source = source_root.resolve(strict=True)
    def git(*args):
        result = subprocess.run(["git", "-C", str(source), *args], capture_output=True, text=True)
        if result.returncode:
            raise ReleaseBlocked("release source Git identity is unavailable")
        return result.stdout.strip()
    top = Path(git("rev-parse", "--show-toplevel")).resolve(strict=True)
    if source != (top / "backend" / "open_webui").resolve(strict=True):
        raise ReleaseBlocked("source root is not the exact backend/open_webui checkout")
    commit = manifest["worktree"]["head"]
    if git("rev-parse", "HEAD") != commit:
        raise ReleaseBlocked("source checkout HEAD differs from the exact release commit")
    if git("status", "--porcelain=v1", "--untracked-files=all"):
        raise ReleaseBlocked("source checkout has staged, unstaged or untracked changes")
    return commit


def _verify_required_receipts(manifest: dict, digest: str, receipts_dir: Path,
                              trust_dir: Path, commit: str) -> tuple[dict, list[str]]:
    """Recheck the exact signed approval set without revisiting live preimages."""
    blockers = []
    receipts = {}
    verified_envelope_sha256 = {}
    for kind in REQUIRED_RECEIPTS:
        path = receipts_dir / (kind + ".json")
        try:
            receipt, envelope_sha256 = verify_signed_receipt(
                path, _trusted_key(trust_dir, kind), kind=kind,
                manifest_sha256=digest, commit=commit, include_envelope_sha256=True)
            if receipt.get("release_id") != manifest["release_id"]:
                raise ValueError(f"{kind}: receipt is not bound to this exact release ID")
            if kind == "operator_recovery":
                operator_binding(receipt)
            elif kind == "backup":
                required = {"webui_db", "webui_db_wal", "webui_db_shm", "uploads", "vector_db", "configuration", "code_preimages"}
                artifacts = receipt.get("artifacts") or {}
                if not required.issubset(artifacts):
                    raise ValueError("backup receipt does not cover database, WAL/SHM, uploads, vector DB, configuration and code preimages")
                for name in required:
                    item = artifacts[name]
                    if (not isinstance(item, dict) or not isinstance(item.get("path"), str)
                            or not re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256", "")))
                            or sha256_file(Path(item["path"])) != item["sha256"]):
                        raise ValueError("backup artifact is missing or has changed: " + name)
            elif kind == "independent_review":
                if not receipt.get("reviewer_id") or receipt.get("reviewer_id") == receipt.get("implementer_id"):
                    raise ValueError("independent reviewer must be distinct from the implementer")
            elif kind == "azure_ci":
                verify_azure_ci_source_readback(receipt, manifest)
            elif kind in ("dot_scope", "mcp_action"):
                if not receipt.get("job_id") or not receipt.get("invocation_id") or not receipt.get("receipt_id"):
                    raise ValueError(f"{kind} receipt lacks the original job/invocation/receipt identity")
            elif kind == "namespace_canary":
                if receipt.get("network_isolation_passed") is not True or receipt.get("attachment_isolation_passed") is not True:
                    raise ValueError("both approved delegated namespace isolation canaries must pass")
            elif kind == "erp_dependencies":
                verify_erp_dependency_readback(receipt, manifest)
            elif kind == "erp_channel_client":
                verify_erp_channel_client_readback(receipt, manifest)
            elif kind == "qa":
                if receipt.get("decision") != "ACCEPTED" or not re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("artifact_sha256", ""))):
                    raise ValueError("independent QA must accept the exact artifact")
            elif kind == "release_approval":
                if not receipt.get("approved_by") or not receipt.get("approved_at"):
                    raise ValueError("release approval must identify the approver and timestamp")
                expected_evidence = set(REQUIRED_RECEIPTS) - {"release_approval"}
                if (set(verified_envelope_sha256) != expected_evidence
                        or receipt.get("evidence_envelope_sha256") != verified_envelope_sha256):
                    raise ValueError("release approval must bind every prior signed evidence envelope")
            receipts[kind] = receipt
            verified_envelope_sha256[kind] = envelope_sha256
        except Exception as error:
            blockers.append(str(error))
    if {"azure_ci", "qa"} <= receipts.keys() and receipts["azure_ci"]["artifact_sha256"] != receipts["qa"]["artifact_sha256"]:
        blockers.append("independent QA and Azure CI artifact identities differ")
    if {"dot_scope", "mcp_action"} <= receipts.keys() and any(
        receipts["dot_scope"][key] != receipts["mcp_action"][key] for key in ("job_id", "invocation_id")
    ):
        blockers.append("Dot scope and MCP action do not bind the same original job")
    independent = ("operator_recovery", "independent_review", "azure_ci", "erp_dependencies",
                   "erp_channel_client", "qa", "release_approval")
    try:
        fingerprints = [sha256_file(_trusted_key(trust_dir, kind)) for kind in independent]
        if len(set(fingerprints)) != len(fingerprints):
            blockers.append("operator, review, CI, ERP dependencies, QA and approval must use distinct trusted signing keys")
    except Exception as error:
        blockers.append(str(error))
    return receipts, blockers


def preflight(manifest_path: Path, expected_sha256: str, receipts_dir: Path, public_key_path: Path,
              source_root: Path, *, check_services: bool = True) -> dict:
    blockers = []
    try:
        manifest, digest = load_manifest(manifest_path, expected_sha256)
        commit = verify_source_identity(manifest, source_root)
        ManifestFileApplier(manifest, source_root, manifest_path.parent).validate_plan()
        verify_erp_channel_client_source(manifest, source_root)
    except Exception as error:
        return {"ready": False, "manifest_sha256": None, "blockers": [str(error)]}
    receipts, receipt_blockers = _verify_required_receipts(
        manifest, digest, receipts_dir, public_key_path, commit)
    blockers.extend(receipt_blockers)
    if "erp_dependencies" in receipts:
        try:
            verify_erp_governance_worker_freshness(receipts["erp_dependencies"])
        except Exception as error:
            blockers.append(str(error))
    if APPROVED_CORE_ACTIVATION is None:
        blockers.append("approved authenticated Core-only activation adapter is unavailable")
    if check_services:
        for service in (CORE_SERVICE,) + PROTECTED_SERVICES:
            result = subprocess.run(["systemctl", "is-active", service], capture_output=True, text=True)
            if result.returncode != 0 or result.stdout.strip() != "active":
                blockers.append(f"required service is not active: {service}")
    return {"ready": not blockers, "manifest_sha256": digest, "release_id": manifest["release_id"],
            "commit": commit, "receipts": sorted(receipts), "blockers": blockers}


def _read_release_journal(path: Path) -> bytes:
    """Read a private, bounded, regular journal without following a symlink."""
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise ReleaseBlocked("release journal directory is unavailable")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_size < 1
                    or before.st_size > 4 * 1024 * 1024
                    or before.st_nlink != 1 or before.st_uid != os.geteuid()
                    or stat.S_IMODE(before.st_mode) != 0o600):
                raise ReleaseBlocked("release journal is not a bounded private regular file")
            chunks, remaining = [], before.st_size
            while remaining:
                block = os.read(fd, min(8192, remaining))
                if not block:
                    break
                chunks.append(block)
                remaining -= len(block)
            after = os.fstat(fd)
            raw = b"".join(chunks)
            if (remaining or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns
                    or not raw.endswith(b"\n")):
                raise ReleaseBlocked("release journal is incomplete or changed during read")
            return raw
        finally:
            os.close(fd)
    except ReleaseBlocked:
        raise
    except OSError as error:
        raise ReleaseBlocked("release journal is unavailable") from error


def verify_deployment_journal(path: Path, manifest: dict, digest: str,
                              commit: str, owner: str, epoch: int) -> str:
    """Require the complete successful operation ledger; any unknown outcome blocks."""
    raw = _read_release_journal(path)
    expected_identity = {"release_id": manifest["release_id"], "commit": commit,
                         "manifest_sha256": digest}
    expected = [
        ("opened", expected_identity),
        ("acquire_intent", {"owner_id": owner, "maintenance_epoch": epoch}),
        ("acquire_confirmed", {}),
        ("stop_intent", {"service": CORE_SERVICE}),
        ("stop_confirmed", {"service": CORE_SERVICE}),
    ]
    for item in manifest["files"]:
        fields = {"path": item["path"], "operation": item["operation"]}
        expected.extend((("file_intent", fields), ("file_confirmed", fields)))
    expected.extend((
        ("start_intent", {"service": CORE_SERVICE}),
        ("start_confirmed", {"service": CORE_SERVICE}),
        ("deployment_verified", expected_identity),
        ("release_intent", {}),
        ("deployed", {**expected_identity, "applied": len(manifest["files"])}),
    ))
    lines = raw.splitlines()
    if len(lines) != len(expected):
        raise ReleaseBlocked("release journal lacks the exact successful phase sequence")
    try:
        entries = [json.loads(line, object_pairs_hook=_unique_object) for line in lines]
    except (ValueError, UnicodeDecodeError) as error:
        raise ReleaseBlocked("release journal contains invalid JSON") from error
    for entry, (phase, fields) in zip(entries, expected):
        if (not isinstance(entry, dict) or entry.get("phase") != phase
                or type(entry.get("at_ns")) is not int or entry["at_ns"] <= 0
                or set(entry) != {"phase", "at_ns", *fields}
                or any(type(entry.get(key)) is not type(value) or entry.get(key) != value
                       for key, value in fields.items())):
            raise ReleaseBlocked("release journal contains an incomplete or changed phase: " + phase)
    return sha256_bytes(raw)


def verify_acceptance(manifest_path: Path, expected_sha256: str, receipts_dir: Path,
                      trust_dir: Path, source_root: Path, *, actions) -> dict:
    """Read live deployment state and signed evidence before accepting one ERP result."""
    if APPROVED_CORE_ACTIVATION is None or actions is not APPROVED_CORE_ACTIVATION:
        raise ReleaseBlocked("approved authenticated Core-only activation adapter is unavailable")
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    commit = manifest["worktree"]["head"]
    required, blockers = _verify_required_receipts(manifest, digest, receipts_dir, trust_dir, commit)
    if blockers:
        raise ReleaseBlocked("release approval evidence is incomplete: " + "; ".join(blockers))
    owner, epoch = operator_binding(required["operator_recovery"])
    journal_path = receipts_dir / (manifest["release_id"] + ".journal.jsonl")
    journal_sha256 = verify_deployment_journal(
        journal_path, manifest, digest, commit, owner, epoch)
    # The pinned recovery operator attests the final bytes after apply closes the journal.
    try:
        operator_deployment = verify_signed_receipt(
            receipts_dir / "operator_deployment.json",
            _trusted_key(trust_dir, "operator_recovery"), kind="operator_recovery",
            manifest_sha256=digest, commit=commit)
        attested_owner, attested_epoch = operator_binding(operator_deployment)
    except Exception as error:
        raise ReleaseBlocked("signed operator deployment journal receipt is unavailable or invalid") from error
    if (operator_deployment.get("attestation_type") != "deployment_journal"
            or operator_deployment.get("release_id") != manifest["release_id"]
            or operator_deployment.get("deployed_commit") != commit
            or operator_deployment.get("journal_sha256") != journal_sha256
            or (attested_owner, attested_epoch) != (owner, epoch)):
        raise ReleaseBlocked("signed operator deployment journal identity or digest differs")
    if ManifestFileApplier(manifest, source_root, manifest_path.parent).verify_installed() is not True:
        raise ReleaseBlocked("installed candidate readback failed")
    deployed_identity = actions.read_deployed_identity()
    expected_identity = {"release_id": manifest["release_id"], "commit": commit,
                         "manifest_sha256": digest}
    if deployed_identity != expected_identity:
        raise ReleaseBlocked("deployed identity does not match the exact release")
    receipts = {}
    for kind in POST_RELEASE_RECEIPTS:
        receipt = verify_signed_receipt(receipts_dir / (kind + ".json"), _trusted_key(trust_dir, kind),
                                        kind=kind, manifest_sha256=digest, commit=commit)
        if receipt.get("release_id") != manifest["release_id"] or receipt.get("deployed_commit") != commit:
            raise ReleaseBlocked(kind + " acceptance is not bound to this deployment")
        receipts[kind] = receipt
    erp = receipts["erp_readback"]
    if (erp.get("erp_channel_client_sha256") != verify_erp_channel_client_manifest(manifest)["source_sha256"]
            or erp.get("site_id") != manifest["native_erp_site_id"]
            or not isinstance(erp.get("task_id"), str)
            or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", erp["task_id"])
            or erp.get("readback_verified") is not True
            or type(erp.get("result_count")) is not int or erp["result_count"] != 1
            or type(erp.get("duplicate_count")) is not int or erp["duplicate_count"] != 0
            or not isinstance(erp.get("original_run_id"), str)
            or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", erp["original_run_id"])):
        raise ReleaseBlocked("ERP canary requires one read-back result and zero duplicate work")
    successor = receipts["successor"]
    if successor["status"] == "idle_verified" and not successor.get("idle_reason"):
        raise ReleaseBlocked("truthful idle receipt must state why no successor is eligible")
    if sha256_bytes(_read_release_journal(journal_path)) != journal_sha256:
        raise ReleaseBlocked("release journal changed after signed attestation")
    return {"accepted": True, **deployed_identity, "canary_task_id": erp["task_id"],
            "original_run_id": erp["original_run_id"], "duplicate_count": 0}


class ReleaseJournal:
    """Durable intent ledger. An unknown acknowledgement is held for operator readback."""
    def __init__(self, path: Path, manifest_sha256: str, commit: str, release_id: str):
        if path.parent.is_symlink() or not path.parent.is_dir():
            raise ReleaseBlocked("release journal directory is unavailable")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        self.fd = os.open(str(path), flags, 0o600)
        self.path = path
        try:
            os.fchmod(self.fd, 0o600)
            self.record("opened", manifest_sha256=manifest_sha256, commit=commit, release_id=release_id)
            directory_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except Exception:
            self.close()
            raise

    def record(self, phase: str, **details):
        line = canonical_json({"phase": phase, "at_ns": time.time_ns(), **details}) + b"\n"
        if os.write(self.fd, line) != len(line):
            raise ReleaseBlocked("release journal write was incomplete")
        os.fsync(self.fd)

    def close(self):
        os.close(self.fd)


def _fsync_directory(path: Path) -> None:
    """Make a file rename or unlink durable before confirming its journal phase."""
    flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    fd = os.open(str(path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _safe_release_path(root: Path, relative: str) -> Path:
    if (not isinstance(relative, str) or not relative or "\\" in relative
            or relative.startswith("/") or str(PurePosixPath(relative)) != relative
            or any(part in (".", "..", "") for part in relative.split("/"))):
        raise ReleaseBlocked("release path is not normalized and relative: " + str(relative))
    current = root
    if current.is_symlink():
        raise ReleaseBlocked("release root is a symlink")
    for part in relative.split("/"):
        current = current / part
        if current.is_symlink():
            raise ReleaseBlocked("release path has a symlink component: " + relative)
    return current


class ManifestFileApplier:
    """Exact-hash file applier with drift-safe reverse rollback."""
    def __init__(self, manifest: dict, source_root: Path, package_root: Path):
        self.manifest = manifest
        self.source_root = source_root
        self.package_root = package_root
        self.live_root = Path(manifest["runtime_root"])
        self.applied = []

    def validate_plan(self):
        files = self.manifest.get("files")
        if not isinstance(files, list) or not files or len(files) > 500:
            raise ReleaseBlocked("release file plan is empty or unbounded")
        seen = set()
        for item in files:
            if not isinstance(item, dict):
                raise ReleaseBlocked("invalid release file operation")
            rel, operation = item.get("path"), item.get("operation")
            if rel in seen:
                raise ReleaseBlocked("duplicate release path: " + str(rel))
            seen.add(rel)
            live = _safe_release_path(self.live_root, rel)
            source = _safe_release_path(self.source_root, rel)
            preimage = _safe_release_path(self.package_root / "preimages", rel)
            if operation not in ("replace", "create", "delete"):
                raise ReleaseBlocked("unknown release operation: " + str(operation))
            if operation in ("replace", "delete"):
                if (any(type(item.get(key)) is not int or not 0 <= item[key] < 2**31
                        for key in ("preimage_uid", "preimage_gid"))
                        or type(item.get("preimage_mode")) is not int
                        or not 0o400 <= item["preimage_mode"] <= 0o777):
                    raise ReleaseBlocked("preimage owner or mode is not pinned: " + rel)
                info = live.lstat()
                if (not stat.S_ISREG(info.st_mode)
                        or info.st_uid != item["preimage_uid"]
                        or info.st_gid != item["preimage_gid"]
                        or stat.S_IMODE(info.st_mode) != item["preimage_mode"]
                        or sha256_file(live) != item.get("before_sha256")):
                    raise ReleaseBlocked("live preimage hash, owner or mode drift: " + rel)
                if not preimage.is_file() or sha256_file(preimage) != item.get("before_sha256"):
                    raise ReleaseBlocked("sealed rollback preimage missing or changed: " + rel)
            elif live.exists():
                raise ReleaseBlocked("create target unexpectedly exists: " + rel)
            if operation in ("replace", "create"):
                if not source.is_file() or sha256_file(source) != item.get("candidate_sha256"):
                    raise ReleaseBlocked("candidate source hash mismatch: " + rel)
                if (type(item.get("candidate_mode")) is not int
                        or not 0o400 <= item["candidate_mode"] <= 0o777
                        or any(type(item.get(key)) is not int or not 0 <= item[key] < 2**31
                               for key in ("candidate_uid", "candidate_gid"))):
                    raise ReleaseBlocked("candidate file mode or owner is not pinned: " + rel)
                if operation == "replace":
                    if (item["candidate_uid"] != item["preimage_uid"]
                            or item["candidate_gid"] != item["preimage_gid"]):
                        raise ReleaseBlocked("replacement changes the pinned file owner: " + rel)
                else:
                    parent = live.parent.lstat()
                    if (not stat.S_ISDIR(parent.st_mode)
                            or parent.st_uid != item["candidate_uid"]
                            or parent.st_gid != item["candidate_gid"]):
                        raise ReleaseBlocked("new file parent owner drift: " + rel)
            elif source.exists():
                raise ReleaseBlocked("deleted source path still exists: " + rel)
        self.validate_expected_absence()
        self.validate_preserved_lineage()
        self.validate_import_closure()
        return len(files)

    def validate_expected_absence(self):
        absent = self.manifest.get("expected_absence", [])
        if not isinstance(absent, list) or len(absent) > 500:
            raise ReleaseBlocked("expected absence plan is invalid")
        planned = {item["path"] for item in self.manifest["files"]}
        seen = set()
        for item in absent:
            if not isinstance(item, dict) or item.get("expected") != "absent":
                raise ReleaseBlocked("invalid expected absence entry")
            rel = item.get("path")
            live = _safe_release_path(self.live_root, rel)
            source = _safe_release_path(self.source_root, rel)
            if rel in seen or rel in planned or live.exists() or source.exists():
                raise ReleaseBlocked("expected-absent module is present or overlaps release plan: " + rel)
            seen.add(rel)
        retired = (self.manifest.get("preserved_runtime_lineage") or {}).get("retired_live_only_modules", [])
        if not isinstance(retired, list) or len(retired) > 500:
            raise ReleaseBlocked("retired live-only module list is invalid")
        deletions = {item["path"]: item for item in self.manifest["files"] if item["operation"] == "delete"}
        for item in retired:
            if not isinstance(item, dict) or item.get("path") not in deletions or item.get("before_sha256") != deletions[item["path"]].get("before_sha256"):
                raise ReleaseBlocked("retired live-only module is not sealed by a deletion")
        return len(absent)

    def validate_preserved_lineage(self):
        lineage = self.manifest.get("preserved_runtime_lineage")
        if not isinstance(lineage, dict) or lineage.get("schema_version") != 1:
            raise ReleaseBlocked("preserved runtime lineage is missing or invalid")
        modules = lineage.get("modules")
        if not isinstance(modules, list) or len(modules) > 500:
            raise ReleaseBlocked("preserved runtime lineage is unbounded")
        planned = {item["path"] for item in self.manifest["files"]}
        seen = set()
        for item in modules:
            if not isinstance(item, dict):
                raise ReleaseBlocked("invalid preserved runtime module")
            rel = item.get("path")
            path = _safe_release_path(self.live_root, rel)
            if rel in seen or rel in planned:
                raise ReleaseBlocked("preserved runtime module overlaps or repeats a release operation: " + rel)
            seen.add(rel)
            info = path.lstat()
            mode = item.get("mode")
            try:
                expected_mode = int(mode, 8)
            except (TypeError, ValueError):
                raise ReleaseBlocked("invalid preserved runtime mode: " + rel) from None
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o777 != expected_mode
                    or info.st_uid != item.get("uid") or info.st_gid != item.get("gid")
                    or info.st_size != item.get("size_bytes")
                    or sha256_file(path) != item.get("sha256")):
                raise ReleaseBlocked("preserved runtime lineage drift: " + rel)
        def walk_error(error):
            raise ReleaseBlocked("runtime inventory walk failed") from error

        installed = set()
        for directory, dirnames, filenames in os.walk(
                self.live_root, followlinks=False, onerror=walk_error):
            for name in dirnames + filenames:
                path = Path(directory) / name
                try:
                    info = path.lstat()
                except OSError as error:
                    raise ReleaseBlocked("runtime inventory entry is unavailable") from error
                if stat.S_ISLNK(info.st_mode):
                    raise ReleaseBlocked("runtime inventory has a symlink: "
                                         + path.relative_to(self.live_root).as_posix())
                if name.endswith(".py") and stat.S_ISREG(info.st_mode):
                    installed.add(path.relative_to(self.live_root).as_posix())
        if installed - planned != seen:
            raise ReleaseBlocked("unplanned Python runtime inventory drift")
        return len(modules)

    def validate_import_closure(self):
        """A replaced module cannot depend on a module/symbol absent from the live set."""
        planned = {item["path"] for item in self.manifest["files"]
                   if item["operation"] in ("replace", "create")}
        preserved = {item["path"] for item in self.manifest["preserved_runtime_lineage"]["modules"]}
        def exports(path):
            names = set()
            def scan_statements(statements):
                for node in statements:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        names.add(node.name)
                    elif isinstance(node, (ast.Import, ast.ImportFrom)):
                        names.update(item.asname or item.name.split(".")[0] for item in node.names)
                    elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for target in targets:
                            names.update(item.id for item in ast.walk(target) if isinstance(item, ast.Name))
                    elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                        scan_statements(node.body)
                        scan_statements(getattr(node, "orelse", []))
                    elif isinstance(node, (ast.Try, ast.TryStar)):
                        scan_statements(node.body)
                        for handler in node.handlers:
                            scan_statements(handler.body)
                        scan_statements(node.orelse)
                        scan_statements(node.finalbody)
                    elif isinstance(node, ast.Match):
                        for case in node.cases:
                            scan_statements(case.body)
            scan_statements(ast.parse(path.read_bytes()).body)
            return names
        missing = set()
        for rel in sorted(planned | preserved):
            if not rel.endswith(".py"):
                continue
            module_path = (self.source_root / rel) if rel in planned else (self.live_root / rel)
            for node in ast.walk(ast.parse(module_path.read_bytes())):
                modules = []
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("open_webui."):
                    modules.append((node.module, [item.name for item in node.names]))
                    if node.module in ("open_webui.utils", "open_webui.routers"):
                        modules.extend((node.module + "." + item.name, []) for item in node.names)
                elif isinstance(node, ast.Import):
                    modules.extend((item.name, []) for item in node.names
                                   if item.name.startswith("open_webui."))
                for module, names in modules:
                    target = module.removeprefix("open_webui.").replace(".", "/") + ".py"
                    if target == rel:
                        continue
                    if target in planned:
                        if rel in preserved and names:
                            absent = set(names) - exports(self.source_root / target)
                            missing.update(target + ":" + name for name in absent if name != "*")
                        continue
                    live = self.live_root / target
                    source = self.source_root / target
                    if not live.is_file():
                        # A package import can expose an attribute rather than a module.
                        package = target.removesuffix(".py")
                        if (self.source_root / package / "__init__.py").is_file() or (self.live_root / package / "__init__.py").is_file():
                            continue
                        if source.is_file():
                            missing.add(target)
                        continue
                    if not source.is_file() and target not in preserved:
                        missing.add(target + ":unsealed-live-only-dependency")
                    if names:
                        absent = set(names) - exports(live)
                        missing.update(target + ":" + name for name in absent if name != "*")
        if missing:
            raise ReleaseBlocked("runtime import closure is incomplete: " + ", ".join(sorted(missing)[:20]))
        return True

    def verify_installed(self):
        files = self.manifest.get("files")
        if not isinstance(files, list) or not files or len(files) > 500:
            raise ReleaseBlocked("installed release file plan is empty or unbounded")
        seen = set()
        for item in files:
            if not isinstance(item, dict):
                raise ReleaseBlocked("invalid installed release file operation")
            rel, operation = item.get("path"), item.get("operation")
            _safe_release_path(self.live_root, rel)
            if rel in seen or operation not in ("replace", "create", "delete"):
                raise ReleaseBlocked("duplicate or unknown installed release operation: " + str(rel))
            seen.add(rel)
        self.validate_expected_absence()
        self.validate_preserved_lineage()
        for item in files:
            rel, operation = item["path"], item["operation"]
            live = _safe_release_path(self.live_root, rel)
            if operation == "delete":
                if live.exists():
                    raise ReleaseBlocked("deleted release path was restored: " + rel)
            else:
                if (type(item.get("candidate_mode")) is not int
                        or not 0o400 <= item["candidate_mode"] <= 0o777
                        or any(type(item.get(key)) is not int or not 0 <= item[key] < 2**31
                               for key in ("candidate_uid", "candidate_gid"))):
                    raise ReleaseBlocked("installed candidate mode or owner is invalid: " + rel)
                info = live.lstat()
                if (not stat.S_ISREG(info.st_mode)
                        or sha256_file(live) != item.get("candidate_sha256")
                        or stat.S_IMODE(info.st_mode) != item["candidate_mode"]
                        or info.st_uid != item.get("candidate_uid")
                        or info.st_gid != item.get("candidate_gid")):
                    raise ReleaseBlocked("installed candidate hash, mode or owner mismatch: " + rel)
        return True

    def apply(self, journal: ReleaseJournal):
        self.validate_plan()
        for item in self.manifest.get("files", []):
            rel = item["path"]
            live = self.live_root / rel
            source = self.source_root / rel
            preimage = self.package_root / "preimages" / rel
            operation = item["operation"]
            if operation in ("replace", "delete"):
                info = live.lstat()
                if (not stat.S_ISREG(info.st_mode)
                        or sha256_file(live) != item["before_sha256"]
                        or stat.S_IMODE(info.st_mode) != item["preimage_mode"]
                        or info.st_uid != item["preimage_uid"]
                        or info.st_gid != item["preimage_gid"]):
                    raise ReleaseBlocked("live preimage hash, mode or owner drift: " + rel)
                if not preimage.is_file() or sha256_file(preimage) != item["before_sha256"]:
                    raise ReleaseBlocked("sealed rollback preimage missing or changed: " + rel)
            if operation in ("replace", "create"):
                if not source.is_file() or sha256_file(source) != item["candidate_sha256"]:
                    raise ReleaseBlocked("candidate source hash mismatch: " + rel)
            if operation == "create":
                parent = live.parent.lstat()
                if (live.exists() or not stat.S_ISDIR(parent.st_mode)
                        or parent.st_uid != item["candidate_uid"]
                        or parent.st_gid != item["candidate_gid"]):
                    raise ReleaseBlocked("create target or parent owner drift: " + rel)
            if operation not in ("replace", "create", "delete"):
                raise ReleaseBlocked("unknown release operation: " + str(operation))
            live.parent.mkdir(parents=True, exist_ok=True)
            journal.record("file_intent", path=rel, operation=operation)
            if operation == "delete":
                live.unlink()
                _fsync_directory(live.parent)
            else:
                fd, temp_name = tempfile.mkstemp(prefix=".abit-release-", dir=str(live.parent))
                temp = Path(temp_name)
                try:
                    os.fchown(fd, item["candidate_uid"], item["candidate_gid"])
                    os.close(fd)
                    fd = -1
                    shutil.copyfile(source, temp)
                    os.chmod(temp, item["candidate_mode"])
                    with temp.open("rb") as stream:
                        os.fsync(stream.fileno())
                    os.replace(temp, live)
                    _fsync_directory(live.parent)
                finally:
                    if fd >= 0:
                        os.close(fd)
                    if temp.exists():
                        temp.unlink()
                info = live.lstat()
                if (not stat.S_ISREG(info.st_mode)
                        or sha256_file(live) != item["candidate_sha256"]
                        or stat.S_IMODE(info.st_mode) != item["candidate_mode"]
                        or info.st_uid != item["candidate_uid"]
                        or info.st_gid != item["candidate_gid"]):
                    raise ReleaseBlocked("installed candidate hash, mode or owner mismatch: " + rel)
            journal.record("file_confirmed", path=rel, operation=operation)
            self.applied.append(item)
        return len(self.applied)

    def rollback(self):
        restored = []
        for item in reversed(self.applied):
            rel = item["path"]
            live = _safe_release_path(self.live_root, rel)
            preimage = _safe_release_path(self.package_root / "preimages", rel)
            operation = item["operation"]
            if operation in ("replace", "create"):
                info = live.lstat()
                if (not stat.S_ISREG(info.st_mode)
                        or sha256_file(live) != item["candidate_sha256"]
                        or stat.S_IMODE(info.st_mode) != item["candidate_mode"]
                        or info.st_uid != item["candidate_uid"]
                        or info.st_gid != item["candidate_gid"]):
                    raise ReleaseBlocked("rollback drift; refusing to change installed file: " + rel)
                if operation == "replace":
                    self._restore(preimage, live, item["before_sha256"],
                                  item["preimage_mode"], item["preimage_uid"],
                                  item["preimage_gid"])
                else:
                    live.unlink()
                    _fsync_directory(live.parent)
            elif operation == "delete":
                if live.exists():
                    raise ReleaseBlocked("rollback drift; deleted path was recreated: " + rel)
                self._restore(preimage, live, item["before_sha256"],
                              item["preimage_mode"], item["preimage_uid"],
                              item["preimage_gid"])
            else:
                raise ReleaseBlocked("unknown rollback operation: " + str(operation))
            restored.append(rel)
        self.applied.clear()
        return restored

    @staticmethod
    def _restore(source: Path, target: Path, expected_sha256: str,
                 mode: int, uid: int, gid: int):
        if (not stat.S_ISREG(source.lstat().st_mode)
                or sha256_file(source) != expected_sha256):
            raise ReleaseBlocked("sealed rollback preimage changed")
        fd, temp_name = tempfile.mkstemp(prefix=".abit-rollback-", dir=str(target.parent))
        temp = Path(temp_name)
        try:
            os.fchown(fd, uid, gid)
            os.close(fd)
            fd = -1
            shutil.copyfile(source, temp)
            os.chmod(temp, mode)
            with temp.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(temp, target)
            _fsync_directory(target.parent)
            info = target.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                    or stat.S_IMODE(info.st_mode) != mode
                    or sha256_file(target) != expected_sha256):
                raise ReleaseBlocked("rollback ownership or content readback failed")
        finally:
            if fd >= 0:
                os.close(fd)
            if temp.exists():
                temp.unlink()


def apply_release(manifest_path: Path, expected_sha256: str, receipts_dir: Path, public_key_path: Path,
                  source_root: Path, *, actions, check_services: bool = True):
    """Use only an approved injected Core operator adapter; hold every unknown outcome.

    The journal and maintenance admission remain held after any ambiguous step.
    Explicit, independently reviewed operator reconciliation owns rollback.
    """
    if APPROVED_CORE_ACTIVATION is None or actions is not APPROVED_CORE_ACTIVATION:
        raise ReleaseBlocked("approved authenticated Core-only activation adapter is unavailable")
    result = preflight(manifest_path, expected_sha256, receipts_dir, public_key_path,
                       source_root, check_services=check_services)
    if not result["ready"]:
        raise ReleaseBlocked("release preflight blocked: " + "; ".join(result["blockers"]))
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    operator = verify_signed_receipt(receipts_dir / "operator_recovery.json",
                                     _trusted_key(public_key_path, "operator_recovery"),
                                     kind="operator_recovery", manifest_sha256=digest,
                                     commit=result["commit"])
    if operator.get("release_id") != manifest["release_id"]:
        raise ReleaseBlocked("operator recovery changed release ID after preflight")
    owner, epoch = operator_binding(operator)
    applier = ManifestFileApplier(manifest, source_root, manifest_path.parent)
    applier.validate_plan()  # Check the entire operation set before maintenance or service stop.
    journal = ReleaseJournal(receipts_dir / (manifest["release_id"] + ".journal.jsonl"),
                             digest, result["commit"], manifest["release_id"])
    try:
        journal.record("acquire_intent", owner_id=owner, maintenance_epoch=epoch)
        if actions.acquire_core_only(owner, epoch, digest) is not True:
            raise ReleaseBlocked("maintenance owner/epoch compare-and-swap was not acknowledged")
        journal.record("acquire_confirmed")
        journal.record("stop_intent", service=CORE_SERVICE)
        if actions.stop_core_only(CORE_SERVICE) is not True:
            raise ReleaseBlocked("Core stop was not acknowledged")
        journal.record("stop_confirmed", service=CORE_SERVICE)
        count = applier.apply(journal)
        journal.record("start_intent", service=CORE_SERVICE)
        if actions.start_core_only(CORE_SERVICE) is not True:
            raise ReleaseBlocked("Core start was not acknowledged")
        journal.record("start_confirmed", service=CORE_SERVICE)
        if actions.wait_core_health() is not True or applier.verify_installed() is not True:
            raise ReleaseBlocked("Core health or installed file readback was not verified")
        identity = actions.read_deployed_identity()
        expected = {"release_id": manifest["release_id"], "commit": result["commit"],
                    "manifest_sha256": digest}
        if identity != expected:
            raise ReleaseBlocked("installed deployment identity differs from the exact release")
        journal.record("deployment_verified", **expected)
        if actions.restore_admission(owner, epoch, digest) is not True:
            raise ReleaseBlocked("admission restoration was not acknowledged")
        if actions.verify_admission(owner, epoch, digest) is not True:
            raise ReleaseBlocked("admission restoration readback failed")
        if actions.verify_protected_services(PROTECTED_SERVICES) is not True:
            raise ReleaseBlocked("protected Relay/QA service readback failed")
        journal.record("release_intent")
        if actions.release_core_only(owner, epoch, digest) is not True:
            raise ReleaseBlocked("maintenance release was not acknowledged")
        journal.record("deployed", applied=count, **expected)
        return {"applied": count, **expected, "acceptance_pending": True,
                "journal": str(journal.path)}
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise ReleaseBlocked("release outcome held for approved operator reconciliation; "
                             "no stop, start, rollback or request was replayed; journal="
                             + str(journal.path)) from error
    finally:
        journal.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--receipts-dir", type=Path, required=True)
    parser.add_argument("--trust-dir", "--public-key", dest="public_key", type=Path, required=True,
                        help="directory of distinct, approved <receipt-kind>.pem signing keys")
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.apply:
        raise SystemExit("No approved operator adapter is configured in this release package; deployment remains blocked.")
    if not args.preflight:
        parser.error("choose --preflight; --apply requires the separately approved IT operator adapter")
    result = preflight(args.manifest, args.manifest_sha256, args.receipts_dir,
                       args.public_key, args.source_root)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
