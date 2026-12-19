"""Manifest-bound, Core-only ABiTdot release gate and operator hold controller.

This controller is intentionally fail-closed. It will not deploy until a fresh
signed release approval, operator recovery, source review, Azure CI, Dot
scope/MCP, namespace, native ERP dependency readback, backup, QA and ERP receipts all bind to the exact manifest
and commit. Protocol 2 explicitly discloses the owner-delegated single operator;
it never claims independent human QA. Activation preserves the primary runtime,
browser and historical ledgers. The separately approved preparation phase has a
fixed Relay-process drain and Edge transport transition; it never restarts the
Relay watchdog, MCP backend or serving 8888 application.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tempfile
import time
from types import SimpleNamespace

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
# A separate v2 route requires this exact source-controlled inventory. Some
# files are held templates; source pins, signed readbacks and a v2 adapter are
# still required. Presence of an artifact never authorizes activation.
V2_SOURCE_PATHS = {
    "core_app": "backend/open_webui/owner_route_only.py",
    "core_canary_policy": "backend/open_webui/utils/agentic_canary_policy.py",
    "core_governance": "backend/open_webui/utils/agentic_governance.py",
    "core_events": "backend/open_webui/utils/agentic_events.py",
    "core_executor": "backend/open_webui/utils/agentic_executor.py",
    "core_gateway_sessions": "backend/open_webui/utils/agentic_gateway_sessions.py",
    "core_gateway_operations": "backend/open_webui/utils/agentic_gateway_operations.py",
    "core_sandbox_budget": "backend/open_webui/utils/agentic_sandbox_budget.py",
    "core_erp_channel": "backend/open_webui/utils/agentic_erp_channel.py",
    "core_bridge": "backend/open_webui/utils/agentic_bridge.py",
    "core_control_intents": "backend/open_webui/utils/agentic_control_intents.py",
    "core_onboarding": "backend/open_webui/utils/agentic_onboarding.py",
    "core_contract_validator": "backend/open_webui/utils/agentic_contracts/validator.py",
    "canary_controller": "deployment/abitdot-only-continuation-20261123/v2_canary_release.py",
    "canary_preparation": "deployment/abitdot-only-continuation-20261123/v2_preparation.py",
    "relay_edge_preparation": "deployment/abitdot-only-continuation-20261123/v2_relay_edge_preparation.py",
    "core_gateway": "backend/open_webui/routers/agentic_owner_gateway.py",
    "core_primary": "backend/open_webui/utils/agentic_relay_scope_v2.py",
    "core_relay_scope": "backend/open_webui/utils/agentic_relay_scope.py",
    "core_erp_runtime": "backend/open_webui/utils/agentic_erp_runtime.py",
    "core_legacy_unit": "deployment/linux/abit-ai/abit-ai.service",
    "core_legacy_launcher": "deployment/linux/abit-ai/run-production.py",
    "core_launcher": "deployment/linux/abit-ai/run-owner-route-v2.py",
    "core_worker_launcher": "deployment/linux/abit-ai/run-owner-worker-v2.py",
    "core_unit": "deployment/linux/abit-ai/abit-ai-owner-route-v2.service",
    "core_worker_unit": "deployment/linux/abit-ai/abit-ai-owner-worker-v2.service",
    "core_operator": "deployment/linux/abit-ai/owner-route-v2-core-operator.py",
    "operator_transport": "deployment/abitdot-only-continuation-20261123/v2_operator_transport.py",
    "core_worker_runtime": "backend/open_webui/utils/agentic_owner_worker.py",
    "core_recovery": "backend/open_webui/utils/agentic_recovery.py",
    "core_dot_execution": "backend/open_webui/utils/erp_dot_execution.py",
    "relay_module": "deployment/linux/abit-ai/agentic-gateway/relay.cjs",
    "edge_module": "deployment/linux/abit-ai/agentic-gateway/edge.mjs",
    "route_verifier": "deployment/linux/abit-ai/agentic-gateway/route_v2.cjs",
    "route_config": "deployment/linux/abit-ai/agentic-gateway/route_config_v2.cjs",
    "send_boundary": "deployment/linux/abit-ai/agentic-gateway/send_boundary_v2.cjs",
    "wire_module": "deployment/linux/abit-ai/agentic-gateway/wire.cjs",
    "relay_live_patch": "deployment/linux/abit-ai/agentic-gateway/relay-send-boundary-v2-live.patch",
    "edge_live_patch": "deployment/linux/abit-ai/agentic-gateway/gateway-v2-live.patch",
    "erp_client": "deployment/linux/abit-ai/agentic-gateway/erp_channel_client_v2.py",
    "erp_v1_host_guard": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_host_guard.py",
    "erp_v1_native_guard": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_native_guard.py",
    "erp_v1_runtime_manifest": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_runtime_manifest.json",
    "erp_config_contract": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v2-config.schema.json",
    "erp_python_lock": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v2_requirements.txt",
    "erp_unit": "deployment/linux/abit-ai/abit-erp-agentic-channel-v2.service",
    "erp_eight_operator": "deployment/linux/abit-ai/erp_eight_service_operator.py",
    "guest_bridge_forwarder": "deployment/linux/abit-ai/guest_bridge_forwarder_v2.py",
    "guest_bridge_forwarder_unit": "deployment/linux/abit-ai/abit-erp-owner-route-v2-forwarder.service",
    "ssh_tunnel_unit": "deployment/linux/abit-ai/abit-ai-owner-route-v2-ssh-tunnel.service",
    "erp_launcher": "deployment/linux/abit-ai/agentic-gateway/run_client_v2.py",
    "erp_stop": "deployment/linux/abit-ai/agentic-gateway/stop_client_v2.py",
    "proxy": "deployment/linux/abit-ai/owner-route-v2-proxy-active.conf",
    "private_proxy_listener": "deployment/linux/abit-ai/owner-route-v2-private-nginx.conf",
    "proxy_held": "deployment/linux/abit-ai/owner-route-v2-proxy.conf",
    "erp_completed_baseline": "deployment/abitdot-only-continuation-20261123/completed_erp_baseline.py",
    "erp_completion_operator": "deployment/linux/abit-ai/erp_postmigration_completion_operator.py",
    "erp_recovery_operator": "deployment/linux/abit-ai/erp_postmigration_recovery_operator.py",
    "erp_rollback_plan": "deployment/linux/abit-ai/owner-route-v2-erp-rollback.json",
    "activation_contract": "deployment/linux/abit-ai/owner-route-v2-operator-contract.json",
    "signoff_delegation": "deployment/abitdot-only-continuation-20261123/owner-delegated-single-operator.json",
}
V2_CANARY_PHASE_CONTRACT = {
    "policy_version": "owner-route-canary.v1",
    "preparation_approval_purpose": "abit.owner-route.preparation.v1",
    "preparation_scope": "fixed_core_relay_edge_sources_original_empty_to_held_cas",
    "preparation_primary_restart_permitted": False,
    "preparation_relay_watchdog_restart_permitted": False,
    "preparation_relay_process_restart": "graceful_original_pidfd_sigterm",
    "preparation_edge_transport_restart": "bounded_interruption_preserve_backend",
    "preparation_route_state": "held",
    "preparation_creates_business_work": False,
    "enrollment_approval_purpose": "abit.owner-route.canary.enrollment-approval.v1",
    "execution_approval_purpose": "abit.owner-route.canary.execution-approval.v1",
    "acceptance_approval_purpose": "abit.owner-route.canary.acceptance-approval.v1",
    "enrollment_scope": "one_native_project_transition_zero_tasks_zero_invocations",
    "execution_scope": "one_adopted_task_original_context_read_confirm_no_successor",
    "native_event_binding": "atomic_first_genuine_hmac_event_with_exact_signed_transition",
    "actual_job_receipts_required_at": "final_signed_acceptance",
    "phase_authorizations_immutable": True,
    "permit_expiry_holds_new_effects": True,
    "general_governance_enabled": False,
}
V2_ACTIVATION_SEQUENCE = (
    "verify_exact_source_and_signed_role_receipts",
    "prove_old_primary_pid_start_cmdline_launcher_and_open_ledger",
    "prove_old_project_absent_from_primary_roster_inbox_invocations_and_v1_outbox",
    "backup_core_and_erp_site_with_restore_probe",
    "stage_three_erp_application_images_and_eight_container_readback",
    "install_erp_v2_route_and_independent_secret_before_project_eligibility",
    "create_private_v2_core_ledger_roster_and_held_owner_route",
    "install_separate_core_route_worker_guest_and_wss_proxy",
    "prove_same_owner_target_epoch_and_worker_pre_effect_fence",
    "verify_durable_native_request_replay_suppression_across_wss_reconnect",
    "verify_guest_post_journal_private_empty_and_backed_up",
    "enable_held_route_with_original_command_id_and_epoch_cas",
    "bind_distinct_inert_canary_project_and_first_immutable_v2_event_pin",
    "verify_original_packet_handoff_receipt_one_erp_result_zero_duplicates",
)
V2_ROLLBACK_SEQUENCE = (
    "reconcile_original_uncertain_command_without_replay",
    "hold_v2_owner_route_with_new_epoch_cas",
    "stop_only_new_v2_guest_worker_and_route_units",
    "preserve_latest_guest_post_journal_and_unknown_rows",
    "retain_verified_completed_erp_without_image_or_database_rollback",
    "verify_signed_completed_erp_baseline_and_immutable_history",
    "verify_old_primary_and_legacy_erp_channel_still_running",
)
V2_EVENT_HTTP_PROXY_CONTRACT = {
    "source_state": "active_candidate_requires_signed_vhost",
    "path": "/api/v1/agentic/events/v2",
    "method": "POST",
    "tls_client_verify": "SUCCESS",
    "tls_client_ca_sha256": "manifest-pinned",
    "client_certificate_sha256": "manifest-pinned",
    "core_upstream": "http://127.0.0.1:8891/api/v1/agentic/events/v2",
    "forward_headers": ["X-ABIT-Timestamp", "X-ABIT-Event-ID", "X-ABIT-Signature"],
    "forward_body": "unmodified",
    "core_auth": "signed-event-hmac-sha256",
    "receipt_read": {
        "path": "/api/v1/agentic/events/v2/receipt",
        "method": "GET",
        "tls_client_verify": "SUCCESS",
        "core_upstream": "http://127.0.0.1:8891/api/v1/agentic/events/v2/receipt",
        "query": ["event_id", "body_sha256", "route_binding_sha256"],
        "forward_headers": ["X-ABIT-Timestamp", "X-ABIT-Event-ID",
                            "X-ABIT-Receipt-Read-Signature"],
        "core_auth": "agov-erp-event-read-v2-hmac-sha256",
        "body_forwarded": False,
        "replay_allowed": False,
    },
    "redirects_allowed": False,
}
V2_RELAY_CONTROL_FILE = "/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-control-token-v2"
V2_PRIVATE_CORE_DATA_DIR = "/srv/abit-dev-linux/abit-ai/data/owner-route-v2"
V2_WSS_CONTROL_FILE = V2_PRIVATE_CORE_DATA_DIR + "/control-token-v2"
V2_GUEST_JOURNAL_SCHEMA_SHA256 = "4aa320ef038837fe8c60fe1172d6a6a3fef845f9cbcf5209b0781cde4e569411"
V2_EVENT_CLIENT_CA_SHA256 = "5609796520e77e4ffe29979b6a879528d5e9f98c65565f5655199df7fba0ed77"
V2_EVENT_CLIENT_CERT_SHA256 = "308258bbe21f9cdb8ecd325d957478757d73feb880b566d515080574c5d65ae1"
V2_EVENT_CLIENT_KEY_SHA256 = "544ab64a9d3349e3b5421ec792de6ef33af2abc7ec8a4098438f97e1a7bb705b"
V2_EVENT_CLIENT_CERT_GUEST_PATH = "/root/orch21-erp-v2-client-cert.pem"
V2_EVENT_CLIENT_KEY_GUEST_PATH = "/root/orch21-erp-v2-client-key.pem"
V2_EVENT_CLIENT_CERT_CONTAINER_PATH = "/run/secrets/orch21-erp-v2-client-cert.pem"
V2_EVENT_CLIENT_KEY_CONTAINER_PATH = "/run/secrets/orch21-erp-v2-client-key.pem"
V2_ERP_IMAGE_ROLES = frozenset(("backend_worker", "scheduler", "frontend"))
V2_ERP_CONTAINER_ROLES = frozenset((
    "backend", "agentic_governance_worker", "scheduler", "frontend",
    "db", "redis_cache", "redis_queue", "websocket",
))
ERP_GOVERNANCE_QUEUE = "agentic-governance"
ERP_GOVERNANCE_QUEUE_MIN_TIMEOUT = 600
ERP_WORKER_READBACK_MAX_AGE_SECONDS = 300
ERP_WORKER_READBACK_FUTURE_SKEW_SECONDS = 30
CANONICAL_ERP_REPOSITORY = "ABIT-LLC/AI_ERPNEXT"
CANONICAL_ERP_REPOSITORY_ID = 1480614709
CANONICAL_ERP_MERGED_MAIN_COMMIT = "7788b57f59d986e96aaad76b6813cfd5c4458c90"
CANONICAL_ERP_MERGED_MAIN_TREE = "75abbeb3f973febe365bbacc50979cde68d86f94"


def canonical_erp_source(manifest: dict) -> dict:
    """Pin the migrated ERP repository and the two reviewed dependency PRs."""
    return {
        "repository": CANONICAL_ERP_REPOSITORY,
        "repository_id": CANONICAL_ERP_REPOSITORY_ID,
        "merged_main": {"commit": CANONICAL_ERP_MERGED_MAIN_COMMIT,
                        "tree": CANONICAL_ERP_MERGED_MAIN_TREE},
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
                               "app_tree", "merged_main_commit",
                               "merged_main_tree", "merged_main_ancestor",
                               "source_readback_sha256", "artifact_sha256",
                               "ancestry_readback_sha256",
                               "pm_autonomous_pickup_ancestor",
                               "governance_runtime_truth_ancestor"}
            and value.get("repository") == CANONICAL_ERP_REPOSITORY
            and type(value.get("repository_id")) is int
            and value["repository_id"] == CANONICAL_ERP_REPOSITORY_ID
            and type(value.get("app_commit")) is str
            and re.fullmatch(r"[0-9a-f]{40}", value["app_commit"]) is not None
            and type(value.get("app_tree")) is str
            and re.fullmatch(r"[0-9a-f]{40}", value["app_tree"]) is not None
            and value.get("merged_main_commit") == CANONICAL_ERP_MERGED_MAIN_COMMIT
            and value.get("merged_main_tree") == CANONICAL_ERP_MERGED_MAIN_TREE
            and value.get("merged_main_ancestor") is True
            and (value["app_commit"] != CANONICAL_ERP_MERGED_MAIN_COMMIT
                 or value["app_tree"] == CANONICAL_ERP_MERGED_MAIN_TREE)
            and all(type(value.get(key)) is str
                    and re.fullmatch(r"[0-9a-f]{64}", value[key]) is not None
                    for key in ("source_readback_sha256", "artifact_sha256",
                                "ancestry_readback_sha256"))
            and value["pm_autonomous_pickup_ancestor"] is True
            and value["governance_runtime_truth_ancestor"] is True)

# The delegated operator pins the root-owned trust location and every role
# public-key fingerprint in source. A caller-selected directory or environment
# variable is never a release trust anchor. This pin does not authorize an
# activation: exact signed evidence and a reviewed v2 adapter are still required.
APPROVED_TRUST_DIR: Path | None = Path("/etc/abit-ai/orch21-release-trust")
APPROVED_TRUST_OWNER_UID = 0
APPROVED_RECEIPT_KEY_SHA256: dict[str, str] = {
    "operator_recovery": "9e624a8de177b899f5576df191b61a285bc046229b217d16309b5c9d8ef85b3e",
    "backup": "1b72344e8f31d47490ccd4c5c0aea9d63033b9a7c169e4af3f9181bacbf28de0",
    "independent_review": "e614c82d0bbbd4efb033a0af8e78acf22e01652cf9a453bc53ec7c06bbf8aeb6",
    "azure_ci": "0ad1e4b77d2022b207cab3582793fe3701a896b9f212c5462b29458e23163e9e",
    "dot_scope": "224285d85b8f9bff45acf722707273c56d76b1864263ad24e9fafbeb92335fcf",
    "mcp_action": "61731086dd5834fb5a848ce521c7f4b945023653a7ea8f902be20ddb86baa54a",
    "namespace_canary": "f34f50e3b14dfe5bc6dbfd874bbf9322af1b1015cef72b6b8b5cd832fc12b6b8",
    "erp_dependencies": "b7bcadbcc9f6cf2643443aa0373a2261e778eb006fe6ac4b1c163516dd4ab27f",
    "erp_channel_client": "d1655bb2f5e62027a6744f08213918bac940001fda1c4d9bed71833b6fad970b",
    "qa": "c7d76c2db2c1f97e8cc4abc424568bc1bd1ec888cb64fff2d698d63aad5266e0",
    "release_approval": "47faa6ae87933e92f41886e1241b320de1b04f1049a53084c96e3be6e1506ac5",
    "erp_readback": "c235a1ce3e8af440455c3dfcb33e884ec481c56b1a5fe4f19d056b9afd5a3eeb",
    "successor": "55988e6c914b988d0668e7a5b47c6f824fd87a720c7222efd4d2ab0427614afd",
}
APPROVED_CORE_ACTIVATION = None
# Source-reviewed operator transport for the separate v2 final epoch CAS.
# Only bind_v2_release_actions may set this after exact signed release evidence.
APPROVED_V2_ACTIVATION = None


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
    if type(architecture) is not dict:
        raise ReleaseBlocked("execution architecture must be an object")
    if architecture.get("owner_route_protocol") == 2:
        verify_v2_release_plan(manifest)
    elif "owner_route_protocol" in architecture or "owner_route_v2" in manifest:
        raise ReleaseBlocked("owner route v2 plan requires exact protocol 2")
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
    """Pin the legacy-v1 client, its effective launcher/unit and rollback bundle."""
    client = manifest.get("erp_channel_client")
    hashes = {
        "source_sha256", "preimage_sha256", "rollback_artifact_sha256",
        "launcher_sha256", "stop_script_sha256", "unit_sha256",
        "backend_image_sha256", "get_rpcs_sha256", "post_rpcs_sha256",
        "rollback_launcher_sha256", "rollback_stop_script_sha256",
        "rollback_unit_sha256", "rollback_backend_image_sha256",
    }
    paths = {
        "remote_path", "rollback_artifact_path", "launcher_path",
        "stop_script_path", "unit_path", "rollback_launcher_path",
        "rollback_stop_script_path", "rollback_unit_artifact_path",
    }
    required = hashes | paths | {
        "remote_host_id", "remote_unit", "remote_owner_uid", "remote_owner_gid",
        "backend_container_id", "protocol_version", "channel_endpoint",
    }
    if type(client) is not dict or set(client) != required:
        raise ReleaseBlocked("exact remote ERP channel client plan is missing")
    if (any(type(client[key]) is not str or re.fullmatch(r"[0-9a-f]{64}", client[key]) is None
            for key in hashes | {"backend_container_id"})
            or any(not _remote_absolute_path(client[key]) for key in paths)
            or client["remote_path"] == client["rollback_artifact_path"]
            or client["launcher_path"] == client["rollback_launcher_path"]
            or client["stop_script_path"] == client["rollback_stop_script_path"]
            or client["unit_path"] == client["rollback_unit_artifact_path"]
            or client["rollback_artifact_sha256"] != client["preimage_sha256"]
            or len({client["remote_path"], client["launcher_path"], client["stop_script_path"]}) != 3
            or len({client["rollback_artifact_path"], client["rollback_launcher_path"],
                    client["rollback_stop_script_path"], client["rollback_unit_artifact_path"]}) != 4
            or str(PurePosixPath(client["remote_path"]).parent) !=
               str(PurePosixPath(client["launcher_path"]).parent)
            or str(PurePosixPath(client["remote_path"]).parent) !=
               str(PurePosixPath(client["stop_script_path"]).parent)
            or not isinstance(client["remote_host_id"], str)
            or re.fullmatch(r"[A-Za-z0-9._:-]{3,160}", client["remote_host_id"]) is None
            or not isinstance(client["remote_unit"], str)
            or re.fullmatch(r"[A-Za-z0-9_.@-]{3,160}\.service", client["remote_unit"]) is None
            or PurePosixPath(client["unit_path"]).name != client["remote_unit"]
            or type(client["remote_owner_uid"]) is not int
            or type(client["remote_owner_gid"]) is not int
            or not 0 <= client["remote_owner_uid"] < 2**31
            or not 0 <= client["remote_owner_gid"] < 2**31
            or client["protocol_version"] != 1 or type(client["protocol_version"]) is not int
            or client["channel_endpoint"] != "/api/v1/agentic/erp-channel"):
        raise ReleaseBlocked("exact remote ERP channel client plan is invalid")
    return client


def channel_rpc_digests(source: Path) -> dict[str, str]:
    """Derive exact static RPC allowlists from the pinned client source."""
    try:
        tree = ast.parse(_read_regular(source, 1024 * 1024))
    except (OSError, SyntaxError, ValueError) as error:
        raise ReleaseBlocked("staged ERP channel RPC allowlists are unavailable") from error
    seen = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if name not in {"GET_RPCS", "POST_RPCS"}:
            continue
        call = node.value
        if (name in seen or not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Name) or call.func.id != "frozenset"
                or len(call.args) != 1 or call.keywords or not isinstance(call.args[0], ast.Set)):
            raise ReleaseBlocked("staged ERP channel RPC allowlists are not static")
        try:
            values = [ast.literal_eval(item) for item in call.args[0].elts]
        except (ValueError, TypeError, SyntaxError, MemoryError) as error:
            raise ReleaseBlocked("staged ERP channel RPC allowlists are not static") from error
        if (not values
                or any(type(item) is not str or re.fullmatch(r"[A-Za-z0-9_.]{3,200}", item) is None
                       for item in values)
                or len(values) != len(set(values))):
            raise ReleaseBlocked("staged ERP channel RPC allowlists are invalid")
        seen[name] = set(values)
    if set(seen) != {"GET_RPCS", "POST_RPCS"} or not {
        "abit_ai_assistant.agentic_control.get_project_backlog_capture_v2",
        "abit_ai_assistant.agentic_control.get_project_backlog_page_v2",
    } <= seen["GET_RPCS"] or "abit_ai_assistant.agentic_control.record_execution_observation" not in seen["POST_RPCS"]:
        raise ReleaseBlocked("staged ERP channel RPC-v2 parity is incomplete")
    return {name.lower() + "_sha256": sha256_bytes(canonical_json(sorted(values)))
            for name, values in seen.items()}


def verify_erp_channel_client_source(manifest: dict, source_root: Path) -> None:
    """The separately deployed client and exact RPC sets come from this clean commit."""
    client = verify_erp_channel_client_manifest(manifest)
    source = source_root.resolve(strict=True)
    repo = source.parents[1]
    staged = _safe_release_path(repo, CHANNEL_CLIENT_SOURCE)
    if not staged.is_file() or sha256_file(staged) != client["source_sha256"]:
        raise ReleaseBlocked("staged ERP channel client differs from the exact manifest")
    digests = channel_rpc_digests(staged)
    if any(client[key] != value for key, value in digests.items()):
        raise ReleaseBlocked("staged ERP channel RPC sets differ from the exact manifest")


def verify_erp_channel_client_readback(receipt: dict, manifest: dict) -> None:
    """Require signed installed *and active* legacy-v1 bundle and rollback facts."""
    client = verify_erp_channel_client_manifest(manifest)
    expected = {
        "site_id": manifest["native_erp_site_id"],
        "host_id": client["remote_host_id"], "unit": client["remote_unit"],
        "path": client["remote_path"],
        "owner_uid": client["remote_owner_uid"], "owner_gid": client["remote_owner_gid"],
        "preimage_sha256": client["preimage_sha256"],
        "deployed_sha256": client["source_sha256"],
        "active_module_sha256": client["source_sha256"],
        "rollback_artifact_path": client["rollback_artifact_path"],
        "rollback_artifact_sha256": client["rollback_artifact_sha256"],
        "launcher_path": client["launcher_path"],
        "launcher_sha256": client["launcher_sha256"],
        "active_launcher_sha256": client["launcher_sha256"],
        "stop_script_path": client["stop_script_path"],
        "stop_script_sha256": client["stop_script_sha256"],
        "unit_path": client["unit_path"], "unit_sha256": client["unit_sha256"],
        "effective_unit_sha256": client["unit_sha256"],
        "unit_execstart_container_id": client["backend_container_id"],
        "running_backend_container_id": client["backend_container_id"],
        "running_backend_image_sha256": client["backend_image_sha256"],
        "active_protocol_version": client["protocol_version"],
        "active_channel_endpoint": client["channel_endpoint"],
        "active_get_rpcs_sha256": client["get_rpcs_sha256"],
        "active_post_rpcs_sha256": client["post_rpcs_sha256"],
        "rollback_launcher_path": client["rollback_launcher_path"],
        "rollback_launcher_sha256": client["rollback_launcher_sha256"],
        "rollback_stop_script_path": client["rollback_stop_script_path"],
        "rollback_stop_script_sha256": client["rollback_stop_script_sha256"],
        "rollback_unit_artifact_path": client["rollback_unit_artifact_path"],
        "rollback_unit_sha256": client["rollback_unit_sha256"],
        "rollback_backend_image_sha256": client["rollback_backend_image_sha256"],
    }
    if (type(receipt) is not dict
            or any(receipt.get(key) != value for key, value in expected.items())
            or receipt.get("deployment_readback_verified") is not True
            or receipt.get("rollback_readback_verified") is not True
            or receipt.get("runtime_files_regular_no_symlink") is not True
            or receipt.get("channel_connected") is not True
            or receipt.get("v2_rpc_parity_verified") is not True
            or type(receipt.get("uncertain_actions")) is not int
            or receipt["uncertain_actions"] != 0
            or type(receipt.get("owner_uid")) is not int
            or type(receipt.get("owner_gid")) is not int
            or type(receipt.get("active_protocol_version")) is not int):
        raise ValueError("remote ERP channel client install/readback/rollback is incomplete or changed")


def _v2_hash(value) -> bool:
    return (type(value) is str
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None
            and value != "0" * 64)


def _v2_name(value) -> bool:
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}", value) is not None


def _v2_exact(value, keys) -> bool:
    return type(value) is dict and set(value) == set(keys)


def _v2_event_project_gate(event: dict, common_keys: tuple[str, ...]) -> bool:
    """Accept a new Project or a signed, existing inert Project with no work."""
    if type(event) is not dict:
        return False
    before = event.get("project_absent_before_install")
    after = event.get("project_absent_at_readback")
    if type(before) is not bool or type(after) is not bool:
        return False
    if before is True and after is True:
        return _v2_exact(event, common_keys)
    if before is not False or after is not False:
        return False
    if not _v2_exact(event, (*common_keys, "preexisting_inert_project")):
        return False
    inert = event["preexisting_inert_project"]
    bool_keys = (
        "governance_enabled_before_install", "governance_enabled_at_readback",
        "task_automation_enabled_before_install", "task_automation_enabled_at_readback",
    )
    zero_keys = (
        "task_count_before_install", "task_count_at_readback",
        "old_core_rows_before_install", "old_core_rows_at_readback",
        "v1_outbox_rows_before_install", "v1_outbox_rows_at_readback",
    )
    scheduler_keys = ("scheduler_disabled_before_install",
                      "scheduler_disabled_at_readback")
    hash_keys = ("before_readback_sha256", "at_readback_sha256")
    return (_v2_exact(inert, (*bool_keys, *zero_keys, *scheduler_keys, *hash_keys))
            and all(inert[key] is False for key in bool_keys)
            and all(type(inert[key]) is int and inert[key] == 0 for key in zero_keys)
            and all(inert[key] is True for key in scheduler_keys)
            and all(_v2_hash(inert[key]) for key in hash_keys))


DELEGATED_V2_OPERATOR_ID = "ABIT-DEV-LINUX-ORCH21"


def _v2_signoff_policy(manifest: dict, source_hashes: dict) -> dict:
    """Require an exact reviewed user delegation; it never waives runtime gates."""
    auth = manifest.get("release_authorization")
    policy = auth.get("signoff_policy") if type(auth) is dict else None
    keys = ("mode", "operator_id", "delegation_source_sha256",
            "independent_human_review_claimed", "runtime_guard_waiver_allowed")
    if (not _v2_exact(policy, keys)
            or policy["mode"] != "owner_delegated_single_operator"
            or policy["operator_id"] != DELEGATED_V2_OPERATOR_ID
            or not _v2_hash(policy["delegation_source_sha256"])
            or policy["delegation_source_sha256"] != source_hashes.get("signoff_delegation")
            or policy["independent_human_review_claimed"] is not False
            or policy["runtime_guard_waiver_allowed"] is not False):
        raise ReleaseBlocked("owner route v2 single-operator delegation is missing or changed")
    return policy


def _v2_primary_identity(value, launcher_hash: str) -> bool:
    keys = ("pid", "start_ticks", "cmdline_sha256", "launcher_sha256",
            "ledger_dev", "ledger_ino")
    return (_v2_exact(value, keys)
            and all(type(value[key]) is int and value[key] > 0
                    for key in ("pid", "start_ticks", "ledger_dev", "ledger_ino"))
            and all(_v2_hash(value[key])
                    for key in ("cmdline_sha256", "launcher_sha256"))
            and value["launcher_sha256"] == launcher_hash)


def _v2_route_row(row, core: dict, state: str, epoch: int) -> bool:
    expected = {
        "owner": core["owner_id"],
        "connection_hash": core["connection_hash"],
        "target_id": core["target_id"],
        "key_sha256": core["trust"]["signing_public_sha256"],
        "epoch": epoch,
        "state": state,
    }
    return (_v2_exact(row, expected)
            and all(type(row[key]) is type(value) and row[key] == value
                    for key, value in expected.items()))


def verify_v2_release_plan(manifest: dict) -> dict:
    """Reject an incomplete side-by-side Core/ERP protocol-2 release identity.

    This validates a proposed plan. It does not authorize old-Core stop/start or
    attest live state; source and signed readback are separate gates.
    """
    if any(key in manifest for key in (
            "files", "runtime_root", "preserved_runtime_lineage")):
        raise ReleaseBlocked("owner route v2 cannot carry a legacy Core file plan")
    architecture = manifest.get("execution_architecture")
    if (type(architecture) is not dict
            or type(architecture.get("owner_route_protocol")) is not int
            or architecture["owner_route_protocol"] != 2):
        raise ReleaseBlocked("owner route v2 requires exact protocol 2")
    if (architecture.get("release_signoff_mode") != "owner_delegated_single_operator"
            or architecture.get("independent_qa") is not None):
        raise ReleaseBlocked("owner route v2 cannot claim independent human QA")
    plan = manifest.get("owner_route_v2")
    if not _v2_exact(plan, ("core", "guest", "relay_edge", "images", "containers", "site", "source_sha256")):
        raise ReleaseBlocked("owner route v2 release plan is missing or incomplete")
    source_hashes = plan["source_sha256"]
    if (not _v2_exact(source_hashes, V2_SOURCE_PATHS)
            or any(not _v2_hash(value) for value in source_hashes.values())):
        raise ReleaseBlocked("owner route v2 source inventory is incomplete")
    _v2_signoff_policy(manifest, source_hashes)
    core = plan["core"]
    core_keys = ("owner_id", "target_id", "connection_hash",
                 "route_epoch", "held_route_epoch",
                 "startup_profile",
                 "service", "worker_service", "operator_helper_path", "primary_service", "primary_preserved",
                 "primary_lease_snapshot_sha256", "owner_uid", "ledger_path",
                 "webui_database_url", "control_token_path", "erp_config_path",
                 "erp_v2_control_token_path", "event_project_id", "event_route_path",
                 "event_secret_path", "event_secret_sha256", "old_ledger_path",
                 "old_primary_identity", "private_webui_db_path",
                 "old_primary_webui_db_path",
                 "private_webui_db_backup_sha256",
                 "private_webui_db_restore_probe_sha256",
                 "signing_key_path", "edge_key_path", "receipt_token_path",
                 "public_trust_path", "listen_host", "listen_port", "http_loopback_only",
                 "dedicated_worker", "trust")
    trust_keys = ("signing_public_sha256", "edge_secret_sha256",
                  "receipt_read_token_sha256", "primary_public_pin_sha256",
                  "relay_control_token_sha256")
    if (not _v2_exact(core, core_keys)
            or not _v2_name(core["owner_id"]) or not _v2_name(core["target_id"])
            or not _v2_hash(core["connection_hash"])
            or type(core["route_epoch"]) is not int
            or not 1 < core["route_epoch"] < 2**31
            or type(core["held_route_epoch"]) is not int
            or core["held_route_epoch"] != core["route_epoch"] - 1
            or core["startup_profile"] != "owner_route_only"
            or core["service"] != "abit-ai-owner-route-v2.service"
            or core["worker_service"] != "abit-ai-owner-worker-v2.service"
            or core["operator_helper_path"] !=
               "/srv/abit-dev-linux/abit-ai/deployment/owner-route-v2-core-operator.py"
            or core["primary_service"] != CORE_SERVICE
            or core["primary_preserved"] is not True
            or not _v2_hash(core["primary_lease_snapshot_sha256"])
            or type(core["event_project_id"]) is not str
            or re.fullmatch(r"PROJ-[A-Za-z0-9-]{1,60}", core["event_project_id"]) is None
            or core["event_route_path"] != "/api/v1/agentic/events/v2"
            or not _v2_hash(core["event_secret_sha256"])
            or not _remote_absolute_path(core["old_ledger_path"])
            or core["old_ledger_path"] == core["ledger_path"]
            or not _v2_primary_identity(core["old_primary_identity"],
                                        source_hashes["core_legacy_launcher"])
            or type(core["owner_uid"]) is not int or not 0 <= core["owner_uid"] < 2**31
            or core["ledger_path"] != V2_PRIVATE_CORE_DATA_DIR + "/agentic-governance.sqlite"
            or core["erp_v2_control_token_path"] != V2_WSS_CONTROL_FILE
            or core["control_token_path"] != V2_RELAY_CONTROL_FILE
            or not _remote_absolute_path(core["private_webui_db_path"])
            or not _remote_absolute_path(core["old_primary_webui_db_path"])
            or core["private_webui_db_path"] != str(
                PurePosixPath(core["ledger_path"]).parent / "webui.db")
            or core["old_primary_webui_db_path"] != str(
                PurePosixPath(core["old_ledger_path"]).parent / "webui.db")
            or core["private_webui_db_path"] == core["old_primary_webui_db_path"]
            or not _v2_hash(core["private_webui_db_backup_sha256"])
            or not _v2_hash(core["private_webui_db_restore_probe_sha256"])
            or PurePosixPath(core["ledger_path"]).name != "agentic-governance.sqlite"
            or type(core["webui_database_url"]) is not str
            or core["webui_database_url"] !=
               "sqlite:///" + core["private_webui_db_path"]
            or any(not _remote_absolute_path(core[key]) for key in (
                "control_token_path", "erp_config_path", "erp_v2_control_token_path",
                "event_secret_path", "signing_key_path", "edge_key_path",
                "receipt_token_path", "public_trust_path"))
            or len({core[key] for key in (
                "control_token_path", "erp_config_path", "erp_v2_control_token_path",
                "event_secret_path", "signing_key_path", "edge_key_path",
                "receipt_token_path", "public_trust_path")}) != 8
            or core["listen_host"] != "127.0.0.1"
            or type(core["listen_port"]) is not int or core["listen_port"] != 8891
            or core["http_loopback_only"] is not True
            or core["dedicated_worker"] is not True
            or not _v2_exact(core["trust"], trust_keys)
            or any(not _v2_hash(value) for value in core["trust"].values())
            # The primary verifies the route-only Core signer with its public
            # key. These two pins must identify the same public bytes; the
            # signing role remains distinct from every secret/token role.
            or core["trust"]["primary_public_pin_sha256"]
               != core["trust"]["signing_public_sha256"]
            or len({core["trust"][name] for name in (
                "signing_public_sha256", "edge_secret_sha256",
                "receipt_read_token_sha256", "relay_control_token_sha256",
            )}) != 4
            or core["event_secret_sha256"] in core["trust"].values()):
        raise ReleaseBlocked("owner route v2 Core owner, lease, worker or trust pin is invalid")
    guest = plan["guest"]
    guest_keys = ("host_id", "site_id", "protocol_version", "service",
                  "legacy_service", "legacy_preserved", "endpoint", "module_path",
                  "launcher_path", "stop_path", "unit_path", "config_path",
                  "control_token_path", "post_journal_path",
                  "operator_path", "operator_sha256",
                  "operator_manifest_path", "operator_manifest_sha256", "erp_stage_release_id",
                  "service_uid", "service_gid", "journal_state_dir",
                  "post_journal_backup_sha256",
                  "event_tls_client_ca_sha256", "event_tls_client_certificate_sha256",
                  "event_tls_client_key_sha256", "event_tls_client_cert_guest_path",
                  "event_tls_client_key_guest_path", "event_tls_client_cert_container_path",
                  "event_tls_client_key_container_path",
                  "ssh_config_sha256", "ssh_known_hosts_sha256",
                  "proxy_path", "proxy_http_denied",
                  "module_sha256", "launcher_sha256", "stop_sha256", "unit_sha256",
                  "config_sha256", "control_token_sha256", "proxy_sha256",
                  "rollback_action", "rollback_plan_sha256", "completed_erp_baseline_sha256",
                  "body_limit", "frame_limit", "concurrency_limit")
    if (not _v2_exact(guest, guest_keys)
            or not _v2_name(guest["host_id"])
            or guest["site_id"] != manifest.get("native_erp_site_id")
            or type(guest["protocol_version"]) is not int or guest["protocol_version"] != 2
            or guest["service"] != "abit-erp-agentic-channel-v2.service"
            or guest["legacy_service"] != manifest["erp_channel_client"]["remote_unit"]
            or guest["service"] == guest["legacy_service"]
            or guest["legacy_preserved"] is not True
            or type(guest["service_uid"]) is not int or guest["service_uid"] < 1
            or type(guest["service_gid"]) is not int or guest["service_gid"] < 1
            or guest["journal_state_dir"] != "/var/lib/abit-erp-agentic-channel-v2"
            or guest["post_journal_path"] != guest["journal_state_dir"] + "/post.sqlite"
            or guest["operator_path"] != "/root/erp_eight_service_operator.py"
            or guest["operator_sha256"] != source_hashes["erp_eight_operator"]
            or type(guest["erp_stage_release_id"]) is not str
            or re.fullmatch(r"ABIT-ORCH-21-[A-Za-z0-9-]{8,80}", guest["erp_stage_release_id"]) is None
            or guest["operator_manifest_path"] !=
               "/root/orch21-erp-" + guest["erp_stage_release_id"] + ".json"
            or not _v2_hash(guest["operator_manifest_sha256"])
            or guest["endpoint"] != "/api/v1/agentic/erp-channel/v2"
            or guest["proxy_http_denied"] is not True
            or not _v2_hash(guest["post_journal_backup_sha256"])
            or guest["event_tls_client_ca_sha256"] != V2_EVENT_CLIENT_CA_SHA256
            or guest["event_tls_client_certificate_sha256"] != V2_EVENT_CLIENT_CERT_SHA256
            or guest["event_tls_client_key_sha256"] != V2_EVENT_CLIENT_KEY_SHA256
            or guest["event_tls_client_cert_guest_path"] != V2_EVENT_CLIENT_CERT_GUEST_PATH
            or guest["event_tls_client_key_guest_path"] != V2_EVENT_CLIENT_KEY_GUEST_PATH
            or guest["event_tls_client_cert_container_path"] != V2_EVENT_CLIENT_CERT_CONTAINER_PATH
            or guest["event_tls_client_key_container_path"] != V2_EVENT_CLIENT_KEY_CONTAINER_PATH
            or not _v2_hash(guest["ssh_config_sha256"])
            or not _v2_hash(guest["ssh_known_hosts_sha256"])
            or guest["rollback_action"] != "retain_verified_completed_erp"
            or not _v2_hash(guest["completed_erp_baseline_sha256"])
            or any(type(guest[key]) is not int for key in (
                "body_limit", "frame_limit", "concurrency_limit"))
            or (guest["body_limit"], guest["frame_limit"], guest["concurrency_limit"])
               != (3_000_000, 4 * 1024 * 1024, 8)
            or any(not _remote_absolute_path(guest[key]) for key in (
                "module_path", "launcher_path", "stop_path", "unit_path",
                "config_path", "control_token_path", "post_journal_path",
                "operator_path", "operator_manifest_path", "proxy_path"))
            or len({guest[key] for key in (
                "module_path", "launcher_path", "stop_path", "unit_path",
                "config_path", "control_token_path", "post_journal_path",
                "operator_path", "operator_manifest_path", "proxy_path")}) != 10
            or PurePosixPath(guest["module_path"]).name != "erp_channel_client_v2.py"
            or PurePosixPath(guest["launcher_path"]).name != "run_client_v2.py"
            or PurePosixPath(guest["stop_path"]).name != "stop_client_v2.py"
            or not (PurePosixPath(guest["module_path"]).parent
                    == PurePosixPath(guest["launcher_path"]).parent
                    == PurePosixPath(guest["stop_path"]).parent)
            or PurePosixPath(guest["unit_path"]).name != guest["service"]
            or any(not _v2_hash(guest[key]) for key in (
                "module_sha256", "launcher_sha256", "stop_sha256", "unit_sha256",
                "config_sha256", "control_token_sha256", "proxy_sha256",
                "rollback_plan_sha256"))
            or guest["module_sha256"] != source_hashes["erp_client"]
            or guest["module_sha256"] == manifest["erp_channel_client"]["source_sha256"]
            or guest["launcher_sha256"] != source_hashes["erp_launcher"]
            or guest["stop_sha256"] != source_hashes["erp_stop"]
            or guest["unit_sha256"] != source_hashes["erp_unit"]
            or guest["proxy_sha256"] != source_hashes["proxy"]
            or guest["rollback_plan_sha256"] != source_hashes["erp_rollback_plan"]):
        raise ReleaseBlocked("owner route v2 guest channel, proxy or rollback plan is invalid")
    relay_edge = plan["relay_edge"]
    relay_keys = ("protocol_version", "owner_id", "target_id", "connection_hash",
                  "route_epoch", "core_url", "public_key_raw_hex",
                  "relay_pin_path", "edge_pin_path", "relay_pin_sha256",
                  "edge_pin_sha256", "edge_secret_path", "edge_secret_sha256",
                  "relay_runtime_path", "edge_gateway_path",
                  "relay_candidate_sha256", "edge_gateway_candidate_sha256",
                  "relay_preimage_sha256", "edge_gateway_preimage_sha256",
                  "relay_service", "edge_service", "relay_uid", "edge_uid",
                  "protocol_env")
    if (not _v2_exact(relay_edge, relay_keys)
            or type(relay_edge["protocol_version"]) is not int
            or relay_edge["protocol_version"] != 2
            or relay_edge["owner_id"] != core["owner_id"]
            or relay_edge["target_id"] != core["target_id"]
            or relay_edge["connection_hash"] != core["connection_hash"]
            or type(relay_edge["route_epoch"]) is not int
            or relay_edge["route_epoch"] != core["route_epoch"]
            or relay_edge["core_url"] != "http://127.0.0.1:8891"
            or type(relay_edge["public_key_raw_hex"]) is not str
            or re.fullmatch(r"[0-9a-f]{64}", relay_edge["public_key_raw_hex"]) is None
            or sha256_bytes(bytes.fromhex(relay_edge["public_key_raw_hex"])) !=
               core["trust"]["signing_public_sha256"]
            or relay_edge["relay_pin_path"] !=
               "/srv/abit-dev-linux/relay-runtime/state/owner-route-v2.json"
            or relay_edge["edge_pin_path"] !=
               "/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json"
            or relay_edge["relay_runtime_path"] !=
               "/srv/abit-dev-linux/relay-runtime/service/aibit_relay.cjs"
            or relay_edge["edge_gateway_path"] !=
               "/opt/abit-dev-linux-mcp/src/gateway.js"
            or relay_edge["relay_service"] != "aibit-linux-relay-watchdog.service"
            or relay_edge["edge_service"] != "abit-dev-linux-mcp-auth.service"
            or type(relay_edge["relay_uid"]) is not int or relay_edge["relay_uid"] != 999
            or type(relay_edge["edge_uid"]) is not int or relay_edge["edge_uid"] != 997
            or relay_edge["protocol_env"] != "2"
            or relay_edge["relay_preimage_sha256"] !=
               "ea69efdd4d4abfcd384b54415b72fd3666fd0532dd54e76de2bd138ce075fe45"
            or relay_edge["edge_gateway_preimage_sha256"] !=
               "db10fe4c7ee217c2d8a94d8f93678b70547cca9c0fa2c2582d2a6e9f8fffb223"
            or type(relay_edge["edge_secret_path"]) is not str
            or not relay_edge["edge_secret_path"].startswith(
                "/var/lib/abit-ai-agentic-gateway/")
            or not _remote_absolute_path(relay_edge["edge_secret_path"])
            or relay_edge["edge_secret_sha256"] != core["trust"]["edge_secret_sha256"]
            or any(not _v2_hash(relay_edge[key]) for key in (
                "relay_pin_sha256", "edge_pin_sha256",
                "relay_candidate_sha256", "edge_gateway_candidate_sha256"))):
        raise ReleaseBlocked("owner route v2 Relay/Edge identity is incomplete")
    relay_pin = {"owner": core["owner_id"],
                 "connectionHash": core["connection_hash"],
                 "targetId": core["target_id"],
                 "coreUrl": relay_edge["core_url"],
                 "publicKeyRawHex": relay_edge["public_key_raw_hex"]}
    edge_pin = {"connections": {core["connection_hash"]: core["owner_id"]},
                "targets": {core["target_id"]: {
                    "coreUrl": relay_edge["core_url"],
                    "secretFile": relay_edge["edge_secret_path"],
                    "publicKeyRawHex": relay_edge["public_key_raw_hex"]}}}
    if (relay_edge["relay_pin_sha256"] != sha256_bytes(canonical_json(relay_pin))
            or relay_edge["edge_pin_sha256"] != sha256_bytes(canonical_json(edge_pin))):
        raise ReleaseBlocked("owner route v2 Relay/Edge pin files differ from exact owner route")
    if guest["control_token_sha256"] in (
            core["event_secret_sha256"], *core["trust"].values()):
        raise ReleaseBlocked("owner route v2 guest control secret reuses another trust role")
    v2_paths = {guest[key] for key in (
        "module_path", "launcher_path", "stop_path", "unit_path",
        "config_path", "control_token_path", "post_journal_path",
        "operator_path", "operator_manifest_path", "proxy_path")}
    legacy = manifest["erp_channel_client"]
    legacy_paths = {legacy[key] for key in (
        "remote_path", "launcher_path", "stop_script_path", "unit_path",
        "rollback_artifact_path", "rollback_launcher_path",
        "rollback_stop_script_path", "rollback_unit_artifact_path")}
    if v2_paths & legacy_paths:
        raise ReleaseBlocked("owner route v2 path overlaps the serving legacy channel or rollback")
    images = plan["images"]
    image_keys = ("base_sha256", "candidate_sha256", "artifact_path", "artifact_sha256",
                  "rollback_sha256", "rollback_artifact_path", "rollback_artifact_sha256")
    if not _v2_exact(images, V2_ERP_IMAGE_ROLES):
        raise ReleaseBlocked("owner route v2 requires three exact ERP application images")
    artifact_paths = []
    for role, item in images.items():
        if (not _v2_exact(item, image_keys)
                or any(not _v2_hash(item[key]) for key in image_keys if key.endswith("sha256"))
                or not _remote_absolute_path(item["artifact_path"])
                or not _remote_absolute_path(item["rollback_artifact_path"])
                or item["artifact_path"] == item["rollback_artifact_path"]
                or item["base_sha256"] != item["rollback_sha256"]
                or item["candidate_sha256"] == item["rollback_sha256"]):
            raise ReleaseBlocked("owner route v2 ERP image or rollback pin is invalid: " + role)
        artifact_paths.extend((item["artifact_path"], item["rollback_artifact_path"]))
    if len(set(artifact_paths)) != 2 * len(V2_ERP_IMAGE_ROLES):
        raise ReleaseBlocked("owner route v2 ERP image artifact paths overlap")
    containers = plan["containers"]
    container_keys = ("preimage_id", "preimage_image_sha256",
                      "candidate_image_sha256", "rollback_image_sha256", "preserved")
    if not _v2_exact(containers, V2_ERP_CONTAINER_ROLES):
        raise ReleaseBlocked("owner route v2 requires all eight ERP container identities")
    image_for_role = {"backend": "backend_worker", "agentic_governance_worker": "backend_worker",
                      "scheduler": "scheduler", "frontend": "frontend"}
    for role, item in containers.items():
        if (not _v2_exact(item, container_keys)
                or any(not _v2_hash(item[key]) for key in container_keys if key != "preserved")
                or type(item["preserved"]) is not bool):
            raise ReleaseBlocked("owner route v2 ERP container pin is invalid: " + role)
        if role in image_for_role:
            image = images[image_for_role[role]]
            if (item["preserved"] is not False
                    or item["preimage_image_sha256"] != image["base_sha256"]
                    or item["candidate_image_sha256"] != image["candidate_sha256"]
                    or item["rollback_image_sha256"] != image["rollback_sha256"]):
                raise ReleaseBlocked("owner route v2 application container/image mapping differs: " + role)
        elif (item["preserved"] is not True
              or len({item["preimage_image_sha256"], item["candidate_image_sha256"],
                      item["rollback_image_sha256"]}) != 1):
            raise ReleaseBlocked("owner route v2 ancillary container must be preserved: " + role)
    if len({item["preimage_id"] for item in containers.values()}) != len(V2_ERP_CONTAINER_ROLES):
        raise ReleaseBlocked("owner route v2 ERP container IDs are not distinct")
    site = plan["site"]
    site_keys = ("host_id", "site_id", "db_volume", "sites_volume",
                 "redis_volume", "before_snapshot_sha256", "restore_probe_sha256")
    if (not _v2_exact(site, site_keys)
            or site["host_id"] != guest["host_id"]
            or site["site_id"] != guest["site_id"]
            or any(not _v2_name(site[key]) for key in ("db_volume", "sites_volume", "redis_volume"))
            or len({site[key] for key in ("db_volume", "sites_volume", "redis_volume")}) != 3
            or any(not _v2_hash(site[key]) for key in (
                "before_snapshot_sha256", "restore_probe_sha256"))):
        raise ReleaseBlocked("owner route v2 ERP site or restore identity is invalid")
    return plan


def _v2_regular_sha256(path: Path) -> str:
    """Hash an immutable, locally readable backup file without following links."""
    try:
        if path.resolve(strict=True) != path:
            raise ReleaseBlocked("owner route v2 backup path has a symlink component")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(str(path), flags)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_size < 1):
                raise ReleaseBlocked("owner route v2 backup must be a single-link regular file")
            digest = hashlib.sha256()
            while True:
                block = os.read(fd, 1024 * 1024)
                if not block:
                    break
                digest.update(block)
            after = os.fstat(fd)
            if (before.st_dev != after.st_dev or before.st_ino != after.st_ino
                    or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_ctime_ns != after.st_ctime_ns):
                raise ReleaseBlocked("owner route v2 backup changed during read")
            return digest.hexdigest()
        finally:
            os.close(fd)
    except ReleaseBlocked:
        raise
    except (OSError, RuntimeError) as error:
        raise ReleaseBlocked("owner route v2 backup artifact is unavailable") from error


def _v2_source_literal(path: Path, name: str):
    """Read one top-level literal or Path(literal), never import source code."""
    try:
        tree = ast.parse(_read_regular(path, 1024 * 1024))
    except (OSError, SyntaxError, ValueError) as error:
        raise ReleaseBlocked("owner route v2 source pin cannot be parsed: " + name) from error
    values = []
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == name
                   for target in node.targets):
            continue
        value = node.value
        if isinstance(value, ast.Constant):
            values.append(value.value)
        elif isinstance(value, ast.Dict):
            keys = [item.value for item in value.keys if isinstance(item, ast.Constant)
                    and type(item.value) is str]
            if len(keys) != len(value.keys) or len(set(keys)) != len(keys):
                raise ReleaseBlocked("owner route v2 source pin has duplicate/nonliteral dict keys: " + name)
            try:
                values.append(ast.literal_eval(value))
            except (ValueError, TypeError, SyntaxError, MemoryError) as error:
                raise ReleaseBlocked("owner route v2 source pin is not a literal: " + name) from error
        elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
              and value.func.id == "Path" and len(value.args) == 1
              and not value.keywords and isinstance(value.args[0], ast.Constant)
              and type(value.args[0].value) is str):
            values.append(value.args[0].value)
        else:
            raise ReleaseBlocked("owner route v2 source pin is not a literal: " + name)
    if len(values) != 1:
        raise ReleaseBlocked("owner route v2 source pin is missing or repeated: " + name)
    return values[0]


def _v2_relay_scope_preflight(path: Path) -> None:
    """Require the protocol-2 route-only rejection before credentials/network."""
    try:
        tree = ast.parse(_read_regular(path, 1024 * 1024))
        function, = [node for node in tree.body
                     if isinstance(node, ast.AsyncFunctionDef)
                     and node.name == "require_relay_scope"]
        expected = ast.parse(
            "if os.getenv('ABIT_CORE_STARTUP_PROFILE') == 'owner_route_only' and version != 2:\n"
            "    raise _unavailable()\n").body[0]
        guards = [node for node in ast.walk(function)
                  if isinstance(node, ast.If)
                  and ast.dump(node.test) == ast.dump(expected.test)
                  and len(node.body) == 1
                  and ast.dump(node.body[0]) == ast.dump(expected.body[0])]
        selectors = [node for node in ast.walk(function)
                     if isinstance(node, ast.Assign)
                     and len(node.targets) == 1
                     and isinstance(node.targets[0], ast.Name)
                     and node.targets[0].id == "version"
                     and isinstance(node.value, ast.Call)
                     and isinstance(node.value.func, ast.Name)
                     and node.value.func.id == "configured_protocol"]
        def calls(name):
            return [node for node in ast.walk(function)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == name]
        credential_calls = calls("_credentials")
        relay_calls = calls("relay_account_for_owner")
        checked_calls = calls("checked_pair")
        if (len(guards) != 1 or len(selectors) != 1
                or len(credential_calls) != 1 or len(relay_calls) != 1
                or len(checked_calls) != 1
                or not selectors[0].lineno < guards[0].lineno
                < relay_calls[0].lineno
                < credential_calls[0].lineno
                < checked_calls[0].lineno):
            raise ValueError("protocol selector does not precede credential/network use")
    except (OSError, SyntaxError, ValueError, TypeError) as error:
        raise ReleaseBlocked("owner route v2 Relay scope lacks early protocol 2 preflight") from error


def verify_v2_release_sources(manifest: dict, source_root: Path) -> None:
    """Require every Core, guest and proxy launcher/unit source in this commit."""
    plan = verify_v2_release_plan(manifest)
    repo = source_root.resolve(strict=True).parents[1]
    for label, rel in V2_SOURCE_PATHS.items():
        candidate = _safe_release_path(repo, rel)
        if not candidate.is_file() or candidate.is_symlink():
            raise ReleaseBlocked("owner route v2 staged source is missing: " + label)
        if sha256_file(candidate) != plan["source_sha256"][label]:
            raise ReleaseBlocked("owner route v2 staged source hash changed: " + label)
    # The replacement legacy channel must keep the full private runtime proof.
    # Its candidate manifest changes only the reviewed client, launcher and
    # native guard hashes; the host guard pins that manifest before v1 starts.
    native_path = _safe_release_path(repo, V2_SOURCE_PATHS["erp_v1_native_guard"])
    host_path = _safe_release_path(repo, V2_SOURCE_PATHS["erp_v1_host_guard"])
    runtime_path = _safe_release_path(repo, V2_SOURCE_PATHS["erp_v1_runtime_manifest"])
    runtime_files = json.loads(_read_regular(runtime_path, 65536),
                               object_pairs_hook=_unique_object)
    if (type(runtime_files) is not dict or len(runtime_files) != 206
            or any(type(name) is not str or not name
                   or PurePosixPath(name).is_absolute()
                   or ".." in PurePosixPath(name).parts
                   or not _v2_hash(value)
                   for name, value in runtime_files.items())
            or runtime_files.get("erp_channel_client.py") !=
               manifest["erp_channel_client"]["source_sha256"]
            or runtime_files.get("native_guard.py") !=
               plan["source_sha256"]["erp_v1_native_guard"]
            or _v2_source_literal(host_path, "CLIENT_SHA256") !=
               runtime_files["erp_channel_client.py"]
            or _v2_source_literal(host_path, "LAUNCHER_SHA256") !=
               runtime_files.get("run_client.py")
            or _v2_source_literal(host_path, "STOP_SHA256") !=
               runtime_files.get("stop_client.py")
            or _v2_source_literal(host_path, "NATIVE_GUARD_SHA256") !=
               plan["source_sha256"]["erp_v1_native_guard"]
            or _v2_source_literal(host_path, "RUNTIME_MANIFEST_SHA256") !=
               plan["source_sha256"]["erp_v1_runtime_manifest"]
            or _v2_source_literal(host_path, "RELEASE_ID") != plan["guest"]["erp_stage_release_id"]
            or _v2_source_literal(host_path, "CANDIDATE_BACKEND_IMAGE_SHA256") !=
               plan["images"]["backend_worker"]["candidate_sha256"]
            or _v2_source_literal(host_path, "OLD_BACKEND_IMAGE_SHA256") !=
               plan["containers"]["backend"]["preimage_image_sha256"]
            or _v2_source_literal(host_path, "ERP_SOURCE_COMMIT") !=
               manifest["native_erp_deployment"]["app_commit"]
            or _v2_source_literal(host_path, "ERP_SOURCE_TREE") !=
               manifest["native_erp_deployment"]["app_tree"]
            or _v2_source_literal(host_path, "OLD_BACKEND_ID") !=
               plan["containers"]["backend"]["preimage_id"]
            or "/root/" in host_path.read_text()
            or host_path.read_text().count('"ProtectHome=true"') != 1
            or _v2_source_literal(host_path, "LAUNCHER_SHA256") !=
               manifest["erp_channel_client"]["launcher_sha256"]
            or _v2_source_literal(host_path, "STOP_SHA256") !=
               manifest["erp_channel_client"]["stop_script_sha256"]
            or _v2_source_literal(host_path, "EXPECTED_GUARD_PATH") !=
               "/usr/local/libexec/abit-erp-agentic-channel/orch21_v1_candidate_guard.py"
            or native_path.read_text().count(
                "source!='" + manifest["erp_channel_client"]["source_sha256"] + "'") != 1):
        raise ReleaseBlocked("legacy v1 candidate full-runtime guard is not source-bound")
    _v2_relay_scope_preflight(_safe_release_path(repo, V2_SOURCE_PATHS["core_relay_scope"]))
    transport_source = _safe_release_path(repo, V2_SOURCE_PATHS["operator_transport"])
    if (_v2_source_literal(transport_source, "OPERATOR_SIGNER_PATH") !=
            "/etc/abit-ai/orch21-release-signers/operator_recovery.key"
            or _v2_source_literal(transport_source, "OPERATOR_SIGNER_OWNER_UID") !=
               APPROVED_TRUST_OWNER_UID
            or _v2_source_literal(transport_source, "OPERATOR_SIGNER_PUBLIC_SHA256") !=
               APPROVED_RECEIPT_KEY_SHA256.get("operator_recovery")):
        raise ReleaseBlocked("owner route v2 Core CAS signer differs from pinned release trust")
    v2_runtime = "/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime"
    if (_v2_source_literal(transport_source, "CORE_RUNTIME") != v2_runtime
            or _v2_source_literal(transport_source, "CORE_HELPER") !=
               plan["core"]["operator_helper_path"]
            or _v2_source_literal(transport_source, "CORE_PRIVATE_DATA_DIR") !=
               V2_PRIVATE_CORE_DATA_DIR
            or _v2_source_literal(transport_source, "CORE_OWNER_UID") !=
               plan["core"]["owner_uid"]):
        raise ReleaseBlocked("owner route v2 Core operator transport points outside staged runtime")
    core_installed_files = {
        "core_canary_policy": (v2_runtime + "/open_webui/utils/agentic_canary_policy.py", plan["core"]["owner_uid"]),
        "core_governance": (v2_runtime + "/open_webui/utils/agentic_governance.py", plan["core"]["owner_uid"]),
        "core_events": (v2_runtime + "/open_webui/utils/agentic_events.py", plan["core"]["owner_uid"]),
        "core_executor": (v2_runtime + "/open_webui/utils/agentic_executor.py", plan["core"]["owner_uid"]),
        "core_gateway_sessions": (v2_runtime + "/open_webui/utils/agentic_gateway_sessions.py", plan["core"]["owner_uid"]),
        "core_gateway_operations": (v2_runtime + "/open_webui/utils/agentic_gateway_operations.py", plan["core"]["owner_uid"]),
        "core_sandbox_budget": (v2_runtime + "/open_webui/utils/agentic_sandbox_budget.py", plan["core"]["owner_uid"]),
        "core_erp_channel": (v2_runtime + "/open_webui/utils/agentic_erp_channel.py", plan["core"]["owner_uid"]),
        "core_bridge": (v2_runtime + "/open_webui/utils/agentic_bridge.py", plan["core"]["owner_uid"]),
        "core_control_intents": (v2_runtime + "/open_webui/utils/agentic_control_intents.py", plan["core"]["owner_uid"]),
        "core_onboarding": (v2_runtime + "/open_webui/utils/agentic_onboarding.py", plan["core"]["owner_uid"]),
        "core_contract_validator": (v2_runtime + "/open_webui/utils/agentic_contracts/validator.py", plan["core"]["owner_uid"]),
        "core_app": (v2_runtime + "/open_webui/owner_route_only.py",
                     plan["core"]["owner_uid"]),
        "core_gateway": (v2_runtime + "/open_webui/routers/agentic_owner_gateway.py",
                         plan["core"]["owner_uid"]),
        "core_primary": (v2_runtime + "/open_webui/utils/agentic_relay_scope_v2.py",
                         plan["core"]["owner_uid"]),
        "core_relay_scope": (v2_runtime + "/open_webui/utils/agentic_relay_scope.py",
                            plan["core"]["owner_uid"]),
        "core_erp_runtime": (v2_runtime + "/open_webui/utils/agentic_erp_runtime.py",
                             plan["core"]["owner_uid"]),
        "core_worker_runtime": (v2_runtime + "/open_webui/utils/agentic_owner_worker.py",
                                plan["core"]["owner_uid"]),
        "core_recovery": (v2_runtime + "/open_webui/utils/agentic_recovery.py",
                          plan["core"]["owner_uid"]),
        "core_dot_execution": (v2_runtime + "/open_webui/utils/erp_dot_execution.py",
                               plan["core"]["owner_uid"]),
        "core_launcher": ("/srv/abit-dev-linux/abit-ai/deployment/run-owner-route-v2.py",
                          plan["core"]["owner_uid"]),
        "core_worker_launcher": (
            "/srv/abit-dev-linux/abit-ai/deployment/run-owner-worker-v2.py",
            plan["core"]["owner_uid"]),
        "core_operator": (plan["core"]["operator_helper_path"],
                          plan["core"]["owner_uid"]),
        "core_unit": ("/etc/systemd/system/" + plan["core"]["service"], 0),
        "core_worker_unit": ("/etc/systemd/system/" + plan["core"]["worker_service"], 0),
    }
    if _v2_source_literal(transport_source, "CORE_INSTALLED_FILES") != core_installed_files:
        raise ReleaseBlocked("owner route v2 fixed Core installed inventory differs")
    relay_edge = plan["relay_edge"]
    fixed_relay_paths = {
        "RELAY_RUNTIME_FILE": relay_edge["relay_runtime_path"],
        "EDGE_RUNTIME_FILE": relay_edge["edge_gateway_path"],
        "RELAY_PIN_FILE": relay_edge["relay_pin_path"],
        "EDGE_PIN_FILE": relay_edge["edge_pin_path"],
    }
    if (any(_v2_source_literal(transport_source, label) != path
            for label, path in fixed_relay_paths.items())
            or _v2_source_literal(transport_source, "RELAY_SERVICE") !=
               relay_edge["relay_service"]
            or _v2_source_literal(transport_source, "EDGE_SERVICE") !=
               relay_edge["edge_service"]
            or _v2_source_literal(transport_source, "CORE_TUNNEL_SERVICE") !=
               "abit-ai-owner-route-v2-ssh-tunnel.service"
            or _v2_source_literal(transport_source, "GUEST_BRIDGE_SERVICE") !=
               "abit-erp-owner-route-v2-forwarder.service"):
        raise ReleaseBlocked("owner route v2 fixed Relay/Edge installed inventory differs")
    installed_relay_paths = _v2_source_literal(
        transport_source, "RELAY_EDGE_INSTALLED_FILES")
    if (type(installed_relay_paths) is not dict
            or len(installed_relay_paths) != 11
            or len(set(installed_relay_paths.values())) != 11
            or set(installed_relay_paths.values()) !=
               set(_v2_relay_edge_installed_files(plan))):
        raise ReleaseBlocked("owner route v2 full Relay/Edge installed file set differs")
    guest_runtime_files = {
        "module": plan["guest"]["module_path"],
        "launcher": plan["guest"]["launcher_path"],
        "stop": plan["guest"]["stop_path"],
        "unit": plan["guest"]["unit_path"],
        "bridge": "/opt/abit-erp-agentic-channel-v2/guest_bridge_forwarder_v2.py",
        "bridge_unit": "/etc/systemd/system/abit-erp-owner-route-v2-forwarder.service",
    }
    if (_v2_source_literal(transport_source, "GUEST_RUNTIME_FILES") !=
            guest_runtime_files
            or _v2_source_literal(
                _safe_release_path(repo, V2_SOURCE_PATHS["erp_eight_operator"]),
                "RUNTIME_FILES") != guest_runtime_files):
        raise ReleaseBlocked("owner route v2 guest runtime readback paths differ")
    if _v2_source_literal(
            _safe_release_path(repo, V2_SOURCE_PATHS["erp_eight_operator"]),
            "RUNTIME_OWNER_UID") != 0:
        raise ReleaseBlocked("owner route v2 guest runtime readback owner differs")
    worker_launcher = _safe_release_path(repo, V2_SOURCE_PATHS["core_worker_launcher"])
    if (_v2_source_literal(worker_launcher, "APPROVED_RUNTIME_ROOT") != v2_runtime
            or _v2_source_literal(worker_launcher, "APPROVED_WORKER_MODULE") !=
               "open_webui.utils.agentic_owner_worker"
            or _v2_source_literal(worker_launcher, "APPROVED_WORKER_SOURCE_SHA256") !=
               plan["source_sha256"]["core_worker_runtime"]):
        raise ReleaseBlocked("owner route v2 dedicated worker runtime or source pin differs")
    relay_source = _read_regular(
        _safe_release_path(repo, V2_SOURCE_PATHS["relay_module"]),
        1024 * 1024).decode("utf-8")
    route_config_source = _read_regular(
        _safe_release_path(repo, V2_SOURCE_PATHS["route_config"]),
        1024 * 1024).decode("utf-8")
    edge_source = _read_regular(
        _safe_release_path(repo, V2_SOURCE_PATHS["edge_module"]),
        1024 * 1024).decode("utf-8")
    if ("const V2_CONTROL_FILE = '" + V2_RELAY_CONTROL_FILE + "';" not in relay_source
            or "w.secretFile(config?V2_CONTROL_FILE:tokenFile)" not in relay_source
            or "async observe(body)" not in relay_source
            or "request('v2/receipt',verified.value)" not in relay_source
            or "const RELAY_PIN='/srv/abit-dev-linux/relay-runtime/state/owner-route-v2.json';"
               not in route_config_source
            or "const EDGE_PIN='/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json';"
               not in route_config_source
            or "st.uid!==process.getuid()" not in route_config_source
            or "routes?'v2/call':'call'" not in edge_source):
        raise ReleaseBlocked("owner route v2 Relay/Edge source lacks fixed owner route or token")
    # Both separate Core units and launchers must select protocol 2 before
    # importing route-only code. The serving v1 unit is deliberately excluded.
    for label, runner in (("core_unit", "run-owner-route-v2.py"),
                          ("core_worker_unit", "run-owner-worker-v2.py")):
        unit = _read_regular(_safe_release_path(repo, V2_SOURCE_PATHS[label]),
                             1024 * 1024).decode("utf-8")
        for line in ("Environment=ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=2",
                     "EnvironmentFile=/etc/abit-ai/orch21-owner-route-v2.env",
                     "Environment=PYTHONPATH=" + v2_runtime,
                     "ExecStart=/srv/abit-dev-linux/abit-ai/venv/bin/python "
                     "/srv/abit-dev-linux/abit-ai/deployment/" + runner):
            if unit.splitlines().count(line) != 1:
                raise ReleaseBlocked("owner route v2 unit lacks staged runtime or launcher: " + label)
    # The owner-route HTTP process executes repository and attachment
    # operations. It needs the same delegated cgroup and user-namespace
    # AppArmor profile as the tested serving Core, while retaining its
    # read-only filesystem and no-new-privileges service hardening.
    route_unit = _read_regular(
        _safe_release_path(repo, V2_SOURCE_PATHS["core_unit"]),
        1024 * 1024).decode("utf-8")
    for line in ("User=mcpdev", "Group=mcpdev", "NoNewPrivileges=yes",
                 "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=yes",
                 "ReadWritePaths=/srv/abit-dev-linux/abit-ai/data",
                 "UMask=0077", "Delegate=yes",
                 "DelegateSubgroup=controller", "AppArmorProfile=chatgpt"):
        if route_unit.splitlines().count(line) != 1:
            raise ReleaseBlocked(
                "owner route v2 unit lacks delegated namespace sandbox: " + line)
    launchers = {
        "core_launcher": '"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL": "2",',
        "core_worker_launcher": '"ABIT_ORCH21_OWNER_ROUTE_PROTOCOL": "2",',
    }
    for label, line in launchers.items():
        launcher = _read_regular(_safe_release_path(repo, V2_SOURCE_PATHS[label]),
                                 1024 * 1024).decode("utf-8")
        if launcher.splitlines().count("        " + line) != 1:
            raise ReleaseBlocked("owner route v2 launcher lacks its source-fixed protocol: " + label)
    guest_unit = _read_regular(_safe_release_path(repo, V2_SOURCE_PATHS["erp_unit"]),
                               1024 * 1024).decode("utf-8")
    for line in ("User=erp-channel-v2", "Group=erp-channel-v2",
                 "ProtectSystem=strict", "StateDirectory=abit-erp-agentic-channel-v2",
                 "StateDirectoryMode=0700",
                 "ReadWritePaths=/var/lib/abit-erp-agentic-channel-v2",
                 "Environment=PYTHONNOUSERSITE=1",
                 "ExecStart=/srv/erp/channel-v2-separate/venv/bin/python "
                 "/srv/erp/channel-v2-separate/run_client_v2.py"):
        if guest_unit.splitlines().count(line) != 1:
            raise ReleaseBlocked("guest v2 journal unit lacks private writable state: " + line)
    core = plan["core"]
    trust = core["trust"]
    expected = {
        "core_app": {
            "APPROVED_LEDGER_PATH": core["ledger_path"],
            "APPROVED_WEBUI_DATABASE_URL": core["webui_database_url"],
            "APPROVED_CONTROL_TOKEN_FILE": core["control_token_path"],
            "APPROVED_ERP_CONFIG_FILE": core["erp_config_path"],
            "APPROVED_OWNER_UID": core["owner_uid"],
            "APPROVED_OLD_PRIMARY_IDENTITY": core["old_primary_identity"],
            "PRIVATE_WORKER_SCHEMA_ENABLED": True,
            "OWNER_WORKER_ENABLED": True,
            "EMBEDDED_WORKER_ENABLED": False,
        },
        "core_operator": {
            "APPROVED_LEDGER_PATH": core["ledger_path"],
            "APPROVED_OWNER_UID": core["owner_uid"],
            "APPROVED_OWNER_ID": core["owner_id"],
            "APPROVED_TARGET_ID": core["target_id"],
            "APPROVED_CONNECTION_HASH": core["connection_hash"],
            "APPROVED_KEY_SHA256": trust["signing_public_sha256"],
            "APPROVED_HELD_EPOCH": core["held_route_epoch"],
            "APPROVED_FINAL_EPOCH": core["route_epoch"],
            "APPROVED_RELEASE_ID": manifest["release_id"],
            "APPROVED_OLD_LEDGER_PATH": core["old_ledger_path"],
            "OLD_PRIMARY_UNIT": CORE_SERVICE,
            "OLD_PRIMARY_LAUNCHER": "/srv/abit-dev-linux/abit-ai/deployment/run-production.py",
            "OLD_PRIMARY_PYTHON": "/srv/abit-dev-linux/abit-ai/venv/bin/python",
            "PROC_ROOT": "/proc",
        },
        "core_gateway": {
            "V2_TARGET_ID": core["target_id"],
            "V2_EVENT_PROJECT_ID": core["event_project_id"],
            "V2_EVENT_OWNER_ID": core["owner_id"],
            "V2_EVENT_SECRET_FILE": core["event_secret_path"],
            "V2_EVENT_SECRET_SHA256": core["event_secret_sha256"],
            "V2_EVENT_OLD_LEDGER_PATH": core["old_ledger_path"],
            "V2_SIGNING_KEY_FILE": core["signing_key_path"],
            "V2_SIGNING_KEY_SHA256": trust["signing_public_sha256"],
            "V2_EDGE_KEY_FILE": core["edge_key_path"],
            "V2_EDGE_KEY_SHA256": trust["edge_secret_sha256"],
            "V2_TRUST_OWNER_UID": core["owner_uid"],
            "V2_RECEIPT_READ_TOKEN_FILE": core["receipt_token_path"],
            "V2_RECEIPT_READ_TOKEN_SHA256": trust["receipt_read_token_sha256"],
        },
        "core_primary": {
            "PUBLIC_TRUST_FILE": core["public_trust_path"],
            "PUBLIC_TARGET_ID": core["target_id"],
            "PUBLIC_KEY_SHA256": trust["primary_public_pin_sha256"],
            "RECEIPT_READ_TOKEN_FILE": core["receipt_token_path"],
            "RECEIPT_READ_TOKEN_SHA256": trust["receipt_read_token_sha256"],
        },
        "core_erp_runtime": {
            "V2_CONTROL_FILE": core["erp_v2_control_token_path"],
        },
        "erp_client": {
            "APPROVED_OWNER_ID": core["owner_id"],
            "APPROVED_TARGET_ID": core["target_id"],
            "APPROVED_ROUTE_EPOCH": core["route_epoch"],
            "APPROVED_CONFIG_PATH": plan["guest"]["config_path"],
            "APPROVED_CONTROL_TOKEN_PATH": plan["guest"]["control_token_path"],
            "APPROVED_POST_JOURNAL_PATH": plan["guest"]["post_journal_path"],
            "V2_WSS": "wss://127.0.0.1:18444/api/v1/agentic/erp-channel/v2",
            "V2_TLS_DIR": "/var/lib/abit-erp-agentic-channel-v2",
            "V2_SERVER_CA_FILE": "/var/lib/abit-erp-agentic-channel-v2/server-ca.pem",
            "V2_CLIENT_CERT_FILE": "/var/lib/abit-erp-agentic-channel-v2/client-cert.pem",
            "V2_CLIENT_KEY_FILE": "/var/lib/abit-erp-agentic-channel-v2/client-key.pem",
            "V2_SERVER_CA_SHA256": V2_EVENT_CLIENT_CA_SHA256,
            "V2_CLIENT_CERT_SHA256": V2_EVENT_CLIENT_CERT_SHA256,
            "V2_CLIENT_KEY_SHA256": V2_EVENT_CLIENT_KEY_SHA256,
        },
        "erp_launcher": {
            "APPROVED_OWNER_ID": core["owner_id"],
            "APPROVED_TARGET_ID": core["target_id"],
            "APPROVED_ROUTE_EPOCH": core["route_epoch"],
            "APPROVED_CONFIG_PATH": plan["guest"]["config_path"],
            "APPROVED_CONTROL_TOKEN_PATH": plan["guest"]["control_token_path"],
            "APPROVED_CLIENT_PATH": plan["guest"]["module_path"],
            "V2_WSS": "wss://127.0.0.1:18444/api/v1/agentic/erp-channel/v2",
        },
        "erp_stop": {
            "APPROVED_OWNER_ID": core["owner_id"],
            "APPROVED_ROUTE_EPOCH": core["route_epoch"],
            "V2_UNIT": plan["guest"]["service"],
        },
        "operator_transport": {
            "APPROVED_SSH_CONFIG_SHA256": plan["guest"]["ssh_config_sha256"],
            "APPROVED_SSH_KNOWN_HOSTS_SHA256": plan["guest"]["ssh_known_hosts_sha256"],
            "SSH_OPERATOR_UID": 722237112,
            "SSH_OPERATOR_USER": "jimran@abitcons.com",
            "CORE_WEBUI_ENVFILE": "/etc/abit-ai/orch21-owner-route-v2.env",
        },
    }
    for label, pins in expected.items():
        path = _safe_release_path(repo, V2_SOURCE_PATHS[label])
        for name, value in pins.items():
            actual = _v2_source_literal(path, name)
            if type(actual) is not type(value) or actual != value:
                raise ReleaseBlocked("owner route v2 source pin differs: " + label + "." + name)
    held_proxy = _read_regular(
        _safe_release_path(repo, V2_SOURCE_PATHS["proxy_held"]),
        1024 * 1024).decode("utf-8")
    if (held_proxy.count("return 503;") != 2
            or "proxy_pass" in held_proxy
            or 'if ($ssl_client_verify != "SUCCESS") { return 403; }' not in held_proxy):
        raise ReleaseBlocked("owner route v2 held proxy fallback changed")
    proxy = _read_regular(_safe_release_path(repo, V2_SOURCE_PATHS["proxy"]),
                          1024 * 1024).decode("utf-8")
    event_route = proxy.split("location = /api/v1/agentic/events/v2 {")
    event_body = event_route[1].split("\n}", 1)[0] if len(event_route) == 2 else ""
    receipt_route = proxy.split("location = /api/v1/agentic/events/v2/receipt {")
    receipt_body = receipt_route[1].split("\n}", 1)[0] if len(receipt_route) == 2 else ""
    channel_route = proxy.split("location = /api/v1/agentic/erp-channel/v2 {")
    channel_body = channel_route[1].split("\n}", 1)[0] if len(channel_route) == 2 else ""
    event_required = (
        'if ($request_method != "POST") { return 405; }',
        'if ($ssl_client_verify != "SUCCESS") { return 403; }',
        'client_max_body_size 200000;',
        'proxy_pass_request_headers off;',
        'proxy_pass_request_body on;',
        'proxy_set_header Content-Type $content_type;',
        'proxy_set_header X-ABIT-Timestamp $http_x_abit_timestamp;',
        'proxy_set_header X-ABIT-Event-ID $http_x_abit_event_id;',
        'proxy_set_header X-ABIT-Signature $http_x_abit_signature;',
        'proxy_pass http://127.0.0.1:8891/api/v1/agentic/events/v2;',
    )
    receipt_required = (
        'if ($request_method != "GET") { return 405; }',
        'if ($ssl_client_verify != "SUCCESS") { return 403; }',
        'client_max_body_size 1;',
        'proxy_pass_request_headers off;',
        'proxy_http_version 1.1;',
        'proxy_pass_request_body off;',
        'proxy_set_header Host 127.0.0.1:8891;',
        'proxy_set_header Content-Length "";',
        'proxy_set_header X-ABIT-Timestamp $http_x_abit_timestamp;',
        'proxy_set_header X-ABIT-Event-ID $http_x_abit_event_id;',
        'proxy_set_header X-ABIT-Receipt-Read-Signature $http_x_abit_receipt_read_signature;',
        'proxy_pass http://127.0.0.1:8891/api/v1/agentic/events/v2/receipt$is_args$args;',
    )
    channel_required = (
        'if ($request_method != "GET") { return 405; }',
        'if ($http_upgrade != "websocket") { return 403; }',
        'client_max_body_size 3000000;',
        'proxy_http_version 1.1;',
        'proxy_set_header Upgrade $http_upgrade;',
        'proxy_set_header Connection "upgrade";',
        'proxy_pass http://127.0.0.1:8891/api/v1/agentic/erp-channel/v2;',
    )
    common = ('proxy_request_buffering off;', 'proxy_buffering off;',
              'proxy_cache off;', 'proxy_redirect off;', 'proxy_next_upstream off;')
    if (len(event_route) != 2 or len(receipt_route) != 2 or len(channel_route) != 2
            or "\n}" not in event_route[1] or "\n}" not in receipt_route[1]
            or "\n}" not in channel_route[1]
            or any(event_body.count(item) != 1 for item in (*event_required, *common))
            or any(receipt_body.count(item) != 1 for item in (*receipt_required, *common))
            or any(channel_body.count(item) != 1 for item in (*channel_required, *common))
            or proxy.count("proxy_pass http://127.0.0.1:8891/") != 3
            or "return 503;" in proxy
            or "proxy_intercept_errors on;" in proxy
            or "location ^~ /api/v1/agentic/events/v2/ {\n    return 404;\n}" not in proxy
            or "location ^~ /api/v1/agentic/erp-channel/v2/ {\n    return 404;\n}" not in proxy):
        raise ReleaseBlocked("owner route v2 active proxy lacks exact authenticated routes")
    listener = _read_regular(
        _safe_release_path(repo, V2_SOURCE_PATHS["private_proxy_listener"]),
        1024 * 1024).decode("utf-8")
    listener_required = (
        "listen 127.0.0.1:8892 ssl;",
        "server_name 127.0.0.1 172.19.0.1;",
        "ssl_certificate /run/secrets/orch21-v2-server-cert.pem;",
        "ssl_certificate_key /run/secrets/orch21-v2-server-key.pem;",
        "ssl_client_certificate /run/secrets/orch21-v2-client-ca.pem;",
        "ssl_verify_client optional;",
        "include /etc/nginx/owner-route-v2-proxy-active.conf;",
        "location / { return 404; }",
        "access_log off;",
    )
    if (any(listener.count(item) != 1 for item in listener_required)
            or "listen 0.0.0.0" in listener
            or "listen [::]" in listener
            or "proxy_pass " in listener
            or "ssl_verify_client off;" in listener):
        raise ReleaseBlocked("owner route v2 private TLS listener differs")
    bridge = _safe_release_path(repo, V2_SOURCE_PATHS["guest_bridge_forwarder"])
    for name, value in {
        "LISTEN_HOST": "172.19.0.1", "LISTEN_PORT": 18445,
        "UPSTREAM_HOST": "127.0.0.1", "UPSTREAM_PORT": 18444,
        "MAX_CONNECTIONS": 16, "MAX_BYTES_EACH_DIRECTION": 4 * 1024 * 1024,
    }.items():
        if _v2_source_literal(bridge, name) != value:
            raise ReleaseBlocked("owner route v2 guest bridge pin differs: " + name)
    bridge_text = _read_regular(bridge, 1024 * 1024).decode("utf-8")
    if 'ALLOWED_NETWORK = ipaddress.ip_network("172.19.0.0/16")' not in bridge_text:
        raise ReleaseBlocked("owner route v2 guest bridge network differs")
    bridge_unit = _read_regular(_safe_release_path(
        repo, V2_SOURCE_PATHS["guest_bridge_forwarder_unit"]),
        1024 * 1024).decode("utf-8")
    unit_required = (
        "User=erp-channel-v2", "Group=erp-channel-v2", "Restart=no", "NoNewPrivileges=yes",
        "ProtectSystem=strict", "CapabilityBoundingSet=",
        "ExecStart=/usr/bin/python3 -B /opt/abit-erp-agentic-channel-v2/guest_bridge_forwarder_v2.py",
    )
    if any(bridge_unit.count(item) != 1 for item in unit_required):
        raise ReleaseBlocked("owner route v2 guest bridge unit differs")
    ssh_tunnel_unit = _read_regular(_safe_release_path(
        repo, V2_SOURCE_PATHS["ssh_tunnel_unit"]), 1024 * 1024).decode("utf-8")
    expected_tunnel = (
        "ExecStart=/usr/bin/ssh -F /srv/abit-dev-linux/.orch21-laldin-route/ssh_config "
        "-o ClearAllForwardings=no -o ExitOnForwardFailure=yes -o BatchMode=yes "
        "-o StrictHostKeyChecking=yes -o ServerAliveInterval=15 "
        "-o ServerAliveCountMax=2 -N -T "
        "-R 127.0.0.1:18444:127.0.0.1:8892 orch21-laldin-erp-guest"
    )
    if (ssh_tunnel_unit.splitlines().count(expected_tunnel) != 1
            or ssh_tunnel_unit.splitlines().count("NoNewPrivileges=yes") != 1
            or ssh_tunnel_unit.splitlines().count("User=jimran@abitcons.com") != 1
            or "-L " in ssh_tunnel_unit
            or "-R 0.0.0.0:" in ssh_tunnel_unit):
        raise ReleaseBlocked("owner route v2 reverse SSH tunnel differs")
    client = _safe_release_path(repo, V2_SOURCE_PATHS["erp_client"])
    try:
        literal_strings = {node.value for node in ast.walk(ast.parse(_read_regular(client, 1024 * 1024)))
                           if isinstance(node, ast.Constant) and type(node.value) is str}
    except (OSError, SyntaxError, ValueError) as error:
        raise ReleaseBlocked("owner route v2 guest client protocol source is unavailable") from error
    if ("wss://127.0.0.1:18444/api/v1/agentic/erp-channel/v2" not in literal_strings
            or "/api/v1/agentic/erp-channel/v2" not in literal_strings):
        raise ReleaseBlocked("owner route v2 guest client lacks its fixed WSS identity")
    core_app = _safe_release_path(repo, V2_SOURCE_PATHS["core_app"])
    try:
        core_literals = {node.value for node in ast.walk(
            ast.parse(_read_regular(core_app, 1024 * 1024)))
                         if isinstance(node, ast.Constant) and type(node.value) is str}
    except (OSError, SyntaxError, ValueError) as error:
        raise ReleaseBlocked("owner route v2 Core event source is unavailable") from error
    if ("/events/v2" not in core_literals
            or "/events/v2/receipt" not in core_literals):
        raise ReleaseBlocked("owner route v2 Core source lacks its fixed event/receipt paths")
    gateway = _safe_release_path(repo, V2_SOURCE_PATHS["core_gateway"])
    try:
        gateway_literals = {node.value for node in ast.walk(
            ast.parse(_read_regular(gateway, 1024 * 1024)))
                            if isinstance(node, ast.Constant) and type(node.value) is str}
    except (OSError, SyntaxError, ValueError) as error:
        raise ReleaseBlocked("owner route v2 Core gateway receipt source is unavailable") from error
    if "/events/v2/receipt" not in gateway_literals:
        raise ReleaseBlocked("owner route v2 Core gateway lacks read-only receipt path")
    legacy_client = _safe_release_path(repo, CHANNEL_CLIENT_SOURCE)
    if channel_rpc_digests(client) != channel_rpc_digests(legacy_client):
        raise ReleaseBlocked("owner route v2 guest native RPC allowlists differ from serving v1")
    try:
        rollback_plan = json.loads(_read_regular(
            _safe_release_path(repo, V2_SOURCE_PATHS["erp_rollback_plan"])),
            object_pairs_hook=_unique_object)
    except (OSError, ValueError, TypeError) as error:
        raise ReleaseBlocked("owner route v2 ERP rollback plan is unavailable") from error
    if (rollback_plan.get("schema") != "abit.orch21.owner-route-v2.erp-rollback.v2"
            or rollback_plan.get("action") != "retain_verified_completed_erp"
            or rollback_plan.get("restore_erp_image_roles") != []
            or rollback_plan.get("restore_erp_container_roles") != []
            or set(rollback_plan.get("preserve_erp_container_roles", [])) != V2_ERP_CONTAINER_ROLES
            or rollback_plan.get("require_signed_completed_erp_baseline") is not True
            or rollback_plan.get("erp_stage_rollback_permitted") is not False
            or rollback_plan.get("database_rollback_permitted") is not False
            or rollback_plan.get("preserve_original_stage_journals") is not True
            or rollback_plan.get("preserve_latest_guest_post_journal") is not True
            or rollback_plan.get("restore_older_guest_post_journal_on_uncertain") is not False
            or rollback_plan.get("post_journal_table") != "guest_post_v2"
            or rollback_plan.get("post_journal_phases") !=
               ["prepared", "sent", "confirmed", "uncertain"]):
        raise ReleaseBlocked("owner route v2 ERP rollback would lose native journal rows")
    try:
        operator_contract = json.loads(_read_regular(
            _safe_release_path(repo, V2_SOURCE_PATHS["activation_contract"])),
            object_pairs_hook=_unique_object)
    except (OSError, ValueError, TypeError) as error:
        raise ReleaseBlocked("owner route v2 operator contract is unavailable") from error
    contract_keys = (
        "schema", "status", "activation_sequence", "rollback_sequence",
        "unknown_acknowledgement", "old_primary_stop_allowed",
        "legacy_fallback_allowed", "automatic_replay_allowed",
        "self_signed_qa_or_release_allowed", "signoff_policy", "event_http_proxy",
        "durable_native_request_replay_gate", "bounded_canary_phases",
    )
    if (not _v2_exact(operator_contract, contract_keys)
            or operator_contract["schema"] != "abit.orch21.owner-route-v2.operator-contract.v1"
            or operator_contract["status"] !=
               "held_until_signed_pins_full_operator_adapter_and_receipts"
            or operator_contract["bounded_canary_phases"] != V2_CANARY_PHASE_CONTRACT
            or operator_contract["activation_sequence"] != list(V2_ACTIVATION_SEQUENCE)
            or operator_contract["event_http_proxy"] != V2_EVENT_HTTP_PROXY_CONTRACT
            or operator_contract["durable_native_request_replay_gate"] !=
               "source_reviewed_requires_live_journal_and_reconnect_probe"
            or operator_contract["rollback_sequence"] != list(V2_ROLLBACK_SEQUENCE)
            or operator_contract["unknown_acknowledgement"] !=
               "hold_and_read_original_command_only"
            or any(operator_contract[key] is not False for key in (
                "old_primary_stop_allowed", "legacy_fallback_allowed",
                "automatic_replay_allowed"))
            or operator_contract["self_signed_qa_or_release_allowed"] is not True
            or operator_contract["signoff_policy"] != _v2_signoff_policy(
                manifest, plan["source_sha256"])):
        raise ReleaseBlocked("owner route v2 operator sequence or unknown-outcome hold differs")
    try:
        delegation = json.loads(_read_regular(
            _safe_release_path(repo, V2_SOURCE_PATHS["signoff_delegation"]), 8192),
            object_pairs_hook=_unique_object)
    except (OSError, ValueError, TypeError) as error:
        raise ReleaseBlocked("owner route v2 delegation record is unavailable") from error
    delegation_keys = ("schema", "project", "mode", "operator_id", "evidence_status",
                       "authorized_roles", "independent_human_review_claimed",
                       "runtime_guard_waiver_allowed", "uncertain_operation_replay_allowed",
                       "user_instructions")
    if (not _v2_exact(delegation, delegation_keys)
            or delegation["schema"] != "abit.orch21.owner-delegated-single-operator.v1"
            or delegation["project"] != "ABIT-ORCH-21"
            or delegation["mode"] != operator_contract["signoff_policy"]["mode"]
            or delegation["operator_id"] != DELEGATED_V2_OPERATOR_ID
            or delegation["evidence_status"] !=
               "transcribed_authenticated_chat_instruction_not_external_signature"
            or delegation["authorized_roles"] != [
                "security_review", "production_operations", "erp_deployment",
                "qa_review", "release_approval"]
            or delegation["independent_human_review_claimed"] is not False
            or delegation["runtime_guard_waiver_allowed"] is not False
            or delegation["uncertain_operation_replay_allowed"] is not False
            or type(delegation["user_instructions"]) is not list
            or len(delegation["user_instructions"]) < 2
            or any(type(item) is not str or not item.strip()
                   for item in delegation["user_instructions"])):
        raise ReleaseBlocked("owner route v2 delegation record is incomplete or changed")


def _v2_relay_edge_installed_files(plan: dict) -> dict:
    hashes = plan["source_sha256"]
    route = plan["relay_edge"]
    relay_base = "/srv/abit-dev-linux/relay-runtime/service/agentic-gateway/"
    edge_base = "/opt/abit-dev-linux-mcp/src/agentic-gateway/"
    return {
        route["relay_runtime_path"]: route["relay_candidate_sha256"],
        route["edge_gateway_path"]: route["edge_gateway_candidate_sha256"],
        relay_base + "relay.cjs": hashes["relay_module"],
        relay_base + "route_v2.cjs": hashes["route_verifier"],
        relay_base + "route_config_v2.cjs": hashes["route_config"],
        relay_base + "send_boundary_v2.cjs": hashes["send_boundary"],
        relay_base + "wire.cjs": hashes["wire_module"],
        edge_base + "edge.mjs": hashes["edge_module"],
        edge_base + "route_v2.cjs": hashes["route_verifier"],
        edge_base + "route_config_v2.cjs": hashes["route_config"],
        edge_base + "wire.cjs": hashes["wire_module"],
    }


def _v2_guest_runtime_files(plan: dict) -> dict:
    guest, hashes = plan["guest"], plan["source_sha256"]
    return {
        "module": (guest["module_path"], hashes["erp_client"]),
        "launcher": (guest["launcher_path"], hashes["erp_launcher"]),
        "stop": (guest["stop_path"], hashes["erp_stop"]),
        "unit": (guest["unit_path"], hashes["erp_unit"]),
        "bridge": ("/opt/abit-erp-agentic-channel-v2/guest_bridge_forwarder_v2.py",
                   hashes["guest_bridge_forwarder"]),
        "bridge_unit": (
            "/etc/systemd/system/abit-erp-owner-route-v2-forwarder.service",
            hashes["guest_bridge_forwarder_unit"]),
    }


def _v2_guest_runtime_readback(value: dict, plan: dict) -> bool:
    expected = _v2_guest_runtime_files(plan)
    if not _v2_exact(value, expected):
        return False
    for name, (path, source_sha) in expected.items():
        item = value[name]
        if (not _v2_exact(item, ("path", "sha256", "owner_uid", "mode"))
                or item["path"] != path or item["sha256"] != source_sha
                or type(item["owner_uid"]) is not int or item["owner_uid"] != 0
                or type(item["mode"]) is not int
                or not 0 < item["mode"] <= 0o777 or item["mode"] & 0o022):
            return False
    return True


def verify_v2_release_readbacks(receipts: dict, manifest: dict, *,
                                observed_at_unix: int | None = None) -> None:
    """Bind pre-release topology; a phase journal may supply its historical check time."""
    current = int(time.time()) if observed_at_unix is None else observed_at_unix
    if type(current) is not int or current <= 0 or current > int(time.time()) + 30:
        raise ReleaseBlocked("owner route v2 readback check time differs")
    plan = verify_v2_release_plan(manifest)
    core = receipts.get("operator_recovery", {}).get("owner_route_v2_readback")
    guest = receipts.get("erp_channel_client", {}).get("owner_route_v2_readback")
    erp = receipts.get("erp_dependencies", {}).get("owner_route_v2_readback")
    relay = receipts.get("operator_recovery", {}).get("relay_edge_v2_readback")
    relay_plan = plan["relay_edge"]
    legacy = manifest["erp_channel_client"]
    v1_guard = receipts.get("erp_channel_client", {}).get("legacy_v1_guard_readback")
    v1_runtime = ("/home/frappe/frappe-bench/sites/erp.abit.ai/private/"
                  "agentic-governance/channel-runtime/pm-pickup-1417dc43-20261117-v1")
    expected_v1_guard = {
        "host_guard_path": "/usr/local/libexec/abit-erp-agentic-channel/orch21_v1_candidate_guard.py",
        "host_guard_sha256": plan["source_sha256"]["erp_v1_host_guard"],
        "native_guard_path": v1_runtime + "/native_guard.py",
        "native_guard_sha256": plan["source_sha256"]["erp_v1_native_guard"],
        "runtime_manifest_path": v1_runtime + "/runtime-file-manifest.json",
        "runtime_manifest_sha256": plan["source_sha256"]["erp_v1_runtime_manifest"],
        "runtime_file_count": 206,
        "unit_sha256": legacy["unit_sha256"],
        "backend_container_id": legacy["backend_container_id"],
        "operator_readback_verified": True,
        "full_native_runtime_verified": True,
        "no_legacy_fallback_restored": True,
    }
    if (not _v2_exact(v1_guard, (*expected_v1_guard, "guard_probe_sha256"))
            or any(type(v1_guard[key]) is not type(value) or v1_guard[key] != value
                   for key, value in expected_v1_guard.items())
            or not _v2_hash(v1_guard["guard_probe_sha256"])):
        raise ReleaseBlocked("legacy v1 candidate runtime guard is unproven")
    if (not _v2_exact(relay, (*relay_plan, "relay_running", "edge_running",
                              "relay_process_uid", "edge_process_uid",
                              "relay_mainpid", "edge_mainpid",
                              "relay_env_protocol", "edge_env_protocol",
                              "relay_pin_uid", "edge_pin_uid",
                              "relay_pin_mode", "edge_pin_mode",
                              "edge_secret_uid", "edge_secret_mode",
                              "relay_control_token_uid", "relay_control_token_mode",
                              "relay_control_token_readback_sha256",
                              "edge_secret_readback_sha256",
                              "installed_files", "relay_original_preserved",
                              "edge_original_preserved",
                              "owner_account_binding_verified",
                              "v2_original_receipt_observe_probe_sha256"))
            or any(type(relay[key]) is not type(value) or relay[key] != value
                   for key, value in relay_plan.items())
            or relay["relay_running"] is not True
            or relay["edge_running"] is not True
            or relay["relay_original_preserved"] is not True
            or relay["edge_original_preserved"] is not True
            or relay["owner_account_binding_verified"] is not True
            or any(type(relay[key]) is not int or relay[key] < 2
                   for key in ("relay_mainpid", "edge_mainpid"))
            or any(type(relay[key]) is not int for key in (
                "relay_process_uid", "edge_process_uid", "relay_pin_uid",
                "edge_pin_uid", "edge_secret_uid", "relay_control_token_uid",
                "relay_pin_mode", "edge_pin_mode", "edge_secret_mode",
                "relay_control_token_mode"))
            or any(relay[key] != relay_plan["relay_uid"] for key in (
                "relay_process_uid", "relay_pin_uid", "relay_control_token_uid"))
            or any(relay[key] != relay_plan["edge_uid"] for key in (
                "edge_process_uid", "edge_pin_uid", "edge_secret_uid"))
            or any(relay[key] != 0o600 for key in (
                "relay_pin_mode", "edge_pin_mode", "edge_secret_mode",
                "relay_control_token_mode"))
            or relay["relay_env_protocol"] != "2"
            or relay["edge_env_protocol"] != "2"
            or relay["relay_control_token_readback_sha256"] !=
               plan["core"]["trust"]["relay_control_token_sha256"]
            or relay["edge_secret_readback_sha256"] !=
               plan["core"]["trust"]["edge_secret_sha256"]
            or not _v2_equal(relay["installed_files"],
                             _v2_relay_edge_installed_files(plan))
            or not _v2_hash(relay["v2_original_receipt_observe_probe_sha256"])):
        raise ReleaseBlocked("owner route v2 Relay/Edge installed owner reply path is unproven")
    if (not _v2_exact(core, (*plan["core"], "source_sha256",
                             "lease_preservation_verified", "old_primary_running",
                             "route_held_verified", "held_route_row",
                             "held_prepare_ack_sha256",
                             "private_webui_db_private_verified",
                             "private_webui_db_owner_user_verified",
                             "private_webui_db_distinct_inode_verified",
                             "private_webui_db_dev", "private_webui_db_ino",
                             "old_primary_webui_db_dev",
                             "old_primary_webui_db_ino",
                             "private_webui_db_backup_readback_sha256",
                             "operator_helper_installed_sha256",
                             "provider_connection_verified",
                             "erp_v2_control_token_readback_sha256",
                             "erp_v2_control_parent_path",
                             "erp_v2_control_parent_uid",
                             "erp_v2_control_parent_mode",
                             "erp_v2_control_file_uid",
                             "erp_v2_control_file_mode",
                             "relay_control_token_readback_sha256",
                             "old_project_invisible_verified", "new_ledger_private_verified",
                             "event_route_verified", "event_secret_readback_sha256",
                             "old_primary_pid", "old_primary_start_ticks",
                             "old_primary_cmdline_sha256", "old_primary_observed_at_unix",
                             "old_primary_data_dir", "old_primary_launcher_path",
                             "old_primary_launcher_sha256", "old_primary_unit_sha256",
                             "old_primary_open_ledger_path",
                             "old_primary_ledger_dev_inode_sha256",
                             "old_primary_ledger_dev", "old_primary_ledger_ino",
                             "old_primary_service_pid_verified",
                             "old_primary_pid_stable_during_readback",
                             "old_primary_open_fd_verified",
                             "worker_old_project_recheck_verified",
                             "worker_dormant_held_verified"))
            or any(type(core[key]) is not type(value) or core[key] != value
                   for key, value in plan["core"].items())
            or core["source_sha256"] != plan["source_sha256"]
            or core["lease_preservation_verified"] is not True
            or core["old_primary_running"] is not True
            or core["route_held_verified"] is not True
            or core["provider_connection_verified"] is not True
            or core["private_webui_db_private_verified"] is not True
            or core["private_webui_db_owner_user_verified"] is not True
            or core["private_webui_db_distinct_inode_verified"] is not True
            or any(type(core[key]) is not int or core[key] <= 0 for key in (
                "private_webui_db_dev", "private_webui_db_ino",
                "old_primary_webui_db_dev", "old_primary_webui_db_ino"))
            or (core["private_webui_db_dev"], core["private_webui_db_ino"]) ==
               (core["old_primary_webui_db_dev"], core["old_primary_webui_db_ino"])
            or core["private_webui_db_backup_readback_sha256"] !=
               plan["core"]["private_webui_db_backup_sha256"]
            or core["operator_helper_installed_sha256"] !=
               plan["source_sha256"]["core_operator"]
            or not _v2_route_row(core["held_route_row"], plan["core"], "held",
                                  plan["core"]["held_route_epoch"])
            or not _v2_hash(core["held_prepare_ack_sha256"])
            or core["erp_v2_control_token_readback_sha256"] != plan["guest"]["control_token_sha256"]
            or core["erp_v2_control_parent_path"] != V2_PRIVATE_CORE_DATA_DIR
            or type(core["erp_v2_control_parent_uid"]) is not int
            or core["erp_v2_control_parent_uid"] != plan["core"]["owner_uid"]
            or type(core["erp_v2_control_parent_mode"]) is not int
            or core["erp_v2_control_parent_mode"] != 0o700
            or type(core["erp_v2_control_file_uid"]) is not int
            or core["erp_v2_control_file_uid"] != plan["core"]["owner_uid"]
            or type(core["erp_v2_control_file_mode"]) is not int
            or core["erp_v2_control_file_mode"] != 0o600
            or core["relay_control_token_readback_sha256"] !=
               plan["core"]["trust"]["relay_control_token_sha256"]
            or core["old_project_invisible_verified"] is not True
            or core["new_ledger_private_verified"] is not True
            or core["event_route_verified"] is not True
            or core["event_secret_readback_sha256"] != plan["core"]["event_secret_sha256"]
            or type(core["old_primary_pid"]) is not int or core["old_primary_pid"] < 2
            or core["old_primary_pid"] != plan["core"]["old_primary_identity"]["pid"]
            or type(core["old_primary_start_ticks"]) is not int
            or core["old_primary_start_ticks"] < 1
            or core["old_primary_start_ticks"] !=
               plan["core"]["old_primary_identity"]["start_ticks"]
            or not _v2_hash(core["old_primary_cmdline_sha256"])
            or core["old_primary_cmdline_sha256"] !=
               plan["core"]["old_primary_identity"]["cmdline_sha256"]
            or type(core["old_primary_observed_at_unix"]) is not int
            or not -30 <= current - core["old_primary_observed_at_unix"] <= 300
            or core["old_primary_data_dir"] != str(PurePosixPath(
                plan["core"]["old_ledger_path"]).parent)
            or core["old_primary_launcher_path"] !=
               "/srv/abit-dev-linux/abit-ai/deployment/run-production.py"
            or core["old_primary_launcher_sha256"] != plan["source_sha256"]["core_legacy_launcher"]
            or core["old_primary_launcher_sha256"] !=
               plan["core"]["old_primary_identity"]["launcher_sha256"]
            or core["old_primary_unit_sha256"] != plan["source_sha256"]["core_legacy_unit"]
            or core["old_primary_open_ledger_path"] != plan["core"]["old_ledger_path"]
            or not _v2_hash(core["old_primary_ledger_dev_inode_sha256"])
            or type(core["old_primary_ledger_dev"]) is not int
            or type(core["old_primary_ledger_ino"]) is not int
            or core["old_primary_ledger_dev"] !=
               plan["core"]["old_primary_identity"]["ledger_dev"]
            or core["old_primary_ledger_ino"] !=
               plan["core"]["old_primary_identity"]["ledger_ino"]
            or core["old_primary_ledger_dev_inode_sha256"] != hashlib.sha256(
                canonical_json({"dev": core["old_primary_ledger_dev"],
                                "ino": core["old_primary_ledger_ino"]})).hexdigest()
            or core["old_primary_service_pid_verified"] is not True
            or core["old_primary_pid_stable_during_readback"] is not True
            or core["old_primary_open_fd_verified"] is not True
            or core["worker_old_project_recheck_verified"] is not True
            or core["worker_dormant_held_verified"] is not True):
        raise ReleaseBlocked("owner route v2 signed Core owner/lease readback is missing or changed")
    if (not _v2_exact(guest, (*plan["guest"], "channel_connected",
                              "same_session_binding_verified",
                              "rollback_readback_verified", "uncertain_actions",
                              "proxy_http_denial_verified", "proxy_wss_upgrade_verified",
                              "proxy_test_readback_sha256",
                              "event_http_mtls_verified",
                              "event_http_hmac_rejection_verified",
                              "event_http_exact_post_verified",
                              "event_http_proxy_readback_sha256",
                              "event_receipt_get_mtls_verified",
                              "event_receipt_get_hmac_rejection_verified",
                              "event_receipt_get_exact_found_verified",
                              "event_receipt_get_missing_404_verified",
                              "event_receipt_get_conflict_409_verified",
                              "event_receipt_get_no_post_replay_verified",
                              "event_receipt_get_probe_sha256",
                              "event_tls_client_ca_readback_sha256",
                              "event_tls_client_certificate_readback_sha256",
                              "event_tls_client_key_readback_sha256",
                              "event_tls_client_cert_file_uid",
                              "event_tls_client_key_file_uid",
                              "event_tls_client_cert_file_mode",
                              "event_tls_client_key_file_mode",
                              "event_tls_client_bind_readonly_verified",
                              "event_tls_client_cert_key_match_verified",
                              "event_tls_client_chain_verified",
                              "event_tls_cert_key_probe_sha256",
                              "ssh_config_readback_sha256",
                              "ssh_known_hosts_readback_sha256",
                              "post_journal_private_verified",
                              "service_user_exists_verified",
                              "operator_installed_sha256",
                              "operator_file_uid",
                              "operator_file_mode",
                              "operator_manifest_readback_sha256",
                              "operator_manifest_file_uid",
                              "operator_manifest_file_mode",
                              "journal_state_dir_owner_uid",
                              "journal_state_dir_owner_gid",
                              "journal_state_dir_mode",
                              "post_journal_schema_sha256",
                              "post_journal_backup_readback_sha256",
                              "post_journal_prepared_count",
                              "post_journal_sent_count",
                              "post_journal_confirmed_count",
                              "post_journal_uncertain_count",
                              "runtime_source_readback",
                              "owner_id", "target_id",
                              "route_epoch", "binding_test_sha256"))
            or any(type(guest[key]) is not type(value) or guest[key] != value
                   for key, value in plan["guest"].items())
            or guest["owner_id"] != plan["core"]["owner_id"]
            or guest["target_id"] != plan["core"]["target_id"]
            or type(guest["route_epoch"]) is not int
            or guest["route_epoch"] != plan["core"]["route_epoch"]
            or not _v2_hash(guest["binding_test_sha256"])
            or guest["channel_connected"] is not True
            or guest["same_session_binding_verified"] is not True
            or guest["rollback_readback_verified"] is not True
            or guest["proxy_http_denial_verified"] is not True
            or guest["proxy_wss_upgrade_verified"] is not True
            or guest["event_http_mtls_verified"] is not True
            or guest["event_http_hmac_rejection_verified"] is not True
            or guest["event_http_exact_post_verified"] is not True
            or any(guest[key] is not True for key in (
                "event_receipt_get_mtls_verified",
                "event_receipt_get_hmac_rejection_verified",
                "event_receipt_get_exact_found_verified",
                "event_receipt_get_missing_404_verified",
                "event_receipt_get_conflict_409_verified",
                "event_receipt_get_no_post_replay_verified",
                "event_tls_client_bind_readonly_verified",
                "event_tls_client_cert_key_match_verified",
                "event_tls_client_chain_verified"))
            or not _v2_hash(guest["event_receipt_get_probe_sha256"])
            or not _v2_hash(guest["event_tls_cert_key_probe_sha256"])
            or any(type(guest[key]) is not int or guest[key] != 1000
                   for key in ("event_tls_client_cert_file_uid", "event_tls_client_key_file_uid"))
            or any(type(guest[key]) is not int or guest[key] != 0o600
                   for key in ("event_tls_client_cert_file_mode", "event_tls_client_key_file_mode"))
            or guest["post_journal_private_verified"] is not True
            or not _v2_guest_runtime_readback(
                guest["runtime_source_readback"], plan)
            or guest["service_user_exists_verified"] is not True
            or guest["operator_installed_sha256"] != plan["guest"]["operator_sha256"]
            or type(guest["operator_file_uid"]) is not int
            or guest["operator_file_uid"] != 0
            or type(guest["operator_file_mode"]) is not int
            or guest["operator_file_mode"] != 0o600
            or guest["operator_manifest_readback_sha256"] !=
               plan["guest"]["operator_manifest_sha256"]
            or type(guest["operator_manifest_file_uid"]) is not int
            or guest["operator_manifest_file_uid"] != 0
            or type(guest["operator_manifest_file_mode"]) is not int
            or guest["operator_manifest_file_mode"] != 0o600
            or type(guest["journal_state_dir_owner_uid"]) is not int
            or type(guest["journal_state_dir_owner_gid"]) is not int
            or guest["journal_state_dir_owner_uid"] != plan["guest"]["service_uid"]
            or guest["journal_state_dir_owner_gid"] != plan["guest"]["service_gid"]
            or type(guest["journal_state_dir_mode"]) is not int
            or guest["journal_state_dir_mode"] != 0o700
            or guest["post_journal_schema_sha256"] != V2_GUEST_JOURNAL_SCHEMA_SHA256
            or guest["post_journal_backup_readback_sha256"] !=
               plan["guest"]["post_journal_backup_sha256"]
            or any(type(guest[key]) is not int or guest[key] != 0
                   for key in ("post_journal_prepared_count",
                               "post_journal_sent_count",
                               "post_journal_confirmed_count",
                               "post_journal_uncertain_count"))
            or not _v2_hash(guest["event_http_proxy_readback_sha256"])
            or guest["event_tls_client_ca_readback_sha256"] !=
               plan["guest"]["event_tls_client_ca_sha256"]
            or guest["event_tls_client_certificate_readback_sha256"] !=
               plan["guest"]["event_tls_client_certificate_sha256"]
            or guest["event_tls_client_key_readback_sha256"] !=
               plan["guest"]["event_tls_client_key_sha256"]
            or guest["ssh_config_readback_sha256"] !=
               plan["guest"]["ssh_config_sha256"]
            or guest["ssh_known_hosts_readback_sha256"] !=
               plan["guest"]["ssh_known_hosts_sha256"]
            or not _v2_hash(guest["proxy_test_readback_sha256"])
            or type(guest["uncertain_actions"]) is not int or guest["uncertain_actions"] != 0):
        raise ReleaseBlocked("owner route v2 signed guest client/proxy readback is missing or changed")
    if (not _v2_exact(erp, ("host_id", "site_id", "images", "containers", "site",
                            "three_image_artifacts_verified", "eight_container_readback_verified",
                            "legacy_site_records_preserved", "event_install"))
            or erp["host_id"] != plan["guest"]["host_id"]
            or erp["site_id"] != plan["guest"]["site_id"]
            or canonical_json(erp["images"]) != canonical_json(plan["images"])
            or canonical_json(erp["containers"]) != canonical_json(plan["containers"])
            or canonical_json(erp["site"]) != canonical_json(plan["site"])
            or any(erp[key] is not True for key in (
                "three_image_artifacts_verified", "eight_container_readback_verified",
                "legacy_site_records_preserved"))):
        raise ReleaseBlocked("owner route v2 signed ERP image/container/site readback is missing or changed")
    # The site route must be installed before any Project becomes eligible.
    # An already-created inert Project is accepted only with signed before/after
    # readbacks proving disabled automation, no tasks, and no old work.
    event = erp["event_install"]
    expected_route = {
        "project_id": plan["core"]["event_project_id"],
        "owner_id": plan["core"]["owner_id"],
        "target_id": plan["core"]["target_id"],
        "route_epoch": plan["core"]["route_epoch"],
    }
    event_keys = (
        "project_id", "config_key", "secret_key", "route",
        "secret_sha256", "route_installed_verified", "secret_installed_verified",
        "project_absent_before_install", "project_absent_at_readback",
        "v1_outbox_absent", "outbox_project_route_absent",
        "route_install_readback_sha256",
    )
    if (not _v2_event_project_gate(event, event_keys)
            or event["project_id"] != plan["core"]["event_project_id"]
            or event["config_key"] != "abit_agentic_v2_event_routes"
            or event["secret_key"] != "abit_agentic_v2_event_secret"
            or not _v2_exact(event["route"], expected_route)
            or any(type(event["route"][key]) is not type(value)
                   or event["route"][key] != value
                   for key, value in expected_route.items())
            or event["secret_sha256"] != plan["core"]["event_secret_sha256"]
            or any(event[key] is not True for key in (
                "route_installed_verified", "secret_installed_verified",
                "v1_outbox_absent", "outbox_project_route_absent"))
            or not _v2_hash(event["route_install_readback_sha256"])):
        raise ReleaseBlocked("owner route v2 ERP event route or inert Project proof is missing")
    core_backup = receipts.get("backup", {}).get("core_private_webui_v2")
    if (not _v2_exact(core_backup, (
            "path", "sha256", "restore_probe_sha256", "private_mode",
            "owner_uid", "owner_user_verified", "distinct_old_inode_verified"))
            or not _remote_absolute_path(core_backup["path"])
            or core_backup["sha256"] != plan["core"]["private_webui_db_backup_sha256"]
            or core_backup["restore_probe_sha256"] !=
               plan["core"]["private_webui_db_restore_probe_sha256"]
            or core_backup["private_mode"] != 0o600
            or type(core_backup["private_mode"]) is not int
            or core_backup["owner_uid"] != plan["core"]["owner_uid"]
            or type(core_backup["owner_uid"]) is not int
            or core_backup["owner_user_verified"] is not True
            or core_backup["distinct_old_inode_verified"] is not True):
        raise ReleaseBlocked("owner route v2 private WebUI DB backup/readback is missing")
    try:
        core_backup_sha = _v2_regular_sha256(Path(core_backup["path"]))
    except (OSError, ReleaseBlocked) as error:
        raise ReleaseBlocked("owner route v2 private WebUI DB backup is unavailable") from error
    if core_backup_sha != core_backup["sha256"]:
        raise ReleaseBlocked("owner route v2 private WebUI DB backup bytes changed")
    backup = receipts.get("backup", {}).get("erp_site_v2")
    backup_keys = ("host_id", "site_id", "before_snapshot_sha256",
                   "restore_probe_sha256", "artifacts", "stopped_writer_consistent",
                   "restore_test_passed", "records_preserved")
    artifact_names = ("erp_db", "sites", "private_files", "image_rollback",
                      "service_config", "redis_state", "guest_post_journal")
    if (not _v2_exact(backup, backup_keys)
            or backup["host_id"] != plan["site"]["host_id"]
            or backup["site_id"] != plan["site"]["site_id"]
            or backup["before_snapshot_sha256"] != plan["site"]["before_snapshot_sha256"]
            or backup["restore_probe_sha256"] != plan["site"]["restore_probe_sha256"]
            or any(backup[key] is not True for key in (
                "stopped_writer_consistent", "restore_test_passed", "records_preserved"))
            or not _v2_exact(backup["artifacts"], artifact_names)):
        raise ReleaseBlocked("owner route v2 ERP site backup/restore receipt is missing or changed")
    for name, item in backup["artifacts"].items():
        if (not _v2_exact(item, ("path", "sha256"))
                or not _remote_absolute_path(item["path"])
                or not _v2_hash(item["sha256"])):
            raise ReleaseBlocked("owner route v2 ERP backup artifact is missing or changed: " + name)
        try:
            actual = _v2_regular_sha256(Path(item["path"]))
        except OSError as error:
            raise ReleaseBlocked("owner route v2 ERP backup artifact is missing: " + name) from error
        if actual != item["sha256"]:
            raise ReleaseBlocked("owner route v2 ERP backup artifact changed: " + name)
    if (backup["artifacts"]["guest_post_journal"]["sha256"] !=
            plan["guest"]["post_journal_backup_sha256"]):
        raise ReleaseBlocked("owner route v2 guest post journal backup differs from plan")


def verify_v2_canary(receipt: dict, manifest: dict, required: dict) -> None:
    """Require the saved original result and no duplicate effect for one v2 job."""
    plan = verify_v2_release_plan(manifest)
    core = plan["core"]
    try:
        event_install_sha256 = required["erp_dependencies"]["owner_route_v2_readback"][
            "event_install"]["route_install_readback_sha256"]
    except (KeyError, TypeError):
        raise ReleaseBlocked("owner route v2 canary lacks its earlier ERP event route install receipt") from None
    if not _v2_hash(event_install_sha256):
        raise ReleaseBlocked("owner route v2 canary has no bounded ERP route install digest")
    account_id = required.get("dot_scope", {}).get("account_id")
    if not _v2_hash(account_id):
        raise ReleaseBlocked("owner route v2 canary lacks authenticated original account binding")
    expected = {"owner_id": core["owner_id"], "target_id": core["target_id"],
                "project_id": core["event_project_id"],
                "reply_account_id": account_id,
                "event_route_install_readback_sha256": event_install_sha256,
                "route_epoch": core["route_epoch"],
                "job_id": required["dot_scope"]["job_id"],
                "invocation_id": required["dot_scope"]["invocation_id"],
                "site_id": plan["site"]["site_id"],
                "deployed_app_commit": manifest["native_erp_deployment"]["app_commit"]}
    if (type(receipt) is not dict or any(receipt.get(k) != v for k, v in expected.items())
            or type(receipt.get("route_epoch")) is not int
            or not _v2_name(receipt.get("session_id"))
            or not _v2_name(receipt.get("action_key"))
            or not _v2_name(receipt.get("operation"))
            or any(not _v2_hash(receipt.get(key)) for key in (
                "session_binding_sha256", "packet_sha256", "handoff_sha256",
                "result_sha256", "original_receipt_sha256",
                "model_reply_sha256", "relay_observation_sha256",
                "project_route_pin_sha256", "outbox_route_sha256",
                "outbox_sha256"))
            or type(receipt.get("event_id")) is not str
            or re.fullmatch(r"erp-[a-f0-9]{64}", receipt["event_id"]) is None
            or receipt.get("first_event_project_pin_created") is not True
            or receipt.get("outbox_route_choice_pinned") is not True
            or receipt.get("legacy_v1_event_absent") is not True
            or receipt.get("v2_event_ack_verified") is not True
            or receipt.get("signed_receipt_verified") is not True
            or receipt.get("original_receipt_verified") is not True
            or receipt.get("readback_verified") is not True
            or not _v2_name(receipt.get("reply_root_id"))
            or not _v2_name(receipt.get("reply_message_id"))
            or receipt.get("owner_account_authenticated_verified") is not True
            or receipt.get("relay_v2_original_observation_verified") is not True
            or receipt.get("edge_v2_original_call_verified") is not True
            or receipt.get("same_original_reply_root_verified") is not True
            or type(receipt.get("model_reply_count")) is not int
            or receipt["model_reply_count"] != 1
            or type(receipt.get("additional_send_count")) is not int
            or receipt["additional_send_count"] != 0
            or type(receipt.get("result_count")) is not int or receipt["result_count"] != 1
            or type(receipt.get("duplicate_count")) is not int or receipt["duplicate_count"] != 0):
        raise ReleaseBlocked("owner route v2 canary lacks exact original digest/owner binding or one result")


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


def _v2_completed_erp_baseline(receipt: dict, manifest: dict, *,
                               require_fresh: bool = False, now_unix: int | None = None) -> dict:
    """Consume only the baseline carried by the verified ERP dependency role.

    Signature verification precedes this function in every production caller.
    This does not manufacture a baseline or promote any historical intent.
    """
    plan = verify_v2_release_plan(manifest)
    path = Path(__file__).with_name("completed_erp_baseline.py")
    raw = _read_regular(path, 131072)
    if sha256_bytes(raw) != plan["source_sha256"]["erp_completed_baseline"]:
        raise ReleaseBlocked("completed ERP baseline verifier source differs")
    spec = importlib.util.spec_from_file_location("orch21_completed_erp_baseline", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if sha256_file(path) != plan["source_sha256"]["erp_completed_baseline"]:
        raise ReleaseBlocked("completed ERP baseline verifier changed during load")
    try:
        baseline = module.validate(
            receipt.get("completed_erp_baseline"), release_id=manifest["release_id"],
            erp_stage_release_id=plan["guest"]["erp_stage_release_id"],
            site_id=manifest["native_erp_site_id"],
            deployed_app_commit=manifest["native_erp_deployment"]["app_commit"],
            guest_manifest_sha256=plan["guest"]["operator_manifest_sha256"],
            guest_operator_sha256=plan["guest"]["operator_sha256"],
            source_sha256=plan["source_sha256"], require_fresh=require_fresh, now=now_unix)
        if baseline["baseline_sha256"] != plan["guest"]["completed_erp_baseline_sha256"]:
            raise ReleaseBlocked("completed ERP baseline differs from signed release plan")
        return baseline
    except (ValueError, TypeError, KeyError, RuntimeError) as error:
        raise ReleaseBlocked("signed completed ERP baseline is incomplete or changed: "
                             + str(error)) from error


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


def verify_v2_signoff_receipt(kind: str, receipt: dict, policy: dict) -> None:
    """Disclose a delegated single operator without claiming human independence.

    The historical independent_review receipt filename is retained for release
    compatibility; its signed v2 contents must say exactly who reviewed it.
    """
    operator = policy["operator_id"]
    delegation_hash = policy["delegation_source_sha256"]
    if kind == "independent_review":
        if (receipt.get("review_mode") != policy["mode"]
                or receipt.get("reviewer_id") != operator
                or receipt.get("implementer_id") != operator
                or receipt.get("delegation_source_sha256") != delegation_hash
                or receipt.get("independent_human_review_claimed") is not False):
            raise ValueError("v2 operator review does not disclose the delegated single signer")
    elif kind == "qa":
        if (receipt.get("signoff_mode") != policy["mode"]
                or receipt.get("qa_operator_id") != operator
                or receipt.get("delegation_source_sha256") != delegation_hash
                or receipt.get("independent_human_review_claimed") is not False):
            raise ValueError("v2 QA does not disclose the delegated single signer")
    elif kind == "release_approval":
        if (receipt.get("signoff_mode") != policy["mode"]
                or receipt.get("approved_by") != operator
                or receipt.get("delegation_source_sha256") != delegation_hash
                or receipt.get("independent_human_review_claimed") is not False):
            raise ValueError("v2 approval does not disclose the delegated single signer")


def _verify_required_receipts(manifest: dict, digest: str, receipts_dir: Path,
                              trust_dir: Path, commit: str) -> tuple[dict, list[str]]:
    """The original path always requires every pre-release role, including actual jobs."""
    return _verify_receipt_set(manifest, digest, receipts_dir, trust_dir, commit,
                               kinds=tuple(REQUIRED_RECEIPTS))


def _verify_receipt_set(manifest: dict, digest: str, receipts_dir: Path,
                        trust_dir: Path, commit: str, *, kinds: tuple,
                        filename_prefix: str = "") -> tuple[dict, list[str]]:
    """Recheck the exact signed approval set without revisiting live preimages."""
    blockers = []
    receipts = {}
    verified_envelope_sha256 = {}
    delegated_policy = None
    if (manifest.get("execution_architecture") or {}).get("owner_route_protocol") == 2:
        delegated_policy = _v2_signoff_policy(
            manifest, manifest["owner_route_v2"]["source_sha256"])
    if not kinds or len(set(kinds)) != len(kinds) or any(kind not in REQUIRED_RECEIPTS for kind in kinds):
        raise ReleaseBlocked("release receipt selection is invalid")
    if filename_prefix not in ("", manifest["release_id"] + ".v2-preparation."):
        raise ReleaseBlocked("release receipt filename prefix is invalid")
    for kind in kinds:
        path = receipts_dir / (filename_prefix + kind + ".json")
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
                if delegated_policy is not None:
                    verify_v2_signoff_receipt(kind, receipt, delegated_policy)
                elif (not receipt.get("reviewer_id")
                      or receipt.get("reviewer_id") == receipt.get("implementer_id")):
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
                if delegated_policy is not None:
                    _v2_completed_erp_baseline(receipt, manifest)
            elif kind == "erp_channel_client":
                verify_erp_channel_client_readback(receipt, manifest)
            elif kind == "qa":
                if receipt.get("decision") != "ACCEPTED" or not re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("artifact_sha256", ""))):
                    raise ValueError("QA must accept the exact artifact")
                if delegated_policy is not None:
                    verify_v2_signoff_receipt(kind, receipt, delegated_policy)
            elif kind == "release_approval":
                if not receipt.get("approved_by") or not receipt.get("approved_at"):
                    raise ValueError("release approval must identify the approver and timestamp")
                if delegated_policy is not None:
                    verify_v2_signoff_receipt(kind, receipt, delegated_policy)
                expected_evidence = set(kinds) - {"release_approval"}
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



def prepare_v2_runtime(manifest_path: Path, expected_sha256: str, receipts_dir: Path,
                       trust_dir: Path, source_root: Path, *,
                       guest_manifest_copy: Path, guest_journal_backup: Path) -> dict:
    """One separately authorized preparation of the fixed private runtime.

    This intentionally precedes final activation-adapter binding: no installed
    canary policy or active five-service set exists until preparation succeeds.
    Its own eight signed roles, purpose-specific approval and exact live
    preimages are mandatory. No release acceptance is implied.
    """
    manifest, _ = load_manifest(manifest_path, expected_sha256)
    verify_source_identity(manifest, source_root)
    verify_v2_release_sources(manifest, source_root)
    path = Path(__file__).with_name("v2_preparation.py")
    raw = _read_regular(path, 131072)
    expected = manifest["owner_route_v2"]["source_sha256"]["canary_preparation"]
    if sha256_bytes(raw) != expected:
        raise ReleaseBlocked("signed v2 preparation source differs")
    spec = importlib.util.spec_from_file_location("orch21_v2_preparation", path)
    if spec is None or spec.loader is None:
        raise ReleaseBlocked("signed v2 preparation is unavailable")
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    if sha256_file(path) != expected:
        raise ReleaseBlocked("signed v2 preparation changed during load")
    return module.prepare(
        SimpleNamespace(**globals()), manifest_path, expected_sha256, receipts_dir,
        trust_dir, source_root, guest_manifest_copy=guest_manifest_copy,
        guest_journal_backup=guest_journal_backup)


def _v2_canary_controller(manifest):
    """Load the explicit phased path only from its reviewed source digest."""
    plan = verify_v2_release_plan(manifest)
    path = Path(__file__).with_name("v2_canary_release.py")
    raw = _read_regular(path, 131072)
    if sha256_bytes(raw) != plan["source_sha256"]["canary_controller"]:
        raise ReleaseBlocked("signed canary controller source differs")
    spec = importlib.util.spec_from_file_location("orch21_canary_release", path)
    if spec is None or spec.loader is None:
        raise ReleaseBlocked("signed canary controller is unavailable")
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    if sha256_file(path) != plan["source_sha256"]["canary_controller"]:
        raise ReleaseBlocked("signed canary controller changed during load")
    return module


def _v2_canary_evidence(manifest, digest, receipts_dir, trust_dir, source_root,
                        commit, *, phase):
    return _v2_canary_controller(manifest).evidence(
        SimpleNamespace(**globals()), manifest, digest, receipts_dir, trust_dir,
        source_root, commit, phase=phase)


def prepare_v2_canary_execution(manifest_path, expected_sha256, receipts_dir,
                                trust_dir, source_root, *, actions):
    """Install one signed real-Task execution permit; never create or Start a Task."""
    if APPROVED_V2_ACTIVATION is None or actions is not APPROVED_V2_ACTIVATION:
        raise ReleaseBlocked("approved separate owner-route v2 adapter is unavailable")
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    commit = verify_source_identity(manifest, source_root)
    verify_v2_release_sources(manifest, source_root)
    context = _v2_canary_evidence(
        manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="execution")
    expected = _v2_deployed_identity(manifest, digest, commit)
    if (not _v2_equal(actions.read_deployed_v2_identity(), expected)
            or not _v2_equal(actions.read_old_primary_identity(), expected["old_primary_identity"])):
        raise ReleaseBlocked("signed canary execution runtime identity differs")
    # Recheck short-lived signatures after the complete live ERP readback.
    context = _v2_canary_evidence(
        manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="execution")
    result = _v2_canary_controller(manifest).install_phase(
        SimpleNamespace(**globals()), context, actions)
    return {**result, "release_id": manifest["release_id"], "commit": commit,
            "manifest_sha256": digest, "task_id": context["permit"].data["task"]["task_id"],
            "original_invocation_started": False, "production_accepted": False}


def preflight(manifest_path: Path, expected_sha256: str, receipts_dir: Path, public_key_path: Path,
              source_root: Path, *, check_services: bool = True,
              canary_phase: str | None = None) -> dict:
    blockers = []
    try:
        manifest, digest = load_manifest(manifest_path, expected_sha256)
        commit = verify_source_identity(manifest, source_root)
        verify_erp_channel_client_source(manifest, source_root)
        if (manifest.get("execution_architecture") or {}).get("owner_route_protocol") == 2:
            verify_v2_release_sources(manifest, source_root)
        else:
            ManifestFileApplier(manifest, source_root, manifest_path.parent).validate_plan()
    except Exception as error:
        return {"ready": False, "manifest_sha256": None, "blockers": [str(error)]}
    if canary_phase is not None:
        try:
            if canary_phase != "enrollment":
                raise ReleaseBlocked("canary preflight supports enrollment only")
            context = _v2_canary_evidence(
                manifest, digest, receipts_dir, public_key_path, source_root, commit,
                phase=canary_phase)
            receipts, receipt_blockers = context["required"], []
        except Exception as error:
            receipts, receipt_blockers = {}, [str(error)]
    else:
        receipts, receipt_blockers = _verify_required_receipts(
            manifest, digest, receipts_dir, public_key_path, commit)
    blockers.extend(receipt_blockers)
    if (manifest.get("execution_architecture") or {}).get("owner_route_protocol") == 2:
        try:
            verify_v2_release_readbacks(receipts, manifest)
            if "operator_recovery" in receipts:
                _v2_verify_prepare_ack(receipts_dir, public_key_path,
                                       manifest, digest, commit,
                                       receipts["operator_recovery"])
        except Exception as error:
            blockers.append(str(error))
    if "erp_dependencies" in receipts:
        try:
            verify_erp_governance_worker_freshness(receipts["erp_dependencies"])
            if (manifest.get("execution_architecture") or {}).get("owner_route_protocol") == 2:
                _v2_completed_erp_baseline(
                    receipts["erp_dependencies"], manifest, require_fresh=True)
        except Exception as error:
            blockers.append(str(error))
    protocol_v2 = (manifest.get("execution_architecture") or {}).get(
        "owner_route_protocol") == 2
    if protocol_v2:
        if APPROVED_V2_ACTIVATION is None:
            blockers.append("approved separate owner-route v2 activation/rollback adapter is unavailable")
    elif APPROVED_CORE_ACTIVATION is None:
        blockers.append("approved authenticated Core-only activation adapter is unavailable")
    if check_services:
        core_services = (CORE_SERVICE,) + PROTECTED_SERVICES
        if protocol_v2:
            core_services += ("abit-ai-owner-route-v2.service", "abit-ai-owner-worker-v2.service")
        for service in core_services:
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
    if (manifest.get("execution_architecture") or {}).get("owner_route_protocol") == 2:
        raise ReleaseBlocked("owner route v2 acceptance requires a separate side-by-side deployment journal and adapter")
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


def _v2_equal(actual, expected) -> bool:
    try:
        return canonical_json(actual) == canonical_json(expected)
    except (TypeError, ValueError):
        return False


def _v2_prepare_command(manifest: dict, digest: str, commit: str,
                        operator_id: str, maintenance_epoch: int) -> dict:
    """One original CAS creates the held route in the empty private ledger."""
    core = verify_v2_release_plan(manifest)["core"]
    if core["held_route_epoch"] != 1:
        raise ReleaseBlocked("new owner route must be prepared at epoch zero")
    route = {
        "owner": core["owner_id"],
        "connection_hash": core["connection_hash"],
        "target_id": core["target_id"],
        "key_sha256": core["trust"]["signing_public_sha256"],
        "state": "held", "expected_epoch": 0,
    }
    identity = {"release_id": manifest["release_id"], "manifest_sha256": digest,
                "commit": commit, "operator_id": operator_id,
                "maintenance_epoch": maintenance_epoch, "route": route}
    route["command_id"] = "orch21-v2-prepare-" + sha256_bytes(canonical_json(identity))
    return {"schema": "abit.orch21.owner-route-v2.operator-command.v1", **identity}


def _v2_enable_command(manifest: dict, digest: str, commit: str,
                       operator_id: str, maintenance_epoch: int) -> dict:
    plan = verify_v2_release_plan(manifest)
    core = plan["core"]
    route = {
        "owner": core["owner_id"],
        "connection_hash": core["connection_hash"],
        "target_id": core["target_id"],
        "key_sha256": core["trust"]["signing_public_sha256"],
        "state": "enabled",
        "expected_epoch": core["held_route_epoch"],
    }
    identity = {"release_id": manifest["release_id"], "manifest_sha256": digest,
                "commit": commit, "operator_id": operator_id,
                "maintenance_epoch": maintenance_epoch, "route": route}
    route["command_id"] = "orch21-v2-" + sha256_bytes(canonical_json(identity))
    return {"schema": "abit.orch21.owner-route-v2.operator-command.v1", **identity}


def _v2_guest_journal_baseline(guest: dict, signed_guest: dict) -> dict:
    return {
        "path": guest["post_journal_path"],
        "private_verified": True,
        "schema_sha256": signed_guest["post_journal_schema_sha256"],
        "backup_readback_sha256": guest["post_journal_backup_sha256"],
        "prepared_count": 0, "sent_count": 0,
        "confirmed_count": 0, "uncertain_count": 0,
    }


def _v2_private_webui_db_state(core: dict, signed_core: dict) -> dict:
    return {
        "path": core["private_webui_db_path"],
        "old_primary_path": core["old_primary_webui_db_path"],
        "owner_uid": core["owner_uid"], "mode": 0o600,
        "private_dev": signed_core["private_webui_db_dev"],
        "private_ino": signed_core["private_webui_db_ino"],
        "old_primary_dev": signed_core["old_primary_webui_db_dev"],
        "old_primary_ino": signed_core["old_primary_webui_db_ino"],
        "owner_user_verified": True, "distinct_inode_verified": True,
        "backup_sha256": core["private_webui_db_backup_sha256"],
    }


def _v2_deployed_identity(manifest: dict, digest: str, commit: str) -> dict:
    plan = verify_v2_release_plan(manifest)
    core, guest = plan["core"], plan["guest"]
    return {
        "release_id": manifest["release_id"], "manifest_sha256": digest,
        "commit": commit,
        "owner_route": {
            "owner": core["owner_id"], "connection_hash": core["connection_hash"],
            "target_id": core["target_id"],
            "key_sha256": core["trust"]["signing_public_sha256"],
            "epoch": core["route_epoch"], "state": "enabled",
        },
        "old_primary_identity": core["old_primary_identity"],
        "private_webui_db_path": core["private_webui_db_path"],
        "private_webui_db_backup_sha256": core["private_webui_db_backup_sha256"],
        "primary_running": True, "legacy_channel_running": True,
        "core_service": core["service"], "core_worker_service": core["worker_service"],
        "guest_service": guest["service"], "guest_post_journal_path": guest["post_journal_path"],
        "erp_app_commit": manifest["native_erp_deployment"]["app_commit"],
        "erp_app_tree": manifest["native_erp_deployment"]["app_tree"],
        "source_sha256": plan["source_sha256"],
        "images": plan["images"], "containers": plan["containers"],
        "site": plan["site"],
    }


def _v2_verify_command_ack(receipts_dir: Path, trust_dir: Path, manifest: dict,
                           digest: str, commit: str, command: dict,
                           resulting_route: dict, *, phase: str) -> str:
    ack_path = receipts_dir / (manifest["release_id"] + ".v2-" + phase + ".json")
    ack, ack_sha = verify_signed_receipt(
        ack_path, _trusted_key(trust_dir, "operator_recovery"),
        kind="operator_recovery", manifest_sha256=digest, commit=commit,
        include_envelope_sha256=True)
    expected_ack = {
        "schema": "abit.dot-only.release-receipt.v1",
        "kind": "operator_recovery", "status": "accepted",
        "manifest_sha256": digest, "commit": commit,
        "release_id": manifest["release_id"],
        "attestation_type": "v2_owner_route_" + phase + "_ack",
        "command_sha256": sha256_bytes(canonical_json(command)),
        "command_id": command["route"]["command_id"],
        "resulting_route": resulting_route,
        "original_request_replayed": False,
    }
    if not _v2_equal(ack, expected_ack):
        raise ReleaseBlocked("owner route v2 signed " + phase + " acknowledgement changed")
    return ack_sha


def _v2_verify_prepare_ack(receipts_dir: Path, trust_dir: Path,
                           manifest: dict, digest: str, commit: str,
                           operator: dict) -> str:
    """Bind the first held-route CAS to its signed source readback."""
    core = verify_v2_release_plan(manifest)["core"]
    operator_id, maintenance_epoch = operator_binding(operator)
    command = _v2_prepare_command(
        manifest, digest, commit, operator_id, maintenance_epoch)
    held_row = {
        "owner": core["owner_id"], "connection_hash": core["connection_hash"],
        "target_id": core["target_id"],
        "key_sha256": core["trust"]["signing_public_sha256"],
        "epoch": core["held_route_epoch"], "state": "held",
    }
    try:
        ack_sha = _v2_verify_command_ack(
            receipts_dir, trust_dir, manifest, digest, commit, command,
            held_row, phase="prepare")
    except Exception as error:
        raise ReleaseBlocked("owner route v2 held prepare acknowledgement is unavailable") from error
    signed_core = operator.get("owner_route_v2_readback")
    if (type(signed_core) is not dict
            or signed_core.get("held_prepare_ack_sha256") != ack_sha):
        raise ReleaseBlocked("owner route v2 held prepare acknowledgement differs")
    return ack_sha


def apply_v2_release(manifest_path: Path, expected_sha256: str, receipts_dir: Path,
                     trust_dir: Path, source_root: Path, *, actions,
                     check_services: bool = True, bounded_canary: bool = False) -> dict:
    """Enable only the already staged private owner route under one exact CAS.

    The approved action transport must make one Core operator_cas call using
    command["route"] and write its signed acknowledgement to the fixed path.
    Unknown outcomes hold the journal. This never invokes legacy stop/start,
    installs ERP images, creates a Project, or replays a native POST.
    """
    if APPROVED_V2_ACTIVATION is None or actions is not APPROVED_V2_ACTIVATION:
        raise ReleaseBlocked("approved separate owner-route v2 activation/rollback adapter is unavailable")
    result = preflight(manifest_path, expected_sha256, receipts_dir, trust_dir,
                       source_root, check_services=check_services,
                       canary_phase="enrollment" if bounded_canary else None)
    if not result["ready"]:
        raise ReleaseBlocked("release preflight blocked: " + "; ".join(result["blockers"]))
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    plan = verify_v2_release_plan(manifest)
    commit = verify_source_identity(manifest, source_root)
    if commit != result["commit"]:
        raise ReleaseBlocked("owner route v2 source changed after preflight")
    verify_v2_release_sources(manifest, source_root)
    canary_context = None
    if bounded_canary:
        canary_context = _v2_canary_evidence(
            manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="enrollment")
        required, blockers = canary_context["required"], []
    else:
        required, blockers = _verify_required_receipts(
            manifest, digest, receipts_dir, trust_dir, commit)
    if blockers:
        raise ReleaseBlocked("owner route v2 signed evidence changed: " + "; ".join(blockers))
    verify_v2_release_readbacks(required, manifest)
    operator = required["operator_recovery"]
    _v2_verify_prepare_ack(
        receipts_dir, trust_dir, manifest, digest, commit, operator)
    if operator.get("release_id") != manifest["release_id"]:
        raise ReleaseBlocked("owner route v2 operator release ID changed")
    operator_id, maintenance_epoch = operator_binding(operator)
    core, guest = plan["core"], plan["guest"]
    signed_guest = required["erp_channel_client"]["owner_route_v2_readback"]
    signed_core = required["operator_recovery"]["owner_route_v2_readback"]
    expected_journal = _v2_guest_journal_baseline(guest, signed_guest)
    expected_private_db = _v2_private_webui_db_state(core, signed_core)
    if (not _v2_equal(actions.read_old_primary_identity(), core["old_primary_identity"])
            or not _v2_equal(actions.read_private_webui_db(), expected_private_db)
            or not _v2_route_row(actions.read_owner_route(), core, "held",
                                  core["held_route_epoch"])
            or not _v2_equal(actions.read_guest_post_journal(), expected_journal)):
        raise ReleaseBlocked("owner route v2 prepared primary/route/guest journal drift")
    ready_services = {
        core["service"]: "active", core["worker_service"]: "active",
        "abit-ai-owner-route-v2-ssh-tunnel.service": "active",
        guest["service"]: "active",
        "abit-erp-owner-route-v2-forwarder.service": "active",
    }
    if not _v2_equal(actions.read_new_v2_services(), ready_services):
        raise ReleaseBlocked("owner route v2 services are not all active before CAS")
    completed_baseline = _v2_completed_erp_baseline(
        required["erp_dependencies"], manifest, require_fresh=True)
    if actions.read_completed_erp_baseline(v2_state="active") != completed_baseline["baseline_sha256"]:
        raise ReleaseBlocked("completed ERP live baseline changed before route CAS")
    _v2_completed_erp_baseline(required["erp_dependencies"], manifest, require_fresh=True)
    if (not _v2_equal(actions.read_old_primary_identity(), core["old_primary_identity"])
            or not _v2_route_row(actions.read_owner_route(), core, "held", core["held_route_epoch"])
            or not _v2_equal(actions.read_new_v2_services(), ready_services)):
        raise ReleaseBlocked("owner route v2 identity changed during completed ERP readback")
    if bounded_canary:
        # No job receipt is waived: this separate approval authorizes only
        # enrollment with zero possible invocations. Actual jobs gate acceptance.
        canary_context = _v2_canary_evidence(
            manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="enrollment")
        canary = _v2_canary_controller(manifest)
        canary.install_phase(SimpleNamespace(**globals()), canary_context, actions)
        canary_context = _v2_canary_evidence(
            manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="enrollment")
        canary.verify_live_policy(SimpleNamespace(**globals()), canary_context, actions)
    command = _v2_enable_command(manifest, digest, commit, operator_id, maintenance_epoch)
    command_id = command["route"]["command_id"]
    journal = ReleaseJournal(
        receipts_dir / (manifest["release_id"] + ".v2-activation.journal.jsonl"),
        digest, commit, manifest["release_id"])
    try:
        journal.record("v2_prepared_verified",
                       held_epoch=core["held_route_epoch"],
                       final_epoch=core["route_epoch"],
                       old_primary_identity_sha256=sha256_bytes(
                           canonical_json(core["old_primary_identity"])),
                       guest_journal_backup_sha256=guest["post_journal_backup_sha256"])
        journal.record("v2_enable_intent", command_id=command_id,
                       command_sha256=sha256_bytes(canonical_json(command)))
        if actions.enable_owner_route(command) is not True:
            raise ReleaseBlocked("owner route v2 enable was not acknowledged")
        expected_row = _v2_deployed_identity(manifest, digest, commit)["owner_route"]
        ack_sha = _v2_verify_command_ack(
            receipts_dir, trust_dir, manifest, digest, commit,
            command, expected_row, phase="enable")
        journal.record("v2_enable_ack_verified", command_id=command_id,
                       signed_envelope_sha256=ack_sha)
        if (not _v2_route_row(actions.read_owner_route(), core, "enabled",
                              core["route_epoch"])
                or not _v2_equal(actions.read_old_primary_identity(),
                                 core["old_primary_identity"])
                or not _v2_equal(actions.read_private_webui_db(), expected_private_db)
                or not _v2_equal(actions.read_guest_post_journal(), expected_journal)):
            raise ReleaseBlocked("owner route v2 post-CAS primary/route/guest journal drift")
        deployed = actions.read_deployed_v2_identity()
        expected_deployed = _v2_deployed_identity(manifest, digest, commit)
        if not _v2_equal(deployed, expected_deployed):
            raise ReleaseBlocked("owner route v2 deployed identity is incomplete or changed")
        journal.record("v2_deployment_verified",
                       identity_sha256=sha256_bytes(canonical_json(deployed)))
        journal.record("v2_deployed_pending_canary", command_id=command_id)
        return {"release_id": manifest["release_id"], "commit": commit,
                "manifest_sha256": digest, "route_epoch": core["route_epoch"],
                "journal": str(journal.path), "acceptance_pending": True,
                "bounded_canary": bounded_canary, "production_accepted": False}
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise ReleaseBlocked(
            "owner route v2 outcome held for approved operator reconciliation; "
            "no command or native request was replayed; journal=" + str(journal.path)) from error
    finally:
        journal.close()


def verify_v2_activation_journal(path: Path, receipts_dir: Path, trust_dir: Path,
                                 manifest: dict, digest: str, commit: str,
                                 operator: dict) -> str:
    """Accept only the one fully acknowledged enable command, never an unknown."""
    plan = verify_v2_release_plan(manifest)
    core, guest = plan["core"], plan["guest"]
    operator_id, maintenance_epoch = operator_binding(operator)
    command = _v2_enable_command(manifest, digest, commit, operator_id, maintenance_epoch)
    command_id = command["route"]["command_id"]
    ack_sha = _v2_verify_command_ack(
        receipts_dir, trust_dir, manifest, digest, commit, command,
        _v2_deployed_identity(manifest, digest, commit)["owner_route"],
        phase="enable")
    raw = _read_release_journal(path)
    expected = [
        ("opened", {"manifest_sha256": digest, "commit": commit,
                    "release_id": manifest["release_id"]}),
        ("v2_prepared_verified", {
            "held_epoch": core["held_route_epoch"], "final_epoch": core["route_epoch"],
            "old_primary_identity_sha256": sha256_bytes(
                canonical_json(core["old_primary_identity"])),
            "guest_journal_backup_sha256": guest["post_journal_backup_sha256"],
        }),
        ("v2_enable_intent", {
            "command_id": command_id,
            "command_sha256": sha256_bytes(canonical_json(command)),
        }),
        ("v2_enable_ack_verified", {
            "command_id": command_id, "signed_envelope_sha256": ack_sha,
        }),
        ("v2_deployment_verified", {
            "identity_sha256": sha256_bytes(canonical_json(
                _v2_deployed_identity(manifest, digest, commit))),
        }),
        ("v2_deployed_pending_canary", {"command_id": command_id}),
    ]
    lines = raw.splitlines()
    if len(lines) != len(expected):
        raise ReleaseBlocked("owner route v2 activation journal has unknown or incomplete outcome")
    try:
        entries = [json.loads(line, object_pairs_hook=_unique_object) for line in lines]
    except (UnicodeDecodeError, ValueError) as error:
        raise ReleaseBlocked("owner route v2 activation journal is invalid") from error
    for entry, (phase, fields) in zip(entries, expected):
        if (type(entry) is not dict or entry.get("phase") != phase
                or type(entry.get("at_ns")) is not int or entry["at_ns"] <= 0
                or not _v2_equal(
                    {key: value for key, value in entry.items() if key != "at_ns"},
                    {"phase": phase, **fields})):
            raise ReleaseBlocked("owner route v2 activation journal differs: " + phase)
    return sha256_bytes(raw)



def verify_v2_acceptance(manifest_path: Path, expected_sha256: str,
                         receipts_dir: Path, trust_dir: Path,
                         source_root: Path, *, actions, bounded_canary: bool = False) -> dict:
    """Read exact deployed v2 state and signed original-result evidence.

    This is read-only. The activation journal must describe one fully
    acknowledged Core CAS; a held or unknown outcome is never acceptance.
    """
    if APPROVED_V2_ACTIVATION is None or actions is not APPROVED_V2_ACTIVATION:
        raise ReleaseBlocked("approved separate owner-route v2 activation/rollback adapter is unavailable")
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    plan = verify_v2_release_plan(manifest)
    commit = verify_source_identity(manifest, source_root)
    verify_v2_release_sources(manifest, source_root)
    canary_context = None
    if bounded_canary:
        canary_context = _v2_canary_evidence(
            manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="acceptance")
        required, blockers = canary_context["required"], []
    else:
        required, blockers = _verify_required_receipts(
            manifest, digest, receipts_dir, trust_dir, commit)
    if blockers:
        raise ReleaseBlocked("owner route v2 signed release evidence is incomplete: "
                             + "; ".join(blockers))
    if not bounded_canary:
        verify_v2_release_readbacks(required, manifest)
    operator = required["operator_recovery"]
    _v2_verify_prepare_ack(
        receipts_dir, trust_dir, manifest, digest, commit, operator)
    owner, epoch = operator_binding(operator)
    activation_path = receipts_dir / (
        manifest["release_id"] + ".v2-activation.journal.jsonl")
    activation_sha = verify_v2_activation_journal(
        activation_path, receipts_dir, trust_dir, manifest, digest, commit, operator)
    expected_identity = _v2_deployed_identity(manifest, digest, commit)
    core = plan["core"]
    signed_core = required["operator_recovery"]["owner_route_v2_readback"]
    if (not _v2_equal(actions.read_deployed_v2_identity(), expected_identity)
            or not _v2_equal(actions.read_owner_route(), expected_identity["owner_route"])
            or not _v2_equal(actions.read_old_primary_identity(),
                             core["old_primary_identity"])
            or not _v2_equal(actions.read_private_webui_db(),
                             _v2_private_webui_db_state(core, signed_core))):
        raise ReleaseBlocked("owner route v2 live deployed identity differs")
    try:
        deployment = verify_signed_receipt(
            receipts_dir / "operator_deployment.json",
            _trusted_key(trust_dir, "operator_recovery"),
            kind="operator_recovery", manifest_sha256=digest, commit=commit)
    except Exception as error:
        raise ReleaseBlocked("owner route v2 signed deployment journal receipt is unavailable") from error
    expected_deployment = {
        "schema": "abit.dot-only.release-receipt.v1",
        "kind": "operator_recovery", "status": "accepted",
        "manifest_sha256": digest, "commit": commit,
        "release_id": manifest["release_id"], "owner_id": owner,
        "maintenance_epoch": epoch,
        "attestation_type": "v2_activation_journal",
        "deployed_commit": commit,
        "activation_journal_sha256": activation_sha,
        "original_request_replayed": False,
    }
    if not _v2_equal(deployment, expected_deployment):
        raise ReleaseBlocked("owner route v2 signed deployment journal digest differs")
    try:
        erp = verify_signed_receipt(
            receipts_dir / "erp_readback.json",
            _trusted_key(trust_dir, "erp_readback"),
            kind="erp_readback", manifest_sha256=digest, commit=commit)
        successor = verify_signed_receipt(
            receipts_dir / "successor.json",
            _trusted_key(trust_dir, "successor"),
            kind="successor", manifest_sha256=digest, commit=commit)
    except Exception as error:
        raise ReleaseBlocked("owner route v2 signed post-release evidence is unavailable") from error
    for kind, receipt in (("erp_readback", erp), ("successor", successor)):
        if (receipt.get("release_id") != manifest["release_id"]
                or receipt.get("deployed_commit") != commit
                or receipt.get("activation_journal_sha256") != activation_sha
                or receipt.get("original_request_replayed") is not False):
            raise ReleaseBlocked("owner route v2 " + kind + " deployment binding differs")
    verify_v2_canary(erp, manifest, required)
    if bounded_canary:
        if (erp != canary_context["erp_readback"]
                or successor != canary_context["successor"]
                or deployment != canary_context["operator_deployment"]):
            raise ReleaseBlocked("canary signed evidence changed after final approval")
        _v2_canary_controller(manifest).verify_actual_acceptance(
            SimpleNamespace(**globals()), canary_context, actions)
    if successor["status"] == "idle_verified" and not successor.get("idle_reason"):
        raise ReleaseBlocked("owner route v2 idle successor lacks eligibility reason")
    journal_rows = actions.read_guest_post_journal_rows()
    counts = journal_rows.get("row_counts") if type(journal_rows) is dict else None
    if (not _v2_exact(journal_rows, ("rows_sha256", "row_counts"))
            or not _v2_hash(journal_rows["rows_sha256"])
            or not _v2_exact(counts, ("prepared", "sent", "confirmed", "uncertain"))
            or any(type(value) is not int or value < 0 for value in counts.values())
            or counts["uncertain"] != 0
            or not _v2_equal(erp.get("guest_post_journal_rows"), journal_rows)):
        raise ReleaseBlocked("owner route v2 guest post journal has uncertain or changed rows")
    if sha256_bytes(_read_release_journal(activation_path)) != activation_sha:
        raise ReleaseBlocked("owner route v2 activation journal changed after signed acceptance")
    if not _v2_equal(actions.read_deployed_v2_identity(), expected_identity):
        raise ReleaseBlocked("owner route v2 deployed identity changed during acceptance")
    if bounded_canary:
        repeated = _v2_canary_evidence(
            manifest, digest, receipts_dir, trust_dir, source_root, commit, phase="acceptance")
        if repeated["final_approval_sha256"] != canary_context["final_approval_sha256"]:
            raise ReleaseBlocked("canary final acceptance approval changed during readback")
    return {"accepted": True, "release_id": manifest["release_id"],
            "commit": commit, "manifest_sha256": digest,
            "owner_id": core["owner_id"], "route_epoch": core["route_epoch"],
            "job_id": erp["job_id"], "invocation_id": erp["invocation_id"],
            "result_count": 1, "duplicate_count": 0,
            "bounded_canary": bounded_canary,
            "general_autonomous_governance_enabled": False if bounded_canary else None}


def _v2_hold_command(manifest: dict, digest: str, commit: str,
                     operator_id: str, maintenance_epoch: int,
                     activation_journal_sha256: str) -> dict:
    core = verify_v2_release_plan(manifest)["core"]
    route = {
        "owner": core["owner_id"], "connection_hash": core["connection_hash"],
        "target_id": core["target_id"],
        "key_sha256": core["trust"]["signing_public_sha256"],
        "state": "held", "expected_epoch": core["route_epoch"],
    }
    identity = {
        "release_id": manifest["release_id"], "manifest_sha256": digest,
        "commit": commit, "operator_id": operator_id,
        "maintenance_epoch": maintenance_epoch,
        "activation_journal_sha256": activation_journal_sha256,
        "route": route,
    }
    route["command_id"] = "orch21-v2-hold-" + sha256_bytes(canonical_json(identity))
    return {"schema": "abit.orch21.owner-route-v2.operator-command.v1", **identity}


def _v2_journal_snapshot(value: dict, guest: dict) -> bool:
    counts = value.get("row_counts") if type(value) is dict else None
    if (not _v2_exact(value, ("path", "artifact_path", "artifact_sha256",
                              "rows_sha256", "row_counts", "private_verified",
                              "stopped_writer_verified"))
            or value["path"] != guest["post_journal_path"]
            or not _remote_absolute_path(value["artifact_path"])
            or not _v2_hash(value["artifact_sha256"])
            or not _v2_hash(value["rows_sha256"])
            or value["private_verified"] is not True
            or value["stopped_writer_verified"] is not True
            or not _v2_exact(counts, ("prepared", "sent", "confirmed", "uncertain"))
            or any(type(item) is not int or item < 0 for item in counts.values())):
        return False
    try:
        return _v2_regular_sha256(Path(value["artifact_path"])) == value["artifact_sha256"]
    except (OSError, ReleaseBlocked):
        return False


def rollback_v2_release(manifest_path: Path, expected_sha256: str,
                        receipts_dir: Path, trust_dir: Path, source_root: Path,
                        *, actions) -> dict:
    """Explicit signed rollback; unknown effects hold, and the guest journal survives."""
    if APPROVED_V2_ACTIVATION is None or actions is not APPROVED_V2_ACTIVATION:
        raise ReleaseBlocked("approved separate owner-route v2 activation/rollback adapter is unavailable")
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    plan = verify_v2_release_plan(manifest)
    policy = _v2_signoff_policy(manifest, plan["source_sha256"])
    commit = verify_source_identity(manifest, source_root)
    verify_v2_release_sources(manifest, source_root)
    try:
        operator = verify_signed_receipt(
            receipts_dir / "operator_recovery.json",
            _trusted_key(trust_dir, "operator_recovery"),
            kind="operator_recovery", manifest_sha256=digest, commit=commit)
        operator_id, maintenance_epoch = operator_binding(operator)
        erp_dependencies = verify_signed_receipt(
            receipts_dir / "erp_dependencies.json",
            _trusted_key(trust_dir, "erp_dependencies"),
            kind="erp_dependencies", manifest_sha256=digest, commit=commit)
        completed_baseline = _v2_completed_erp_baseline(erp_dependencies, manifest)
        activation_journal = receipts_dir / (
            manifest["release_id"] + ".v2-activation.journal.jsonl")
        activation_sha = verify_v2_activation_journal(
            activation_journal, receipts_dir, trust_dir,
            manifest, digest, commit, operator)
        approval = verify_signed_receipt(
            receipts_dir / (manifest["release_id"] + ".v2-rollback-approval.json"),
            _trusted_key(trust_dir, "release_approval"),
            kind="release_approval", manifest_sha256=digest, commit=commit)
        verify_v2_signoff_receipt("release_approval", approval, policy)
        if (type(approval.get("approved_at")) is not str
                or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                                approval["approved_at"]) is None):
            raise ValueError("v2 rollback approval timestamp is invalid")
    except (OSError, ValueError, ReleaseBlocked) as error:
        raise ReleaseBlocked("owner route v2 signed rollback evidence is incomplete") from error
    core, guest = plan["core"], plan["guest"]
    expected_approval = {
        "schema": "abit.dot-only.release-receipt.v1",
        "kind": "release_approval", "status": "approved",
        "manifest_sha256": digest, "commit": commit,
        "release_id": manifest["release_id"],
        "approved_by": policy["operator_id"], "approved_at": approval["approved_at"],
        "signoff_mode": policy["mode"],
        "delegation_source_sha256": policy["delegation_source_sha256"],
        "independent_human_review_claimed": False,
        "attestation_type": "v2_manual_rollback",
        "rollback_policy": "retain_verified_completed_erp",
        "completed_erp_baseline_sha256": completed_baseline["baseline_sha256"],
        "erp_stage_rollback_permitted": False,
        "activation_journal_sha256": activation_sha,
        "owner_id": core["owner_id"], "target_id": core["target_id"],
        "expected_epoch": core["route_epoch"],
        "original_request_replayed": False,
    }
    if not _v2_equal(approval, expected_approval):
        raise ReleaseBlocked("owner route v2 signed rollback approval differs")
    if (not _v2_route_row(actions.read_owner_route(), core, "enabled", core["route_epoch"])
            or not _v2_equal(actions.read_old_primary_identity(),
                             core["old_primary_identity"])):
        raise ReleaseBlocked("owner route v2 rollback starting identity drift")
    if actions.read_completed_erp_baseline(v2_state="active") != completed_baseline["baseline_sha256"]:
        raise ReleaseBlocked("completed ERP live baseline changed before route-only rollback")
    command = _v2_hold_command(manifest, digest, commit, operator_id,
                               maintenance_epoch, activation_sha)
    command_id = command["route"]["command_id"]
    journal = ReleaseJournal(
        receipts_dir / (manifest["release_id"] + ".v2-rollback.journal.jsonl"),
        digest, commit, manifest["release_id"])
    try:
        journal.record("v2_hold_intent", command_id=command_id,
                       command_sha256=sha256_bytes(canonical_json(command)))
        if actions.hold_owner_route(command) is not True:
            raise ReleaseBlocked("owner route v2 hold was not acknowledged")
        held_row = {
            "owner": core["owner_id"], "connection_hash": core["connection_hash"],
            "target_id": core["target_id"],
            "key_sha256": core["trust"]["signing_public_sha256"],
            "epoch": core["route_epoch"] + 1, "state": "held",
        }
        ack_sha = _v2_verify_command_ack(
            receipts_dir, trust_dir, manifest, digest, commit,
            command, held_row, phase="hold")
        if not _v2_route_row(actions.read_owner_route(), core, "held",
                              core["route_epoch"] + 1):
            raise ReleaseBlocked("owner route v2 hold readback differs")
        journal.record("v2_hold_ack_verified", command_id=command_id,
                       signed_envelope_sha256=ack_sha)
        services = (
            core["worker_service"], guest["service"],
            "abit-erp-owner-route-v2-forwarder.service",
            "abit-ai-owner-route-v2-ssh-tunnel.service", core["service"],
        )
        journal.record("v2_stop_new_services_intent", services=list(services))
        if actions.stop_new_v2_services(services) is not True:
            raise ReleaseBlocked("owner route v2 new-service stop was not acknowledged")
        if not _v2_equal(actions.read_new_v2_services(),
                         {service: "inactive" for service in services}):
            raise ReleaseBlocked("owner route v2 new-service stop readback differs")
        journal.record("v2_stop_new_services_verified", services=list(services))
        snapshot = actions.snapshot_latest_guest_post_journal()
        if not _v2_journal_snapshot(snapshot, guest):
            raise ReleaseBlocked("owner route v2 latest guest journal was not preserved")
        journal.record("v2_latest_guest_journal_preserved",
                       artifact_sha256=snapshot["artifact_sha256"],
                       rows_sha256=snapshot["rows_sha256"],
                       row_counts=snapshot["row_counts"])
        journal.record("v2_verify_retained_erp_intent",
                       completed_erp_baseline_sha256=completed_baseline["baseline_sha256"])
        if actions.verify_retained_erp_baseline(plan["images"]) is not True:
            raise ReleaseBlocked("owner route v2 retained ERP baseline was not verified")
        expected_rollback = {
            "owner_route": held_row,
            "old_primary_identity": core["old_primary_identity"],
            "primary_running": True, "legacy_channel_running": True,
            "images": {role: item["candidate_sha256"]
                       for role, item in plan["images"].items()},
            "containers": {role: item["candidate_image_sha256"]
                           for role, item in plan["containers"].items()},
            "rollback_policy": "retain_verified_completed_erp",
            "completed_erp_baseline_sha256": completed_baseline["baseline_sha256"],
            "erp_stage_retained": True, "erp_rollback_performed": False,
            "site_records_preserved": True,
            "guest_post_journal_rows_sha256": snapshot["rows_sha256"],
        }
        observed = actions.read_v2_rollback_state()
        if (not _v2_equal(observed, expected_rollback)
                or not _v2_equal(actions.read_old_primary_identity(),
                                 core["old_primary_identity"])
                or not _v2_equal(actions.read_guest_post_journal_rows(), {
                    "rows_sha256": snapshot["rows_sha256"],
                    "row_counts": snapshot["row_counts"]})):
            raise ReleaseBlocked("owner route v2 rollback readback differs")
        journal.record("v2_rollback_verified",
                       readback_sha256=sha256_bytes(canonical_json(observed)))
        return {"release_id": manifest["release_id"], "commit": commit,
                "manifest_sha256": digest, "route_held_epoch": core["route_epoch"] + 1,
                "journal": str(journal.path), "uncertain_native_rows_preserved": True,
                "rollback_policy": "retain_verified_completed_erp",
                "completed_erp_baseline_sha256": completed_baseline["baseline_sha256"],
                "erp_stage_retained": True, "erp_rollback_performed": False}
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise ReleaseBlocked(
            "owner route v2 rollback held for approved operator reconciliation; "
            "no command or native request was replayed; journal=" + str(journal.path)) from error
    finally:
        journal.close()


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
    if (manifest.get("execution_architecture") or {}).get("owner_route_protocol") == 2:
        raise ReleaseBlocked("owner route v2 cannot use the legacy Core stop/start apply path")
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


def _v2_guest_operator_inputs(manifest: dict, plan: dict,
                              operator_manifest: dict) -> tuple[dict, dict, str]:
    """Cross-bind full guest Docker preimage and candidate pins to the plan."""
    guest = plan["guest"]
    if (type(operator_manifest) is not dict
            or operator_manifest.get("schema") != "abit.orch21.erp-eight-service-operator.v1"
            or operator_manifest.get("release_id") != guest["erp_stage_release_id"]
            or operator_manifest.get("source_commit") !=
               manifest["native_erp_deployment"]["app_commit"]
            or operator_manifest.get("source_tree") !=
               manifest["native_erp_deployment"]["app_tree"]
            or operator_manifest.get("command_sha256") != guest["operator_sha256"]
            or operator_manifest.get("journal_path") != guest["post_journal_path"]
            or operator_manifest.get("journal_owner_uid") != guest["service_uid"]
            or type(operator_manifest.get("containers")) is not dict
            or set(operator_manifest["containers"]) != V2_ERP_CONTAINER_ROLES
            or type(operator_manifest.get("images")) is not dict
            or set(operator_manifest["images"]) != V2_ERP_IMAGE_ROLES
            or operator_manifest.get("runtime_files") != {
                name: hash_value for name, (_, hash_value) in
                _v2_guest_runtime_files(plan).items()}):
        raise ReleaseBlocked("private guest operator manifest differs from signed plan")
    full_preimage = operator_manifest["containers"]
    for role, compact in plan["containers"].items():
        full = full_preimage[role]
        if (type(full) is not dict
                or full.get("id") != compact["preimage_id"]
                or full.get("image") !=
                   "sha256:" + compact["preimage_image_sha256"]):
            raise ReleaseBlocked("guest full container preimage differs: " + role)
    candidate_images = {}
    image_labels = {"backend_worker": "backend-worker",
                    "scheduler": "scheduler", "frontend": "frontend"}
    for role, image in operator_manifest["images"].items():
        if (type(image) is not dict
                or set(image) != {"tag", "config_sha256", "rootfs_sha256",
                                  "label_role"}
                or image["label_role"] != image_labels[role]):
            raise ReleaseBlocked("guest candidate image pin differs: " + role)
        candidate_images[role] = {
            "tag": image["tag"],
            "guest_image_id": "sha256:" + plan["images"][role]["candidate_sha256"],
            "config_sha256": image["config_sha256"],
            "rootfs_sha256": image["rootfs_sha256"],
        }
    preimage_sha = sha256_bytes(canonical_json(full_preimage))
    return full_preimage, candidate_images, preimage_sha


def bind_v2_release_actions(manifest_path: Path, expected_sha256: str,
                            receipts_dir: Path, trust_dir: Path,
                            source_root: Path, *, guest_manifest_copy: Path,
                            guest_journal_backup: Path, canary_phase: str | None = None):
    """Bind only the reviewed fixed adapter to complete signed release data.

    This is read-only. The guest manifest copy is a private byte-for-byte copy
    of the installed guest operator manifest; its digest is pinned by the
    signed release plan. It supplies the original full Docker preimage that
    the controller's compact plan intentionally does not contain.
    """
    global APPROVED_V2_ACTIVATION
    if APPROVED_V2_ACTIVATION is not None or os.geteuid() != 0:
        raise ReleaseBlocked("owner route v2 adapter binding requires fresh root custody")
    manifest, digest = load_manifest(manifest_path, expected_sha256)
    plan = verify_v2_release_plan(manifest)
    commit = verify_source_identity(manifest, source_root)
    verify_v2_release_sources(manifest, source_root)
    canary_context = None
    if canary_phase is not None:
        canary_context = _v2_canary_evidence(
            manifest, digest, receipts_dir, trust_dir, source_root, commit, phase=canary_phase)
        required, blockers = canary_context["required"], []
    else:
        required, blockers = _verify_required_receipts(
            manifest, digest, receipts_dir, trust_dir, commit)
    if blockers:
        raise ReleaseBlocked("owner route v2 adapter evidence is incomplete: "
                             + "; ".join(blockers))
    if canary_context is None:
        verify_v2_release_readbacks(required, manifest)
    _v2_verify_prepare_ack(receipts_dir, trust_dir, manifest, digest, commit,
                           required["operator_recovery"])
    transport_path = Path(__file__).with_name("v2_operator_transport.py")
    spec = importlib.util.spec_from_file_location(
        "orch21_approved_v2_transport", transport_path)
    if spec is None or spec.loader is None:
        raise ReleaseBlocked("source-reviewed v2 transport is unavailable")
    if sha256_file(transport_path) != plan["source_sha256"]["operator_transport"]:
        raise ReleaseBlocked("source-reviewed v2 transport changed before adapter binding")
    transport = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(transport)
    if sha256_file(transport_path) != plan["source_sha256"]["operator_transport"]:
        raise ReleaseBlocked("source-reviewed v2 transport changed during adapter binding")
    guest = plan["guest"]
    try:
        pinned_copy = transport._private_artifact_sha256(
            guest_manifest_copy, maximum=1024 * 1024)
        raw = guest_manifest_copy.read_bytes()
        if (pinned_copy != guest["operator_manifest_sha256"]
                or sha256_bytes(raw) != pinned_copy
                or transport._private_artifact_sha256(
                    guest_manifest_copy, maximum=1024 * 1024) != pinned_copy):
            raise ReleaseBlocked("guest operator manifest copy changed")
        operator_manifest = json.loads(raw, object_pairs_hook=_unique_object)
    except (OSError, ValueError, TypeError, transport.OperatorRouteDenied) as error:
        raise ReleaseBlocked("private guest operator manifest copy is unavailable") from error
    full_preimage, candidate_images, preimage_sha = _v2_guest_operator_inputs(
        manifest, plan, operator_manifest)
    core = plan["core"]
    signed_core = required["operator_recovery"]["owner_route_v2_readback"]
    route = transport.FixedV2OperatorCommandRoute(
        core_helper_sha256=plan["source_sha256"]["core_operator"],
        ssh_config_sha256=guest["ssh_config_sha256"])
    cas = transport.SignedV2RouteCas(
        route=route, release_id=manifest["release_id"],
        manifest_sha256=digest, commit=commit, receipts_dir=receipts_dir)
    journal = transport.FixedV2GuestJournalReadback(
        route=route, release_id=guest["erp_stage_release_id"],
        manifest_sha256=guest["operator_manifest_sha256"],
        operator_sha256=guest["operator_sha256"],
        preimage_sha256=preimage_sha,
        backup_path=guest_journal_backup,
        backup_sha256=guest["post_journal_backup_sha256"])
    baseline = _v2_completed_erp_baseline(required["erp_dependencies"], manifest)
    installed = transport.FixedV2CompletedERPReadback(
        authority=baseline, source_root=source_root.resolve(strict=True).parents[1],
        source_sha256=plan["source_sha256"], history_dir=receipts_dir,
        route=route, release_id=guest["erp_stage_release_id"],
        manifest_sha256=guest["operator_manifest_sha256"],
        operator_sha256=guest["operator_sha256"],
        preimage=full_preimage, candidate_images=candidate_images,
        release_images=plan["images"], release_containers=plan["containers"])
    runtime = transport.FixedV2GuestRuntimeReadback(
        route=route, release_id=guest["erp_stage_release_id"],
        manifest_sha256=guest["operator_manifest_sha256"],
        operator_sha256=guest["operator_sha256"],
        preimage_sha256=preimage_sha, source_sha256=plan["source_sha256"])
    relay = plan["relay_edge"]
    deployed = transport.FixedV2DeploymentReadback(
        route=route,
        core_runtime=transport.FixedV2CoreRuntimeReadback(
            source_sha256=plan["source_sha256"]),
        guest_runtime=runtime, guest_containers=installed,
        guest_journal=journal,
        expected_identity=_v2_deployed_identity(manifest, digest, commit),
        expected_private_db=_v2_private_webui_db_state(core, signed_core),
        relay_edge={
            "relay_candidate_sha256": relay["relay_candidate_sha256"],
            "edge_gateway_candidate_sha256": relay["edge_gateway_candidate_sha256"],
            "relay_pin_sha256": relay["relay_pin_sha256"],
            "edge_pin_sha256": relay["edge_pin_sha256"],
            "relay_uid": relay["relay_uid"], "edge_uid": relay["edge_uid"],
            "installed_files": _v2_relay_edge_installed_files(plan),
        })
    held_route = {
        "owner": core["owner_id"],
        "connection_hash": core["connection_hash"],
        "target_id": core["target_id"],
        "key_sha256": core["trust"]["signing_public_sha256"],
        "epoch": core["route_epoch"] + 1, "state": "held",
    }
    actions = transport.FixedV2ReleaseActions(
        cas=cas, journal=journal, deployed=deployed,
        guest_rollback=transport.FixedV2CompletedERPRetention(
            route=route, installed=installed),
        stopper=transport.FixedV2NewServiceStopper(
            cas=cas, held_route=held_route,
            old_primary=core["old_primary_identity"]),
        snapshot_dir=receipts_dir,
        canary_store=transport.FixedV2CanaryPermitStore(
            policy=canary_context["policy"],
            runtime_files=canary_context["runtime_files"],
            public_key_bytes=canary_context["public_key_bytes"],
            release_id=manifest["release_id"], manifest_sha256=digest,
            commit=commit, intent_dir=receipts_dir) if canary_context is not None else None)
    APPROVED_V2_ACTIVATION = actions
    return actions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--receipts-dir", type=Path, required=True)
    parser.add_argument("--trust-dir", "--public-key", dest="public_key", type=Path, required=True,
                        help="directory of distinct, approved <receipt-kind>.pem signing keys")
    parser.add_argument("--source-root", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--verify-acceptance", action="store_true")
    mode.add_argument("--rollback", action="store_true")
    mode.add_argument("--canary-preflight", action="store_true")
    mode.add_argument("--canary-prepare", action="store_true")
    mode.add_argument("--canary-enroll", action="store_true")
    mode.add_argument("--canary-execute", action="store_true")
    mode.add_argument("--canary-accept", action="store_true")
    mode.add_argument("--canary-rollback", action="store_true")
    parser.add_argument("--guest-operator-manifest-copy", type=Path)
    parser.add_argument("--guest-journal-backup", type=Path)
    args = parser.parse_args()
    if (args.guest_operator_manifest_copy is None) != (
            args.guest_journal_backup is None):
        parser.error("both private guest operator manifest copy and journal backup are required")
    if not (args.preflight or args.canary_preflight) and args.guest_operator_manifest_copy is None:
        raise SystemExit(
            "No approved operator adapter: both private guest artifacts are required")
    canary_phase = ("enrollment" if args.canary_preflight or args.canary_enroll
                    else "execution" if args.canary_execute
                    else "acceptance" if args.canary_accept
                    else "rollback" if args.canary_rollback else None)
    if args.guest_operator_manifest_copy is not None and not args.canary_prepare:
        bind_v2_release_actions(
            args.manifest, args.manifest_sha256, args.receipts_dir,
            args.public_key, args.source_root,
            guest_manifest_copy=args.guest_operator_manifest_copy,
            guest_journal_backup=args.guest_journal_backup, canary_phase=canary_phase)
    if args.canary_prepare:
        result = prepare_v2_runtime(
            args.manifest, args.manifest_sha256, args.receipts_dir,
            args.public_key, args.source_root,
            guest_manifest_copy=args.guest_operator_manifest_copy,
            guest_journal_backup=args.guest_journal_backup)
    elif args.canary_execute:
        result = prepare_v2_canary_execution(
            args.manifest, args.manifest_sha256, args.receipts_dir,
            args.public_key, args.source_root, actions=APPROVED_V2_ACTIVATION)
    elif args.apply or args.canary_enroll:
        result = apply_v2_release(
            args.manifest, args.manifest_sha256, args.receipts_dir,
            args.public_key, args.source_root, actions=APPROVED_V2_ACTIVATION,
            bounded_canary=args.canary_enroll)
    elif args.verify_acceptance or args.canary_accept:
        result = verify_v2_acceptance(
            args.manifest, args.manifest_sha256, args.receipts_dir,
            args.public_key, args.source_root, actions=APPROVED_V2_ACTIVATION,
            bounded_canary=args.canary_accept)
    elif args.rollback or args.canary_rollback:
        result = rollback_v2_release(
            args.manifest, args.manifest_sha256, args.receipts_dir,
            args.public_key, args.source_root, actions=APPROVED_V2_ACTIVATION)
    else:
        result = preflight(args.manifest, args.manifest_sha256, args.receipts_dir,
                           args.public_key, args.source_root,
                           canary_phase=canary_phase)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if not (args.preflight or args.canary_preflight) or result["ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
