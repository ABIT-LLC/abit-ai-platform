"""Separately authorized, read-only ERP frontend reconciliation.

Historical command05, its source, authority, journals and raw receipts remain
unchanged. The only compatibility view is a separately proved
OomKillDisable None -> False hash projection. This module has no guest mutation
or journal-writing operation. Its finite comparison is bound to the reviewed
source-executed R2 inspection and preserves every raw observation.
"""
from __future__ import annotations

import argparse
import ast
import math
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import time

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "orch21_readonly_historical_completion", HERE / "erp_stage_completion_controller.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("historical completion dependency unavailable")
completion = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(completion)
recovery, stage = completion.recovery, completion.stage
release, transport = completion.release, completion.transport
ReconciliationBlocked = release.ReleaseBlocked

SCHEMA = "abit.orch21.erp-completion-readonly-reconciliation.v1"
RECEIPT_SCHEMA = "abit.orch21.erp-completion-readonly-reconciliation.receipt.v1"
RESULT_SCHEMA = "abit.orch21.erp-completion-readonly-reconciliation.result.v1"
CERTIFICATE_SCHEMA = "abit.orch21.erp-frontend-hostconfig-normalization.v1"
PURPOSE = "reconcile_erp_frontend_readonly"
RECONCILIATION_COMMAND = "ORCH21-ERP-RECONCILE-20261205-08"
HISTORICAL_COMMIT = "e7739b9d8d0fe21524d05bbc2681dc545234d78f"
HISTORICAL_CONTROLLER_SHA = "0babb4e6622dec64feb7bb10a908b3a37047dfec16e3f0320e5bfe00995eb5be"
HISTORICAL_OPERATOR_SHA = "b4868621cc4e6424cd0fbe408e4d7107d412cc1a17faf9166180d0484857aa89"
HISTORICAL_JOURNAL_SHA = "8a4c1c725039c9f2e71d64c5e2a53f49dd7e19244a00beb3bf31391eca53a6d0"
CONFIRMED_COMPLETION_INTENT_SHA = "6b5d432062d7c4da40b0afca9bbcbbfad684fd34d3b133b7ec9c5b626195cdc8"
HISTORICAL_FRONTEND_HOST_SHA = "8f1192fcfc4344bb43065632c117587241416911d7033fd8f5e82ce51d6eb717"
CURRENT_FRONTEND_HOST_SHA = "b763afcde13663c48dfc0efa42e109cb3e0f973ebcb7b124f07796584533080a"
TRANSPORT_REPORT_SHA = "6e417c185a1d4f47992ee2fa8b7b25ae6784608784548f77e65c4b2759b4811b"
TRANSPORT_GUEST_SHA = "1b6ed48a6bf2ca4d4f8bbf22dd7a2b343e403a4b7707f6b6defc2c829363e5f8"
ROLES = dict(completion.ROLES)
SOURCE_PATHS = dict(completion.SOURCE_PATHS,
    reconciliation_controller="deployment/abitdot-only-continuation-20261123/erp_stage_completion_reconcile_controller.py")
LINEAGE_FIELDS = completion.LINEAGE_FIELDS
PERMISSION_KEYS = completion.PERMISSION_KEYS + (
    "frontend_start_permitted", "runtime_mutation_permitted", "journal_mutation_permitted")
HISTORICAL_KEYS = frozenset((
    "source_commit", "host_manifest", "host_journal", "saved_preflight",
    "approval_sha256", "request_sha256", "guest_intent_sha256",
    "envelope_sha256", "source_sha256"))
REFERENCE_KEYS = frozenset(("path", "sha256"))
MAX_AUTH_SECONDS = 3600

# The actual successful R2 proof is now pinned; this controller exposes reads only.
DRAFT_OPERATIONAL_BLOCK = False
AUTHENTICATED_INSPECTION_SCHEMA = "abit.orch21.erp-frontend-hostconfig-normalization-proof.v1"
AUTHENTICATED_INSPECTION_SOURCE_SHA256 = "9db672f328238c164f791eb7a083063073039e35a00e0eed3589a00b9541b8db"
AUTHENTICATED_REMOTE_SOURCE_SHA256 = "0743a1e14efee60498e40ea775b2254303333af90c82bb17ff6c892c4f3ac871"
AUTHENTICATED_REPORT_SHA256 = "44f83257695905656822a4945270b216f4ce06f55864f9f8d2b4cbc1a726fe91"
AUTHENTICATED_GUEST_PROOF_SHA256 = "7de38ee012ed1ef2ecbeac44bcd28a15735282c04345dd0b7cf722fa39b9b3e3"
AUTHENTICATED_SOURCE_SNAPSHOT_SHA256 = "791b705d22b6d0da227469c993001e0e28766ae16dab35443566b39454347b58"
AUTHENTICATED_PROTECTED_SNAPSHOT_SHA256 = "b3e72ef35594059cd096af5f8165b01a1468305ac879b7b6c207402783017663"
AUTHENTICATED_CORE_SHA256 = "3bd6db98763d9502c0ab78c6c19ddfae1a1b87d786b8e382f87dc251d8695b69"
HISTORICAL_MANIFEST_SHA = "e5c666d1d5c290e5a574c604bc9be2cfc4a518f7e5088a747c61b69f9cb3e0a7"
HISTORICAL_APPROVAL_SHA = "6adddb3a4e3ce570a1f89c1a0d7ae4864647bb15f781465d965a469bb142f871"
HISTORICAL_REQUEST_SHA = "0b692d671463566a07649bf40ce2ee8c58e49bee46af7fc384ae2fbdb6dda073"
HISTORICAL_PREFLIGHT_SHA = "34c980f628dcd18c30112a48e2be2fd50b39411277ff5e3964701a677b1be8a3"
PRIOR_FAILED_PROOF_SHA = "b37730309339a70926d2547352cc478e5635eb0a85608a7de6082040c6dbadd4"
CUSTODY_HELPER_SHA = "d4beda5c2f1551924cda3ac18a705ba9d179ae3b71b455eeec587613b004587b"
CHECKPOINT = Path("/srv/abit-dev-linux/abit-ai/deployment/agentic-orchestration-recovery-20261123/PROMPT_22_PRESERVATION_20261128T165901Z")
PROBE_STEM = "ORCH21_ERP_COMPLETION_R5_HOSTCONFIG_PROOF_R2_20261205"
PROBE_SOURCE_PATH = CHECKPOINT / "ORCH21_ERP_COMPLETION_R5_HOSTCONFIG_PROOF_R2_DRAFT_20261205.py"


def require(condition, message):
    if not condition:
        raise ReconciliationBlocked(message)

def hashed(value):
    return release.sha256_bytes(release.canonical_json(value))

def _hash(value):
    return type(value) is str and completion.HASH.fullmatch(value) is not None

def _enabled():
    require(DRAFT_OPERATIONAL_BLOCK is False,
            "draft reconciliation is not authorized for operational execution")

def _private_json(path, maximum=4 * 1024 * 1024):
    return stage._private_json(Path(path), maximum)

def _reference(value, directory, basename=None, maximum=4 * 1024 * 1024):
    require(type(value) is dict and set(value) == REFERENCE_KEYS
            and type(value["path"]) is str and _hash(value["sha256"]),
            "reconciliation private reference differs")
    path = Path(value["path"])
    require(path.is_absolute() and path.parent == Path(directory)
            and (basename is None or path.name == basename),
            "reconciliation private reference location differs")
    data, digest = _private_json(path, maximum)
    require(digest == value["sha256"], "reconciliation private reference hash differs")
    return data

def _receipt_path(directory, command, role):
    require(command == RECONCILIATION_COMMAND and type(command) is str
            and role in ROLES, "reconciliation receipt identity differs")
    return Path(directory) / ("erp-stage-reconciliation-" + command + "." + role + ".json")

def _git_blob(root, commit, relative):
    require(type(commit) is str and completion.COMMIT.fullmatch(commit)
            and relative in SOURCE_PATHS.values(), "reconciliation Git source scope differs")
    result = subprocess.run(["git", "-C", str(root), "show", commit + ":" + relative],
        capture_output=True, timeout=30, check=False,
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"))
    require(result.returncode == 0 and not result.stderr
            and len(result.stdout) <= 4 * 1024 * 1024, "reconciliation Git source unavailable")
    return result.stdout

def _verify_current_source(manifest, source_root):
    """Current reconciliation authority; never impersonates historical05 HEAD."""
    hashes = manifest.get("source_sha256")
    require(type(hashes) is dict and set(hashes) == set(SOURCE_PATHS)
            and all(_hash(x) for x in hashes.values()), "reconciliation source inventory differs")
    commit = release.verify_source_identity(manifest, source_root)
    root = Path(source_root).resolve(strict=True).parents[1]
    for name, relative in SOURCE_PATHS.items():
        require(release._v2_regular_sha256(root / relative) == hashes[name]
                == release.sha256_bytes(_git_blob(root, commit, relative)),
                "reconciliation source is not the exact current commit: " + name)
        if name in completion.SOURCE_PATHS:
            require(hashes[name] == release.sha256_bytes(_git_blob(root, HISTORICAL_COMMIT, relative)),
                    "reconciliation changed a historical helper: " + name)
    for name, path in (
        ("reconciliation_controller", Path(__file__).resolve()),
        ("completion_controller", Path(completion.__file__).resolve()),
        ("recovery_controller", Path(recovery.__file__).resolve()),
        ("stage_controller", Path(stage.__file__).resolve()),
        ("release_controller", Path(release.__file__).resolve()),
        ("operator_transport", Path(transport.__file__).resolve()),
    ):
        require(release._v2_regular_sha256(path) == hashes[name],
                "executing reconciliation dependency differs: " + name)
    require(hashes["completion_controller"] == HISTORICAL_CONTROLLER_SHA
            and hashes["completion_operator"] == HISTORICAL_OPERATOR_SHA,
            "reconciliation historical verifier changed")
    policy = release._v2_signoff_policy(manifest, hashes)
    delegation = json.loads(release._read_regular(root / SOURCE_PATHS["signoff_delegation"]),
                            object_pairs_hook=release._unique_object)
    require(delegation.get("operator_id") == policy["operator_id"]
            and delegation.get("mode") == policy["mode"]
            and delegation.get("runtime_guard_waiver_allowed") is False
            and delegation.get("uncertain_operation_replay_allowed") is False
            and "erp_deployment" in delegation.get("authorized_roles", []),
            "reconciliation delegation differs")
    return commit

def _manifest_shape(value, digest, directory):
    expected = {
        "schema", "purpose", "read_only", "ready_for_reconciliation", "ready_for_production",
        "release_id", "command_id", "recovery_command_id", "completion_command_id",
        "reconciliation_command_id", "worktree", "source_sha256", "reconciliation_ci_sha256",
        "historical_completion", "normalization_certificate", *LINEAGE_FIELDS}
    require(type(value) is dict and set(value) == expected
            and value.get("schema") == SCHEMA and value.get("purpose") == PURPOSE
            and value.get("read_only") is True and value.get("ready_for_reconciliation") is True
            and value.get("ready_for_production") is False
            and value.get("release_id") == completion.ORIGINAL_RELEASE
            and value.get("command_id") == completion.ORIGINAL_COMMAND
            and value.get("recovery_command_id") == completion.PRIOR_COMMAND
            and value.get("completion_command_id") == completion.COMPLETION_COMMAND
            and value.get("reconciliation_command_id") == RECONCILIATION_COMMAND,
            "distinct read-only reconciliation manifest required")
    worktree = value.get("worktree")
    require(type(worktree) is dict and set(worktree) == {"head", "dirty"}
            and type(worktree["head"]) is str and completion.COMMIT.fullmatch(worktree["head"])
            and worktree["dirty"] is False and _hash(value.get("reconciliation_ci_sha256"))
            and value.get("native_erp_site_id") == stage.SITE
            and value.get("native_erp_source") == release.canonical_erp_source(value)
            and release.valid_canonical_erp_deployment(value)
            and value.get("ssh_config_sha256") == transport.APPROVED_SSH_CONFIG_SHA256,
            "reconciliation current source or route differs")
    historical = value.get("historical_completion")
    require(type(historical) is dict and set(historical) == HISTORICAL_KEYS
            and historical["source_commit"] == HISTORICAL_COMMIT
            and historical.get("guest_intent_sha256") == CONFIRMED_COMPLETION_INTENT_SHA
            and all(type(historical.get(k)) is dict for k in ("host_manifest", "host_journal", "saved_preflight"))
            and historical["host_journal"].get("sha256") == HISTORICAL_JOURNAL_SHA
            and historical["host_manifest"].get("sha256") == HISTORICAL_MANIFEST_SHA
            and historical["saved_preflight"].get("sha256") == HISTORICAL_PREFLIGHT_SHA
            and historical.get("approval_sha256") == HISTORICAL_APPROVAL_SHA
            and historical.get("request_sha256") == HISTORICAL_REQUEST_SHA
            and all(_hash(historical.get(k)) for k in (
                "approval_sha256", "request_sha256", "guest_intent_sha256"))
            and type(historical.get("source_sha256")) is dict
            and set(historical["source_sha256"]) == set(completion.SOURCE_PATHS)
            and all(_hash(x) for x in historical["source_sha256"].values())
            and type(historical.get("envelope_sha256")) is dict
            and set(historical["envelope_sha256"]) == set(ROLES)
            and all(_hash(x) for x in historical["envelope_sha256"].values())
            and historical["envelope_sha256"]["release_approval"] == historical["approval_sha256"],
            "reconciliation historical authority inventory differs")
    for key, basename in (
        ("host_manifest", "erp-stage-completion-" + completion.ORIGINAL_RELEASE + "-"
         + historical["host_manifest"].get("sha256", "") + ".manifest.json"),
        ("host_journal", completion.COMPLETION_COMMAND + ".erp-stage-completion.journal.jsonl"),
        ("saved_preflight", completion.COMPLETION_COMMAND + ".completion-preflight.guest.json"),
    ):
        ref = historical.get(key)
        require(type(ref) is dict and set(ref) == REFERENCE_KEYS and _hash(ref["sha256"])
                and Path(ref["path"]) == Path(directory) / basename,
                "reconciliation historical private artifact differs: " + key)
    cert = value.get("normalization_certificate")
    require(type(cert) is dict and set(cert) == REFERENCE_KEYS and _hash(cert["sha256"])
            and Path(cert["path"]) == Path(directory) / (
                "erp-stage-reconciliation-" + RECONCILIATION_COMMAND + ".normalization.json"),
            "reconciliation normalization certificate reference differs")
    return value

def load_reconciliation_manifest(path, expected_sha256, source_root):
    _enabled()
    path = Path(path)
    stage._private_directory(path.parent)
    value, digest = _private_json(path)
    require(_hash(expected_sha256) and digest == expected_sha256
            and path.name == "erp-stage-reconciliation-" + RECONCILIATION_COMMAND
            + "-" + digest + ".manifest.json", "reconciliation manifest custody differs")
    _manifest_shape(value, digest, path.parent)
    commit = _verify_current_source(value, source_root)
    return value, digest, commit

def _historical_manifest(manifest, directory, source_root):
    """Historical structural/source validation, separate from current-HEAD load."""
    binding = manifest["historical_completion"]
    value = _reference(binding["host_manifest"], directory)
    expected = {
        "schema", "purpose", "ready_for_completion", "ready_for_production",
        "release_id", "command_id", "recovery_command_id", "completion_command_id",
        "worktree", "source_sha256", "completion_ci_sha256", "prior_recovery",
        "guest_request", *LINEAGE_FIELDS}
    require(type(value) is dict and set(value) == expected
            and value.get("schema") == completion.SCHEMA
            and value.get("purpose") == completion.PURPOSE
            and value.get("ready_for_completion") is True
            and value.get("ready_for_production") is False
            and value.get("release_id") == completion.ORIGINAL_RELEASE
            and value.get("command_id") == completion.ORIGINAL_COMMAND
            and value.get("recovery_command_id") == completion.PRIOR_COMMAND
            and value.get("completion_command_id") == completion.COMPLETION_COMMAND
            and value.get("worktree") == {"head": HISTORICAL_COMMIT, "dirty": False}
            and value.get("source_sha256") == binding["source_sha256"]
            and _hash(value.get("completion_ci_sha256"))
            and type(value.get("guest_request")) is dict
            and set(value["guest_request"]) == completion.REQUEST_KEYS,
            "reconciliation does not name the immutable historical05 manifest")
    for field in LINEAGE_FIELDS:
        require(value.get(field) == manifest.get(field),
                "reconciliation canonical lineage differs: " + field)
    root = Path(source_root).resolve(strict=True).parents[1]
    for name, relative in completion.SOURCE_PATHS.items():
        expected_sha = binding["source_sha256"][name]
        require(expected_sha == manifest["source_sha256"][name]
                == release.sha256_bytes(_git_blob(root, HISTORICAL_COMMIT, relative))
                == release._v2_regular_sha256(root / relative),
                "historical05 helper is not unchanged e773 source: " + name)
    require(value["source_sha256"]["completion_controller"] == HISTORICAL_CONTROLLER_SHA
            and value["source_sha256"]["completion_operator"] == HISTORICAL_OPERATOR_SHA,
            "historical05 controller or guest program differs")
    return value

def _load_historical_context(manifest, directory, trust_dir, source_root):
    old = _historical_manifest(manifest, directory, source_root)
    binding = manifest["historical_completion"]
    lineage = completion._load_prior_lineage(old, source_root)
    completion._verify_prior_authority(old, lineage, directory, trust_dir)
    _, original, guest, _, _, terminal = lineage
    raw, rows = completion._history(directory, old, binding["host_manifest"]["sha256"],
                                     HISTORICAL_COMMIT)
    require(release.sha256_bytes(raw) == binding["host_journal"]["sha256"]
            == HISTORICAL_JOURNAL_SHA
            and [row.get("phase") for row in rows] == [
                "opened", "completion_authorized", "completion_preflight_verified",
                "completion_intent", "held_for_operator_reconciliation"]
            and rows[-1].get("reason") == "ReleaseBlocked",
            "historical05 is not the exact held host attempt")
    at = rows[0]["at_ns"] // 1_000_000_000
    authority = completion.verify_completion_authorization(
        old, binding["host_manifest"]["sha256"], HISTORICAL_COMMIT,
        directory, trust_dir, now=at)
    request = completion._delivered_request(old, authority)
    grant = rows[1]
    require(authority["envelope_sha256"] == binding["envelope_sha256"]
            and authority["envelope_sha256"]["release_approval"] == binding["approval_sha256"]
            and hashed(request) == binding["request_sha256"]
            and request["authorization_sha256"] == binding["approval_sha256"]
            and grant.get("approval_sha256") == binding["approval_sha256"]
            and grant.get("request_sha256") == binding["request_sha256"]
            and grant.get("evidence_envelope_sha256") == binding["envelope_sha256"]
            and grant.get("prior_recovery_journal_sha256") == completion.PRIOR_JOURNAL_SHA
            and grant.get("prior_recovery_intent_sha256") == completion.PRIOR_INTENT_SHA,
            "historical05 request or delegated authority changed")
    saved = _reference(binding["saved_preflight"], directory)
    before = completion._saved_preflight(directory, old, rows, request, original, guest)
    require(saved == before
            and rows[2].get("saved_receipt_sha256") == binding["saved_preflight"]["sha256"],
            "historical05 preflight is not the signed saved observation")
    return {"manifest": old, "original": original, "guest": guest, "terminal": terminal,
            "request": request, "authority": authority, "rows": rows, "before": before,
            "journal_sha256": release.sha256_bytes(raw)}

def _certificate_shape(value, manifest):
    binding = manifest["historical_completion"]
    keys = {
        "schema", "release_id", "completion_command_id", "frontend_container_id",
        "completion_manifest_sha256", "completion_journal_sha256", "saved_preflight_sha256",
        "completion_request_sha256", "completion_intent_sha256", "historical_terminal_sha256",
        "probe_source", "raw_report", "observed_at_unix", "read_only",
        "field", "observed_value", "comparison_value", "current_host_sha256",
        "historical_host_sha256", "canonicalization", "stable_observation",
        "protected_state_unchanged", "confirmed_completion_intent"}
    require(type(value) is dict and set(value) == keys
            and value["schema"] == CERTIFICATE_SCHEMA
            and value["release_id"] == completion.ORIGINAL_RELEASE
            and value["completion_command_id"] == completion.COMPLETION_COMMAND
            and value["frontend_container_id"] == completion.FRONTEND_ID
            and value["completion_manifest_sha256"] == binding["host_manifest"]["sha256"]
            and value["completion_journal_sha256"] == binding["host_journal"]["sha256"]
            and value["saved_preflight_sha256"] == binding["saved_preflight"]["sha256"]
            and value["completion_request_sha256"] == binding["request_sha256"]
            and value["completion_intent_sha256"] == binding["guest_intent_sha256"]
            == CONFIRMED_COMPLETION_INTENT_SHA
            and value["historical_terminal_sha256"] == completion.TERMINAL_SHA
            and type(value["observed_at_unix"]) is int and value["observed_at_unix"] > 0
            and value["field"] == "HostConfig.OomKillDisable"
            and value["observed_value"] is None and value["comparison_value"] is False
            and value["canonicalization"] == "sha256-json-sorted-compact-utf8"
            and value["current_host_sha256"] == CURRENT_FRONTEND_HOST_SHA
            and value["historical_host_sha256"] == HISTORICAL_FRONTEND_HOST_SHA
            and value["current_host_sha256"] != value["historical_host_sha256"]
            and all(value[k] is True for k in (
                "read_only", "stable_observation", "protected_state_unchanged",
                "confirmed_completion_intent")),
            "normalization certificate is not the finite reviewed comparison")
    for key in ("probe_source", "raw_report"):
        ref = value[key]
        require(type(ref) is dict and set(ref) == REFERENCE_KEYS
                and type(ref["path"]) is str and _hash(ref["sha256"]),
                "normalization source/report reference differs")
    return value

def _artifact_json_bytes(value):
    """The exact immutable artifact serialization used by the reviewed probe."""
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False,
                       allow_nan=False) + "\n").encode()

def _safe_identity(value, *, running):
    keys = {"id", "image", "running", "config_sha256", "host_sha256", "mounts", "network"}
    require(type(value) is dict and set(value) == keys and value["running"] is running
            and all(_hash(value[k]) for k in ("id", "config_sha256", "host_sha256"))
            and type(value["image"]) is str and value["image"].startswith("sha256:")
            and _hash(value["image"][7:]) and type(value["network"]) is str
            and bool(value["network"]) and type(value["mounts"]) is list
            and all(type(row) is list and len(row) == 4
                    and all(type(x) is str for x in row[:3])
                    and type(row[3]) is bool for row in value["mounts"]),
            "normalization safe container identity differs")
    return value

def _validate_inspection_payload(certificate, report, probe_source_bytes):
    """Pure: validate actual source/report data before any private file is created.

    This function reads no file and executes/imports no probe code. The complete
    reviewed host source, its AST literal remote program, and actual report bytes
    have separate pins. Every accepted observation is derived from that report.
    """
    require(type(probe_source_bytes) is bytes and 0 < len(probe_source_bytes) <= 65536
            and release.sha256_bytes(probe_source_bytes) == AUTHENTICATED_INSPECTION_SOURCE_SHA256
            == certificate["probe_source"]["sha256"],
            "normalization whole host probe source differs")
    tree = ast.parse(probe_source_bytes, filename="<reviewed-normalization-source>")
    remote = []
    declared = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id == "REMOTE":
                remote.append(ast.literal_eval(node.value))
            if node.targets[0].id == "REMOTE_SHA":
                declared.append(ast.literal_eval(node.value))
    require(len(remote) == len(declared) == 1 and type(remote[0]) is str
            and declared[0] == AUTHENTICATED_REMOTE_SOURCE_SHA256
            and release.sha256_bytes(remote[0].encode()) == AUTHENTICATED_REMOTE_SOURCE_SHA256,
            "normalization executed remote source differs")
    ast.parse(remote[0], filename="<reviewed-normalization-remote>")
    keys = {
        "actual_evidence_preserved", "actual_receipt_host_sha256", "after_wall_seconds",
        "authorization_sha256", "baseline_host_sha256", "bootstrap_bytes", "bootstrap_sha256",
        "certificate_verified", "comparison_value", "completion_intent_sha256",
        "created_terminal", "custody_helper", "errors", "finished_at_unix",
        "guest_calls_attempted", "guest_proof", "guest_proof_artifact", "guest_timeout_seconds",
        "journal_writes_requested", "main_wall_seconds", "manifest_sha256",
        "old_primary_after", "old_primary_before", "old_primary_preserved", "passed",
        "payload_sha256", "prior_failed_probe", "private_signing_key_bytes_read",
        "probe_source_sha256", "production_acceptance_proven", "protected_after",
        "protected_before", "protected_records_preserved", "raw_guest_receipt",
        "read_only", "request_sha256", "reverse_field", "runtime_changes_requested",
        "saved_preflight", "schema", "script", "source_after", "source_before",
        "source_commit", "source_preserved", "started_at_unix", "transport",
        "transport_reconciliation"}
    require(type(report) is dict and set(report) == keys
            and release.sha256_bytes(_artifact_json_bytes(report)) == AUTHENTICATED_REPORT_SHA256
            == certificate["raw_report"]["sha256"]
            and report["schema"] == AUTHENTICATED_INSPECTION_SCHEMA
            and report["source_commit"] == HISTORICAL_COMMIT
            and report["manifest_sha256"] == HISTORICAL_MANIFEST_SHA
            == certificate["completion_manifest_sha256"]
            and report["request_sha256"] == HISTORICAL_REQUEST_SHA
            == certificate["completion_request_sha256"]
            and report["authorization_sha256"] == HISTORICAL_APPROVAL_SHA
            and report["completion_intent_sha256"] == CONFIRMED_COMPLETION_INTENT_SHA
            == certificate["completion_intent_sha256"]
            and report["probe_source_sha256"] == AUTHENTICATED_REMOTE_SOURCE_SHA256
            and report["reverse_field"] == "OomKillDisable"
            and report["comparison_value"] is False
            and certificate["field"] == "HostConfig.OomKillDisable"
            and certificate["observed_value"] is None
            and certificate["comparison_value"] is False
            and report["actual_receipt_host_sha256"] == CURRENT_FRONTEND_HOST_SHA
            == certificate["current_host_sha256"]
            and report["baseline_host_sha256"] == HISTORICAL_FRONTEND_HOST_SHA
            == certificate["historical_host_sha256"]
            and report["errors"] == []
            and all(report[k] is True for k in (
                "passed", "read_only", "certificate_verified", "actual_evidence_preserved",
                "protected_records_preserved", "old_primary_preserved", "source_preserved"))
            and all(report[k] is False for k in (
                "runtime_changes_requested", "journal_writes_requested",
                "private_signing_key_bytes_read", "production_acceptance_proven")),
            "normalization actual host report or finite scope differs")
    require(all(type(report[k]) is int and report[k] == n for k, n in (
                ("guest_calls_attempted", 1), ("guest_timeout_seconds", 120),
                ("main_wall_seconds", 600), ("after_wall_seconds", 120)))
            and type(report["bootstrap_bytes"]) is int and 0 < report["bootstrap_bytes"] <= 1024 * 1024
            and all(_hash(report[k]) for k in ("bootstrap_sha256", "payload_sha256"))
            and all(type(report[k]) in (int, float) and math.isfinite(report[k])
                    for k in ("started_at_unix", "finished_at_unix"))
            and 0 < report["started_at_unix"] <= report["finished_at_unix"]
            and report["finished_at_unix"] - report["started_at_unix"] <= 720
            and type(certificate["observed_at_unix"]) is int
            and certificate["observed_at_unix"] == int(report["finished_at_unix"]),
            "normalization observation time or transport bounds differ")
    expected_refs = {
        "script": (PROBE_SOURCE_PATH, AUTHENTICATED_INSPECTION_SOURCE_SHA256),
        "custody_helper": (CHECKPOINT / "ORCH21_ERP_COMPLETION_R5_TRANSPORT_RECONCILIATION_20261205.py",
                           CUSTODY_HELPER_SHA),
        "transport_reconciliation": (CHECKPOINT / "ORCH21_ERP_COMPLETION_R5_TRANSPORT_RECONCILIATION_20261205_RESULT.json",
                                     TRANSPORT_REPORT_SHA),
        "raw_guest_receipt": (CHECKPOINT / "ORCH21_ERP_COMPLETION_R5_TRANSPORT_RECONCILIATION_20261205_GUEST.json",
                              TRANSPORT_GUEST_SHA),
        "prior_failed_probe": (CHECKPOINT / "ORCH21_ERP_COMPLETION_R5_HOSTCONFIG_PROOF_20261205.json",
                               PRIOR_FAILED_PROOF_SHA),
        "created_terminal": (Path("/etc/abit-ai/orch21-release-trust") /
                              ("erp-stage-completion-" + completion.ORIGINAL_RELEASE + ".terminal-evidence.json"),
                              completion.TERMINAL_SHA),
        "saved_preflight": (Path("/etc/abit-ai/orch21-release-trust") /
                             (completion.COMPLETION_COMMAND + ".completion-preflight.guest.json"),
                             HISTORICAL_PREFLIGHT_SHA),
    }
    for key, (path, pin) in expected_refs.items():
        value = report[key]
        require(type(value) is dict and set(value) == REFERENCE_KEYS
                and value["path"] == str(path) and value["sha256"] == pin,
                "normalization actual source/antecedent reference differs: " + key)
    require(certificate["historical_terminal_sha256"] == completion.TERMINAL_SHA
            and certificate["saved_preflight_sha256"] == HISTORICAL_PREFLIGHT_SHA
            and certificate["completion_journal_sha256"] == HISTORICAL_JOURNAL_SHA,
            "normalization historical snapshots differ")
    before_source, after_source = report["source_before"], report["source_after"]
    require(type(before_source) is dict and set(before_source) == {"commit", "clean", "source_sha256"}
            and before_source["clean"] is True and before_source["commit"] == HISTORICAL_COMMIT
            and type(before_source["source_sha256"]) is dict
            and len(before_source["source_sha256"]) == 20
            and all(type(path) is str and not path.startswith("/") and ".." not in Path(path).parts
                    and _hash(pin) for path, pin in before_source["source_sha256"].items())
            and hashed(before_source) == AUTHENTICATED_SOURCE_SNAPSHOT_SHA256
            and release.canonical_json(after_source) == release.canonical_json(before_source),
            "normalization historical20 source inventory changed")
    protected = report["protected_before"]
    require(type(protected) is dict and len(protected) == 22
            and hashed(protected) == AUTHENTICATED_PROTECTED_SNAPSHOT_SHA256
            and release.canonical_json(report["protected_after"]) == release.canonical_json(protected),
            "normalization protected22 history changed")
    for path, row in protected.items():
        require(type(path) is str and Path(path).is_absolute()
                and type(row) is dict and set(row) == {
                    "sha256", "bytes", "uid", "gid", "mode", "nlink", "matches_expected"}
                and _hash(row["sha256"]) and type(row["bytes"]) is int and 0 < row["bytes"] <= 1024 * 1024
                and all(type(row[k]) is int and row[k] == n
                        for k, n in (("uid", 0), ("gid", 0), ("mode", 0o600), ("nlink", 1)))
                and row["matches_expected"] is True,
                "normalization historical private custody differs")
    core = report["old_primary_before"]
    require(type(core) is dict and set(core) == {
                "cmdline_sha256", "launcher_sha256", "ledger_dev", "ledger_ino", "pid", "start_ticks"}
            and _hash(core["cmdline_sha256"]) and _hash(core["launcher_sha256"])
            and all(type(core[k]) is int and core[k] > 0
                    for k in ("ledger_dev", "ledger_ino", "pid", "start_ticks"))
            and hashed(core) == AUTHENTICATED_CORE_SHA256
            and release.canonical_json(report["old_primary_after"]) == release.canonical_json(core),
            "normalization changed original Core identity")
    guest = report["guest_proof"]
    guest_keys = {
        "schema", "passed", "read_only", "runtime_changes_requested", "probe_source_sha256",
        "reverse_field", "comparison_value", "request_sha256", "authorization_sha256",
        "completion_intent_sha256", "completion_phase", "completion_effects",
        "completion_operator_sha256", "recovery_operator_sha256", "original_operator_sha256",
        "baseline_host_sha256", "saved_preflight_host_sha256", "before", "after",
        "global_lock_exclusive", "original_process_absent", "original_records_preserved",
        "stable_observation", "exact_single_field_normalization_proven"}
    require(type(guest) is dict and set(guest) == guest_keys
            and guest["schema"] == "abit.orch21.erp-frontend-hostconfig-readback.v1"
            and guest["runtime_changes_requested"] is False
            and all(guest[k] is True for k in (
                "passed", "read_only", "global_lock_exclusive", "original_process_absent",
                "original_records_preserved", "stable_observation", "exact_single_field_normalization_proven"))
            and guest["probe_source_sha256"] == AUTHENTICATED_REMOTE_SOURCE_SHA256
            and guest["reverse_field"] == "OomKillDisable" and guest["comparison_value"] is False
            and guest["request_sha256"] == HISTORICAL_REQUEST_SHA
            and guest["authorization_sha256"] == HISTORICAL_APPROVAL_SHA
            and guest["completion_intent_sha256"] == CONFIRMED_COMPLETION_INTENT_SHA
            and guest["completion_phase"] == "confirmed" and guest["completion_effects"] == ["start:frontend"]
            and guest["completion_operator_sha256"] == HISTORICAL_OPERATOR_SHA
            and guest["recovery_operator_sha256"] == completion.PRIOR_OPERATOR_SHA
            and guest["original_operator_sha256"] == recovery.ORIGINAL_OPERATOR_SHA
            and guest["baseline_host_sha256"] == guest["saved_preflight_host_sha256"]
            == HISTORICAL_FRONTEND_HOST_SHA,
            "normalization confirmed guest proof differs")
    observed = guest["before"]
    require(type(observed) is dict and set(observed) == {
                "identity", "identity_sha256", "host_config_sha256", "reversed_host_config_sha256",
                "observed_oom_kill_disable", "retained_original_identity",
                "retained_original_identity_sha256", "signed_original_host_sha256",
                "full_hostconfig_equals_retained_original"}
            and release.canonical_json(guest["after"]) == release.canonical_json(observed),
            "normalization frontend observations are not complete and stable")
    current = _safe_identity(observed["identity"], running=True)
    retained = _safe_identity(observed["retained_original_identity"], running=False)
    field = observed["observed_oom_kill_disable"]
    require(type(field) is dict and set(field) == {"type", "value"}
            and field["type"] == "NoneType" and field["value"] is None
            and current["id"] == certificate["frontend_container_id"] == completion.FRONTEND_ID
            and retained["id"] != current["id"]
            and observed["identity_sha256"] == hashed(current)
            and observed["retained_original_identity_sha256"] == hashed(retained)
            and observed["host_config_sha256"] == current["host_sha256"]
            == retained["host_sha256"] == observed["signed_original_host_sha256"]
            == CURRENT_FRONTEND_HOST_SHA
            and observed["reversed_host_config_sha256"] == HISTORICAL_FRONTEND_HOST_SHA
            and observed["full_hostconfig_equals_retained_original"] is True
            and current["mounts"] == retained["mounts"] and current["network"] == retained["network"],
            "normalization null-to-false/full-original proof differs")
    artifact = report["guest_proof_artifact"]
    guest_file = _artifact_json_bytes(guest)
    stdout = release.canonical_json(guest) + b"\n"
    require(type(artifact) is dict and set(artifact) == {
                "path", "sha256", "bytes", "uid", "gid", "mode", "nlink"}
            and artifact["path"] == str(CHECKPOINT / (PROBE_STEM + "_GUEST.json"))
            and artifact["sha256"] == release.sha256_bytes(guest_file) == AUTHENTICATED_GUEST_PROOF_SHA256
            and all(type(artifact[k]) is int and artifact[k] == n for k, n in (
                ("bytes", len(guest_file)), ("uid", 722237112), ("gid", 988),
                ("mode", 0o600), ("nlink", 1))), "normalization guest artifact parity differs")
    transport_result = report["transport"]
    require(type(transport_result) is dict and set(transport_result) == {
                "returncode", "stdout_bytes", "stdout_sha256", "stderr_bytes", "stderr_sha256"}
            and type(transport_result["returncode"]) is int and transport_result["returncode"] == 0
            and type(transport_result["stderr_bytes"]) is int and transport_result["stderr_bytes"] == 0
            and transport_result["stderr_sha256"] == release.sha256_bytes(b"")
            and type(transport_result["stdout_bytes"]) is int
            and transport_result["stdout_bytes"] == len(stdout) <= 16384
            and transport_result["stdout_sha256"] == release.sha256_bytes(stdout),
            "normalization actual transport was not admissible")
    return {
        "frontend_identity": copy.deepcopy(current),
        "retained_original_identity": copy.deepcopy(retained),
        "signed_original_host_sha256": CURRENT_FRONTEND_HOST_SHA,
        "full_hostconfig_equals_retained_original": True,
        "probe_source_sha256": AUTHENTICATED_INSPECTION_SOURCE_SHA256,
        "remote_probe_source_sha256": AUTHENTICATED_REMOTE_SOURCE_SHA256,
        "raw_report_sha256": AUTHENTICATED_REPORT_SHA256,
        "old_primary_identity": copy.deepcopy(core),
        "source_sha256": copy.deepcopy(before_source["source_sha256"]),
        "observed_at_unix": certificate["observed_at_unix"],
        "transport_report_sha256": TRANSPORT_REPORT_SHA,
        "transport_guest_sha256": TRANSPORT_GUEST_SHA,
    }

def _authenticate_inspection_report(certificate, directory):
    """Strict private-file boundary; pure validation is separately reusable."""
    directory = Path(directory)
    stage._private_directory(directory)
    source_ref, report_ref = certificate["probe_source"], certificate["raw_report"]
    prefix = "erp-stage-reconciliation-" + RECONCILIATION_COMMAND
    source_path = directory / (prefix + ".normalization-probe.py")
    report_path = directory / (prefix + ".normalization-report.json")
    require(source_ref["path"] == str(source_path) and report_ref["path"] == str(report_path)
            and source_ref["sha256"] == AUTHENTICATED_INSPECTION_SOURCE_SHA256
            and report_ref["sha256"] == AUTHENTICATED_REPORT_SHA256,
            "normalization private source/report location differs")
    require(transport._private_artifact_sha256(source_path, maximum=65536)
            == source_ref["sha256"], "normalization private source custody differs")
    raw_source = release._read_regular(source_path, 65536)
    require(release.sha256_bytes(raw_source) == source_ref["sha256"],
            "normalization private source changed")
    report = _reference(report_ref, directory, report_path.name, maximum=131072)
    value = _validate_inspection_payload(certificate, report, raw_source)
    require(transport._private_artifact_sha256(source_path, maximum=65536)
            == source_ref["sha256"], "normalization source custody changed during validation")
    return value

def _load_certificate(manifest, directory):
    value = _reference(manifest["normalization_certificate"], directory)
    _certificate_shape(value, manifest)
    inspection = _authenticate_inspection_report(value, directory)
    require(release.canonical_json(inspection["old_primary_identity"])
            == release.canonical_json(manifest["old_primary_identity"])
            and all(inspection["source_sha256"].get(path)
                    == manifest["historical_completion"]["source_sha256"][name]
                    for name, path in completion.SOURCE_PATHS.items()),
            "normalization proof does not bind the exact original source/Core")
    result = copy.deepcopy(value)
    result["_inspection"] = inspection
    return result

def _common_receipt_fields(manifest):
    old = manifest["historical_completion"]
    return {
        "historical_source_commit": old["source_commit"],
        "historical_completion_manifest_sha256": old["host_manifest"]["sha256"],
        "historical_completion_journal_sha256": old["host_journal"]["sha256"],
        "historical_saved_preflight_sha256": old["saved_preflight"]["sha256"],
        "historical_approval_sha256": old["approval_sha256"],
        "historical_request_sha256": old["request_sha256"],
        "historical_completion_intent_sha256": old["guest_intent_sha256"],
        "normalization_certificate_sha256": manifest["normalization_certificate"]["sha256"],
        "read_only": True, "permitted_effects": [],
    }

def _fresh(authority, *, now=None):
    completion._require_fresh_receipts(authority["receipts"], now=now)

def verify_reconciliation_authorization(manifest, digest, commit, receipts_dir, trust_dir,
                                        *, historical, certificate, now=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
    stage._private_directory(Path(receipts_dir))
    checked_at = int(time.time()) if now is None else now
    require(type(checked_at) is int and checked_at > 0, "reconciliation authorization time differs")
    policy = release._v2_signoff_policy(manifest, manifest["source_sha256"])
    expected_common = _common_receipt_fields(manifest)
    receipts, hashes, identities = {}, {}, []
    for role in ROLES:
        envelope, envelope_sha = _private_json(
            _receipt_path(receipts_dir, manifest["reconciliation_command_id"], role), 65536)
        require(type(envelope) is dict and set(envelope) == {"receipt", "signature"},
                "reconciliation envelope shape differs")
        receipt = envelope["receipt"]
        require(type(receipt) is dict and receipt.get("schema") == RECEIPT_SCHEMA
                and receipt.get("purpose") == PURPOSE and receipt.get("kind") == role
                and receipt.get("status") == ROLES[role] and receipt.get("manifest_sha256") == digest
                and receipt.get("commit") == commit and receipt.get("release_id") == completion.ORIGINAL_RELEASE
                and receipt.get("command_id") == completion.ORIGINAL_COMMAND
                and receipt.get("recovery_command_id") == completion.PRIOR_COMMAND
                and receipt.get("completion_command_id") == completion.COMPLETION_COMMAND
                and receipt.get("reconciliation_command_id") == RECONCILIATION_COMMAND
                and receipt.get("site_id") == stage.SITE
                and all(receipt.get(k) == v for k, v in expected_common.items())
                and receipt.get("read_only") is True
                and all(receipt.get(k) is False for k in PERMISSION_KEYS)
                and receipt.get("normalization_probe_source_sha256") == certificate["probe_source"]["sha256"]
                and receipt.get("normalization_raw_report_sha256") == certificate["raw_report"]["sha256"],
                "reconciliation receipt binds another purpose/source/history")
        public = load_pem_public_key(release._read_regular(release._trusted_key(trust_dir, role), 8192))
        require(isinstance(public, Ed25519PublicKey), "reconciliation requires Ed25519 role keys")
        identities.append(public.public_bytes(Encoding.Raw, PublicFormat.Raw))
        try:
            public.verify(base64.b64decode(envelope["signature"], validate=True),
                          release.canonical_json(receipt))
        except Exception as error:
            raise ReconciliationBlocked("reconciliation signature differs: " + role) from error
        issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
        require(type(issued) is int and type(expires) is int and 0 < issued <= checked_at + 30
                and checked_at < expires and 0 < expires - issued <= MAX_AUTH_SECONDS,
                "reconciliation authority is not fresh")
        if role == "operator_recovery":
            require(receipt.get("old_primary_identity") == manifest["old_primary_identity"]
                    and receipt.get("mutation_scope") == PURPOSE
                    and receipt.get("historical_authority_verified") is True
                    and receipt.get("original_journals_preserved") is True,
                    "reconciliation operator scope differs")
        if role == "backup":
            prior = historical["authority"]["receipts"]["backup"]
            require(receipt.get("artifacts") == prior.get("artifacts")
                    and receipt.get("historical_backup_authority_verified") is True
                    and receipt.get("protected_shared_sites") == ["erp.abit.ai", "megabuild.abit.ai"],
                    "reconciliation backup lineage differs")
        if role in ("independent_review", "qa", "release_approval"):
            release.verify_v2_signoff_receipt(role, receipt, policy)
            require(receipt.get("decision") == "ACCEPTED", "reconciliation review not accepted")
        if role == "independent_review":
            require(all(receipt.get(k) is True for k in (
                "read_only_scope_reviewed", "normalization_proof_reviewed",
                "historical_authority_reviewed", "raw_evidence_preserved")),
                "reconciliation review omitted finite proof boundaries")
        if role == "azure_ci":
            release.verify_azure_ci_source_readback(receipt, manifest)
            require(type(receipt.get("pipeline_run_id")) is int and receipt["pipeline_run_id"] > 0
                    and all(type(receipt.get(k)) is int and receipt[k] == n
                            for k, n in (("pipeline_id", 191), ("queue_id", 2442),
                                         ("pool_id", 121), ("agent_id", 258)))
                    and receipt.get("source_commit") == commit
                    and receipt.get("erp_app_commit") == manifest["native_erp_deployment"]["app_commit"]
                    and receipt.get("erp_app_tree") == manifest["native_erp_deployment"]["app_tree"]
                    and receipt.get("erp_completion_reconciliation_tests_passed") is True
                    and receipt.get("reconciliation_source_sha256") == manifest["source_sha256"]
                    and receipt.get("artifact_sha256") == manifest["reconciliation_ci_sha256"],
                    "reconciliation requires new exact-current-source Azure evidence")
        if role == "qa":
            require(receipt.get("artifact_sha256") == receipts["azure_ci"]["artifact_sha256"],
                    "reconciliation QA and CI artifact differ")
        if role == "release_approval":
            require(receipt.get("evidence_envelope_sha256") == hashes
                    and receipt.get("approved_by") == policy["operator_id"],
                    "reconciliation approval does not bind its five prerequisites")
        receipts[role], hashes[role] = receipt, envelope_sha
    require(len(set(identities)) == len(ROLES), "reconciliation roles share a signing identity")
    authority = {"receipts": receipts, "envelope_sha256": hashes}
    _fresh(authority, now=None if now is None else checked_at)
    return authority

def _normalization_view(raw, historical, certificate):
    """Return a comparison-only copy; the raw observation is never changed."""
    require(type(raw) is dict and raw.get("mode") == "verify"
            and raw.get("status") == "confirmed" and raw.get("phase") == "confirmed"
            and raw.get("completion_confirmed") is True
            and raw.get("completion_intent_sha256") == certificate["completion_intent_sha256"]
            and raw.get("request_sha256") == certificate["completion_request_sha256"],
            "normalization requires the confirmed bound05 guest intent")
    before = historical["before"]["detail"]["container_roles"]["frontend"]
    terminal = historical["terminal"]["guest"]["containers"]["frontend"]["identity"]
    rows = raw.get("detail", {}).get("container_roles")
    require(type(rows) is dict and "frontend" in rows and type(rows["frontend"]) is dict,
            "normalization lacks actual frontend identity")
    observed = rows["frontend"]
    inspection = certificate.get("_inspection")
    require(type(inspection) is dict
            and release.canonical_json(observed) == release.canonical_json(inspection["frontend_identity"])
            and release.canonical_json(raw["detail"]["retained_original_app_containers"]["frontend"])
                == release.canonical_json(inspection["retained_original_identity"])
            and release.canonical_json(inspection["retained_original_identity"])
                == release.canonical_json(dict(historical["guest"]["containers"]["frontend"], running=False))
            and inspection["signed_original_host_sha256"] == certificate["current_host_sha256"]
            and inspection["full_hostconfig_equals_retained_original"] is True,
            "normalization current/retained full identity differs from authenticated proof")
    require(observed.get("id") == before.get("id") == terminal.get("id")
            == certificate["frontend_container_id"] == completion.FRONTEND_ID
            and observed.get("running") is True and before.get("running") is False
            and terminal.get("running") is False
            and observed.get("host_sha256") == certificate["current_host_sha256"]
            and before.get("host_sha256") == terminal.get("host_sha256")
            == certificate["historical_host_sha256"]
            and certificate["observed_value"] is None and certificate["comparison_value"] is False
            and certificate["current_host_sha256"] != certificate["historical_host_sha256"],
            "normalization raw/current/historical hashes differ")
    raw_bytes = release.canonical_json(raw)
    view = copy.deepcopy(raw)
    view["detail"]["container_roles"]["frontend"]["host_sha256"] = certificate["historical_host_sha256"]
    restored = copy.deepcopy(view)
    restored["detail"]["container_roles"]["frontend"]["host_sha256"] = certificate["current_host_sha256"]
    require(release.canonical_json(restored) == raw_bytes
            and release.canonical_json(raw) == raw_bytes,
            "normalization comparison changed another field or raw evidence")
    return view, {
        "certificate_schema": CERTIFICATE_SCHEMA,
        "frontend_container_id": completion.FRONTEND_ID,
        "field": "HostConfig.OomKillDisable", "observed_value": None, "comparison_value": False,
        "raw_host_sha256": certificate["current_host_sha256"],
        "historical_host_sha256": certificate["historical_host_sha256"],
        "raw_receipt_sha256": release.sha256_bytes(raw_bytes),
        "validation_view_sha256": hashed(view),
        "comparison_only": True, "raw_receipt_preserved": True,
        "remote_probe_source_sha256": inspection["remote_probe_source_sha256"],
        "signed_original_host_sha256": inspection["signed_original_host_sha256"],
        "full_hostconfig_equals_retained_original": True,
    }

class FixedReadonlyReconciliationActions:
    """Composition, no old global binding and no exposed mutation operation."""
    def __init__(self, manifest, historical, source_root):
        self.manifest = copy.deepcopy(manifest)
        self.historical = copy.deepcopy(historical)
        self.source_root = Path(source_root)
        self.read_only = True
        self._historical_actions = completion.FixedCompletionActions(
            historical["manifest"], historical["original"], historical["guest"],
            source_root, historical["request"], read_only=True)

    def read_primary(self):
        return self._historical_actions.read_primary()

    def verify_guest(self):
        return self._historical_actions.guest_call("verify", self.historical["request"])

    def postcheck(self, raw_detail):
        return self._historical_actions.postcheck(self.historical["original"], raw_detail)

def _source_and_history_unchanged(manifest, digest, commit, path, directory, trust_dir,
                                  source_root, historical, certificate, authority):
    again, actual_digest = _private_json(path)
    require(again == manifest and actual_digest == digest
            and _verify_current_source(manifest, source_root) == commit,
            "reconciliation source or manifest changed")
    after = _load_historical_context(manifest, directory, trust_dir, source_root)
    require(after == historical, "reconciliation changed historical authority/evidence")
    require(_load_certificate(manifest, directory) == certificate,
            "reconciliation normalization evidence changed")
    for role, expected in authority["envelope_sha256"].items():
        _, actual = _private_json(_receipt_path(directory, RECONCILIATION_COMMAND, role), 65536)
        require(actual == expected, "reconciliation authority changed")
    _fresh(authority)

def _result(manifest, digest, commit, authority, historical, *, raw=None,
            proof=None, postcheck=None, failure=None):
    verified = proof is not None and postcheck is not None and failure is None
    return {
        "schema": RESULT_SCHEMA, "purpose": PURPOSE,
        "release_id": completion.ORIGINAL_RELEASE, "command_id": completion.ORIGINAL_COMMAND,
        "recovery_command_id": completion.PRIOR_COMMAND,
        "completion_command_id": completion.COMPLETION_COMMAND,
        "reconciliation_command_id": RECONCILIATION_COMMAND,
        "commit": commit, "manifest_sha256": digest,
        "authorization_sha256": authority["envelope_sha256"]["release_approval"],
        "historical_commit": HISTORICAL_COMMIT,
        "historical_manifest_sha256": manifest["historical_completion"]["host_manifest"]["sha256"],
        "historical_authorization_sha256": manifest["historical_completion"]["approval_sha256"],
        "historical_journal_sha256": historical["journal_sha256"],
        "historical_saved_preflight_sha256": manifest["historical_completion"]["saved_preflight"]["sha256"],
        "historical_request_sha256": manifest["historical_completion"]["request_sha256"],
        "normalization_certificate_sha256": manifest["normalization_certificate"]["sha256"],
        "reconciliation_ci_sha256": manifest["reconciliation_ci_sha256"],
        "status": "verified" if verified else "held",
        "read_only": True, "reconciliation_verified": verified,
        "guest_completion_confirmed": proof is not None,
        "guest_proof_verified_at_unix": (proof["guest_proof_verified_at_unix"] if proof is not None else None),
        "original_completion_acknowledged": False,
        "original_stage_confirmed": False, "prior_recovery_confirmed": False,
        "mutation_dispatched": False, "mutation_outcome_unknown": False,
        "mutation_performed": False, "prefix_replayed": False, "migration_replayed": False,
        "original_journals_modified": False, "v2_activation_performed": False,
        "production_acceptance_proven": False, "v1_registration_proven": False,
        "automatic_retry_permitted": False,
        "guest_receipt": raw, "guest_receipt_sha256": hashed(raw) if type(raw) is dict else None,
        "normalization_proof": proof, "postdeployment_verified": verified,
        "postdeployment": postcheck, "host_failure": failure,
    }

def _run_readonly(manifest, digest, commit, authority, historical, certificate, actions, verify_unchanged):
    raw = proof = postcheck = None
    try:
        require(actions.read_only is True and actions.manifest == manifest
                and actions.historical == historical, "reconciliation action binding differs")
        _fresh(authority)
        require(actions.read_primary() == manifest["old_primary_identity"],
                "Core changed before read-only reconciliation")
        raw = actions.verify_guest()
        guest_proof_time = int(time.time())
        require(guest_proof_time > 0, "guest proof observation time differs")
        if type(raw) is dict and raw.get("status") == "held":
            completion._confirm_guest(raw, historical["manifest"], historical["request"],
                historical["original"], historical["guest"], "verify", allow_held=True,
                now_unix=guest_proof_time)
            verify_unchanged()
            require(actions.read_primary() == manifest["old_primary_identity"],
                    "Core changed during held read-only reconciliation")
            return _result(manifest, digest, commit, authority, historical, raw=raw)
        view, candidate = _normalization_view(raw, historical, certificate)
        completion._confirm_guest(view, historical["manifest"], historical["request"],
            historical["original"], historical["guest"], "verify", now_unix=guest_proof_time)
        completion._inventory_equal(historical["before"], view)
        require(hashed(raw) == candidate["raw_receipt_sha256"],
                "raw receipt changed during normalized validation")
        proof = dict(candidate, guest_proof_verified_at_unix=guest_proof_time,
                     normalization_certificate_sha256=manifest["normalization_certificate"]["sha256"],
                     probe_source_sha256=certificate["probe_source"]["sha256"],
                     raw_report_sha256=certificate["raw_report"]["sha256"])
        require(actions.read_primary() == manifest["old_primary_identity"],
                "Core changed during read-only reconciliation")
        _fresh(authority)
        # RAW detail is essential: the postcheck compares actual Docker hashes.
        postcheck = actions.postcheck(raw["detail"])
        require(type(postcheck) is dict and postcheck.get("passed") is True
                and postcheck.get("old_primary_identity_preserved") is True
                and postcheck.get("old_primary_identity") == manifest["old_primary_identity"]
                and all(postcheck.get(k) is False for k in (
                    "work_submitted", "runtime_changes_requested", "guest_file_writes_requested",
                    "v2_activation_performed", "original_stage_confirmed",
                    "v1_registration_proven", "production_acceptance_proven")),
                "read-only postdeployment proof differs")
        require(actions.read_primary() == manifest["old_primary_identity"],
                "Core changed during read-only postdeployment checks")
        verify_unchanged()
        return _result(manifest, digest, commit, authority, historical,
                       raw=raw, proof=proof, postcheck=postcheck)
    except Exception as error:
        # Keep the actual received observation; never synthesize a guest receipt.
        if type(raw) is not dict:
            raw = None
        failure = {"check_code": "READONLY_RECONCILIATION_HELD",
                   "exception_type": type(error).__name__[:120]}
        return _result(manifest, digest, commit, authority, historical,
                       raw=raw, proof=proof, postcheck=postcheck, failure=failure)

def reconcile_completion(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                         *, guest_manifest_copy):
    _enabled()
    require(os.geteuid() == 0, "read-only reconciliation requires the protected operator context")
    path, directory = Path(manifest_path), Path(receipts_dir)
    source_root = Path(source_root)
    trust_dir = Path(trust_dir)
    require(path.parent == directory, "reconciliation manifest/receipt directories differ")
    manifest, digest, commit = load_reconciliation_manifest(path, expected_sha256, source_root)
    historical = _load_historical_context(manifest, directory, trust_dir, source_root)
    prior = historical["manifest"]["prior_recovery"]
    prior_document = completion._reference(prior["host_manifest"])
    require(Path(guest_manifest_copy) == Path(prior_document["original_stage"]["guest_manifest"]["path"]),
            "reconciliation original guest copy differs")
    certificate = _load_certificate(manifest, directory)
    authority = verify_reconciliation_authorization(manifest, digest, commit, directory,
        trust_dir, historical=historical, certificate=certificate)
    actions = FixedReadonlyReconciliationActions(manifest, historical, source_root)
    def unchanged():
        _source_and_history_unchanged(manifest, digest, commit, path, directory, trust_dir,
                                      source_root, historical, certificate, authority)
    return _run_readonly(manifest, digest, commit, authority, historical,
                         certificate, actions, unchanged)

def main(argv=None):
    _enabled()
    parser = argparse.ArgumentParser(description="Read-only reconciliation of immutable frontend completion05")
    parser.add_argument("--reconcile-completion", action="store_true", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--receipts-dir", required=True)
    parser.add_argument("--trust-dir", required=True)
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--guest-operator-manifest-copy", "--guest-manifest-copy",
                        dest="guest_manifest_copy", required=True)
    args = parser.parse_args(argv)
    result = reconcile_completion(args.manifest, args.manifest_sha256,
        args.receipts_dir, args.trust_dir, args.source_root,
        guest_manifest_copy=args.guest_manifest_copy)
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False))
    return 0 if result["reconciliation_verified"] is True else 2

if __name__ == "__main__":
    raise SystemExit(main())
