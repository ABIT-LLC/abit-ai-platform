"""One-shot, separately authorized completion of the held ERP frontend step.

The original stage and recovery records remain immutable.  Only the already
created, pinned frontend may be started; all other guest operations are reads.
"""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import time

HERE = Path(__file__).resolve().parent

def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("reviewed completion dependency unavailable")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

recovery = _module("orch21_completion_recovery", HERE / "erp_stage_recovery_controller.py")
stage, release, transport = recovery.stage, recovery.release, recovery.transport
CompletionBlocked = release.ReleaseBlocked
SCHEMA = "abit.orch21.erp-postmigration-completion.v1"
REQUEST_SCHEMA = "abit.orch21.erp-postmigration-completion.request.v1"
RECEIPT_SCHEMA = "abit.orch21.erp-postmigration-completion.receipt.v1"
PURPOSE = "complete_erp_frontend_only"
ROLES = dict(recovery.ROLES)
HASH, COMMIT = stage.HASH, stage.COMMIT
COMPLETION_ID = re.compile(r"[A-Z0-9-]{8,100}\Z")
ORIGINAL_RELEASE = "ABIT-ORCH-21-20261205-v2-r3"
ORIGINAL_COMMAND = "ORCH21-ERP-STAGE-20261205-03"
PRIOR_COMMAND = "ORCH21-ERP-RECOVER-20261205-04"
COMPLETION_COMMAND = "ORCH21-ERP-COMPLETE-20261205-05"
PRIOR_COMMIT = "954b5ab345b4e381f90865434ca6f057486a9531"
PRIOR_MANIFEST_SHA = "a0686f4a53cbfa32ae30f00681f293b9d56f79a13b8254bab14052a31466af09"
PRIOR_JOURNAL_SHA = "24e9cfbc321a4eaa1c6bad2fd413a4a0de908fc5d3de58e4bea86fe9ab60322d"
PRIOR_HELD_SHA = "1230d2a7c4da8ccdea0e751a13a22e87fa01033f8bdea5301615f1b763547042"
PRIOR_APPROVAL_SHA = "2fc305f457ece06a6bc14021b2ebe7d6ccdbba0e688fba3186d4b4e70633874f"
PRIOR_REQUEST_SHA = "d95e043aefa9c14f2876ac48786c34f593b5c925df0f2fd3dc7057409168457e"
PRIOR_INTENT_SHA = "856eb352c9cfff370093750c14a6ec194b395bda3ca8f23d33c61ee03c6b1089"
PRIOR_OPERATOR_SHA = "01af29acaa34c99b3f1bc1caf3344e4b60479da55f15d6fdec4fe9b1a2f07e5c"
PRIOR_CONTROLLER_SHA = "ea0c4759086bfd26dbf789b4ce820b3a134af8ecd0f7278928b86fb514de01ee"
TERMINAL_SHA = "7ef673584b29fa4852a74b6a21ad702b3ba9671d557f9e8ae974396596d80e18"
FRONTEND_ID = "3661059ffdcea78d0d82f92a047c516db0dcfd5ae9b86bb9e21a79e9d0c89a1b"
EXPECTED_PRIOR_PHASE = "after:maintenance-off:megabuild.abit.ai"
PRIOR_EFFECTS = (
    "replace-guard", "start-unit:abit-erp-agentic-channel.service",
    "start-unit:erp-abit-queue-default.service", "start-unit:erp-abit-queue-short-long.service",
    "start-unit:erp-abit-queue-webhook-a.service", "start-unit:erp-abit-queue-webhook-b.service",
    "start:scheduler", "maintenance-off:erp.abit.ai", "maintenance-off:megabuild.abit.ai",
)
SOURCE_PATHS = dict(recovery.SOURCE_PATHS,
    completion_controller="deployment/abitdot-only-continuation-20261123/erp_stage_completion_controller.py",
    completion_operator="deployment/linux/abit-ai/erp_postmigration_completion_operator.py")
REQUEST_KEYS = frozenset((
    "schema", "completion_command_id", "release_id", "original_stage_command_id",
    "prior_recovery_command_id", "prior_recovery_manifest_sha256",
    "prior_recovery_host_journal_sha256", "prior_recovery_intent_sha256",
    "prior_recovery_held_receipt_sha256", "prior_recovery_request_sha256",
    "prior_recovery_approval_sha256", "terminal_evidence_sha256", "frontend_container_id",
    "recovery_operator_sha256", "prior_recovery_request",
))
SAFETY_KEYS = frozenset((
    "prefix_replayed", "migration_replayed", "search_index_replayed", "containers_replaced",
    "prior_journals_modified", "v2_activated", "database_rollback_performed",
))
PERMISSION_KEYS = (
    "v2_activation_permitted", "database_rollback_permitted", "migration_replay_permitted",
    "index_replay_permitted", "prefix_replay_permitted", "original_request_replayed",
)
LINEAGE_FIELDS = (
    "native_erp_site_id", "native_governance_pr20_head", "native_governance_pr22_head",
    "native_erp_source", "native_erp_deployment", "old_primary_identity",
    "ssh_config_sha256", "release_authorization",
)
APPROVED_COMPLETION = None
MAX_AUTH_SECONDS = 3600
READ_ONLY_GUEST_TIMEOUT_SECONDS = 900
COMPLETION_GUEST_TIMEOUT_SECONDS = 2100

def require(condition, message):
    if not condition:
        raise CompletionBlocked(message)

def hashed(value):
    return release.sha256_bytes(release.canonical_json(value))

def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None

def _private_json(path, maximum=4*1024*1024):
    return stage._private_json(Path(path), maximum)

def _reference(item):
    return recovery._reference(item)

def _valid_command(command):
    return type(command) is str and COMPLETION_ID.fullmatch(command) and command == COMPLETION_COMMAND

def _receipt_path(directory, completion_command_id, role):
    require(_valid_command(completion_command_id) and role in ROLES,
            "invalid completion receipt identity")
    return Path(directory) / ("erp-stage-completion-" + completion_command_id + "." + role + ".json")

def _git_blob(root, commit, relative):
    require(type(commit) is str and COMMIT.fullmatch(commit) and relative in SOURCE_PATHS.values(),
            "completion historical source scope differs")
    result = subprocess.run(["git", "-C", str(root), "show", commit + ":" + relative],
                            capture_output=True, timeout=30, check=False,
                            env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"))
    require(result.returncode == 0 and len(result.stdout) <= 4*1024*1024,
            "completion committed source unavailable")
    return result.stdout

def _verify_current_source(manifest, source_root):
    hashes = manifest.get("source_sha256")
    require(type(hashes) is dict and set(hashes) == set(SOURCE_PATHS)
            and all(_hash(value) for value in hashes.values()), "completion source inventory differs")
    commit = release.verify_source_identity(manifest, source_root)
    root = Path(source_root).resolve(strict=True).parents[1]
    for name, relative in SOURCE_PATHS.items():
        require(release._v2_regular_sha256(root / relative) == hashes[name]
                == release.sha256_bytes(_git_blob(root, commit, relative)),
                "completion source is not the exact current commit: " + name)
        if name in recovery.SOURCE_PATHS:
            require(hashes[name] == release.sha256_bytes(_git_blob(root, PRIOR_COMMIT, relative)),
                    "completion changed a preserved predecessor helper: " + name)
    for name, path in (
        ("completion_controller", Path(__file__).resolve()),
        ("recovery_controller", Path(recovery.__file__).resolve()),
        ("stage_controller", Path(stage.__file__).resolve()),
        ("release_controller", Path(release.__file__).resolve()),
        ("operator_transport", Path(transport.__file__).resolve()),
    ):
        require(release._v2_regular_sha256(path) == hashes[name],
                "executing completion dependency differs: " + name)
    require(hashes["recovery_operator"] == PRIOR_OPERATOR_SHA
            and hashes["recovery_controller"] == PRIOR_CONTROLLER_SHA,
            "completion requires the unchanged reviewed recovery helpers")
    policy = release._v2_signoff_policy(manifest, hashes)
    delegation = json.loads(release._read_regular(root / SOURCE_PATHS["signoff_delegation"]))
    require(delegation.get("operator_id") == policy["operator_id"]
            and delegation.get("mode") == policy["mode"]
            and delegation.get("runtime_guard_waiver_allowed") is False
            and delegation.get("uncertain_operation_replay_allowed") is False
            and "erp_deployment" in delegation.get("authorized_roles", []),
            "completion delegation cannot waive runtime guards")
    return commit

def _prior_documents(manifest):
    prior = _reference(manifest["prior_recovery"]["host_manifest"])
    original, guest = recovery._original_documents(prior)
    return prior, original, guest

def _terminal(manifest):
    evidence = _reference(manifest["prior_recovery"]["terminal_evidence"])
    guest = evidence.get("guest")
    require(type(guest) is dict and evidence.get("schema") ==
            "abit.orch21.erp-recovery-held-host-evidence.v1"
            and evidence.get("read_only") is True and evidence.get("returncode") == 0
            and type(evidence.get("returncode")) is int and evidence.get("stderr_bytes") == 0
            and evidence.get("source_commit") == PRIOR_COMMIT
            and evidence.get("trust_unchanged") is True
            and evidence.get("trust_before") == evidence.get("trust_after")
            and guest.get("read_only") is True and guest.get("guest_writes") is False
            and guest.get("diagnostic_completed") is True
            and guest.get("protected_state_unchanged") is True
            and guest.get("operation_lock_exclusive") is True
            and guest.get("before") == guest.get("after"),
            "completion terminal diagnostic is not an immutable read-only observation")
    for field in ("process_before", "process_after"):
        item = guest.get(field)
        require(type(item) is dict
                and type(item.get("recognized_operator_or_migration_count")) is int
                and item["recognized_operator_or_migration_count"] == 0,
                "predecessor operation is not demonstrably terminal")
    intent_path = "/root/orch21-erp-" + ORIGINAL_RELEASE + "-postmigration-recovery.intent.json"
    item = guest["after"].get(intent_path)
    require(type(item) is dict and item.get("sha256") == PRIOR_INTENT_SHA
            and item.get("uid") == 0 and item.get("gid") == 0 and item.get("mode") == 0o600,
            "completion prior guest intent custody differs")
    intent = item.get("value")
    require(type(intent) is dict and intent.get("phase") == EXPECTED_PRIOR_PHASE
            and intent.get("effects") == list(PRIOR_EFFECTS)
            and intent.get("completion_sha256") is None
            and intent.get("request_sha256") == PRIOR_REQUEST_SHA
            and intent.get("authorization_sha256") == PRIOR_APPROVAL_SHA
            and intent.get("recovery_command_id") == PRIOR_COMMAND
            and intent.get("release_id") == ORIGINAL_RELEASE
            and intent.get("original_command_id") == ORIGINAL_COMMAND
            and intent.get("guard_candidate_sha256") == recovery.GUARD_AFTER_SHA,
            "completion prior effects are not the exact acknowledged prefix")
    identity = guest.get("identity_probe", {}).get("value", {})
    require(guest.get("identity_probe", {}).get("returncode") == 0
            and guest.get("identity_probe", {}).get("stderr_bytes") == 0
            and identity.get("ready") is True and type(identity.get("status_code")) is int
            and identity["status_code"] == 200 and identity.get("site") == stage.SITE
            and identity.get("service_user") == "ai-developer@abitcons.com"
            and type(identity.get("native_uid")) is int and identity["native_uid"] == 1000
            and _hash(identity.get("response_sha256")),
            "completion diagnostic does not establish native authentication")
    rows = guest.get("containers")
    require(type(rows) is dict and set(rows) == transport.GUEST_CONTAINER_ROLES,
            "completion terminal container inventory differs")
    for role, row in rows.items():
        require(type(row) is dict and type(row.get("identity")) is dict
                and type(row.get("restart_count")) is int and row["restart_count"] == 0
                and row["identity"].get("running") is (role != "frontend")
                and row.get("state", {}).get("Running") is (role != "frontend")
                and row.get("state", {}).get("Restarting") is False
                and row.get("state", {}).get("Paused") is False
                and row.get("state", {}).get("Dead") is False
                and row.get("state", {}).get("OOMKilled") is False,
                "completion diagnostic mixed container state differs")
    require(rows["frontend"]["identity"].get("id") == FRONTEND_ID
            and rows["frontend"]["state"].get("Status") == "created",
            "completion may start only the original stopped frontend")
    return evidence

def _load_prior_lineage(manifest, source_root):
    prior, original, guest = _prior_documents(manifest)
    require(prior.get("schema") == recovery.SCHEMA and prior.get("purpose") == recovery.PURPOSE
            and prior.get("release_id") == ORIGINAL_RELEASE
            and prior.get("command_id") == ORIGINAL_COMMAND
            and prior.get("recovery_command_id") == PRIOR_COMMAND
            and prior.get("worktree") == {"head": PRIOR_COMMIT, "dirty": False}
            and prior.get("source_sha256", {}).get("recovery_operator") == PRIOR_OPERATOR_SHA
            and prior.get("source_sha256", {}).get("recovery_controller") == PRIOR_CONTROLLER_SHA,
            "completion prior recovery manifest differs")
    root = Path(source_root).resolve(strict=True).parents[1]
    require(type(prior.get("source_sha256")) is dict
            and set(prior["source_sha256"]) == set(recovery.SOURCE_PATHS),
            "completion historical recovery source inventory differs")
    for name, relative in recovery.SOURCE_PATHS.items():
        require(prior["source_sha256"][name] == release.sha256_bytes(_git_blob(root, PRIOR_COMMIT, relative))
                == release._v2_regular_sha256(root / relative),
                "completion historical recovery helper changed: " + name)
    original, guest, original_rows = recovery._load_original_lineage(prior, source_root)
    for field in LINEAGE_FIELDS:
        require(manifest.get(field) == prior.get(field) == original.get(field),
                "completion canonical original binding changed: " + field)
    ref = manifest["prior_recovery"]["host_journal"]
    raw, rows = recovery._history(Path(ref["path"]).parent, prior, PRIOR_MANIFEST_SHA, PRIOR_COMMIT)
    require(release.sha256_bytes(raw) == PRIOR_JOURNAL_SHA
            and Path(ref["path"]) == recovery._journal_path(Path(ref["path"]).parent, prior)
            and [row.get("phase") for row in rows] == [
                "opened", "recovery_authorized", "recovery_preflight_verified",
                "recovery_intent", "held_for_operator_reconciliation"]
            and rows[-1].get("reason") == "ReleaseBlocked"
            and all(type(row.get("at_ns")) is int and row["at_ns"] > 0 for row in rows)
            and all(a["at_ns"] <= b["at_ns"] for a, b in zip(rows, rows[1:])),
            "completion predecessor journal is not the exact held attempt")
    grant = rows[1]
    require(grant.get("approval_sha256") == PRIOR_APPROVAL_SHA
            and grant.get("request_sha256") == PRIOR_REQUEST_SHA,
            "completion predecessor dispatch authority differs")
    terminal = _terminal(manifest)
    require(type(terminal.get("started_at_unix")) in (int, float)
            and terminal["started_at_unix"] * 1_000_000_000 >= rows[-1]["at_ns"],
            "completion diagnostic predates the prior failure")
    held = _reference(manifest["prior_recovery"]["held_guest_receipt"])
    recovery._confirm_guest(held, prior, manifest["guest_request"]["prior_recovery_request"],
                            original, guest, "recover", allow_held=True)
    require(held.get("status") == "held" and held.get("phase") == EXPECTED_PRIOR_PHASE
            and held.get("recovery_intent_sha256") == PRIOR_INTENT_SHA
            and held.get("guard_sha256") == recovery.GUARD_AFTER_SHA
            and held.get("detail") == {"check_code": "NATIVE_IDENTITY_READBACK"},
            "completion predecessor result is not the reviewed held prefix")
    return prior, original, guest, rows, original_rows, terminal

def load_completion_manifest(path, expected_sha256, source_root):
    path = Path(path)
    stage._private_directory(path.parent)
    value, digest = _private_json(path)
    require(_hash(expected_sha256) and digest == expected_sha256,
            "completion manifest digest differs")
    require(type(value) is dict and set(value) == {
        "schema", "purpose", "ready_for_completion", "ready_for_production",
        "release_id", "command_id", "recovery_command_id", "completion_command_id",
        "worktree", "source_sha256", "completion_ci_sha256", "prior_recovery", "guest_request",
        *LINEAGE_FIELDS}
        and value.get("schema") == SCHEMA and value.get("purpose") == PURPOSE
        and value.get("ready_for_completion") is True and value.get("ready_for_production") is False
        and value.get("release_id") == ORIGINAL_RELEASE
        and value.get("command_id") == ORIGINAL_COMMAND
        and value.get("recovery_command_id") == PRIOR_COMMAND
        and _valid_command(value.get("completion_command_id")),
        "distinct frontend-only completion manifest required")
    require(path.name == "erp-stage-completion-" + ORIGINAL_RELEASE + "-" + digest + ".manifest.json",
            "completion manifest filename differs")
    worktree = value.get("worktree")
    require(type(worktree) is dict and set(worktree) == {"head", "dirty"}
            and type(worktree["head"]) is str and COMMIT.fullmatch(worktree["head"])
            and worktree["dirty"] is False, "completion requires an exact clean source head")
    require(value.get("native_erp_site_id") == stage.SITE
            and value.get("native_erp_source") == release.canonical_erp_source(value)
            and release.valid_canonical_erp_deployment(value)
            and value.get("ssh_config_sha256") == transport.APPROVED_SSH_CONFIG_SHA256
            and _hash(value.get("completion_ci_sha256")), "completion source or route differs")
    prior = value.get("prior_recovery")
    require(type(prior) is dict and set(prior) == {
        "source_commit", "host_manifest", "host_journal", "held_guest_receipt",
        "approval_sha256", "request_sha256", "guest_intent_sha256",
        "recovery_operator_sha256", "terminal_evidence"},
        "completion predecessor lineage incomplete")
    require(all(prior.get(k) == v for k, v in {
        "source_commit": PRIOR_COMMIT, "approval_sha256": PRIOR_APPROVAL_SHA,
        "request_sha256": PRIOR_REQUEST_SHA, "guest_intent_sha256": PRIOR_INTENT_SHA,
        "recovery_operator_sha256": PRIOR_OPERATOR_SHA}.items()),
        "completion names another predecessor")
    for field, expected, basename in (
        ("host_manifest", PRIOR_MANIFEST_SHA,
         "erp-stage-recovery-" + ORIGINAL_RELEASE + "-" + PRIOR_MANIFEST_SHA + ".manifest.json"),
        ("host_journal", PRIOR_JOURNAL_SHA, PRIOR_COMMAND + ".erp-stage-recovery.journal.jsonl"),
        ("held_guest_receipt", PRIOR_HELD_SHA, PRIOR_COMMAND + ".recovery-recover.guest.json"),
        ("terminal_evidence", TERMINAL_SHA, "erp-stage-completion-" + ORIGINAL_RELEASE + ".terminal-evidence.json"),
    ):
        item = prior.get(field)
        require(type(item) is dict and set(item) == {"path", "sha256"}
                and type(item["path"]) is str and item["sha256"] == expected
                and Path(item["path"]) == path.parent / basename,
                "completion immutable private artifact differs: " + field)
    request = value.get("guest_request")
    expected_request = {
        "schema": REQUEST_SCHEMA, "completion_command_id": value["completion_command_id"],
        "release_id": ORIGINAL_RELEASE, "original_stage_command_id": ORIGINAL_COMMAND,
        "prior_recovery_command_id": PRIOR_COMMAND,
        "prior_recovery_manifest_sha256": PRIOR_MANIFEST_SHA,
        "prior_recovery_host_journal_sha256": PRIOR_JOURNAL_SHA,
        "prior_recovery_intent_sha256": PRIOR_INTENT_SHA,
        "prior_recovery_held_receipt_sha256": PRIOR_HELD_SHA,
        "prior_recovery_request_sha256": PRIOR_REQUEST_SHA,
        "prior_recovery_approval_sha256": PRIOR_APPROVAL_SHA,
        "terminal_evidence_sha256": TERMINAL_SHA, "frontend_container_id": FRONTEND_ID,
        "recovery_operator_sha256": PRIOR_OPERATOR_SHA,
    }
    require(type(request) is dict and set(request) == REQUEST_KEYS
            and all(request.get(k) == v for k, v in expected_request.items())
            and type(request.get("prior_recovery_request")) is dict
            and set(request["prior_recovery_request"]) ==
                recovery.REQUEST_KEYS | {"authorization_sha256", "authorization_expires_at_unix"}
            and hashed(request["prior_recovery_request"]) == PRIOR_REQUEST_SHA
            and len(release.canonical_json(request)) <= 65536,
            "completion guest request broadens the finite operation")
    commit = _verify_current_source(value, source_root)
    _load_prior_lineage(value, source_root)
    return value, digest, commit

def _verify_prior_authority(manifest, lineage, receipts_dir, trust_dir):
    prior, original, guest, rows, original_rows, _ = lineage
    recovery._verify_original_authority(prior, original, guest, original_rows, receipts_dir, trust_dir)
    authority = recovery.verify_recovery_authorization(
        prior, PRIOR_MANIFEST_SHA, PRIOR_COMMIT, receipts_dir, trust_dir,
        now=rows[0]["at_ns"] // 1_000_000_000)
    request = recovery._delivered_request(prior, authority)
    require(authority["envelope_sha256"]["release_approval"] == PRIOR_APPROVAL_SHA
            and request == manifest["guest_request"]["prior_recovery_request"]
            and hashed(request) == PRIOR_REQUEST_SHA
            and rows[1].get("evidence_envelope_sha256") == authority["envelope_sha256"],
            "completion prior signed authority changed")
    recovery._saved_preflight(receipts_dir, prior, rows, request, original, guest)
    return authority

def _common_receipt_fields(manifest):
    request = manifest["guest_request"]
    fields = (
        "prior_recovery_manifest_sha256", "prior_recovery_host_journal_sha256",
        "prior_recovery_intent_sha256", "prior_recovery_held_receipt_sha256",
        "prior_recovery_request_sha256", "prior_recovery_approval_sha256",
        "terminal_evidence_sha256", "recovery_operator_sha256", "frontend_container_id",
    )
    return dict(((key, request[key]) for key in fields), guest_request_sha256=hashed(request))

def _require_fresh_receipts(receipts, *, now=None):
    now = int(time.time()) if now is None else now
    require(type(now) is int and set(receipts) == set(ROLES),
            "completion freshness check lacks all six roles")
    for receipt in receipts.values():
        issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
        require(type(issued) is int and type(expires) is int and 0 < issued <= now + 30
                and now < expires and 0 < expires - issued <= MAX_AUTH_SECONDS,
                "completion authorization expired before dispatch")

def verify_completion_authorization(manifest, digest, commit, receipts_dir, trust_dir, *, now=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
    paths = {role: _receipt_path(receipts_dir, manifest.get("completion_command_id"), role)
             for role in ROLES}
    stage._private_directory(Path(receipts_dir))
    current_authorization = now is None
    now = int(time.time()) if now is None else now
    policy = release._v2_signoff_policy(manifest, manifest["source_sha256"])
    _, old, guest = _prior_documents(manifest)
    common = _common_receipt_fields(manifest)
    receipts, hashes, identities = {}, {}, []
    for role, path in paths.items():
        envelope, envelope_sha = _private_json(path, 65536)
        require(set(envelope) == {"receipt", "signature"}, "invalid recovery envelope")
        receipt = envelope["receipt"]
        require(type(receipt) is dict and receipt.get("schema") == RECEIPT_SCHEMA
                and receipt.get("purpose") == PURPOSE and receipt.get("kind") == role
                and receipt.get("status") == ROLES[role] and receipt.get("manifest_sha256") == digest
                and receipt.get("commit") == commit and receipt.get("release_id") == manifest["release_id"]
                and receipt.get("command_id") == manifest["command_id"]
                and receipt.get("recovery_command_id") == manifest["recovery_command_id"]
                and receipt.get("completion_command_id") == manifest["completion_command_id"]
                and receipt.get("site_id") == stage.SITE
                and all(receipt.get(k) == v for k, v in common.items())
                and all(receipt.get(k) is False for k in PERMISSION_KEYS),
                "completion receipt purpose or immutable binding differs")
        key = load_pem_public_key(release._read_regular(release._trusted_key(trust_dir, role), 8192))
        require(isinstance(key, Ed25519PublicKey), "completion requires Ed25519 role keys")
        identities.append(key.public_bytes(Encoding.Raw, PublicFormat.Raw))
        try:
            key.verify(base64.b64decode(envelope["signature"], validate=True),
                       release.canonical_json(receipt))
        except Exception as error:
            raise CompletionBlocked("completion signature verification failed: " + role) from error
        issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
        require(type(now) is int and type(issued) is int and type(expires) is int
                and 0 < issued <= now + 30 and now < expires
                and 0 < expires - issued <= MAX_AUTH_SECONDS, "completion authorization is not fresh")
        if role == "operator_recovery":
            require(receipt.get("old_primary_identity") == manifest["old_primary_identity"]
                    and receipt.get("mutation_scope") == PURPOSE
                    and receipt.get("terminal_effect_verified") is True
                    and receipt.get("prior_journals_preserved") is True
                    and receipt.get("permitted_effects") == ["start:frontend"],
                    "completion operator scope differs")
        if role == "backup":
            artifacts = receipt.get("artifacts")
            require(type(artifacts) is dict and set(artifacts) == {
                "offguest_site_backup", "isolated_restore_evidence", "legacy_channel_rollback",
                "schema_compatibility_evidence"}, "completion backup evidence incomplete")
            actual = {name: stage._artifact(item) for name, item in artifacts.items()}
            plan = guest["erp_stage"]
            stage._verify_schema_compatibility(Path(artifacts["schema_compatibility_evidence"]["path"]), old, guest)
            require(receipt.get("stopped_writers_verified") is True
                    and receipt.get("isolated_restore_verified") is True
                    and receipt.get("schema_compatible_rollback_verified") is True
                    and receipt.get("protected_shared_sites") == ["erp.abit.ai", "megabuild.abit.ai"]
                    and actual["offguest_site_backup"] == plan["backup"]["sha256"]
                    == plan["backup"]["offguest_copy_sha256"]
                    and actual["isolated_restore_evidence"] == plan["backup"]["restore_probe_sha256"]
                    and actual["legacy_channel_rollback"] == plan["legacy_channel"]["rollback_archive_sha256"]
                    and actual["schema_compatibility_evidence"] == plan["rollback"]["compatibility_evidence_sha256"],
                    "completion backup evidence differs")
        if role in ("independent_review", "qa", "release_approval"):
            release.verify_v2_signoff_receipt(role, receipt, policy)
            require(receipt.get("decision") == "ACCEPTED", "completion review not accepted")
        if role == "independent_review":
            require(all(receipt.get(k) is True for k in (
                "frontend_only_reviewed", "no_prefix_replay_reviewed", "predecessor_preservation_reviewed")),
                "completion review omitted its finite scope")
        if role == "azure_ci":
            release.verify_azure_ci_source_readback(receipt, manifest)
            require(type(receipt.get("pipeline_run_id")) is int and receipt["pipeline_run_id"] > 0
                    and all(type(receipt.get(k)) is int and receipt[k] == v
                            for k, v in (("pipeline_id",191),("queue_id",2442),("pool_id",121),("agent_id",258)))
                    and receipt.get("source_commit") == commit
                    and receipt.get("erp_app_commit") == manifest["native_erp_deployment"]["app_commit"]
                    and receipt.get("erp_app_tree") == manifest["native_erp_deployment"]["app_tree"]
                    and receipt.get("erp_completion_tests_passed") is True
                    and receipt.get("completion_source_sha256") == manifest["source_sha256"]
                    and receipt.get("artifact_sha256") == manifest["completion_ci_sha256"],
                    "completion requires its own exact-head Azure source proof")
        if role == "qa":
            require(receipt.get("artifact_sha256") == receipts["azure_ci"]["artifact_sha256"],
                    "completion QA and Azure artifacts differ")
        if role == "release_approval":
            require(receipt.get("evidence_envelope_sha256") == hashes
                    and receipt.get("approved_by") == policy["operator_id"],
                    "completion approval does not bind all five prerequisites")
        receipts[role], hashes[role] = receipt, envelope_sha
    require(len(set(identities)) == len(ROLES), "completion roles must use distinct Ed25519 keys")
    _require_fresh_receipts(receipts, now=None if current_authorization else now)
    return {"receipts": receipts, "envelope_sha256": hashes}

def _journal_path(directory, manifest):
    command = manifest.get("completion_command_id")
    require(_valid_command(command), "invalid completion journal identity")
    return Path(directory) / (command + ".erp-stage-completion.journal.jsonl")

def _history(directory, manifest, digest, commit):
    stage._private_directory(Path(directory))
    raw = release._read_release_journal(_journal_path(directory, manifest))
    rows = [json.loads(line, object_pairs_hook=release._unique_object) for line in raw.splitlines()]
    require(rows and all(type(row) is dict for row in rows)
            and rows[0].get("phase") == "opened" and rows[0].get("manifest_sha256") == digest
            and rows[0].get("commit") == commit and rows[0].get("release_id") == ORIGINAL_RELEASE
            and all(type(row.get("at_ns")) is int and row["at_ns"] > 0 for row in rows)
            and all(a["at_ns"] <= b["at_ns"] for a, b in zip(rows, rows[1:])),
            "completion journal is not the original attempt")
    for phase in ("completion_authorized", "completion_preflight_verified", "completion_intent"):
        selected = [row for row in rows if row.get("phase") == phase]
        require(len(selected) == 1 and selected[0].get("completion_command_id") == manifest["completion_command_id"],
                "completion journal lacks one exact authorized dispatch")
    require(sum(row.get("phase") == "completion_acknowledged" for row in rows) <= 1
            and sum(row.get("phase") == "completion_verified" for row in rows) <= 1,
            "completion journal contains repeated effects")
    return raw, rows

def _delivered_request(manifest, authorization):
    require(type(manifest.get("guest_request")) is dict
            and set(manifest["guest_request"]) == REQUEST_KEYS,
            "completion caller cannot override delivery authority")
    request = dict(manifest["guest_request"])
    request["authorization_sha256"] = authorization["envelope_sha256"]["release_approval"]
    receipts = authorization.get("receipts")
    require(type(receipts) is dict and set(receipts) == set(ROLES)
            and all(type(row) is dict for row in receipts.values()),
            "completion deadline requires all six verified receipts")
    expiries = [receipts[role].get("expires_at_unix") for role in ROLES]
    require(all(type(value) is int and value > 0 for value in expiries),
            "completion authorization expiration is invalid")
    request["authorization_expires_at_unix"] = min(expiries)
    require(len(release.canonical_json(request)) <= 65536, "completion request exceeds bound")
    return request

def _bootstrap(program, predecessor, request, mode):
    require(mode in {"preflight", "complete", "verify"} and len(program) <= 131072
            and len(predecessor) <= 131072
            and release.sha256_bytes(predecessor) == PRIOR_OPERATOR_SHA,
            "unreviewed completion stdin source or scope")
    payload = release.canonical_json(request)
    require(len(payload) <= 65536, "completion stdin request exceeds bound")
    program_sha, payload_sha = release.sha256_bytes(program), release.sha256_bytes(payload)
    text = (
        "import base64,hashlib,json,os,sys,types\n"
        "assert os.geteuid()==0\n"
        "p=base64.b64decode(" + repr(base64.b64encode(program).decode()) + ",validate=True)\n"
        "q=base64.b64decode(" + repr(base64.b64encode(predecessor).decode()) + ",validate=True)\n"
        "r=base64.b64decode(" + repr(base64.b64encode(payload).decode()) + ",validate=True)\n"
        "assert len(p)<=131072 and hashlib.sha256(p).hexdigest()==" + repr(program_sha) + "\n"
        "assert len(q)<=131072 and hashlib.sha256(q).hexdigest()==" + repr(PRIOR_OPERATOR_SHA) + "\n"
        "assert len(r)<=65536 and hashlib.sha256(r).hexdigest()==" + repr(payload_sha) + "\n"
        "m=types.ModuleType('orch21_signed_postmigration_completion')\n"
        "m.__file__='<signed-postmigration-completion>'\n"
        "sys.modules[m.__name__]=m\n"
        "exec(compile(p,m.__file__,'exec'),m.__dict__)\n"
        "v=m.completion(json.loads(r),mode=" + repr(mode) + ",predecessor_source=q)\n"
        "out=json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()\n"
        "assert len(out)<=262144\n"
        "sys.stdout.buffer.write(out+b'\\n')\n"
    )
    return text.encode()

class FixedCompletionActions(recovery.FixedRecoveryActions):
    """The old fixed route/postcheck are reused; no predecessor effect is called."""
    def guest_call(self, mode, request):
        require(mode in {"preflight", "complete", "verify"}
                and not (self.read_only and mode == "complete")
                and request == self.request, "completion adapter scope or request changed")
        root = self.source_root.resolve(strict=True).parents[1]
        program = release._read_regular(root / SOURCE_PATHS["completion_operator"], 131072)
        predecessor = release._read_regular(root / SOURCE_PATHS["recovery_operator"], 131072)
        require(release.sha256_bytes(program) == self.manifest["source_sha256"]["completion_operator"]
                and release.sha256_bytes(predecessor) == PRIOR_OPERATOR_SHA
                == self.manifest["source_sha256"]["recovery_operator"],
                "completion or preserved predecessor program changed")
        require(transport._sha(transport.SSH_CONFIG) == self.manifest["ssh_config_sha256"]
                and transport._sha(transport.SSH_KNOWN_HOSTS) == transport.APPROVED_SSH_KNOWN_HOSTS_SHA256,
                "fixed completion SSH route changed")
        command = self.route._ssh_argv("sudo -n python3 -B -")
        result = subprocess.run(command, input=_bootstrap(program, predecessor, request, mode),
            capture_output=True,
            timeout=(COMPLETION_GUEST_TIMEOUT_SECONDS if mode == "complete"
                     else READ_ONLY_GUEST_TIMEOUT_SECONDS), check=False)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 262144:
            raise CompletionBlocked("guest completion outcome unknown; returncode=" + str(result.returncode)
                + "; stdout_sha256=" + release.sha256_bytes(result.stdout)
                + "; stderr_sha256=" + release.sha256_bytes(result.stderr))
        try:
            value = json.loads(result.stdout, object_pairs_hook=release._unique_object)
        except Exception as error:
            raise CompletionBlocked("guest completion response is invalid; no retry permitted") from error
        require(type(value) is dict, "guest completion response is not an object")
        return value

def _confirm_guest(value, manifest, request, original, guest, mode, *, allow_held=False, now_unix=None):
    expected = {
        "schema", "mode", "completion_command_id", "release_id", "original_stage_command_id",
        "prior_recovery_command_id", "request_sha256", "authorization_sha256",
        "prior_recovery_manifest_sha256", "prior_recovery_host_journal_sha256",
        "prior_recovery_intent_sha256", "prior_recovery_held_receipt_sha256",
        "status", "phase", "ready", "completion_confirmed", "prior_recovery_confirmed",
        "original_stage_confirmed", "completion_intent_sha256", "detail", "safety",
    }
    require(type(value) is dict and set(value) == expected and value["schema"] == RECEIPT_SCHEMA
            and value["mode"] == mode and value["request_sha256"] == hashed(request)
            and all(value.get(key) == request[key] for key in (
                "completion_command_id", "release_id", "original_stage_command_id",
                "prior_recovery_command_id", "authorization_sha256", "prior_recovery_manifest_sha256",
                "prior_recovery_host_journal_sha256", "prior_recovery_intent_sha256",
                "prior_recovery_held_receipt_sha256"))
            and value.get("prior_recovery_confirmed") is False
            and value.get("original_stage_confirmed") is False
            and type(value.get("safety")) is dict and set(value["safety"]) == SAFETY_KEYS
            and all(flag is False for flag in value["safety"].values())
            and value.get("phase") in {
                "unopened", "absent", "prepared", "before:start:frontend", "after:start:frontend", "confirmed"}
            and type(value.get("detail")) is dict
            and (value.get("completion_intent_sha256") is None
                 or _hash(value["completion_intent_sha256"])),
            "guest completion receipt scope or request differs")
    if value["status"] == "held":
        require(allow_held and value.get("ready") is False
                and value.get("completion_confirmed") is False
                and set(value["detail"]) == {"check_code"}
                and type(value["detail"]["check_code"]) is str
                and re.fullmatch(r"[A-Z0-9_]{1,120}", value["detail"]["check_code"])
                and (value["completion_intent_sha256"] is None if value["phase"] in {"unopened", "absent"}
                     else _hash(value["completion_intent_sha256"])),
                "guest completion is held; no effect may be retried")
        return value
    preflight = mode == "preflight"
    require(value["status"] == ("ready" if preflight else "confirmed")
            and value.get("ready") is preflight
            and value.get("completion_confirmed") is (not preflight)
            and (value["completion_intent_sha256"] is None and value["phase"] == "absent"
                 if preflight else _hash(value["completion_intent_sha256"])
                 and value["phase"] == "confirmed"),
            "guest completion is not positively verified")
    detail = value["detail"]
    detail_keys = {"container_roles", "image_roles", "metadata_preservation", "source_inventory",
        "native_runtime", "unit_states", "site_config_sha256", "retained_original_app_containers",
        "authenticated_identity", "native_governance", "legacy_connection_verified",
        "original_process_absent", "global_lock_exclusive", "guard_backup", "check_code"}
    require(set(detail) == detail_keys and detail["legacy_connection_verified"] is False
            and detail["original_process_absent"] is True and detail["global_lock_exclusive"] is True
            and detail["check_code"] == ("VERIFIED_FRONTEND_COMPLETION_PRECONDITIONS" if preflight else "VERIFIED_FINAL"),
            "guest recovery proof scope differs")
    backup = detail["guard_backup"]
    require(type(backup) is dict and backup == {
                "path": "/root/orch21-erp-stage-" + ORIGINAL_RELEASE + "-host_guard.candidate",
                "sha256": recovery.GUARD_BEFORE_SHA, "uid": 0, "gid": 0, "mode": 0o600, "verified": True}
            and all(type(backup[k]) is int for k in ("uid", "gid", "mode"))
            and backup["verified"] is True, "retained guard preimage proof differs")
    diagnostic = _terminal(manifest)["guest"]
    apps = {"backend", "frontend", "scheduler", "agentic_governance_worker"}
    rows = detail["container_roles"]
    require(type(rows) is dict and set(rows) == transport.GUEST_CONTAINER_ROLES
            and detail["image_roles"] == original["candidate_images"],
            "completion container or image scope differs")
    new_ids = {}
    for role, row in rows.items():
        expected_row = dict(diagnostic["containers"][role]["identity"])
        expected_row["running"] = not (preflight and role == "frontend")
        require(type(row) is dict and row == expected_row
                and row.get("running") is expected_row["running"],
                "completion changed a pinned container identity or state: " + role)
        if role in apps:
            new_ids[role] = row["id"]
    require(new_ids["frontend"] == request["frontend_container_id"],
            "completion frontend identity differs")
    retained = detail["retained_original_app_containers"]
    require(type(retained) is dict and set(retained) == apps,
            "retained original container scope differs")
    for role in apps:
        expected_old = dict(guest["containers"][role], running=False)
        require(retained[role] == expected_old, "retained original container changed")
    plan = guest["erp_stage"]["metadata_preservation"]
    metadata = detail["metadata_preservation"]
    require(type(metadata) is dict and metadata.get("status") == "verified"
            and metadata.get("plan_sha256") == hashed(plan)
            and metadata.get("before_rows_sha256") == plan["before_rows_sha256"]
            and metadata.get("after_rows_sha256") == plan["after_rows_sha256"]
            and type(metadata.get("protected_row_count")) is int and metadata["protected_row_count"] == 79
            and metadata.get("source_inventory_sha256") == hashed(plan["source_inventory"])
            and all(metadata.get(k) is True for k in (
                "export_files_verified", "temporary_exports_removed", "runtime_source_inventory_verified",
                "sidebar_classification_retained", "orphan_scope_verified")),
            "completion metadata preservation proof differs")
    directories = {"abit_ai_assistant"}
    for file in plan["source_inventory"]["files"]:
        parts = PurePosixPath(file["path"]).parts
        directories.update(str(PurePosixPath(*parts[:index])) for index in range(1, len(parts)))
    directory_inventory = [{"path": name, "uid": 1000, "gid": 1000, "mode": 0o755}
                           for name in sorted(directories)]
    inventory = detail["source_inventory"]
    require(type(inventory) is dict and set(inventory) == {
        "source_file_count", "source_inventory_sha256", "cache_policy", "role_readbacks"}
        and type(inventory["source_file_count"]) is int and inventory["source_file_count"] == 269
        and inventory["source_inventory_sha256"] == hashed(plan["source_inventory"])
        and inventory["cache_policy"] == "forbid"
        and type(inventory["role_readbacks"]) is dict
        and set(inventory["role_readbacks"]) == apps
        and all(type(x) is dict and set(x) == {
                    "source_inventory_sha256", "source_file_count", "observed_file_count",
                    "temporary_export_count", "compiled_cache_count", "cache_policy",
                    "method", "archive_sha256", "archive_bytes",
                    "directory_count", "directory_inventory_sha256"}
                and x.get("source_inventory_sha256") == hashed(plan["source_inventory"])
                and all(type(x.get(k)) is int and x[k] == n for k, n in (
                    ("source_file_count", 269), ("observed_file_count", 269),
                    ("temporary_export_count", 0), ("compiled_cache_count", 0)))
                and x.get("cache_policy") == "forbid" and x["method"] == "docker-get-archive"
                and _hash(x["archive_sha256"]) and type(x["archive_bytes"]) is int
                and 0 < x["archive_bytes"] <= 16*1024*1024 and x["archive_bytes"] % 512 == 0
                and type(x["directory_count"]) is int and x["directory_count"] == len(directories)
                and x["directory_inventory_sha256"] == hashed(directory_inventory)
                for x in inventory["role_readbacks"].values()),
        "completion native source proof differs")
    runtime = detail["native_runtime"]
    files = guest["erp_stage"]["legacy_channel"]["files"]
    require(type(runtime) is dict and set(runtime) == {
        "host_verified", "release_id", "backend_id", "backend_image", "native_runtime_verified",
        "runtime_tree_manifest_sha256", "fixed_client_sha256", "private_files_verified"}
        and runtime["host_verified"] is True and runtime["native_runtime_verified"] is True
        and runtime["release_id"] == ORIGINAL_RELEASE and runtime["backend_id"] == new_ids["backend"]
        and runtime["backend_image"] == original["candidate_images"]["backend_worker"]["guest_image_id"]
        and runtime["runtime_tree_manifest_sha256"] == files["runtime_manifest"]["candidate_sha256"]
        and runtime["fixed_client_sha256"] == files["client"]["candidate_sha256"]
        and type(runtime["private_files_verified"]) is int and runtime["private_files_verified"] == 206,
        "completion native guard proof differs")
    units = detail["unit_states"]
    expected_units = set(guest["erp_stage"]["legacy_channel"]["unit_preimages"])
    v2 = "abit-erp-agentic-channel-v2.service"
    require(type(units) is dict and set(units) == expected_units | {v2},
            "completion unit scope differs")
    for name, unit in units.items():
        require(type(unit) is dict and unit.get("Id") == name
                and unit.get("ControlPID") == "0" and unit.get("Job") == ""
                and unit.get("NeedDaemonReload") == "no" and unit.get("DropInPaths") == ""
                and unit.get("FragmentPath") == "/etc/systemd/system/" + name,
                "completion service custody or pending job differs")
        if name == v2:
            require(unit.get("ActiveState") == "inactive" and unit.get("SubState") == "dead"
                    and unit.get("MainPID") == "0", "v2 service is not held")
        else:
            require(unit.get("ActiveState") == "active" and unit.get("SubState") == "running"
                    and type(unit.get("MainPID")) is str and unit["MainPID"].isdigit()
                    and int(unit["MainPID"]) > 0, "completed unit is not running")
    configs = detail["site_config_sha256"]
    require(type(configs) is dict and set(configs) == {"erp.abit.ai", "megabuild.abit.ai"}
            and all(_hash(x) for x in configs.values()), "completion site configuration proof incomplete")
    require(configs["erp.abit.ai"] == files["site_config"]["candidate_sha256"]
            and configs["megabuild.abit.ai"] == guest["erp_stage"]["site_config_preimages"]["megabuild.abit.ai"]
            and type(detail["authenticated_identity"]) is dict
            and type(detail["native_governance"]) is dict,
            "completed site configuration or HTTP proof differs")
    identity = detail["authenticated_identity"]
    require(set(identity) == {"ready", "status_code", "site", "service_user",
                              "native_uid", "response_sha256"}
            and identity["ready"] is True and type(identity["status_code"]) is int
            and identity["status_code"] == 200 and identity["site"] == stage.SITE
            and identity["service_user"] == "ai-developer@abitcons.com"
            and type(identity["native_uid"]) is int and identity["native_uid"] == 1000
            and _hash(identity["response_sha256"]), "completion authenticated identity differs")
    governance = {"governance_queue_readback": detail["native_governance"],
                  "deployed_app_commit": original["native_erp_deployment"]["app_commit"]}
    release.verify_erp_governance_queue_readback(governance, original)
    release.verify_erp_governance_worker_freshness(governance, now_unix=now_unix)
    return value

def _inventory_equal(before, after):
    recovery._inventory_equal(before, after)

def _save_observation(directory, manifest, name, value):
    require(name in {"preflight", "complete", "verify"}, "unreviewed completion observation filename")
    stage._private_directory(Path(directory))
    path = Path(directory) / (manifest["completion_command_id"] + ".completion-" + name + ".guest.json")
    raw = release.canonical_json(value) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw); stream.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    release._fsync_directory(path.parent)
    return release.sha256_bytes(raw)

def _saved_preflight(directory, manifest, rows, request, original, guest):
    row = next(row for row in rows if row.get("phase") == "completion_preflight_verified")
    path = Path(directory) / (manifest["completion_command_id"] + ".completion-preflight.guest.json")
    value, digest = _private_json(path)
    require(digest == row.get("saved_receipt_sha256") and hashed(value) == row.get("guest_receipt_sha256"),
            "original completion preflight evidence changed")
    verified_at = row.get("proof_verified_at_unix")
    require(type(verified_at) is int and 0 < verified_at <= row["at_ns"] // 1_000_000_000
            and verified_at < request["authorization_expires_at_unix"],
            "saved completion preflight verification time differs")
    return _confirm_guest(value, manifest, request, original, guest, "preflight", now_unix=verified_at)

def bind_completion_actions(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                            *, guest_manifest_copy, read_only=False):
    global APPROVED_COMPLETION
    require(os.geteuid() == 0 and APPROVED_COMPLETION is None,
            "completion requires a fresh root-bound operator")
    manifest, digest, commit = load_completion_manifest(manifest_path, expected_sha256, source_root)
    lineage = _load_prior_lineage(manifest, source_root)
    prior, original, guest, _, _, _ = lineage
    require(Path(guest_manifest_copy) == Path(prior["original_stage"]["guest_manifest"]["path"]),
            "completion original guest copy path changed")
    _verify_prior_authority(manifest, lineage, receipts_dir, trust_dir)
    now, rows = None, None
    if read_only:
        _, rows = _history(receipts_dir, manifest, digest, commit)
        now = rows[0]["at_ns"] // 1_000_000_000
    authorization = verify_completion_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, now=now)
    request = _delivered_request(manifest, authorization)
    if read_only:
        grant = next(row for row in rows if row.get("phase") == "completion_authorized")
        require(grant.get("approval_sha256") == request["authorization_sha256"]
                and grant.get("request_sha256") == hashed(request)
                and grant.get("prior_recovery_journal_sha256") == PRIOR_JOURNAL_SHA
                and grant.get("prior_recovery_intent_sha256") == PRIOR_INTENT_SHA,
                "historical completion authorization changed")
    actions = FixedCompletionActions(manifest, original, guest, source_root, request, read_only=read_only)
    if not read_only:
        require(actions.read_primary() == manifest["old_primary_identity"],
                "old Core identity changed before completion binding")
    APPROVED_COMPLETION = actions
    return actions

def _bound_inputs(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                  guest_manifest_copy, actions, *, read_only=False):
    require(APPROVED_COMPLETION is not None and actions is APPROVED_COMPLETION
            and getattr(actions, "read_only", None) is read_only,
            "exact completion adapter scope required")
    manifest, digest, commit = load_completion_manifest(manifest_path, expected_sha256, source_root)
    lineage = _load_prior_lineage(manifest, source_root)
    prior, original, guest, _, _, _ = lineage
    require(actions.manifest == manifest and actions.original == original and actions.guest == guest
            and Path(guest_manifest_copy) == Path(prior["original_stage"]["guest_manifest"]["path"]),
            "completion inputs changed after binding")
    _verify_prior_authority(manifest, lineage, receipts_dir, trust_dir)
    rows, now = None, None
    if read_only:
        _, rows = _history(receipts_dir, manifest, digest, commit)
        now = rows[0]["at_ns"] // 1_000_000_000
    authorization = verify_completion_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, now=now)
    request = _delivered_request(manifest, authorization)
    require(request == actions.request, "completion authority changed after binding")
    if read_only:
        grant = next(row for row in rows if row.get("phase") == "completion_authorized")
        require(grant.get("approval_sha256") == request["authorization_sha256"]
                and grant.get("request_sha256") == hashed(request)
                and grant.get("evidence_envelope_sha256") == authorization["envelope_sha256"]
                and grant.get("prior_recovery_journal_sha256") == PRIOR_JOURNAL_SHA
                and grant.get("prior_recovery_intent_sha256") == PRIOR_INTENT_SHA,
                "completion original grant changed")
    return manifest, digest, commit, original, guest, authorization, request, rows

def _result(manifest, digest, commit, request, *, observation, dispatched=False,
            mutation=False, unknown=False, completed=False, host_failure=None):
    require(type(dispatched) is bool and type(unknown) is bool
            and (mutation is None or type(mutation) is bool)
            and (mutation is None) == (dispatched and unknown)
            and (not unknown or dispatched), "completion result mutation facts are inconsistent")
    require((type(observation) is dict and host_failure is None)
            or (observation is None and type(host_failure) is dict and completed is False),
            "completion result requires an actual guest receipt or explicit host failure")
    status = observation["status"] if observation is not None else "held"
    confirmed = status == "confirmed"
    result = {
        "release_id": manifest["release_id"], "command_id": manifest["command_id"],
        "recovery_command_id": manifest["recovery_command_id"],
        "completion_command_id": manifest["completion_command_id"], "commit": commit,
        "manifest_sha256": digest, "authorization_sha256": request["authorization_sha256"],
        "status": status, "ready": status == "ready",
        "completion_confirmed": confirmed, "completion_completed": completed and confirmed,
        "original_stage_confirmed": False, "prior_recovery_confirmed": False,
        "mutation_dispatched": dispatched, "mutation_outcome_unknown": unknown,
        "mutation_performed": mutation, "prefix_replayed": False, "migration_replayed": False,
        "v2_activation_performed": False, "production_acceptance_proven": False,
        "automatic_retry_permitted": False, "guest_receipt": observation,
        "postdeployment_verified": False, "postdeployment": None, "v1_registration_proven": False,
    }
    if host_failure is not None:
        result["host_failure"] = host_failure
    return result

def _host_failure_result(manifest, digest, commit, request, journal, error, *,
                         dispatched, mutation, unknown, verified_guest):
    """Retain host uncertainty without inventing a guest acknowledgement."""
    error_type = type(error).__name__
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,119}", error_type) is None:
        error_type = "Exception"
    verified_hash = hashed(verified_guest) if verified_guest is not None else None
    recorded = False
    try:
        journal.record("held_for_operator_reconciliation", reason=error_type,
            mutation_dispatched=dispatched, mutation_performed=mutation,
            mutation_outcome_unknown=unknown,
            last_verified_guest_receipt_sha256=verified_hash)
        recorded = True
    except Exception:
        # The exclusive original journal still prevents another dispatch.
        # Report lost custody separately; never replace or repair that journal.
        pass
    try:
        journal_sha = release.sha256_bytes(release._read_release_journal(journal.path))
    except Exception:
        journal_sha = None
    failure = {
        "schema": "abit.orch21.erp-completion-host-failure.v1",
        "check_code": "HOST_COMPLETION_HELD", "exception_type": error_type,
        "request_sha256": hashed(request),
        "last_verified_guest_receipt_sha256": verified_hash,
        "last_verified_guest_phase": verified_guest["phase"] if verified_guest is not None else None,
        "last_verified_guest_status": verified_guest["status"] if verified_guest is not None else None,
        "journal_recorded": recorded, "journal_sha256": journal_sha,
    }
    result = _result(manifest, digest, commit, request, observation=None,
        dispatched=dispatched, mutation=mutation, unknown=unknown, host_failure=failure)
    result["journal"] = str(journal.path)
    return result

def preflight_completion(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                         *, guest_manifest_copy, actions):
    m, digest, commit, old, guest, auth, request, _ = _bound_inputs(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy, actions)
    require(actions.read_primary() == m["old_primary_identity"],
            "Core identity changed before completion preflight")
    observed = actions.guest_call("preflight", request)
    _confirm_guest(observed, m, request, old, guest, "preflight", allow_held=True)
    require(actions.read_primary() == m["old_primary_identity"],
            "Core identity changed during completion preflight")
    result = _result(m, digest, commit, request, observation=observed)
    result["guest_preflight_sha256"] = hashed(observed)
    return result

def _held_mutation(observation):
    phase = observation["phase"]
    if phase in {"unopened", "absent", "prepared"}:
        return False, False
    if phase == "before:start:frontend":
        return None, True
    require(phase in {"after:start:frontend", "confirmed"}, "unbound completion effect phase")
    return True, False

def complete_frontend(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                      *, guest_manifest_copy, actions):
    m, digest, commit, old, guest, auth, request, _ = _bound_inputs(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy, actions)
    require(not os.path.lexists(_journal_path(receipts_dir, m)),
            "completion already has an original attempt; reconcile without replay")
    require(actions.read_primary() == m["old_primary_identity"],
            "Core identity changed before frontend completion")
    before = actions.guest_call("preflight", request)
    before_verified_at = int(time.time())
    _confirm_guest(before, m, request, old, guest, "preflight", allow_held=True,
                   now_unix=before_verified_at)
    if before["status"] == "held":
        require(actions.read_primary() == m["old_primary_identity"],
                "Core identity changed during held completion preflight")
        result = _result(m, digest, commit, request, observation=before)
        result["guest_preflight_sha256"] = hashed(before)
        return result
    fresh = verify_completion_authorization(m, digest, commit, receipts_dir, trust_dir)
    require(fresh == auth, "completion authority changed before dispatch")
    _load_prior_lineage(m, source_root)
    journal = release.ReleaseJournal(_journal_path(receipts_dir, m), digest, commit, m["release_id"])
    dispatched, mutation, unknown, verified_guest = False, False, False, None
    try:
        journal.record("completion_authorized", completion_command_id=m["completion_command_id"],
            approval_sha256=request["authorization_sha256"], request_sha256=hashed(request),
            evidence_envelope_sha256=auth["envelope_sha256"],
            prior_recovery_journal_sha256=PRIOR_JOURNAL_SHA,
            prior_recovery_intent_sha256=PRIOR_INTENT_SHA)
        saved = _save_observation(receipts_dir, m, "preflight", before)
        journal.record("completion_preflight_verified", completion_command_id=m["completion_command_id"],
            saved_receipt_sha256=saved, guest_receipt_sha256=hashed(before),
            proof_verified_at_unix=before_verified_at)
        journal.record("completion_intent", completion_command_id=m["completion_command_id"],
                       permitted_effects=["start:frontend"])
        require(actions.read_primary() == m["old_primary_identity"],
                "Core identity changed immediately before completion dispatch")
        _require_fresh_receipts(auth["receipts"])
        # Entering the adapter may have sent the one permitted request.
        # Only a validated reply can resolve its mutation outcome.
        dispatched, mutation, unknown = True, None, True
        first = actions.guest_call("complete", request)
        _confirm_guest(first, m, request, old, guest, "complete", allow_held=True)
        verified_guest = first
        if first["status"] == "held":
            mutation, unknown = _held_mutation(first)
        else:
            mutation, unknown = True, False
        saved = _save_observation(receipts_dir, m, "complete", first)
        if first["status"] == "held":
            require(actions.read_primary() == m["old_primary_identity"],
                    "Core identity changed during held frontend completion")
            _load_prior_lineage(m, source_root)
            journal.record("held_for_operator_reconciliation",
                reason=first["detail"]["check_code"], saved_receipt_sha256=saved,
                guest_receipt_sha256=hashed(first), mutation_performed=mutation,
                mutation_outcome_unknown=unknown)
            result = _result(m, digest, commit, request, observation=first,
                             dispatched=True, mutation=mutation, unknown=unknown)
            result["journal"] = str(journal.path)
            return result
        _inventory_equal(before, first)
        journal.record("completion_acknowledged", completion_command_id=m["completion_command_id"],
            saved_receipt_sha256=saved, guest_receipt_sha256=hashed(first),
            completion_intent_sha256=first["completion_intent_sha256"])
        after = actions.guest_call("verify", request)
        saved = _save_observation(receipts_dir, m, "verify", after)
        _confirm_guest(after, m, request, old, guest, "verify", allow_held=True)
        require(after["completion_intent_sha256"] == first["completion_intent_sha256"],
                "completion intent changed after acknowledgement")
        _load_prior_lineage(m, source_root)
        require(actions.read_primary() == m["old_primary_identity"],
                "Core identity changed during frontend completion")
        if after["status"] == "held":
            journal.record("held_for_operator_reconciliation",
                reason=after["detail"]["check_code"], saved_receipt_sha256=saved,
                guest_receipt_sha256=hashed(after), mutation_performed=True, mutation_outcome_unknown=False)
            result = _result(m, digest, commit, request, observation=after,
                             dispatched=True, mutation=True)
            result["journal"] = str(journal.path)
            return result
        _inventory_equal(before, after)
        journal.record("completion_verified", completion_command_id=m["completion_command_id"],
            saved_receipt_sha256=saved, guest_receipt_sha256=hashed(after),
            completion_intent_sha256=after["completion_intent_sha256"])
        result = _result(m, digest, commit, request, observation=after,
                         dispatched=True, mutation=True, completed=True)
        result["journal"] = str(journal.path)
        return result
    except Exception as error:
        return _host_failure_result(m, digest, commit, request, journal, error,
            dispatched=dispatched, mutation=mutation, unknown=unknown,
            verified_guest=verified_guest)
    finally:
        journal.close()

def reconcile_completion(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                         *, guest_manifest_copy, actions):
    m, digest, commit, old, guest, auth, request, rows = _bound_inputs(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy, actions, read_only=True)
    before = _saved_preflight(receipts_dir, m, rows, request, old, guest)
    require(actions.read_primary() == m["old_primary_identity"],
            "Core identity changed before completion reconciliation")
    observed = actions.guest_call("verify", request)
    _confirm_guest(observed, m, request, old, guest, "verify", allow_held=True)
    raw, same_rows = _history(receipts_dir, m, digest, commit)
    require(same_rows == rows, "completion journal changed during read-only reconciliation")
    require(actions.read_primary() == m["old_primary_identity"],
            "Core identity changed during completion reconciliation")
    result = _result(m, digest, commit, request, observation=observed)
    result.update(journal_sha256=release.sha256_bytes(raw),
        original_completion_acknowledged=any(row.get("phase") == "completion_verified" for row in rows))
    if observed["status"] != "confirmed":
        return result
    _inventory_equal(before, observed)
    acknowledgements = [row for row in rows if row.get("phase") in {
        "completion_acknowledged", "completion_verified"}]
    require(all(row.get("completion_intent_sha256") == observed["completion_intent_sha256"]
                for row in acknowledgements), "completion recorded guest intent changed")
    postcheck = actions.postcheck(old, observed["detail"])
    require(type(postcheck) is dict and postcheck.get("passed") is True,
            "completion postdeployment verification has not passed")
    require(actions.read_primary() == m["old_primary_identity"],
            "Core identity changed during completion postdeployment readback")
    _load_prior_lineage(m, source_root)
    result.update(postdeployment=postcheck, guest_observation=observed["detail"],
                  postdeployment_verified=True)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "receipts-dir", "trust-dir", "source-root", "guest-operator-manifest-copy"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight-completion", action="store_true")
    mode.add_argument("--complete-frontend", action="store_true")
    mode.add_argument("--verify-completion", action="store_true")
    args = parser.parse_args()
    actions = bind_completion_actions(
        args.manifest, args.manifest_sha256, args.receipts_dir, args.trust_dir, args.source_root,
        guest_manifest_copy=args.guest_operator_manifest_copy, read_only=args.verify_completion)
    operation = (reconcile_completion if args.verify_completion else
                 complete_frontend if args.complete_frontend else preflight_completion)
    result = operation(args.manifest, args.manifest_sha256, args.receipts_dir,
        args.trust_dir, args.source_root, guest_manifest_copy=args.guest_operator_manifest_copy,
        actions=actions)
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return 2 if result.get("status") == "held" else 0

if __name__ == "__main__":
    raise SystemExit(main())
