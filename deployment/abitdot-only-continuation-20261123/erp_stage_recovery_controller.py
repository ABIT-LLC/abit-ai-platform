"""Separately signed recovery of the exact held R3 postmigration operation.

Original stage/install journals and the deployed operator remain immutable.
Only the reviewed recovery helper may perform the finite remaining effects.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import time

HERE = Path(__file__).resolve().parent

def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("reviewed recovery module unavailable")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

stage = _module("orch21_recovery_stage", HERE / "erp_stage_controller.py")
release, transport = stage.release, stage.transport
RecoveryBlocked = release.ReleaseBlocked
SCHEMA = "abit.orch21.erp-postmigration-recovery.v1"
RECEIPT_SCHEMA = "abit.orch21.erp-postmigration-recovery-receipt.v1"
REQUEST_SCHEMA = "abit.orch21.erp-postmigration-recovery-request.v1"
PURPOSE = "recover_erp_postmigration_only"
ROLES = dict(stage.STAGE_RECEIPTS)
HASH, COMMIT = stage.HASH, stage.COMMIT
RECOVERY_ID = re.compile(r"[A-Z0-9-]{8,100}\Z")
ORIGINAL_RELEASE = "ABIT-ORCH-21-20261205-v2-r3"
ORIGINAL_COMMAND = "ORCH21-ERP-STAGE-20261205-03"
ORIGINAL_COMMIT = "b8155a5bbc8ef9d0f2d8bfb6407e186fef6305d8"
ORIGINAL_HOST_SHA = "12912c3fceb2966022380678bd0a831ff2f3c7ef3cc287870a43c1cceaeabb6d"
ORIGINAL_GUEST_SHA = "27807c6d2021f140b3cb8625bf08b40c35be4756e4c75ee517dd5e6ee3fd1ce0"
ORIGINAL_JOURNAL_SHA = "7263570aec4add7f809bf8f1b98e7d96c0b4869ce59a562ed73d8ce8af504224"
ORIGINAL_APPROVAL_SHA = "16436983f5b0625d277d40e72a9b41856ffb5d31453df6b07e10724087711027"
ORIGINAL_INTENT_SHA = "f0bfc57eab404cb86e5409f6a1123d4fd60a4894af5184c5674a45758df7af79"
ORIGINAL_INSTALL_SHA = "f6d536c2eb82c2b57840387063e82b3aadf899716aaeab5c9a7d8c30f3a58ae0"
ORIGINAL_OPERATOR_SHA = "9c3459c1f923224cc766c28d2ddb8fec0248b5d7156aaecf57f3dbd9ab3cc1b6"
TERMINAL_SHA = "977e5ad47983f1b9b6bdd22f9767aedbbd8abc7a87ae9f25b6e320da56a6da83"
GUARD_BEFORE_SHA = "a22bd9e2852623b43d63ce52d2df1e3c5b3814fd32042999dbdfd73c676459dd"
GUARD_AFTER_SHA = "cdf4476c15cdfa62473b696f815e456e646c70a3870a9c16f8f78d807558fb0e"
EXPECTED_PHASE = "before:start-unit:abit-erp-agentic-channel.service"
SOURCE_PATHS = {
    "recovery_controller": "deployment/abitdot-only-continuation-20261123/erp_stage_recovery_controller.py",
    "recovery_operator": "deployment/linux/abit-ai/erp_postmigration_recovery_operator.py",
    "recovery_postcheck": "deployment/abitdot-only-continuation-20261123/erp_stage_recovery_postcheck.py",
    "stage_controller": stage.SOURCE_PATHS["stage_controller"],
    "release_controller": stage.SOURCE_PATHS["release_controller"],
    "operator_transport": stage.SOURCE_PATHS["operator_transport"],
    "core_operator": stage.SOURCE_PATHS["core_operator"],
    "erp_eight_operator": stage.SOURCE_PATHS["erp_eight_operator"],
    "legacy_host_guard": stage.SOURCE_PATHS["legacy_host_guard"],
    "signoff_delegation": stage.SOURCE_PATHS["signoff_delegation"],
}
REQUEST_KEYS = frozenset((
    "schema", "recovery_command_id", "release_id", "original_command_id",
    "original_guest_manifest_sha256", "original_stage_intent_sha256",
    "original_install_intent_sha256", "original_operator_sha256",
    "terminal_evidence_sha256", "guard_preimage_sha256",
    "guard_candidate_sha256", "guard_candidate_base64",
))
SAFETY_KEYS = frozenset(("stage_replayed", "migration_replayed",
    "search_index_replayed", "containers_replaced", "original_journals_modified", "v2_activated"))
APPROVED_RECOVERY = None
MAX_AUTH_SECONDS = 3600
READ_ONLY_GUEST_TIMEOUT_SECONDS = 900
RECOVERY_GUEST_TIMEOUT_SECONDS = 2100

def require(condition, detail):
    if not condition:
        raise RecoveryBlocked(detail)

def hashed(value):
    return release.sha256_bytes(release.canonical_json(value))

def _hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None

def _receipt_path(directory, recovery_command_id, role):
    require(type(recovery_command_id) is str and RECOVERY_ID.fullmatch(recovery_command_id)
            and recovery_command_id != ORIGINAL_COMMAND
            and role in ROLES, "invalid recovery receipt identity")
    return Path(directory) / ("erp-stage-recovery-" + recovery_command_id + "." + role + ".json")

def _private_json(path, maximum=4*1024*1024):
    return stage._private_json(Path(path), maximum)

def _reference(item, *, private=True):
    require(type(item) is dict and set(item) == {"path", "sha256"}
            and type(item["path"]) is str and _hash(item["sha256"]),
            "recovery artifact reference is incomplete")
    path = Path(item["path"])
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "recovery artifact path is not an absolute real file")
    if private:
        value, actual = _private_json(path)
    else:
        actual = stage._artifact(item)
        value = json.loads(release._read_regular(path), object_pairs_hook=release._unique_object)
    require(actual == item["sha256"] and type(value) is dict,
            "recovery artifact bytes changed")
    return value

def _original_documents(manifest):
    original = manifest["original_stage"]
    return _reference(original["host_manifest"]), _reference(original["guest_manifest"])

def _verify_current_source(manifest, source_root):
    hashes = manifest.get("source_sha256")
    require(type(hashes) is dict and set(hashes) == set(SOURCE_PATHS)
            and all(_hash(value) for value in hashes.values()), "recovery source inventory differs")
    commit = release.verify_source_identity(manifest, source_root)
    root = Path(source_root).resolve(strict=True).parents[1]
    for name, relative in SOURCE_PATHS.items():
        require(release._v2_regular_sha256(root / relative) == hashes[name],
                "reviewed recovery source changed: " + name)
    for name, module_path in (("recovery_controller", Path(__file__).resolve()),
                              ("stage_controller", Path(stage.__file__).resolve()),
                              ("release_controller", Path(release.__file__).resolve()),
                              ("operator_transport", Path(transport.__file__).resolve())):
        require(release._v2_regular_sha256(module_path) == hashes[name],
                "executing recovery module differs: " + name)
    policy = release._v2_signoff_policy(manifest, hashes)
    delegation = json.loads(release._read_regular(root / SOURCE_PATHS["signoff_delegation"]))
    require(delegation.get("operator_id") == policy["operator_id"]
            and delegation.get("mode") == policy["mode"]
            and delegation.get("runtime_guard_waiver_allowed") is False
            and delegation.get("uncertain_operation_replay_allowed") is False
            and "erp_deployment" in delegation.get("authorized_roles", []),
            "recovery delegation cannot waive runtime guards")
    return commit

def _git_blob(root, commit, relative):
    require(type(commit) is str and COMMIT.fullmatch(commit)
            and relative in stage.SOURCE_PATHS.values(), "historical source scope differs")
    result = subprocess.run(["git", "-C", str(root), "show", commit + ":" + relative],
                            capture_output=True, timeout=30, check=False,
                            env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"))
    require(result.returncode == 0 and len(result.stdout) <= 4*1024*1024,
            "original committed source unavailable")
    return result.stdout

def _load_original_lineage(manifest, source_root):
    original = manifest["original_stage"]
    old, guest = _original_documents(manifest)
    require(old.get("schema") == stage.SCHEMA and old.get("purpose") == stage.PURPOSE
            and old.get("release_id") == ORIGINAL_RELEASE and old.get("command_id") == ORIGINAL_COMMAND
            and old.get("worktree") == {"head": ORIGINAL_COMMIT, "dirty": False}
            and old.get("guest_manifest_sha256") == ORIGINAL_GUEST_SHA,
            "original stage manifest identity differs")
    root = Path(source_root).resolve(strict=True).parents[1]
    require(type(old.get("source_sha256")) is dict
            and set(old["source_sha256"]) == set(stage.SOURCE_PATHS),
            "original stage source inventory incomplete")
    for name, relative in stage.SOURCE_PATHS.items():
        require(release.sha256_bytes(_git_blob(root, ORIGINAL_COMMIT, relative))
                == old["source_sha256"][name], "historical stage source differs: " + name)
        if name != "legacy_host_guard":
            require(release._v2_regular_sha256(root / relative) == old["source_sha256"][name],
                    "original execution helper changed during recovery: " + name)
    guest = stage._guest_manifest(old, source_root, Path(original["guest_manifest"]["path"]))
    for key in ("native_erp_site_id", "native_governance_pr20_head",
                "native_governance_pr22_head", "native_erp_source", "native_erp_deployment",
                "old_primary_identity", "ssh_config_sha256", "release_authorization"):
        require(manifest[key] == old[key], "recovery original binding changed: " + key)
    directory = Path(original["host_journal"]["path"]).parent
    raw, rows = stage._original_stage_journal(directory, old, ORIGINAL_HOST_SHA, ORIGINAL_COMMIT)
    require(release.sha256_bytes(raw) == ORIGINAL_JOURNAL_SHA
            and Path(original["host_journal"]["path"]) == stage._journal_path(directory, old)
            and sum(row.get("phase") == "erp_stage_intent" for row in rows) == 1
            and rows[-1].get("phase") == "held_for_operator_reconciliation"
            and not any(row.get("phase") == "erp_stage_verified" for row in rows),
            "original stage is not the exact immutable held operation")
    diagnostic = _reference(original["terminal_evidence"])
    intent = diagnostic.get("intent", {})
    migration = intent.get("migration", {})
    metadata = intent.get("metadata_preservation", {})
    require(diagnostic.get("schema") == "abit.orch21.erp-stage-held-readonly-diagnostic.v1"
            and diagnostic.get("release_id") == ORIGINAL_RELEASE
            and diagnostic.get("read_only") is True and diagnostic.get("guest_writes") is False
            and diagnostic.get("host_journal_sha256") == ORIGINAL_JOURNAL_SHA
            and diagnostic.get("intent_file", {}).get("sha256") == ORIGINAL_INTENT_SHA
            and diagnostic.get("install", {}).get("file", {}).get("sha256") == ORIGINAL_INSTALL_SHA
            and intent.get("phase") == EXPECTED_PHASE
            and type(migration.get("exit_code")) is int and migration["exit_code"] == 0
            and type(migration.get("search_index", {}).get("exit_code")) is int
            and migration["search_index"]["exit_code"] == 0
            and metadata.get("phase") == "verified"
            and metadata.get("classification_applied") is True
            and metadata.get("runtime_source_inventory_verified") is True
            and metadata.get("temporary_exports_removed") is True
            and diagnostic.get("pending_unit_jobs") == []
            and not diagnostic.get("operation_lock", {}).get("matching_proc_locks"),
            "historical postmigration termination proof differs")
    observed = diagnostic.get("observed_at_unix")
    require(type(observed) in (int, float) and observed * 1_000_000_000 >= rows[-1]["at_ns"],
            "terminal diagnostic predates the original failure")
    require(intent.get("original_request_replayed") is False
            and intent.get("database_rollback_performed") is False
            and intent.get("v2_activation_performed") is False,
            "historical recovery scope differs")
    return old, guest, rows

def load_recovery_manifest(path, expected_sha256, source_root):
    path = Path(path)
    stage._private_directory(path.parent)
    value, digest = _private_json(path)
    require(digest == expected_sha256 and _hash(expected_sha256), "recovery manifest digest differs")
    require(value.get("schema") == SCHEMA and value.get("purpose") == PURPOSE
            and value.get("ready_for_recovery") is True and value.get("ready_for_production") is False
            and value.get("release_id") == ORIGINAL_RELEASE
            and value.get("command_id") == ORIGINAL_COMMAND
            and type(value.get("recovery_command_id")) is str
            and RECOVERY_ID.fullmatch(value["recovery_command_id"])
            and value["recovery_command_id"] != ORIGINAL_COMMAND,
            "distinct postmigration recovery manifest required")
    require(path.name == "erp-stage-recovery-" + ORIGINAL_RELEASE + "-" + digest + ".manifest.json",
            "recovery manifest filename differs")
    worktree = value.get("worktree")
    require(type(worktree) is dict and set(worktree) == {"head", "dirty"}
            and type(worktree["head"]) is str and COMMIT.fullmatch(worktree["head"])
            and worktree["dirty"] is False, "recovery requires an exact clean source head")
    require(value.get("native_erp_site_id") == stage.SITE
            and value.get("native_erp_source") == release.canonical_erp_source(value)
            and release.valid_canonical_erp_deployment(value)
            and value.get("ssh_config_sha256") == transport.APPROVED_SSH_CONFIG_SHA256
            and _hash(value.get("recovery_ci_sha256")), "recovery source or route differs")
    original = value.get("original_stage")
    require(type(original) is dict and set(original) == {
        "source_commit", "host_manifest", "guest_manifest", "host_journal",
        "approval_sha256", "stage_intent_sha256", "install_intent_sha256",
        "operator_sha256", "terminal_evidence"}, "recovery original lineage incomplete")
    required = {"source_commit": ORIGINAL_COMMIT, "approval_sha256": ORIGINAL_APPROVAL_SHA,
                "stage_intent_sha256": ORIGINAL_INTENT_SHA,
                "install_intent_sha256": ORIGINAL_INSTALL_SHA,
                "operator_sha256": ORIGINAL_OPERATOR_SHA}
    require(all(original.get(k) == v for k, v in required.items()),
            "recovery names a different original operation")
    for field, expected, basename in (
        ("host_manifest", ORIGINAL_HOST_SHA, "erp-stage-" + ORIGINAL_RELEASE + ".manifest.json"),
        ("guest_manifest", ORIGINAL_GUEST_SHA, "erp-stage-" + ORIGINAL_RELEASE + ".guest.json"),
        ("host_journal", ORIGINAL_JOURNAL_SHA, ORIGINAL_RELEASE + ".erp-stage.journal.jsonl")):
        item = original.get(field)
        require(type(item) is dict and set(item) == {"path", "sha256"}
                and item["sha256"] == expected
                and Path(item["path"]) == path.parent / basename,
                "recovery immutable original artifact differs: " + field)
    require(original.get("terminal_evidence", {}).get("sha256") == TERMINAL_SHA,
            "recovery terminal proof differs")
    request = value.get("guest_request")
    require(type(request) is dict and set(request) == REQUEST_KEYS
            and request.get("schema") == REQUEST_SCHEMA
            and request.get("recovery_command_id") == value["recovery_command_id"]
            and request.get("release_id") == ORIGINAL_RELEASE
            and request.get("original_command_id") == ORIGINAL_COMMAND
            and request.get("original_guest_manifest_sha256") == ORIGINAL_GUEST_SHA
            and request.get("original_stage_intent_sha256") == ORIGINAL_INTENT_SHA
            and request.get("original_install_intent_sha256") == ORIGINAL_INSTALL_SHA
            and request.get("original_operator_sha256") == ORIGINAL_OPERATOR_SHA
            and request.get("terminal_evidence_sha256") == TERMINAL_SHA
            and request.get("guard_preimage_sha256") == GUARD_BEFORE_SHA
            and request.get("guard_candidate_sha256") == GUARD_AFTER_SHA
            and type(request.get("guard_candidate_base64")) is str
            and len(release.canonical_json(request)) <= 65536,
            "recovery guest request broadens the reviewed operation")
    try:
        candidate = base64.b64decode(request["guard_candidate_base64"], validate=True)
    except Exception as error:
        raise RecoveryBlocked("recovery guard encoding differs") from error
    require(len(candidate) == 8526 and release.sha256_bytes(candidate) == GUARD_AFTER_SHA,
            "recovery guard candidate bytes differ")
    commit = _verify_current_source(value, source_root)
    root = Path(source_root).resolve(strict=True).parents[1]
    require(candidate == release._read_regular(root / SOURCE_PATHS["legacy_host_guard"]),
            "recovery guard is not the current reviewed source")
    before = _git_blob(root, ORIGINAL_COMMIT, SOURCE_PATHS["legacy_host_guard"])
    require(release.sha256_bytes(before) == GUARD_BEFORE_SHA
            and any(before.count((q + "ABIT-ORCH-21-20261204-v2" + q).encode()) == 1
                    and before.replace((q + "ABIT-ORCH-21-20261204-v2" + q).encode(),
                                       (q + ORIGINAL_RELEASE + q).encode(), 1) == candidate
                    for q in ("'", '"')),
            "recovery guard change is not the single reviewed release literal")
    _load_original_lineage(value, source_root)
    return value, digest, commit

def _verify_original_authority(manifest, original, guest, rows, receipts_dir, trust_dir):
    result = stage.verify_erp_stage_authorization(
        original, ORIGINAL_HOST_SHA, ORIGINAL_COMMIT, receipts_dir, trust_dir, guest,
        now=rows[0]["at_ns"] // 1_000_000_000)
    require(result["envelope_sha256"]["release_approval"] == ORIGINAL_APPROVAL_SHA,
            "original R3 authorization changed")
    return result

def _common_receipt_fields(manifest):
    original, request = manifest["original_stage"], manifest["guest_request"]
    return {
        "original_stage_manifest_sha256": original["host_manifest"]["sha256"],
        "original_stage_journal_sha256": original["host_journal"]["sha256"],
        "original_stage_intent_sha256": original["stage_intent_sha256"],
        "original_install_intent_sha256": original["install_intent_sha256"],
        "terminal_evidence_sha256": original["terminal_evidence"]["sha256"],
        "guard_candidate_sha256": request["guard_candidate_sha256"],
        "guest_request_sha256": hashed(request),
    }

def _require_fresh_receipts(receipts, *, now=None):
    now = int(time.time()) if now is None else now
    require(type(now) is int and set(receipts) == set(ROLES),
            "recovery freshness check lacks all six roles")
    for receipt in receipts.values():
        issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
        require(type(issued) is int and type(expires) is int and 0 < issued <= now + 30
                and now < expires and 0 < expires - issued <= MAX_AUTH_SECONDS,
                "recovery authorization expired before dispatch")

def verify_recovery_authorization(manifest, digest, commit, receipts_dir, trust_dir, *, now=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
    paths = {role: _receipt_path(receipts_dir, manifest.get("recovery_command_id"), role)
             for role in ROLES}
    stage._private_directory(Path(receipts_dir))
    current_authorization = now is None
    now = int(time.time()) if now is None else now
    policy = release._v2_signoff_policy(manifest, manifest["source_sha256"])
    old, guest = _original_documents(manifest)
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
                and receipt.get("site_id") == stage.SITE
                and all(receipt.get(k) == v for k, v in common.items())
                and all(receipt.get(k) is False for k in (
                    "v2_activation_permitted", "database_rollback_permitted",
                    "migration_replay_permitted", "index_replay_permitted", "original_request_replayed")),
                "recovery receipt purpose or immutable binding differs")
        key = load_pem_public_key(release._read_regular(release._trusted_key(trust_dir, role), 8192))
        require(isinstance(key, Ed25519PublicKey), "recovery requires Ed25519 role keys")
        identities.append(key.public_bytes(Encoding.Raw, PublicFormat.Raw))
        try:
            key.verify(base64.b64decode(envelope["signature"], validate=True),
                       release.canonical_json(receipt))
        except Exception as error:
            raise RecoveryBlocked("recovery signature verification failed: " + role) from error
        issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
        require(type(now) is int and type(issued) is int and type(expires) is int
                and 0 < issued <= now + 30 and now < expires
                and 0 < expires - issued <= MAX_AUTH_SECONDS, "recovery authorization is not fresh")
        if role == "operator_recovery":
            require(receipt.get("old_primary_identity") == manifest["old_primary_identity"]
                    and receipt.get("mutation_scope") == PURPOSE
                    and receipt.get("terminal_effect_verified") is True
                    and receipt.get("original_journals_preserved") is True,
                    "recovery operator scope differs")
        if role == "backup":
            artifacts = receipt.get("artifacts")
            require(type(artifacts) is dict and set(artifacts) == {
                "offguest_site_backup", "isolated_restore_evidence", "legacy_channel_rollback",
                "schema_compatibility_evidence"}, "recovery backup evidence incomplete")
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
                    "recovery backup evidence differs")
        if role in ("independent_review", "qa", "release_approval"):
            release.verify_v2_signoff_receipt(role, receipt, policy)
            require(receipt.get("decision") == "ACCEPTED", "recovery review not accepted")
        if role == "independent_review":
            require(all(receipt.get(k) is True for k in (
                "recovery_only_reviewed", "no_migration_replay_reviewed", "guard_delta_reviewed")),
                "recovery review omitted its finite scope")
        if role == "azure_ci":
            release.verify_azure_ci_source_readback(receipt, manifest)
            require(type(receipt.get("pipeline_run_id")) is int and receipt["pipeline_run_id"] > 0
                    and all(type(receipt.get(k)) is int and receipt[k] == v
                            for k, v in (("pipeline_id",191),("queue_id",2442),("pool_id",121),("agent_id",258)))
                    and receipt.get("source_commit") == commit
                    and receipt.get("erp_app_commit") == manifest["native_erp_deployment"]["app_commit"]
                    and receipt.get("erp_app_tree") == manifest["native_erp_deployment"]["app_tree"]
                    and receipt.get("erp_recovery_tests_passed") is True
                    and receipt.get("recovery_source_sha256") == manifest["source_sha256"]
                    and receipt.get("artifact_sha256") == manifest["recovery_ci_sha256"],
                    "recovery requires its own exact-head Azure source proof")
        if role == "qa":
            require(receipt.get("artifact_sha256") == receipts["azure_ci"]["artifact_sha256"],
                    "recovery QA and Azure artifacts differ")
        if role == "release_approval":
            require(receipt.get("evidence_envelope_sha256") == hashes
                    and receipt.get("approved_by") == policy["operator_id"],
                    "recovery approval does not bind all five prerequisites")
        receipts[role], hashes[role] = receipt, envelope_sha
    require(len(set(identities)) == len(ROLES), "recovery roles must use distinct Ed25519 keys")
    _require_fresh_receipts(receipts, now=None if current_authorization else now)
    return {"receipts": receipts, "envelope_sha256": hashes}


def _journal_path(directory, manifest):
    command = manifest.get("recovery_command_id")
    require(type(command) is str and RECOVERY_ID.fullmatch(command) and command != ORIGINAL_COMMAND,
            "invalid recovery journal identity")
    return Path(directory) / (command + ".erp-stage-recovery.journal.jsonl")

def _history(directory, manifest, digest, commit):
    stage._private_directory(Path(directory))
    raw = release._read_release_journal(_journal_path(directory, manifest))
    rows = [json.loads(line, object_pairs_hook=release._unique_object) for line in raw.splitlines()]
    require(rows and all(type(x) is dict for x in rows)
            and rows[0].get("phase") == "opened"
            and rows[0].get("manifest_sha256") == digest and rows[0].get("commit") == commit
            and rows[0].get("release_id") == manifest["release_id"]
            and type(rows[0].get("at_ns")) is int and rows[0]["at_ns"] > 0,
            "recovery journal is not the original operation")
    grants = [x for x in rows if x.get("phase") == "recovery_authorized"]
    intents = [x for x in rows if x.get("phase") == "recovery_intent"]
    preflights = [x for x in rows if x.get("phase") == "recovery_preflight_verified"]
    require(len(grants) == len(intents) == len(preflights) == 1
            and all(x.get("recovery_command_id") == manifest["recovery_command_id"]
                    for x in grants + intents + preflights),
            "recovery journal lacks one exact authorized dispatch")
    return raw, rows

def _delivered_request(manifest, authorization):
    request = dict(manifest["guest_request"])
    request["authorization_sha256"] = authorization["envelope_sha256"]["release_approval"]
    receipts = authorization.get("receipts")
    require(type(receipts) is dict and set(receipts) == set(ROLES)
            and all(type(row) is dict for row in receipts.values()),
            "recovery deadline requires all six verified receipts")
    expiries = [receipts[role].get("expires_at_unix") for role in ROLES]
    require(all(type(value) is int and value > 0 for value in expiries),
            "recovery authorization expiration is invalid")
    request["authorization_expires_at_unix"] = min(expiries)
    require(len(release.canonical_json(request)) <= 65536, "recovery request exceeds bound")
    return request

def _bootstrap(program, request, mode):
    require(mode in {"preflight", "recover", "verify"} and len(program) <= 131072,
            "unreviewed recovery stdin scope")
    payload = release.canonical_json(request)
    require(len(payload) <= 65536, "recovery stdin request exceeds bound")
    program_sha, payload_sha = release.sha256_bytes(program), release.sha256_bytes(payload)
    text = (
        "import base64,hashlib,json,os,sys,types\n"
        "assert os.geteuid()==0\n"
        "p=base64.b64decode(" + repr(base64.b64encode(program).decode()) + ",validate=True)\n"
        "r=base64.b64decode(" + repr(base64.b64encode(payload).decode()) + ",validate=True)\n"
        "assert len(p)<=131072 and hashlib.sha256(p).hexdigest()==" + repr(program_sha) + "\n"
        "assert len(r)<=65536 and hashlib.sha256(r).hexdigest()==" + repr(payload_sha) + "\n"
        "m=types.ModuleType('orch21_signed_postmigration_recovery')\n"
        "m.__file__='<signed-postmigration-recovery>'\n"
        "sys.modules[m.__name__]=m\n"
        "exec(compile(p,m.__file__,'exec'),m.__dict__)\n"
        "v=m.recovery(json.loads(r),mode=" + repr(mode) + ")\n"
        "out=json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()\n"
        "assert len(out)<=262144\n"
        "sys.stdout.buffer.write(out+b'\\n')\n"
    )
    return text.encode()

class FixedRecoveryActions:
    def __init__(self, manifest, original, guest, source_root, request, *, read_only=False):
        self.manifest = json.loads(json.dumps(manifest))
        self.original = json.loads(json.dumps(original))
        self.guest = json.loads(json.dumps(guest))
        self.request = json.loads(json.dumps(request))
        self.source_root = Path(source_root)
        self.read_only = read_only
        self.route = transport.FixedV2OperatorCommandRoute(
            core_helper_sha256=manifest["source_sha256"]["core_operator"],
            ssh_config_sha256=manifest["ssh_config_sha256"])

    def read_primary(self):
        return self.route.read_old_primary_identity()

    def guest_call(self, mode, request):
        require(mode in {"preflight", "recover", "verify"}
                and not (self.read_only and mode == "recover")
                and request == self.request, "recovery adapter scope or request changed")
        root = self.source_root.resolve(strict=True).parents[1]
        program = release._read_regular(root / SOURCE_PATHS["recovery_operator"], 131072)
        require(release.sha256_bytes(program) == self.manifest["source_sha256"]["recovery_operator"],
                "guest recovery program changed")
        require(transport._sha(transport.SSH_CONFIG) == self.manifest["ssh_config_sha256"]
                and transport._sha(transport.SSH_KNOWN_HOSTS) ==
                    transport.APPROVED_SSH_KNOWN_HOSTS_SHA256,
                "fixed recovery SSH route changed")
        command = self.route._ssh_argv("sudo -n python3 -B -")
        result = subprocess.run(command, input=_bootstrap(program, request, mode),
                                capture_output=True,
                                timeout=(RECOVERY_GUEST_TIMEOUT_SECONDS if mode == "recover"
                                         else READ_ONLY_GUEST_TIMEOUT_SECONDS),
                                check=False)
        if result.returncode != 0 or result.stderr or len(result.stdout) > 262144:
            raise RecoveryBlocked("guest recovery outcome unknown; returncode=" +
                str(result.returncode) + "; stdout_sha256=" + release.sha256_bytes(result.stdout)
                + "; stderr_sha256=" + release.sha256_bytes(result.stderr))
        try:
            value = json.loads(result.stdout, object_pairs_hook=release._unique_object)
        except Exception as error:
            raise RecoveryBlocked("guest recovery response is invalid; no retry permitted") from error
        require(type(value) is dict, "guest recovery response is not an object")
        return value

    def postcheck(self, original_manifest, guest_observation):
        root = self.source_root.resolve(strict=True).parents[1]
        path = root / SOURCE_PATHS["recovery_postcheck"]
        raw = release._read_regular(path, 131072)
        require(release.sha256_bytes(raw) == self.manifest["source_sha256"]["recovery_postcheck"],
                "recovery postcheck source changed")
        spec = importlib.util.spec_from_loader("orch21_signed_recovery_postcheck", loader=None)
        module = importlib.util.module_from_spec(spec)
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec"), module.__dict__)
        result = module.verify_postdeployment(original_manifest, guest_observation, self.route)
        require(type(result) is dict and result.get("passed") is True
                and result.get("old_primary_identity_preserved") is True
                and result.get("old_primary_identity") == self.manifest["old_primary_identity"]
                and all(result.get(key) is False for key in (
                    "work_submitted", "runtime_changes_requested", "guest_file_writes_requested",
                    "v2_activation_performed", "original_stage_confirmed",
                    "v1_registration_proven", "production_acceptance_proven")),
                "postrecovery read-only verification differs")
        return result

def _confirm_guest(value, manifest, request, original, guest, mode, *, allow_held=False):
    expected = {"schema", "mode", "recovery_command_id", "release_id", "original_command_id",
        "request_sha256", "authorization_sha256", "original_guest_manifest_sha256",
        "original_stage_intent_sha256", "original_install_intent_sha256", "status", "phase",
        "ready", "recovery_confirmed", "original_stage_confirmed", "guard_sha256",
        "recovery_intent_sha256", "detail", "safety"}
    require(type(value) is dict and set(value) == expected and value["schema"] == RECEIPT_SCHEMA
            and value["mode"] == mode and value["request_sha256"] == hashed(request)
            and all(value.get(k) == request[k] for k in (
                "recovery_command_id", "release_id", "original_command_id", "authorization_sha256",
                "original_guest_manifest_sha256", "original_stage_intent_sha256",
                "original_install_intent_sha256"))
            and value.get("original_stage_confirmed") is False
            and type(value.get("safety")) is dict and set(value["safety"]) == SAFETY_KEYS
            and all(x is False for x in value["safety"].values())
            and type(value.get("phase")) is str
            and type(value.get("detail")) is dict
            and (value.get("recovery_intent_sha256") is None or _hash(value["recovery_intent_sha256"])),
            "guest recovery receipt scope or request differs")
    if value["status"] == "held":
        require(allow_held and value.get("ready") is False
                and value.get("recovery_confirmed") is False
                and set(value["detail"]) == {"check_code"}
                and type(value["detail"]["check_code"]) is str
                and re.fullmatch(r"[A-Z0-9_]{1,120}", value["detail"]["check_code"]),
                "guest recovery is held; no effect may be retried")
        return value
    preflight = mode == "preflight"
    require(value["status"] == ("ready" if preflight else "confirmed")
            and value.get("ready") is preflight
            and value.get("recovery_confirmed") is (not preflight)
            and value["guard_sha256"] == (GUARD_BEFORE_SHA if preflight else GUARD_AFTER_SHA)
            and (value["recovery_intent_sha256"] is None if preflight
                 else _hash(value["recovery_intent_sha256"]) and value["phase"] == "confirmed"),
            "guest recovery is not positively verified")
    detail = value["detail"]
    detail_keys = {"container_roles", "image_roles", "metadata_preservation", "source_inventory",
        "native_runtime", "unit_states", "site_config_sha256", "retained_original_app_containers",
        "authenticated_identity", "native_governance", "legacy_connection_verified",
        "original_process_absent", "global_lock_exclusive", "guard_backup", "check_code"}
    require(set(detail) == detail_keys and detail["legacy_connection_verified"] is False
            and detail["original_process_absent"] is True and detail["global_lock_exclusive"] is True
            and detail["check_code"] == ("VERIFIED_FENCED_PRECONDITIONS" if preflight else "VERIFIED_FINAL"),
            "guest recovery proof scope differs")
    backup = detail["guard_backup"]
    require(type(backup) is dict and backup == {
                "path": "/root/orch21-erp-stage-" + ORIGINAL_RELEASE + "-host_guard.candidate",
                "sha256": GUARD_BEFORE_SHA, "uid": 0, "gid": 0, "mode": 0o600, "verified": True}
            and all(type(backup[k]) is int for k in ("uid", "gid", "mode"))
            and backup["verified"] is True, "retained guard preimage proof differs")
    diagnostic = _reference(manifest["original_stage"]["terminal_evidence"])
    new_ids = diagnostic["intent"]["new_ids"]
    apps = {"backend", "frontend", "scheduler", "agentic_governance_worker"}
    rows = detail["container_roles"]
    require(type(rows) is dict and set(rows) == transport.GUEST_CONTAINER_ROLES
            and set(new_ids) == apps and detail["image_roles"] == original["candidate_images"],
            "guest recovery container or image scope differs")
    role_images = {"backend": "backend_worker", "agentic_governance_worker": "backend_worker",
                   "frontend": "frontend", "scheduler": "scheduler"}
    for role, row in rows.items():
        baseline = guest["containers"][role]
        if role not in apps:
            require(row == baseline, "recovery infrastructure container changed")
            continue
        require(type(row) is dict and set(row) == set(baseline)
                and row.get("id") == new_ids[role]
                and row.get("image") == original["candidate_images"][role_images[role]]["guest_image_id"]
                and row.get("running") is (not preflight or role in {"backend", "agentic_governance_worker"})
                and _hash(row.get("config_sha256")) and _hash(row.get("host_sha256")),
                "recovery candidate container identity differs: " + role)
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
            "recovery metadata preservation proof differs")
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
        "recovery native source proof differs")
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
        "recovery native guard proof differs")
    units = detail["unit_states"]
    expected_units = set(guest["erp_stage"]["legacy_channel"]["unit_preimages"])
    v2 = "abit-erp-agentic-channel-v2.service"
    require(type(units) is dict and set(units) == expected_units | {v2},
            "recovery unit scope differs")
    for name, unit in units.items():
        require(type(unit) is dict and unit.get("Id") == name
                and unit.get("ControlPID") == "0" and unit.get("Job") == ""
                and unit.get("NeedDaemonReload") == "no" and unit.get("DropInPaths") == ""
                and unit.get("FragmentPath") == "/etc/systemd/system/" + name,
                "recovery service custody or pending job differs")
        if name == v2:
            require(unit.get("ActiveState") == "inactive" and unit.get("SubState") == "dead"
                    and unit.get("MainPID") == "0", "v2 service is not held")
        elif preflight:
            require(unit.get("ActiveState") in {"inactive", "failed"}
                    and unit.get("MainPID") == "0", "recovery preflight producer fence differs")
        else:
            require(unit.get("ActiveState") == "active" and unit.get("SubState") == "running"
                    and type(unit.get("MainPID")) is str and unit["MainPID"].isdigit()
                    and int(unit["MainPID"]) > 0, "recovered unit is not running")
    configs = detail["site_config_sha256"]
    require(type(configs) is dict and set(configs) == {"erp.abit.ai", "megabuild.abit.ai"}
            and all(_hash(x) for x in configs.values()), "recovery site configuration proof incomplete")
    if preflight:
        require(detail["authenticated_identity"] is None and detail["native_governance"] is None,
                "fenced preflight cannot claim authenticated HTTP")
    else:
        require(configs["erp.abit.ai"] == files["site_config"]["candidate_sha256"]
                and configs["megabuild.abit.ai"] == guest["erp_stage"]["site_config_preimages"]["megabuild.abit.ai"]
                and type(detail["authenticated_identity"]) is dict
                and type(detail["native_governance"]) is dict,
                "recovered site configuration or HTTP proof differs")
        identity = detail["authenticated_identity"]
        require(set(identity) == {"ready", "status_code", "site", "service_user",
                                  "native_uid", "response_sha256"}
                and identity["ready"] is True and type(identity["status_code"]) is int
                and identity["status_code"] == 200 and identity["site"] == stage.SITE
                and identity["service_user"] == "ai-developer@abitcons.com"
                and type(identity["native_uid"]) is int and identity["native_uid"] == 1000
                and _hash(identity["response_sha256"]), "recovery authenticated identity differs")
        governance = {"governance_queue_readback": detail["native_governance"],
                      "deployed_app_commit": original["native_erp_deployment"]["app_commit"]}
        release.verify_erp_governance_queue_readback(governance, original)
        release.verify_erp_governance_worker_freshness(governance)
    return value

def _inventory_equal(before, after):
    a, b = before["detail"]["container_roles"], after["detail"]["container_roles"]
    require(set(a) == set(b) and all(
        {k:v for k,v in a[role].items() if k != "running"} ==
        {k:v for k,v in b[role].items() if k != "running"} for role in a),
        "recovery changed a container identity or configuration")

def _save_observation(directory, manifest, name, value):
    require(name in {"preflight", "recover", "verify"}, "unreviewed recovery observation filename")
    path = Path(directory) / (manifest["recovery_command_id"] + ".recovery-" + name + ".guest.json")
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
    row = next(x for x in rows if x.get("phase") == "recovery_preflight_verified")
    path = Path(directory) / (manifest["recovery_command_id"] + ".recovery-preflight.guest.json")
    value, digest = _private_json(path)
    require(digest == row.get("saved_receipt_sha256") and hashed(value) == row.get("guest_receipt_sha256"),
            "original recovery preflight evidence changed")
    return _confirm_guest(value, manifest, request, original, guest, "preflight")

def bind_recovery_actions(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                          *, guest_manifest_copy, read_only=False):
    global APPROVED_RECOVERY
    require(os.geteuid() == 0 and APPROVED_RECOVERY is None,
            "recovery requires a fresh root-bound operator")
    manifest, digest, commit = load_recovery_manifest(manifest_path, expected_sha256, source_root)
    require(Path(guest_manifest_copy) == Path(manifest["original_stage"]["guest_manifest"]["path"]),
            "recovery guest copy path changed")
    original, guest, original_rows = _load_original_lineage(manifest, source_root)
    _verify_original_authority(manifest, original, guest, original_rows, receipts_dir, trust_dir)
    now, rows = None, None
    if read_only:
        _, rows = _history(receipts_dir, manifest, digest, commit)
        now = rows[0]["at_ns"] // 1_000_000_000
    authorization = verify_recovery_authorization(manifest, digest, commit, receipts_dir, trust_dir, now=now)
    request = _delivered_request(manifest, authorization)
    if read_only:
        grant = next(x for x in rows if x.get("phase") == "recovery_authorized")
        require(grant.get("approval_sha256") == request["authorization_sha256"]
                and grant.get("request_sha256") == hashed(request),
                "historical recovery authorization changed")
    actions = FixedRecoveryActions(manifest, original, guest, source_root, request, read_only=read_only)
    if not read_only:
        require(actions.read_primary() == manifest["old_primary_identity"],
                "old Core identity changed before recovery binding")
    APPROVED_RECOVERY = actions
    return actions

def _bound_inputs(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                  guest_manifest_copy, actions, *, read_only=False):
    require(APPROVED_RECOVERY is not None and actions is APPROVED_RECOVERY
            and getattr(actions, "read_only", None) is read_only,
            "exact recovery adapter scope required")
    manifest, digest, commit = load_recovery_manifest(manifest_path, expected_sha256, source_root)
    require(actions.manifest == manifest
            and Path(guest_manifest_copy) == Path(manifest["original_stage"]["guest_manifest"]["path"]),
            "recovery inputs changed after binding")
    original, guest, original_rows = _load_original_lineage(manifest, source_root)
    require(actions.original == original and actions.guest == guest,
            "original recovery documents changed after binding")
    _verify_original_authority(manifest, original, guest, original_rows, receipts_dir, trust_dir)
    rows, now = None, None
    if read_only:
        _, rows = _history(receipts_dir, manifest, digest, commit)
        now = rows[0]["at_ns"] // 1_000_000_000
    auth = verify_recovery_authorization(manifest, digest, commit, receipts_dir, trust_dir, now=now)
    request = _delivered_request(manifest, auth)
    require(request == actions.request, "recovery authority changed after binding")
    if read_only:
        grant = next(x for x in rows if x.get("phase") == "recovery_authorized")
        require(grant.get("approval_sha256") == request["authorization_sha256"]
                and grant.get("request_sha256") == hashed(request),
                "recovery original grant changed")
    return manifest, digest, commit, original, guest, auth, request, rows

def _result(manifest, digest, commit, *, status, mutation, confirmed, observation):
    return {
        "release_id": manifest["release_id"], "command_id": manifest["command_id"],
        "recovery_command_id": manifest["recovery_command_id"], "commit": commit,
        "manifest_sha256": digest, "status": status, "recovery_confirmed": confirmed,
        "original_stage_confirmed": False, "mutation_performed": mutation,
        "original_request_replayed": False, "migration_replayed": False,
        "v2_activation_performed": False, "production_acceptance_proven": False,
        "automatic_retry_permitted": False, "guest_receipt": observation,
    }

def preflight_recovery(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                       *, guest_manifest_copy, actions):
    m, digest, commit, old, guest, auth, request, _ = _bound_inputs(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy, actions)
    require(actions.read_primary() == m["old_primary_identity"], "Core identity changed before recovery preflight")
    observed = actions.guest_call("preflight", request)
    _confirm_guest(observed, m, request, old, guest, "preflight", allow_held=True)
    require(actions.read_primary() == m["old_primary_identity"], "Core identity changed during recovery preflight")
    result = _result(m, digest, commit, status=observed["status"], mutation=False, confirmed=False, observation=observed)
    result.update(ready=observed["status"] == "ready", authorization_sha256=request["authorization_sha256"],
                  guest_preflight_sha256=hashed(observed))
    return result

def recover_erp_stage(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                      *, guest_manifest_copy, actions):
    m, digest, commit, old, guest, auth, request, _ = _bound_inputs(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy, actions)
    require(not os.path.lexists(_journal_path(receipts_dir, m)),
            "recovery already has an original attempt; reconcile without replay")
    require(actions.read_primary() == m["old_primary_identity"], "Core identity changed before recovery")
    before = actions.guest_call("preflight", request)
    _confirm_guest(before, m, request, old, guest, "preflight", allow_held=True)
    if before["status"] == "held":
        require(actions.read_primary() == m["old_primary_identity"],
                "Core identity changed during held recovery preflight")
        result = _result(m, digest, commit, status="held", mutation=False,
                         confirmed=False, observation=before)
        result.update(ready=False, recovery_completed=False,
                      authorization_sha256=request["authorization_sha256"],
                      guest_preflight_sha256=hashed(before))
        return result
    fresh = verify_recovery_authorization(m, digest, commit, receipts_dir, trust_dir)
    require(fresh == auth, "recovery authority changed before dispatch")
    _load_original_lineage(m, source_root)
    journal = release.ReleaseJournal(_journal_path(receipts_dir, m), digest, commit, m["release_id"])
    try:
        journal.record("recovery_authorized", recovery_command_id=m["recovery_command_id"],
                       approval_sha256=request["authorization_sha256"], request_sha256=hashed(request),
                       evidence_envelope_sha256=auth["envelope_sha256"],
                       original_stage_journal_sha256=ORIGINAL_JOURNAL_SHA,
                       original_stage_intent_sha256=ORIGINAL_INTENT_SHA)
        saved = _save_observation(receipts_dir, m, "preflight", before)
        journal.record("recovery_preflight_verified", recovery_command_id=m["recovery_command_id"],
                       saved_receipt_sha256=saved, guest_receipt_sha256=hashed(before))
        journal.record("recovery_intent", recovery_command_id=m["recovery_command_id"])
        require(actions.read_primary() == m["old_primary_identity"],
                "Core identity changed immediately before recovery dispatch")
        _require_fresh_receipts(auth["receipts"])
        first = actions.guest_call("recover", request)
        saved = _save_observation(receipts_dir, m, "recover", first)
        _confirm_guest(first, m, request, old, guest, "recover")
        _inventory_equal(before, first)
        journal.record("recovery_acknowledged", recovery_command_id=m["recovery_command_id"],
                       saved_receipt_sha256=saved, guest_receipt_sha256=hashed(first))
        after = actions.guest_call("verify", request)
        saved = _save_observation(receipts_dir, m, "verify", after)
        _confirm_guest(after, m, request, old, guest, "verify")
        _inventory_equal(before, after)
        require(after["recovery_intent_sha256"] == first["recovery_intent_sha256"],
                "recovery guest intent changed after acknowledgement")
        _load_original_lineage(m, source_root)
        require(actions.read_primary() == m["old_primary_identity"], "Core identity changed during recovery")
        journal.record("recovery_verified", recovery_command_id=m["recovery_command_id"],
                       saved_receipt_sha256=saved, guest_receipt_sha256=hashed(after))
        result = _result(m, digest, commit, status="confirmed", mutation=True, confirmed=True, observation=after)
        result.update(recovery_completed=True, journal=str(journal.path),
                      authorization_sha256=request["authorization_sha256"])
        return result
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise RecoveryBlocked("recovery outcome held; no operation is retried; journal=" + str(journal.path)) from error
    finally:
        journal.close()

def reconcile_recovery(manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
                       *, guest_manifest_copy, actions):
    m, digest, commit, old, guest, auth, request, rows = _bound_inputs(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy, actions, read_only=True)
    before = _saved_preflight(receipts_dir, m, rows, request, old, guest)
    observed = actions.guest_call("verify", request)
    _confirm_guest(observed, m, request, old, guest, "verify", allow_held=True)
    raw, _ = _history(receipts_dir, m, digest, commit)
    confirmed = observed["status"] == "confirmed"
    result = _result(m, digest, commit, status=observed["status"], mutation=False,
                     confirmed=confirmed, observation=observed)
    result.update(journal_sha256=release.sha256_bytes(raw),
                  authorization_sha256=request["authorization_sha256"],
                  original_recovery_acknowledged=any(x.get("phase") == "recovery_verified" for x in rows))
    if not confirmed:
        return result
    _inventory_equal(before, observed)
    require(actions.read_primary() == m["old_primary_identity"], "Core identity changed before recovery readback")
    postcheck = actions.postcheck(old, observed["detail"])
    require(type(postcheck) is dict and postcheck.get("passed") is True,
            "recovery postdeployment verification has not passed")
    require(actions.read_primary() == m["old_primary_identity"], "Core identity changed during recovery readback")
    _load_original_lineage(m, source_root)
    result.update(postdeployment=postcheck, guest_observation=observed["detail"],
                  postdeployment_verified=True, v1_registration_proven=False)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "receipts-dir", "trust-dir", "source-root", "guest-operator-manifest-copy"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight-recovery", action="store_true")
    mode.add_argument("--recover", action="store_true")
    mode.add_argument("--verify-recovery", action="store_true")
    args = parser.parse_args()
    actions = bind_recovery_actions(
        args.manifest, args.manifest_sha256, args.receipts_dir, args.trust_dir, args.source_root,
        guest_manifest_copy=args.guest_operator_manifest_copy, read_only=args.verify_recovery)
    operation = (reconcile_recovery if args.verify_recovery else
                 recover_erp_stage if args.recover else preflight_recovery)
    result = operation(args.manifest, args.manifest_sha256, args.receipts_dir,
                       args.trust_dir, args.source_root,
                       guest_manifest_copy=args.guest_operator_manifest_copy, actions=actions)
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return 2 if result.get("status") == "held" else 0

if __name__ == "__main__":
    raise SystemExit(main())
