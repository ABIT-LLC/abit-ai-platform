"""Separately authorized, one-shot ERP staging before v2 route activation.

Stage receipts use their own signature domain and never satisfy the final
release-controller receipt set. This controller does not enable the v2 owner
route, submit ERP work, or retry a guest command after an uncertain outcome.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key


def _module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("reviewed ERP stage module is unavailable")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


HERE = Path(__file__).resolve().parent
release = _module("orch21_stage_release", HERE / "release_controller.py")
transport = _module("orch21_stage_transport", HERE / "v2_operator_transport.py")
StageBlocked = release.ReleaseBlocked
SCHEMA = "abit.orch21.erp-stage.v1"
RECEIPT_SCHEMA = "abit.orch21.erp-stage-receipt.v1"
PURPOSE = "stage_erp_dependencies_only"
ROLLBACK_PURPOSE = "rollback_erp_stage_only"
SITE = "erp.abit.ai"
MAX_AUTH_SECONDS = 3600
CLOCK_SKEW_SECONDS = 30
MIN_FREE_BYTES = 45 * 1024**3
SOURCE_PATHS = {
    "stage_controller": "deployment/abitdot-only-continuation-20261123/erp_stage_controller.py",
    "stage_artifact_preparer": "deployment/abitdot-only-continuation-20261123/erp_stage_artifact_prepare.py",
    "release_controller": "deployment/abitdot-only-continuation-20261123/release_controller.py",
    "operator_transport": "deployment/abitdot-only-continuation-20261123/v2_operator_transport.py",
    "erp_eight_operator": "deployment/linux/abit-ai/erp_eight_service_operator.py",
    "core_operator": "deployment/linux/abit-ai/owner-route-v2-core-operator.py",
    "signoff_delegation": "deployment/abitdot-only-continuation-20261123/owner-delegated-single-operator.json",
    "legacy_client": "deployment/linux/abit-ai/agentic-gateway/erp_channel_client.py",
    "legacy_native_guard": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_native_guard.py",
    "legacy_host_guard": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_host_guard.py",
    "legacy_runtime_manifest": "deployment/linux/abit-ai/agentic-gateway/erp_channel_v1_candidate_runtime_manifest.json",
}
STAGE_RECEIPTS = {
    "operator_recovery": "accepted",
    "backup": "verified",
    "independent_review": "accepted",
    "azure_ci": "passed",
    "qa": "accepted",
    "release_approval": "approved",
}
HASH = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
COMMAND = re.compile(r"[A-Za-z0-9_.-]{8,80}\Z")
APPROVED_ERP_STAGE = None


def require(condition, detail):
    if not condition:
        raise StageBlocked(detail)


def hashed(value) -> str:
    return release.sha256_bytes(release.canonical_json(value))


def _private_directory(path: Path) -> None:
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "ERP stage evidence directory is not an absolute real path")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700,
            "ERP stage evidence directory must be private to the operator")


def _private_json(path: Path, maximum: int = 4 * 1024 * 1024) -> tuple[dict, str]:
    before = transport._private_artifact_sha256(path, maximum=maximum)
    raw = release._read_regular(path, maximum)
    require(release.sha256_bytes(raw) == before
            and transport._private_artifact_sha256(path, maximum=maximum) == before,
            "private ERP stage artifact changed during read")
    value = json.loads(raw, object_pairs_hook=release._unique_object)
    require(type(value) is dict, "ERP stage artifact must be a JSON object")
    return value, before


def _artifact(item: dict) -> str:
    require(type(item) is dict and set(item) == {"path", "sha256"}
            and type(item["path"]) is str and Path(item["path"]).is_absolute()
            and type(item["sha256"]) is str and HASH.fullmatch(item["sha256"]),
            "ERP stage artifact identity is incomplete")
    path = Path(item["path"])
    require(path.resolve(strict=True) == path and not path.is_symlink(),
            "ERP stage evidence artifact has a symlink component")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not info.st_mode & 0o022, "ERP stage evidence artifact is not protected")
    actual = release.sha256_file(path)
    after = path.lstat()
    require((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            and actual == item["sha256"], "ERP stage evidence artifact changed")
    return actual


def _verify_schema_compatibility(path: Path, manifest: dict, guest: dict) -> None:
    raw = release._read_regular(path, 65536)
    proof = json.loads(raw, object_pairs_hook=release._unique_object)
    expected = {
        "schema", "erp_app_commit", "erp_app_tree", "protected_sites", "backup_sha256",
        "migration_command", "migration_exit_code", "search_index_command",
        "search_index_exit_code", "old_application_probe_passed",
        "shared_site_probe_passed", "database_restore_required", "schema_change_class",
        "evidence_sha256", "data_preservation", "metadata_preservation_plan_sha256",
    }
    require(type(proof) is dict and set(proof) == expected
            and proof["schema"] == "abit.orch21.erp-schema-compatibility.v1"
            and proof["erp_app_commit"] == manifest["native_erp_deployment"]["app_commit"]
            and proof["erp_app_tree"] == manifest["native_erp_deployment"]["app_tree"]
            and proof["protected_sites"] == ["erp.abit.ai", "megabuild.abit.ai"]
            and proof["backup_sha256"] == guest["erp_stage"]["backup"]["sha256"]
            and proof["metadata_preservation_plan_sha256"] ==
                hashed(guest["erp_stage"]["metadata_preservation"])
            and proof["migration_command"] == ["bench", "--site", SITE, "migrate", "--skip-search-index"]
            and proof["search_index_command"] == ["bench", "--site", SITE, "build-search-index"]
            and type(proof["search_index_exit_code"]) is int
            and proof["search_index_exit_code"] == 0
            and type(proof["migration_exit_code"]) is int
            and proof["migration_exit_code"] == 0
            and proof["old_application_probe_passed"] is True
            and proof["shared_site_probe_passed"] is True
            and proof["database_restore_required"] is False
            and proof["schema_change_class"] == "additive"
            and type(proof["evidence_sha256"]) is dict
            and set(proof["evidence_sha256"]) == {
                "before_schema", "after_schema", "old_app_readback",
                "new_app_readback", "protected_site_readback"}
            and all(type(value) is str and HASH.fullmatch(value)
                    for value in proof["evidence_sha256"].values()),
            "ERP stage migration compatibility evidence is incomplete or for different source")
    preservation = proof["data_preservation"]
    require(type(preservation) is dict and set(preservation) == {
                "critical_business_data_preserved", "shared_site_data_preserved",
                "custom_configuration_preserved", "workspace_visibility_preserved",
                "runtime_source_inventory_preserved", "unreviewed_deletions", "review_sha256"}
            and all(preservation[key] is True for key in (
                "critical_business_data_preserved", "shared_site_data_preserved",
                "custom_configuration_preserved", "workspace_visibility_preserved",
                "runtime_source_inventory_preserved"))
            and type(preservation["unreviewed_deletions"]) is int
            and preservation["unreviewed_deletions"] == 0
            and type(preservation["review_sha256"]) is str
            and HASH.fullmatch(preservation["review_sha256"]),
            "ERP stage migration data/configuration preservation has not been verified")
    require(release.sha256_bytes(raw) ==
            guest["erp_stage"]["rollback"]["compatibility_evidence_sha256"],
            "ERP stage migration compatibility evidence changed during validation")


def load_stage_manifest(path: Path, expected_sha256: str,
                        source_root: Path) -> tuple[dict, str, str]:
    raw = release._read_regular(path, 4 * 1024 * 1024)
    digest = release.sha256_bytes(raw)
    require(digest == expected_sha256, "ERP stage manifest digest changed")
    value = json.loads(raw, object_pairs_hook=release._unique_object)
    require(type(value) is dict and value.get("schema") == SCHEMA
            and value.get("purpose") == PURPOSE
            and value.get("ready_for_erp_stage") is True
            and value.get("ready_for_production") is False,
            "a distinct ERP-stage-only manifest is required")
    require(type(value.get("release_id")) is str
            and transport._RELEASE_ID.fullmatch(value["release_id"])
            and type(value.get("command_id")) is str
            and COMMAND.fullmatch(value["command_id"]),
            "ERP stage release or original command identity is missing")
    require(value.get("native_erp_site_id") == SITE,
            "ERP stage targets a different site")
    require(type(value.get("worktree")) is dict
            and value["worktree"].get("dirty") is False
            and type(value["worktree"].get("head")) is str
            and COMMIT.fullmatch(value["worktree"]["head"]),
            "ERP stage requires an exact clean commit")
    require(all(type(value.get(name)) is str and COMMIT.fullmatch(value[name])
                for name in ("native_governance_pr20_head", "native_governance_pr22_head")),
            "ERP stage dependency heads must be exact Git commits")
    require(value.get("native_erp_source") == release.canonical_erp_source(value)
            and release.valid_canonical_erp_deployment(value),
            "ERP stage source is not the canonical reviewed ERP deployment")
    hashes = value.get("source_sha256")
    require(type(hashes) is dict and set(hashes) == set(SOURCE_PATHS)
            and all(type(v) is str and HASH.fullmatch(v) for v in hashes.values()),
            "ERP stage source inventory is incomplete")
    require(type(value.get("guest_manifest_sha256")) is str
            and HASH.fullmatch(value["guest_manifest_sha256"])
            and value.get("ssh_config_sha256") == transport.APPROVED_SSH_CONFIG_SHA256,
            "ERP stage guest manifest or SSH identity is missing")
    images = value.get("candidate_images")
    require(type(images) is dict and set(images) == transport.GUEST_IMAGE_ROLES,
            "ERP stage candidate image identities are incomplete")
    for image in images.values():
        require(type(image) is dict and set(image) == {
            "tag", "guest_image_id", "config_sha256", "rootfs_sha256"}
            and type(image["tag"]) is str and image["tag"]
            and type(image["guest_image_id"]) is str
            and image["guest_image_id"].startswith("sha256:")
            and HASH.fullmatch(image["guest_image_id"][7:])
            and all(type(image[key]) is str and HASH.fullmatch(image[key])
                    for key in ("config_sha256", "rootfs_sha256")),
            "ERP stage candidate image pin is invalid")
    require(type(value.get("old_primary_identity")) is dict
            and release._v2_primary_identity(
                value["old_primary_identity"],
                value["old_primary_identity"].get("launcher_sha256")),
            "ERP stage must preserve an exact old Core identity")
    commit = release.verify_source_identity(value, source_root)
    root = source_root.resolve(strict=True).parents[1]
    for name, relative in SOURCE_PATHS.items():
        target = root / relative
        require(release._v2_regular_sha256(target) == hashes[name],
                "ERP stage reviewed source changed: " + name)
    require(release._v2_regular_sha256(Path(__file__).resolve())
            == hashes["stage_controller"]
            and release._v2_regular_sha256(Path(release.__file__).resolve())
            == hashes["release_controller"]
            and release._v2_regular_sha256(Path(transport.__file__).resolve())
            == hashes["operator_transport"],
            "executing ERP stage modules differ from the approved source")
    policy = release._v2_signoff_policy(value, hashes)
    delegation = json.loads((root / SOURCE_PATHS["signoff_delegation"]).read_text())
    require(delegation.get("operator_id") == policy["operator_id"]
            and delegation.get("mode") == policy["mode"]
            and delegation.get("runtime_guard_waiver_allowed") is False
            and delegation.get("uncertain_operation_replay_allowed") is False
            and "erp_deployment" in delegation.get("authorized_roles", []),
            "ERP stage delegation cannot waive runtime guards")
    return value, digest, commit


def verify_stage_envelope(path: Path, trust_dir: Path, *, role: str,
                          manifest: dict, digest: str, commit: str,
                          now: int | None = None) -> tuple[dict, str]:
    now = int(time.time()) if now is None else now
    raw = release._read_regular(path)
    envelope = json.loads(raw, object_pairs_hook=release._unique_object)
    require(type(envelope) is dict and set(envelope) == {"receipt", "signature"},
            "invalid ERP stage signed envelope")
    receipt = envelope["receipt"]
    require(type(receipt) is dict and receipt.get("schema") == RECEIPT_SCHEMA
            and receipt.get("purpose") == PURPOSE and receipt.get("kind") == role
            and receipt.get("manifest_sha256") == digest
            and receipt.get("commit") == commit
            and receipt.get("release_id") == manifest["release_id"]
            and receipt.get("command_id") == manifest["command_id"]
            and receipt.get("site_id") == SITE
            and receipt.get("status") == STAGE_RECEIPTS[role]
            and receipt.get("v2_activation_permitted") is False
            and receipt.get("original_request_replayed") is False,
            "ERP stage receipt has a different purpose or immutable identity")
    key_path = release._trusted_key(trust_dir, role)
    key = load_pem_public_key(release._read_regular(key_path, 8192))
    require(isinstance(key, Ed25519PublicKey), "ERP stage requires Ed25519 role keys")
    try:
        key.verify(base64.b64decode(envelope["signature"], validate=True),
                   release.canonical_json(receipt))
    except Exception as error:
        raise StageBlocked("ERP stage signature verification failed: " + role) from error
    issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
    require(type(now) is int and type(issued) is int and type(expires) is int
            and 0 < issued <= now + CLOCK_SKEW_SECONDS
            and now < expires and 0 < expires - issued <= MAX_AUTH_SECONDS,
            "ERP stage authorization is stale, future-dated or unbounded")
    return receipt, release.sha256_bytes(raw)


def _stage_receipt_path(receipts_dir: Path, release_id: str, role: str) -> Path:
    """Each release owns distinct receipts; legacy global files are never read."""
    require(type(release_id) is str
            and transport._RELEASE_ID.fullmatch(release_id) is not None
            and type(role) is str
            and role in (*STAGE_RECEIPTS, "rollback-release_approval"),
            "ERP stage receipt release or role identity differs")
    return receipts_dir / ("erp-stage-" + release_id + "." + role + ".json")


def verify_erp_stage_authorization(manifest: dict, digest: str, commit: str,
                                   receipts_dir: Path, trust_dir: Path,
                                   guest: dict, *, now: int | None = None) -> dict:
    paths = {role: _stage_receipt_path(receipts_dir, manifest.get("release_id"), role)
             for role in STAGE_RECEIPTS}
    _private_directory(receipts_dir)
    policy = release._v2_signoff_policy(manifest, manifest["source_sha256"])
    receipts, hashes = {}, {}
    for role in STAGE_RECEIPTS:
        receipt, envelope_sha = verify_stage_envelope(
            paths[role], trust_dir,
            role=role, manifest=manifest, digest=digest, commit=commit, now=now)
        if role == "operator_recovery":
            require(receipt.get("old_primary_identity") == manifest["old_primary_identity"]
                    and receipt.get("mutation_scope") == PURPOSE
                    and receipt.get("guest_manifest_sha256") == manifest["guest_manifest_sha256"],
                    "ERP stage operator scope or primary identity differs")
        elif role == "backup":
            artifacts = receipt.get("artifacts")
            require(type(artifacts) is dict and set(artifacts) == {
                "offguest_site_backup", "isolated_restore_evidence",
                "legacy_channel_rollback", "schema_compatibility_evidence"},
                "ERP stage backup/restore/rollback evidence is incomplete")
            actual = {name: _artifact(item) for name, item in artifacts.items()}
            _verify_schema_compatibility(
                Path(artifacts["schema_compatibility_evidence"]["path"]), manifest, guest)
            stage = guest["erp_stage"]
            require(receipt.get("stopped_writers_verified") is True
                    and receipt.get("isolated_restore_verified") is True
                    and receipt.get("protected_shared_sites") == [
                        "erp.abit.ai", "megabuild.abit.ai"]
                    and receipt.get("schema_compatible_rollback_verified") is True
                    and actual["offguest_site_backup"] == stage["backup"]["sha256"]
                    and actual["offguest_site_backup"] == stage["backup"]["offguest_copy_sha256"]
                    and actual["isolated_restore_evidence"] == stage["backup"]["restore_probe_sha256"]
                    and actual["legacy_channel_rollback"] ==
                        stage["legacy_channel"]["rollback_archive_sha256"]
                    and actual["schema_compatibility_evidence"] ==
                        stage["rollback"]["compatibility_evidence_sha256"],
                    "ERP stage backup or migration rollback evidence differs")
        elif role in ("independent_review", "qa", "release_approval"):
            release.verify_v2_signoff_receipt(role, receipt, policy)
            require(receipt.get("decision") == "ACCEPTED",
                    "ERP stage review has not accepted the exact source")
        if role == "azure_ci":
            release.verify_azure_ci_source_readback(receipt, manifest)
            require(type(receipt.get("pipeline_run_id")) is int
                    and receipt["pipeline_run_id"] > 0
                    and all(type(receipt.get(key)) is int and receipt[key] == expected
                            for key, expected in (("pipeline_id", 191), ("agent_id", 258),
                                                  ("pool_id", 121), ("queue_id", 2442)))
                    and receipt.get("source_commit") == commit
                    and receipt.get("erp_app_commit") ==
                        manifest["native_erp_deployment"]["app_commit"]
                    and receipt.get("erp_app_tree") ==
                        manifest["native_erp_deployment"]["app_tree"]
                    and receipt.get("erp_stage_tests_passed") is True,
                    "ERP stage requires its own exact-SHA Azure test result")
        if role == "qa":
            require(receipt.get("artifact_sha256") == receipts["azure_ci"]["artifact_sha256"],
                    "ERP stage QA and CI artifacts differ")
        if role == "release_approval":
            require(receipt.get("evidence_envelope_sha256") == hashes
                    and receipt.get("guest_manifest_sha256") == manifest["guest_manifest_sha256"]
                    and receipt.get("guest_stage_plan_sha256") == hashed(guest["erp_stage"])
                    and receipt.get("approved_by") == policy["operator_id"],
                    "ERP stage approval does not bind every verified prerequisite")
        receipts[role], hashes[role] = receipt, envelope_sha
    require(guest["erp_stage"]["source_ci_sha256"] == receipts["azure_ci"]["artifact_sha256"],
            "guest ERP stage plan names different CI evidence")
    fingerprints = [load_pem_public_key(release._read_regular(
        release._trusted_key(trust_dir, role), 8192)).public_bytes(
            Encoding.Raw, PublicFormat.Raw) for role in STAGE_RECEIPTS]
    require(len(set(fingerprints)) == len(fingerprints),
            "ERP stage roles must retain distinct signing keys")
    return {"receipts": receipts, "envelope_sha256": hashes}


def _guest_manifest(manifest: dict, source_root: Path, path: Path) -> dict:
    value, digest = _private_json(path, 1024 * 1024)
    require(digest == manifest["guest_manifest_sha256"]
            and value.get("schema") == transport.GUEST_OPERATOR_SCHEMA
            and value.get("release_id") == manifest["release_id"]
            and value.get("command_sha256") == manifest["source_sha256"]["erp_eight_operator"]
            and value.get("source_commit") == manifest["native_erp_deployment"]["app_commit"]
            and value.get("source_tree") == manifest["native_erp_deployment"]["app_tree"]
            and type(value.get("containers")) is dict
            and set(value["containers"]) == transport.GUEST_CONTAINER_ROLES
            and type(value.get("images")) is dict
            and set(value["images"]) == transport.GUEST_IMAGE_ROLES,
            "ERP stage private guest manifest differs from the reviewed target")
    for role, expected in manifest["candidate_images"].items():
        pin = value["images"][role]
        require(type(pin) is dict
                and all(pin.get(key) == expected[key]
                        for key in ("tag", "config_sha256", "rootfs_sha256")),
                "ERP stage guest image pin differs: " + role)
    for row in value["containers"].values():
        require(type(row) is dict and type(row.get("id")) is str
                and HASH.fullmatch(row["id"]) and row.get("running") is True,
                "ERP stage requires all eight original running container identities")
    root = source_root.resolve(strict=True).parents[1]
    guest_module = _module("orch21_stage_guest_plan", root / SOURCE_PATHS["erp_eight_operator"])
    plan = guest_module.validate_erp_stage_plan(value)
    require(plan["site_id"] == SITE and plan["command_id"] == manifest["command_id"],
            "ERP stage guest command or site differs")
    files = plan["legacy_channel"]["files"]
    for role, source_key in (("client", "legacy_client"),
                             ("native_guard", "legacy_native_guard"),
                             ("host_guard", "legacy_host_guard"),
                             ("runtime_manifest", "legacy_runtime_manifest")):
        require(files[role]["candidate_sha256"] == manifest["source_sha256"][source_key],
                "ERP stage legacy candidate is not the exact tracked source: " + role)
    runtime = json.loads(release._read_regular(
        root / SOURCE_PATHS["legacy_runtime_manifest"], 65536),
        object_pairs_hook=release._unique_object)
    require(type(runtime) is dict and all(type(v) is str and HASH.fullmatch(v)
                                         for v in runtime.values())
            and files["launcher"]["candidate_sha256"] == runtime.get("run_client.py")
            and files["client"]["candidate_sha256"] == runtime.get("erp_channel_client.py")
            and files["native_guard"]["candidate_sha256"] == runtime.get("native_guard.py"),
            "ERP stage legacy launcher or module inventory differs from reviewed source")
    return value


class FixedERPStageActions:
    """Only the reviewed command route; no caller-supplied host or command."""
    def __init__(self, manifest: dict, guest: dict, *, read_only: bool = False,
                 rollback_only: bool = False):
        self.read_only = read_only
        self.rollback_only = rollback_only
        self.manifest = json.loads(json.dumps(manifest))
        self.guest = json.loads(json.dumps(guest))
        self.route = transport.FixedV2OperatorCommandRoute(
            core_helper_sha256=manifest["source_sha256"]["core_operator"],
            ssh_config_sha256=manifest["ssh_config_sha256"])

    def read_primary(self):
        return self.route.read_old_primary_identity()

    def guest_call(self, mode: str, *, rollback_command_id: str | None = None,
                   stage_intent_sha256: str | None = None):
        readonly = {"stage-preflight", "stage-readback", "stage-reconcile",
                    "stage-rollback-readback"}
        require(mode in readonly | {"stage", "stage-rollback"},
                "unreviewed ERP stage operation")
        require(not self.read_only or mode in readonly,
                "read-only ERP stage adapter cannot install, migrate or roll back")
        require(not self.rollback_only or mode in {
                    "stage-reconcile", "stage-rollback", "stage-rollback-readback"},
                "rollback approval cannot authorize a new ERP stage")
        require(mode != "stage-rollback" or self.rollback_only,
                "ERP stage approval cannot authorize a rollback")
        extra = {}
        if mode == "stage-rollback":
            extra = {"rollback_command_id": rollback_command_id,
                     "stage_intent_sha256": stage_intent_sha256}
        else:
            require(rollback_command_id is None and stage_intent_sha256 is None,
                    "rollback arguments cannot change another guest operation")
        return self.route.guest_operator(
            mode, release_id=self.manifest["release_id"],
            manifest_sha256=self.manifest["guest_manifest_sha256"],
            operator_sha256=self.manifest["source_sha256"]["erp_eight_operator"], **extra)


def _stage_detail(receipt: dict, manifest: dict, guest: dict, mode: str) -> dict:
    require(type(receipt) is dict and receipt.get("schema") == transport.GUEST_OPERATOR_SCHEMA
            and receipt.get("mode") == mode
            and receipt.get("release_id") == manifest["release_id"]
            and receipt.get("manifest_sha256") == manifest["guest_manifest_sha256"]
            and receipt.get("command_sha256") == manifest["source_sha256"]["erp_eight_operator"]
            and receipt.get("preimage_sha256") == hashed(guest["containers"])
            and receipt.get("original_request_replayed") is False
            and receipt.get("result_sha256") == hashed(receipt.get("container_roles")),
            "ERP stage guest envelope is not the exact original operation")
    journal = receipt.get("journal")
    require(type(journal) is dict and set(journal) == {"erp_stage"},
            "ERP stage guest evidence is missing")
    detail = journal["erp_stage"]
    require(type(detail) is dict and detail.get("command_id") == manifest["command_id"]
            and detail.get("site_id") == SITE
            and detail.get("source_commit") == manifest["native_erp_deployment"]["app_commit"]
            and detail.get("plan_sha256") == hashed(guest["erp_stage"]),
            "ERP stage guest evidence has different immutable bindings")
    if mode == "stage-preflight":
        preservation = detail.get("metadata_preservation")
        planned = guest["erp_stage"]["metadata_preservation"]
        require(type(preservation) is dict and set(preservation) == {
                    "status", "mutation_performed", "plan_sha256",
                    "before_rows_sha256", "protected_row_count", "orphan_scope_verified"}
                and preservation["status"] == "ready"
                and preservation["orphan_scope_verified"] is True
                and preservation["mutation_performed"] is False
                and preservation["plan_sha256"] == hashed(planned)
                and preservation["before_rows_sha256"] == planned["before_rows_sha256"]
                and type(preservation["protected_row_count"]) is int
                and preservation["protected_row_count"] == 79,
                "ERP stage protected metadata preimages have not been verified")
    if mode != "stage-reconcile" or detail.get("status") == "completed":
        require(receipt.get("image_roles") == manifest["candidate_images"]
                and type(receipt.get("container_roles")) is dict
                and set(receipt["container_roles"]) == transport.GUEST_CONTAINER_ROLES,
                "ERP stage returned different images or container roles")
        current = receipt["container_roles"]
        if mode in {"stage-preflight", "stage-rollback", "stage-rollback-readback"}:
            require(current == guest["containers"],
                    "ERP stage original eight-container preimage changed")
        else:
            app_roles = transport.FixedV2GuestContainerReadback._APP_IMAGE_ROLE
            for role, original in guest["containers"].items():
                item = current[role]
                require(type(item) is dict and set(item) == set(original),
                        "ERP stage container shape changed: " + role)
                if role in app_roles:
                    image = manifest["candidate_images"][app_roles[role]]
                    require(type(item["id"]) is str and HASH.fullmatch(item["id"])
                            and item["id"] != original["id"]
                            and item["image"] == image["guest_image_id"]
                            and item["running"] is True
                            and item["network"] == original["network"],
                            "ERP stage replacement differs: " + role)
                else:
                    require(item == original,
                            "ERP stage preserved infrastructure changed: " + role)
    return detail


def _stage_inputs(manifest_path, expected_sha256, source_root, guest_manifest_copy,
                  receipts_dir, trust_dir):
    manifest, digest, commit = load_stage_manifest(
        manifest_path, expected_sha256, source_root)
    guest = _guest_manifest(manifest, source_root, guest_manifest_copy)
    authorization = verify_erp_stage_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, guest)
    return manifest, digest, commit, guest, authorization


def _original_stage_journal(receipts_dir: Path, manifest: dict, digest: str,
                            commit: str) -> tuple[bytes, list[dict]]:
    _private_directory(receipts_dir)
    raw = release._read_release_journal(_journal_path(receipts_dir, manifest))
    rows = [json.loads(line, object_pairs_hook=release._unique_object)
            for line in raw.splitlines()]
    require(rows and all(type(row) is dict for row in rows)
            and rows[0].get("phase") == "opened"
            and rows[0].get("manifest_sha256") == digest
            and rows[0].get("commit") == commit
            and rows[0].get("release_id") == manifest["release_id"]
            and type(rows[0].get("at_ns")) is int and rows[0]["at_ns"] > 0,
            "ERP stage journal is not the original exact operation")
    authorized = [row for row in rows if row.get("phase") == "erp_stage_authorized"]
    require(len(authorized) == 1
            and authorized[0].get("command_id") == manifest["command_id"]
            and authorized[0].get("guest_manifest_sha256") == manifest["guest_manifest_sha256"],
            "ERP stage journal authorization identity differs")
    return raw, rows


def bind_v2_erp_stage_actions(manifest_path: Path, expected_sha256: str,
                              receipts_dir: Path, trust_dir: Path, source_root: Path,
                              *, guest_manifest_copy: Path, read_only: bool = False,
                              rollback_only: bool = False):
    global APPROVED_ERP_STAGE
    require(os.geteuid() == 0 and APPROVED_ERP_STAGE is None,
            "ERP stage binding requires fresh root operator custody")
    manifest, digest, commit = load_stage_manifest(
        manifest_path, expected_sha256, source_root)
    guest = _guest_manifest(manifest, source_root, guest_manifest_copy)
    observed_at = None
    original_rows = None
    require(not (read_only and rollback_only), "ERP stage adapter scope is ambiguous")
    if read_only or rollback_only:
        _, original_rows = _original_stage_journal(receipts_dir, manifest, digest, commit)
        observed_at = original_rows[0]["at_ns"] // 1_000_000_000
    verified = verify_erp_stage_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, guest, now=observed_at)
    if read_only or rollback_only:
        authorized = next(row for row in original_rows
                          if row["phase"] == "erp_stage_authorized")
        require(authorized.get("approval_sha256")
                == verified["envelope_sha256"]["release_approval"],
                "original ERP stage signed authorization has changed")
    if rollback_only:
        verify_rollback_authorization(manifest, digest, commit, receipts_dir,
                                      trust_dir, guest, verified)
    actions = FixedERPStageActions(manifest, guest, read_only=read_only,
                                   rollback_only=rollback_only)
    if not read_only:
        require(actions.read_primary() == manifest["old_primary_identity"],
                "old primary identity changed before ERP stage binding")
    APPROVED_ERP_STAGE = actions
    return actions


def preflight_erp_stage(manifest_path: Path, expected_sha256: str,
                        receipts_dir: Path, trust_dir: Path, source_root: Path,
                        *, guest_manifest_copy: Path, actions) -> dict:
    require(APPROVED_ERP_STAGE is not None and actions is APPROVED_ERP_STAGE
            and getattr(actions, "read_only", False) is False
            and getattr(actions, "rollback_only", False) is False,
            "approved mutating ERP stage adapter is unavailable")
    manifest, digest, commit, guest, authorization = _stage_inputs(
        manifest_path, expected_sha256, source_root,
        guest_manifest_copy, receipts_dir, trust_dir)
    require(actions.manifest == manifest and actions.guest == guest,
            "ERP stage inputs changed after adapter binding")
    filesystem = os.statvfs(source_root)
    require(filesystem.f_bavail * filesystem.f_frsize >= MIN_FREE_BYTES,
            "ERP stage disk capacity is below the existing 45 GiB floor")
    require(actions.read_primary() == manifest["old_primary_identity"],
            "old primary identity changed before ERP staging")
    observed = actions.guest_call("stage-preflight")
    detail = _stage_detail(observed, manifest, guest, "stage-preflight")
    require(detail.get("ready") is True and detail.get("mutation_performed") is False,
            "guest ERP stage prerequisites are not ready")
    return {"ready": True, "release_id": manifest["release_id"],
            "command_id": manifest["command_id"], "commit": commit,
            "manifest_sha256": digest,
            "guest_preflight_sha256": hashed(observed),
            "drain_required": detail.get("drain_required", False),
            "authorization_sha256": authorization["envelope_sha256"]["release_approval"]}


def _journal_path(receipts_dir: Path, manifest: dict) -> Path:
    return receipts_dir / (manifest["release_id"] + ".erp-stage.journal.jsonl")


def _confirm_stage(receipt: dict, manifest: dict, guest: dict, mode: str) -> dict:
    detail = _stage_detail(receipt, manifest, guest, mode)
    require(detail.get("status") == "completed"
            and detail.get("intent_phase") == "confirmed"
            and type(detail.get("intent_sha256")) is str
            and HASH.fullmatch(detail["intent_sha256"])
            and detail.get("migration_verified") is True
            and detail.get("legacy_channel_verified") is True
            and detail.get("v2_activation_performed") is False
            and detail.get("database_rollback_performed") is False,
            "ERP stage is not confirmed or claims unrelated activation")
    preservation = detail.get("metadata_preservation")
    planned = guest["erp_stage"]["metadata_preservation"]
    require(type(preservation) is dict and set(preservation) == {
                "status", "plan_sha256", "before_rows_sha256", "after_rows_sha256",
                "protected_row_count", "export_files_verified",
                "temporary_exports_removed", "runtime_source_inventory_verified",
                "source_inventory_sha256", "sidebar_classification_retained", "orphan_scope_verified"}
            and preservation["status"] == "verified"
            and preservation["orphan_scope_verified"] is True
            and preservation["plan_sha256"] == hashed(planned)
            and preservation["before_rows_sha256"] == planned["before_rows_sha256"]
            and preservation["after_rows_sha256"] == planned["after_rows_sha256"]
            and type(preservation["protected_row_count"]) is int
            and preservation["protected_row_count"] == 79
            and preservation["source_inventory_sha256"] ==
                hashed(planned["source_inventory"])
            and all(preservation[key] is True for key in (
                "export_files_verified", "temporary_exports_removed",
                "runtime_source_inventory_verified", "sidebar_classification_retained")),
            "ERP stage live metadata preservation or exact source readback is incomplete")
    queue = detail.get("governance_queue_readback")
    dependencies = {
        "pr20_head": manifest["native_governance_pr20_head"],
        "pr22_head": manifest["native_governance_pr22_head"],
        "native_erp_source": manifest["native_erp_source"],
        "deployment_provenance": manifest["native_erp_deployment"],
        "deployed_app_commit": manifest["native_erp_deployment"]["app_commit"],
        "pr20_deployed": True, "pr22_deployed": True,
        "migration_readback_verified": detail["migration_verified"],
        "site_id": SITE, "deployment_readback_sha256": hashed(receipt),
        "governance_queue_readback": queue,
    }
    release.verify_erp_dependency_readback(dependencies, manifest)
    release.verify_erp_governance_worker_freshness(dependencies)
    return dependencies


def stage_v2_erp(manifest_path: Path, expected_sha256: str, receipts_dir: Path,
                  trust_dir: Path, source_root: Path, *, guest_manifest_copy: Path,
                  actions) -> dict:
    ready = preflight_erp_stage(
        manifest_path, expected_sha256, receipts_dir, trust_dir, source_root,
        guest_manifest_copy=guest_manifest_copy, actions=actions)
    manifest, digest, commit, guest, authorization = _stage_inputs(
        manifest_path, expected_sha256, source_root,
        guest_manifest_copy, receipts_dir, trust_dir)
    require(ready["commit"] == commit and ready["manifest_sha256"] == digest
            and ready["authorization_sha256"] ==
                authorization["envelope_sha256"]["release_approval"],
            "ERP stage approval changed after preflight")
    journal = release.ReleaseJournal(_journal_path(receipts_dir, manifest),
                                     digest, commit, manifest["release_id"])
    try:
        journal.record("erp_stage_authorized", command_id=manifest["command_id"],
                       approval_sha256=ready["authorization_sha256"],
                       guest_manifest_sha256=manifest["guest_manifest_sha256"],
                       guest_plan_sha256=hashed(guest["erp_stage"]),
                       source_ci_sha256=guest["erp_stage"]["source_ci_sha256"])
        require(actions.read_primary() == manifest["old_primary_identity"],
                "old primary identity changed before the original stage command")
        journal.record("erp_stage_intent", command_id=manifest["command_id"])
        first = actions.guest_call("stage")
        _save_guest_observation(receipts_dir, manifest, "stage", first)
        _confirm_stage(first, manifest, guest, "stage")
        journal.record("erp_stage_acknowledged", guest_receipt_sha256=hashed(first))
        current = actions.guest_call("stage-readback")
        _save_guest_observation(receipts_dir, manifest, "stage-readback", current)
        dependencies = _confirm_stage(current, manifest, guest, "stage-readback")
        require(actions.read_primary() == manifest["old_primary_identity"],
                "old primary changed during ERP staging")
        journal.record("erp_stage_verified", guest_receipt_sha256=hashed(current),
                       deployment_evidence_sha256=hashed(dependencies))
        return {"release_id": manifest["release_id"], "command_id": manifest["command_id"],
                "commit": commit, "stage_completed": True,
                "journal": str(journal.path), "guest_receipt": current,
                "erp_dependencies_evidence": dependencies,
                "final_release_receipts_signed": False,
                "v2_activation_performed": False, "production_acceptance_proven": False}
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise StageBlocked("ERP stage outcome held for read-only reconciliation; "
                           "no stage, migration or native operation is retried; journal="
                           + str(journal.path)) from error
    finally:
        journal.close()


def reconcile_v2_erp_stage(manifest_path: Path, expected_sha256: str,
                            receipts_dir: Path, trust_dir: Path, source_root: Path,
                            *, guest_manifest_copy: Path, actions) -> dict:
    """Read the original intents without reissuing any mutating operation."""
    require(APPROVED_ERP_STAGE is not None and actions is APPROVED_ERP_STAGE,
            "approved ERP stage adapter is unavailable")
    manifest, digest, commit = load_stage_manifest(manifest_path, expected_sha256, source_root)
    guest = _guest_manifest(manifest, source_root, guest_manifest_copy)
    require(actions.manifest == manifest and actions.guest == guest,
            "ERP stage reconciliation inputs changed")
    raw, rows = _original_stage_journal(receipts_dir, manifest, digest, commit)
    historical = verify_erp_stage_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, guest,
        now=rows[0]["at_ns"] // 1_000_000_000)
    authorized = next(row for row in rows if row["phase"] == "erp_stage_authorized")
    require(authorized.get("approval_sha256") ==
            historical["envelope_sha256"]["release_approval"],
            "original ERP stage signed authorization has changed")
    observed = actions.guest_call("stage-reconcile")
    detail = _stage_detail(observed, manifest, guest, "stage-reconcile")
    require(detail.get("mutation_performed") is False,
            "ERP stage reconciliation must be read-only")
    original_verified = any(row.get("phase") == "erp_stage_verified" for row in rows)
    if detail.get("status") == "completed":
        _confirm_stage(observed, manifest, guest, "stage-reconcile")
    rollback_confirmed = False
    rollback_journal_sha = None
    if detail.get("status") == "rolled_back":
        rollback_raw = release._read_release_journal(
            receipts_dir / (manifest["release_id"] + ".erp-stage-rollback.journal.jsonl"))
        rollback_rows = [json.loads(line, object_pairs_hook=release._unique_object)
                         for line in rollback_raw.splitlines()]
        require(rollback_rows and all(type(row) is dict for row in rollback_rows)
                and rollback_rows[0].get("phase") == "opened"
                and rollback_rows[0].get("manifest_sha256") == digest
                and rollback_rows[0].get("commit") == commit
                and rollback_rows[0].get("release_id") == manifest["release_id"]
                and type(rollback_rows[0].get("at_ns")) is int
                and rollback_rows[0]["at_ns"] > 0,
                "ERP stage rollback journal is not the original exact operation")
        grants = [row for row in rollback_rows
                  if row.get("phase") == "erp_stage_rollback_authorized"]
        dispatches = [row for row in rollback_rows
                      if row.get("phase") == "erp_stage_rollback_intent"]
        require(len(grants) == 1 and len(dispatches) == 1,
                "ERP stage rollback has no single original authorized dispatch")
        approval, approval_sha = verify_rollback_authorization(
            manifest, digest, commit, receipts_dir, trust_dir, guest, historical,
            now=rollback_rows[0]["at_ns"] // 1_000_000_000)
        require(dispatches[0].get("rollback_command_id") == approval["rollback_command_id"]
                and grants[0].get("approval_sha256") == approval_sha
                and grants[0].get("rollback_command_id") == approval["rollback_command_id"]
                and grants[0].get("original_stage_journal_sha256") ==
                    approval["original_stage_journal_sha256"]
                and grants[0].get("original_stage_intent_sha256") ==
                    approval["original_stage_intent_sha256"],
                "ERP stage rollback journal authority changed")
        _confirm_rollback(observed, manifest, guest, approval, "stage-reconcile")
        rollback_confirmed = True
        rollback_journal_sha = release.sha256_bytes(rollback_raw)
    return {"release_id": manifest["release_id"], "command_id": manifest["command_id"],
            "commit": commit, "journal_sha256": release.sha256_bytes(raw),
            "original_stage_confirmed": original_verified
                and detail.get("status") == "completed"
                and detail.get("intent_phase") == "confirmed",
            "rollback_confirmed": rollback_confirmed,
            "rollback_journal_sha256": rollback_journal_sha,
            "status": detail.get("status"),
            "guest_observation": observed, "mutation_performed": False,
            "automatic_retry_permitted": False, "production_acceptance_proven": False}


def verify_rollback_authorization(manifest: dict, digest: str, commit: str,
                                   receipts_dir: Path, trust_dir: Path, guest: dict,
                                   historical_authorization: dict,
                                   *, now: int | None = None) -> tuple[dict, str]:
    """Fresh rollback authority cannot be inferred from the original stage grant."""
    path = _stage_receipt_path(
        receipts_dir, manifest.get("release_id"), "rollback-release_approval")
    _private_directory(receipts_dir)
    raw_journal, rows = _original_stage_journal(receipts_dir, manifest, digest, commit)
    require(any(row.get("phase") == "erp_stage_intent" for row in rows),
            "there is no original ERP stage command to roll back")
    envelope, envelope_sha = _private_json(path, 65536)
    require(set(envelope) == {"receipt", "signature"},
            "invalid ERP stage rollback envelope")
    receipt = envelope["receipt"]
    policy = release._v2_signoff_policy(manifest, manifest["source_sha256"])
    require(type(receipt) is dict and receipt.get("schema") == RECEIPT_SCHEMA
            and receipt.get("purpose") == ROLLBACK_PURPOSE
            and receipt.get("kind") == "release_approval"
            and receipt.get("status") == "approved"
            and receipt.get("decision") == "ACCEPTED"
            and receipt.get("manifest_sha256") == digest
            and receipt.get("commit") == commit
            and receipt.get("release_id") == manifest["release_id"]
            and receipt.get("command_id") == manifest["command_id"]
            and receipt.get("site_id") == SITE
            and type(receipt.get("rollback_command_id")) is str
            and COMMAND.fullmatch(receipt["rollback_command_id"])
            and receipt["rollback_command_id"] != manifest["command_id"]
            and receipt.get("guest_manifest_sha256") == manifest["guest_manifest_sha256"]
            and receipt.get("guest_stage_plan_sha256") == hashed(guest["erp_stage"])
            and receipt.get("original_stage_journal_sha256") ==
                release.sha256_bytes(raw_journal)
            and receipt.get("original_stage_approval_sha256") ==
                historical_authorization["envelope_sha256"]["release_approval"]
            and type(receipt.get("original_stage_intent_sha256")) is str
            and HASH.fullmatch(receipt["original_stage_intent_sha256"])
            and receipt.get("rollback_policy") == "schema_compatible_images_only"
            and receipt.get("database_rollback_permitted") is False
            and receipt.get("v2_activation_permitted") is False
            and receipt.get("original_request_replayed") is False,
            "ERP stage rollback approval has a different purpose or original operation")
    release.verify_v2_signoff_receipt("release_approval", receipt, policy)
    key = load_pem_public_key(release._read_regular(
        release._trusted_key(trust_dir, "release_approval"), 8192))
    require(isinstance(key, Ed25519PublicKey), "ERP stage rollback requires Ed25519")
    try:
        key.verify(base64.b64decode(envelope["signature"], validate=True),
                   release.canonical_json(receipt))
    except Exception as error:
        raise StageBlocked("ERP stage rollback signature verification failed") from error
    now = int(time.time()) if now is None else now
    issued, expires = receipt.get("issued_at_unix"), receipt.get("expires_at_unix")
    require(type(now) is int and type(issued) is int and type(expires) is int
            and 0 < issued <= now + CLOCK_SKEW_SECONDS and now < expires
            and 0 < expires - issued <= MAX_AUTH_SECONDS,
            "ERP stage rollback authorization is stale, future-dated or unbounded")
    return receipt, envelope_sha


def _save_guest_observation(receipts_dir: Path, manifest: dict, mode: str,
                             value: dict) -> str:
    """Keep the exact original result even when later verification must hold."""
    require(mode in {"stage", "stage-readback", "stage-rollback",
                     "stage-rollback-readback"}, "unreviewed ERP observation path")
    _private_directory(receipts_dir)
    path = receipts_dir / (manifest["release_id"] + "." + mode + ".guest.json")
    raw = release.canonical_json(value) + b"\n"
    require(len(raw) <= 262145, "ERP stage guest evidence is unbounded")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        require(os.write(fd, raw) == len(raw), "ERP guest evidence write was incomplete")
        os.fsync(fd)
    finally:
        os.close(fd)
    release._fsync_directory(receipts_dir)
    return release.sha256_bytes(raw)


def _confirm_rollback(receipt: dict, manifest: dict, guest: dict,
                      approval: dict, mode: str) -> dict:
    detail = _stage_detail(receipt, manifest, guest, mode)
    require(detail.get("status") == "rolled_back"
            and detail.get("rollback_intent_phase") == "confirmed"
            and detail.get("rollback_command_id") == approval["rollback_command_id"]
            and detail.get("original_stage_intent_sha256") ==
                approval["original_stage_intent_sha256"]
            and type(detail.get("rollback_intent_sha256")) is str
            and HASH.fullmatch(detail["rollback_intent_sha256"])
            and detail.get("legacy_preimages_verified") is True
            and detail.get("database_rollback_performed") is False
            and detail.get("v2_activation_performed") is False,
            "ERP stage rollback has not restored the original containers and runtime files")
    preservation = detail.get("metadata_preservation")
    planned = guest["erp_stage"]["metadata_preservation"]
    require(type(preservation) is dict and set(preservation) == {
                "status", "plan_sha256", "observed_rows_sha256", "protected_row_count",
                "protected_rows_verified", "sidebar_classification_retained", "orphan_scope_verified"}
            and preservation["status"] == "verified"
            and preservation["orphan_scope_verified"] is True
            and preservation["plan_sha256"] == hashed(planned)
            and type(preservation["protected_row_count"]) is int
            and preservation["protected_row_count"] == 79
            and preservation["protected_rows_verified"] is True
            and type(preservation["sidebar_classification_retained"]) is bool
            and preservation["observed_rows_sha256"] == planned[
                "after_rows_sha256" if preservation["sidebar_classification_retained"]
                else "before_rows_sha256"],
            "ERP stage rollback has not verified the protected metadata")
    require(receipt.get("image_roles") == manifest["candidate_images"]
            and receipt.get("container_roles") == guest["containers"],
            "ERP stage rollback inventory differs from the original eight containers")
    if mode in {"stage-rollback-readback", "stage-reconcile"}:
        require(detail.get("mutation_performed") is False,
                "ERP stage rollback verification must be read-only")
    return detail


def rollback_v2_erp_stage(manifest_path: Path, expected_sha256: str,
                          receipts_dir: Path, trust_dir: Path, source_root: Path,
                          *, guest_manifest_copy: Path, actions) -> dict:
    """One separately authorized compensation; never restore a database or replay ERP."""
    require(APPROVED_ERP_STAGE is not None and actions is APPROVED_ERP_STAGE
            and getattr(actions, "read_only", False) is False
            and getattr(actions, "rollback_only", False) is True,
            "a separately approved ERP stage rollback adapter is required")
    manifest, digest, commit = load_stage_manifest(manifest_path, expected_sha256, source_root)
    guest = _guest_manifest(manifest, source_root, guest_manifest_copy)
    require(actions.manifest == manifest and actions.guest == guest,
            "ERP stage rollback inputs changed after binding")
    _, rows = _original_stage_journal(receipts_dir, manifest, digest, commit)
    historical = verify_erp_stage_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, guest,
        now=rows[0]["at_ns"] // 1_000_000_000)
    original = next(row for row in rows if row["phase"] == "erp_stage_authorized")
    require(original.get("approval_sha256") ==
            historical["envelope_sha256"]["release_approval"],
            "ERP stage original authority changed before rollback")
    approval, approval_sha = verify_rollback_authorization(
        manifest, digest, commit, receipts_dir, trust_dir, guest, historical)
    observed = actions.guest_call("stage-reconcile")
    detail = _stage_detail(observed, manifest, guest, "stage-reconcile")
    require(detail.get("mutation_performed") is False
            and detail.get("intent_sha256") == approval["original_stage_intent_sha256"],
            "ERP stage guest intent changed before the authorized rollback")
    require(actions.read_primary() == manifest["old_primary_identity"],
            "old primary changed before ERP stage rollback")
    # A separate exclusive journal forbids a second rollback attempt after ambiguity.
    journal = release.ReleaseJournal(
        receipts_dir / (manifest["release_id"] + ".erp-stage-rollback.journal.jsonl"),
        digest, commit, manifest["release_id"])
    try:
        fresh, fresh_sha = verify_rollback_authorization(
            manifest, digest, commit, receipts_dir, trust_dir, guest, historical)
        require(fresh == approval and fresh_sha == approval_sha,
                "ERP stage rollback approval changed before dispatch")
        journal.record("erp_stage_rollback_authorized",
                       rollback_command_id=approval["rollback_command_id"],
                       approval_sha256=approval_sha,
                       original_stage_journal_sha256=approval["original_stage_journal_sha256"],
                       original_stage_intent_sha256=approval["original_stage_intent_sha256"])
        journal.record("erp_stage_rollback_intent",
                       rollback_command_id=approval["rollback_command_id"])
        first = actions.guest_call(
            "stage-rollback", rollback_command_id=approval["rollback_command_id"],
            stage_intent_sha256=approval["original_stage_intent_sha256"])
        saved = _save_guest_observation(receipts_dir, manifest, "stage-rollback", first)
        _confirm_rollback(first, manifest, guest, approval, "stage-rollback")
        journal.record("erp_stage_rollback_acknowledged",
                       guest_receipt_sha256=hashed(first), saved_receipt_sha256=saved)
        current = actions.guest_call("stage-rollback-readback")
        saved = _save_guest_observation(receipts_dir, manifest, "stage-rollback-readback", current)
        _confirm_rollback(current, manifest, guest, approval, "stage-rollback-readback")
        require(actions.read_primary() == manifest["old_primary_identity"],
                "old primary changed during ERP stage rollback")
        journal.record("erp_stage_rollback_verified",
                       guest_receipt_sha256=hashed(current), saved_receipt_sha256=saved)
        return {"release_id": manifest["release_id"],
                "command_id": manifest["command_id"],
                "rollback_command_id": approval["rollback_command_id"],
                "commit": commit, "rollback_completed": True,
                "journal": str(journal.path), "guest_receipt": current,
                "database_rollback_performed": False,
                "v2_activation_performed": False, "production_acceptance_proven": False}
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise StageBlocked("ERP stage rollback outcome held for read-only reconciliation; "
                           "no compensation is retried; journal=" + str(journal.path)) from error
    finally:
        journal.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--receipts-dir", type=Path, required=True)
    parser.add_argument("--trust-dir", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--guest-operator-manifest-copy", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight-erp-stage", action="store_true")
    mode.add_argument("--stage-erp", action="store_true")
    mode.add_argument("--verify-erp-stage", action="store_true")
    mode.add_argument("--rollback-erp-stage", action="store_true")
    args = parser.parse_args()
    actions = bind_v2_erp_stage_actions(
        args.manifest, args.manifest_sha256, args.receipts_dir, args.trust_dir,
        args.source_root, guest_manifest_copy=args.guest_operator_manifest_copy,
        read_only=args.verify_erp_stage, rollback_only=args.rollback_erp_stage)
    operation = (rollback_v2_erp_stage if args.rollback_erp_stage else
                 stage_v2_erp if args.stage_erp else
                 reconcile_v2_erp_stage if args.verify_erp_stage else preflight_erp_stage)
    result = operation(args.manifest, args.manifest_sha256, args.receipts_dir,
                       args.trust_dir, args.source_root,
                       guest_manifest_copy=args.guest_operator_manifest_copy, actions=actions)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
