"""Isolated security and failure regressions for separately authorized ERP staging.

The fixture uses real Ed25519 signatures, private files, and a temporary clean
Git repository. Only host observations and the fixed remote command boundary
are simulated. No application, service, provider, or live database is opened.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "isolated_erp_stage_under_test", HERE / "erp_stage_controller.py")
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)
release = stage.release
REAL_GUEST_MANIFEST = stage._guest_manifest
PR17 = "fac6b713a1cea8bb884dd110eef12dea5b3c9500"
PR19 = "4abebc45dc966257de0fef1efa79520b9fd896b0"
APP_IMAGE = {
    "backend": "backend_worker",
    "agentic_governance_worker": "backend_worker",
    "frontend": "frontend",
    "scheduler": "scheduler",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def data_hash(value):
    return digest(release.canonical_json(value))


def private_write(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


def metadata_plan(native_sources):
    """Synthetic finite plan; no live workspace identity or evidence is copied."""
    exports = (
        ("ABIT CRM", "workspace/abit_crm/abit_crm.json"),
        ("ABiT Sales Intelligence", "workspace/abit_sales_intelligence/abit_sales_intelligence.json"),
        ("ABIT.AI", "workspace/abit.ai/abit.ai.json"),
        ("BIG AI Chat Workspace Backup", "workspace/big_ai_chat_workspace_backup/big_ai_chat_workspace_backup.json"),
        ("Team Chat", "workspace/team_chat/team_chat.json"),
    )
    files = [
        {"path": "abit_ai_assistant/" + name, "sha256": value,
         "bytes": 128, "mode": "100644"}
        for name, value in native_sources.items()
    ]
    files.extend(
        {"path": "abit_ai_assistant/fixture_%03d.py" % number,
         "sha256": digest(("fixture-source-%03d" % number).encode()),
         "bytes": 128, "mode": "100644"}
        for number in range(266))
    return {
        "schema": "abit.orch21.erp-metadata-preservation.v1",
        "before_rows_sha256": digest(b"fixture-before-protected-rows"),
        "after_rows_sha256": digest(b"fixture-after-sidebar-classification"),
        "row_counts": {
            "Workspace": 5, "Workspace Chart": 4, "Workspace Custom Block": 4,
            "Workspace Link": 22, "Workspace Number Card": 10,
            "Workspace Quick List": 4, "Workspace Shortcut": 26,
            "Has Role": 2, "Workspace Sidebar": 1, "Workspace Sidebar Item": 1,
        },
        "sidebar": {
            "name": "My Workspaces-fixture@example.test",
            "for_user": "fixture@example.test",
        },
        "exports": [
            {"name": name, "path": path,
             "sha256": digest(("fixture-export-" + name).encode()),
             "bytes": 256, "uid": 1000, "gid": 1000, "mode": 0o644,
             "preimage_sha256": None}
            for name, path in sorted(exports)
        ],
        "source_inventory": {
            "commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            "tree": release.CANONICAL_ERP_MERGED_MAIN_TREE,
            "package_tree": "a" * 40, "count": 269,
            "files": sorted(files, key=lambda item: item["path"]),
        },
        "cache_policy": "forbid",
        "bytecode_environment": {"PYTHONDONTWRITEBYTECODE": "1"},
    }


class Fixture:
    def __init__(self, root):
        self.root = root
        self.repository = root / "source"
        self.repository.mkdir()
        self.source_root = self.repository / "backend" / "open_webui"
        self.source_root.mkdir(parents=True)
        self.receipts_dir = root / "receipts"
        self.trust_dir = root / "trust"
        self.receipts_dir.mkdir(mode=0o700)
        self.trust_dir.mkdir(mode=0o700)
        self.manifest_path = root / "manifest.json"
        self.guest_path = root / "guest-manifest.json"
        self.keys, self.fingerprints = {}, {}
        for role in release.ALL_RECEIPTS:
            key = Ed25519PrivateKey.generate()
            public = key.public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            self.keys[role] = key
            private_write(self.trust_dir / (role + ".pem"), public)
            self.fingerprints[role] = digest(public)
        actual_root = HERE.parents[1]
        source_hashes = {}
        for name, relative in stage.SOURCE_PATHS.items():
            target = self.repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            source = actual_root / relative
            shutil.copyfile(source, target)
            target.chmod(0o644)
            source_hashes[name] = digest(target.read_bytes())
        self.git("init", "-q")
        self.git("add", ".")
        self.commit = self.commit_source()
        self.now = int(time.time())
        self.ci_hash = digest(b"isolated-exact-candidate-azure-artifact")
        guest_module = stage._module(
            "isolated_stage_guest_contract",
            actual_root / stage.SOURCE_PATHS["erp_eight_operator"])
        self.native_sources = {
            name: digest(("fixture-native-source-" + name).encode())
            for name in guest_module.STAGE_NATIVE_FILES}
        self.metadata_preservation = metadata_plan(self.native_sources)
        artifacts = {}
        for name in (
                "offguest_site_backup", "isolated_restore_evidence",
                "legacy_channel_rollback", "schema_compatibility_evidence"):
            path = root / (name + ".json")
            body = {
                "fixture": True, "artifact": name,
                "site": stage.SITE,
                "app_commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            }
            if name == "schema_compatibility_evidence":
                body = {
                    "schema": "abit.orch21.erp-schema-compatibility.v1",
                    "erp_app_commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
                    "erp_app_tree": release.CANONICAL_ERP_MERGED_MAIN_TREE,
                    "protected_sites": ["erp.abit.ai", "megabuild.abit.ai"],
                    "backup_sha256": artifacts["offguest_site_backup"]["sha256"],
                    "migration_command": ["bench", "--site", "erp.abit.ai", "migrate", "--skip-search-index"],
                    "migration_exit_code": 0,
                    "search_index_command": ["bench", "--site", "erp.abit.ai", "build-search-index"],
                    "search_index_exit_code": 0,
                    "old_application_probe_passed": True,
                    "shared_site_probe_passed": True,
                    "database_restore_required": False,
                    "schema_change_class": "additive",
                    "metadata_preservation_plan_sha256": data_hash(self.metadata_preservation),
                    "data_preservation": {
                        "critical_business_data_preserved": True,
                        "shared_site_data_preserved": True,
                        "custom_configuration_preserved": True,
                        "workspace_visibility_preserved": True,
                        "runtime_source_inventory_preserved": True,
                        "unreviewed_deletions": 0,
                        "review_sha256": digest(b"fixture-data-preservation-review"),
                    },
                    "evidence_sha256": {
                        part: digest(("fixture-" + part).encode())
                        for part in ("before_schema", "after_schema",
                                     "old_app_readback", "new_app_readback",
                                     "protected_site_readback")
                    },
                }
            private_write(path, release.canonical_json(body))
            artifacts[name] = {"path": str(path), "sha256": digest(path.read_bytes())}
        self.artifacts = artifacts
        self.primary = {
            "pid": 31415, "start_ticks": 271828,
            "cmdline_sha256": digest(b"original-core-command"),
            "launcher_sha256": digest(b"original-core-launcher"),
            "ledger_dev": 19, "ledger_ino": 20261205,
        }
        images = {
            role: {
                "tag": "orch21-fixture-" + role,
                "guest_image_id": "sha256:" + digest(("candidate-" + role).encode()),
                "config_sha256": digest(("config-" + role).encode()),
                "rootfs_sha256": digest(("rootfs-" + role).encode()),
            } for role in ("backend_worker", "frontend", "scheduler")
        }
        containers = {
            role: {
                "id": digest(("original-container-" + role).encode()),
                "image": "sha256:" + digest(("original-image-" + role).encode()),
                "running": True,
                "config_sha256": digest(("original-config-" + role).encode()),
                "host_sha256": digest(("original-host-" + role).encode()),
                "mounts": [], "network": "erpnext-abit_frappe_network",
            } for role in stage.transport.GUEST_CONTAINER_ROLES
        }
        self.guest = {
            "schema": stage.transport.GUEST_OPERATOR_SCHEMA,
            "release_id": "ABIT-ORCH-21-20261205-fixture",
            "source_commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            "source_tree": release.CANONICAL_ERP_MERGED_MAIN_TREE,
            "command_sha256": source_hashes["erp_eight_operator"],
            "containers": containers,
            "images": {
                role: {**pin, "label_role": role.replace("_", "-")}
                for role, pin in images.items()
            },
            "erp_stage": {
                "site_id": stage.SITE,
                "command_id": "original-stage-fixture-0001",
                "source_ci_sha256": self.ci_hash,
                "metadata_preservation": copy.deepcopy(self.metadata_preservation),
                "backup": {
                    "sha256": artifacts["offguest_site_backup"]["sha256"],
                    "offguest_copy_sha256": artifacts["offguest_site_backup"]["sha256"],
                    "restore_probe_sha256": artifacts["isolated_restore_evidence"]["sha256"],
                },
                "legacy_channel": {
                    "rollback_archive_sha256": artifacts["legacy_channel_rollback"]["sha256"],
                },
                "rollback": {
                    "compatibility_evidence_sha256":
                        artifacts["schema_compatibility_evidence"]["sha256"],
                },
            },
        }
        # A complete pure guest contract permits direct cross-boundary tests.
        runtime = json.loads((actual_root / stage.SOURCE_PATHS[
            "legacy_runtime_manifest"]).read_text())
        plan = self.guest["erp_stage"]
        plan["schema"] = guest_module.STAGE_SCHEMA
        plan["shared_sites"] = list(guest_module.STAGE_SHARED_SITES)
        plan["backup"].update(
            guest_path="/root/orch21-site-cold-snapshot-20261205.tar.zst",
            created_at_unix=self.now, max_age_seconds=3600)
        plan["rollback"].update(
            policy="schema_compatible_images_only",
            compatible_sites=list(guest_module.STAGE_SHARED_SITES))
        plan["native_source_sha256"] = copy.deepcopy(self.native_sources)
        plan["site_config_preimages"] = {
            site: digest(("fixture-site-config-" + site).encode())
            for site in guest_module.STAGE_SHARED_SITES}
        candidate_hashes = {
            "client": source_hashes["legacy_client"],
            "launcher": runtime["run_client.py"],
            "native_guard": source_hashes["legacy_native_guard"],
            "runtime_manifest": source_hashes["legacy_runtime_manifest"],
            "host_guard": source_hashes["legacy_host_guard"],
            "site_config": digest(b"fixture-candidate-site-config"),
        }
        plan["legacy_channel"].update(
            service=guest_module.STAGE_CHANNEL,
            unit_preimages={
                unit: digest(("fixture-unit-" + unit).encode())
                for unit in guest_module.STAGE_UNITS},
            rollback_archive_path="/root/orch21-erp-stage-" +
                self.guest["release_id"] + "-legacy-rollback.tar",
            files={
                role: {
                    "source_path": "/root/orch21-erp-stage-" +
                        self.guest["release_id"] + "-" + role + ".candidate",
                    "target_path": str(target),
                    "preimage_sha256": (
                        plan["site_config_preimages"][stage.SITE] if role == "site_config"
                        else None if role == "host_guard"
                        else digest(("fixture-old-" + role).encode())),
                    "candidate_sha256": candidate_hashes[role],
                } for role, target in guest_module.STAGE_TARGETS.items()
            })
        private_write(self.guest_path, release.canonical_json(self.guest))
        deployment = {
            "repository": release.CANONICAL_ERP_REPOSITORY,
            "repository_id": release.CANONICAL_ERP_REPOSITORY_ID,
            "app_commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            "app_tree": release.CANONICAL_ERP_MERGED_MAIN_TREE,
            "merged_main_commit": release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            "merged_main_tree": release.CANONICAL_ERP_MERGED_MAIN_TREE,
            "merged_main_ancestor": True,
            "source_readback_sha256": digest(b"fixture-source-readback"),
            "artifact_sha256": digest(b"fixture-erp-source-artifact"),
            "ancestry_readback_sha256": digest(b"fixture-erp-ancestry"),
            "pm_autonomous_pickup_ancestor": True,
            "governance_runtime_truth_ancestor": True,
        }
        self.manifest = {
            "schema": stage.SCHEMA, "purpose": stage.PURPOSE,
            "ready_for_erp_stage": True, "ready_for_production": False,
            "release_id": self.guest["release_id"],
            "command_id": self.guest["erp_stage"]["command_id"],
            "native_erp_site_id": stage.SITE,
            "worktree": {"head": self.commit, "dirty": False},
            "native_governance_pr20_head": PR17,
            "native_governance_pr22_head": PR19,
            "native_erp_deployment": deployment,
            "source_sha256": source_hashes,
            "candidate_images": images,
            "guest_manifest_sha256": digest(self.guest_path.read_bytes()),
            "ssh_config_sha256": stage.transport.APPROVED_SSH_CONFIG_SHA256,
            "old_primary_identity": self.primary,
            "release_authorization": {"signoff_policy": {
                "mode": "owner_delegated_single_operator",
                "operator_id": release.DELEGATED_V2_OPERATOR_ID,
                "delegation_source_sha256": source_hashes["signoff_delegation"],
                "independent_human_review_claimed": False,
                "runtime_guard_waiver_allowed": False,
            }},
        }
        self.manifest["native_erp_source"] = release.canonical_erp_source(self.manifest)
        self.write_manifest()
        self.receipts = {}
        for role, status in stage.STAGE_RECEIPTS.items():
            self.receipts[role] = {
                "schema": stage.RECEIPT_SCHEMA, "purpose": stage.PURPOSE,
                "kind": role, "manifest_sha256": self.manifest_sha,
                "commit": self.commit, "release_id": self.manifest["release_id"],
                "command_id": self.manifest["command_id"], "site_id": stage.SITE,
                "status": status, "v2_activation_permitted": False,
                "original_request_replayed": False,
                "issued_at_unix": self.now - 10, "expires_at_unix": self.now + 1800,
            }
        self.receipts["operator_recovery"].update(
            old_primary_identity=copy.deepcopy(self.primary),
            mutation_scope=stage.PURPOSE,
            guest_manifest_sha256=self.manifest["guest_manifest_sha256"])
        self.receipts["backup"].update(
            artifacts=copy.deepcopy(artifacts), stopped_writers_verified=True,
            isolated_restore_verified=True,
            protected_shared_sites=["erp.abit.ai", "megabuild.abit.ai"],
            schema_compatible_rollback_verified=True)
        policy = self.manifest["release_authorization"]["signoff_policy"]
        common = {
            "delegation_source_sha256": policy["delegation_source_sha256"],
            "independent_human_review_claimed": False, "decision": "ACCEPTED",
        }
        self.receipts["independent_review"].update(
            common, review_mode=policy["mode"], reviewer_id=policy["operator_id"],
            implementer_id=policy["operator_id"])
        self.receipts["qa"].update(
            common, signoff_mode=policy["mode"], qa_operator_id=policy["operator_id"],
            artifact_sha256=self.ci_hash)
        self.receipts["release_approval"].update(
            common, signoff_mode=policy["mode"], approved_by=policy["operator_id"],
            guest_manifest_sha256=self.manifest["guest_manifest_sha256"],
            guest_stage_plan_sha256=data_hash(self.guest["erp_stage"]))
        self.receipts["azure_ci"].update(
            pipeline_run_id=90210, agent_id=258, pipeline_id=191,
            pool_id=121, queue_id=2442,
            erp_app_commit=release.CANONICAL_ERP_MERGED_MAIN_COMMIT,
            erp_app_tree=release.CANONICAL_ERP_MERGED_MAIN_TREE,
            artifact_sha256=self.ci_hash, tests_passed=True,
            source_commit=self.commit, erp_stage_tests_passed=True,
            native_erp_source=copy.deepcopy(self.manifest["native_erp_source"]),
            erp_repository_id=release.CANONICAL_ERP_REPOSITORY_ID,
            erp_repository=release.CANONICAL_ERP_REPOSITORY,
            erp_pr17_head=PR17, erp_pr19_head=PR19,
            tested_pm_autonomous_pickup_head=PR17,
            tested_governance_runtime_truth_head=PR19,
            source_route_readback_sha256=digest(b"fixture-azure-source-readback"))
        self.seal_all()

    def git(self, *args):
        completed = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null",
             "-c", "commit.gpgsign=false", "-C", str(self.repository), *args],
            capture_output=True, text=True, check=True,
            env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_CONFIG_GLOBAL": os.devnull})
        return completed.stdout.strip()

    def commit_source(self):
        self.git("-c", "user.name=Isolated Stage Fixture",
                 "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "Isolated ERP stage source")
        return self.git("rev-parse", "HEAD")

    def write_manifest(self):
        private_write(self.manifest_path, release.canonical_json(self.manifest))
        self.manifest_sha = digest(self.manifest_path.read_bytes())

    def receipt_path(self, role):
        return self.receipts_dir / (
            "erp-stage-" + self.manifest["release_id"] + "." + role + ".json")

    def global_receipt_copies(self):
        """Preserved legacy files must remain irrelevant to scoped authority."""
        result = {}
        for role in stage.STAGE_RECEIPTS:
            path = self.receipts_dir / ("erp-stage-" + role + ".json")
            raw = self.receipt_path(role).read_bytes()
            private_write(path, raw)
            result[path] = raw
        return result

    def coexisting_release(self, suffix="-r2"):
        """Sign a second identity with the same trusted roles and real artifacts."""
        release_id = self.manifest["release_id"] + suffix
        command_id = "separate-stage-fixture-0002"
        guest = copy.deepcopy(self.guest)
        guest["release_id"] = release_id
        guest["erp_stage"]["command_id"] = command_id
        legacy = guest["erp_stage"]["legacy_channel"]
        legacy["rollback_archive_path"] = legacy["rollback_archive_path"].replace(
            self.manifest["release_id"], release_id)
        for item in legacy["files"].values():
            item["source_path"] = item["source_path"].replace(
                self.manifest["release_id"], release_id)
        manifest = copy.deepcopy(self.manifest)
        manifest.update(release_id=release_id, command_id=command_id,
                        guest_manifest_sha256=data_hash(guest))
        manifest_sha = data_hash(manifest)
        paths, hashes, raw_files = {}, {}, {}
        for role in stage.STAGE_RECEIPTS:
            receipt = copy.deepcopy(self.receipts[role])
            receipt.update(release_id=release_id, command_id=command_id,
                           manifest_sha256=manifest_sha)
            if role in ("operator_recovery", "release_approval"):
                receipt["guest_manifest_sha256"] = manifest["guest_manifest_sha256"]
            if role == "release_approval":
                receipt["guest_stage_plan_sha256"] = data_hash(guest["erp_stage"])
                receipt["evidence_envelope_sha256"] = dict(hashes)
            raw = release.canonical_json({
                "receipt": receipt,
                "signature": base64.b64encode(self.keys[role].sign(
                    release.canonical_json(receipt))).decode("ascii"),
            })
            path = self.receipts_dir / ("erp-stage-" + release_id + "." + role + ".json")
            private_write(path, raw)
            paths[role], hashes[role], raw_files[path] = path, digest(raw), raw
        return {"manifest": manifest, "manifest_sha": manifest_sha, "guest": guest,
                "paths": paths, "raw_files": raw_files}

    def seal(self, role, key=None):
        receipt = self.receipts[role]
        signature = (key or self.keys[role]).sign(release.canonical_json(receipt))
        raw = release.canonical_json({
            "receipt": receipt,
            "signature": base64.b64encode(signature).decode("ascii"),
        })
        private_write(self.receipt_path(role), raw)
        return digest(raw)

    def seal_all(self):
        hashes = {}
        for role in stage.STAGE_RECEIPTS:
            if role == "release_approval":
                self.receipts[role]["evidence_envelope_sha256"] = dict(hashes)
            hashes[role] = self.seal(role)
        return hashes

    def replace_compatibility(self, value):
        row = self.receipts["backup"]["artifacts"]["schema_compatibility_evidence"]
        private_write(Path(row["path"]), release.canonical_json(value))
        row["sha256"] = digest(Path(row["path"]).read_bytes())
        self.guest["erp_stage"]["rollback"]["compatibility_evidence_sha256"] = row["sha256"]
        private_write(self.guest_path, release.canonical_json(self.guest))
        self.manifest["guest_manifest_sha256"] = digest(self.guest_path.read_bytes())
        self.write_manifest()
        for receipt in self.receipts.values():
            receipt["manifest_sha256"] = self.manifest_sha
        for role in ("operator_recovery", "release_approval"):
            self.receipts[role]["guest_manifest_sha256"] = self.manifest["guest_manifest_sha256"]
        self.receipts["release_approval"]["guest_stage_plan_sha256"] = data_hash(self.guest["erp_stage"])
        self.seal_all()

    def arguments(self):
        return (self.manifest_path, self.manifest_sha, self.receipts_dir,
                self.trust_dir, self.source_root)

    def authorize(self):
        return stage.verify_erp_stage_authorization(
            self.manifest, self.manifest_sha, self.commit,
            self.receipts_dir, self.trust_dir, self.guest)

    def envelope(self, role, **kwargs):
        return stage.verify_stage_envelope(
            self.receipt_path(role), self.trust_dir, role=role,
            manifest=self.manifest, digest=self.manifest_sha,
            commit=self.commit, **kwargs)

    def queue(self):
        return {
            "site_id": stage.SITE,
            "deployed_app_commit": self.manifest["native_erp_deployment"]["app_commit"],
            "queue_name": "agentic-governance", "queue_timeout_seconds": 600,
            "request_queue_registered": True, "worker_count": 1,
            "worker_subscription_verified": True, "worker_heartbeat_verified": True,
            "worker_observed_at_unix": int(time.time()),
            "queue_config_sha256": digest(b"fixture-queue"),
            "worker_readback_sha256": digest(b"fixture-worker"),
        }

    def guest_receipt(self, mode):
        containers = copy.deepcopy(self.guest["containers"])
        if mode not in {"stage-preflight", "stage-rollback", "stage-rollback-readback"}:
            for role, image in APP_IMAGE.items():
                containers[role]["id"] = digest(("new-container-" + role).encode())
                containers[role]["image"] = self.manifest["candidate_images"][image]["guest_image_id"]
        detail = {
            "command_id": self.manifest["command_id"], "site_id": stage.SITE,
            "source_commit": self.manifest["native_erp_deployment"]["app_commit"],
            "plan_sha256": data_hash(self.guest["erp_stage"]),
            "ready": True, "mutation_performed": False,
            "status": "completed", "intent_phase": "confirmed",
            "intent_sha256": digest(b"original-guest-intent"),
            "migration_verified": True, "legacy_channel_verified": True,
            "v2_activation_performed": False, "database_rollback_performed": False,
            "governance_queue_readback": self.queue(),
            "metadata_preservation": {
                "status": "verified",
                "orphan_scope_verified": True,
                "plan_sha256": data_hash(self.guest["erp_stage"]["metadata_preservation"]),
                "before_rows_sha256": self.metadata_preservation["before_rows_sha256"],
                "after_rows_sha256": self.metadata_preservation["after_rows_sha256"],
                "protected_row_count": 79,
                "source_inventory_sha256": data_hash(
                    self.metadata_preservation["source_inventory"]),
                "export_files_verified": True,
                "temporary_exports_removed": True,
                "runtime_source_inventory_verified": True,
                "sidebar_classification_retained": True,
            },
        }
        if mode == "stage-preflight":
            detail["metadata_preservation"] = {
                "status": "ready", "mutation_performed": False,
                "orphan_scope_verified": True,
                "plan_sha256": data_hash(self.guest["erp_stage"]["metadata_preservation"]),
                "before_rows_sha256": self.metadata_preservation["before_rows_sha256"],
                "protected_row_count": 79,
            }
        if mode in {"stage-rollback", "stage-rollback-readback"}:
            approval = self.rollback_approval
            detail.update(
                status="rolled_back",
                mutation_performed=mode == "stage-rollback",
                rollback_intent_phase="confirmed",
                rollback_command_id=approval["rollback_command_id"],
                original_stage_intent_sha256=approval["original_stage_intent_sha256"],
                rollback_intent_sha256=digest(b"original-rollback-intent"),
                legacy_preimages_verified=True,
                metadata_preservation={
                    "status": "verified",
                    "orphan_scope_verified": True,
                    "plan_sha256": data_hash(self.guest["erp_stage"]["metadata_preservation"]),
                    "observed_rows_sha256": self.metadata_preservation["after_rows_sha256"],
                    "protected_row_count": 79,
                    "protected_rows_verified": True,
                    "sidebar_classification_retained": True,
                })
        return {
            "schema": stage.transport.GUEST_OPERATOR_SCHEMA, "mode": mode,
            "release_id": self.manifest["release_id"],
            "manifest_sha256": self.manifest["guest_manifest_sha256"],
            "command_sha256": self.manifest["source_sha256"]["erp_eight_operator"],
            "preimage_sha256": data_hash(self.guest["containers"]),
            "result_sha256": data_hash(containers),
            "original_request_replayed": False, "container_roles": containers,
            "image_roles": copy.deepcopy(self.manifest["candidate_images"]),
            "journal": {"erp_stage": detail},
        }


class FakeActions:
    def __init__(self, fixture):
        self.fixture = fixture
        self.manifest = copy.deepcopy(fixture.manifest)
        self.guest = copy.deepcopy(fixture.guest)
        self.calls = []
        self.primary_reads = 0
        self.read_only = False
        self.rollback_only = False
        self.call_arguments = []
        self.fail_at = None
        self.alter = None

    def read_primary(self):
        self.primary_reads += 1
        return copy.deepcopy(self.fixture.primary)

    def guest_call(self, mode, **kwargs):
        self.calls.append(mode)
        self.call_arguments.append((mode, kwargs))
        if mode == self.fail_at:
            raise TimeoutError("simulated lost original command acknowledgement")
        value = self.fixture.guest_receipt(mode)
        if self.alter:
            self.alter(mode, value)
        return value


class ERPStageSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="orch21-stage-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.fixture = Fixture(Path(self.temp.name).resolve())
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(
            release, "APPROVED_TRUST_DIR", self.fixture.trust_dir))
        self.stack.enter_context(patch.object(
            release, "APPROVED_RECEIPT_KEY_SHA256", self.fixture.fingerprints))
        self.stack.enter_context(patch.object(
            release, "APPROVED_TRUST_OWNER_UID", os.geteuid()))
        self.actions = FakeActions(self.fixture)
        self.stack.enter_context(patch.object(stage, "APPROVED_ERP_STAGE", self.actions))
        # The guest's full plan validator has a separate isolated suite.
        self.stack.enter_context(patch.object(
            stage, "_guest_manifest", side_effect=lambda *_: copy.deepcopy(self.fixture.guest)))
        self.stack.enter_context(patch.object(
            stage.os, "statvfs",
            return_value=SimpleNamespace(f_bavail=46 * 1024**3, f_frsize=1)))

    def run_stage(self):
        f = self.fixture
        return stage.stage_v2_erp(
            *f.arguments(), guest_manifest_copy=f.guest_path, actions=self.actions)

    def reconcile(self):
        f = self.fixture
        return stage.reconcile_v2_erp_stage(
            *f.arguments(), guest_manifest_copy=f.guest_path, actions=self.actions)

    def journal(self):
        return stage._journal_path(self.fixture.receipts_dir, self.fixture.manifest)

    def assert_no_remote_effects(self, operation):
        with self.assertRaises((stage.StageBlocked, ValueError, OSError)):
            operation()
        self.assertEqual(self.actions.calls, [])
        self.assertFalse(self.journal().exists())

    def real_guest(self, value=None):
        f = self.fixture
        value = copy.deepcopy(f.guest if value is None else value)
        private_write(f.guest_path, release.canonical_json(value))
        manifest = copy.deepcopy(f.manifest)
        manifest["guest_manifest_sha256"] = digest(f.guest_path.read_bytes())
        return REAL_GUEST_MANIFEST(manifest, f.source_root, f.guest_path)

    def test_real_guest_manifest_and_pure_guest_validator_accept_exact_source(self):
        self.assertEqual(self.real_guest(), self.fixture.guest)
        self.assertEqual(self.actions.calls, [])

    def test_real_guest_manifest_rejects_image_substitution_after_digest_rebinding(self):
        for field in ("tag", "config_sha256", "rootfs_sha256"):
            with self.subTest(field=field):
                value = copy.deepcopy(self.fixture.guest)
                value["images"]["backend_worker"][field] = (
                    "another-image" if field == "tag" else "e" * 64)
                with self.assertRaises(stage.StageBlocked):
                    self.real_guest(value)
                self.assertEqual(self.actions.calls, [])

    def test_real_guest_manifest_rejects_untracked_legacy_bytes_and_launcher(self):
        for role in ("client", "launcher", "native_guard", "runtime_manifest", "host_guard"):
            with self.subTest(role=role):
                value = copy.deepcopy(self.fixture.guest)
                value["erp_stage"]["legacy_channel"]["files"][role]["candidate_sha256"] = "e" * 64
                with self.assertRaises(stage.StageBlocked):
                    self.real_guest(value)
                self.assertEqual(self.actions.calls, [])

    def test_real_guest_manifest_rejects_scope_and_original_container_changes(self):
        mutations = (
            lambda v: v.update(source_commit="e" * 40),
            lambda v: v.update(source_tree="e" * 40),
            lambda v: v["erp_stage"].update(command_id="other-stage-command"),
            lambda v: v["erp_stage"].update(site_id="demo.bigrro.com"),
            lambda v: v["containers"]["backend"].update(running=False),
            lambda v: v["containers"]["backend"].update(id="not-a-container-id"),
            lambda v: v["containers"].pop("db"),
        )
        for number, mutation in enumerate(mutations):
            with self.subTest(change=number):
                value = copy.deepcopy(self.fixture.guest)
                mutation(value)
                with self.assertRaises((stage.StageBlocked, RuntimeError)):
                    self.real_guest(value)
                self.assertEqual(self.actions.calls, [])

    def test_real_guest_metadata_environment_allows_only_explicit_no_bytecode_scope(self):
        environments = (
            None, {}, {"PYTHONDONTWRITEBYTECODE": "0"},
            {"PYTHONDONTWRITEBYTECODE": ""},
            {"PYTHONDONTWRITEBYTECODE": 1},
            {"PYTHONDONTWRITEBYTECODE": True},
            {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "/tmp/unapproved"},
            {"PYTHONDONTWRITEBYTECODE": "1", "LD_PRELOAD": "/tmp/unapproved.so"},
        )
        for environment in environments:
            with self.subTest(environment=environment):
                value = copy.deepcopy(self.fixture.guest)
                value["erp_stage"]["metadata_preservation"]["bytecode_environment"] = environment
                with self.assertRaises((stage.StageBlocked, RuntimeError)):
                    self.real_guest(value)
                self.assertEqual(self.actions.calls, [])
        for change in ("missing_environment", "relaxed_cache_policy"):
            with self.subTest(change=change):
                value = copy.deepcopy(self.fixture.guest)
                preservation = value["erp_stage"]["metadata_preservation"]
                if change == "missing_environment":
                    del preservation["bytecode_environment"]
                else:
                    preservation["cache_policy"] = "verified_source_bytecode"
                with self.assertRaises((stage.StageBlocked, RuntimeError)):
                    self.real_guest(value)
                self.assertEqual(self.actions.calls, [])

    def test_real_guest_manifest_rejects_nonprivate_or_linked_copy(self):
        f = self.fixture
        f.guest_path.chmod(0o644)
        with self.assertRaises(stage.transport.OperatorRouteDenied):
            REAL_GUEST_MANIFEST(f.manifest, f.source_root, f.guest_path)
        f.guest_path.chmod(0o600)
        link = f.root / "guest-link.json"
        link.symlink_to(f.guest_path)
        with self.assertRaises(stage.transport.OperatorRouteDenied):
            REAL_GUEST_MANIFEST(f.manifest, f.source_root, link)
        self.assertEqual(self.actions.calls, [])

    def test_valid_exact_source_and_real_signed_authorization(self):
        f = self.fixture
        manifest, manifest_sha, commit = stage.load_stage_manifest(
            f.manifest_path, f.manifest_sha, f.source_root)
        self.assertEqual((manifest, manifest_sha, commit),
                         (f.manifest, f.manifest_sha, f.commit))
        result = f.authorize()
        self.assertEqual(set(result["receipts"]), set(stage.STAGE_RECEIPTS))

    def test_receipt_paths_require_canonical_release_and_exact_role(self):
        f = self.fixture
        roles = ("operator_recovery", "backup", "independent_review", "azure_ci",
                 "qa", "release_approval", "rollback-release_approval")
        for role in roles:
            expected = f.receipts_dir / (
                "erp-stage-" + f.manifest["release_id"] + "." + role + ".json")
            self.assertEqual(stage._stage_receipt_path(
                f.receipts_dir, f.manifest["release_id"], role), expected)
        invalid_ids = (
            None, True, 7, "", "ANOTHER-RELEASE",
            "../ABIT-ORCH-21-20261205-fixture",
            "/root/ABIT-ORCH-21-20261205-fixture",
            "ABIT-ORCH-21-20261205/../other",
            "ABIT-ORCH-21-20261205\\other",
            "ABIT-ORCH-21-20261205-fixture\n",
            "ABIT-ORCH-21-20261205-fixture\x00",
            "ABIT-ORCH-21-20261205-fixturé",
            "ABIT-ORCH-21-" + "x" * 81,
        )
        for release_id in invalid_ids:
            with self.subTest(release_id=release_id), self.assertRaises(stage.StageBlocked):
                stage._stage_receipt_path(f.receipts_dir, release_id, "qa")
        for role in (None, True, 7, "../qa", "qa/receipt", "qa.json",
                     "rollback_release_approval", "activate_production"):
            with self.subTest(role=role), self.assertRaises(stage.StageBlocked):
                stage._stage_receipt_path(f.receipts_dir, f.manifest["release_id"], role)
        self.assertEqual(self.actions.calls, [])

    def test_two_release_receipt_sets_coexist_and_preserve_legacy_envelopes(self):
        f = self.fixture
        own = {f.receipt_path(role): f.receipt_path(role).read_bytes()
               for role in stage.STAGE_RECEIPTS}
        legacy = f.global_receipt_copies()
        other = f.coexisting_release()
        f.authorize()
        checked = stage.verify_erp_stage_authorization(
            other["manifest"], other["manifest_sha"], f.commit,
            f.receipts_dir, f.trust_dir, other["guest"])
        self.assertEqual(checked["receipts"]["release_approval"]["release_id"],
                         other["manifest"]["release_id"])
        for path, raw in {**own, **legacy, **other["raw_files"]}.items():
            self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(self.actions.calls, [])

    def test_missing_scoped_receipt_never_falls_back_to_global_or_other_release(self):
        f = self.fixture
        legacy = f.global_receipt_copies()
        other = f.coexisting_release()
        for role in stage.STAGE_RECEIPTS:
            with self.subTest(role=role):
                path = f.receipt_path(role)
                raw = path.read_bytes()
                path.unlink()
                self.assert_no_remote_effects(self.run_stage)
                private_write(path, raw)
        for path, raw in {**legacy, **other["raw_files"]}.items():
            self.assertEqual(path.read_bytes(), raw)

    def test_foreign_release_envelopes_cannot_be_renamed_into_current_authority(self):
        f = self.fixture
        other = f.coexisting_release()
        for role in stage.STAGE_RECEIPTS:
            with self.subTest(role=role):
                path = f.receipt_path(role)
                original = path.read_bytes()
                private_write(path, other["paths"][role].read_bytes())
                self.assert_no_remote_effects(self.run_stage)
                private_write(path, original)
        f.authorize()
        self.assertEqual(self.actions.calls, [])

    def test_historical_reconciliation_reads_only_its_original_scoped_receipts(self):
        f = self.fixture
        self.run_stage()
        journal = self.journal().read_bytes()
        own = {f.receipt_path(role): f.receipt_path(role).read_bytes()
               for role in stage.STAGE_RECEIPTS}
        legacy = f.global_receipt_copies()
        other = f.coexisting_release()
        self.actions.calls.clear()
        with patch.object(stage.time, "time", return_value=f.now + 7200):
            result = self.reconcile()
        self.assertTrue(result["original_stage_confirmed"])
        self.assertEqual(self.actions.calls, ["stage-reconcile"])
        self.assertEqual(self.journal().read_bytes(), journal)
        for path, raw in {**own, **legacy, **other["raw_files"]}.items():
            self.assertEqual(path.read_bytes(), raw)

    def test_tampered_signature_fails_before_any_guest_call(self):
        f = self.fixture
        envelope = json.loads(f.receipt_path("qa").read_text())
        envelope["signature"] = base64.b64encode(b"\0" * 64).decode("ascii")
        private_write(f.receipt_path("qa"), release.canonical_json(envelope))
        self.assert_no_remote_effects(self.run_stage)

    def test_wrong_role_private_key_cannot_sign_approval(self):
        f = self.fixture
        f.seal("release_approval", f.keys["qa"])
        self.assert_no_remote_effects(self.run_stage)

    def test_final_release_signature_domain_cannot_authorize_stage(self):
        f = self.fixture
        f.receipts["qa"]["schema"] = "abit.dot-only.release-receipt.v1"
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)

    def test_wrong_purpose_or_identity_has_zero_remote_effects(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["operator_recovery"])
        mutations = {
            "purpose": "activate_owner_route",
            "manifest_sha256": "e" * 64,
            "commit": "e" * 40,
            "release_id": "ANOTHER-RELEASE",
            "command_id": "another-original-command",
            "site_id": "demo.bigrro.com",
            "v2_activation_permitted": True,
            "original_request_replayed": True,
        }
        for field, changed in mutations.items():
            with self.subTest(field=field):
                f.receipts["operator_recovery"] = {**original, field: changed}
                f.seal_all()
                self.assert_no_remote_effects(self.run_stage)
        f.receipts["operator_recovery"] = original

    def test_expiry_future_unbounded_and_boolean_times_rejected(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["azure_ci"])
        times = (
            (f.now - 100, f.now),
            (f.now + 31, f.now + 1000),
            (f.now - 1, f.now + stage.MAX_AUTH_SECONDS + 1),
            (True, f.now + 1000),
            (f.now - 1, True),
        )
        for issued, expires in times:
            with self.subTest(issued=issued, expires=expires):
                f.receipts["azure_ci"] = {
                    **original, "issued_at_unix": issued, "expires_at_unix": expires}
                f.seal_all()
                with self.assertRaises(stage.StageBlocked):
                    f.envelope("azure_ci", now=f.now)
                self.assertEqual(self.actions.calls, [])

    def test_caller_selected_trust_directory_and_replaced_role_key_rejected(self):
        f = self.fixture
        with self.assertRaises(stage.StageBlocked):
            stage.verify_stage_envelope(
                f.receipt_path("qa"), f.root, role="qa", manifest=f.manifest,
                digest=f.manifest_sha, commit=f.commit)
        public = Ed25519PrivateKey.generate().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        private_write(f.trust_dir / "qa.pem", public)
        self.assert_no_remote_effects(self.run_stage)

    def test_duplicate_role_keys_rejected_even_when_all_signatures_verify(self):
        f = self.fixture
        f.keys["qa"] = f.keys["independent_review"]
        public = f.keys["qa"].public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        private_write(f.trust_dir / "qa.pem", public)
        f.fingerprints["qa"] = digest(public)
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)

    def test_same_public_key_in_different_pem_encodings_is_not_distinct(self):
        f = self.fixture
        f.keys["qa"] = f.keys["independent_review"]
        public = f.keys["qa"].public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo) + b"\n"
        private_write(f.trust_dir / "qa.pem", public)
        f.fingerprints["qa"] = digest(public)
        self.assertNotEqual(f.fingerprints["qa"], f.fingerprints["independent_review"])
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)

    def test_missing_receipt_and_nonprivate_receipt_directory_rejected(self):
        f = self.fixture
        f.receipt_path("backup").unlink()
        self.assert_no_remote_effects(self.run_stage)
        f.seal_all()
        f.receipts_dir.chmod(0o755)
        self.assert_no_remote_effects(self.run_stage)

    def test_stage_manifest_cannot_claim_production_readiness(self):
        f = self.fixture
        f.manifest["ready_for_production"] = True
        f.write_manifest()
        self.assert_no_remote_effects(self.run_stage)

    def test_manifest_digest_and_boolean_stage_readiness_are_strict(self):
        f = self.fixture
        with self.assertRaises(stage.StageBlocked):
            stage.load_stage_manifest(f.manifest_path, "0" * 64, f.source_root)
        f.manifest["ready_for_erp_stage"] = 1
        f.write_manifest()
        self.assert_no_remote_effects(self.run_stage)

    def test_dirty_source_and_wrong_source_head_rejected(self):
        f = self.fixture
        stray = f.repository / "unreviewed.txt"
        stray.write_text("unreviewed", encoding="utf-8")
        self.assert_no_remote_effects(self.run_stage)
        stray.unlink()
        f.manifest["worktree"]["head"] = "e" * 40
        f.write_manifest()
        self.assert_no_remote_effects(self.run_stage)

    def test_clean_commit_with_changed_source_file_still_rejected(self):
        f = self.fixture
        target = f.repository / stage.SOURCE_PATHS["core_operator"]
        target.write_bytes(target.read_bytes() + b"\n# another reviewed candidate\n")
        f.git("add", ".")
        f.manifest["worktree"]["head"] = f.commit_source()
        f.write_manifest()
        with self.assertRaisesRegex(stage.StageBlocked, "reviewed source changed"):
            stage.load_stage_manifest(f.manifest_path, f.manifest_sha, f.source_root)
        self.assertEqual(self.actions.calls, [])

    def test_executing_controller_must_match_approved_source_bytes(self):
        f = self.fixture
        other = f.root / "other-controller.py"
        private_write(other, b"# different executing module\n")
        with patch.object(stage, "__file__", str(other)):
            with self.assertRaisesRegex(stage.StageBlocked, "executing ERP stage"):
                stage.load_stage_manifest(f.manifest_path, f.manifest_sha, f.source_root)

    def test_candidate_image_pins_cannot_be_missing_or_have_extra_roles(self):
        f = self.fixture
        original = copy.deepcopy(f.manifest["candidate_images"])
        for pins in ({}, {**original, "unrelated": original["frontend"]}):
            with self.subTest(roles=list(pins)):
                f.manifest["candidate_images"] = pins
                f.write_manifest()
                with self.assertRaises(stage.StageBlocked):
                    stage.load_stage_manifest(f.manifest_path, f.manifest_sha, f.source_root)
        self.assertEqual(self.actions.calls, [])

    def test_backup_bytes_substitution_rejected_despite_resigned_receipt(self):
        f = self.fixture
        row = f.receipts["backup"]["artifacts"]["offguest_site_backup"]
        path = Path(row["path"])
        private_write(path, b"substituted unrelated backup")
        row["sha256"] = digest(path.read_bytes())
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)

    def test_symlink_or_hardlinked_backup_is_not_accepted(self):
        f = self.fixture
        original = f.receipts["backup"]["artifacts"]["offguest_site_backup"]["path"]
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                link = f.root / (kind + "-backup")
                if kind == "symlink":
                    link.symlink_to(original)
                else:
                    os.link(original, link)
                f.receipts["backup"]["artifacts"]["offguest_site_backup"]["path"] = str(link)
                f.seal_all()
                self.assert_no_remote_effects(self.run_stage)
                link.unlink()
                f.receipts["backup"]["artifacts"]["offguest_site_backup"]["path"] = original

    def test_backup_must_cover_shared_site_and_schema_rollback(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["backup"])
        for field, value in (
                ("protected_shared_sites", ["erp.abit.ai"]),
                ("schema_compatible_rollback_verified", False),
                ("stopped_writers_verified", False),
                ("isolated_restore_verified", False)):
            with self.subTest(field=field):
                f.receipts["backup"] = {**copy.deepcopy(original), field: value}
                f.seal_all()
                self.assert_no_remote_effects(self.run_stage)

    def test_ci_must_name_exact_candidate_pipeline_and_stage_tests(self):
        f = self.fixture
        original = copy.deepcopy(f.receipts["azure_ci"])
        for field, value in (
                ("pipeline_id", 187), ("pipeline_id", 191.0),
                ("pipeline_run_id", True), ("pipeline_run_id", "90210"),
                ("agent_id", 258.0), ("agent_id", 242),
                ("pool_id", 121.0), ("pool_id", 118),
                ("queue_id", 2442.0), ("queue_id", 2440),
                ("source_commit", "e" * 40),
                ("erp_app_commit", "e" * 40), ("erp_app_tree", "e" * 40),
                ("erp_stage_tests_passed", False), ("tests_passed", False),
                ("erp_pr19_head", "e" * 40), ("erp_repository_id", 1288563299)):
            with self.subTest(field=field):
                f.receipts["azure_ci"] = {**copy.deepcopy(original), field: value}
                f.seal_all()
                self.assert_no_remote_effects(self.run_stage)

    def test_compatibility_evidence_requires_actual_candidate_and_probe_results(self):
        f = self.fixture
        row = f.receipts["backup"]["artifacts"]["schema_compatibility_evidence"]
        original = json.loads(Path(row["path"]).read_text())
        for field, value in (
                ("erp_app_commit", "e" * 40),
                ("erp_app_tree", "e" * 40),
                ("migration_exit_code", False),
                ("migration_exit_code", 1),
                ("search_index_exit_code", False),
                ("search_index_exit_code", 1),
                ("search_index_command", ["bench", "--site", "megabuild.abit.ai", "build-search-index"]),
                ("old_application_probe_passed", False),
                ("shared_site_probe_passed", False),
                ("database_restore_required", True),
                ("protected_sites", ["erp.abit.ai"]),
                ("schema_change_class", "destructive"),
                ("evidence_sha256", {})):
            with self.subTest(field=field, value=value):
                f.replace_compatibility({**copy.deepcopy(original), field: value})
                with self.assertRaises((stage.StageBlocked, ValueError)):
                    f.authorize()
                self.assertEqual(self.actions.calls, [])
                self.assertFalse(self.journal().exists())


    def test_compatibility_requires_verified_business_and_custom_configuration_preservation(self):
        f = self.fixture
        row = f.receipts["backup"]["artifacts"]["schema_compatibility_evidence"]
        original = json.loads(Path(row["path"]).read_text())
        cases = (
            ("missing_proof", None),
            ("missing_custom_configuration", None),
            ("critical_business_data_preserved", False),
            ("shared_site_data_preserved", False),
            ("custom_configuration_preserved", False),
            ("workspace_visibility_preserved", False),
            ("runtime_source_inventory_preserved", False),
            ("missing_workspace_visibility", None),
            ("missing_runtime_source_inventory", None),
            ("unreviewed_deletions", 1),
            ("unreviewed_deletions", False),
            ("unreviewed_deletions", True),
            ("review_sha256", ""),
            ("review_sha256", "not-a-reviewed-evidence-hash"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                proof = copy.deepcopy(original)
                if field == "missing_proof":
                    del proof["data_preservation"]
                elif field == "missing_custom_configuration":
                    del proof["data_preservation"]["custom_configuration_preserved"]
                elif field == "missing_workspace_visibility":
                    del proof["data_preservation"]["workspace_visibility_preserved"]
                elif field == "missing_runtime_source_inventory":
                    del proof["data_preservation"]["runtime_source_inventory_preserved"]
                else:
                    proof["data_preservation"][field] = value
                # Re-sign the exact changed artifact: the semantic preservation
                # gate must reject even when schema/probes and signatures pass.
                f.replace_compatibility(proof)
                with self.assertRaises((stage.StageBlocked, ValueError)):
                    f.authorize()
                self.assertEqual(self.actions.calls, [])
                self.assertFalse(self.journal().exists())

    def test_compatibility_proof_must_bind_the_exact_signed_metadata_plan(self):
        f = self.fixture
        row = f.receipts["backup"]["artifacts"]["schema_compatibility_evidence"]
        original = json.loads(Path(row["path"]).read_text())
        for value in (None, True, "e" * 64, "missing"):
            with self.subTest(binding=value):
                proof = copy.deepcopy(original)
                if value == "missing":
                    proof.pop("metadata_preservation_plan_sha256")
                else:
                    proof["metadata_preservation_plan_sha256"] = value
                f.replace_compatibility(proof)
                with self.assertRaises((stage.StageBlocked, ValueError)):
                    f.authorize()
                self.assertEqual(self.actions.calls, [])
                self.assertFalse(self.journal().exists())

    def test_native_dependency_heads_require_exact_commit_shapes(self):
        f = self.fixture
        for value in ("not-a-commit", True, "a" * 39):
            with self.subTest(value=value):
                f.manifest["native_governance_pr20_head"] = value
                f.manifest["native_erp_source"] = release.canonical_erp_source(f.manifest)
                f.write_manifest()
                with self.assertRaises(stage.StageBlocked):
                    stage.load_stage_manifest(f.manifest_path, f.manifest_sha, f.source_root)

    def test_qa_and_guest_plan_must_bind_same_ci_artifact(self):
        f = self.fixture
        f.receipts["qa"]["artifact_sha256"] = "d" * 64
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)
        f.receipts["azure_ci"]["artifact_sha256"] = "d" * 64
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)

    def test_approval_must_bind_actual_envelopes_and_guest_stage_plan(self):
        f = self.fixture
        approval = f.receipts["release_approval"]
        approval["evidence_envelope_sha256"]["backup"] = "b" * 64
        f.seal("release_approval")
        self.assert_no_remote_effects(self.run_stage)
        f.seal_all()
        approval["guest_stage_plan_sha256"] = "e" * 64
        f.seal("release_approval")
        self.assert_no_remote_effects(self.run_stage)

    def test_fabricated_human_independence_is_rejected(self):
        f = self.fixture
        f.receipts["independent_review"]["independent_human_review_claimed"] = True
        f.seal_all()
        self.assert_no_remote_effects(self.run_stage)

    def test_unapproved_adapter_and_low_disk_prevent_remote_calls(self):
        f = self.fixture
        with patch.object(stage, "APPROVED_ERP_STAGE", None):
            self.assert_no_remote_effects(self.run_stage)
        with patch.object(stage.os, "statvfs", return_value=SimpleNamespace(
                f_bavail=stage.MIN_FREE_BYTES - 1, f_frsize=1)):
            self.assert_no_remote_effects(self.run_stage)

    def test_preflight_requires_read_only_protected_metadata_preimages_before_stage(self):
        changes = (
            ("missing", None), ("status", "verified"),
            ("missing_orphan_scope", None), ("orphan_scope_verified", False),
            ("orphan_scope_verified", 1),
            ("mutation_performed", True), ("mutation_performed", 0),
            ("plan_sha256", "e" * 64), ("before_rows_sha256", "e" * 64),
            ("protected_row_count", True), ("protected_row_count", 78),
        )
        for field, value in changes:
            with self.subTest(field=field, value=value):
                def alter(mode, receipt):
                    if mode != "stage-preflight":
                        return
                    detail = receipt["journal"]["erp_stage"]
                    if field == "missing":
                        del detail["metadata_preservation"]
                    elif field == "missing_orphan_scope":
                        del detail["metadata_preservation"]["orphan_scope_verified"]
                    else:
                        detail["metadata_preservation"][field] = value
                self.actions.alter = alter
                self.actions.calls.clear()
                with self.assertRaises(stage.StageBlocked):
                    self.run_stage()
                self.assertEqual(self.actions.calls, ["stage-preflight"])
                self.assertFalse(self.journal().exists())

    def test_success_produces_stage_evidence_without_v2_activation(self):
        result = self.run_stage()
        self.assertTrue(result["stage_completed"])
        self.assertFalse(result["v2_activation_performed"])
        self.assertFalse(result["production_acceptance_proven"])
        self.assertFalse(result["final_release_receipts_signed"])
        self.assertEqual(self.actions.calls,
                         ["stage-preflight", "stage", "stage-readback"])
        self.assertEqual(result["erp_dependencies_evidence"]["deployed_app_commit"],
                         release.CANONICAL_ERP_MERGED_MAIN_COMMIT)
        rows = [json.loads(line) for line in self.journal().read_text().splitlines()]
        self.assertEqual(sum(r["phase"] == "erp_stage_intent" for r in rows), 1)
        self.assertEqual(rows[-1]["phase"], "erp_stage_verified")

    def test_original_stage_cannot_be_issued_twice(self):
        self.run_stage()
        before = self.journal().read_bytes()
        with self.assertRaises((stage.StageBlocked, FileExistsError)):
            self.run_stage()
        self.assertEqual(self.actions.calls.count("stage"), 1)
        self.assertEqual(before, self.journal().read_bytes())

    def test_unknown_stage_acknowledgement_is_held_and_never_retried(self):
        self.actions.fail_at = "stage"
        with self.assertRaises(stage.StageBlocked):
            self.run_stage()
        self.assertEqual(self.actions.calls, ["stage-preflight", "stage"])
        rows = [json.loads(line) for line in self.journal().read_text().splitlines()]
        self.assertEqual(rows[-1]["phase"], "held_for_operator_reconciliation")
        with self.assertRaises((stage.StageBlocked, FileExistsError)):
            self.run_stage()
        self.assertEqual(self.actions.calls.count("stage"), 1)

    def test_lost_post_stage_readback_does_not_trigger_another_stage(self):
        self.actions.fail_at = "stage-readback"
        with self.assertRaises(stage.StageBlocked):
            self.run_stage()
        self.assertEqual(self.actions.calls.count("stage"), 1)
        with self.assertRaises((stage.StageBlocked, FileExistsError)):
            self.run_stage()
        self.assertEqual(self.actions.calls.count("stage"), 1)

    def test_invalid_or_stale_worker_readback_cannot_claim_completion(self):
        def corrupt(mode, value):
            if mode == "stage-readback":
                queue = value["journal"]["erp_stage"]["governance_queue_readback"]
                queue["worker_observed_at_unix"] = int(time.time()) - 301
        self.actions.alter = corrupt
        with self.assertRaises(stage.StageBlocked):
            self.run_stage()
        self.assertEqual(self.actions.calls.count("stage"), 1)
        self.assertNotIn(b'"phase":"erp_stage_verified"', self.journal().read_bytes())

    def test_changed_candidate_image_or_infrastructure_is_rejected(self):
        f = self.fixture
        for mode in ("image", "infrastructure", "missing-container"):
            with self.subTest(change=mode):
                receipt = f.guest_receipt("stage-readback")
                if mode == "image":
                    receipt["container_roles"]["backend"]["image"] = "sha256:" + "e" * 64
                elif mode == "infrastructure":
                    receipt["container_roles"]["db"]["id"] = "e" * 64
                else:
                    receipt["container_roles"].pop("scheduler")
                receipt["result_sha256"] = data_hash(receipt["container_roles"])
                with self.assertRaises(stage.StageBlocked):
                    stage._confirm_stage(receipt, f.manifest, f.guest, "stage-readback")

    def test_stage_completion_requires_preserved_rows_and_removed_temporary_exports(self):
        f = self.fixture
        changes = (
            ("missing", None), ("status", "prepared"),
            ("missing_orphan_scope", None), ("orphan_scope_verified", False),
            ("orphan_scope_verified", 1),
            ("plan_sha256", "e" * 64), ("before_rows_sha256", "e" * 64),
            ("after_rows_sha256", "e" * 64), ("protected_row_count", True),
            ("protected_row_count", 78), ("source_inventory_sha256", "e" * 64),
            ("export_files_verified", False), ("temporary_exports_removed", False),
            ("runtime_source_inventory_verified", False),
            ("sidebar_classification_retained", False),
        )
        for mode in ("stage", "stage-readback"):
            for field, value in changes:
                with self.subTest(mode=mode, field=field, value=value):
                    receipt = f.guest_receipt(mode)
                    detail = receipt["journal"]["erp_stage"]
                    if field == "missing":
                        del detail["metadata_preservation"]
                    elif field == "missing_orphan_scope":
                        del detail["metadata_preservation"]["orphan_scope_verified"]
                    else:
                        detail["metadata_preservation"][field] = value
                    with self.assertRaises(stage.StageBlocked):
                        stage._confirm_stage(receipt, f.manifest, f.guest, mode)
        self.assertEqual(self.actions.calls, [])

    def test_guest_receipt_cannot_claim_other_activation_or_wrong_original(self):
        f = self.fixture
        for field, value in (
                ("command_id", "another-command"),
                ("v2_activation_performed", True),
                ("database_rollback_performed", True),
                ("migration_verified", False),
                ("legacy_channel_verified", False)):
            with self.subTest(field=field):
                receipt = f.guest_receipt("stage-readback")
                receipt["journal"]["erp_stage"][field] = value
                with self.assertRaises((stage.StageBlocked, ValueError)):
                    stage._confirm_stage(receipt, f.manifest, f.guest, "stage-readback")

    def test_reconcile_is_read_only_even_when_original_outcome_unknown(self):
        self.actions.fail_at = "stage-readback"
        with self.assertRaises(stage.StageBlocked):
            self.run_stage()
        before = self.journal().read_bytes()
        self.actions.fail_at = None
        self.actions.calls.clear()
        result = self.reconcile()
        self.assertEqual(self.actions.calls, ["stage-reconcile"])
        self.assertEqual(before, self.journal().read_bytes())
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertFalse(result["mutation_performed"])

    def test_completed_reconcile_requires_current_preservation_and_exact_runtime(self):
        self.run_stage()
        original = self.journal().read_bytes()
        changes = ("missing_preservation", "exports_remain", "row_drift",
                   "missing_orphan_scope", "unverified_orphan_scope", "image_pin", "candidate_image", "infrastructure", "missing_container")
        for change in changes:
            with self.subTest(change=change):
                def alter(mode, receipt):
                    if mode != "stage-reconcile":
                        return
                    detail = receipt["journal"]["erp_stage"]
                    if change == "missing_preservation":
                        del detail["metadata_preservation"]
                    elif change == "exports_remain":
                        detail["metadata_preservation"]["temporary_exports_removed"] = False
                    elif change == "row_drift":
                        detail["metadata_preservation"]["after_rows_sha256"] = "e" * 64
                    elif change == "missing_orphan_scope":
                        del detail["metadata_preservation"]["orphan_scope_verified"]
                    elif change == "unverified_orphan_scope":
                        detail["metadata_preservation"]["orphan_scope_verified"] = False
                    elif change == "image_pin":
                        receipt["image_roles"]["backend_worker"]["config_sha256"] = "e" * 64
                    elif change == "candidate_image":
                        receipt["container_roles"]["backend"]["image"] = "sha256:" + "e" * 64
                    elif change == "infrastructure":
                        receipt["container_roles"]["db"]["id"] = "e" * 64
                    else:
                        receipt["container_roles"].pop("scheduler")
                    receipt["result_sha256"] = data_hash(receipt["container_roles"])
                self.actions.alter = alter
                self.actions.calls.clear()
                with self.assertRaises(stage.StageBlocked):
                    self.reconcile()
                self.assertEqual(self.actions.calls, ["stage-reconcile"])
                self.assertEqual(original, self.journal().read_bytes())
        self.actions.alter = None
        self.actions.calls.clear()
        self.assertTrue(self.reconcile()["original_stage_confirmed"])
        self.assertEqual(self.actions.calls, ["stage-reconcile"])
        self.assertEqual(original, self.journal().read_bytes())

    def test_expired_original_approval_allows_only_historical_reconciliation(self):
        self.run_stage()
        before = self.journal().read_bytes()
        self.actions.calls.clear()
        with patch.object(stage.time, "time", return_value=self.fixture.now + 7200):
            result = self.reconcile()
            self.assertTrue(result["original_stage_confirmed"])
            self.assertEqual(self.actions.calls, ["stage-reconcile"])
            with self.assertRaises(stage.StageBlocked):
                self.run_stage()
        self.assertEqual(before, self.journal().read_bytes())
        self.assertEqual(self.actions.calls, ["stage-reconcile"])

    def test_reconcile_rejects_replaced_signed_approval_and_journal_binding(self):
        f = self.fixture
        self.run_stage()
        self.actions.calls.clear()
        f.receipts["release_approval"]["issued_at_unix"] -= 1
        f.seal("release_approval")
        with self.assertRaises(stage.StageBlocked):
            self.reconcile()
        self.assertEqual(self.actions.calls, [])
        f.receipts["release_approval"]["issued_at_unix"] += 1
        f.seal("release_approval")
        rows = [json.loads(line) for line in self.journal().read_text().splitlines()]
        rows[0]["commit"] = "d" * 40
        private_write(self.journal(), b"".join(
            release.canonical_json(row) + b"\n" for row in rows))
        with self.assertRaises(stage.StageBlocked):
            self.reconcile()
        self.assertEqual(self.actions.calls, [])

    def test_read_only_adapter_cannot_issue_mutating_stage_mode(self):
        f = self.fixture
        remote = SimpleNamespace(guest_operator=unittest.mock.Mock())
        with patch.object(stage.transport, "FixedV2OperatorCommandRoute",
                          return_value=remote):
            adapter = stage.FixedERPStageActions(f.manifest, f.guest, read_only=True)
            with self.assertRaises(stage.StageBlocked):
                adapter.guest_call("stage")
            remote.guest_operator.assert_not_called()

    def prepare_rollback(self, *, run_stage=True):
        f = self.fixture
        if run_stage:
            self.run_stage()
        receipt = copy.deepcopy(f.receipts["release_approval"])
        now = int(time.time())
        receipt.update(
            purpose="rollback_erp_stage_only",
            rollback_command_id="separate-rollback-original-0001",
            original_stage_journal_sha256=digest(self.journal().read_bytes()),
            original_stage_approval_sha256=digest(f.receipt_path("release_approval").read_bytes()),
            original_stage_intent_sha256=digest(b"original-guest-intent"),
            rollback_policy="schema_compatible_images_only",
            database_rollback_permitted=False,
            issued_at_unix=now - 1, expires_at_unix=now + 1800)
        f.rollback_approval = receipt
        self.seal_rollback()
        self.actions.rollback_only = True
        self.actions.calls.clear()
        self.actions.call_arguments.clear()
        return receipt

    def seal_rollback(self, *, key=None):
        f = self.fixture
        receipt = f.rollback_approval
        signature = (key or f.keys["release_approval"]).sign(release.canonical_json(receipt))
        private_write(
            f.receipt_path("rollback-release_approval"),
            release.canonical_json({
                "receipt": receipt,
                "signature": base64.b64encode(signature).decode("ascii"),
            }))

    def run_rollback(self):
        f = self.fixture
        return stage.rollback_v2_erp_stage(
            *f.arguments(), guest_manifest_copy=f.guest_path, actions=self.actions)

    def rollback_journal(self):
        f = self.fixture
        return f.receipts_dir / (f.manifest["release_id"] + ".erp-stage-rollback.journal.jsonl")

    def assert_no_rollback_effect(self):
        with self.assertRaises((stage.StageBlocked, ValueError, OSError)):
            self.run_rollback()
        self.assertNotIn("stage-rollback", self.actions.calls)
        self.assertFalse(self.rollback_journal().exists())

    def test_original_stage_approval_does_not_grant_rollback(self):
        self.run_stage()
        self.actions.calls.clear()
        self.assert_no_rollback_effect()
        self.assertEqual(self.actions.calls, [])

    def test_separately_signed_rollback_restores_originals_once(self):
        approval = self.prepare_rollback()
        original = self.journal().read_bytes()
        result = self.run_rollback()
        self.assertTrue(result["rollback_completed"])
        self.assertFalse(result["database_rollback_performed"])
        self.assertFalse(result["v2_activation_performed"])
        self.assertFalse(result["production_acceptance_proven"])
        self.assertEqual(self.actions.calls,
                         ["stage-reconcile", "stage-rollback", "stage-rollback-readback"])
        self.assertEqual(self.actions.call_arguments[1], ("stage-rollback", {
            "rollback_command_id": approval["rollback_command_id"],
            "stage_intent_sha256": approval["original_stage_intent_sha256"],
        }))
        self.assertEqual(original, self.journal().read_bytes())
        rows = [json.loads(line) for line in self.rollback_journal().read_text().splitlines()]
        self.assertEqual(rows[-1]["phase"], "erp_stage_rollback_verified")

    def test_rollback_uses_only_current_scoped_approval_and_preserves_other_files(self):
        f = self.fixture
        self.prepare_rollback()
        path = f.receipt_path("rollback-release_approval")
        raw = path.read_bytes()
        legacy = f.receipts_dir / "erp-stage-rollback-release_approval.json"
        foreign = f.receipts_dir / (
            "erp-stage-" + f.manifest["release_id"] + "-r2.rollback-release_approval.json")
        private_write(legacy, raw)
        private_write(foreign, raw)
        path.unlink()
        self.assert_no_rollback_effect()
        self.assertEqual(self.actions.calls, [])
        private_write(path, raw)
        self.assertTrue(self.run_rollback()["rollback_completed"])
        self.assertEqual(legacy.read_bytes(), raw)
        self.assertEqual(foreign.read_bytes(), raw)

    def test_release_suffix_cannot_collide_with_rollback_approval_path(self):
        f = self.fixture
        self.prepare_rollback()
        rollback_path = f.receipt_path("rollback-release_approval")
        original = rollback_path.read_bytes()
        other = f.coexisting_release(suffix="-rollback")
        foreign_path = other["paths"]["release_approval"]
        self.assertNotEqual(rollback_path, foreign_path)
        self.assertEqual(rollback_path, stage._stage_receipt_path(
            f.receipts_dir, f.manifest["release_id"], "rollback-release_approval"))
        self.assertEqual(foreign_path, stage._stage_receipt_path(
            f.receipts_dir, other["manifest"]["release_id"], "release_approval"))
        self.assertEqual(rollback_path.read_bytes(), original)
        stage.verify_erp_stage_authorization(
            other["manifest"], other["manifest_sha"], f.commit,
            f.receipts_dir, f.trust_dir, other["guest"])
        self.assertTrue(self.run_rollback()["rollback_completed"])
        self.assertEqual(rollback_path.read_bytes(), original)
        self.assertEqual(foreign_path.read_bytes(), other["raw_files"][foreign_path])

    def test_valid_rollback_signature_for_other_release_cannot_authorize_current(self):
        self.prepare_rollback()
        self.fixture.rollback_approval["release_id"] += "-r2"
        self.seal_rollback()
        self.assert_no_rollback_effect()
        self.assertEqual(self.actions.calls, [])

    def test_rollback_requires_fresh_distinct_purpose_command_and_exact_original(self):
        self.prepare_rollback()
        f = self.fixture
        original = copy.deepcopy(f.rollback_approval)
        changes = (
            ("purpose", stage.PURPOSE),
            ("rollback_command_id", f.manifest["command_id"]),
            ("original_stage_journal_sha256", "e" * 64),
            ("original_stage_approval_sha256", "e" * 64),
            ("guest_manifest_sha256", "e" * 64),
            ("guest_stage_plan_sha256", "e" * 64),
            ("database_rollback_permitted", True),
            ("v2_activation_permitted", True),
            ("original_request_replayed", True),
            ("rollback_policy", "restore_database"),
            ("expires_at_unix", int(time.time()) - 1),
            ("issued_at_unix", True),
            ("issued_at_unix", int(time.time()) + 60),
            ("decision", "NOT ACCEPTED"),
        )
        for field, value in changes:
            with self.subTest(field=field):
                f.rollback_approval = {**copy.deepcopy(original), field: value}
                self.seal_rollback()
                self.assert_no_rollback_effect()
                self.assertEqual(self.actions.calls, [])

    def test_wrong_role_key_cannot_authorize_rollback(self):
        self.prepare_rollback()
        self.seal_rollback(key=self.fixture.keys["qa"])
        self.assert_no_rollback_effect()
        self.assertEqual(self.actions.calls, [])

    def test_changed_guest_intent_blocks_rollback_after_read_only_observation(self):
        self.prepare_rollback()
        self.fixture.rollback_approval["original_stage_intent_sha256"] = "e" * 64
        self.seal_rollback()
        self.assert_no_rollback_effect()
        self.assertEqual(self.actions.calls, ["stage-reconcile"])

    def test_new_rollback_approval_can_follow_expired_original_stage_authority(self):
        self.run_stage()
        with patch.object(stage.time, "time", return_value=self.fixture.now + 7200):
            self.prepare_rollback(run_stage=False)
            result = self.run_rollback()
        self.assertTrue(result["rollback_completed"])
        self.assertEqual(self.actions.calls.count("stage-rollback"), 1)
        self.assertNotIn("stage", self.actions.calls)

    def test_existing_rollback_journal_blocks_second_compensation(self):
        self.prepare_rollback()
        self.run_rollback()
        saved = self.rollback_journal().read_bytes()
        with self.assertRaises((stage.StageBlocked, FileExistsError)):
            self.run_rollback()
        self.assertEqual(self.actions.calls.count("stage-rollback"), 1)
        self.assertEqual(saved, self.rollback_journal().read_bytes())

    def test_unknown_rollback_acknowledgement_is_held_without_retry(self):
        self.prepare_rollback()
        self.actions.fail_at = "stage-rollback"
        with self.assertRaises(stage.StageBlocked):
            self.run_rollback()
        saved = self.rollback_journal().read_bytes()
        self.assertIn(b"held_for_operator_reconciliation", saved)
        with self.assertRaises((stage.StageBlocked, FileExistsError)):
            self.run_rollback()
        self.assertEqual(self.actions.calls.count("stage-rollback"), 1)
        self.assertEqual(saved, self.rollback_journal().read_bytes())

    def test_lost_rollback_readback_never_reissues_compensation(self):
        self.prepare_rollback()
        self.actions.fail_at = "stage-rollback-readback"
        with self.assertRaises(stage.StageBlocked):
            self.run_rollback()
        with self.assertRaises((stage.StageBlocked, FileExistsError)):
            self.run_rollback()
        self.assertEqual(self.actions.calls.count("stage-rollback"), 1)

    def test_rollback_readback_requires_old_container_and_legacy_preimages(self):
        approval = self.prepare_rollback()
        f = self.fixture
        for change in ("container", "legacy", "mutation", "database", "command"):
            with self.subTest(change=change):
                value = f.guest_receipt("stage-rollback-readback")
                detail = value["journal"]["erp_stage"]
                if change == "container":
                    value["container_roles"]["backend"]["id"] = "d" * 64
                    value["result_sha256"] = data_hash(value["container_roles"])
                elif change == "legacy":
                    detail["legacy_preimages_verified"] = False
                elif change == "mutation":
                    detail["mutation_performed"] = True
                elif change == "database":
                    detail["database_rollback_performed"] = True
                else:
                    detail["rollback_command_id"] = "another-rollback-command"
                with self.assertRaises(stage.StageBlocked):
                    stage._confirm_rollback(
                        value, f.manifest, f.guest, approval, "stage-rollback-readback")


    def test_rollback_requires_exact_rows_for_each_legitimate_sidebar_classification(self):
        approval = self.prepare_rollback()
        f = self.fixture
        planned = f.guest["erp_stage"]["metadata_preservation"]
        for retained in (False, True):
            with self.subTest(retained=retained):
                receipt = f.guest_receipt("stage-rollback-readback")
                preservation = receipt["journal"]["erp_stage"]["metadata_preservation"]
                preservation.update(
                    sidebar_classification_retained=retained,
                    observed_rows_sha256=planned[
                        "after_rows_sha256" if retained else "before_rows_sha256"])
                stage._confirm_rollback(
                    receipt, f.manifest, f.guest, approval, "stage-rollback-readback")
                # The same observation cannot switch classification while
                # retaining a hash from the other valid state.
                preservation["sidebar_classification_retained"] = not retained
                with self.assertRaises(stage.StageBlocked):
                    stage._confirm_rollback(
                        receipt, f.manifest, f.guest, approval, "stage-rollback-readback")
        for field, value in (
                ("missing", None), ("status", "prepared"),
                ("missing_orphan_scope", None), ("orphan_scope_verified", False),
                ("orphan_scope_verified", 1),
                ("plan_sha256", "e" * 64), ("observed_rows_sha256", "e" * 64),
                ("protected_row_count", True), ("protected_row_count", 78),
                ("protected_rows_verified", False),
                ("sidebar_classification_retained", 1),
                ("sidebar_classification_retained", 0)):
            with self.subTest(field=field, value=value):
                receipt = f.guest_receipt("stage-rollback-readback")
                detail = receipt["journal"]["erp_stage"]
                if field == "missing":
                    del detail["metadata_preservation"]
                elif field == "missing_orphan_scope":
                    del detail["metadata_preservation"]["orphan_scope_verified"]
                else:
                    detail["metadata_preservation"][field] = value
                with self.assertRaises(stage.StageBlocked):
                    stage._confirm_rollback(
                        receipt, f.manifest, f.guest, approval, "stage-rollback-readback")
        self.assertEqual(self.actions.calls, [])

    def observe_restored_rollback(self, *, held=False):
        """Present a fresh read-only guest observation of the original compensation."""
        def alter(mode, value):
            if mode != "stage-reconcile":
                return
            observation = self.fixture.guest_receipt("stage-rollback-readback")
            observation["mode"] = "stage-reconcile"
            detail = observation["journal"]["erp_stage"]
            detail.pop("intent_phase", None)
            detail.pop("intent_sha256", None)
            if held:
                detail.update(status="held", rollback_intent_phase="before:start-unit",
                              legacy_preimages_verified=False)
            value.clear()
            value.update(observation)
        self.actions.alter = alter
        self.actions.read_only = True
        self.actions.rollback_only = False
        self.actions.calls.clear()

    def test_read_only_reconcile_proves_rollback_after_expired_approvals_and_lost_ack(self):
        self.prepare_rollback()
        self.actions.fail_at = "stage-rollback"
        with self.assertRaises(stage.StageBlocked):
            self.run_rollback()
        self.actions.fail_at = None
        before = (self.journal().read_bytes(), self.rollback_journal().read_bytes())
        self.observe_restored_rollback()
        with patch.object(stage.time, "time", return_value=self.fixture.now + 7200):
            result = self.reconcile()
        self.assertTrue(result["rollback_confirmed"])
        self.assertEqual(result["status"], "rolled_back")
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["mutation_performed"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertEqual(result["rollback_journal_sha256"], digest(before[1]))
        self.assertEqual(self.actions.calls, ["stage-reconcile"])
        self.assertEqual(before, (self.journal().read_bytes(),
                                  self.rollback_journal().read_bytes()))

    def test_rollback_reconcile_rejects_replaced_signed_authority(self):
        self.prepare_rollback()
        self.run_rollback()
        self.observe_restored_rollback()
        before = (self.journal().read_bytes(), self.rollback_journal().read_bytes())
        self.fixture.rollback_approval["issued_at_unix"] -= 1
        self.seal_rollback()
        with self.assertRaises(stage.StageBlocked):
            self.reconcile()
        self.assertEqual(self.actions.calls, ["stage-reconcile"])
        self.assertEqual(before, (self.journal().read_bytes(),
                                  self.rollback_journal().read_bytes()))

    def test_rollback_reconcile_requires_exact_original_journal_and_single_dispatch(self):
        self.prepare_rollback()
        self.run_rollback()
        self.observe_restored_rollback()
        baseline = self.rollback_journal().read_bytes()
        original = [json.loads(line) for line in baseline.splitlines()]
        for change in ("header", "grant", "duplicate_grant", "missing_dispatch",
                       "duplicate_dispatch", "dispatch_command"):
            with self.subTest(change=change):
                rows = copy.deepcopy(original)
                grant = next(row for row in rows
                             if row["phase"] == "erp_stage_rollback_authorized")
                dispatch = next(row for row in rows
                                if row["phase"] == "erp_stage_rollback_intent")
                if change == "header":
                    rows[0]["manifest_sha256"] = "d" * 64
                elif change == "grant":
                    grant["original_stage_intent_sha256"] = "e" * 64
                elif change == "duplicate_grant":
                    rows.append(copy.deepcopy(grant))
                elif change == "missing_dispatch":
                    rows.remove(dispatch)
                elif change == "duplicate_dispatch":
                    rows.append(copy.deepcopy(dispatch))
                else:
                    dispatch["rollback_command_id"] = "another-rollback-command"
                altered = b"".join(release.canonical_json(row) + b"\n" for row in rows)
                private_write(self.rollback_journal(), altered)
                self.actions.calls.clear()
                with self.assertRaises(stage.StageBlocked):
                    self.reconcile()
                self.assertEqual(self.actions.calls, ["stage-reconcile"])
                self.assertEqual(self.rollback_journal().read_bytes(), altered)
        private_write(self.rollback_journal(), baseline)

    def test_rollback_reconcile_requires_actual_original_inventory(self):
        self.prepare_rollback()
        self.run_rollback()
        self.observe_restored_rollback()
        normal = self.actions.alter
        for field in ("container", "image", "legacy", "database"):
            with self.subTest(field=field):
                def alter(mode, value):
                    normal(mode, value)
                    if mode != "stage-reconcile":
                        return
                    if field == "container":
                        value["container_roles"]["backend"]["id"] = "e" * 64
                        value["result_sha256"] = data_hash(value["container_roles"])
                    elif field == "image":
                        value["image_roles"]["backend_worker"]["guest_image_id"] = "sha256:" + "e" * 64
                    elif field == "legacy":
                        value["journal"]["erp_stage"]["legacy_preimages_verified"] = False
                    else:
                        value["journal"]["erp_stage"]["database_rollback_performed"] = True
                self.actions.alter = alter
                self.actions.calls.clear()
                with self.assertRaises(stage.StageBlocked):
                    self.reconcile()
                self.assertEqual(self.actions.calls, ["stage-reconcile"])

    def test_partial_rollback_reconcile_stays_held_without_any_replay(self):
        self.prepare_rollback()
        self.actions.fail_at = "stage-rollback"
        with self.assertRaises(stage.StageBlocked):
            self.run_rollback()
        self.actions.fail_at = None
        self.observe_restored_rollback(held=True)
        before = (self.journal().read_bytes(), self.rollback_journal().read_bytes())
        result = self.reconcile()
        self.assertEqual(result["status"], "held")
        self.assertFalse(result["rollback_confirmed"])
        self.assertFalse(result["original_stage_confirmed"])
        self.assertFalse(result["automatic_retry_permitted"])
        self.assertFalse(result["mutation_performed"])
        self.assertEqual(self.actions.calls, ["stage-reconcile"])
        self.assertEqual(before, (self.journal().read_bytes(),
                                  self.rollback_journal().read_bytes()))


    def test_fixed_transport_rejects_rollback_injection_before_ssh_and_preserves_exact_argv(self):
        f = self.fixture
        transport = stage.transport
        pins = {
            transport.CORE_HELPER: f.manifest["source_sha256"]["core_operator"],
            transport.SSH_CONFIG: transport.APPROVED_SSH_CONFIG_SHA256,
            transport.SSH_KNOWN_HOSTS: transport.APPROVED_SSH_KNOWN_HOSTS_SHA256,
        }
        command_id = "separate-rollback-original-0001"
        intent_sha = digest(b"original-guest-intent")
        f.rollback_approval = {
            "rollback_command_id": command_id,
            "original_stage_intent_sha256": intent_sha,
        }
        response = f.guest_receipt("stage-rollback")
        with patch.object(transport, "_sha", side_effect=lambda path: pins[path]), \
             patch.object(transport.FixedV2OperatorCommandRoute, "_check_ssh_custody"), \
             patch.object(transport.os, "geteuid", return_value=transport.SSH_OPERATOR_UID), \
             patch.object(transport.subprocess, "run",
                          return_value=SimpleNamespace(
                              returncode=0, stderr=b"",
                              stdout=release.canonical_json(response))) as remote:
            route = transport.FixedV2OperatorCommandRoute(
                core_helper_sha256=pins[transport.CORE_HELPER],
                ssh_config_sha256=pins[transport.SSH_CONFIG])
            common = {
                "release_id": f.manifest["release_id"],
                "manifest_sha256": f.manifest["guest_manifest_sha256"],
                "operator_sha256": f.manifest["source_sha256"]["erp_eight_operator"],
            }
            invalid = (
                ("stage-rollback", None, intent_sha),
                ("stage-rollback", command_id, None),
                ("stage-rollback", "rollback-command;disallowed", intent_sha),
                ("stage-rollback", command_id, "d" * 64 + ";disallowed"),
                ("stage-rollback", True, intent_sha),
                ("stage-readback", command_id, intent_sha),
            )
            for mode, command, intent in invalid:
                with self.subTest(mode=mode, command=command, intent=intent):
                    with self.assertRaises(transport.OperatorRouteDenied):
                        route.guest_operator(
                            mode, **common, rollback_command_id=command,
                            stage_intent_sha256=intent)
                    remote.assert_not_called()
            result = route.guest_operator(
                "stage-rollback", **common, rollback_command_id=command_id,
                stage_intent_sha256=intent_sha)
            self.assertEqual(result, response)
            remote.assert_called_once()
            expected_remote = (
                "sudo -n python3 -B " + transport.GUEST_OPERATOR_PATH
                + " stage-rollback --manifest /root/orch21-erp-"
                + common["release_id"] + ".json --manifest-sha256 "
                + common["manifest_sha256"] + " --rollback-command-id " + command_id
                + " --stage-intent-sha256 " + intent_sha)
            self.assertEqual(remote.call_args.args[0], [
                "/usr/bin/ssh", "-F", str(transport.SSH_CONFIG), "-T",
                "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-o", "StrictHostKeyChecking=yes", transport.SSH_HOST, expected_remote])
            self.assertEqual(remote.call_args.kwargs, {
                "input": b"", "capture_output": True, "timeout": 900, "check": False})

    def test_adapter_directions_cannot_exchange_stage_and_rollback_authority(self):
        f = self.fixture
        remote = SimpleNamespace(guest_operator=unittest.mock.Mock())
        with patch.object(stage.transport, "FixedV2OperatorCommandRoute",
                          return_value=remote):
            ordinary = stage.FixedERPStageActions(f.manifest, f.guest)
            readonly = stage.FixedERPStageActions(f.manifest, f.guest, read_only=True)
            compensation = stage.FixedERPStageActions(f.manifest, f.guest, rollback_only=True)
            for adapter, mode in ((ordinary, "stage-rollback"),
                                  (readonly, "stage-rollback"),
                                  (compensation, "stage")):
                with self.subTest(mode=mode), self.assertRaises(stage.StageBlocked):
                    adapter.guest_call(mode)
            remote.guest_operator.assert_not_called()

    def test_final_controller_retains_all_eleven_prerequisites(self):
        expected = {
            "operator_recovery", "backup", "independent_review", "azure_ci",
            "dot_scope", "mcp_action", "namespace_canary", "erp_dependencies",
            "erp_channel_client", "qa", "release_approval",
        }
        self.assertEqual(set(release.REQUIRED_RECEIPTS), expected)
        f = self.fixture
        with self.assertRaisesRegex(ValueError, "unsupported receipt schema"):
            release.verify_signed_receipt(
                f.receipt_path("release_approval"),
                f.trust_dir / "release_approval.pem",
                kind="release_approval", manifest_sha256=f.manifest_sha,
                commit=f.commit)


if __name__ == "__main__":
    unittest.main()
