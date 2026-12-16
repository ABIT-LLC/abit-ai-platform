"""Read-only bridge from reconciled ERP completion to final owner-route release.

The historical stage, install, recovery and completion programs are immutable.
This module observes their completed deployment; it grants no mutation and has
no CLI that can install, resume, migrate, roll back, or rewrite an old intent.
The host must verify the erp_dependencies signature before using this contract.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import stat
import time
import types

SCHEMA = "abit.orch21.completed-erp-baseline.v1"
OBSERVATION_SCHEMA = "abit.orch21.completed-erp-observation.v1"
POLICY = "retain_verified_completed_erp"
MAX_AGE_SECONDS = 300
FUTURE_SKEW_SECONDS = 30
MAX_BYTES = 65536
HASH = re.compile(r"[0-9a-f]{64}\Z")
COMPLETION_REQUEST_KEYS = frozenset(("schema", "completion_command_id", "release_id", "original_stage_command_id", "prior_recovery_command_id", "prior_recovery_manifest_sha256", "prior_recovery_host_journal_sha256", "prior_recovery_intent_sha256", "prior_recovery_held_receipt_sha256", "prior_recovery_request_sha256", "prior_recovery_approval_sha256", "terminal_evidence_sha256", "frontend_container_id", "recovery_operator_sha256", "prior_recovery_request", "authorization_sha256", "authorization_expires_at_unix"))
HISTORY_KEYS = frozenset((
    "stage_manifest", "stage_host_journal", "recovery_host_journal",
    "completion_host_journal", "reconciliation_result", "normalization_certificate",
))
LINEAGE_KEYS = frozenset((
    "operator", "guest_manifest", "stage_intent", "install_intent",
    "recovery_intent", "completion_intent",
))
BASELINE_KEYS = frozenset((
    "container_roles", "image_roles", "retained_original_app_containers",
    "metadata_preservation", "source_inventory", "native_runtime",
    "site_config_sha256", "legacy_unit_files_sha256", "guard_backup", "lineage_sha256",
))
FIELDS = frozenset((
    "schema", "rollback_policy", "release_id", "erp_stage_release_id", "site_id", "deployed_app_commit",
    "guest_manifest_sha256", "guest_operator_sha256", "probe_source_sha256",
    "completion_operator_sha256", "recovery_operator_sha256",
    "completion_request", "completion_request_sha256", "history",
    "baseline", "baseline_sha256", "observed_at_unix",
))


class BaselineDenied(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise BaselineDenied(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def is_hash(value):
    return type(value) is str and HASH.fullmatch(value) is not None


def validate(value, *, release_id, erp_stage_release_id, site_id, deployed_app_commit,
             guest_manifest_sha256, guest_operator_sha256, source_sha256,
             now=None, require_fresh=False):
    """Validate a SIGNED payload; callers must independently verify its signature.

    The saved proof remains historical during acceptance. Every use of the
    fixed live reader obtains a new challenge-bound observation, never a new
    timestamp on an old observation.
    """
    require(type(value) is dict and set(value) == FIELDS
            and len(canonical(value)) <= MAX_BYTES,
            "completed ERP baseline contract is incomplete")
    expected = {
        "schema": SCHEMA, "rollback_policy": POLICY, "release_id": release_id,
        "erp_stage_release_id": erp_stage_release_id,
        "site_id": site_id, "deployed_app_commit": deployed_app_commit,
        "guest_manifest_sha256": guest_manifest_sha256,
        "guest_operator_sha256": guest_operator_sha256,
        "probe_source_sha256": source_sha256["erp_completed_baseline"],
        "completion_operator_sha256": source_sha256["erp_completion_operator"],
        "recovery_operator_sha256": source_sha256["erp_recovery_operator"],
    }
    require(all(type(value.get(k)) is str and value[k] == v for k, v in expected.items()),
            "completed ERP baseline release or source binding differs")
    require(all(is_hash(value[k]) for k in expected if k.endswith("sha256")),
            "completed ERP baseline source digest is invalid")
    require(type(value["observed_at_unix"]) is int and value["observed_at_unix"] > 0,
            "completed ERP baseline observation time is invalid")
    if require_fresh:
        current = int(time.time()) if now is None else now
        require(type(current) is int
                and current - MAX_AGE_SECONDS <= value["observed_at_unix"]
                <= current + FUTURE_SKEW_SECONDS,
                "completed ERP baseline signed observation is stale or future-dated")
    request = value["completion_request"]
    require(type(request) is dict and set(request) == COMPLETION_REQUEST_KEYS
            and is_hash(request.get("authorization_sha256"))
            and type(request.get("authorization_expires_at_unix")) is int
            and 0 < request["authorization_expires_at_unix"] < 2 ** 63
            and type(request.get("prior_recovery_request")) is dict
            and len(request["prior_recovery_request"]) == 14
            and is_hash(value["completion_request_sha256"])
            and digest(request) == value["completion_request_sha256"]
            and request.get("release_id") == erp_stage_release_id,
            "completed ERP baseline historical completion request differs")
    history = value["history"]
    require(type(history) is dict and set(history) == HISTORY_KEYS,
            "completed ERP baseline historical evidence is incomplete")
    for entry in history.values():
        require(type(entry) is dict and set(entry) == {"name", "sha256"}
                and type(entry["name"]) is str
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,179}", entry["name"])
                and entry["name"] not in {".", ".."} and is_hash(entry["sha256"]),
                "completed ERP baseline history must use pinned local artifacts")
    require(len({entry["name"] for entry in history.values()}) == len(HISTORY_KEYS),
            "completed ERP baseline historical artifacts are aliased")
    baseline = value["baseline"]
    require(type(baseline) is dict and set(baseline) == BASELINE_KEYS
            and is_hash(value["baseline_sha256"])
            and digest(baseline) == value["baseline_sha256"],
            "completed ERP baseline content digest differs")
    require(type(baseline["lineage_sha256"]) is dict
            and set(baseline["lineage_sha256"]) == LINEAGE_KEYS
            and all(is_hash(v) for v in baseline["lineage_sha256"].values())
            and baseline["lineage_sha256"]["operator"] == guest_operator_sha256
            and baseline["lineage_sha256"]["guest_manifest"] == guest_manifest_sha256,
            "completed ERP baseline immutable guest lineage differs")
    require(type(baseline["container_roles"]) is dict
            and set(baseline["container_roles"]) == {
                "backend", "agentic_governance_worker", "scheduler", "frontend",
                "db", "redis_cache", "redis_queue", "websocket"}
            and all(type(row) is dict and row.get("running") is True
                    for row in baseline["container_roles"].values())
            and type(baseline["image_roles"]) is dict
            and set(baseline["image_roles"]) == {"backend_worker", "scheduler", "frontend"},
            "completed ERP baseline eight-container inventory is incomplete")
    require(type(baseline["retained_original_app_containers"]) is dict
            and set(baseline["retained_original_app_containers"]) == {
                "backend", "agentic_governance_worker", "scheduler", "frontend"}
            and all(type(row) is dict and row.get("running") is False
                    for row in baseline["retained_original_app_containers"].values()),
            "completed ERP baseline original containers are not retained")
    metadata = baseline["metadata_preservation"]
    source = baseline["source_inventory"]
    require(type(metadata) is dict and metadata.get("status") == "verified"
            and type(metadata.get("protected_row_count")) is int
            and metadata["protected_row_count"] == 79
            and all(metadata.get(k) is True for k in (
                "export_files_verified", "temporary_exports_removed",
                "runtime_source_inventory_verified", "sidebar_classification_retained",
                "orphan_scope_verified"))
            and type(source) is dict and source.get("source_file_count") == 269
            and source.get("cache_policy") == "forbid"
            and type(source.get("role_readbacks")) is dict
            and set(source["role_readbacks"]) == {
                "backend", "agentic_governance_worker", "scheduler", "frontend"},
            "completed ERP baseline metadata/source proof is incomplete")
    require(type(baseline["native_runtime"]) is dict
            and baseline["native_runtime"].get("native_runtime_verified") is True
            and type(baseline["site_config_sha256"]) is dict
            and set(baseline["site_config_sha256"]) == {"erp.abit.ai", "megabuild.abit.ai"}
            and all(is_hash(v) for v in baseline["site_config_sha256"].values())
            and type(baseline["legacy_unit_files_sha256"]) is dict
            and set(baseline["legacy_unit_files_sha256"]) == {
                "abit-erp-agentic-channel.service", "erp-abit-queue-default.service",
                "erp-abit-queue-short-long.service", "erp-abit-queue-webhook-a.service",
                "erp-abit-queue-webhook-b.service"}
            and all(is_hash(v) for v in baseline["legacy_unit_files_sha256"].values()),
            "completed ERP baseline native/site/service proof is incomplete")
    return copy.deepcopy(value)


def verify_history(authority, read_private):
    """Read exact private artifacts. A signed summary cannot replace their bytes."""
    files = {}
    for role, entry in authority["history"].items():
        raw = read_private(entry["name"])
        require(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == entry["sha256"],
                "completed ERP baseline historical artifact changed: " + role)
        files[role] = raw
    def unique(pairs):
        result = {}
        for key, item in pairs:
            require(key not in result, "duplicate historical evidence key")
            result[key] = item
        return result
    result = json.loads(files["reconciliation_result"], object_pairs_hook=unique)
    request = authority["completion_request"]
    original = request.get("prior_recovery_request")
    stage = json.loads(files["stage_manifest"], object_pairs_hook=unique)
    require(type(original) is dict and type(stage) is dict
            and stage.get("schema") == "abit.orch21.erp-stage.v1"
            and stage.get("release_id") == authority["erp_stage_release_id"]
            and stage.get("command_id") == request.get("original_stage_command_id")
            and stage.get("native_erp_site_id") == authority["site_id"]
            and stage.get("guest_manifest_sha256") == authority["guest_manifest_sha256"]
            and stage.get("native_erp_deployment", {}).get("app_commit")
                == authority["deployed_app_commit"]
            and stage.get("source_sha256", {}).get("erp_eight_operator")
                == authority["guest_operator_sha256"]
            and original.get("release_id") == authority["erp_stage_release_id"]
            and original.get("original_command_id") == stage["command_id"]
            and original.get("recovery_command_id") == request.get("prior_recovery_command_id")
            and original.get("authorization_sha256") == request.get("prior_recovery_approval_sha256")
            and request.get("recovery_operator_sha256") == authority["recovery_operator_sha256"]
            and original.get("original_guest_manifest_sha256") == authority["guest_manifest_sha256"]
            and original.get("original_operator_sha256") == authority["guest_operator_sha256"]
            and original.get("original_stage_intent_sha256") == authority["baseline"]["lineage_sha256"]["stage_intent"]
            and original.get("original_install_intent_sha256") == authority["baseline"]["lineage_sha256"]["install_intent"]
            and request.get("prior_recovery_intent_sha256") == authority["baseline"]["lineage_sha256"]["recovery_intent"]
            and request.get("prior_recovery_request_sha256") == digest(original)
            and request.get("prior_recovery_host_journal_sha256")
                == authority["history"]["recovery_host_journal"]["sha256"],
            "completed ERP historical stage/request lineage differs")

    def journal(role, manifest_sha256, commit, prefix, key, command):
        raw = files[role]
        require(raw.endswith(b"\n"), "completed ERP historical journal is incomplete")
        rows = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
        require(rows and all(type(row) is dict for row in rows)
                and rows[0].get("phase") == "opened"
                and rows[0].get("release_id") == authority["erp_stage_release_id"]
                and rows[0].get("manifest_sha256") == manifest_sha256
                and type(rows[0].get("commit")) is str
                and re.fullmatch(r"[0-9a-f]{40}", rows[0]["commit"])
                and (commit is None or rows[0]["commit"] == commit)
                and all(type(row.get("at_ns")) is int and row["at_ns"] > 0 for row in rows)
                and all(a["at_ns"] <= z["at_ns"] for a, z in zip(rows, rows[1:])),
                "completed ERP historical journal identity differs: " + role)
        for phase in ("authorized", "intent"):
            selected = [row for row in rows if row.get("phase") == prefix + phase]
            require(len(selected) == 1 and selected[0].get(key) == command,
                    "completed ERP historical journal lacks one original dispatch: " + role)

    journal("stage_host_journal", authority["history"]["stage_manifest"]["sha256"],
            stage.get("worktree", {}).get("head"), "erp_stage_", "command_id", stage["command_id"])
    journal("recovery_host_journal", request.get("prior_recovery_manifest_sha256"), None,
            "recovery_", "recovery_command_id", request.get("prior_recovery_command_id"))
    require(type(result) is dict and result.get("status") == "verified"
            and result.get("schema") == "abit.orch21.erp-completion-readonly-reconciliation.result.v1"
            and result.get("purpose") == "reconcile_erp_frontend_readonly"
            and result.get("read_only") is True
            and result.get("release_id") == authority["erp_stage_release_id"]
            and result.get("guest_completion_confirmed") is True
            and result.get("reconciliation_verified") is True
            and result.get("postdeployment_verified") is True
            and all(result.get(k) is False for k in (
                "original_stage_confirmed", "prior_recovery_confirmed",
                "original_completion_acknowledged", "mutation_performed",
                "original_journals_modified", "v2_activation_performed",
                "production_acceptance_proven", "automatic_retry_permitted",
                "mutation_dispatched", "mutation_outcome_unknown", "prefix_replayed", "migration_replayed"))
            and result.get("historical_journal_sha256")
                == authority["history"]["completion_host_journal"]["sha256"]
            and result.get("historical_request_sha256") == authority["completion_request_sha256"]
            and result.get("normalization_certificate_sha256")
                == authority["history"]["normalization_certificate"]["sha256"],
            "completed ERP baseline does not bind the preserved reconciliation")
    journal("completion_host_journal", result.get("historical_manifest_sha256"),
            result.get("historical_commit"), "completion_", "completion_command_id",
            request.get("completion_command_id"))
    certificate = json.loads(files["normalization_certificate"], object_pairs_hook=unique)
    require(type(certificate) is dict
            and certificate.get("schema") == "abit.orch21.erp-frontend-hostconfig-normalization.v1"
            and certificate.get("completion_request_sha256") == authority["completion_request_sha256"]
            and certificate.get("completion_intent_sha256") == authority["baseline"]["lineage_sha256"]["completion_intent"]
            and certificate.get("completion_journal_sha256") == authority["history"]["completion_host_journal"]["sha256"]
            and certificate.get("completion_manifest_sha256") == result.get("historical_manifest_sha256")
            and certificate.get("current_host_sha256") == authority["baseline"]["container_roles"]["frontend"]["host_sha256"]
            and certificate.get("field") == "HostConfig.OomKillDisable"
            and certificate.get("observed_value") is None
            and certificate.get("comparison_value") is False,
            "completed ERP historical normalization lineage differs")
    raw_guest = result.get("guest_receipt")
    require(type(raw_guest) is dict
            and raw_guest.get("completion_confirmed") is True
            and raw_guest.get("request_sha256") == authority["completion_request_sha256"]
            and raw_guest.get("completion_intent_sha256")
                == authority["baseline"]["lineage_sha256"]["completion_intent"]
            and result.get("guest_receipt_sha256") == digest(raw_guest)
            and type(raw_guest.get("detail")) is dict,
            "completed ERP baseline reconciliation lacks the original guest completion")
    detail = raw_guest["detail"]
    # These immutable observations must derive from the preserved raw receipt.
    # No normalization is applied to its container/config/host hashes here.
    for key in (
        "container_roles", "image_roles", "retained_original_app_containers",
        "metadata_preservation", "source_inventory", "native_runtime",
        "site_config_sha256", "guard_backup",
    ):
        require(canonical(detail.get(key)) == canonical(authority["baseline"][key]),
                "completed ERP baseline differs from reconciled raw evidence: " + key)
    return authority["baseline_sha256"]


def validate_observation(value, authority, *, challenge, v2_state, now=None):
    expected = {
        "schema": OBSERVATION_SCHEMA, "release_id": authority["release_id"],
        "challenge": challenge, "baseline_sha256": authority["baseline_sha256"],
        "v2_state": v2_state, "read_only": True, "journals_unchanged": True,
        "mutation_performed": False, "erp_stage_retained": True,
    }
    require(type(value) is dict
            and set(value) == set(expected) | {"observed_at_unix", "baseline", "liveness"}
            and all(type(value.get(k)) is type(v) and value[k] == v for k, v in expected.items()),
            "completed ERP observation scope or mutation claim differs")
    current = int(time.time()) if now is None else now
    require(type(current) is int and type(value["observed_at_unix"]) is int
            and current - MAX_AGE_SECONDS <= value["observed_at_unix"]
                <= current + FUTURE_SKEW_SECONDS
            and canonical(value["baseline"]) == canonical(authority["baseline"])
            and digest(value["baseline"]) == authority["baseline_sha256"],
            "completed ERP live baseline is stale or changed")
    require(type(value["liveness"]) is dict
            and set(value["liveness"]) == {"authenticated_identity", "native_governance"}
            and all(type(item) is dict and item for item in value["liveness"].values()),
            "completed ERP live HTTP/queue observation is incomplete")
    identity = value["liveness"]["authenticated_identity"]
    require(set(identity) == {
                "ready", "status_code", "site", "service_user", "native_uid", "response_sha256"}
            and identity["ready"] is True
            and type(identity["status_code"]) is int and identity["status_code"] == 200
            and identity["site"] == authority["site_id"]
            and identity["service_user"] == "ai-developer@abitcons.com"
            and type(identity["native_uid"]) is int and identity["native_uid"] == 1000
            and is_hash(identity["response_sha256"]),
            "completed ERP authenticated native identity differs")
    governance = value["liveness"]["native_governance"]
    require(set(governance) == {
                "site_id", "deployed_app_commit", "queue_name", "queue_timeout_seconds",
                "request_queue_registered", "worker_count", "worker_subscription_verified",
                "worker_heartbeat_verified", "worker_observed_at_unix",
                "queue_config_sha256", "worker_readback_sha256"}
            and governance["site_id"] == authority["site_id"]
            and governance["deployed_app_commit"] == authority["deployed_app_commit"]
            and governance["queue_name"] == "agentic-governance"
            and type(governance["queue_timeout_seconds"]) is int
            and governance["queue_timeout_seconds"] >= 600
            and type(governance["worker_count"]) is int and governance["worker_count"] >= 1
            and all(governance[key] is True for key in (
                "request_queue_registered", "worker_subscription_verified",
                "worker_heartbeat_verified"))
            and type(governance["worker_observed_at_unix"]) is int
            and current - MAX_AGE_SECONDS <= governance["worker_observed_at_unix"] <= current + FUTURE_SKEW_SECONDS
            and value["observed_at_unix"] - MAX_AGE_SECONDS <= governance["worker_observed_at_unix"]
                <= value["observed_at_unix"] + FUTURE_SKEW_SECONDS
            and is_hash(governance["queue_config_sha256"])
            and is_hash(governance["worker_readback_sha256"]),
            "completed ERP native queue identity or freshness differs")
    return copy.deepcopy(value)


def observe(authority, *, challenge, v2_state, completion_source, recovery_source):
    """One fixed guest read. Its only transport is the reviewed root stdin route."""
    require(v2_state in {"active", "inactive"} and is_hash(challenge),
            "completed ERP observation requires an exact phase and challenge")
    require(hashlib.sha256(completion_source).hexdigest()
                == authority["completion_operator_sha256"]
            and hashlib.sha256(recovery_source).hexdigest()
                == authority["recovery_operator_sha256"],
            "completed ERP historical read-only source changed")
    module = types.ModuleType("orch21_completed_erp_historical_completion")
    module.__file__ = "<source-pinned-completion-readback>"
    exec(compile(completion_source, module.__file__, "exec"), module.__dict__)
    module.validate_request(authority["completion_request"])
    runtime = module.Runtime(authority["completion_request"], recovery_source)
    # The historical verify lane already defines this as read-only; no old
    # authorization is reused as a mutation lease.
    runtime.historical_verify = True
    basis = runtime.basis
    prior = runtime.prior

    def lineage():
        paths = {
            "operator": prior.OPERATOR_PATH, "guest_manifest": prior.MANIFEST_PATH,
            "stage_intent": prior.STAGE_PATH, "install_intent": prior.INSTALL_PATH,
            "recovery_intent": prior.RECOVERY_PATH, "completion_intent": module.INTENT_PATH,
        }
        return {key: hashlib.sha256(prior.regular(path)[0]).hexdigest()
                for key, path in paths.items()}

    with runtime.lock():
        runtime.bind_predecessor()
        runtime.completed()
        before = lineage()
        require(before == authority["baseline"]["lineage_sha256"],
                "completed ERP original guest journal changed")
        basis.no_original_process()
        roles, retained = basis.containers(final=True)
        unit_hashes = {}
        unit_files = {}
        for unit in prior.UNITS:
            raw, info = prior.regular(basis.op.STAGE_UNIT_DIR / unit, modes=(0o644,), limit=32768)
            original, _ = prior.regular(prior.PREFIX + unit + ".preimage", limit=32768)
            require(hashlib.sha256(original).hexdigest()
                        == basis.plan["legacy_channel"]["unit_preimages"][unit]
                    and hashlib.sha256(raw).hexdigest() == basis.stage_intent["unit_sha256"][unit]
                    and raw == basis.op._stage_render_unit(
                        unit, original, basis.manifest["containers"]["backend"]["id"],
                        module.NEW_IDS["backend"]) and info.st_gid == 0,
                    "completed ERP legacy unit source changed")
            state = basis.unit_state(unit)
            require(state["ActiveState"] == "active" and state["SubState"] == "running"
                    and state["MainPID"].isdigit() and int(state["MainPID"]) > 0,
                    "completed ERP legacy unit is not running")
            unit_hashes[unit] = hashlib.sha256(raw).hexdigest()
            unit_files[unit] = (raw, info)
        basis.op._stage_supervisor_readback(unit_files)
        v2 = basis.unit_state(prior.V2)
        require(v2["ActiveState"] == v2_state
                and v2["SubState"] == ("running" if v2_state == "active" else "dead")
                and (v2["MainPID"].isdigit() and int(v2["MainPID"]) > 0
                     if v2_state == "active" else v2["MainPID"] == "0"),
                "completed ERP v2 service differs from the requested release phase")
        basis.op.runtime_read(basis.manifest, prior.MANIFEST_SHA, prior.OPERATOR_SHA)
        basis.guard_and_files(corrected=True)
        configs = basis.configs(final=True)
        native = basis.guard_proof()
        metadata, source = basis.metadata_and_source(final=True)
        identity, governance = basis.http_and_governance()
        runtime.bind_predecessor()
        runtime.completed()
        require(lineage() == before, "completed ERP journals changed during readback")
        baseline = {
            "container_roles": roles, "image_roles": basis.images,
            "retained_original_app_containers": retained,
            "metadata_preservation": metadata, "source_inventory": source,
            "native_runtime": native, "site_config_sha256": configs,
            "legacy_unit_files_sha256": unit_hashes,
            "guard_backup": dict(prior.GUARD_BACKUP), "lineage_sha256": before,
        }
        require(canonical(baseline) == canonical(authority["baseline"]),
                "completed ERP live state differs from signed baseline")
        observation = {
            "schema": OBSERVATION_SCHEMA, "release_id": authority["release_id"],
            "challenge": challenge, "observed_at_unix": int(time.time()),
            "baseline_sha256": digest(baseline), "baseline": baseline,
            "v2_state": v2_state, "read_only": True, "journals_unchanged": True,
            "mutation_performed": False, "erp_stage_retained": True,
            "liveness": {"authenticated_identity": identity, "native_governance": governance},
        }
        return validate_observation(observation, authority, challenge=challenge, v2_state=v2_state)
