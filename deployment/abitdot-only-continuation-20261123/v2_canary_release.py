"""Distinct signed canary preparation and acceptance for the private v2 route.

The original release gate remains strict. This module permits only a bounded
enrollment policy before real job receipts can exist. Execution has a second
signed permit and approval; acceptance requires the actual signed Dot, MCP,
native-result and no-successor evidence. No receipt, native event, Task,
invocation, signing key, or provider request is synthesized here.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
import time

STATIC_ROLES = (
    "operator_recovery", "backup", "independent_review", "azure_ci",
    "namespace_canary", "erp_dependencies", "erp_channel_client", "qa",
)
ACTUAL_ROLES = ("dot_scope", "mcp_action")
PHASES = ("enrollment", "execution", "acceptance", "rollback")
MAX_APPROVAL_SECONDS = 3600


def _need(rc, condition, reason):
    if not condition:
        raise rc.ReleaseBlocked("signed v2 canary: " + reason)


def _path(directory, manifest, phase, suffix):
    return directory / (manifest["release_id"] + ".v2-canary-" + phase + suffix)


def policy(rc, manifest, source_root):
    """Load only the source-pinned, side-effect-free permit verifier."""
    plan = rc.verify_v2_release_plan(manifest)
    repo = source_root.resolve(strict=True).parents[1]
    path = rc._safe_release_path(repo, rc.V2_SOURCE_PATHS["core_canary_policy"])
    expected = plan["source_sha256"]["core_canary_policy"]
    raw = rc._read_regular(path, 131072)
    _need(rc, rc.sha256_bytes(raw) == expected, "policy source changed")
    name = "orch21_verified_canary_policy_" + expected
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, path)
        _need(rc, spec is not None and spec.loader is not None, "policy loader unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            # Execute exactly the bytes already checked, never a cached .pyc.
            exec(compile(raw, str(path), "exec"), module.__dict__)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    _need(rc, rc.sha256_file(path) == expected
          and Path(module.__file__) == path, "policy changed during load")
    by_path = {relative.removeprefix("backend/"): label
               for label, relative in rc.V2_SOURCE_PATHS.items()
               if relative.startswith("backend/")}
    _need(rc, set(module.RUNTIME_FILES) <= set(by_path),
          "enforcement source inventory is incomplete")
    runtime_files = {}
    for relative in module.RUNTIME_FILES:
        label = by_path[relative]
        source = rc._safe_release_path(repo, rc.V2_SOURCE_PATHS[label])
        actual = rc._v2_regular_sha256(source)
        _need(rc, actual == plan["source_sha256"][label],
              "enforcement source differs: " + label)
        runtime_files[relative] = actual
    core = plan["core"]
    _need(rc, module.APPROVED_OWNER_ID == core["owner_id"]
          and module.APPROVED_PROJECT_ID == core["event_project_id"]
          and module.APPROVED_TARGET_ID == core["target_id"]
          and module.APPROVED_ROUTE_EPOCH == core["route_epoch"]
          and module.PUBLIC_KEY_SHA256 ==
              rc.APPROVED_RECEIPT_KEY_SHA256["release_approval"],
          "policy owner/project/target/epoch or approval key differs")
    return module, runtime_files


def _signed(rc, path, trust_dir, kind, manifest, digest, commit):
    receipt, envelope_sha = rc.verify_signed_receipt(
        path, rc._trusted_key(trust_dir, kind), kind=kind,
        manifest_sha256=digest, commit=commit, include_envelope_sha256=True)
    _need(rc, receipt.get("release_id") == manifest["release_id"],
          "receipt release ID differs: " + path.name)
    return receipt, envelope_sha


def _permit(rc, directory, trust_dir, manifest, digest, commit,
            module, runtime_files, phase, at):
    raw = rc._read_regular(_path(directory, manifest, phase, "-permit.json"), 32768)
    key = rc._read_regular(rc._trusted_key(trust_dir, "release_approval"), 8192)
    try:
        value = module.verify_permit_bytes(
            raw, key, runtime_files=runtime_files, now=at,
            expected_release_id=manifest["release_id"],
            expected_source_commit=commit, expected_manifest_sha256=digest)
    except (ValueError, TypeError, RuntimeError) as error:
        raise rc.ReleaseBlocked("signed v2 canary permit is invalid: " + str(error)) from error
    _need(rc, value.phase == phase, "permit purpose differs from phase")
    return value, raw, key


def _approval(rc, directory, trust_dir, manifest, digest, commit, phase, *,
              evidence, permit_sha256, previous_approval_sha256,
              activation_journal_sha256, phase_journals, at):
    receipt, envelope_sha = _signed(
        rc, _path(directory, manifest, phase, "-approval.json"), trust_dir,
        "release_approval", manifest, digest, commit)
    expected = {
        "schema", "kind", "status", "manifest_sha256", "commit", "release_id",
        "attestation_type", "purpose", "approved_by", "approved_at_unix",
        "expires_at_unix", "signoff_mode", "delegation_source_sha256",
        "independent_human_review_claimed", "evidence_envelope_sha256",
        "permit_sha256", "previous_approval_sha256", "activation_journal_sha256",
        "phase_journal_sha256", "original_request_replayed",
    }
    rc.verify_v2_signoff_receipt(
        "release_approval", receipt,
        rc._v2_signoff_policy(manifest, manifest["owner_route_v2"]["source_sha256"]))
    _need(rc, set(receipt) == expected
          and receipt["attestation_type"] == "v2_canary_" + phase + "_approval"
          and receipt["purpose"] == "abit.owner-route.canary." + phase + "-approval.v1"
          and receipt["evidence_envelope_sha256"] == evidence
          and receipt["permit_sha256"] == permit_sha256
          and receipt["previous_approval_sha256"] == previous_approval_sha256
          and receipt["activation_journal_sha256"] == activation_journal_sha256
          and receipt["phase_journal_sha256"] == phase_journals
          and receipt["original_request_replayed"] is False,
          phase + " approval does not bind its exact prior evidence")
    issued, expires = receipt["approved_at_unix"], receipt["expires_at_unix"]
    _need(rc, type(issued) is int and type(expires) is int and type(at) is int
          and 0 < issued <= at < expires
          and 0 < expires - issued <= MAX_APPROVAL_SECONDS,
          phase + " approval is expired or not current at its original phase")
    return receipt, envelope_sha


def _journal_entries(rc, directory, manifest, digest, commit, phase):
    path = _path(directory, manifest, phase, ".journal.jsonl")
    raw = rc._read_release_journal(path)
    try:
        rows = [json.loads(line, object_pairs_hook=rc._unique_object)
                for line in raw.splitlines()]
    except (ValueError, UnicodeError):
        raise rc.ReleaseBlocked("signed v2 canary phase journal is invalid") from None
    _need(rc, len(rows) == 5 and all(type(row) is dict for row in rows),
          "phase journal is incomplete or uncertain")
    previous = 0
    for row in rows:
        instant = row.get("at_ns")
        _need(rc, type(instant) is int and previous < instant <= time.time_ns() + 30_000_000_000,
              "phase journal time is invalid")
        previous = instant
    _need(rc, {key: value for key, value in rows[0].items() if key != "at_ns"} == {
        "phase": "opened", "manifest_sha256": digest,
        "commit": commit, "release_id": manifest["release_id"],
    }, "phase journal release identity differs")
    return rows, rc.sha256_bytes(raw)


def _runtime_identity(module, manifest, digest, commit, runtime_files):
    return {
        "schema_version": 1, "policy_version": module.POLICY_VERSION,
        "release_id": manifest["release_id"], "source_commit": commit,
        "manifest_sha256": digest,
        "enforcement_sha256": module.digest(runtime_files),
        "runtime_root": str(module.APPROVED_RUNTIME_ROOT),
    }


def _policy_state(rc, context, permit):
    module = context["policy"]
    identity = _runtime_identity(
        module, context["manifest"], context["digest"], context["commit"],
        context["runtime_files"])
    return {
        "phase": permit.phase, "permit_sha256": permit.envelope_sha256,
        "runtime_identity_sha256": rc.sha256_bytes(module.canonical(identity) + b"\n"),
        "public_key_sha256": module.PUBLIC_KEY_SHA256,
        "enforcement_sha256": permit.enforcement_sha256,
        "runtime_files": context["runtime_files"],
    }


def _install_intent(rc, context, permit, previous):
    state = _policy_state(rc, context, permit)
    return {
        "schema": "abit.orch21.canary-permit-install-intent.v1",
        "release_id": context["manifest"]["release_id"],
        "manifest_sha256": context["digest"], "commit": context["commit"],
        "phase": permit.phase, "permit_sha256": permit.envelope_sha256,
        "expected_previous_sha256": previous,
        "runtime_identity_sha256": state["runtime_identity_sha256"],
        "enforcement_sha256": permit.enforcement_sha256,
        "original_request_replayed": False,
    }


def _phase_fields(rc, context, permit, approval_sha, previous, activation_sha):
    intent = _install_intent(rc, context, permit, previous)
    intent_sha = rc.sha256_bytes(rc.canonical_json(intent) + b"\n")
    state = {**_policy_state(rc, context, permit), "install_intent_sha256": intent_sha}
    return [
        ("canary_authorized", {
            "approval_sha256": approval_sha,
            "permit_sha256": permit.envelope_sha256,
            "previous_permit_sha256": previous,
            "activation_journal_sha256": activation_sha,
        }),
        ("canary_install_intent", {
            "permit_sha256": permit.envelope_sha256,
            "expected_previous_sha256": previous,
        }),
        ("canary_install_verified", {
            "policy_state_sha256": rc.sha256_bytes(rc.canonical_json(state)),
            "install_intent_sha256": intent_sha,
        }),
        ("canary_phase_ready", {"phase_name": permit.phase}),
    ]


def _verify_phase_journal(rc, context, rows, permit, approval, approval_sha,
                          previous, activation_sha):
    expected = _phase_fields(rc, context, permit, approval_sha, previous, activation_sha)
    for row, (phase, details) in zip(rows[1:], expected):
        _need(rc, {key: value for key, value in row.items() if key != "at_ns"}
              == {"phase": phase, **details}, "phase journal outcome differs")
    opened, closed = rows[0]["at_ns"] // 1_000_000_000, rows[-1]["at_ns"] // 1_000_000_000
    value = permit.data
    _need(rc, value["issued_at"] <= opened <= closed < value["expires_at"]
          and approval["approved_at_unix"] <= opened <= closed < approval["expires_at_unix"],
          "phase completed outside signed permit or approval lifetime")
    expected_intent = _install_intent(rc, context, permit, previous)
    raw = rc._read_release_journal(_path(
        context["receipts_dir"], context["manifest"], permit.phase, ".install-intent.json"))
    _need(rc, raw == rc.canonical_json(expected_intent) + b"\n",
          "original install intent is missing or changed")


def _activation(rc, context, operator, enrollment, approval):
    manifest, directory = context["manifest"], context["receipts_dir"]
    path = directory / (manifest["release_id"] + ".v2-activation.journal.jsonl")
    actual = rc.verify_v2_activation_journal(
        path, directory, context["trust_dir"], manifest, context["digest"],
        context["commit"], operator)
    rows = [json.loads(line, object_pairs_hook=rc._unique_object)
            for line in rc._read_release_journal(path).splitlines()]
    first, last = rows[0]["at_ns"] // 1_000_000_000, rows[-1]["at_ns"] // 1_000_000_000
    _need(rc, enrollment.data["issued_at"] <= first <= last < enrollment.data["expires_at"]
          and approval["approved_at_unix"] <= first <= last < approval["expires_at_unix"],
          "route activation was outside its signed enrollment authority")
    return actual, first


def _enrollment_readback(rc, context, enrollment, execution, activation_sha, approval_sha, at):
    """This is new current Task evidence; the original zero-Task proof is retained."""
    manifest, directory = context["manifest"], context["receipts_dir"]
    receipt, envelope_sha = _signed(
        rc, directory / "v2_canary_enrollment.json", context["trust_dir"],
        "erp_readback", manifest, context["digest"], context["commit"])
    core = manifest["owner_route_v2"]["core"]
    task = execution.data["task"]
    transition = enrollment.data["transition"]
    _need(rc, task["task_id"] == transition["inert_task"]["task_id"]
          and execution.data["transition"]["srs_sha256"] == transition["srs_sha256"],
          "execution substituted the enrolled Task or independent SRS snapshot")
    route_install = context["required"]["erp_dependencies"]["owner_route_v2_readback"][
        "event_install"]["route_install_readback_sha256"]
    expected = {
        "attestation_type": "v2_canary_enrollment",
        "owner_id": core["owner_id"], "target_id": core["target_id"],
        "project_id": core["event_project_id"], "route_epoch": core["route_epoch"],
        "activation_journal_sha256": activation_sha,
        "activation_approval_sha256": approval_sha,
        "enrollment_permit_sha256": enrollment.envelope_sha256,
        "event_route_install_readback_sha256": route_install,
        "task": task, "srs_sha256": transition["srs_sha256"], "project_task_count": 1,
        "task_creation_count": 0, "original_invocation_count": 0,
        "provider_request_count": 0, "successor_count": 0,
        "task_adoption_verified": True, "native_event_verified": True,
        "first_event_project_pin_verified": True,
        "old_project_unchanged": True, "original_request_replayed": False,
    }
    _need(rc, all(type(receipt.get(key)) is type(value) and receipt[key] == value
                  for key, value in expected.items()),
          "enrollment readback lacks one actual adopted Task and zero executions")
    observed = receipt.get("observed_at_unix")
    _need(rc, type(observed) is int and -30 <= at - observed <= 300,
          "enrollment/adoption readback is stale")
    actual_event = receipt.get("enrollment_event")
    _need(rc, type(actual_event) is dict and set(actual_event) == {"event_id", "sha256"}
          and type(actual_event["event_id"]) is str
          and re.fullmatch(r"erp-[a-f0-9]{64}", actual_event["event_id"])
          and rc._v2_hash(actual_event["sha256"]),
          "actual enrolled native event is missing")
    _need(rc, rc._v2_hash(receipt.get("enrollment_pin_readback_sha256")),
          "native enrollment baseline pin readback is missing")
    if enrollment.data.get("event") is not None:
        _need(rc, actual_event == enrollment.data["event"], "enrolled event differs from permit")
    return receipt, envelope_sha


def evidence(rc, manifest, digest, receipts_dir, trust_dir, source_root, commit, *, phase):
    """Verify a complete phase; omission alone can never authorize activation."""
    _need(rc, phase in PHASES, "unknown phase")
    module, runtime_files = policy(rc, manifest, source_root)
    context = {
        "manifest": manifest, "digest": digest, "commit": commit,
        "receipts_dir": receipts_dir, "trust_dir": trust_dir,
        "policy": module, "runtime_files": runtime_files,
        "source_root": source_root, "phase": phase,
    }
    kinds = STATIC_ROLES + (ACTUAL_ROLES if phase == "acceptance" else ())
    required, blockers = rc._verify_receipt_set(
        manifest, digest, receipts_dir, trust_dir, commit, kinds=kinds)
    _need(rc, not blockers, "; ".join(blockers))
    hashes = {}
    for kind in kinds:
        again, envelope_sha = _signed(
            rc, receipts_dir / (kind + ".json"), trust_dir, kind, manifest, digest, commit)
        _need(rc, again == required[kind], "signed role changed during verification")
        hashes[kind] = envelope_sha
    context["required"] = required
    context["evidence_sha256"] = hashes
    now = int(time.time())
    if phase == "enrollment":
        enrollment_time, enrollment_rows, enrollment_sha = now, None, None
    else:
        enrollment_rows, enrollment_sha = _journal_entries(
            rc, receipts_dir, manifest, digest, commit, "enrollment")
        enrollment_time = enrollment_rows[0]["at_ns"] // 1_000_000_000
    enrollment, enrollment_raw, key = _permit(
        rc, receipts_dir, trust_dir, manifest, digest, commit,
        module, runtime_files, "enrollment", enrollment_time)
    activation_approval, activation_approval_sha = _approval(
        rc, receipts_dir, trust_dir, manifest, digest, commit, "enrollment",
        evidence={kind: hashes[kind] for kind in STATIC_ROLES},
        permit_sha256=enrollment.envelope_sha256,
        previous_approval_sha256=None, activation_journal_sha256=None,
        phase_journals={}, at=enrollment_time)
    context.update(
        enrollment=enrollment, enrollment_raw=enrollment_raw, public_key_bytes=key,
        activation_approval=activation_approval, activation_approval_sha256=activation_approval_sha,
        enrollment_journal_sha256=enrollment_sha, readback_at_unix=enrollment_time)
    if phase == "enrollment":
        context.update(permit=enrollment, permit_raw=enrollment_raw,
                       approval=activation_approval, approval_sha256=activation_approval_sha,
                       previous_permit_sha256=None, activation_journal_sha256=None)
    else:
        _verify_phase_journal(
            rc, context, enrollment_rows, enrollment, activation_approval,
            activation_approval_sha, None, None)
        activation_sha, activated_at = _activation(
            rc, context, required["operator_recovery"], enrollment, activation_approval)
        _need(rc, enrollment_rows[-1]["at_ns"] // 1_000_000_000 <= activated_at,
              "route activated before enrollment policy was installed")
        context.update(activation_journal_sha256=activation_sha, readback_at_unix=activated_at)
        if phase == "rollback":
            context.update(permit=enrollment, permit_raw=enrollment_raw,
                           approval=activation_approval, approval_sha256=activation_approval_sha)
        else:
            if phase == "execution":
                execution_rows, execution_sha, execution_time = None, None, now
            else:
                execution_rows, execution_sha = _journal_entries(
                    rc, receipts_dir, manifest, digest, commit, "execution")
                execution_time = execution_rows[0]["at_ns"] // 1_000_000_000
            execution, execution_raw, _ = _permit(
                rc, receipts_dir, trust_dir, manifest, digest, commit,
                module, runtime_files, "execution", execution_time)
            readback, readback_sha = _enrollment_readback(
                rc, context, enrollment, execution, activation_sha, activation_approval_sha,
                execution_time)
            execution_evidence = {kind: hashes[kind] for kind in STATIC_ROLES}
            execution_evidence["v2_canary_enrollment"] = readback_sha
            execution_approval, execution_approval_sha = _approval(
                rc, receipts_dir, trust_dir, manifest, digest, commit, "execution",
                evidence=execution_evidence, permit_sha256=execution.envelope_sha256,
                previous_approval_sha256=activation_approval_sha,
                activation_journal_sha256=activation_sha,
                phase_journals={"enrollment": enrollment_sha}, at=execution_time)
            context.update(
                permit=execution, permit_raw=execution_raw, approval=execution_approval,
                approval_sha256=execution_approval_sha,
                previous_permit_sha256=enrollment.envelope_sha256,
                execution_approval_sha256=execution_approval_sha,
                execution_journal_sha256=execution_sha,
                enrollment_readback=readback, execution_time=execution_time)
            if phase == "acceptance":
                _verify_phase_journal(
                    rc, context, execution_rows, execution, execution_approval,
                    execution_approval_sha, enrollment.envelope_sha256, activation_sha)
                _need(rc, execution_rows[0]["at_ns"] // 1_000_000_000 >= activated_at,
                      "execution preceded acknowledged route activation")
                accepted = dict(hashes)
                accepted["v2_canary_enrollment"] = readback_sha
                for filename, role in (("operator_deployment", "operator_recovery"),
                                       ("erp_readback", "erp_readback"), ("successor", "successor")):
                    receipt, envelope_sha = _signed(
                        rc, receipts_dir / (filename + ".json"), trust_dir, role,
                        manifest, digest, commit)
                    accepted[filename] = envelope_sha
                    context[filename] = receipt
                final, final_sha = _approval(
                    rc, receipts_dir, trust_dir, manifest, digest, commit, "acceptance",
                    evidence=accepted, permit_sha256=execution.envelope_sha256,
                    previous_approval_sha256=execution_approval_sha,
                    activation_journal_sha256=activation_sha,
                    phase_journals={"enrollment": enrollment_sha, "execution": execution_sha}, at=now)
                context.update(final_approval=final, final_approval_sha256=final_sha)
    at = context["readback_at_unix"]
    rc.verify_v2_release_readbacks(required, manifest, observed_at_unix=at)
    rc.verify_erp_governance_worker_freshness(required["erp_dependencies"], now_unix=at)
    rc._v2_completed_erp_baseline(
        required["erp_dependencies"], manifest, require_fresh=True, now_unix=at)
    return context


def verify_live_policy(rc, context, actions, *, historical=False):
    permit = context["permit"]
    at = context.get("execution_time") if historical else None
    observed = actions.read_canary_policy(observed_at_unix=at)
    _need(rc, observed == _policy_state(rc, context, permit),
          "live policy, enforcement code or immutable runtime identity differs")
    return observed


def install_phase(rc, context, actions):
    """A separate exclusive journal preserves the exact authority for each install."""
    phase = context["phase"]
    _need(rc, phase in ("enrollment", "execution"), "phase cannot install a policy")
    manifest, digest, commit = context["manifest"], context["digest"], context["commit"]
    plan = rc.verify_v2_release_plan(manifest)
    expected_state = "held" if phase == "enrollment" else "enabled"
    expected_epoch = plan["core"]["held_route_epoch"] if phase == "enrollment" else plan["core"]["route_epoch"]
    _need(rc, rc._v2_route_row(actions.read_owner_route(), plan["core"], expected_state, expected_epoch),
          "route is not at its required phase")
    if phase == "execution":
        original = actions.read_canary_event(
            context["enrollment_raw"],
            observed_at_unix=context["enrollment"].data["issued_at"])
        _need(rc, original == {
            "phase": "enrollment",
            "permit_sha256": context["enrollment"].envelope_sha256,
            **context["enrollment_readback"]["enrollment_event"],
            "readback_sha256": context["enrollment_readback"]["enrollment_pin_readback_sha256"],
            "srs_sha256": context["enrollment"].data["transition"]["srs_sha256"],
            "task_id": context["enrollment"].data["transition"]["inert_task"]["task_id"],
        }, "live enrollment pin differs from actual signed adoption evidence")
        previous = dict(context, permit=context["enrollment"])
        # An expired enrollment permit cannot execute work, but remains the exact CAS preimage.
        at = context["enrollment"].data["issued_at"]
        observed = actions.read_canary_policy(observed_at_unix=at)
        _need(rc, observed == _policy_state(rc, previous, context["enrollment"]),
              "execution policy does not replace its original enrolled preimage")
    fields = _phase_fields(
        rc, context, context["permit"], context["approval_sha256"],
        context["previous_permit_sha256"], context["activation_journal_sha256"])
    journal = rc.ReleaseJournal(
        _path(context["receipts_dir"], manifest, phase, ".journal.jsonl"),
        digest, commit, manifest["release_id"])
    try:
        for name, details in fields[:2]:
            journal.record(name, **details)
        observed = actions.install_canary_policy(
            context["permit_raw"], expected_previous_sha256=context["previous_permit_sha256"])
        expected = _policy_state(rc, context, context["permit"])
        expected["install_intent_sha256"] = fields[2][1]["install_intent_sha256"]
        _need(rc, observed == expected, "installed phase is not the exact reviewed permit")
        verify_live_policy(rc, context, actions)
        for name, details in fields[2:]:
            journal.record(name, **details)
    except Exception as error:
        journal.record("held_for_operator_reconciliation", reason=type(error).__name__)
        raise rc.ReleaseBlocked(
            "canary policy outcome requires original-intent reconciliation; no retry: "
            + str(journal.path)) from error
    finally:
        journal.close()
    return {"phase": phase, "permit_sha256": context["permit"].envelope_sha256,
            "journal": str(journal.path), "acceptance_pending": True}


def verify_actual_acceptance(rc, context, actions):
    """Require real result identity and read-only effects inside the execution lease."""
    required, erp = context["required"], context["erp_readback"]
    permit = context["permit"]
    task = permit.data["task"]
    execution_sha = permit.envelope_sha256
    _need(rc, required["dot_scope"]["invocation_id"] == task["invocation_id"]
          and required["mcp_action"]["invocation_id"] == task["invocation_id"]
          and erp.get("invocation_id") == task["invocation_id"],
          "actual original invocation differs from adopted Task permit")
    for name, receipt in (("dot_scope", required["dot_scope"]),
                          ("mcp_action", required["mcp_action"]), ("erp_readback", erp)):
        _need(rc, receipt.get("canary_permit_sha256") == execution_sha
              and receipt.get("task_id") == task["task_id"]
              and receipt.get("task_revision") == task["task_revision"]
              and receipt.get("work_packet_sha256") == task["work_packet_sha256"]
              and receipt.get("canary_enforcement_sha256") == permit.enforcement_sha256,
              name + " lacks actual Task/packet/permit binding")
        instant = receipt.get("admitted_at_unix" if name == "dot_scope" else "completed_at_unix")
        _need(rc, type(instant) is int
              and permit.data["issued_at"] <= instant < permit.data["expires_at"]
              and instant >= context["execution_time"],
              name + " occurred outside the approved execution lease")
    _need(rc, required["mcp_action"].get("operation") in ("context.read", "context.confirm")
          and erp.get("operation") in ("context.read", "context.confirm")
          and erp.get("outcome") == "continue"
          and erp.get("external_write_count") == 0
          and type(erp.get("external_write_count")) is int
          and erp.get("successor_count") == 0 and type(erp.get("successor_count")) is int
          and erp.get("original_invocation_count") == 1
          and type(erp.get("original_invocation_count")) is int
          and erp.get("enrollment_event") == context["enrollment_readback"]["enrollment_event"],
          "actual canary result exceeds its read-only one-original scope")
    actual_event = erp.get("execution_event")
    _need(rc, type(actual_event) is dict and set(actual_event) == {"event_id", "sha256"}
          and type(actual_event["event_id"]) is str
          and re.fullmatch(r"erp-[a-f0-9]{64}", actual_event["event_id"])
          and rc._v2_hash(actual_event["sha256"])
          and rc._v2_hash(erp.get("execution_pin_readback_sha256"))
          and actual_event["event_id"] != erp["enrollment_event"]["event_id"],
          "actual original Start event/pin is missing")
    for phase, original_permit, raw, event, baseline_sha in (
            ("enrollment", context["enrollment"], context["enrollment_raw"],
             erp["enrollment_event"], context["enrollment_readback"]["enrollment_pin_readback_sha256"]),
            ("execution", permit, context["permit_raw"], actual_event,
             erp["execution_pin_readback_sha256"])):
        pin = actions.read_canary_event(raw, observed_at_unix=original_permit.data["issued_at"])
        _need(rc, pin == {"phase": phase, "permit_sha256": original_permit.envelope_sha256,
                         **event, "readback_sha256": baseline_sha,
                         "srs_sha256": context["enrollment"].data["transition"]["srs_sha256"],
                         "task_id": task["task_id"]},
              "live original " + phase + " native event differs from signed result")
    successor = context["successor"]
    _need(rc, successor.get("status") == "idle_verified"
          and successor.get("idle_reason") == "bounded_canary_no_successor"
          and successor.get("canary_permit_sha256") == execution_sha
          and successor.get("invocation_id") == task["invocation_id"],
          "successor proof does not preserve the bounded canary")
    verify_live_policy(rc, context, actions, historical=True)
