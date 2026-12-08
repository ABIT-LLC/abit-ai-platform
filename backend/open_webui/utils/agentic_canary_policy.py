"""Signed, source-bound limits for the separate owner-route canary.

Import is side-effect free. A permit limits existing native authority; it never
creates a Task, invocation, route, key, session, or provider request. V1 callers
are unaffected. Receipt reads remain available when new effects are held.
"""
from __future__ import annotations

import base64
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time

POLICY_VERSION = "owner-route-canary.v1"
ENROLLMENT_PURPOSE = "abit.owner-route.canary.enrollment.v1"
EXECUTION_PURPOSE = "abit.owner-route.canary.execution.v1"
PERMIT_PATH = Path("/srv/abit-dev-linux/abit-ai/data/owner-route-v2/canary-permit.json")
PUBLIC_KEY_PATH = PERMIT_PATH.parent / "release-approval-public.pem"
RUNTIME_IDENTITY_PATH = PERMIT_PATH.parent / "canary-runtime-identity.json"
PUBLIC_KEY_SHA256 = "47faa6ae87933e92f41886e1241b320de1b04f1049a53084c96e3be6e1506ac5"
APPROVED_RUNTIME_ROOT = Path("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime")
APPROVED_OWNER_UID = 999
APPROVED_OWNER_ID = "03519eef-e01d-4c45-8e07-266b35d0ac91"
APPROVED_PROJECT_ID = "PROJ-0203"
APPROVED_TARGET_ID = "E28408DAF224F95B58BB722955E18119"
APPROVED_ROUTE_EPOCH = 2
APPROVED_ACTOR = "mimran@abitcons.com"
RUNTIME_FILES = (
    "open_webui/owner_route_only.py",
    "open_webui/routers/agentic_owner_gateway.py",
    "open_webui/utils/agentic_canary_policy.py",
    "open_webui/utils/agentic_governance.py",
    "open_webui/utils/agentic_owner_worker.py",
    "open_webui/utils/agentic_events.py",
    "open_webui/utils/agentic_executor.py",
    "open_webui/utils/agentic_gateway_sessions.py",
    "open_webui/utils/agentic_gateway_operations.py",
    "open_webui/utils/agentic_erp_channel.py",
    "open_webui/utils/agentic_erp_runtime.py",
    "open_webui/utils/agentic_bridge.py",
    "open_webui/utils/agentic_relay_scope.py",
    "open_webui/utils/agentic_relay_scope_v2.py",
    "open_webui/utils/agentic_control_intents.py",
    "open_webui/utils/agentic_onboarding.py",
    "open_webui/utils/agentic_contracts/validator.py",
)
READ_OPERATIONS = ("context.confirm", "context.read")
MAX_PERMIT_SECONDS = 3600
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,159}\Z")
_EVENT = re.compile(r"erp-[a-f0-9]{64}\Z")
_EVENT_SCOPE = ContextVar("abit_owner_canary_native_event", default=None)
_INGRESS_READBACK = ContextVar("abit_owner_canary_ingress_readback", default=None)
_PERMIT_FIELDS = {
    "schema_version", "policy_version", "purpose", "release_id", "source_commit",
    "manifest_sha256", "runtime_files", "enforcement_sha256", "owner_id",
    "project_id", "target_id", "route_epoch", "issued_at", "expires_at", "event",
    "task", "transition", "allowed_operations", "max_original_invocations", "allow_successors",
}
_TASK_FIELDS = {
    "task_id", "task_revision", "source_modified", "agent_id", "erp_user",
    "adoption_id", "work_packet_sha256", "content_sha256", "invocation_id",
}
_RESULT_FIELDS = {
    "schema_version", "invocation_id", "actor", "project_id", "task_id",
    "task_revision", "work_packet_digest", "outcome", "summary", "test_results",
    "evidence", "implementation_invocation_id", "implementation_agent_id", "defects",
}


class CanaryHeld(ValueError):
    """Stable, credential-free failure code for a denied new canary effect."""

    def __init__(self, code):
        self.code = code
        super().__init__("Owner v2 canary held: " + code)


def _need(condition, code):
    if not condition:
        raise CanaryHeld(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate_json_field")
        result[key] = value
    return result


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except CanaryHeld:
        raise
    except (ValueError, TypeError, UnicodeError):
        raise CanaryHeld("invalid_json") from None


@dataclass(frozen=True)
class Permit:
    payload_json: bytes
    envelope_sha256: str

    @property
    def data(self):
        # No mutable permit object is shared between authority checks.
        return json.loads(self.payload_json)

    @property
    def phase(self):
        return "enrollment" if self.data["purpose"] == ENROLLMENT_PURPOSE else "execution"

    @property
    def enforcement_sha256(self):
        return self.data["enforcement_sha256"]


def _erp_revision(value):
    _need(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?", value),
        "native_source_revision")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise CanaryHeld("native_source_revision") from None


def verify_permit_bytes(raw, public_key_bytes, *, runtime_files, now=None,
                        expected_release_id=None, expected_source_commit=None,
                        expected_manifest_sha256=None):
    """Pure verifier shared with the release controller; no filesystem or I/O."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    _need(isinstance(raw, bytes) and 0 < len(raw) <= 32768, "permit_size")
    _need(isinstance(public_key_bytes, bytes)
          and hashlib.sha256(public_key_bytes).hexdigest() == PUBLIC_KEY_SHA256,
          "release_public_key_changed")
    envelope = _json(raw)
    _need(type(envelope) is dict and set(envelope) == {"permit", "signature"},
          "permit_envelope")
    value = envelope["permit"]
    _need(type(value) is dict and set(value) == _PERMIT_FIELDS, "permit_fields")
    try:
        key = load_pem_public_key(public_key_bytes)
        _need(isinstance(key, Ed25519PublicKey), "release_public_key_type")
        signature = base64.b64decode(envelope["signature"], validate=True)
        _need(len(signature) == 64, "permit_signature")
        key.verify(signature, canonical(value))
    except CanaryHeld:
        raise
    except (InvalidSignature, ValueError, TypeError):
        raise CanaryHeld("permit_signature") from None
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["policy_version"] == POLICY_VERSION, "policy_version")
    _need(value["purpose"] in {ENROLLMENT_PURPOSE, EXECUTION_PURPOSE}, "permit_purpose")
    _need(isinstance(value["release_id"], str) and _ID.fullmatch(value["release_id"])
          and isinstance(value["source_commit"], str)
          and re.fullmatch(r"[a-f0-9]{40}", value["source_commit"])
          and isinstance(value["manifest_sha256"], str)
          and _HASH.fullmatch(value["manifest_sha256"]), "release_binding")
    for field, expected in (("release_id", expected_release_id),
                            ("source_commit", expected_source_commit),
                            ("manifest_sha256", expected_manifest_sha256)):
        _need(expected is None or value[field] == expected, "release_binding")
    _need(type(runtime_files) is dict and set(runtime_files) == set(RUNTIME_FILES)
          and all(isinstance(item, str) and _HASH.fullmatch(item)
                  for item in runtime_files.values())
          and value["runtime_files"] == runtime_files
          and value["enforcement_sha256"] == digest(runtime_files), "runtime_source_changed")
    _need(value["owner_id"] == APPROVED_OWNER_ID
          and value["project_id"] == APPROVED_PROJECT_ID
          and value["target_id"] == APPROVED_TARGET_ID
          and type(value["route_epoch"]) is int
          and value["route_epoch"] == APPROVED_ROUTE_EPOCH, "owner_route_binding")
    current = int(time.time()) if now is None else now
    _need(type(current) is int and type(value["issued_at"]) is int
          and type(value["expires_at"]) is int
          and 0 < value["issued_at"] <= current < value["expires_at"]
          and 0 < value["expires_at"] - value["issued_at"] <= MAX_PERMIT_SECONDS,
          "permit_expired_or_not_current")
    # The future native event ID is deliberately unknown. Only a genuine HMAC
    # delivery matching this exact transition may create its immutable pin.
    _need(value["event"] is None, "future_native_event_must_be_unassigned")
    enrollment = value["purpose"] == ENROLLMENT_PURPOSE
    transition = value["transition"]
    expected_fields = ({"actor", "project_revision", "srs_sha256", "inert_task"}
                       if enrollment else
                       {"actor", "project_revision", "command_id", "control_sequence", "srs_sha256"})
    _need(type(transition) is dict and set(transition) == expected_fields
          and transition["actor"] == APPROVED_ACTOR, "native_transition_binding")
    _erp_revision(transition["project_revision"])
    _need(isinstance(transition["srs_sha256"], str) and _HASH.fullmatch(transition["srs_sha256"]),
          "native_srs_binding")
    if enrollment:
        inert = transition["inert_task"]
        _need(isinstance(transition["srs_sha256"], str)
              and _HASH.fullmatch(transition["srs_sha256"])
              and type(inert) is dict
              and set(inert) == {"task_id", "task_revision", "source_modified"}
              and isinstance(inert["task_id"], str)
              and re.fullmatch(r"TASK-[0-9A-Za-z-]{1,60}", inert["task_id"])
              and isinstance(inert["task_revision"], str)
              and _HASH.fullmatch(inert["task_revision"]), "enrollment_baseline")
        _erp_revision(inert["source_modified"])
    else:
        _need(isinstance(transition["command_id"], str)
              and _ID.fullmatch(transition["command_id"])
              and type(transition["control_sequence"]) is int
              and 0 < transition["control_sequence"] < 2**53,
              "native_start_transition")
    _need(value["allow_successors"] is False, "successors_forbidden")
    _need(type(value["max_original_invocations"]) is int
          and value["max_original_invocations"] == (0 if enrollment else 1)
          and value["allowed_operations"] == ([] if enrollment else list(READ_OPERATIONS)),
          "canary_limits")
    task = value["task"]
    if enrollment:
        _need(task is None, "enrollment_has_execution_scope")
    else:
        _need(type(task) is dict and set(task) == _TASK_FIELDS, "task_binding")
        _need(isinstance(task["task_id"], str)
              and re.fullmatch(r"TASK-[0-9A-Za-z-]{1,60}", task["task_id"])
              and all(isinstance(task[key], str) and _HASH.fullmatch(task[key])
                      for key in ("task_revision", "work_packet_sha256", "content_sha256"))
              and all(isinstance(task[key], str) and _ID.fullmatch(task[key])
                      for key in ("agent_id", "adoption_id", "invocation_id"))
              and task["erp_user"] == "ai-projects@abitcons.com"
              and isinstance(task["source_modified"], str)
              and 1 <= len(task["source_modified"]) <= 100, "task_binding")
        expected = "agov-adoption-" + digest([
            value["project_id"], task["task_id"], task["task_revision"], task["adoption_id"],
        ])[:48]
        _need(task["invocation_id"] == expected, "native_invocation_identity")
    return Permit(canonical(value), hashlib.sha256(raw).hexdigest())


def verify_runtime_identity_bytes(raw, *, runtime_files):
    """Pure exact installed-release identity contract; custody is checked by its reader."""
    _need(isinstance(raw, bytes) and 0 < len(raw) <= 8192, "runtime_identity_size")
    value = _json(raw)
    _need(type(value) is dict and set(value) == {
        "schema_version", "policy_version", "release_id", "source_commit",
        "manifest_sha256", "enforcement_sha256", "runtime_root",
    }, "runtime_identity_fields")
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["policy_version"] == POLICY_VERSION
          and isinstance(value["release_id"], str) and _ID.fullmatch(value["release_id"])
          and isinstance(value["source_commit"], str)
          and re.fullmatch(r"[a-f0-9]{40}", value["source_commit"])
          and isinstance(value["manifest_sha256"], str) and _HASH.fullmatch(value["manifest_sha256"])
          and value["runtime_root"] == str(APPROVED_RUNTIME_ROOT)
          and type(runtime_files) is dict and set(runtime_files) == set(RUNTIME_FILES)
          and all(isinstance(item, str) and _HASH.fullmatch(item)
                  for item in runtime_files.values())
          and value["enforcement_sha256"] == digest(runtime_files),
          "runtime_identity_changed")
    return value


def _protected_bytes(path, *, owner, exact_mode=None, limit=1048576):
    _need(isinstance(path, Path) and path.is_absolute()
          and path.resolve(strict=True) == path, "protected_path_changed")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_uid == owner
              and before.st_nlink == 1 and not before.st_mode & 0o022
              and (exact_mode is None or stat.S_IMODE(before.st_mode) == exact_mode)
              and 0 < before.st_size <= limit, "protected_file_custody")
        chunks, left = [], limit + 1
        while left:
            chunk = os.read(fd, min(left, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(fd)
        live = path.lstat()
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns",
                  "st_uid", "st_mode", "st_nlink")
        _need(len(raw) == before.st_size
              and all(getattr(before, key) == getattr(after, key) == getattr(live, key)
                      for key in fields), "protected_file_changed_during_read")
        return raw
    finally:
        os.close(fd)


def installed_runtime_files():
    """Hash the fixed installed enforcement program; never follow a source override."""
    root = APPROVED_RUNTIME_ROOT
    _need(root.is_absolute() and root.resolve(strict=True) == root, "runtime_root_changed")
    result = {}
    for relative in RUNTIME_FILES:
        path = root / relative
        for parent in (root, *path.relative_to(root).parents):
            if parent == Path("."):
                continue
            directory = parent if parent.is_absolute() else root / parent
            info = directory.lstat()
            _need(stat.S_ISDIR(info.st_mode) and info.st_uid in {0, APPROVED_OWNER_UID}
                  and not info.st_mode & 0o022, "runtime_directory_custody")
        raw = _protected_bytes(path, owner=APPROVED_OWNER_UID)
        module = sys.modules.get(relative.removesuffix(".py").replace("/", "."))
        if module is not None:
            _need(Path(getattr(module, "__file__", "")).resolve(strict=True) == path,
                  "imported_runtime_changed")
        result[relative] = hashlib.sha256(raw).hexdigest()
    return result


def is_private():
    return os.getenv("ABIT_CORE_STARTUP_PROFILE") == "owner_route_only"


def require_policy():
    """Fresh signed permit plus actual installed source; no caller-selected path."""
    try:
        _need(is_private(), "private_profile_required")
        directory = PERMIT_PATH.parent
        _need(directory.resolve(strict=True) == directory, "permit_directory_changed")
        info = directory.lstat()
        _need(stat.S_ISDIR(info.st_mode) and info.st_uid == APPROVED_OWNER_UID
              and stat.S_IMODE(info.st_mode) == 0o700, "permit_directory_custody")
        key = _protected_bytes(PUBLIC_KEY_PATH, owner=0, exact_mode=0o444, limit=8192)
        raw = _protected_bytes(PERMIT_PATH, owner=0, exact_mode=0o444, limit=32768)
        runtime = installed_runtime_files()
        identity = verify_runtime_identity_bytes(
            _protected_bytes(RUNTIME_IDENTITY_PATH, owner=0, exact_mode=0o444, limit=8192),
            runtime_files=runtime)
        return verify_permit_bytes(
            raw, key, runtime_files=runtime, expected_release_id=identity["release_id"],
            expected_source_commit=identity["source_commit"],
            expected_manifest_sha256=identity["manifest_sha256"])
    except CanaryHeld:
        raise
    except (OSError, ValueError, RuntimeError):
        raise CanaryHeld("permit_or_runtime_unavailable") from None


def policy_status():
    """Read-only, credential-free status; never admit an event or invocation."""
    try:
        permit = require_policy()
        return {"held": False, "error_code": None, "phase": permit.phase,
                "permit_sha256": permit.envelope_sha256,
                "enforcement_sha256": permit.enforcement_sha256}
    except CanaryHeld as error:
        return {"held": True, "error_code": error.code, "phase": None,
                "permit_sha256": None, "enforcement_sha256": None}


@contextmanager
def _private_db():
    from open_webui import owner_route_only
    path = owner_route_only.APPROVED_LEDGER_PATH
    _need(path.parent == PERMIT_PATH.parent and path.resolve(strict=True) == path,
          "private_ledger_changed")
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        yield db


def _route(db, permit):
    value = permit.data
    route = db.execute("SELECT * FROM owner_route WHERE owner=?", (value["owner_id"],)).fetchone()
    _need(route is not None and route["state"] == "enabled"
          and route["target_id"] == value["target_id"]
          and route["epoch"] == value["route_epoch"], "route_held_or_changed")


def _pin(db, phase):
    rows = db.execute(
        "SELECT payload,erp_project,actor FROM governance_event WHERE kind='owner_canary_event_pinned'"
    ).fetchall()
    _need(len(rows) <= 2, "additional_canary_event_forbidden")
    _need(all(row[1] == APPROVED_PROJECT_ID and row[2] == "signed-erp-v2" for row in rows),
          "native_event_pin_changed")
    pins = [_json(row[0]) for row in rows]
    _need(all(type(pin) is dict and set(pin) == {
        "phase", "permit_sha256", "event_id", "sha256", "readback_sha256", "srs_sha256", "task_id"
    } and pin["phase"] in {"enrollment", "execution"}
        and isinstance(pin["event_id"], str) and _EVENT.fullmatch(pin["event_id"])
        and all(isinstance(pin[key], str) and _HASH.fullmatch(pin[key])
                for key in ("permit_sha256", "sha256", "readback_sha256", "srs_sha256"))
        and isinstance(pin["task_id"], str)
        and re.fullmatch(r"TASK-[0-9A-Za-z-]{1,60}", pin["task_id"]) for pin in pins),
          "native_event_pin_changed")
    selected = [pin for pin in pins if pin["phase"] == phase]
    _need(len(selected) <= 1, "additional_canary_event_forbidden")
    return selected[0] if selected else None


def bound_events(db):
    """Read-only original pins for the source-pinned controller; no schema/init."""
    result = {}
    rows = db.execute("SELECT * FROM governance_inbox").fetchall()
    _need(len(rows) <= 2, "additional_canary_event_forbidden")
    for phase in ("enrollment", "execution"):
        pin = _pin(db, phase)
        if pin is None:
            continue
        found = [row for row in rows if row["event_id"] == pin["event_id"]]
        _need(len(found) == 1, "original_native_event_missing")
        row = found[0]
        event = _json(row["payload"])
        binding = event.get("route_binding") or {}
        _need(row["erp_project"] == event.get("project") == APPROVED_PROJECT_ID
              and row["payload_hash"] == digest(event) == pin["sha256"]
              and event.get("event_id") == pin["event_id"]
              and event.get("type") == ("project.changed" if phase == "enrollment" else "project.control")
              and binding.get("owner_id") == APPROVED_OWNER_ID
              and binding.get("project_id") == APPROVED_PROJECT_ID
              and binding.get("target_id") == APPROVED_TARGET_ID
              and binding.get("route_epoch") == APPROVED_ROUTE_EPOCH
              and row["state"] in {"pending", "processed"}, "original_native_event_changed")
        result[phase] = {key: pin[key] for key in
                         ("event_id", "sha256", "permit_sha256", "readback_sha256",
                          "srs_sha256", "task_id")}
        result[phase]["state"] = row["state"]
    _need(len(rows) == len(result), "unbound_native_event")
    return result


def bound_event(db, permit, *, processed=False, required=True):
    """Return the real persisted first event; never synthesize a future ID."""
    value = permit.data
    pin = _pin(db, permit.phase)
    if pin is None:
        _need(not required, "original_native_event_missing")
        return None
    _need(pin["permit_sha256"] == permit.envelope_sha256, "native_event_permit_changed")
    row = db.execute("SELECT * FROM governance_inbox WHERE event_id=?",
                     (pin["event_id"],)).fetchone()
    _need(row is not None and row["erp_project"] == value["project_id"]
          and row["payload_hash"] == pin["sha256"]
          and (not processed or row["state"] == "processed"), "original_native_event_missing")
    event = _json(row["payload"])
    _need(digest(event) == row["payload_hash"] and event.get("event_id") == pin["event_id"],
          "original_native_event_changed")
    _match_event(event, permit)
    return event


# Kept as a narrow internal alias for the guarded event processor.
_signed_event = bound_event


def _match_event(event, permit):
    value = permit.data
    transition = value["transition"]
    binding = event.get("route_binding") or {}
    _need(isinstance(event.get("event_id"), str) and _EVENT.fullmatch(event["event_id"])
          and event.get("project") == value["project_id"]
          and all(binding.get(key) == value[key] for key in
                  ("owner_id", "project_id", "target_id", "route_epoch")),
          "original_native_event_changed")
    if permit.phase == "enrollment":
        _need(event.get("type") == "project.changed" and event.get("task") == ""
              and event.get("payload") == {
                  "status": "Open", "enabled": True,
                  "pm_task_automation_enabled": True, "actor": transition["actor"]}
              and event.get("source_modified") == event.get("revision")
              and _erp_revision(event.get("revision"))
                  > _erp_revision(transition["project_revision"]), "enrollment_event_only")
    else:
        task = value["task"]
        _need(event.get("type") == "project.control"
              and event.get("task") == task["task_id"]
              and event.get("revision") == task["task_revision"]
              and event.get("source_modified") == task["source_modified"]
              and event.get("payload") == {
                  "task_id": task["task_id"], "action": "start",
                  "target_role": "project_manager", "actor": transition["actor"],
                  "expected_revision": transition["project_revision"],
                  "command_id": transition["command_id"],
                  "control_sequence": transition["control_sequence"]},
              "native_task_start_required")


def _event_readback_context(permit, event, gate):
    _match_event(event, permit)
    transition = permit.data["transition"]
    expected_revision = (event["revision"] if permit.phase == "enrollment"
                         else transition["project_revision"])
    _need(gate.get("enabled") is True and gate.get("pm_task_automation_enabled") is True
          and gate.get("project_status") == "Open"
          and gate.get("assigned_user") == "ai-projects@abitcons.com"
          and str(gate.get("revision")) == expected_revision,
          "native_project_readback_changed")


def enrollment_srs_digest(project):
    """Exact native snapshot for one explicit feature with an empty file manifest."""
    rows = project.get("custom_ai_project_features")
    _need(isinstance(rows, list) and len(rows) == 1 and type(rows[0]) is dict,
          "enrollment_explicit_srs_required")
    row = rows[0]
    feature = {
        "requirement_id": str(row.get("requirement_id") or "").strip(),
        "feature_title": str(row.get("feature_title") or "").strip(),
        "feature_kind": str(row.get("feature_kind") or ""),
        "description": str(row.get("description") or ""),
        "acceptance_criteria": str(row.get("acceptance_criteria") or "").strip(),
        "priority": str(row.get("priority") or "P1"),
    }
    _need(re.fullmatch(r"REQ-[A-Za-z0-9][A-Za-z0-9._-]{0,62}", feature["requirement_id"])
          and feature["feature_title"] and feature["acceptance_criteria"],
          "enrollment_explicit_srs_required")
    return digest({
        "project": project.get("name"),
        "srs": str(project.get("custom_ai_project_srs") or ""),
        "ai_instructions": str(project.get("custom_ai_developer_instructions") or ""),
        "features": [feature], "attachments": [],
    })


async def read_event_context(permit, event, *, bridge, project_gate, config):
    """Native GETs only, before first inbox pin and again before processing."""
    from open_webui.utils.agentic_bridge import RPC
    value = permit.data
    project, gate = await project_gate(value["project_id"], config)
    _event_readback_context(permit, event, gate)
    if permit.phase == "enrollment":
        # Use only the existing channel's Project/File reads. The canary's
        # explicit feature avoids native implicit extraction or latest fallback.
        files = await bridge.erp.request(
            "GET", "/api/resource/File",
            params={"filters": json.dumps([
                ["attached_to_doctype", "=", "Project"],
                ["attached_to_name", "=", value["project_id"]]]),
                "fields": '["name"]', "limit_page_length": 1})
        _need(files.get("data") == [], "enrollment_project_attachments_changed")
        srs_hash = enrollment_srs_digest(project)
        backlog_reply = await bridge.erp.request(
            "GET", RPC + "get_project_backlog",
            params={"project_id": value["project_id"], "offset": 0, "page_size": 2},
            headers={"X-ABIT-Agentic-Bridge": bridge.secret})
        backlog = backlog_reply.get("message") or {}
        expected = value["transition"]["inert_task"]
        tasks = backlog.get("tasks")
        _need(project.get("name") == value["project_id"]
              and srs_hash == value["transition"]["srs_sha256"]
              and backlog.get("project_id") == value["project_id"]
              and backlog.get("complete") is True
              and type(backlog.get("total_count")) is int and backlog["total_count"] == 1
              and isinstance(tasks, list) and len(tasks) == 1,
              "enrollment_native_baseline_changed")
        task = tasks[0]
        _need(all(task.get(key) == expected[key] for key in expected)
              and task.get("status") == "Open" and task.get("managed") is False
              and task.get("dispatch_released") is False
              and not task.get("is_group") and not task.get("parent_task")
              and not task.get("dependencies") and not task.get("source_run_id"),
              "enrollment_task_not_inert")
        observed = {"gate": gate, "srs_sha256": srs_hash, "task": task}
    else:
        task = value["task"]
        packet = await bridge.packet(value["project_id"], task["task_id"],
                                     "project_manager", task["agent_id"], task["task_revision"])
        _packet(permit, original_identity(permit), packet)
        _need(packet.get("project_revision") == value["transition"]["project_revision"]
              and packet.get("dispatch_released") is True,
              "native_packet_not_ready_for_start")
        reply = await bridge.erp.request(
            "GET", "/api/method/abit_ai_assistant.agentic_control_fence.get_control_intent",
            params={"project_id": value["project_id"], "task_id": task["task_id"]},
            headers={"X-ABIT-Agentic-Bridge": bridge.secret})
        state = reply.get("message") or {}
        intent = state.get("intent") or {}
        expected = {"project_id": value["project_id"], "task_id": task["task_id"],
                    "command_id": value["transition"]["command_id"],
                    "control_sequence": value["transition"]["control_sequence"],
                    "action": "start", "actor": value["transition"]["actor"],
                    "retained_veto": False}
        _need(state.get("project_id") == value["project_id"]
              and state.get("task_id") == task["task_id"]
              and state.get("execution_veto") is False and state.get("project_veto") is False
              and intent == expected, "native_start_intent_changed")
        observed = {"gate": gate, "work_packet_sha256": digest(packet), "intent": intent}
    # Catch a native Project edit during these separate authenticated reads.
    project_after, after = await project_gate(value["project_id"], config)
    _event_readback_context(permit, event, after)
    _need(after == gate and project_after == project, "native_project_readback_changed")
    return digest(observed)


@asynccontextmanager
async def ingress_readback(event, *, bridge, project_gate, config):
    """A server-owned GET readback capsule, never accepted from request JSON."""
    permit = require_policy()
    readback = await read_event_context(permit, event, bridge=bridge,
                                       project_gate=project_gate, config=config)
    _need(require_policy().envelope_sha256 == permit.envelope_sha256, "permit_changed_during_readback")
    _need(_INGRESS_READBACK.get() is None, "nested_canary_ingress")
    token = _INGRESS_READBACK.set((permit.envelope_sha256, event["event_id"],
                                  digest(event), readback, time.monotonic()))
    try:
        yield permit
    finally:
        _INGRESS_READBACK.reset(token)


def check_event(event, db, *, permit=None, ingress=False):
    """After HMAC/native readbacks, pin one event inside the inbox transaction."""
    if not is_private():
        return None
    permit = permit or require_policy()
    _route(db, permit)
    _match_event(event, permit)
    pin = _pin(db, permit.phase)
    if pin is not None:
        saved = bound_event(db, permit)
        _need(saved == event, "additional_canary_event_forbidden")
    else:
        capsule = _INGRESS_READBACK.get()
        _need(ingress and db.in_transaction and capsule is not None
              and capsule[:3] == (permit.envelope_sha256, event["event_id"], digest(event))
              and 0 <= time.monotonic() - capsule[4] <= 5,
              "fresh_native_ingress_readback_required")
        rows = db.execute("SELECT * FROM governance_inbox").fetchall()
        if permit.phase == "enrollment":
            _need(not rows and _pin(db, "execution") is None,
                  "additional_canary_event_forbidden")
        else:
            enrollment = _pin(db, "enrollment")
            _need(enrollment is not None and len(rows) == 1
                  and enrollment["srs_sha256"] == permit.data["transition"]["srs_sha256"]
                  and enrollment["task_id"] == permit.data["task"]["task_id"]
                  and rows[0]["event_id"] == enrollment["event_id"]
                  and rows[0]["payload_hash"] == enrollment["sha256"]
                  and rows[0]["state"] == "processed", "enrollment_not_complete")
    count = db.execute("SELECT count(*) FROM governance_invocation").fetchone()[0]
    _need(count == 0 or pin is not None and permit.phase == "execution" and count == 1,
          "additional_original_forbidden")
    return permit


def record_event_pin(db, event, permit):
    if permit is None:
        return
    from open_webui.utils import agentic_governance as ledger
    capsule = _INGRESS_READBACK.get()
    _need(db.in_transaction and capsule is not None and _pin(db, permit.phase) is None
          and capsule[:3] == (permit.envelope_sha256, event["event_id"], digest(event)),
          "native_ingress_pin_required")
    ledger._event(db, permit.data["project_id"], None, "owner_canary_event_pinned",
                  "signed-erp-v2", {
                      "phase": permit.phase, "permit_sha256": permit.envelope_sha256,
                      "event_id": event["event_id"], "sha256": digest(event),
                      "readback_sha256": capsule[3],
                      "srs_sha256": permit.data["transition"]["srs_sha256"],
                      "task_id": (permit.data["transition"]["inert_task"]["task_id"]
                                  if permit.phase == "enrollment" else permit.data["task"]["task_id"])})


@contextmanager
def event_scope(event, db=None, *, permit=None):
    if db is None and is_private():
        with _private_db() as connection:
            permit = check_event(event, connection, permit=permit)
            bound_event(connection, permit)
    else:
        permit = check_event(event, db, permit=permit)
        if permit is not None:
            bound_event(db, permit)
    if permit is None:
        yield None
        return
    _need(_EVENT_SCOPE.get() is None, "nested_canary_event")
    token = _EVENT_SCOPE.set(event["event_id"])
    try:
        yield permit
    finally:
        _EVENT_SCOPE.reset(token)


def original_identity(permit):
    value, task = permit.data, permit.data["task"]
    _need(permit.phase == "execution" and type(task) is dict, "enrollment_cannot_execute")
    return {"invocation_id": task["invocation_id"], "erp_project": value["project_id"],
            "erp_task": task["task_id"], "target_role": "project_manager",
            "agent_id": task["agent_id"], "task_revision": task["task_revision"],
            "from_role": "erp", "source_invocation_id": None, "parent_invocation_id": None}


def _packet(permit, row, packet):
    value, task = permit.data, permit.data["task"]
    _need(permit.phase == "execution" and type(task) is dict, "enrollment_cannot_execute")
    expected = {"invocation_id": task["invocation_id"], "erp_project": value["project_id"],
                "erp_task": task["task_id"], "target_role": "project_manager",
                "agent_id": task["agent_id"], "task_revision": task["task_revision"]}
    _need(all(row.get(key) == val for key, val in expected.items())
          and row.get("from_role") == "erp"
          and not row.get("source_invocation_id") and not row.get("parent_invocation_id"),
          "one_native_pm_original_required")
    _need(type(packet) is dict and digest(packet) == task["work_packet_sha256"]
          and packet.get("content_sha256") == task["content_sha256"]
          and digest({key: val for key, val in packet.items() if key != "content_sha256"})
              == task["content_sha256"], "frozen_native_packet_changed")
    binding, adoption = packet.get("binding") or {}, packet.get("atomic_adoption") or {}
    _need(packet.get("project_id") == value["project_id"]
          and packet.get("task_id") == task["task_id"]
          and packet.get("task_revision") == task["task_revision"]
          and packet.get("source_modified") == task["source_modified"]
          and (packet.get("srs") or {}).get("sha256") == value["transition"]["srs_sha256"]
          and binding == {"project_id": value["project_id"], "role": "project_manager",
                          "agent_id": task["agent_id"], "erp_user": task["erp_user"]}
          and adoption.get("adoption_id") == task["adoption_id"]
          and adoption.get("task_revision") == task["task_revision"]
          and adoption.get("executor_role") == "developer"
          and adoption.get("requirement_ids") == packet.get("requirement_ids"),
          "native_adoption_binding")
    backlog = packet.get("project_backlog") or {}
    tasks = backlog.get("tasks")
    _need(isinstance(tasks, list) and len(tasks) == 1
          and tasks[0].get("task_id") == task["task_id"]
          and backlog.get("schema_version", 1) == 1
          and not packet.get("dependencies") and not packet.get("children")
          and not packet.get("attachments") and not packet.get("artifacts")
          and not any(packet.get(key) for key in ("qa_review", "tool_action", "parent_task",
                     "implementation_run_id", "implementation_user"))
          and "read_project" in packet.get("tool_scopes", []),
          "canary_packet_not_inert")


def check_original(db, row, packet=None, *, permit=None, processed=True):
    """Recheck the real packet, roster, inbox and sole original; no identity creation."""
    if not is_private():
        return None
    permit = permit or require_policy()
    _route(db, permit)
    row = dict(row)
    packet = packet if packet is not None else _json(row.get("work_packet"))
    _packet(permit, row, packet)
    _signed_event(db, permit, processed=processed)
    saved = db.execute("SELECT * FROM governance_invocation WHERE invocation_id=?",
                       (row["invocation_id"],)).fetchone()
    if saved is not None:
        _need(saved["work_packet"] == canonical(packet).decode()
              and saved["packet_hash"] == digest(packet)
              and all(saved[key] == row.get(key) for key in
                      ("erp_project", "erp_task", "target_role", "agent_id", "task_revision")),
              "persisted_original_changed")
    value, task = permit.data, permit.data["task"]
    roster = db.execute("SELECT * FROM governance_agent WHERE erp_project=? AND role=?",
                        (value["project_id"], "project_manager")).fetchone()
    _need(roster is not None and roster["owner_id"] == value["owner_id"]
          and roster["agent_id"] == task["agent_id"]
          and roster["erp_user"] == task["erp_user"], "native_pm_roster_changed")
    originals = db.execute("SELECT invocation_id FROM governance_invocation").fetchall()
    _need(len(originals) <= 1 and all(item[0] == task["invocation_id"] for item in originals),
          "additional_original_forbidden")
    return permit


def check_enqueue(db, row, packet):
    if not is_private():
        return
    permit = require_policy()
    _need(db.in_transaction and _EVENT_SCOPE.get() == bound_event(db, permit)["event_id"],
          "native_event_processing_required")
    check_original(db, row, packet, permit=permit, processed=False)
    _need(db.execute("SELECT count(*) FROM governance_invocation").fetchone()[0] == 0,
          "additional_original_forbidden")


def check_claim(db, row):
    if not is_private():
        return
    _need(db.in_transaction, "transactional_claim_required")
    check_original(db, row)
    _need(row["state"] == "queued" and row["automation_run_id"] is None
          and row["submitted_at"] is None and row["dispatch_attempts"] == 0,
          "original_already_claimed")


def check_gateway(row, packet, *, db=None, operation=None, arguments=None, registry=None):
    if not is_private():
        return None
    if db is None:
        with _private_db() as connection:
            return check_gateway(row, packet, db=connection, operation=operation,
                                 arguments=arguments, registry=registry)
    permit = check_original(db, row, packet)
    if registry is not None:
        _need(all(name in registry and registry[name].read_only is True
                  and registry[name].capability == "read_project"
                  and "project_manager" in registry[name].roles
                  for name in READ_OPERATIONS), "readonly_registry_changed")
    if operation is not None:
        _need(operation in READ_OPERATIONS, "operation_outside_canary")
        if operation == "context.read":
            _need(arguments == {}, "canary_requires_full_original_context")
    return permit


def check_result(row, packet, result, *, db=None):
    if not is_private():
        return
    check_gateway(row, packet, db=db)
    _need(type(result) is dict and set(result) == _RESULT_FIELDS
          and type(result.get("schema_version")) is int and result["schema_version"] == 1
          and result.get("outcome") == "continue"
          and all(result.get(key) == [] for key in ("test_results", "evidence", "defects"))
          and result.get("implementation_invocation_id") is None
          and result.get("implementation_agent_id") is None
          and isinstance(result.get("summary"), str) and 1 <= len(result["summary"]) <= 2000
          and result.get("invocation_id") == row["invocation_id"]
          and result.get("actor") == packet["binding"]
          and all(result.get(key) == packet.get(key) for key in
                  ("project_id", "task_id", "task_revision"))
          and result.get("work_packet_digest") == packet["content_sha256"],
          "bounded_checkpoint_required")


def check_native_request(path, body, operation):
    """Constrain new private POSTs independently of model/tool permission."""
    if not is_private():
        return
    permit = require_policy()
    value = permit.data
    _need(operation.target_id == value["target_id"]
          and operation.route_epoch == value["route_epoch"], "native_route_changed")
    payload = _json(body)
    _need(type(payload) is dict, "native_request_body")
    with _private_db() as db:
        _route(db, permit)
        event = _signed_event(db, permit)
        _need(operation.original_scope_id in {
            event["event_id"],
            value["task"]["invocation_id"] if value["task"] else event["event_id"],
        }, "native_original_scope_changed")
        if permit.phase == "enrollment":
            _need(db.execute("SELECT count(*) FROM governance_invocation").fetchone()[0] == 0,
                  "enrollment_has_original")
            prefix = "/api/method/abit_ai_assistant.project_agent_bindings."
            _need(path in {prefix + "bind_project_agent", prefix + "verify_project_agent_binding"}
                  and payload.get("project_id") == value["project_id"]
                  and payload.get("slot") == "primary", "enrollment_native_operation")
            row = db.execute("SELECT * FROM governance_agent WHERE erp_project=? AND role=?",
                             (value["project_id"], payload.get("agent_role"))).fetchone()
            _need(row is not None and row["owner_id"] == value["owner_id"]
                  and row["agent_id"] == payload.get("abit_agent_id"), "enrollment_native_identity")
            if path.endswith(".bind_project_agent"):
                _need(set(payload) == {"project_id", "agent_role", "erp_ai_user", "abit_agent_id",
                                       "slot", "source_project_revision", "provision_event_id"}
                      and payload["erp_ai_user"] == row["erp_user"]
                      and payload["source_project_revision"] == event["revision"],
                      "enrollment_native_identity")
            else:
                _need(set(payload) == {"project_id", "agent_role", "slot", "abit_agent_id",
                                       "registry_receipt_sha256"}
                      and isinstance(payload["registry_receipt_sha256"], str)
                      and _HASH.fullmatch(payload["registry_receipt_sha256"]),
                      "enrollment_native_identity")
            return
        task = value["task"]
        if operation.original_scope_id == event["event_id"]:
            if path == "/api/method/abit_ai_assistant.agentic_control.prepare_task_start":
                _need(payload == {"project_id": value["project_id"], "task_id": task["task_id"]},
                      "native_task_start_changed")
                return
            _need(path == "/api/method/abit_ai_assistant.agentic_control_fence.acknowledge_control"
                  and set(payload) == {"ack"}, "native_control_operation")
            ack, intent = payload["ack"], event["payload"]
            expected = {
                "schema_version": 1,
                "event_id": "agov-control-applied-" + digest([
                    value["project_id"], task["task_id"], intent["command_id"],
                    intent["control_sequence"]])[:40],
                "project_id": value["project_id"], "task_id": task["task_id"],
                "command_id": intent["command_id"], "control_sequence": intent["control_sequence"],
                "action": "start", "applied_state": "enabled",
            }
            _need(ack == expected, "native_control_changed")
            return
        _need(path == "/api/method/abit_ai_assistant.agentic_control.receive_result"
              and set(payload) == {"event"}, "native_result_operation")
        row = db.execute("SELECT * FROM governance_invocation WHERE invocation_id=?",
                         (task["invocation_id"],)).fetchone()
        _need(row is not None, "native_original_missing")
        row = dict(row)
        packet = _json(row["work_packet"])
        check_original(db, row, packet, permit=permit)
        result = payload["event"]
        from open_webui.utils.agentic_bridge import stable_run_id
        _need(type(result) is dict and result.get("type") in {"run.started", "run.checkpoint"}
              and result.get("project_id") == value["project_id"]
              and result.get("task_id") == task["task_id"]
              and result.get("task_revision") == task["task_revision"]
              and result.get("invocation_id") == task["invocation_id"]
              and result.get("run_id") == row["automation_run_id"] == stable_run_id(task["invocation_id"])
              and result.get("role") == "project_manager"
              and result.get("agent_id") == task["agent_id"]
              and result.get("work_packet_digest") == task["content_sha256"]
              and result.get("artifacts") == [], "native_result_changed")
        common_fields = {
            "schema_version", "event_id", "type", "project_id", "task_id", "task_revision",
            "run_id", "invocation_id", "role", "agent_id", "summary",
            "implementation_run_id", "expected_modified", "expected_project_revision",
            "work_packet_digest", "artifacts",
        }
        _need(type(result.get("schema_version")) is int and result["schema_version"] == 1
              and result.get("expected_project_revision") == packet.get("project_revision"),
              "native_result_changed")
        _erp_revision(result.get("expected_modified"))
        if result["type"] == "run.started":
            _need(set(result) == common_fields | {"previous_run_id"}
                  and result["summary"] == "Original governed execution claimed."
                  and result["expected_modified"] == packet["source_modified"],
                  "native_start_changed")
            _need(result.get("event_id") == "agov-start-" + digest(task["invocation_id"])[:48]
                  and "result_contract" not in result
                  and not result.get("previous_run_id")
                  and not result.get("implementation_run_id"), "native_start_changed")
        else:
            _need(set(result) == common_fields | {
                "implementation_user", "result_contract", "acceptance_passed"},
                "native_checkpoint_changed")
            check_result(row, packet, result.get("result_contract"), db=db)
            _need(result["summary"] == result["result_contract"]["summary"],
                  "native_checkpoint_changed")
            _need(result.get("event_id") == "agov-result-" + digest([
                task["invocation_id"], result["result_contract"]])[:48]
                  and result.get("acceptance_passed") is False
                  and not result.get("implementation_run_id")
                  and not result.get("implementation_user"), "native_checkpoint_changed")


def guidance():
    return (
        "BOUNDED GOVERNANCE CANARY: Read this original WorkPacket with context.read({}), "
        "then confirm that same read with context.confirm and the returned nonce/digests. "
        "Use one stable call_id for each operation and recover only those original receipts. "
        "Only these two read-only operations are authorized. Return exactly one genuine "
        "AGOV RESULT with outcome continue, a factual summary of the observed context, "
        "test_results=[], evidence=[], defects=[], and null implementation identities. "
        "Copy the exact original actor, project, task, revision, invocation and packet digest. "
        "Do not add action_requests, plans, delivery, dependency verifications or QA claims. "
        "This checkpoint does not approve or complete business work. The server keeps "
        "all successors and other tasks held."
    )
