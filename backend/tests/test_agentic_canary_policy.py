"""Signed canary bounds against real SQLite journals; all identities are fixtures.

These tests run in Azure. They never read production paths, create live permits,
contact ERP, or submit a provider job.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1] / "open_webui"
PROJECT = "PROJ-0203"
TASK = "TASK-fixture-0203"
BEFORE = "2026-12-07 01:00:00.000001"
AFTER = "2026-12-07 01:01:00.000001"
TASK_MODIFIED = "2026-12-07 01:00:30.000001"


class Canary(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "agentic-governance.sqlite"
        top = types.ModuleType("open_webui")
        top.__path__ = [str(ROOT)]
        self.utils = types.ModuleType("open_webui.utils")
        self.utils.__path__ = [str(ROOT / "utils")]
        top.utils = self.utils
        env = types.ModuleType("open_webui.env")
        env.DATA_DIR = Path(self.temp.name)
        owner = types.ModuleType("open_webui.owner_route_only")
        owner.PROFILE = "owner_route_only"
        owner.PRIVATE_WORKER_SCHEMA_ENABLED = True
        owner.APPROVED_LEDGER_PATH = self.path
        top.owner_route_only = owner
        modules = patch.dict(sys.modules, {
            "open_webui": top, "open_webui.utils": self.utils,
            "open_webui.env": env, "open_webui.owner_route_only": owner,
        })
        modules.start()
        self.addCleanup(modules.stop)
        profile = patch.dict(os.environ, {"ABIT_CORE_STARTUP_PROFILE": "owner_route_only"})
        profile.start()
        self.addCleanup(profile.stop)
        self.c = self.load("agentic_canary_policy")
        self.g = self.load("agentic_governance")
        self.route = self.load("agentic_owner_route_protocol")
        self.bridge_module = self.load("agentic_bridge")
        owner.require_private_worker_boundary = lambda: {
            "owner_id": self.c.APPROVED_OWNER_ID, "project_id": PROJECT,
            "target_id": self.c.APPROVED_TARGET_ID, "secret": "fixture-event-" + "e" * 40,
        }
        self.owner = owner
        with self.g.connect(self.path) as db:
            self.route.ensure_route_schema(db)
            db.execute("INSERT INTO owner_route VALUES(?,?,?,?,?,?)", (
                self.c.APPROVED_OWNER_ID, "8" * 64, self.c.APPROVED_TARGET_ID,
                self.c.APPROVED_ROUTE_EPOCH, "enabled", "9" * 64))
        self.users = {
            "solution_architect": "ai-projects@abitcons.com",
            "project_manager": "ai-projects@abitcons.com",
            "developer": "ai-developer@abitcons.com", "qa": "ai-qa@abitcons.com",
            "operations": "ai-operations@abitcons.com", "it_manager": "ai-operations@abitcons.com",
        }
        self.g.enroll(PROJECT, self.c.APPROVED_OWNER_ID, self.users, self.path)
        self.gate = {
            "enabled": True, "pm_task_automation_enabled": True, "project_status": "Open",
            "assigned_user": "ai-projects@abitcons.com", "revision": AFTER,
        }
        self.g.project_control(PROJECT, "enable", actor=self.c.APPROVED_ACTOR,
                               policy_revision=AFTER, db_path=self.path)
        self.project = {
            "name": PROJECT, "modified": AFTER, "status": "Open",
            "custom_ai_project_srs": "Read the one native canary task and report an observed checkpoint.",
            "custom_ai_developer_instructions": "No business work.",
            "custom_ai_project_features": [{
                "requirement_id": "REQ-CANARY", "feature_title": "Observed context",
                "feature_kind": "Documentation", "description": "Read only.",
                "acceptance_criteria": "One real context read and confirmation.", "priority": "P1",
            }],
        }
        self.inert_task = {
            "task_id": TASK, "task_revision": "1" * 64, "source_modified": TASK_MODIFIED,
            "status": "Open", "managed": False, "dispatch_released": False,
            "is_group": False, "parent_task": "", "dependencies": [], "source_run_id": "",
        }
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        pin = patch.object(self.c, "PUBLIC_KEY_SHA256", hashlib.sha256(self.public).hexdigest())
        pin.start()
        self.addCleanup(pin.stop)
        self.runtime = {name: hashlib.sha256(name.encode()).hexdigest() for name in self.c.RUNTIME_FILES}
        self.now = int(time.time())
        self.current = self.verified(self.enrollment_value())
        policy = patch.object(self.c, "require_policy", side_effect=lambda: self.current)
        policy.start()
        self.addCleanup(policy.stop)
        private_db = patch.object(self.c, "_private_db", side_effect=self.private_db)
        private_db.start()
        self.addCleanup(private_db.stop)
        self.project_gate = AsyncMock(side_effect=lambda *_: (deepcopy(self.project), deepcopy(self.gate)))
        self.bridge = types.SimpleNamespace(
            secret="synthetic-bridge-fixture",
            erp=types.SimpleNamespace(request=AsyncMock(side_effect=self.erp_read)),
            packet=AsyncMock(side_effect=lambda *args: deepcopy(self.packet)),
            close=AsyncMock(),
        )

    def load(self, name):
        full = "open_webui.utils." + name
        spec = importlib.util.spec_from_file_location(full, ROOT / "utils" / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[full] = module
        setattr(self.utils, name, module)
        spec.loader.exec_module(module)
        return module

    @contextmanager
    def private_db(self):
        with sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            yield db

    def envelope(self, value):
        return self.c.canonical({
            "permit": value,
            "signature": base64.b64encode(self.key.sign(self.c.canonical(value))).decode(),
        })

    def verified(self, value, **kwargs):
        return self.c.verify_permit_bytes(self.envelope(value), self.public,
                                         runtime_files=self.runtime, now=self.now, **kwargs)

    def enrollment_value(self):
        return {
            "schema_version": 1, "policy_version": self.c.POLICY_VERSION,
            "purpose": self.c.ENROLLMENT_PURPOSE, "release_id": "fixture-release",
            "source_commit": "2" * 40, "manifest_sha256": "3" * 64,
            "runtime_files": self.runtime, "enforcement_sha256": self.c.digest(self.runtime),
            "owner_id": self.c.APPROVED_OWNER_ID, "project_id": PROJECT,
            "target_id": self.c.APPROVED_TARGET_ID, "route_epoch": self.c.APPROVED_ROUTE_EPOCH,
            "issued_at": self.now - 1, "expires_at": self.now + 300,
            "event": None, "task": None,
            "transition": {
                "actor": self.c.APPROVED_ACTOR, "project_revision": BEFORE,
                "srs_sha256": self.c.enrollment_srs_digest(self.project),
                "inert_task": {key: self.inert_task[key] for key in
                              ("task_id", "task_revision", "source_modified")},
            },
            "allowed_operations": [], "max_original_invocations": 0, "allow_successors": False,
        }

    def execution_value(self):
        agent = self.g.agent_id(PROJECT, "project_manager")
        self.packet = {
            "schema_version": 1, "project_id": PROJECT, "task_id": TASK,
            "task_revision": "4" * 64, "source_modified": TASK_MODIFIED, "project_revision": AFTER,
            "dispatch_released": True, "requirement_ids": ["REQ-CANARY"],
            "srs": {"revision": "native-srs-fixture",
                    "sha256": self.c.enrollment_srs_digest(self.project)},
            "binding": {"project_id": PROJECT, "role": "project_manager",
                        "agent_id": agent, "erp_user": "ai-projects@abitcons.com"},
            "atomic_adoption": {"adoption_id": "adoption-fixture-0001", "executor_role": "developer",
                                "task_revision": "4" * 64, "requirement_ids": ["REQ-CANARY"]},
            "project_backlog": {"tasks": [{"task_id": TASK}]},
            "tool_scopes": ["read_project", "propose_tasks", "delegate_work"],
            "objective": "Read one frozen native task.", "dependencies": [], "children": [],
            "attachments": [], "artifacts": [], "activity": [],
        }
        self.packet["content_sha256"] = self.c.digest(self.packet)
        task = {
            "task_id": TASK, "task_revision": self.packet["task_revision"],
            "source_modified": TASK_MODIFIED, "agent_id": agent,
            "erp_user": "ai-projects@abitcons.com", "adoption_id": "adoption-fixture-0001",
            "work_packet_sha256": self.c.digest(self.packet),
            "content_sha256": self.packet["content_sha256"],
        }
        task["invocation_id"] = "agov-adoption-" + self.c.digest([
            PROJECT, TASK, task["task_revision"], task["adoption_id"]])[:48]
        value = self.enrollment_value()
        value.update({
            "purpose": self.c.EXECUTION_PURPOSE, "task": task,
            "transition": {"actor": self.c.APPROVED_ACTOR, "project_revision": AFTER,
                           "srs_sha256": self.c.enrollment_srs_digest(self.project),
                           "command_id": "human-start-fixture-0001", "control_sequence": 1},
            "allowed_operations": list(self.c.READ_OPERATIONS), "max_original_invocations": 1,
        })
        return value

    def event(self):
        value = self.current.data
        if self.current.phase == "enrollment":
            business = {
                "schema_version": 1, "type": "project.changed", "project": PROJECT,
                "task": "", "revision": AFTER, "source_modified": AFTER,
                "payload": {"status": "Open", "enabled": True,
                            "pm_task_automation_enabled": True, "actor": self.c.APPROVED_ACTOR},
            }
        else:
            task, transition = value["task"], value["transition"]
            business = {
                "schema_version": 1, "type": "project.control", "project": PROJECT,
                "task": TASK, "revision": task["task_revision"], "source_modified": task["source_modified"],
                "payload": {"task_id": TASK, "action": "start", "target_role": "project_manager",
                            "actor": transition["actor"], "expected_revision": transition["project_revision"],
                            "command_id": transition["command_id"],
                            "control_sequence": transition["control_sequence"]},
            }
        binding = {"protocol_version": 2, "owner_id": value["owner_id"], "project_id": PROJECT,
                   "target_id": value["target_id"], "route_epoch": value["route_epoch"],
                   "event_body_sha256": self.c.digest(business)}
        event = {**business, "route_binding": binding}
        event["event_id"] = "erp-" + self.c.digest(event)
        return event

    async def erp_read(self, method, path, **kwargs):
        self.assertEqual(method, "GET", "Admission must not issue a native write")
        if path == "/api/resource/File":
            return {"data": []}
        if path.endswith(".get_project_backlog"):
            return {"message": {"project_id": PROJECT, "complete": True, "total_count": 1,
                                "tasks": [deepcopy(self.inert_task)]}}
        if path.endswith(".get_control_intent"):
            task = kwargs["params"]["task_id"]
            intent = None
            if task:
                transition = self.current.data["transition"]
                intent = {"project_id": PROJECT, "task_id": TASK,
                          "command_id": transition["command_id"],
                          "control_sequence": transition["control_sequence"],
                          "action": "start", "actor": transition["actor"], "retained_veto": False}
            return {"message": {"project_id": PROJECT, "task_id": task,
                                "execution_veto": False, "project_veto": False, "intent": intent}}
        raise AssertionError("Unreviewed read: " + path)

    async def admit(self, event=None):
        event = event or self.event()
        async with self.c.ingress_readback(event, bridge=self.bridge,
                                          project_gate=self.project_gate, config={}):
            return self.g.receive_v2_event(event, db_path=self.path)

    async def enroll_then_start(self):
        enrollment = self.event()
        await self.admit(enrollment)
        self.g.acknowledge_event(enrollment["event_id"], PROJECT, db_path=self.path)
        self.current = self.verified(self.execution_value())
        event = self.event()
        await self.admit(event)
        return event

    async def original(self):
        event = await self.enroll_then_start()
        task = self.current.data["task"]
        with self.c.event_scope(event):
            row, created = self.g.enqueue(
                invocation_id=task["invocation_id"], project=PROJECT, task=TASK,
                from_role="erp", target_role="project_manager", task_revision=task["task_revision"],
                context="Read one native canary.", work_packet=self.packet, gate=self.gate,
                actor=self.c.APPROVED_ACTOR, db_path=self.path)
        self.assertTrue(created)
        self.g.acknowledge_event(event["event_id"], PROJECT, db_path=self.path)
        return self.g.find(row["invocation_id"], self.path, include_private=True)

    def test_real_signature_and_exact_phase_contract(self):
        self.assertEqual(self.current.phase, "enrollment")
        value = self.execution_value()
        result = self.verified(value)
        self.assertEqual(result.phase, "execution")
        self.assertEqual(result.data["task"]["work_packet_sha256"], self.c.digest(self.packet))
        changed = json.loads(self.envelope(value))
        changed["permit"]["allow_successors"] = True
        with self.assertRaisesRegex(self.c.CanaryHeld, "permit_signature"):
            self.c.verify_permit_bytes(self.c.canonical(changed), self.public,
                                       runtime_files=self.runtime, now=self.now)

    def test_signed_but_unapproved_shapes_are_denied(self):
        mutations = [
            lambda v: v.update(event={"event_id": "erp-" + "a" * 64, "sha256": "b" * 64}),
            lambda v: v.update(policy_version="future-policy"),
            lambda v: v.update(purpose=self.c.EXECUTION_PURPOSE),
            lambda v: v.update(allow_successors=True),
            lambda v: v.update(max_original_invocations=True),
            lambda v: v.update(expires_at=self.now),
            lambda v: v.update(issued_at=self.now + 1),
            lambda v: v.update(expires_at=self.now + self.c.MAX_PERMIT_SECONDS + 1),
            lambda v: v.update(owner_id="somebody-else"),
            lambda v: v.update(project_id="PROJ-OTHER"),
            lambda v: v.update(route_epoch=True),
            lambda v: v.update(extra_authority=True),
            lambda v: v["transition"].update(actor="ai-developer@abitcons.com"),
            lambda v: v["transition"]["inert_task"].update(task_revision="not-a-native-revision"),
        ]
        for change in mutations:
            with self.subTest(change=mutations.index(change)):
                value = self.enrollment_value()
                change(value)
                with self.assertRaises(self.c.CanaryHeld):
                    self.verified(value)
        with self.assertRaisesRegex(self.c.CanaryHeld, "release_binding"):
            self.verified(self.enrollment_value(), expected_source_commit="f" * 40)
        runtime = {**self.runtime, self.c.RUNTIME_FILES[0]: "f" * 64}
        with self.assertRaisesRegex(self.c.CanaryHeld, "runtime_source_changed"):
            self.c.verify_permit_bytes(self.envelope(self.enrollment_value()), self.public,
                                       runtime_files=runtime, now=self.now)

    def test_duplicate_json_wrong_key_and_mutable_return_cannot_add_authority(self):
        raw = self.envelope(self.enrollment_value())
        duplicate = b'{"signature":"duplicate",' + raw[1:]
        with self.assertRaisesRegex(self.c.CanaryHeld, "duplicate_json_field"):
            self.c.verify_permit_bytes(duplicate, self.public, runtime_files=self.runtime, now=self.now)
        with self.assertRaisesRegex(self.c.CanaryHeld, "release_public_key_changed"):
            self.c.verify_permit_bytes(raw, b"another public key", runtime_files=self.runtime, now=self.now)
        leaked = self.current.data
        leaked["allow_successors"] = True
        self.assertFalse(self.current.data["allow_successors"])

    def test_installed_release_identity_is_distinct_from_retained_directory(self):
        identity = {
            "schema_version": 1, "policy_version": self.c.POLICY_VERSION,
            "release_id": "new-release-in-retained-directory", "source_commit": "2" * 40,
            "manifest_sha256": "3" * 64, "enforcement_sha256": self.c.digest(self.runtime),
            "runtime_root": str(self.c.APPROVED_RUNTIME_ROOT),
        }
        self.assertEqual(self.c.verify_runtime_identity_bytes(
            self.c.canonical(identity), runtime_files=self.runtime), identity)
        for key, value in [("runtime_root", "/tmp/another-runtime"),
                           ("enforcement_sha256", "f" * 64), ("schema_version", True)]:
            with self.subTest(field=key), self.assertRaises(self.c.CanaryHeld):
                self.c.verify_runtime_identity_bytes(self.c.canonical({**identity, key: value}),
                                                     runtime_files=self.runtime)

    def test_file_custody_rejects_writable_symlink_and_hardlink(self):
        source = Path(self.temp.name) / "fixture-public.pem"
        source.write_bytes(self.public)
        source.chmod(0o444)
        self.assertEqual(self.c._protected_bytes(source, owner=os.geteuid(),
                                                 exact_mode=0o444, limit=8192), self.public)
        source.chmod(0o644)
        with self.assertRaises(self.c.CanaryHeld):
            self.c._protected_bytes(source, owner=os.geteuid(), exact_mode=0o444, limit=8192)
        source.chmod(0o444)
        link = source.with_name("fixture-link")
        link.symlink_to(source)
        with self.assertRaises((self.c.CanaryHeld, OSError)):
            self.c._protected_bytes(link, owner=os.geteuid(), exact_mode=0o444, limit=8192)
        hard = source.with_name("fixture-hard")
        os.link(source, hard)
        with self.assertRaises(self.c.CanaryHeld):
            self.c._protected_bytes(source, owner=os.geteuid(), exact_mode=0o444, limit=8192)

    async def test_new_inbox_requires_actual_readbacks_and_pins_once_atomically(self):
        event = self.event()
        with self.assertRaisesRegex(self.c.CanaryHeld, "fresh_native_ingress_readback_required"):
            self.g.receive_v2_event(event, db_path=self.path)
        with self.private_db() as db:
            self.assertEqual(self.c.bound_events(db), {})
        first, created = await self.admit(event)
        self.assertTrue(created)
        self.assertEqual(first["payload_hash"], self.c.digest(event))
        with self.private_db() as db:
            observed = self.c.bound_events(db)
            self.assertEqual(observed["enrollment"]["event_id"], event["event_id"])
            self.assertEqual(observed["enrollment"]["permit_sha256"], self.current.envelope_sha256)
        changed = deepcopy(event)
        changed["revision"] = changed["source_modified"] = "2026-12-07 01:02:00.000001"
        changed["event_id"] = "erp-" + "e" * 64
        with self.g._transaction(self.path) as db:
            with self.assertRaisesRegex(self.c.CanaryHeld, "additional_canary_event_forbidden"):
                self.c.check_event(changed, db)
        self.assertTrue(all(call.args[0] == "GET" for call in self.bridge.erp.request.call_args_list))

    async def test_baseline_change_does_not_leave_inbox_or_pin(self):
        self.inert_task["managed"] = True
        with self.assertRaisesRegex(self.c.CanaryHeld, "enrollment_task_not_inert"):
            await self.admit()
        with self.private_db() as db:
            self.assertEqual(self.c.bound_events(db), {})
        self.inert_task["managed"] = False
        self.project["custom_ai_project_srs"] += " Changed after signing."
        with self.assertRaisesRegex(self.c.CanaryHeld, "enrollment_native_baseline_changed"):
            await self.admit()

    async def test_original_receipt_survives_expiry_phase_and_route_hold(self):
        event = self.event()
        await self.admit(event)
        with self.g.connect(self.path) as db:
            db.execute("UPDATE owner_route SET state='held'")
        with patch.object(self.c, "require_policy", side_effect=self.c.CanaryHeld("expired")):
            row, created = self.g.receive_v2_event(event, db_path=self.path)
        self.assertFalse(created)
        self.assertEqual(row["payload_hash"], self.c.digest(event))
        changed = deepcopy(event)
        changed["payload"]["actor"] = "another-human@example.test"
        with self.assertRaisesRegex(ValueError, "different content"):
            self.g.receive_v2_event(changed, db_path=self.path)

    async def test_enrollment_processor_provisions_without_task_claim_scan_or_dispatch(self):
        event = self.event()
        await self.admit(event)
        events = self.load("agentic_events")
        provision, dispatch, scan, recover = AsyncMock(), AsyncMock(), AsyncMock(), AsyncMock()
        with self.c.event_scope(event):
            await events.process_event(
                event["event_id"], event, config={}, project_gate=self.project_gate,
                provision=provision, bridge_factory=lambda _: self.bridge,
                dispatch=dispatch, scan=scan, recover=recover, db_path=self.path)
        provision.assert_awaited_once_with(PROJECT)
        dispatch.assert_not_awaited()
        scan.assert_not_awaited()
        recover.assert_not_awaited()
        with self.private_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM governance_invocation").fetchone()[0], 0)
            self.assertEqual(self.c.bound_events(db)["enrollment"]["state"], "processed")
        self.assertTrue(all(call.args[0] == "GET" for call in self.bridge.erp.request.call_args_list))

    async def test_adopted_packet_start_and_single_original_are_immutable(self):
        row = await self.original()
        with self.private_db() as db:
            pins = self.c.bound_events(db)
            self.assertEqual(set(pins), {"enrollment", "execution"})
            self.c.check_original(db, row, self.packet)
        changed = deepcopy(self.packet)
        changed["tool_scopes"] = ["read_project"]
        with self.assertRaisesRegex(self.c.CanaryHeld, "frozen_native_packet_changed"):
            self.c.check_gateway(row, changed)
        with self.assertRaisesRegex(self.c.CanaryHeld, "native_event_processing_required"):
            with self.g._transaction(self.path) as db:
                self.c.check_enqueue(db, row, self.packet)
        with self.g._transaction(self.path) as db:
            self.c.check_claim(db, row)
            modified = {**row, "dispatch_attempts": 1}
            with self.assertRaisesRegex(self.c.CanaryHeld, "original_already_claimed"):
                self.c.check_claim(db, modified)
        self.assertEqual(self.current.data["task"]["work_packet_sha256"], self.c.digest(self.packet))

    async def test_shared_read_project_capability_cannot_authorize_pm_write(self):
        row = await self.original()
        registry = {
            name: types.SimpleNamespace(read_only=True, capability="read_project", roles={"project_manager"})
            for name in self.c.READ_OPERATIONS
        }
        registry["pm_review.write"] = types.SimpleNamespace(
            read_only=False, capability="read_project", roles={"project_manager"})
        self.c.check_gateway(row, self.packet, registry=registry, operation="context.read", arguments={})
        self.c.check_gateway(row, self.packet, registry=registry, operation="context.confirm", arguments={})
        for operation in ("pm_review.write", "artifact.write", "task.create", "repository.test"):
            with self.subTest(operation=operation), self.assertRaisesRegex(
                    self.c.CanaryHeld, "operation_outside_canary"):
                self.c.check_gateway(row, self.packet, registry=registry, operation=operation, arguments={})
        with self.assertRaisesRegex(self.c.CanaryHeld, "canary_requires_full_original_context"):
            self.c.check_gateway(row, self.packet, operation="context.read", arguments={"task_id": "TASK-other"})

    async def test_result_allows_only_observed_continue_without_optional_claims(self):
        row = await self.original()
        result = {
            "schema_version": 1, "invocation_id": row["invocation_id"], "actor": self.packet["binding"],
            "project_id": PROJECT, "task_id": TASK, "task_revision": self.packet["task_revision"],
            "work_packet_digest": self.packet["content_sha256"], "outcome": "continue",
            "summary": "Observed the native task context.", "test_results": [], "evidence": [],
            "implementation_invocation_id": None, "implementation_agent_id": None, "defects": [],
        }
        self.c.check_result(row, self.packet, result)
        for key, value in [
            ("outcome", "ready_for_review"), ("outcome", "pass"), ("action_requests", []),
            ("architect_plan", None), ("delivery", {}), ("test_results", [{"status": "pass"}]),
            ("schema_version", True), ("summary", "x" * 2001),
        ]:
            with self.subTest(field=key, value=value), self.assertRaisesRegex(
                    self.c.CanaryHeld, "bounded_checkpoint_required"):
                self.c.check_result(row, self.packet, {**result, key: value})

    async def test_execution_readback_rejects_changed_native_packet_before_pin(self):
        event = self.event()
        await self.admit(event)
        self.g.acknowledge_event(event["event_id"], PROJECT, db_path=self.path)
        self.current = self.verified(self.execution_value())
        self.packet["objective"] = "Different native input"
        with self.assertRaisesRegex(self.c.CanaryHeld, "frozen_native_packet_changed"):
            await self.admit()
        with self.private_db() as db:
            self.assertEqual(set(self.c.bound_events(db)), {"enrollment"})

    async def test_real_hmac_route_requires_permit_and_retains_original_ack_after_expiry(self):
        from fastapi import HTTPException
        from open_webui.routers import agentic_owner_gateway as gateway

        event = self.event()
        secret = self.owner.require_private_worker_boundary()["secret"]

        class Request:
            def __init__(request, headers):
                request.headers = headers
            async def stream(request):
                yield self.c.canonical(event)

        headers = self.bridge_module.signing_headers(event, secret)
        with patch.object(gateway, "_config", return_value={}), \
             patch.object(gateway, "_gate", side_effect=self.project_gate), \
             patch.object(self.bridge_module, "ERPBridge", return_value=self.bridge):
            bad = Request({**headers, "X-ABIT-Signature": "0" * 64})
            with self.assertRaises(HTTPException):
                await gateway.receive_erp_event_v2(bad)
            self.bridge.erp.request.assert_not_awaited()
            with patch.object(self.c, "require_policy", side_effect=self.c.CanaryHeld("missing_permit")):
                with self.assertRaises(HTTPException) as held:
                    await gateway.receive_erp_event_v2(Request(headers))
                self.assertEqual(held.exception.status_code, 503)
                self.assertEqual(held.exception.detail["code"], "missing_permit")
            first = await gateway.receive_erp_event_v2(Request(headers))
            self.assertTrue(first["durable"])
            self.assertFalse(first["duplicate"])
            count = self.bridge.erp.request.await_count
            with patch.object(self.c, "require_policy", side_effect=self.c.CanaryHeld("expired")):
                duplicate = await gateway.receive_erp_event_v2(Request(headers))
            self.assertTrue(duplicate["duplicate"])
            self.assertEqual(duplicate["body_sha256"], first["body_sha256"])
            self.assertEqual(self.bridge.erp.request.await_count, count)

    async def test_native_post_guard_denies_task_creation_and_unbounded_start_payload(self):
        event = self.event()
        await self.admit(event)
        operation = types.SimpleNamespace(
            original_scope_id=event["event_id"], target_id=self.c.APPROVED_TARGET_ID,
            route_epoch=self.c.APPROVED_ROUTE_EPOCH, stable_step_id="fixture-native-step")
        with self.assertRaisesRegex(self.c.CanaryHeld, "enrollment_native_operation"):
            self.c.check_native_request(
                "/api/method/abit_ai_assistant.agentic_control.prepare_project_start",
                self.c.canonical({"project_id": PROJECT}), operation)
        self.g.acknowledge_event(event["event_id"], PROJECT, db_path=self.path)
        self.current = self.verified(self.execution_value())
        event = self.event()
        await self.admit(event)
        task = self.current.data["task"]
        with self.c.event_scope(event):
            row, _ = self.g.enqueue(
                invocation_id=task["invocation_id"], project=PROJECT, task=TASK,
                from_role="erp", target_role="project_manager", task_revision=task["task_revision"],
                context="Read one native canary.", work_packet=self.packet, gate=self.gate,
                actor=self.c.APPROVED_ACTOR, db_path=self.path)
        self.g.acknowledge_event(event["event_id"], PROJECT, db_path=self.path)
        operation.original_scope_id = task["invocation_id"]
        with self.assertRaisesRegex(self.c.CanaryHeld, "native_result_operation"):
            self.c.check_native_request(
                "/api/method/abit_ai_assistant.agentic_control.create_agent_task",
                self.c.canonical({"project_id": PROJECT}), operation)
        # The result route is also exact-key constrained; an extra planning
        # field cannot cross the native channel even with the correct original.
        run = self.bridge_module.stable_run_id(task["invocation_id"])
        with self.g.connect(self.path) as db:
            db.execute("UPDATE governance_invocation SET automation_run_id=? WHERE invocation_id=?",
                       (run, task["invocation_id"]))
        started = {
            "schema_version": 1, "event_id": "agov-start-" + self.c.digest(task["invocation_id"])[:48],
            "type": "run.started", "project_id": PROJECT, "task_id": TASK,
            "task_revision": task["task_revision"], "run_id": run,
            "invocation_id": task["invocation_id"], "role": "project_manager",
            "agent_id": task["agent_id"], "summary": "Original governed execution claimed.",
            "implementation_run_id": None, "previous_run_id": None,
            "expected_modified": TASK_MODIFIED, "expected_project_revision": AFTER,
            "work_packet_digest": task["content_sha256"], "artifacts": [],
        }
        path = "/api/method/abit_ai_assistant.agentic_control.receive_result"
        self.c.check_native_request(path, self.c.canonical({"event": started}), operation)
        with self.assertRaisesRegex(self.c.CanaryHeld, "native_start_changed"):
            self.c.check_native_request(path, self.c.canonical({
                "event": {**started, "action_requests": []}}), operation)

    async def test_small_canary_requires_same_original_read_nonce_and_confirmation(self):
        row = await self.original()
        gateway = self.load("agentic_gateway_sessions")
        self.assertTrue(gateway.frozen_context_required(row, self.packet))
        sid, read_id = "agws_fixture_canary", "context-read-fixture"
        read = {
            "work_packet": self.packet, "handoff_context": row["context"],
            "invocation_id": row["invocation_id"], "run_id": row["automation_run_id"],
            "work_packet_digest": self.packet["content_sha256"],
            "work_packet_sha256": row["packet_hash"],
            "handoff_context_digest": self.c.digest(row["context"]), "read_nonce": "a" * 48,
        }
        args = {"read_call_id": read_id, **{key: read[key] for key in
                ("read_nonce", "work_packet_digest", "work_packet_sha256", "handoff_context_digest")}}
        with gateway.connect(self.path) as db:
            with self.assertRaises(gateway.CapabilityUnavailable):
                gateway._completed_context_confirmation(db, sid, row, self.packet)
            db.execute("INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,?,?,?)", (
                sid, read_id, self.c.digest({"operation": "context.read", "arguments": {}}),
                "context.read", "completed", self.c.canonical(read).decode(), 1, 1))
            with self.assertRaisesRegex(gateway.CapabilityUnavailable, "differs"):
                gateway._verify_context_confirm_arguments(db, sid, {**args, "read_nonce": "b" * 48},
                                                          row, self.packet)
            confirmed = {"context_confirmed": True, **args}
            db.execute("INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,?,?,?)", (
                sid, "context-confirm-fixture", self.c.digest({"operation": "context.confirm", "arguments": args}),
                "context.confirm", "completed", self.c.canonical(confirmed).decode(), 2, 2))
            self.assertEqual(gateway._completed_context_confirmation(db, sid, row, self.packet), confirmed)

    async def test_private_normal_and_recovery_checkpoints_never_create_successors(self):
        row = await self.original()
        worker = self.load("agentic_owner_worker")
        receipt = {"event_id": "verified-original-fixture"}
        trust = self.owner.require_private_worker_boundary()
        row = {**row, "route_epoch": self.c.APPROVED_ROUTE_EPOCH,
               "pinned_epoch": self.c.APPROVED_ROUTE_EPOCH}
        routers = types.ModuleType("open_webui.routers")
        routers.__path__ = [str(ROOT / "routers")]
        primary = types.ModuleType("open_webui.routers.agentic_governance")
        primary._config = lambda: {}
        routers.agentic_governance = primary
        executor = types.ModuleType("open_webui.utils.agentic_executor")
        executor.DotAdapter = lambda *args, **kwargs: object()
        executor.execute = AsyncMock(return_value=receipt)
        orchestrator = types.ModuleType("open_webui.utils.agentic_orchestrator")
        orchestrator.advance = AsyncMock()
        runtime = types.ModuleType("open_webui.utils.agentic_erp_runtime")
        runtime.configured_channel_v2 = lambda: types.SimpleNamespace(status=lambda: {"connected": True})
        recovery = types.ModuleType("open_webui.utils.agentic_recovery")
        recovery.recover_original = AsyncMock()
        results = types.ModuleType("open_webui.utils.agentic_result_store")
        results.get_result = lambda *args: {"phase": "published"}
        publication = types.ModuleType("open_webui.utils.agentic_publication_receipts")
        publication.validate_saved_receipt = lambda _: receipt
        replacements = {
            "open_webui.routers": routers, "open_webui.routers.agentic_governance": primary,
            "open_webui.utils.agentic_executor": executor,
            "open_webui.utils.agentic_orchestrator": orchestrator,
            "open_webui.utils.agentic_erp_runtime": runtime,
            "open_webui.utils.agentic_recovery": recovery,
            "open_webui.utils.agentic_result_store": results,
            "open_webui.utils.agentic_publication_receipts": publication,
        }
        with ExitStack() as stack:
            for context in (
                patch.dict(sys.modules, replacements),
                patch.object(worker, "_boundary", return_value=(self.path, trust)),
                patch.object(worker, "_queued_invocation", return_value=row),
                patch.object(worker, "_recoverable_original", return_value=row),
                patch.object(worker, "_private_original_snapshot",
                             return_value=({"status": "delegated"}, "f" * 64)),
                patch.object(worker, "_read_only_publication", new=AsyncMock(return_value=receipt)),
                patch.object(self.bridge_module, "ERPBridge", return_value=self.bridge),
            ):
                stack.enter_context(context)
            self.assertTrue(await worker.execute_one_invocation(None))
            self.assertTrue(await worker.recover_one_original(None))
        executor.execute.assert_awaited_once()
        recovery.recover_original.assert_not_awaited()
        orchestrator.advance.assert_not_awaited()
        with self.private_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM governance_invocation").fetchone()[0], 1)

    def test_v1_does_not_require_a_private_canary_policy(self):
        with patch.dict(os.environ, {"ABIT_CORE_STARTUP_PROFILE": ""}), \
             patch.object(self.c, "require_policy", side_effect=AssertionError("private file read")):
            self.assertIsNone(self.c.check_event({}, None))
            self.assertIsNone(self.c.check_gateway({}, {}, operation="existing-v1-operation"))
            self.c.check_result({}, {}, {})
            self.c.check_native_request("/existing-v1", b"", None)


if __name__ == "__main__":
    unittest.main()
