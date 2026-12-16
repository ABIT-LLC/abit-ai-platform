"""Offline integration: actual ledger/contracts/bridge/artifact/outbox/executor.

Only ERP transport and the remote Dot execution are controlled doubles. All
files and SQLite state live in TemporaryDirectory; no app startup/network/model.
The packet follows abit-ai-agents/tests/test_governance_contract.py's canonical
fixture (that repository has no governance_v1_valid.json fixture file).
"""

from __future__ import annotations

import asyncio
from copy import deepcopy
import hashlib
import importlib
import importlib.util
from io import BytesIO
import json
import os
import sqlite3
from pathlib import Path
import sys
import tempfile
import types
import unittest
from test_agentic_controls_events import NestedFixtureCleanup
from unittest.mock import patch, AsyncMock

from PIL import Image

UTILS = Path(__file__).resolve().parents[1] / "open_webui/utils"
PROJECT = "PROJ-0197"
TASK = "TASK-2026-60000"
SECRET = "offline-fixture-secret-never-sent-to-network-00001"
ROLE_USERS = {
    "project_manager": "ai-projects@abitcons.com",
    "developer": "ai-developer@abitcons.com",
    "qa": "ai-qa@abitcons.com",
}


class FakeERP:
    """Authoritative in-memory ERP with signed, CAS, idempotent result receipts."""

    def __init__(self, modules):
        self.modules = modules
        self.project = {"name": PROJECT, "status": "Open", "modified": "project-version-1", "enabled": True}
        self.task = {
            "name": TASK,
            "project": PROJECT,
            "status": "Open",
            "modified": "task-modified-1",
            "revision": "task-inputs-1",
        }
        self.revision = 1
        self.files = {}
        self.uploads = []
        self.receipts = {}
        self.signed_events = []
        self.publish_calls = []
        self.receipt_reads = []
        self.lose_ack_for = set()
        self.lose_before_commit = set()
        self.implementation = None
        self.mutate_packet = None
        self.packet_calls = 0
        self.activity = []
        self.service_user = "ai-developer@abitcons.com"
        self.upload_actor = self.service_user

    def binding(self, role):
        ledger = self.modules["agentic_governance"]
        return {
            "project_id": PROJECT,
            "role": role,
            "agent_id": ledger.agent_id(PROJECT, role),
            "erp_user": ROLE_USERS[role],
        }

    def packet(self, role):
        packet = {
            "schema_version": 1,
            "project_id": PROJECT,
            "task_id": TASK,
            "task_revision": self.task["revision"],
            "source_modified": self.task["modified"],
            "project_revision": self.project["modified"],
            "srs": {"revision": "fixture-srs-v1", "sha256": "1" * 64},
            "binding": self.binding(role),
            "objective": "Verify an isolated project task dispatch.",
            "requirement_ids": ["REQ-API-02"],
            "acceptance_tests": [
                {
                    "id": "TEST-API-01",
                    "requirement_ids": ["REQ-API-02"],
                    "method": "integration",
                    "expected": "One original run; independent acceptance verdict.",
                }
            ],
            "dependencies": [],
            "repository": "https://github.com/ABiT-Consulting/abit-ai-platform",
            "environment": "development",
            "tool_scopes": ["repository.read", "repository.write", "test.run"],
            "activity": [
                {key: a[key] for key in ("id", "text", "modified") if key in a}
                for a in self.activity
                if not (a.get("owner") == self.service_user and a["text"].startswith("ABiT governed "))
            ],
            "attachments": [],
        }
        if role == "qa" and self.implementation:
            packet.update(
                implementation_run_id=self.implementation["run"],
                implementation_user=ROLE_USERS["developer"],
                implementation_delivery=deepcopy(self.implementation["delivery"]),
            )
        if self.mutate_packet:
            packet = self.mutate_packet(deepcopy(packet))
        packet["packet_id"] = "erp-packet-" + self.modules["agentic_bridge"].digest(packet)[:48]
        packet["content_sha256"] = self.modules["agentic_bridge"].packet_digest(packet)
        return packet

    def advance(self, status):
        self.revision += 1
        self.task.update(status=status, modified="task-modified-" + str(self.revision))

    async def get(self, doctype, ident):
        if doctype == "Task":
            if ident != TASK:
                raise ValueError("Unknown test Task")
            return deepcopy(self.task)
        if doctype == "Project":
            if ident != PROJECT:
                raise ValueError("Unknown test Project")
            return deepcopy(self.project)
        if doctype == "File":
            return deepcopy(self.files[ident])
        raise AssertionError((doctype, ident))

    async def rows(self, doctype, fields, filters):
        if doctype != "File":
            raise AssertionError(doctype)
        for doc in self.files.values():
            if all(op == "=" and doc.get(field) == value for field, op, value in filters):
                yield deepcopy({field: doc[field] for field in fields})

    async def request(self, method, path, **kwargs):
        bridge = self.modules["agentic_bridge"]
        if path.endswith("get_work_packet"):
            self.packet_calls += 1
            args = kwargs["params"]
            if (args["project_id"], args["task_id"]) != (PROJECT, TASK):
                raise ValueError("Cross-project work packet refused")
            return {"message": self.packet(args["role"])}
        if path.endswith("get_logged_user"):
            return {"message": self.upload_actor}
        if path.endswith("upload_file"):
            name, content, mime = kwargs["files"]["file"]
            ident = "fixture-file-" + str(len(self.files) + 1)
            self.files[ident] = {
                "name": ident,
                "owner": self.upload_actor,
                "file_name": name,
                "file_url": "/private/files/" + name,
                "file_size": len(content),
                "content_hash": hashlib.md5(content, usedforsecurity=False).hexdigest(),
                "is_private": 1,
                "attached_to_doctype": "Task",
                "attached_to_name": kwargs["data"]["docname"],
            }
            self.uploads.append({"name": name, "bytes": content, "mime": mime})
            return {"message": {"name": ident}}
        if path.endswith("get_result_receipt"):
            event_id = kwargs["params"]["event_id"]
            self.receipt_reads.append(event_id)
            # The native installed readback contract binds both an absent
            # receipt and a completed receipt to the exact original event.
            # Verification-only fixture: do not relax the product validator.
            exact = [e for e in self.signed_events if e["event_id"] == event_id]
            if len(exact) != 1:
                raise AssertionError("Readback requested for a non-original event")
            if event_id not in self.receipts:
                return {"message": {"exists": False, "event_id": event_id}}
            return {"message": {
                "exists": True, "event_id": event_id,
                "content_sha256": bridge.digest(exact[0]),
                "receipt": deepcopy(self.receipts[event_id]),
            }}
        if path.endswith("receive_result"):
            event = kwargs["json"]["event"]
            bridge.verify_event(event, kwargs["headers"], SECRET)
            self.signed_events.append(deepcopy(event))
            self.publish_calls.append(event["type"])
            if event["event_id"] in self.receipts:
                return {"message": deepcopy(self.receipts[event["event_id"]])}
            if event["type"] in self.lose_before_commit:
                raise TimeoutError("ERP outcome unknown before acknowledgment")
            if (event["project_id"], event["task_id"]) != (PROJECT, TASK):
                raise ValueError("Callback crossed project/task")
            if event["expected_modified"] != self.task["modified"]:
                raise ValueError("ERP Task was edited before result commit")
            if event["expected_project_revision"] != self.project["modified"]:
                raise ValueError("ERP Project changed")
            for artifact in event.get("artifacts", []):
                from urllib.parse import parse_qs, urlsplit

                file_id = parse_qs(urlsplit(artifact["url"]).query)["fid"][0]
                file_doc = self.files[file_id]
                allowed = {ROLE_USERS[event["role"]], self.service_user}
                if (
                    file_doc["owner"] not in allowed
                    or file_doc["attached_to_name"] != TASK
                    or file_doc["is_private"] != 1
                ):
                    raise ValueError("Callback evidence identity/scope was not verified")
            kind = event["type"]
            if kind == "qa.passed" and event.get("acceptance_passed") is not True:
                raise ValueError("QA callback lacks validated passing acceptance results")
            if kind == "run.started":
                self.advance("QA Reviewing" if event["role"] == "qa" else "Working")
            elif kind == "run.ready":
                self.advance("Pending Review")
                self.implementation = {
                    "invocation": event["invocation_id"],
                    "agent": event["agent_id"],
                    "run": event["run_id"],
                    "delivery": deepcopy(event["result_contract"]["delivery"]),
                }
            elif kind in {"qa.passed", "qa.rejected"}:
                result = event["result_contract"]
                if not self.implementation or (
                    result["implementation_invocation_id"],
                    result["implementation_agent_id"],
                ) != (self.implementation["invocation"], self.implementation["agent"]):
                    raise ValueError("QA does not refer to the actual implementer")
                self.advance("QA APPROVED" if kind == "qa.passed" else "QA REJECTED")
            elif kind == "run.checkpoint":
                self.advance("Working")
            else:
                self.advance("Blocked")
            receipt = {
                "event_id": event["event_id"],
                "run_id": event["run_id"],
                "durable": True,
                "task_id": TASK,
                "status": self.task["status"],
                "modified": self.task["modified"],
            }
            self.activity.append(
                {"id": "technical-" + event["event_id"], "text": "ABiT governed " + kind, "owner": self.service_user}
            )
            self.receipts[event["event_id"]] = receipt
            if kind in self.lose_ack_for:
                self.lose_ack_for.remove(kind)
                raise TimeoutError("ERP committed the original request but its acknowledgment was lost")
            return {"message": deepcopy(receipt)}
        raise AssertionError((method, path))


class ControlledDot:
    """Records external submission boundaries and returns a schema-valid reply."""

    def __init__(self, flow):
        self.flow = flow
        self.prepared = []
        self.calls = []
        self.recorded = []
        self.outcomes = {"developer": "ready_for_review", "qa": "pass"}
        self.unknown = False
        self.entered = asyncio.Event()
        self.release = None
        self.result_mutator = None
        self.after_prepare = None
        self.before_actual_submission = None

    async def prepare(self, row, packet, run_id):
        self.prepared.append((row["invocation_id"], run_id))
        if self.after_prepare:
            self.after_prepare()
        return types.SimpleNamespace(id=row["agent_id"], user_id="verified-owner")

    async def submit(self, row, packet, run_id, automation, bridge, *, before_submit):
        if self.before_actual_submission:
            self.before_actual_submission()
        await before_submit()
        self.calls.append((row["invocation_id"], run_id, row["target_role"]))
        self.entered.set()
        if self.release is not None:
            await self.release.wait()
        if self.unknown:
            return None
        outcome = self.outcomes[row["target_role"]]
        root = self.flow.artifact_root(row)
        root.mkdir(parents=True, exist_ok=True)
        filename = root / "verification.png"
        filename.write_bytes(self.flow.png)
        filename.chmod(0o640)
        evidence = {
            "id": "EVIDENCE-001",
            "kind": "screenshot",
            "uri": "artifact://verification.png",
            "sha256": hashlib.sha256(self.flow.png).hexdigest(),
            "requirement_ids": ["REQ-API-02"],
        }
        implementation = self.flow.erp.implementation
        result = {
            "schema_version": 1,
            "invocation_id": row["invocation_id"],
            "actor": deepcopy(packet["binding"]),
            "project_id": packet["project_id"],
            "task_id": packet["task_id"],
            "task_revision": packet["task_revision"],
            "work_packet_digest": self.flow.bridge_module.packet_digest(packet),
            "outcome": outcome,
            "summary": "Independent observed fixture checks, backed by exact PNG bytes.",
            "test_results": [
                {
                    "test_id": "TEST-API-01",
                    "status": "fail" if outcome == "fail" else "pass",
                    "observed": (
                        "Two dispatches observed." if outcome == "fail" else "One original invocation observed."
                    ),
                    "evidence_ids": ["EVIDENCE-001"],
                }
            ],
            "evidence": [evidence],
            "implementation_invocation_id": (
                implementation["invocation"] if row["target_role"] == "qa" and implementation else None
            ),
            "implementation_agent_id": (
                implementation["agent"] if row["target_role"] == "qa" and implementation else None
            ),
            "defects": (
                [
                    {
                        "id": "BUG-001",
                        "requirement_ids": ["REQ-API-02"],
                        "reproduction": "Submit the same fixture twice.",
                        "expected": "One execution",
                        "observed": "Two executions",
                        "evidence_ids": ["EVIDENCE-001"],
                    }
                ]
                if outcome == "fail"
                else []
            ),
        }
        if row['target_role'] == 'developer' and outcome == 'ready_for_review':
            log = b'Controlled test fixture: one original invocation observed; exit code 0.\n'
            log_file = root / 'tests.txt'
            log_file.write_bytes(log)
            log_file.chmod(0o640)
            result['evidence'][0] = {
                **evidence,
                'kind': 'test_log',
                'uri': 'artifact://tests.txt',
                'sha256': hashlib.sha256(log).hexdigest(),
            }
            delivery = {
                'repository': packet['repository'],
                'base_commit': 'a' * 40,
                'head_commit': 'b' * 40,
                'pull_request_url': packet['repository'] + '/pull/4',
                'changed_paths': ['src/fixture.py'],
                'commit_evidence_id': 'COMMIT-001',
                'test_runs': [
                    {
                        'test_ids': ['TEST-API-01'],
                        'command': 'python -m unittest controlled_fixture',
                        'exit_code': 0,
                        'log_evidence_id': 'EVIDENCE-001',
                    }
                ],
            }
            from open_webui.utils.agentic_contracts.developer_delivery import delivery_manifest

            commit = json.dumps(delivery_manifest(delivery)).encode()
            commit_file = root / 'commit.json'
            commit_file.write_bytes(commit)
            commit_file.chmod(0o640)
            result['evidence'].append(
                {
                    'id': 'COMMIT-001',
                    'kind': 'commit',
                    'uri': 'artifact://commit.json',
                    'sha256': hashlib.sha256(commit).hexdigest(),
                    'requirement_ids': packet['requirement_ids'],
                }
            )
            result['delivery'] = delivery
        if row['target_role'] == 'qa' and packet.get('implementation_delivery'):
            from open_webui.utils.agentic_contracts.developer_delivery import delivery_digest

            result['reviewed_delivery_sha256'] = delivery_digest(packet['implementation_delivery'])
        if self.result_mutator:
            result = self.result_mutator(result)
        self.flow.returned_results[row["invocation_id"]] = deepcopy(result)
        return {"response_text": "AGOV RESULT: " + json.dumps(result)}

    async def record(self, automation, run_id, record):
        self.recorded.append(run_id)


class ExecutorFlow(NestedFixtureCleanup, unittest.IsolatedAsyncioTestCase):
    async def test_invalid_it_action_packet_is_rejected_before_adapter_preflight_or_run(self):
        with patch.dict(ROLE_USERS, {'it_manager': 'ai-operations@abitcons.com'}):
            self.ledger.enroll(PROJECT, 'verified-owner', {'it_manager': ROLE_USERS['it_manager']}, self.db)
            row, _, _ = await self.enqueue(ident='it-malformed-fixture-00001', role='it_manager')
        self.erp.mutate_packet = lambda packet: {
            **packet,
            'tool_action': {
                'request_key': 'invalid-it-fixture',
                'operation': 'inspect',
                'risk': 'routine',
                'parameters': {'command': 'unapproved-shell', 'token': 'fixture-placeholder'},
            },
        }
        adapter = types.SimpleNamespace(preflight=AsyncMock(), prepare=AsyncMock(), submit=AsyncMock())
        with patch.dict(ROLE_USERS, {'it_manager': 'ai-operations@abitcons.com'}):
            receipt = await self.executor.execute(
                row['invocation_id'],
                project_gate=self.project_gate,
                config=self.config,
                adapter=adapter,
                db_path=self.db,
                bridge=self.bridge,
            )
        self.assertIsNone(receipt)
        adapter.preflight.assert_not_awaited()
        adapter.prepare.assert_not_awaited()
        adapter.submit.assert_not_awaited()
        self.assertEqual([], self.erp.publish_calls)
        self.assertIsNone(self.ledger.find(row['invocation_id'], self.db)['automation_run_id'])

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "governance.sqlite"
        package = types.ModuleType("open_webui")
        package.__path__ = [str(UTILS.parent)]
        utils = types.ModuleType("open_webui.utils")
        utils.__path__ = [str(UTILS)]
        env = types.ModuleType("open_webui.env")
        env.DATA_DIR = self.root
        self.import_patch = patch.dict(
            sys.modules, {"open_webui": package, "open_webui.utils": utils, "open_webui.env": env}
        )
        self.import_patch.start()
        self.addCleanup(self.import_patch.stop)
        # Fresh real helper modules; no config/internal.db/main import occurs.
        for name in list(sys.modules):
            if name.startswith("open_webui.utils.agentic_") or name in {
                "open_webui.utils.erp_dot_workflow",
                "open_webui.utils.erp_task_resolution",
                "open_webui.utils.erp_status_write",
                "open_webui.utils.erp_workspace",
            }:
                sys.modules.pop(name)
        self.modules = {
            name: importlib.import_module("open_webui.utils." + name)
            for name in (
                "agentic_governance",
                "agentic_bridge",
                "agentic_executor",
                "agentic_recovery",
                "agentic_artifacts",
                "agentic_result_store",
                "agentic_ownership",
            )
        }
        self.ledger = self.modules["agentic_governance"]
        self.bridge_module = self.modules["agentic_bridge"]
        gateway = importlib.import_module("open_webui.utils.agentic_gateway_sessions")
        patch.object(gateway, "edge_secret", return_value=SECRET).start()
        self.executor = self.modules["agentic_executor"]
        locks = importlib.import_module("open_webui.utils.erp_status_write")
        self.addCleanup(patch.stopall)
        patch.object(locks, "LOCK_ROOT", self.root / "locks").start()
        patch.object(self.modules["agentic_recovery"], "FORMAT_ROOT",
                     self.root / "absent-format-captures").start()
        patch.object(self.modules["agentic_artifacts"], "artifact_directory", self.artifact_root).start()
        self.config = {"agentic_artifact_roots": {PROJECT: str(self.root / "artifacts")}}
        self.erp = FakeERP(self.modules)
        self.bridge = object.__new__(self.bridge_module.ERPBridge)
        self.bridge.erp = self.erp
        self.bridge.secret = SECRET
        self.bridge.config = self.config
        self.ledger.enroll(PROJECT, "verified-owner", ROLE_USERS, self.db)
        self.ledger.project_control(
            PROJECT,
            "enable",
            actor="authorized-manager@example.test",
            policy_revision=self.erp.project["modified"],
            db_path=self.db,
        )
        image = BytesIO()
        Image.new("RGB", (8, 8), (16, 150, 220)).save(image, format="PNG")
        self.png = image.getvalue()
        self.returned_results = {}
        self.adapter = ControlledDot(self)
        self.gate_calls = 0
        self.validator = importlib.import_module("open_webui.utils.agentic_contracts.validator")

    def artifact_root(self, row, *args):
        return self.root / "artifacts" / row["erp_task"] / row["invocation_id"]

    async def project_gate(self, project, config):
        self.gate_calls += 1
        if project != PROJECT or not self.erp.project["enabled"] or self.erp.project["status"] != "Open":
            raise ValueError("Actual ERP project gate rejected")
        return deepcopy(self.erp.project), {
            "enabled": True,
            'pm_task_automation_enabled': True,
            "project_status": "Open",
            "assigned_user": "ai-projects@abitcons.com",
            "revision": self.erp.project["modified"],
        }

    async def enqueue(self, ident="developer-fixture-invocation-001", role="developer"):
        packet = await self.bridge.packet(
            PROJECT, TASK, role, self.ledger.agent_id(PROJECT, role), self.erp.task["revision"]
        )
        self.assertEqual(self.validator.validate_work_packet(packet), [])
        _, gate = await self.project_gate(PROJECT, self.config)
        row, created = self.ledger.enqueue(
            invocation_id=ident,
            project=PROJECT,
            task=TASK,
            from_role="project_manager",
            target_role=role,
            task_revision=packet["task_revision"],
            context="ERP-scoped acceptance work",
            work_packet=packet,
            gate=gate,
            actor="authenticated-pm",
            db_path=self.db,
        )
        return row, packet, created

    async def execute(self, ident):
        return await self.executor.execute(
            ident,
            project_gate=self.project_gate,
            config=self.config,
            adapter=self.adapter,
            db_path=self.db,
            bridge=self.bridge,
        )

    async def test_real_gateway_adapter_cannot_publish_model_only_developer_delivery(self):
        row, _, _ = await self.enqueue()
        self.adapter.requires_governed_gateway = True
        self.assertIsNone(await self.execute(row['invocation_id']))
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['state'], 'uncertain')
        self.assertEqual(self.erp.uploads, [])
        self.assertEqual(self.adapter.recorded, [])
        self.assertNotIn(self.erp.task['status'], {'Completed', 'QA APPROVED', 'Pending Review'})

    async def test_real_gateway_qa_cannot_publish_pass_without_independent_server_receipt(self):
        row, _, _ = await self.enqueue()
        self.assertIsNotNone(await self.execute(row['invocation_id']))
        qa, _, _ = await self.handoff(row['invocation_id'], 'qa', 'qa-gateway-proof-fixture-001')
        self.adapter.requires_governed_gateway = True
        prior_uploads = len(self.erp.uploads)
        self.assertIsNone(await self.execute(qa['invocation_id']))
        self.assertEqual(self.ledger.find(qa['invocation_id'], self.db)['state'], 'uncertain')
        self.assertEqual(len(self.erp.uploads), prior_uploads)
        self.assertNotIn(self.erp.task['status'], {'Completed', 'QA APPROVED'})

    async def handoff(self, source, target, ident):
        prior = self.ledger.find(source, self.db, include_private=True)
        packet = await self.bridge.packet(
            PROJECT, TASK, target, self.ledger.agent_id(PROJECT, target), self.erp.task["revision"]
        )
        _, gate = await self.project_gate(PROJECT, self.config)
        row, created = self.ledger.handoff(
            source_invocation_id=source,
            source_run_id=prior["automation_run_id"],
            source_lease_token=prior["lease_token"],
            invocation_id=ident,
            project=PROJECT,
            task=TASK,
            from_role=prior["target_role"],
            target_role=target,
            task_revision=packet["task_revision"],
            context="Independent acceptance work" if target == "qa" else "Rework the observed defect",
            work_packet=packet,
            gate=gate,
            actor="authenticated-specialist",
            db_path=self.db,
        )
        return row, packet, created

    async def test_developer_then_separate_qa_pass_with_real_artifact_bytes_and_receipt(self):
        developer, packet, _ = await self.enqueue()
        receipt = await self.execute(developer["invocation_id"])
        self.assertIsNotNone(receipt)
        self.assertEqual(self.erp.task["status"], "Pending Review")
        self.assertEqual(self.ledger.find(developer["invocation_id"], self.db)["state"], "execution_finished")
        qa, qa_packet, _ = await self.handoff(developer["invocation_id"], "qa", "qa-fixture-invocation-001")
        approved = await self.execute(qa["invocation_id"])
        self.assertEqual(approved["status"], "QA APPROVED")
        self.assertEqual([r[2] for r in self.adapter.calls], ["developer", "qa"])
        self.assertEqual(len({run for _, run, _ in self.adapter.calls}), 2)
        self.assertEqual(len(self.erp.uploads), 3)
        self.assertEqual(sum(upload["bytes"] == self.png for upload in self.erp.uploads), 1)
        self.assertTrue(any(b'"base_commit"' in upload["bytes"] for upload in self.erp.uploads))
        stored = self.modules["agentic_result_store"].get_result(qa["invocation_id"], self.db)
        self.assertEqual(stored["phase"], "published")
        self.assertEqual(stored["event"]["implementation_run_id"], self.erp.implementation["run"])
        self.assertEqual(stored["event"]["result_contract"]["implementation_invocation_id"], developer["invocation_id"])
        self.assertTrue(stored["event"]["artifacts"][0]["url"].startswith("https://erp.abit.ai/private/files/"))
        self.assertTrue(
            self.ledger.verify_completion(
                developer["invocation_id"],
                qa["invocation_id"],
                self.bridge_module.digest(stored["event"]["artifacts"]),
                self.bridge_module.digest(approved),
                "erp-verified-publisher",
                db_path=self.db,
            )
        )

    async def test_real_dot_adapter_requires_enforced_scope_before_any_run_or_erp_start(self):
        scope = importlib.import_module('open_webui.utils.agentic_relay_scope')
        gateway = importlib.import_module('open_webui.utils.agentic_tool_gateway')
        row, _, _ = await self.enqueue()
        actual = self.executor.DotAdapter(None)
        actual.prepare = AsyncMock(side_effect=AssertionError('No run may be prepared without enforced tools'))
        with (
            patch.object(self.ledger, 'path', return_value=self.db),
            patch.object(
                scope,
                'require_relay_scope',
                new=AsyncMock(side_effect=gateway.CapabilityUnavailable('Scoped relay proof unavailable')),
            ),
        ):
            self.assertIsNone(
                await self.executor.execute(
                    row['invocation_id'],
                    project_gate=self.project_gate,
                    config=self.config,
                    adapter=actual,
                    db_path=self.db,
                    bridge=self.bridge,
                )
            )
        actual.prepare.assert_not_awaited()
        self.assertEqual(self.erp.publish_calls, [])
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['state'], 'blocked')

    async def test_scoped_transport_is_rechecked_at_actual_submission_boundary(self):
        gateway = importlib.import_module('open_webui.utils.agentic_tool_gateway')
        row, _, _ = await self.enqueue()
        self.adapter.scope_check = AsyncMock(
            side_effect=gateway.CapabilityUnavailable('Scope revoked while waiting for relay slot')
        )
        self.assertIsNone(await self.execute(row['invocation_id']))
        self.adapter.scope_check.assert_awaited_once()
        self.assertEqual(self.adapter.calls, [])
        current = self.ledger.find(row['invocation_id'], self.db)
        self.assertIsNone(current['submitted_at'])
        self.assertEqual(current['state'], 'uncertain')

    async def test_exact_initial_and_final_proofs_are_returned_to_transport(self):
        row, _, _ = await self.enqueue()
        initial = {'fixture_initial_verified_proof': 'original-preflight'}
        final = {'fixture_final_verified_proof': 'actual-dispatch-slot'}
        self.adapter.preflight = AsyncMock(return_value=deepcopy(initial))
        self.adapter.scope_check = AsyncMock(return_value=deepcopy(final))
        original_submit = self.adapter.submit
        observed = {}

        async def submit(claimed, packet, run_id, automation, bridge, *, before_submit):
            observed['preflight'] = deepcopy(claimed['_relay_scope_preflight'])

            async def guard():
                proof = await before_submit()
                observed['submission'] = deepcopy(proof)
                return proof

            return await original_submit(claimed, packet, run_id, automation, bridge, before_submit=guard)

        self.adapter.submit = submit
        self.assertIsNotNone(await self.execute(row['invocation_id']))
        self.assertEqual(observed, {'preflight': initial, 'submission': final})
        self.adapter.scope_check.assert_awaited_once()

    async def test_qa_failure_rework_and_second_independent_pass_is_ordered(self):
        developer, _, _ = await self.enqueue()
        await self.execute(developer["invocation_id"])
        qa, _, _ = await self.handoff(developer["invocation_id"], "qa", "qa-reject-invocation-001")
        self.adapter.outcomes["qa"] = "fail"
        rejected = await self.execute(qa["invocation_id"])
        self.assertEqual(rejected["status"], "QA REJECTED")
        self.assertEqual(len(self.returned_results[qa["invocation_id"]]["defects"]), 1)
        # This is the ERP-approved rework transition, not a model status write.
        self.erp.advance("Open")
        self.erp.task["revision"] = "task-inputs-rework-2"
        rework, _, _ = await self.handoff(qa["invocation_id"], "developer", "developer-rework-invocation-001")
        await self.execute(rework["invocation_id"])
        reviewer, _, _ = await self.handoff(rework["invocation_id"], "qa", "qa-rework-pass-invocation-001")
        self.adapter.outcomes["qa"] = "pass"
        receipt = await self.execute(reviewer["invocation_id"])
        self.assertEqual(receipt["status"], "QA APPROVED")
        self.assertEqual([r[2] for r in self.adapter.calls], ["developer", "qa", "developer", "qa"])
        self.assertEqual(len({r[0] for r in self.adapter.calls}), 4)
        self.assertEqual(
            self.returned_results[reviewer["invocation_id"]]["implementation_invocation_id"], rework["invocation_id"]
        )

    async def test_parallel_duplicate_execute_and_reconciliation_never_repeat_model(self):
        row, _, _ = await self.enqueue()
        self.adapter.release = asyncio.Event()
        first = asyncio.create_task(self.execute(row["invocation_id"]))
        await asyncio.wait_for(self.adapter.entered.wait(), timeout=5)
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.adapter.release.set()
        receipt = await first
        self.assertIsNotNone(receipt)
        self.assertIsNone(await self.execute(row["invocation_id"]))
        for _ in range(3):
            self.assertEqual(
                await self.executor.reconcile_publication(row["invocation_id"], self.bridge, self.db), receipt
            )
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.erp.publish_calls, ["run.started", "run.ready"])
        self.assertEqual(len(self.erp.uploads), 2)

    async def test_unknown_erp_result_ack_reads_receipt_without_model_or_callback_replay(self):
        row, _, _ = await self.enqueue()
        self.erp.lose_ack_for.add("run.ready")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.erp.task["status"], "Pending Review")
        saved = self.modules["agentic_result_store"].get_result(row["invocation_id"], self.db)
        self.assertEqual(saved["phase"], "uncertain")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        receipt = await self.executor.reconcile_publication(row["invocation_id"], self.bridge, self.db)
        self.assertEqual(receipt["status"], "Pending Review")
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.erp.publish_calls, ["run.started", "run.ready"])
        self.assertEqual(len(self.erp.receipt_reads), 1)

    async def test_unknown_erp_start_ack_prevents_any_model_submission(self):
        row, _, _ = await self.enqueue()
        self.erp.lose_ack_for.add("run.started")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.ledger.find(row["invocation_id"], self.db)["state"], "uncertain")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.erp.publish_calls, ["run.started"])

    async def test_uncertain_negative_receipt_never_authorizes_repost_or_model_replay(self):
        row, _, _ = await self.enqueue()
        self.erp.lose_before_commit.add("run.ready")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        for _ in range(2):
            self.assertIsNone(await self.executor.reconcile_publication(row["invocation_id"], self.bridge, self.db))
        self.assertEqual(self.erp.publish_calls, ["run.started", "run.ready"])
        self.assertEqual(len(self.adapter.calls), 1)

    async def test_unknown_dot_submission_stays_fenced_and_is_never_replayed(self):
        row, _, _ = await self.enqueue()
        self.adapter.unknown = True
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.ledger.find(row["invocation_id"], self.db)["state"], "uncertain")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.ledger.recoverable(self.db)["queued_for_reconciliation"], [])
        self.assertEqual(len(self.adapter.calls), 1)

    async def test_lost_start_ack_recovers_same_run_before_first_model_submission(self):
        recovery = importlib.import_module('open_webui.utils.agentic_recovery')
        row, _, _ = await self.enqueue()
        self.erp.lose_ack_for.add('run.started')
        self.assertIsNone(await self.execute(row['invocation_id']))
        original = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        self.assertIsNone(original['submitted_at'])
        self.assertEqual(self.adapter.calls, [])
        automation = types.SimpleNamespace(
            id=row['agent_id'],
            user_id='verified-owner',
            meta={
                'governance_managed': True,
                'agentic_project': PROJECT,
                'agentic_role': 'developer',
                'erp_role_user': ROLE_USERS['developer'],
            },
        )

        async def no_original_model(*args):
            return None

        receipt = await recovery.recover_original(
            row['invocation_id'],
            config=self.config,
            project_gate=self.project_gate,
            bridge=self.bridge,
            db_path=self.db,
            reader=no_original_model,
            adapter=self.adapter,
            automation=automation,
        )
        self.assertEqual(receipt['status'], 'Pending Review')
        self.assertEqual(len(self.adapter.prepared), 1)
        self.assertEqual(self.adapter.calls, [(row['invocation_id'], original['automation_run_id'], 'developer')])
        self.assertEqual(self.erp.publish_calls, ['run.started', 'run.ready'])
        self.assertEqual(
            self.ledger.find(row['invocation_id'], self.db)['automation_run_id'], original['automation_run_id']
        )

    async def _lost_completed_original(self):
        row, _, _ = await self.enqueue()
        with patch.object(
            self.executor, 'complete_original', side_effect=TimeoutError('Process ended after the original reply')
        ):
            self.assertIsNone(await self.execute(row['invocation_id']))
        original = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        self.assertEqual(original['state'], 'uncertain')
        automation = types.SimpleNamespace(
            id=row['agent_id'],
            user_id='verified-owner',
            meta={
                'governance_managed': True,
                'agentic_project': PROJECT,
                'agentic_role': 'developer',
                'erp_role_user': ROLE_USERS['developer'],
            },
        )

        async def observe(stored, specialist):
            self.assertEqual(stored['automation_run_id'], original['automation_run_id'])
            return {'response_text': 'AGOV RESULT: ' + json.dumps(self.returned_results[row['invocation_id']])}

        return original, automation, observe


    async def _accepted_invalid_developer(self, *, failure_receipt=False, response_override=None):
        """A real immutable provider/scope receipt around an offline invalid result."""
        self.adapter.outcomes['developer'] = 'fail'
        row, automation, observe = await self._lost_completed_original()
        packet = json.loads(row['work_packet'])
        response = (await observe(row, automation))['response_text']
        failed_evidence = None
        if failure_receipt:
            result = deepcopy(self.returned_results[row['invocation_id']])
            content = b'Controlled registered test failed: exit code 2.\\n'
            file = self.artifact_root(row) / 'registered-failure.txt'
            file.write_bytes(content)
            file.chmod(0o640)
            failed_evidence = {
                **result['evidence'][0], 'kind': 'test_log',
                'uri': 'artifact://registered-failure.txt',
                'sha256': hashlib.sha256(content).hexdigest(),
            }
            result['evidence'][0] = failed_evidence
            response = 'AGOV RESULT: ' + json.dumps(result)
        if response_override is not None:
            response = response_override
        primary = importlib.import_module('open_webui.utils.abitdot_primary')
        relay = importlib.import_module('open_webui.utils.abitdot_primary_relay')
        scope_module = importlib.import_module('open_webui.utils.agentic_relay_scope')
        gateway = importlib.import_module('open_webui.utils.agentic_gateway_sessions')
        scope = scope_module.scope_for_packet(row, packet, automation.user_id, 'a' * 64,
                                               'dot-fixture-000001', row['automation_run_id'])
        now = int(__import__('time').time())
        proof = {
            'protocol_version': 1, 'scope': scope, 'scope_digest': self.bridge_module.digest(scope),
            'enforced': True, 'read_only': True, 'default_deny': True,
            'enforcement_mode': 'governed_action_gateway',
            'enforcement_boundary': 'gateway_operations_and_managed_erp',
            'excluded_surfaces': ['owner_account_plugins'], 'gateway_session_id': 'held-original-fixture',
            'enforced_tool_scopes': scope['tool_scopes'], 'external_write_allowlist': [],
            'proof_id': 'held-original-preflight', 'issued_at': now, 'expires_at': now + 30,
        }
        envelope = primary.build_project_envelope(
            owner=automation.user_id, automation={
                'id': row['agent_id'], 'user_id': automation.user_id,
                'data': {'prompt': 'Offline original result fixture'},
                'meta': {'governance_managed': True, 'erp_task': row['erp_task'],
                         'erp_role': row['target_role'], 'governance_project': row['erp_project'],
                         'governance_packet_digest': scope['work_packet_digest'],
                         'governance_scope_digest': self.bridge_module.digest(scope)},
            }, run_id=row['automation_run_id'], dot_id=scope['dot_id'])
        admission = {'protocol_version': 1, 'scope': scope, 'preflight_proof': proof,
                     'submission_proof': {**proof, 'proof_id': 'held-original-submission'}}
        envelope['governance_scope'] = admission
        receipt = relay.receipt_from_relay(envelope, {
            'dot_handoff': True, 'account_id': scope['account_id'], 'response': response,
            'conversation_url': 'https://chatgpt.com/c/offline-original-fixture',
            'scope_receipt': gateway.receipt(admission),
        }, scope['account_id'])
        self.assertEqual(receipt['status'], 'accepted')
        with primary.ledger(self.root / 'abitdot-primary.sqlite') as provider:
            self.assertTrue(primary.claim(provider, envelope)[0])
            self.assertEqual(primary.record_receipt(provider, envelope, receipt)['state'], 'delegated')
            record = dict(provider.execute('SELECT * FROM dot_primary_runs').fetchone())
        with gateway.connect(self.db) as db:
            db.execute('INSERT INTO governance_gateway_session VALUES(?,?,?,?,?,?,?,?)', (
                'held-original-fixture', row['invocation_id'], json.dumps(scope), json.dumps(admission),
                'offline-connection-hash', None, 'admitted', now))
            if failed_evidence is not None:
                db.execute('INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,?,?,?)', (
                    'held-original-fixture', 'registered-original-failure', 'b' * 64,
                    'repository.test', 'completed', json.dumps({
                        'test_id': 'registered_fixture_typecheck', 'exit_code': 2,
                        'evidence': {'uri': failed_evidence['uri'], 'sha256': failed_evidence['sha256']},
                    }), now, now))
        return row, packet, automation, record

    async def _recover_fixture_record(self, row, automation, record):
        return await self.modules['agentic_recovery'].recover_original(
            row['invocation_id'], config=self.config, project_gate=self.project_gate,
            bridge=self.bridge, db_path=self.db, reader=AsyncMock(return_value=record),
            adapter=self.adapter, automation=automation)

    def _rejection_rows(self, invocation):
        with self.ledger.connect(self.db) as db:
            return [json.loads(v[0]) for v in db.execute(
                "SELECT payload FROM governance_event WHERE invocation_id=? AND kind='result_contract_rejected'",
                (invocation,))]

    async def test_invalid_developer_original_is_held_once_without_success_or_publication(self):
        row, packet, automation, record = await self._accepted_invalid_developer()
        before_provider = (self.root / 'abitdot-primary.sqlite').read_bytes()
        with self.ledger.connect(self.db) as db:
            before_lease = tuple(db.execute('SELECT * FROM governance_task_lease').fetchone())
            # A returned reply does not prove that every gateway call is settled.
            db.execute('INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,?,?,?)', (
                'held-original-fixture', 'unresolved-offline-action', 'a' * 64,
                'repository.test', 'executing', None, 1, 1))
        maintenance = importlib.import_module('open_webui.utils.agentic_maintenance')
        with patch.object(maintenance, 'settle_reference', side_effect=AssertionError('No terminal proof')):
            self.assertIsNone(await self._recover_fixture_record(row, automation, record))
            self.assertIsNone(await self._recover_fixture_record(row, automation, record))
        current = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        self.assertEqual(current['state'], 'uncertain')
        self.assertIn('contract rejected', current['reason'])
        for key in ('automation_run_id', 'lease_token', 'lease_fence', 'work_packet', 'packet_hash'):
            self.assertEqual(current[key], row[key])
        self.assertEqual(self.adapter.recorded, [])
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.erp.publish_calls, ['run.started'])
        self.assertEqual(self.erp.uploads, [])
        self.assertEqual(before_provider, (self.root / 'abitdot-primary.sqlite').read_bytes())
        audit = self._rejection_rows(row['invocation_id'])
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]['raw_reply_sha256'], hashlib.sha256(record['response_text'].encode()).hexdigest())
        self.assertEqual(audit[0]['error_sha256'], hashlib.sha256(
            b'Only independent QA may return a verification verdict').hexdigest())
        self.assertNotIn(record['response_text'], json.dumps(audit))
        self.assertNotIn(row['lease_token'], json.dumps(audit))
        with self.ledger.connect(self.db) as db:
            self.assertEqual(tuple(db.execute('SELECT * FROM governance_task_lease').fetchone()), before_lease)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM governance_local_result').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM governance_result').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT state FROM governance_gateway_call').fetchone()[0], 'executing')

    async def test_contract_rejection_preserves_stop_and_cancellation_reason(self):
        row, _, automation, record = await self._accepted_invalid_developer()
        self.ledger.request_cancel(row['invocation_id'], 'human@example.test', self.db)
        before = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        self.assertIsNone(await self._recover_fixture_record(row, automation, record))
        after = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        self.assertEqual(after, before)
        self.assertEqual(len(self._rejection_rows(row['invocation_id'])), 1)
        self.assertEqual(self.adapter.recorded, [])
        self.assertEqual(self.erp.publish_calls, ['run.started'])

    async def test_contract_rejection_refuses_changed_identity_receipt_and_existing_result(self):
        row, packet, automation, record = await self._accepted_invalid_developer()
        store = self.modules['agentic_result_store']
        with self.assertRaises(self.executor.OriginalResultContractError) as caught:
            self.executor.decode_result(record['response_text'], packet, row['invocation_id'])
        for key, value in (('automation_run_id', 'different-original-run'), ('lease_token', 'wrong-token'),
                           ('lease_fence', row['lease_fence'] + 1), ('packet_hash', 'f' * 64)):
            with self.subTest(identity=key), self.assertRaises(ValueError):
                store.hold_contract_rejection({**row, key: value}, packet, record, automation, caught.exception, self.db)
        for key in ('response_text', 'receipt', 'scope_receipt_json', 'conversation_url'):
            with self.subTest(provider_field=key), self.assertRaises(ValueError):
                store.hold_contract_rejection(row, packet, {**record, key: record[key] + 'changed'},
                                               automation, caught.exception, self.db)
        with self.assertRaises(ValueError):
            store.hold_contract_rejection(row, packet, {**record, 'format_correction_provenance': {}},
                                           automation, caught.exception, self.db)
        self.assertEqual(self._rejection_rows(row['invocation_id']), [])
        for table in ('governance_local_result', 'governance_result'):
            with self.ledger.connect(self.db) as db:
                store._schema(db)
                if table == 'governance_local_result':
                    db.execute('INSERT INTO governance_local_result VALUES(?,?,?,?)',
                               (row['invocation_id'], row['automation_run_id'], '{}', 1))
                else:
                    db.execute('INSERT INTO governance_result VALUES(?,?,?,?,?,?,?,?,?)',
                               (row['invocation_id'], row['automation_run_id'], 'a' * 64,
                                '{}', '{}', 'pending', None, 1, 1))
            with self.subTest(saved=table), self.assertRaisesRegex(ValueError, 'saved result'):
                store.hold_contract_rejection(row, packet, record, automation, caught.exception, self.db)
            with self.ledger.connect(self.db) as db:
                db.execute('DELETE FROM ' + table)
        self.assertEqual(self._rejection_rows(row['invocation_id']), [])
        self.assertEqual(self.adapter.recorded, [])

    async def test_parse_rejection_is_typed_but_unrelated_validation_errors_stay_uncertain(self):
        row, packet, automation, record = await self._accepted_invalid_developer()
        with self.assertRaises(self.executor.OriginalResultContractError) as caught:
            self.executor.decode_result('no contract returned', packet, row['invocation_id'])
        self.assertEqual(caught.exception.stage, 'parse')
        with patch.object(self.executor, '_decode_original_result', side_effect=OSError('validator source unavailable')):
            with self.assertRaises(OSError):
                await self._recover_fixture_record(row, automation, record)
        self.assertEqual(self._rejection_rows(row['invocation_id']), [])
        self.assertEqual(self.adapter.recorded, [])
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['state'], 'uncertain')

    async def test_valid_developer_blocked_result_keeps_genuine_failing_test_evidence(self):
        row, _, _ = await self.enqueue()
        self.adapter.outcomes['developer'] = 'blocked'
        def failed_test(value):
            value['test_results'][0]['status'] = 'fail'
            return value
        self.adapter.result_mutator = failed_test
        receipt = await self.execute(row['invocation_id'])
        self.assertEqual(receipt['status'], 'Blocked')
        self.assertEqual(len(self.adapter.recorded), 1)
        saved = self.modules['agentic_result_store'].get_result(row['invocation_id'], self.db)
        self.assertEqual(saved['result']['outcome'], 'blocked')
        self.assertEqual(saved['result']['test_results'][0]['status'], 'fail')
        self.assertEqual(self._rejection_rows(row['invocation_id']), [])
        self.assertNotIn('qa.passed', self.erp.publish_calls)


    async def test_proof_bound_legacy_developer_failure_publishes_blocker_without_qa_verdict(self):
        row, packet, automation, record = await self._accepted_invalid_developer(failure_receipt=True)
        self.config['agentic_pm_blocker_triage'] = True
        self.adapter.requires_governed_gateway = True
        raw = record['response_text']
        before_provider = (self.root / 'abitdot-primary.sqlite').read_bytes()
        recorder = self.adapter.record
        async def after_verified_artifacts(*args):
            self.assertEqual(len(self.erp.uploads), 1)
            await recorder(*args)
        with patch.object(self.adapter, 'record', side_effect=after_verified_artifacts):
            receipt = await self._recover_fixture_record(row, automation, record)
        self.assertEqual(receipt['status'], 'Blocked')
        saved = self.modules['agentic_result_store'].get_result(row['invocation_id'], self.db)
        self.assertEqual(saved['result'], json.loads(raw.split('AGOV RESULT: ', 1)[1]))
        self.assertEqual(saved['result']['outcome'], 'fail')
        self.assertEqual(saved['event']['type'], 'run.blocked')
        self.assertFalse(saved['event']['acceptance_passed'])
        self.assertIsNone(self.ledger.find(row['invocation_id'], self.db)['qa_verdict'])
        self.assertEqual(self.erp.publish_calls, ['run.started', 'run.blocked'])
        self.assertEqual(len(self.adapter.recorded), 1)
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(before_provider, (self.root / 'abitdot-primary.sqlite').read_bytes())
        self.assertEqual(self._rejection_rows(row['invocation_id']), [])
        with self.ledger.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM governance_event WHERE kind='implementation_failure_diagnostic'"
            ).fetchone()[0], 1)

    async def test_failure_diagnostic_audit_requires_current_owned_run_packet_and_fence(self):
        row, packet, automation, record = await self._accepted_invalid_developer(failure_receipt=True)
        helper = importlib.import_module('open_webui.utils.agentic_blocker_review')
        result = json.loads(record['response_text'].split('AGOV RESULT: ', 1)[1])
        proof = helper.failure_proof(row, result, self.db)
        self.assertTrue(proof)
        before = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        for key, value in (('automation_run_id', 'different-run'), ('lease_token', 'wrong-token'),
                           ('lease_fence', row['lease_fence'] + 1), ('packet_hash', 'a' * 64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                helper.record_failure({**row, key: value}, proof, self.db)
        with self.assertRaises(ValueError):
            helper.record_failure(row, {**proof, 'run_id': 'different-run'}, self.db)
        with self.ledger.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM governance_event WHERE kind='implementation_failure_diagnostic'"
            ).fetchone()[0], 0)
            db.execute('UPDATE governance_task_lease SET fence=fence+1')
        with self.assertRaises(ValueError):
            helper.record_failure(row, proof, self.db)
        with self.ledger.connect(self.db) as db:
            db.execute('UPDATE governance_task_lease SET fence=fence-1')
        helper.record_failure(row, proof, self.db)
        helper.record_failure(row, proof, self.db)
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db, include_private=True), before)
        self.assertEqual(self.adapter.recorded, [])
        with self.ledger.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM governance_event WHERE kind='implementation_failure_diagnostic'"
            ).fetchone()[0], 1)
            lease = db.execute('SELECT invocation_id,fence FROM governance_task_lease').fetchone()
            self.assertEqual(tuple(lease), (row['invocation_id'], row['lease_fence']))

    async def test_failure_proof_needs_same_original_failed_call_and_exact_evidence(self):
        row, _, _, record = await self._accepted_invalid_developer(failure_receipt=True)
        helper = importlib.import_module('open_webui.utils.agentic_blocker_review')
        result = json.loads(record['response_text'].split('AGOV RESULT: ', 1)[1])
        self.assertTrue(helper.failure_proof(row, result, self.db))
        for wrong in ({**result, 'defects': []}, {**result, 'evidence': []},
                      {**result, 'implementation_invocation_id': 'claimed-implementation'},
                      {**result, 'outcome': 'pass'}):
            self.assertIsNone(helper.failure_proof(row, wrong, self.db))
        self.assertIsNone(helper.failure_proof({**row, 'invocation_id': 'other-original'}, result, self.db))
        with self.ledger.connect(self.db) as db:
            saved = db.execute('SELECT result_json FROM governance_gateway_call').fetchone()[0]
            successful = {**json.loads(saved), 'exit_code': 0}
            db.execute('UPDATE governance_gateway_call SET result_json=?', (json.dumps(successful),))
        self.assertIsNone(helper.failure_proof(row, result, self.db))

    async def test_enabled_failure_routing_holds_only_pure_parse_rejection(self):
        row, _, automation, record = await self._accepted_invalid_developer(
            response_override='AGOV RESULT: {malformed-json}')
        self.config['agentic_pm_blocker_triage'] = True
        self.adapter.requires_governed_gateway = True
        helper = importlib.import_module('open_webui.utils.agentic_blocker_review')
        with patch.object(helper, 'failure_proof', side_effect=AssertionError('Parser must reject first')):
            self.assertIsNone(await self._recover_fixture_record(row, automation, record))
        self.assertEqual(self._rejection_rows(row['invocation_id'])[0]['stage'], 'parse')
        self.assertEqual(self.adapter.recorded, [])
        self.assertEqual(self.erp.publish_calls, ['run.started'])

    async def test_failure_proof_io_or_authority_error_is_not_contract_rejection(self):
        row, _, automation, record = await self._accepted_invalid_developer()
        self.config['agentic_pm_blocker_triage'] = True
        self.adapter.requires_governed_gateway = True
        helper = importlib.import_module('open_webui.utils.agentic_blocker_review')
        for error in (OSError('Controlled unavailable receipt'), ValueError('Controlled stale authority')):
            with self.subTest(error=type(error).__name__), patch.object(
                    helper, 'failure_proof', side_effect=error), self.assertRaises(type(error)):
                await self._recover_fixture_record(row, automation, record)
        self.assertEqual(self._rejection_rows(row['invocation_id']), [])
        self.assertEqual(self.adapter.recorded, [])
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['state'], 'uncertain')

    async def test_restart_recovers_original_reply_and_same_run_without_model_replay(self):
        recovery = importlib.import_module('open_webui.utils.agentic_recovery')
        original, automation, observe = await self._lost_completed_original()
        args = dict(
            config=self.config,
            project_gate=self.project_gate,
            bridge=self.bridge,
            db_path=self.db,
            reader=observe,
            adapter=self.adapter,
            automation=automation,
        )
        receipt = await recovery.recover_original(original['invocation_id'], **args)
        self.assertEqual(receipt['status'], 'Pending Review')
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.adapter.recorded, [original['automation_run_id']])
        self.assertEqual(
            self.ledger.find(original['invocation_id'], self.db)['automation_run_id'], original['automation_run_id']
        )
        self.assertEqual(await recovery.recover_original(original['invocation_id'], **args), receipt)
        self.assertEqual(self.erp.publish_calls, ['run.started', 'run.ready'])

    async def test_original_reply_recovery_rejects_changed_business_context(self):
        recovery = importlib.import_module('open_webui.utils.agentic_recovery')
        original, automation, observe = await self._lost_completed_original()
        self.erp.activity.append(
            {
                'id': 'new-human-note',
                'text': 'Change the acceptance scope',
                'modified': 'later',
                'owner': 'human@example.test',
            }
        )
        with self.assertRaisesRegex(ValueError, 'ERP inputs changed'):
            await recovery.recover_original(
                original['invocation_id'],
                config=self.config,
                project_gate=self.project_gate,
                bridge=self.bridge,
                db_path=self.db,
                reader=observe,
                adapter=self.adapter,
                automation=automation,
            )
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.erp.publish_calls, ['run.started'])
        self.assertEqual(self.ledger.find(original['invocation_id'], self.db)['state'], 'uncertain')

    async def test_stop_keeps_recovered_reply_as_evidence_without_erp_completion(self):
        recovery = importlib.import_module('open_webui.utils.agentic_recovery')
        original, automation, observe = await self._lost_completed_original()
        self.ledger.request_cancel(original['invocation_id'], 'human@example.test', self.db)
        self.assertIsNone(
            await recovery.recover_original(
                original['invocation_id'],
                config=self.config,
                project_gate=self.project_gate,
                bridge=self.bridge,
                db_path=self.db,
                reader=observe,
                adapter=self.adapter,
                automation=automation,
            )
        )
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.erp.publish_calls, ['run.started'])
        self.assertEqual(self.ledger.find(original['invocation_id'], self.db)['state'], 'cancel_requested')
        self.assertIsNone(self.modules['agentic_result_store'].get_result(original['invocation_id'], self.db))
        self.assertEqual(self.erp.uploads, [])
        with self.ledger.connect(self.db) as db:
            saved = db.execute(
                'SELECT run_id FROM governance_local_result WHERE invocation_id=?', (original['invocation_id'],)
            ).fetchone()
        self.assertEqual(saved[0], original['automation_run_id'])

    async def test_changed_workpacket_rejects_before_model_and_run_creation(self):
        row, _, _ = await self.enqueue()
        self.erp.mutate_packet = lambda p: {**p, "activity_digest": "f" * 64}
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.prepared, [])
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.erp.publish_calls, [])

    async def test_paused_project_rejects_before_model(self):
        row, _, _ = await self.enqueue()
        self.ledger.project_control(PROJECT, "pause", actor="erp-manager", db_path=self.db)
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.erp.publish_calls, [])

    async def test_gate_revoked_after_claim_before_submission_never_sends_model(self):
        row, _, _ = await self.enqueue()
        self.adapter.after_prepare = lambda: self.erp.project.update(enabled=False)
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])

    async def test_user_activity_added_inside_relay_queue_prevents_actual_submission(self):
        row, _, _ = await self.enqueue()
        self.adapter.before_actual_submission = lambda: self.erp.activity.append(
            {"id": "human-context-change", "owner": "manager@example.test", "text": "Acceptance changed while queued"}
        )
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertNotIn("run.ready", self.erp.publish_calls)

    async def test_stop_inside_relay_queue_fences_original_without_model_call(self):
        row, _, _ = await self.enqueue()
        self.adapter.before_actual_submission = lambda: self.ledger.request_cancel(
            row["invocation_id"], "erp-manager", self.db
        )
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.ledger.find(row["invocation_id"], self.db)["state"], "cancel_requested")

    async def test_cross_project_packet_rejected_without_dispatch(self):
        row, _, _ = await self.enqueue()
        self.erp.mutate_packet = lambda p: {**p, "project_id": "PROJ-0091"}
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.erp.publish_calls, [])

    async def test_forged_qa_actor_or_incomplete_acceptance_cannot_publish_approval(self):
        developer, _, _ = await self.enqueue()
        await self.execute(developer["invocation_id"])
        qa, _, _ = await self.handoff(developer["invocation_id"], "qa", "qa-invalid-verdict-001")
        self.adapter.result_mutator = lambda value: {**value, "test_results": []}
        self.assertIsNone(await self.execute(qa["invocation_id"]))
        self.assertNotEqual(self.erp.task["status"], "QA APPROVED")
        self.assertNotIn("qa.passed", self.erp.publish_calls)

    async def test_qa_cannot_approve_a_different_original_implementation_invocation(self):
        developer, _, _ = await self.enqueue()
        await self.execute(developer["invocation_id"])
        qa, _, _ = await self.handoff(developer["invocation_id"], "qa", "qa-foreign-implementation-001")
        self.adapter.result_mutator = lambda value: {
            **value,
            "implementation_invocation_id": "another-completed-developer-invocation",
        }
        self.assertIsNone(await self.execute(qa["invocation_id"]))
        self.assertNotIn("qa.passed", self.erp.publish_calls)
        self.assertEqual(len(self.erp.uploads), 2)

    async def test_human_comment_cannot_masquerade_as_excluded_technical_activity(self):
        row, _, _ = await self.enqueue()
        self.adapter.before_actual_submission = lambda: self.erp.activity.append(
            {
                "id": "human-context-change",
                "owner": "manager@example.test",
                "text": "ABiT governed new human requirement",
            }
        )
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])

    async def test_forged_artifact_hash_cannot_publish_ready_or_approval(self):
        row, _, _ = await self.enqueue()

        def tamper(result):
            result["evidence"][0]["sha256"] = "f" * 64
            return result

        self.adapter.result_mutator = tamper
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertNotIn("run.ready", self.erp.publish_calls)
        self.assertEqual(self.erp.uploads, [])
        self.assertEqual(self.adapter.recorded, [])

    async def test_changed_delivery_without_matching_private_manifest_cannot_publish(self):
        row, _, _ = await self.enqueue()

        def tamper(result):
            result['delivery']['head_commit'] = 'c' * 40
            return result

        self.adapter.result_mutator = tamper
        self.assertIsNone(await self.execute(row['invocation_id']))
        self.assertNotIn('run.ready', self.erp.publish_calls)
        self.assertEqual(self.erp.uploads, [])
        self.assertEqual(self.adapter.recorded, [])

    async def test_qa_cannot_approve_a_different_code_delivery_digest(self):
        developer, _, _ = await self.enqueue()
        await self.execute(developer['invocation_id'])
        qa, _, _ = await self.handoff(developer['invocation_id'], 'qa', 'qa-different-delivery-001')
        self.adapter.result_mutator = lambda result: {**result, 'reviewed_delivery_sha256': 'f' * 64}
        self.assertIsNone(await self.execute(qa['invocation_id']))
        self.assertNotIn('qa.passed', self.erp.publish_calls)
        self.assertEqual(len(self.erp.uploads), 2)

    async def test_existing_legacy_task_owner_blocks_governed_model_until_its_run_finishes(self):
        row, _, _ = await self.enqueue()
        with sqlite3.connect(self.root / "webui.db") as db:
            db.executescript(
                "CREATE TABLE automation(id TEXT PRIMARY KEY, meta TEXT); CREATE TABLE automation_run(id TEXT PRIMARY KEY,automation_id TEXT,status TEXT);"
            )
            db.execute("INSERT INTO automation VALUES(?,?)", ("old-task-agent", json.dumps({"erp_task": TASK})))
            db.execute("INSERT INTO automation_run VALUES(?,?,?)", ("old-original-run", "old-task-agent", "running"))
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.erp.publish_calls, [])
        with sqlite3.connect(self.root / "webui.db") as db:
            db.execute("UPDATE automation_run SET status='success' WHERE id='old-original-run'")
        # A technical preflight block never retries implicitly. An explicit
        # authorized retry reuses the proven-unsubmitted original invocation.
        self.assertIsNone(await self.execute(row["invocation_id"]))
        retry = importlib.import_module("open_webui.utils.agentic_unsubmitted")
        packet = await self.bridge.packet(PROJECT, TASK, "developer", self.ledger.agent_id(PROJECT, "developer"))
        _, gate = await self.project_gate(PROJECT, self.config)
        retry.rearm(row["invocation_id"], packet, gate, "authorized-manager", self.db)
        self.assertEqual((await self.execute(row["invocation_id"]))["status"], "Pending Review")
        self.assertEqual(len(self.adapter.calls), 1)

    async def test_service_interruption_after_model_submission_retains_uncertain_original_fence(self):
        row, _, _ = await self.enqueue()
        self.adapter.release = asyncio.Event()
        execution = asyncio.create_task(self.execute(row["invocation_id"]))
        await asyncio.wait_for(self.adapter.entered.wait(), timeout=5)
        execution.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await execution
        self.assertEqual(self.ledger.find(row["invocation_id"], self.db)["state"], "uncertain")
        self.assertIsNone(await self.execute(row["invocation_id"]))
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.ledger.recoverable(self.db)["queued_for_reconciliation"], [])

    async def test_saved_original_result_is_immutable_and_duplicate_save_is_idempotent(self):
        row, _, _ = await self.enqueue()
        await self.execute(row["invocation_id"])
        store = self.modules["agentic_result_store"]
        saved = store.get_result(row["invocation_id"], self.db)
        self.assertFalse(
            store.save_result(row["invocation_id"], saved["run_id"], saved["result"], saved["event"], self.db)
        )
        changed = {**saved["result"], "summary": "Different unverified outcome"}
        with self.assertRaises(ValueError):
            store.save_result(row["invocation_id"], saved["run_id"], changed, saved["event"], self.db)


    async def test_unsubmitted_preflight_retries_do_not_consume_model_claims(self):
        retry = importlib.import_module('open_webui.utils.agentic_unsubmitted')
        row, packet, _ = await self.enqueue()
        _, gate = await self.project_gate(PROJECT, self.config)
        for attempt in range(1, 4):
            self.assertTrue(retry.block(row['invocation_id'], 'Offline preflight refused', self.db))
            current = retry.rearm(row['invocation_id'], packet, gate, 'authorized-manager', self.db)
            self.assertEqual(current['dispatch_attempts'], 0)
            self.assertIsNone(current['automation_run_id'])
            self.assertIsNone(current['submitted_at'])
        with self.ledger.connect(self.db) as db:
            events = [json.loads(item[0]) for item in db.execute(
                "SELECT payload FROM governance_event WHERE invocation_id=? AND kind='original_unsubmitted_rearmed' ORDER BY seq",
                (row['invocation_id'],))]
        self.assertEqual([item['preflight_attempt'] for item in events], [1, 2, 3])
        self.assertTrue(all(item['dispatch_attempts'] == 0 for item in events))
        claim = self.ledger.claim_invocation(row['invocation_id'], 'first-model-claim', gate=gate, db_path=self.db)
        self.assertIsNotNone(claim)
        self.assertEqual(claim['dispatch_attempts'], 1)
        self.assertIsNone(claim['submitted_at'])
        self.assertEqual(self.adapter.calls, [])

    async def test_unsubmitted_legacy_counter_requires_exact_event_history_and_cap(self):
        retry = importlib.import_module('open_webui.utils.agentic_unsubmitted')
        row, packet, _ = await self.enqueue()
        _, gate = await self.project_gate(PROJECT, self.config)
        self.assertTrue(retry.block(row['invocation_id'], 'Offline preflight refused', self.db))
        with self.ledger.connect(self.db) as db:
            db.execute('UPDATE governance_invocation SET dispatch_attempts=2 WHERE invocation_id=?',
                       (row['invocation_id'],))
        with self.assertRaisesRegex(ValueError, 'history'):
            retry.rearm(row['invocation_id'], packet, gate, 'authorized-manager', self.db)
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['dispatch_attempts'], 2)
        # Retained legacy rows spent one dispatch counter per actual preflight.
        with self.ledger.connect(self.db) as db:
            self.ledger._event(db, PROJECT, row['invocation_id'], 'original_unsubmitted_rearmed',
                               'authorized-manager', {'fence': row['lease_fence']})
            db.execute('UPDATE governance_invocation SET dispatch_attempts=1 WHERE invocation_id=?',
                       (row['invocation_id'],))
        current = retry.rearm(row['invocation_id'], packet, gate, 'authorized-manager', self.db)
        self.assertEqual(current['dispatch_attempts'], 0)
        self.assertTrue(retry.block(row['invocation_id'], 'Offline preflight refused', self.db))
        retry.rearm(row['invocation_id'], packet, gate, 'authorized-manager', self.db)
        self.assertTrue(retry.block(row['invocation_id'], 'Offline preflight refused', self.db))
        with self.assertRaisesRegex(ValueError, 'retry limit'):
            retry.rearm(row['invocation_id'], packet, gate, 'authorized-manager', self.db)
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['state'], 'blocked')
        self.assertEqual(self.adapter.calls, [])

    async def test_unsubmitted_original_claim_history_cannot_be_cleared_by_row_fields(self):
        retry = importlib.import_module('open_webui.utils.agentic_unsubmitted')
        row, packet, _ = await self.enqueue()
        _, gate = await self.project_gate(PROJECT, self.config)
        self.assertIsNotNone(self.ledger.claim_invocation(
            row['invocation_id'], 'original-claimed-run', gate=gate, db_path=self.db))
        with self.ledger.connect(self.db) as db:
            db.execute("UPDATE governance_invocation SET state='blocked',automation_run_id=NULL,"
                       "dispatch_attempts=0,submitted_at=NULL WHERE invocation_id=?", (row['invocation_id'],))
        with self.assertRaisesRegex(ValueError, 'history'):
            retry.rearm(row['invocation_id'], packet, gate, 'authorized-manager', self.db)
        with self.ledger.connect(self.db) as db:
            count = db.execute("SELECT COUNT(*) FROM governance_event WHERE invocation_id=? "
                               "AND kind='execution_claimed'", (row['invocation_id'],)).fetchone()[0]
        self.assertEqual(count, 1)
        self.assertEqual(self.ledger.find(row['invocation_id'], self.db)['state'], 'blocked')
        self.assertEqual(self.adapter.calls, [])

    def seal_planning_snapshot(self, packet):
        snapshot = packet['project_backlog']
        capture = {'project_id': PROJECT, 'tasks': snapshot['tasks']}
        if 'project_execution_policy' in snapshot:
            capture['project_execution_policy'] = snapshot['project_execution_policy']
        snapshot['snapshot_sha256'] = self.bridge_module.digest(capture)
        snapshot['context_sha256'] = self.bridge_module.digest({
            'project_id': PROJECT,
            'tasks': [{key: item[key] for key in ('task_id', 'task_revision', 'owner_context_sha256')}
                      for item in snapshot['tasks'] if item['task_id'] not in snapshot['context_excluded_task_ids']],
        })
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        return packet

    async def unused_planning_original(self):
        self.erp.task['revision'] = 'a' * 64
        packet = self.erp.packet('project_manager')
        packet['project_execution_policy'] = {'max_concurrency': 2}
        packet['project_backlog'] = {
            'project_id': PROJECT, 'complete': True, 'total_count': 1, 'page_size': 50,
            'context_excluded_task_ids': [], 'project_execution_policy': {'max_concurrency': 2},
            'tasks': [{
                'task_id': TASK, 'task_revision': packet['task_revision'], 'source_modified': 'backlog-version-1',
                'subject': 'Original planning task', 'description': 'Original acceptance inputs',
                'status': 'Open', 'parent_task': '', 'is_group': False, 'dependencies': [],
                'assignees': ['ai-projects@abitcons.com'], 'owner_context_sha256': 'b' * 64,
                'managed': True, 'dispatch_released': False, 'executor_role': 'developer',
                'srs_revision': 'fixture-srs-v1', 'requirement_ids': ['REQ-API-02'],
                'acceptance_tests': 'One original run', 'source_run_id': '',
                'priority': 'Medium', 'due_date': '',
            }],
        }
        self.seal_planning_snapshot(packet)
        self.assertEqual(self.validator.validate_work_packet(packet), [])
        _, gate = await self.project_gate(PROJECT, self.config)
        row, _ = self.ledger.enqueue(
            invocation_id='planning-preflight-original', project=PROJECT, task=TASK,
            from_role='erp', target_role='project_manager', task_revision=packet['task_revision'],
            context='Original immutable planning context', work_packet=packet, gate=gate,
            actor='authenticated-erp', db_path=self.db)
        return self.ledger.find(row['invocation_id'], self.db, include_private=True), packet, gate

    async def test_planning_preclaim_and_rearm_preserve_exact_unused_packet(self):
        retry = importlib.import_module('open_webui.utils.agentic_unsubmitted')
        row, packet, gate = await self.unused_planning_original()
        fresh = deepcopy(packet)
        fresh['project_backlog']['tasks'][0].update(status='Working', source_modified='backlog-version-2')
        self.seal_planning_snapshot(fresh)
        self.assertNotEqual(self.ledger.work_packet_digest(fresh), row['packet_hash'])
        selected = self.executor._validated_preclaim_packet(row, fresh, self.db)
        self.assertEqual(selected, packet)
        self.assertTrue(retry.block(row['invocation_id'], 'Offline preflight refused', self.db))
        retry.rearm(row['invocation_id'], fresh, gate, 'authorized-manager', self.db)
        current = self.ledger.find(row['invocation_id'], self.db, include_private=True)
        self.assertEqual(current['work_packet'], row['work_packet'])
        self.assertEqual(current['packet_hash'], row['packet_hash'])
        self.assertEqual(current['dispatch_attempts'], 0)
        self.assertEqual(self.adapter.calls, [])

    async def test_planning_equivalence_denies_business_policy_paged_and_integrity_drift(self):
        retry = importlib.import_module('open_webui.utils.agentic_unsubmitted')
        row, packet, _ = await self.unused_planning_original()
        for field, value in (
            ('description', 'Changed business requirement'), ('assignees', ['other@example.test']),
            ('priority', 'Urgent'), ('owner_context_sha256', 'c' * 64),
        ):
            with self.subTest(field=field):
                fresh = deepcopy(packet)
                fresh['project_backlog']['tasks'][0][field] = value
                self.seal_planning_snapshot(fresh)
                with self.assertRaises(ValueError):
                    retry.preserve_planning_packet(row, fresh)
        fresh = deepcopy(packet)
        fresh['project_execution_policy']['max_concurrency'] = 3
        fresh['project_backlog']['project_execution_policy']['max_concurrency'] = 3
        self.seal_planning_snapshot(fresh)
        with self.assertRaisesRegex(ValueError, 'context'):
            retry.preserve_planning_packet(row, fresh)
        fresh = deepcopy(packet)
        fresh['project_backlog']['snapshot_sha256'] = '0' * 64
        fresh['content_sha256'] = self.bridge_module.packet_digest(fresh)
        with self.assertRaisesRegex(ValueError, 'integrity'):
            retry.preserve_planning_packet(row, fresh)
        for changes in ({'packet_hash': '0' * 64}, {'dispatch_attempts': 1},
                        {'automation_run_id': 'original-run'}, {'submitted_at': 1},
                        {'state': 'running'}, {'target_role': 'developer'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                retry.preserve_planning_packet({**row, **changes}, packet)
        # Valid paged descriptors remain governed by their own immutable capture;
        # this legacy inline equivalence path cannot authorize missing page bytes.
        original = deepcopy(packet)
        descriptor = {
            'schema_version': 2, 'mode': 'paged', 'project_id': PROJECT, 'task_id': TASK,
            'role': 'project_manager', 'project_revision': packet['project_revision'],
            'task_revision': packet['task_revision'], 'project_execution_policy': {'max_concurrency': 2},
            'total_count': 501, 'page_size': 50, 'page_count': 11,
            'snapshot_sha256': 'd' * 64, 'context_sha256': 'e' * 64,
            'context_excluded_count': 0, 'context_excluded_sha256': self.bridge_module.digest([]),
            'source_owner_context_sha256': 'b' * 64,
        }
        descriptor['capture_id'] = self.bridge_module.digest(descriptor)
        original['project_backlog'] = descriptor
        original['content_sha256'] = self.bridge_module.packet_digest(original)
        fresh = deepcopy(original)
        fresh['project_backlog']['snapshot_sha256'] = 'f' * 64
        fresh['project_backlog']['capture_id'] = self.bridge_module.digest({
            key: value for key, value in fresh['project_backlog'].items() if key != 'capture_id'})
        fresh['content_sha256'] = self.bridge_module.packet_digest(fresh)
        paged_row = {**row, 'work_packet': self.bridge_module.canonical(original),
                     'packet_hash': self.ledger.work_packet_digest(original)}
        self.assertTrue(self.bridge_module.same_business_context(
            original, fresh, {'packet_id', 'content_sha256'}))
        with self.assertRaisesRegex(ValueError, 'Complete frozen'):
            retry.preserve_planning_packet(paged_row, fresh)


# Synthetic SQLite evidence for the real read-only legacy ownership guard.
class PublishedOwnershipParity(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        package = types.ModuleType("open_webui")
        package.__path__ = [str(UTILS.parent)]
        utils = types.ModuleType("open_webui.utils")
        utils.__path__ = [str(UTILS)]
        package.utils = utils
        isolated = patch.dict(sys.modules, {"open_webui": package, "open_webui.utils": utils})
        isolated.start()
        self.addCleanup(isolated.stop)
        for name in ("agentic_bridge", "agentic_publication_receipts", "agentic_ownership"):
            full = "open_webui.utils." + name
            spec = importlib.util.spec_from_file_location(full, UTILS / (name + ".py"))
            module = importlib.util.module_from_spec(spec)
            sys.modules[full] = module
            setattr(utils, name, module)
            spec.loader.exec_module(module)
        self.ownership = sys.modules["open_webui.utils.agentic_ownership"]
        self.task, self.project, self.agent, self.owner = 'TASK-TEST', 'PROJ-TEST', 'developer-test', 'owner-test'
        self.invocation = 'agov-test-published-original'
        self.run = str(__import__('uuid').uuid5(__import__('uuid').NAMESPACE_URL, 'https://abit.ai/agentic/run/' + self.invocation))
        self.binding = {'project_id': self.project, 'role': 'developer', 'agent_id': self.agent,
                        'erp_user': 'ai-developer@example.invalid'}
        self.packet = {'schema_version': 1, 'project_id': self.project, 'task_id': self.task,
                       'task_revision': 'revision', 'binding': self.binding}
        self.packet['content_sha256'] = self.ownership._digest(self.packet)
        self.result = {'invocation_id': self.invocation, 'project_id': self.project, 'task_id': self.task,
                       'task_revision': 'revision', 'work_packet_digest': self.packet['content_sha256'],
                       'actor': self.binding, 'outcome': 'ready_for_review'}
        self.event = {'event_id': 'agov-result-' + self.ownership._digest([self.invocation, self.result])[:48],
                      'type': 'run.ready', 'invocation_id': self.invocation, 'run_id': self.run,
                      'project_id': self.project, 'task_id': self.task, 'task_revision': 'revision',
                      'work_packet_digest': self.packet['content_sha256'], 'agent_id': self.agent,
                      'role': 'developer', 'result_contract': self.result}
        self.receipt = {'event_id': self.event['event_id'], 'run_id': self.run, 'task_id': self.task,
                        'durable': True, 'status': 'Pending Review', 'modified': 'synthetic-modified'}
        self.meta = {'governance_managed': True, 'agentic_project': self.project,
                     'agentic_role': 'developer', 'erp_role_user': self.binding['erp_user']}
        self.envelope = {'owner_id': self.owner, 'automation_id': self.agent, 'run_id': self.run,
                         'idempotency_key': __import__('hashlib').sha256(
                             json.dumps([self.owner, self.agent, self.run], separators=(',', ':')).encode()).hexdigest(),
                         'task': {'meta': {'governance_managed': True, 'erp_task': self.task,
                                         'governance_project': self.project, 'erp_role': 'developer',
                                         'governance_packet_digest': self.packet['content_sha256']}}}
        with self.connect('webui.db') as d:
            d.executescript('CREATE TABLE automation(id TEXT,user_id TEXT,meta TEXT);'
                            'CREATE TABLE automation_run(id TEXT,status TEXT,automation_id TEXT);')
            d.execute('INSERT INTO automation VALUES(?,?,?)', (self.agent, self.owner, json.dumps(self.meta)))
            d.execute('INSERT INTO automation_run VALUES(?,?,?)', (self.run, 'success', self.agent))
        with self.connect('abitdot-primary.sqlite') as d:
            d.execute('CREATE TABLE dot_primary_runs(owner TEXT,automation_id TEXT,original_run_id TEXT,envelope_json TEXT,status TEXT,response_text TEXT,receipt TEXT)')
            d.execute('INSERT INTO dot_primary_runs VALUES(?,?,?,?,?,?,?)',
                      (self.owner, self.agent, self.run, json.dumps(self.envelope), 'unknown', None, None))
        with self.connect('agentic-governance.sqlite') as d:
            d.executescript('''CREATE TABLE governance_invocation(invocation_id TEXT,automation_run_id TEXT,state TEXT,
              target_role TEXT,erp_task TEXT,erp_project TEXT,agent_id TEXT,submitted_at INTEGER,
              dispatch_attempts INTEGER,work_packet TEXT,packet_hash TEXT,task_revision TEXT);
              CREATE TABLE governance_result(invocation_id TEXT,run_id TEXT,phase TEXT,result_json TEXT,
              result_sha256 TEXT,event_json TEXT,receipt_json TEXT);
              CREATE TABLE governance_gateway_session(session_id TEXT,invocation_id TEXT);
              CREATE TABLE governance_gateway_call(session_id TEXT,state TEXT);''')
            d.execute('INSERT INTO governance_invocation VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                      (self.invocation, self.run, 'handed_off', 'developer', self.task, self.project, self.agent,
                       1, 1, json.dumps(self.packet), self.ownership._digest(self.packet), 'revision'))
            d.execute('INSERT INTO governance_result VALUES(?,?,?,?,?,?,?)',
                      (self.invocation, self.run, 'published', json.dumps(self.result),
                       self.ownership._digest(self.result), json.dumps(self.event), json.dumps(self.receipt)))
            d.execute('INSERT INTO governance_gateway_session VALUES(?,?)', ('session', self.invocation))
            d.execute('INSERT INTO governance_gateway_call VALUES(?,?)', ('session', 'completed'))

    def connect(self, name):
        return sqlite3.connect(self.root / name)

    def update(self, database, sql, args=()):
        with self.connect(database) as d:
            d.execute(sql, args)

    def blocked(self):
        self.assertEqual(self.ownership.external_execution(self.task, self.root),
                         'An original ERP/Dot request is active or unresolved')

    def test_settled_original_releases_guard_without_changing_provider_or_ledgers(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        self.assertIsNone(self.ownership.external_execution(self.task, self.root))
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})
        with self.connect('abitdot-primary.sqlite') as d:
            self.assertEqual(d.execute('SELECT status,response_text,receipt FROM dot_primary_runs').fetchone(),
                             ('unknown', None, None))
        for claims in (2, 3):
            self.update('agentic-governance.sqlite', 'UPDATE governance_invocation SET dispatch_attempts=?', (claims,))
            self.assertIsNone(self.ownership.external_execution(self.task, self.root))

    def test_mismatched_or_nondurable_native_receipts_keep_veto(self):
        for field, value in [('durable', False), ('status', 'Working'), ('event_id', 'foreign'),
                             ('run_id', 'foreign'), ('task_id', 'TASK-OTHER'), ('modified', '')]:
            with self.subTest(field=field):
                receipt = {**self.receipt, field: value}
                self.update('agentic-governance.sqlite', 'UPDATE governance_result SET receipt_json=?',
                            (json.dumps(receipt),))
                self.blocked()

    def test_active_transport_governance_and_unsettled_call_still_block(self):
        for status in ('prepared', 'dispatching'):
            self.update('abitdot-primary.sqlite', 'UPDATE dot_primary_runs SET status=?', (status,))
            self.blocked()
        self.update('abitdot-primary.sqlite', "UPDATE dot_primary_runs SET status='unknown'")
        for state in ('running', 'uncertain', 'cancel_requested', 'execution_finished', 'blocked'):
            self.update('agentic-governance.sqlite', 'UPDATE governance_invocation SET state=?', (state,))
            self.blocked()
        self.update('agentic-governance.sqlite', "UPDATE governance_invocation SET state='handed_off'")
        self.update('agentic-governance.sqlite', "UPDATE governance_gateway_call SET state='uncertain'")
        self.blocked()

    def test_absent_or_incomplete_proof_database_fails_closed(self):
        governance = self.root / 'agentic-governance.sqlite'
        backup = self.root / 'retained-governance'
        governance.rename(backup)
        self.blocked()
        governance.touch()
        self.blocked()
        governance.unlink()
        backup.rename(governance)
        (self.root / 'webui.db').unlink()
        self.blocked()

    def test_unrelated_task_cannot_supply_proof_and_own_run_exclusion_is_exact(self):
        self.assertIsNone(self.ownership.external_execution('TASK-OTHER', self.root))
        self.update('agentic-governance.sqlite', "UPDATE governance_invocation SET erp_task='TASK-OTHER'")
        self.blocked()
        self.assertIsNone(self.ownership.external_execution(self.task, self.root, own_run=self.run))
        other = deepcopy(self.envelope)
        other['run_id'] = 'other-unresolved-run'
        self.update('abitdot-primary.sqlite', 'INSERT INTO dot_primary_runs VALUES(?,?,?,?,?,?,?)',
                    (self.owner, self.agent, other['run_id'], json.dumps(other), 'dispatching', None, None))
        self.assertIsNotNone(self.ownership.external_execution(self.task, self.root, own_run=self.run))

    def test_envelope_owner_automation_and_registration_cannot_be_borrowed(self):
        for field in ('owner_id', 'automation_id', 'run_id', 'idempotency_key'):
            with self.subTest(field=field):
                value = {**self.envelope, field: 'foreign'}
                self.update('abitdot-primary.sqlite', 'UPDATE dot_primary_runs SET envelope_json=?', (json.dumps(value),))
                self.blocked()
        self.update('abitdot-primary.sqlite', 'UPDATE dot_primary_runs SET envelope_json=?', (json.dumps(self.envelope),))
        for field in ('governance_managed', 'agentic_project', 'agentic_role', 'erp_role_user'):
            with self.subTest(registration=field):
                value = {**self.meta, field: 'foreign'}
                self.update('webui.db', 'UPDATE automation SET meta=?', (json.dumps(value),))
                self.blocked()
        self.update('webui.db', 'UPDATE automation SET meta=?', (json.dumps(self.meta),))
        self.update('webui.db', "UPDATE automation_run SET status='running'")
        self.blocked()

    def test_result_event_packet_and_original_run_drift_denied(self):
        cases = [('UPDATE governance_result SET phase=?', ('pending',)),
                 ('UPDATE governance_result SET result_sha256=?', ('f' * 64,)),
                 ('UPDATE governance_result SET event_json=?', (json.dumps({**self.event, 'run_id': 'foreign'}),)),
                 ('UPDATE governance_invocation SET packet_hash=?', ('f' * 64,)),
                 ('UPDATE governance_invocation SET dispatch_attempts=?', (4,)),
                 ('UPDATE governance_invocation SET submitted_at=?', (None,))]
        with self.connect('agentic-governance.sqlite') as d:
            for query, args in cases:
                d.execute('SAVEPOINT mutation')
                d.execute(query, args)
                d.commit()
                self.blocked()
                # Restore only the controlled fixture, never any production row.
                d.execute('UPDATE governance_result SET phase=?,result_sha256=?,event_json=?',
                          ('published', self.ownership._digest(self.result), json.dumps(self.event)))
                d.execute('UPDATE governance_invocation SET packet_hash=?,dispatch_attempts=?,submitted_at=?',
                          (self.ownership._digest(self.packet), 1, 1))
                d.commit()

    def test_existing_legacy_webui_and_managed_guards_remain(self):
        self.update('webui.db', 'UPDATE automation SET meta=?', (json.dumps({'erp_task': self.task}),))
        self.update('webui.db', "UPDATE automation_run SET status='running'")
        self.assertEqual(self.ownership.external_execution(self.task, self.root), 'An existing ERP automation owns this task')
        self.update('webui.db', "UPDATE automation_run SET status='success'")
        self.update('webui.db', 'UPDATE automation SET meta=?', (json.dumps(self.meta),))
        with self.connect('erp-task-resolution.sqlite') as d:
            d.execute('CREATE TABLE erp_runs(task TEXT,state TEXT)')
            d.execute('INSERT INTO erp_runs VALUES(?,?)', (self.task, json.dumps({'attempts': 1, 'synced': False})))
        self.assertEqual(self.ownership.external_execution(self.task, self.root),
                         'An existing managed ERP attempt requires original-run reconciliation')


    def test_null_metadata_is_absence_but_other_json_shapes_keep_hold(self):
        self.update('webui.db', 'INSERT INTO automation VALUES(?,?,?)',
                    ('metadata-probe', self.owner, None))
        self.update('webui.db', 'INSERT INTO automation_run VALUES(?,?,?)',
                    ('metadata-original', 'running', 'metadata-probe'))
        for value in (None, 'null', '{}'):
            self.update('webui.db', 'UPDATE automation SET meta=? WHERE id=?',
                        (value, 'metadata-probe'))
            self.assertIsNone(self.ownership.external_execution(self.task, self.root))
        for value in ('[]', 'false', '0', '"invalid-object"', '{'):
            self.update('webui.db', 'UPDATE automation SET meta=? WHERE id=?',
                        (value, 'metadata-probe'))
            with self.assertRaises(ValueError):
                self.ownership.external_execution(self.task, self.root)
        self.update('webui.db', 'UPDATE automation SET meta=? WHERE id=?',
                    (json.dumps({'erp_task': self.task}), 'metadata-probe'))
        self.assertEqual(self.ownership.external_execution(self.task, self.root),
                         'An existing ERP automation owns this task')

    def test_current_optional_receipt_bindings_and_marker_types_remain_required(self):
        for field, value in (('project_id', 'foreign-project'), ('invocation_id', 'foreign-invocation'),
                             ('agent_id', 'foreign-agent'), ('role', 'qa'),
                             ('task_revision', 'foreign-revision'), ('work_packet_digest', 'f' * 64),
                             ('duplicate', 'true'), ('modified', '   ')):
            with self.subTest(field=field):
                self.update('agentic-governance.sqlite', 'UPDATE governance_result SET receipt_json=?',
                            (json.dumps({**self.receipt, field: value}),))
                self.blocked()

    def test_private_v2_scope_or_route_pin_cannot_use_legacy_published_exception(self):
        for scope in (None, [], {}, {'protocol_version': True}, {'protocol_version': '1'},
                      {'protocol_version': '2'}, {'protocol_version': 0},
                      {'protocol_version': 2}, {'protocol_version': 3}):
            with self.subTest(scope=scope):
                scoped = {**self.envelope, 'governance_scope': scope}
                self.update('abitdot-primary.sqlite', 'UPDATE dot_primary_runs SET envelope_json=?',
                            (json.dumps(scoped),))
                before = {p.name: p.read_bytes() for p in self.root.iterdir()}
                self.blocked()
                self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})
        self.update('abitdot-primary.sqlite', 'UPDATE dot_primary_runs SET envelope_json=?',
                    (json.dumps(self.envelope),))
        with self.connect('agentic-governance.sqlite') as db:
            db.execute('CREATE TABLE owner_route_invocation(invocation_id TEXT)')
            db.execute('INSERT INTO owner_route_invocation VALUES(?)', (self.invocation,))
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        self.blocked()
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir()})


if __name__ == "__main__":
    unittest.main()
