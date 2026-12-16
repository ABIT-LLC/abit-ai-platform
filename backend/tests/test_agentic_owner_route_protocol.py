"""Isolated owner-route CAS and signed original-admission contract tests."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import os
import subprocess
import sys
import time
from types import ModuleType, SimpleNamespace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

MODULE = Path(__file__).resolve().parents[1] / 'open_webui' / 'utils' / 'agentic_owner_route_protocol.py'
spec = importlib.util.spec_from_file_location('agentic_owner_route_protocol_under_test', MODULE)
assert spec and spec.loader
route = importlib.util.module_from_spec(spec)
spec.loader.exec_module(route)

OWNER_A = 'owner-a'
OWNER_B = 'owner-b'
CONN_A = 'a' * 64
CONN_B = 'b' * 64
SCOPE = 'c' * 64
ADMISSION = 'd' * 64
SESSION = 'agws_' + 'e' * 48
TARGET = 'core-new-owner-1'


class RouteContract(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(prefix='orch21-route-registry-')
        self.addCleanup(self.temp.cleanup)
        env = ModuleType('open_webui.env')
        env.DATA_DIR = Path(self.temp.name)
        env_patch = patch.dict(sys.modules, {'open_webui.env': env})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        from open_webui.utils import agentic_governance as ledger
        database = Path(self.temp.name) / 'route.sqlite'
        with ledger.connect(database):
            pass
        with patch.object(ledger, 'path', return_value=database):
            self.registry = route.OwnerRouteRegistry(database)
        self.private = Ed25519PrivateKey.generate()
        self.pin = route.key_sha256(self.private.public_key())

    def test_private_worker_claims_only_pinned_canary_without_old_primary_visibility(self):
        from open_webui.utils import agentic_canary_policy as canary
        from open_webui import owner_route_only
        from open_webui.utils import agentic_governance as ledger
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_maintenance as maintenance

        old = self.registry.database
        old_project = 'PROJ-OLD-0091'
        project = 'PROJ-CANARY-0091'
        with ledger.connect(old) as db:
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='owner_route_invocation_no_legacy_claim'"
            ).fetchone())
            db.execute('INSERT INTO governance_agent VALUES(?,?,?,?,?,?)',
                       ('old-agent-0001', old_project, 'owner@example.test',
                        'developer', OWNER_A, 1))
            db.execute(
                """INSERT INTO governance_invocation
                   (invocation_id,erp_project,erp_task,from_role,target_role,
                    agent_id,context_hash,context,task_revision,state,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                ('old-running-0001', old_project, 'TASK-OLD-0091',
                 'project_manager', 'developer', 'old-agent-0001', 'a' * 64,
                 'original old work', 'rev-1', 'running', 1, 1),
            )
        private_dir = Path(self.temp.name) / 'private'
        private_dir.mkdir(mode=0o700)
        private = private_dir / 'agentic-governance.sqlite'
        private_webui = private_dir / 'webui.db'
        private_webui.write_bytes(b'private fixture app database')
        private_webui.chmod(0o600)
        gate = {'enabled': True, 'pm_task_automation_enabled': True,
                'project_status': 'Open',
                'assigned_user': 'ai-projects@abitcons.com',
                'revision': 'project-rev-1'}
        trust = {'project_id': project, 'owner_id': OWNER_A, 'target_id': TARGET}
        # This fixture isolates the pre-existing owner/epoch claim fence.
        # Signed one-PM canary admission is covered by test_agentic_canary_policy.
        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}), \
             patch.object(canary, 'is_private', return_value=False), \
             patch.multiple(owner_route_only, APPROVED_LEDGER_PATH=private,
                            PRIVATE_WORKER_SCHEMA_ENABLED=True), \
             patch.object(ledger, 'path', return_value=private):
            with gateway.connect(private) as db:
                self.assertIsNone(db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='owner_route_invocation_no_legacy_claim'"
                ).fetchone())
            control = private_dir / 'control-token'
            control.write_text('synthetic-control-token')
            control.chmod(0o600)
            config = private_dir / 'erp-config.json'
            config.write_text('{}')
            config.chmod(0o600)
            database_url = 'sqlite:///' + str(private_dir / 'webui.db')
            values = {**owner_route_only._REQUIRED_ENV,
                      'DATA_DIR': str(private_dir),
                      'DATABASE_URL': database_url,
                      'ABIT_ERP_CONTROL_TOKEN_FILE': str(control),
                      'ABIT_ERP_TASK_RESOLUTION_CONFIG': str(config)}
            with patch.multiple(
                    owner_route_only,
                    APPROVED_WEBUI_DATABASE_URL=database_url,
                    APPROVED_CONTROL_TOKEN_FILE=control,
                    APPROVED_ERP_CONFIG_FILE=config,
                    APPROVED_OWNER_UID=os.geteuid()):
                self.assertEqual(owner_route_only.require_route_only_startup(values), private)
            private_registry = route.OwnerRouteRegistry(private)
            private_registry.operator_cas(**self.command())
            private_registry.operator_cas(**self.command(
                state='enabled', expected_epoch=1,
                command_id='private-enable-0002'))
            ledger.enroll(project, OWNER_A,
                          {'developer': 'dev@example.test'}, private)
            ledger.project_control(
                project, 'enable', actor='owner@example.test',
                policy_revision=gate['revision'], db_path=private)
            for number in (1, 2):
                ident = f'canary-invocation-{number:04d}'
                task = f'TASK-CANARY-{number:04d}'
                ledger.enqueue(
                    invocation_id=ident, project=project, task=task,
                    from_role='project_manager', target_role='developer',
                    task_revision='rev-1', context='Exact canary work',
                    work_packet={'version': 1, 'project_id': project,
                                 'task_id': task, 'task_revision': 'rev-1'},
                    gate=gate, actor='synthetic-owner', db_path=private,
                )
            with ledger.connect(private) as db:
                self.assertEqual(db.execute(
                    'SELECT count(*) FROM owner_route_invocation'
                ).fetchone()[0], 2)
            with ledger.connect(old) as db:
                self.assertIsNone(db.execute(
                    'SELECT 1 FROM governance_agent WHERE erp_project=?',
                    (project,)).fetchone())
                self.assertIsNone(db.execute(
                    'SELECT 1 FROM governance_invocation WHERE erp_project=?',
                    (project,)).fetchone())
            with patch.object(owner_route_only, 'require_private_worker_boundary',
                              return_value=trust) as boundary, \
                 patch.object(maintenance, 'acquire', return_value=None):
                self.assertIsNone(ledger.claim_invocation(
                    'canary-invocation-0001', 'canary-run-0001',
                    gate=gate, db_path=private))
                with self.assertRaisesRegex(ValueError, 'outside its private ledger'):
                    ledger.claim_invocation(
                        'old-running-0001', 'old-run-0001', gate=gate,
                        db_path=old, dedicated_owner_route=True)
                first = ledger.claim_invocation(
                    'canary-invocation-0001', 'canary-run-0001',
                    gate=gate, db_path=private, dedicated_owner_route=True)
                self.assertEqual(first['state'], 'running')
                self.assertIsNone(ledger.claim_invocation(
                    'canary-invocation-0001', 'canary-run-0001',
                    gate=gate, db_path=private, dedicated_owner_route=True))
                private_registry.operator_cas(**self.command(
                    state='held', expected_epoch=2,
                    command_id='private-held-0003'))
                self.assertIsNone(ledger.claim_invocation(
                    'canary-invocation-0002', 'canary-run-0002',
                    gate=gate, db_path=private, dedicated_owner_route=True))
                self.assertEqual(boundary.call_count, 4)
            self.assertEqual(ledger.find(
                'canary-invocation-0002', private)['state'], 'queued')
        with ledger.connect(old) as db:
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='owner_route_invocation_no_legacy_claim'"
            ).fetchone())
            self.assertEqual(db.execute(
                "SELECT state FROM governance_invocation WHERE invocation_id='old-running-0001'"
            ).fetchone()[0], 'running')

    def test_held_private_worker_does_no_effect_until_enabled_cas(self):
        from unittest.mock import AsyncMock
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui.routers import agentic_owner_gateway as gateway

        trust = {'project_id': 'PROJ-CANARY-0095',
                 'owner_id': OWNER_A, 'target_id': TARGET}
        self.registry.operator_cas(**self.command())
        process = AsyncMock(return_value=False)
        execute = AsyncMock(return_value=False)
        with patch.object(worker, '_boundary', return_value=(self.registry.database, trust)), \
             patch.object(gateway, 'V2_SIGNING_KEY_SHA256', self.pin), \
             patch.object(worker, 'process_one_event', process), \
             patch.object(worker, 'execute_one_invocation', execute):
            self.assertFalse(asyncio.run(worker.OwnerWorker(None).tick()))
            process.assert_not_awaited()
            execute.assert_not_awaited()
            self.registry.operator_cas(**self.command(
                state='enabled', expected_epoch=1,
                command_id='worker-enable-0002'))
            self.assertFalse(asyncio.run(worker.OwnerWorker(None).tick()))
            process.assert_awaited_once()
            execute.assert_awaited_once()
            with patch.object(gateway, 'V2_SIGNING_KEY_SHA256', '0' * 64), \
                 self.assertRaises(worker.WorkerHeld):
                asyncio.run(worker.OwnerWorker(None).tick())
            self.assertEqual(process.await_count, 1)
            self.assertEqual(execute.await_count, 1)

    def test_private_worker_allows_only_project_changed_without_roster(self):
        from open_webui.utils import agentic_canary_policy as canary
        from open_webui.utils import agentic_governance as ledger
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui.utils.agentic_bridge import digest

        self.enable()
        project = 'PROJ-CANARY-0093'
        trust = {'project_id': project, 'owner_id': OWNER_A, 'target_id': TARGET}

        def event(kind, task, revision='rev-1'):
            base = {'schema_version': 1, 'type': kind, 'project': project,
                    'task': task, 'revision': revision, 'payload': {},
                    'source_modified': 'modified-1'}
            binding = {'protocol_version': 2, 'project_id': project,
                       'owner_id': OWNER_A, 'target_id': TARGET,
                       'route_epoch': 2, 'event_body_sha256': digest(base)}
            body = {**base, 'route_binding': binding}
            return {**body, 'event_id': 'erp-' + digest(body)}

        first = event('project.changed', '')
        ledger.receive_v2_event(first, db_path=self.registry.database)
        self.assertEqual(worker._pending_event(self.registry.database, trust), first)
        from contextlib import nullcontext
        from open_webui.utils import agentic_erp_channel as channel
        # Isolate original-event ownership here; signed canary admission remains
        # covered by the real-policy tests in test_agentic_canary_policy.
        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}), \
             patch.object(canary, 'is_private', return_value=False), \
             patch.object(worker, '_boundary', return_value=(self.registry.database, trust)), \
             patch.object(channel, 'native_post_operation', return_value=nullcontext()):
            with worker.native_original_scope(first['event_id'], target_id=TARGET,
                                              route_epoch=2, bootstrap=True):
                with worker.native_post_step(worker.native_step('bind-agent', project, 'developer')):
                    pass
        self.assertIsNone(worker._queued_invocation(self.registry.database, trust))
        ledger.acknowledge_event(first['event_id'], project, actor='fixture',
                                 db_path=self.registry.database)
        later = event('task.ready', 'TASK-CANARY-0093')
        with self.assertRaises(ValueError):
            ledger.receive_v2_event(later, db_path=self.registry.database)
        with self.assertRaises(ValueError):
            ledger.receive_v2_event(event('project.changed', '', revision='rev-2'),
                                    db_path=self.registry.database)
        with ledger.connect(self.registry.database) as db:
            db.execute('INSERT INTO governance_agent VALUES(?,?,?,?,?,?)',
                       ('wrong-owner-agent', project, 'owner@example.test',
                        'developer', OWNER_B, 1))
        with ledger.connect(self.registry.database) as db, \
             self.assertRaises(worker.WorkerHeld):
            worker._route(db, trust)

    def test_private_native_step_requires_original_and_enabled_epoch(self):
        from contextlib import nullcontext
        from open_webui.utils import agentic_erp_channel as channel
        from open_webui.utils import agentic_owner_worker as worker

        self.enable()
        trust = {'project_id': 'PROJ-CANARY-0094',
                 'owner_id': OWNER_A, 'target_id': TARGET}
        observed = []

        def native_post_operation(*args, **kwargs):
            observed.append((args, kwargs))
            return nullcontext()

        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}), \
             patch.object(worker, '_boundary', return_value=(self.registry.database, trust)), \
             patch.object(channel, 'native_post_operation',
                          side_effect=native_post_operation, create=True):
            step = worker.native_step('prepare-project-start', trust['project_id'])
            with self.assertRaises(worker.WorkerHeld):
                worker.native_post_step(step)
            with worker.native_original_scope('erp-original-0001', target_id=TARGET,
                                              route_epoch=2):
                with self.assertRaises(worker.WorkerHeld):
                    worker.native_post_step(step)  # No private roster yet.
            from open_webui.utils import agentic_governance as ledger
            with ledger.connect(self.registry.database) as db:
                db.execute('INSERT INTO governance_agent VALUES(?,?,?,?,?,?)',
                           ('private-agent-0094', trust['project_id'],
                            'owner@example.test', 'developer', OWNER_A, 1))
            with worker.native_original_scope('erp-original-0001', target_id=TARGET,
                                              route_epoch=2):
                with worker.native_post_step(step):
                    pass
            self.assertEqual(observed, [
                (('erp-original-0001', step),
                 {'target_id': TARGET, 'route_epoch': 2})])
            with worker.native_original_scope('erp-original-0001', target_id=TARGET,
                                              route_epoch=1):
                with self.assertRaises(worker.WorkerHeld):
                    worker.native_post_step(step)

    def test_dot_adapter_reads_pinned_private_roster(self):
        from open_webui.utils import agentic_governance as ledger
        from open_webui.utils import agentic_relay_scope as relay
        from open_webui.utils.agentic_executor import DotAdapter

        adapter = DotAdapter(None, db_path=self.registry.database)
        row = {'erp_project': 'PROJ-CANARY-0092',
               'agent_id': 'worker-agent-0001'}
        seen = []

        def roster(project, db_path=None):
            seen.append((project, db_path))
            return [{'agent_id': row['agent_id'], 'owner_id': OWNER_A}]

        async def proof(*args, **kwargs):
            self.assertEqual(kwargs['db_path'], self.registry.database)
            return {'proven': True}

        with patch.object(ledger, 'roster', side_effect=roster), \
             patch.object(relay, 'require_relay_scope', side_effect=proof):
            self.assertEqual(
                asyncio.run(adapter.scope_check(row, {}, run_id=None)),
                {'proven': True})
        self.assertEqual(seen, [(row['erp_project'], self.registry.database)])

    def test_private_worker_consumes_one_exact_pending_event_once(self):
        from types import SimpleNamespace
        from open_webui.utils import agentic_governance as ledger
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_erp_runtime as runtime
        from open_webui.utils import agentic_events
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui import routers
        primary = ModuleType('open_webui.routers.agentic_governance')
        primary._config = lambda: {}
        from open_webui.utils.agentic_bridge import digest

        private_dir = Path(self.temp.name) / 'worker'
        private_dir.mkdir(mode=0o700)
        private = private_dir / 'agentic-governance.sqlite'
        with gateway.connect(private):
            pass
        with patch.object(ledger, 'path', return_value=private):
            registry = route.OwnerRouteRegistry(private)
        registry.operator_cas(**self.command())
        registry.operator_cas(**self.command(
            state='enabled', expected_epoch=1,
            command_id='worker-enable-0002'))
        project = 'PROJ-CANARY-0092'
        trust = {'project_id': project, 'owner_id': OWNER_A, 'target_id': TARGET}
        with ledger.connect(private) as db:
            db.execute('INSERT INTO governance_agent VALUES(?,?,?,?,?,?)',
                       ('worker-agent-0001', project, 'owner@example.test',
                        'developer', OWNER_A, 1))
        body = {'schema_version': 1, 'type': 'task.ready',
                'project': project, 'task': 'TASK-CANARY-0001',
                'revision': 'rev-1', 'payload': {},
                'source_modified': 'modified-1'}
        binding = {'protocol_version': 2, 'project_id': project,
                   'owner_id': OWNER_A, 'target_id': TARGET,
                   'route_epoch': 2, 'event_body_sha256': digest(body)}
        body['route_binding'] = binding
        body['event_id'] = 'erp-' + digest(body)
        ledger.receive_v2_event(body, db_path=private)
        observed = []

        async def process_event(event_id, event, **kwargs):
            observed.append((event_id, event, kwargs['db_path']))
            ledger.acknowledge_event(
                event_id, project, actor='synthetic-v2-worker',
                db_path=kwargs['db_path'])

        with patch.object(worker, '_boundary', return_value=(private, trust)), \
             patch.dict(sys.modules, {'open_webui.routers.agentic_governance': primary}), \
             patch.object(routers, 'agentic_governance', primary, create=True), \
             patch.object(runtime, 'configured_channel_v2',
                          return_value=SimpleNamespace(
                              status=lambda: {'connected': True}), create=True), \
             patch.object(agentic_events, 'process_event',
                          side_effect=process_event):
            self.assertTrue(asyncio.run(worker.process_one_event(None)))
            self.assertFalse(asyncio.run(worker.process_one_event(None)))
        self.assertEqual(observed, [(body['event_id'], body, private)])
        with ledger.connect(private) as db:
            self.assertEqual(db.execute(
                'SELECT state FROM governance_inbox WHERE event_id=?',
                (body['event_id'],)).fetchone()[0], 'processed')
            self.assertEqual(db.execute(
                'SELECT count(*) FROM governance_inbox WHERE erp_project=?',
                (project,)).fetchone()[0], 1)

    def test_private_dot_journal_is_fixed_mode_and_never_follows_symlink(self):
        import stat
        from open_webui import env, owner_route_only
        from open_webui.utils import erp_dot_execution as dot_execution

        root = Path(self.temp.name)
        approved = root / 'agentic-governance.sqlite'
        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}), \
             patch.object(env, 'DATA_DIR', root), \
             patch.object(dot_execution, 'STATE_DIR', None), \
             patch.object(owner_route_only, 'APPROVED_LEDGER_PATH', approved), \
             patch.object(owner_route_only, 'require_private_worker_boundary',
                          return_value={'owner_id': OWNER_A}):
            journal = dot_execution.primary_journal_path(create=True)
            self.assertEqual(journal.parent, root)
            self.assertEqual(stat.S_IMODE(journal.lstat().st_mode), 0o600)
            journal.unlink()
            target = root / 'foreign-target'
            target.write_bytes(b'foreign')
            journal.symlink_to(target)
            with self.assertRaises(ValueError):
                dot_execution.primary_journal_path(create=True)

    def test_private_recovery_requires_exact_original_scope_and_signed_route(self):
        import sqlite3
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui.utils import erp_dot_execution
        from open_webui.utils import agentic_relay_scope as relay
        from open_webui.utils import agentic_relay_scope_v2 as v2
        from open_webui.utils import abitdot_primary as dot
        from open_webui.utils.agentic_bridge import digest

        project = 'PROJ-CANARY-RECOVERY'
        invocation = 'canary-recovery-0001'
        agent = 'canary-agent-0001'
        run = 'agov-recovery-0001'
        packet_hash = 'b' * 64
        trust = {'owner_id': OWNER_A, 'project_id': project, 'target_id': TARGET}
        row = {'invocation_id': invocation, 'erp_project': project,
               'erp_task': 'TASK-CANARY-RECOVERY', 'agent_id': agent,
               'target_role': 'developer', 'automation_run_id': run,
               'packet_hash': packet_hash, 'pinned_epoch': 2}
        scope = {'owner': OWNER_A, 'project_id': project,
                 'invocation_id': invocation, 'task_id': row['erp_task'],
                 'agent_id': agent, 'role': 'developer', 'run_id': run,
                 'work_packet_digest': packet_hash, 'account_id': 'a' * 64}
        admitted = {'protocol_version': 2, 'scope': scope,
                    'submission_proof': {'gateway_session_id': SESSION}}
        envelope = {'owner_id': OWNER_A, 'automation_id': agent,
                    'run_id': run,
                    'idempotency_key': dot.dot_primary_key(OWNER_A, agent, run),
                    'governance_scope': admitted}
        receipt = {'owner': OWNER_A, 'invocation_id': invocation,
                   'run_id': run, 'work_packet_digest': packet_hash,
                   'route_binding': {'binding': {
                       'owner': OWNER_A, 'target_id': TARGET,
                       'route_epoch': 2, 'session_id': SESSION}}}
        journal = self.registry.database.parent / 'abitdot-primary.sqlite'
        with sqlite3.connect(journal) as db:
            db.execute('CREATE TABLE dot_primary_runs '
                       '(id TEXT,owner TEXT,automation_id TEXT,original_run_id TEXT,'
                       'envelope_json TEXT,status TEXT,scope_receipt_json TEXT)')
            db.execute('INSERT INTO dot_primary_runs VALUES(?,?,?,?,?,?,?)',
                       (envelope['idempotency_key'], OWNER_A, agent, run,
                        json.dumps(envelope), 'unknown', None))
        journal.chmod(0o600)
        def lookup(_):
            return {'protocol_version': 2, 'admission_receipt': receipt}
        with patch.object(erp_dot_execution, 'primary_journal_path',
                          return_value=journal), \
             patch.object(relay, 'handoff_scope', return_value=admitted), \
             patch.object(v2, 'core_original_receipt', side_effect=lookup):
            _, fingerprint = worker._private_original_snapshot(
                self.registry.database, trust, row)
            self.assertEqual(fingerprint, digest(receipt))
            receipt['route_binding']['binding']['route_epoch'] = 3
            with self.assertRaises(worker.WorkerHeld):
                worker._private_original_snapshot(self.registry.database, trust, row)
            receipt['route_binding']['binding']['route_epoch'] = 2
            receipt['work_packet_digest'] = 'c' * 64
            with self.assertRaises(worker.WorkerHeld):
                worker._private_original_snapshot(self.registry.database, trust, row)

    def test_read_only_private_publication_never_resubmits_unknown_result(self):
        from types import SimpleNamespace
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui.utils import agentic_result_store as result_store
        from open_webui.utils.agentic_bridge import digest

        event = {'event_id': 'erp-result-recovery-0001',
                 'invocation_id': 'canary-recovery-0001',
                 'run_id': 'agov-recovery-0001',
                 'project_id': 'PROJ-CANARY-RECOVERY',
                 'task_id': 'TASK-CANARY-RECOVERY'}
        row = {'invocation_id': event['invocation_id'],
               'automation_run_id': event['run_id'],
               'erp_project': event['project_id'],
               'erp_task': event['task_id']}
        saved = {'invocation_id': event['invocation_id'], 'run_id': event['run_id'],
                 'event': event, 'result': {'outcome': 'pass'},
                 'result_sha256': digest({'outcome': 'pass'}),
                 'phase': 'uncertain'}
        requests = []
        async def request(method, path, **kwargs):
            requests.append((method, path, kwargs))
            return {'message': {'exists': False, 'event_id': event['event_id']}}
        bridge = SimpleNamespace(erp=SimpleNamespace(request=request),
                                 secret='synthetic-bridge-secret')
        self.assertIsNone(asyncio.run(worker._read_only_publication(
            row, saved, bridge, self.registry.database)))
        self.assertEqual([item[0] for item in requests], ['GET'])
        saved['phase'] = 'pending'
        self.assertIsNone(asyncio.run(worker._read_only_publication(
            row, saved, bridge, self.registry.database)))
        self.assertEqual([item[0] for item in requests], ['GET', 'GET'])
        async def found(method, path, **kwargs):
            requests.append((method, path, kwargs))
            return {'message': {'exists': True,
                                'event_id': event['event_id'],
                                'content_sha256': digest(event),
                                'receipt': {'event_id': event['event_id'],
                                            'task_id': event['task_id'],
                                            'run_id': event['run_id'],
                                            'durable': True,
                                            'modified': 'fixture-modified',
                                            'status': 'Working'}}}
        bridge.erp.request = found
        stored = []
        with patch.object(result_store, 'publication_receipt',
                          side_effect=lambda *args, **kwargs:
                          stored.append((args, kwargs))), \
             patch.object(result_store, 'get_result',
                          return_value={**saved, 'phase': 'published',
                                        'receipt': {'event_id': event['event_id'],
                                                    'task_id': event['task_id'],
                                                    'run_id': event['run_id'],
                                                    'durable': True,
                                                    'modified': 'fixture-modified',
                                                    'status': 'Working'}}):
            receipt = asyncio.run(worker._read_only_publication(
                row, saved, bridge, self.registry.database))
        self.assertEqual(receipt['event_id'], event['event_id'])
        self.assertEqual([item[0] for item in requests], ['GET', 'GET', 'GET'])
        self.assertEqual(stored[0][0][0], event['invocation_id'])
        self.assertEqual(stored[0][1]['native_content_sha256'], digest(event))
        saved['event']['invocation_id'] = 'foreign-original'
        with self.assertRaises(worker.WorkerHeld):
            asyncio.run(worker._read_only_publication(
                row, saved, bridge, self.registry.database))
        self.assertEqual(len(requests), 3)

    def test_private_recovery_refuses_unsubmitted_original_before_any_observation(self):
        from types import SimpleNamespace
        from open_webui import owner_route_only
        from open_webui.utils import agentic_governance as ledger
        from open_webui.utils import agentic_recovery

        row = {'invocation_id': 'canary-recovery-0001',
               'erp_project': 'PROJ-CANARY-RECOVERY',
               'state': 'uncertain', 'submitted_at': None,
               'dispatch_attempts': 0, 'automation_run_id': None}
        bridge = SimpleNamespace(erp=SimpleNamespace(
            request=lambda *_a, **_k: self.fail('No transport call is allowed')))
        with patch.object(ledger, 'find', return_value=row), \
             patch.object(owner_route_only, 'APPROVED_LEDGER_PATH',
                          self.registry.database), \
             patch.object(owner_route_only, 'require_private_worker_boundary',
                          return_value={'project_id': row['erp_project']}):
            with self.assertRaisesRegex(ValueError, 'one submitted original'):
                asyncio.run(agentic_recovery.recover_original(
                    row['invocation_id'], config={}, project_gate=None,
                    bridge=bridge, db_path=self.registry.database,
                    submitted_v2=True,
                    submitted_v2_admission_digest='d' * 64))
    def test_private_worker_advances_only_matching_published_receipt(self):
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui.utils import agentic_erp_runtime as runtime
        from open_webui.utils import agentic_result_store as store
        from open_webui.utils import agentic_orchestrator as orchestrator
        from open_webui.utils import agentic_bridge as bridge_module
        from open_webui import routers
        primary = ModuleType('open_webui.routers.agentic_governance')
        primary._config = lambda: {}
        from open_webui.utils.agentic_bridge import digest

        trust = {'owner_id': OWNER_A, 'project_id': 'PROJ-CANARY-RECOVERY',
                 'target_id': TARGET}
        receipt = {'event_id': 'erp-result-recovery-0001',
                   'task_id': 'TASK-CANARY-RECOVERY',
                   'run_id': 'agov-recovery-0001', 'durable': True,
                   'modified': 'fixture-modified', 'status': 'Working'}
        row = {'invocation_id': 'canary-recovery-0001',
               'automation_run_id': receipt['run_id'], 'pinned_epoch': 2}
        event = {'event_id': receipt['event_id'],
                 'task_id': receipt['task_id'],
                 'run_id': receipt['run_id'],
                 'invocation_id': row['invocation_id']}
        saved = {'phase': 'published', 'event': event,
                 'invocation_id': row['invocation_id'],
                 'run_id': row['automation_run_id'],
                 'result': {'outcome': 'pass'},
                 'result_sha256': digest({'outcome': 'pass'}),
                 'receipt': receipt}
        bridge = SimpleNamespace(close=AsyncMock(), secret='synthetic',
                                 erp=SimpleNamespace(request=AsyncMock(
                                     side_effect=AssertionError('No ERP request expected'))))
        advance = AsyncMock()
        with patch.object(worker, '_boundary',
                          return_value=(self.registry.database, trust)), \
             patch.object(worker, '_recoverable_original', return_value=row), \
             patch.object(worker, '_private_original_snapshot',
                          return_value=({'status': 'delegated'}, 'd' * 64)), \
             patch.object(worker, 'native_original_scope',
                          return_value=nullcontext()), \
             patch.object(runtime, 'configured_channel_v2',
                          return_value=SimpleNamespace(
                              status=lambda: {'connected': True})), \
             patch.dict(sys.modules, {'open_webui.routers.agentic_governance': primary}), \
             patch.object(routers, 'agentic_governance', primary, create=True), \
             patch.object(store, 'get_result', return_value=saved), \
             patch.object(bridge_module, 'ERPBridge', return_value=bridge), \
             patch.object(orchestrator, 'advance', advance), \
             patch.object(worker, '_read_only_publication',
                          new_callable=AsyncMock) as observed:
            observed.return_value = {**receipt, 'event_id': 'foreign-result'}
            with self.assertRaises(worker.WorkerHeld):
                asyncio.run(worker.recover_one_original(None))
            advance.assert_not_awaited()
            observed.return_value = receipt
            self.assertTrue(asyncio.run(worker.recover_one_original(None)))
            advance.assert_awaited_once()
            self.assertEqual(advance.call_args.args[:2],
                             (row['invocation_id'], receipt))
        bridge.erp.request.assert_not_awaited()

    def test_cutover_denies_unresolved_primary_original(self):
        from open_webui.utils import agentic_governance as ledger

        with ledger.connect(self.registry.database) as db:
            db.execute(
                "INSERT INTO governance_agent VALUES(?,?,?,?,?,?)",
                ('agent-original-0001', 'PROJ-0091', 'owner@example.test',
                 'developer', OWNER_A, 1),
            )
            db.execute(
                """INSERT INTO governance_invocation
                   (invocation_id,erp_project,erp_task,from_role,target_role,
                    agent_id,context_hash,context,task_revision,state,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                ('invocation-original-0001', 'PROJ-0091', 'TASK-0091',
                 'project_manager', 'developer', 'agent-original-0001',
                 'a' * 64, 'original', 'rev-1', 'running', 1, 1),
            )
        with self.assertRaisesRegex(route.RouteDenied, 'Unresolved primary original'):
            self.registry.operator_cas(**self.command())
        self.assertIsNone(self.registry.get(OWNER_A))
        with ledger.connect(self.registry.database) as db:
            db.execute(
                "UPDATE governance_invocation SET state='completed' WHERE invocation_id=?",
                ('invocation-original-0001',),
            )
        from open_webui.utils import agentic_gateway_sessions as gateway
        with gateway.connect(self.registry.database) as db:
            db.execute(
                '''INSERT INTO governance_gateway_session
                   (session_id,invocation_id,scope_json,admission_json,
                    connection_hash,state,created_at) VALUES(?,?,?,?,?,?,?)''',
                (SESSION, 'invocation-original-0001', '{}', '{}', CONN_A,
                 'admitted', 1),
            )
            db.execute(
                '''INSERT INTO governance_gateway_call
                   (session_id,call_id,request_hash,operation,state,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?)''',
                (SESSION, 'original-call-0001', 'a' * 64, 'context.read',
                 'uncertain', 1, 1),
            )
        with self.assertRaisesRegex(route.RouteDenied, 'Unresolved primary original'):
            self.registry.operator_cas(**self.command())
        with gateway.connect(self.registry.database) as db:
            db.execute(
                "UPDATE governance_gateway_call SET state='completed' WHERE call_id=?",
                ('original-call-0001',),
            )
        held = self.registry.operator_cas(**self.command())
        self.assertEqual(held['state'], 'held')

    def test_registry_rejects_database_other_than_core_gateway_ledger(self):
        from open_webui.utils import agentic_governance as ledger

        wrong = Path(self.temp.name) / 'other-ledger.sqlite'
        with patch.object(ledger, 'path', return_value=self.registry.database):
            with self.assertRaises(route.RouteDenied):
                route.OwnerRouteRegistry(wrong)
            self.assertEqual(
                route.OwnerRouteRegistry().database, self.registry.database,
            )
        self.assertFalse(wrong.exists())

    def command(self, *, owner=OWNER_A, connection_hash=CONN_A,
                target_id=TARGET, key_sha256=None, state='held',
                expected_epoch=0, command_id='route-command-0001'):
        return dict(owner=owner, connection_hash=connection_hash,
                    target_id=target_id, key_sha256=key_sha256 or self.pin,
                    state=state, expected_epoch=expected_epoch,
                    command_id=command_id)

    def enable(self):
        held = self.registry.operator_cas(**self.command())
        self.assertEqual((held['state'], held['epoch']), ('held', 1))
        live = self.registry.operator_cas(**self.command(
            state='enabled', expected_epoch=1, command_id='route-command-0002'))
        self.assertEqual((live['state'], live['epoch']), ('enabled', 2))
        return live

    def pin_synthetic_invocation(self, ident):
        """Model a future dedicated worker's already claimed fixture original."""
        from open_webui.utils import agentic_governance as ledger

        with ledger.connect(self.registry.database) as db:
            db.execute(
                """INSERT OR IGNORE INTO governance_agent
                   (agent_id,erp_project,erp_user,role,owner_id,created_at)
                   VALUES(?,?,?,?,?,?)""",
                ('agent-route-fixture-0001', 'PROJ-0091', 'owner@example.test',
                 'developer', OWNER_A, 1),
            )
            db.execute(
                """INSERT INTO governance_invocation
                   (invocation_id,erp_project,erp_task,from_role,target_role,
                    agent_id,context_hash,context,task_revision,state,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ident, 'PROJ-0091', 'TASK-0091', 'project_manager',
                 'developer', 'agent-route-fixture-0001', 'a' * 64,
                 'synthetic route fixture', 'rev-1', 'running', 1, 1),
            )
            active = db.execute(
                'SELECT * FROM owner_route WHERE owner=?', (OWNER_A,),
            ).fetchone()
            pinned = db.execute(
                'SELECT * FROM owner_route_invocation WHERE invocation_id=?',
                (ident,),
            ).fetchone()
            self.assertEqual((pinned['owner'], pinned['target_id'],
                              pinned['route_epoch'], pinned['key_sha256']),
                             (OWNER_A, TARGET, active['epoch'], self.pin))

    def test_new_owner_begins_held_and_exact_cas_is_idempotent(self):
        held = self.registry.operator_cas(**self.command())
        self.assertEqual(held, self.registry.operator_cas(**self.command()))
        self.assertEqual(held['epoch'], 1)
        with self.assertRaises(route.RouteDenied):
            self.registry.by_connection(CONN_A)
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                state='enabled', command_id='route-command-bypass'))
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                expected_epoch=0, command_id='route-command-stale'))
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                target_id='other-core', command_id='route-command-0001'))

    def test_immutable_target_identity_and_unique_provider_connection(self):
        self.enable()
        self.assertEqual(self.registry.by_connection(CONN_A)['owner'], OWNER_A)
        for change in (
            {'target_id': 'other-core'},
            {'connection_hash': CONN_B},
            {'key_sha256': 'f' * 64},
        ):
            with self.subTest(change=change), self.assertRaises(route.RouteDenied):
                self.registry.operator_cas(**self.command(
                    state='held', expected_epoch=2,
                    command_id='route-command-change', **change))
        with self.assertRaises(route.RouteDenied):
            self.registry.operator_cas(**self.command(
                owner=OWNER_B, connection_hash=CONN_A,
                command_id='route-command-duplicate'))
        self.assertIsNone(self.registry.get(OWNER_B))
        with self.assertRaises(route.RouteDenied):
            self.registry.by_connection(CONN_B)

    def test_signed_binding_is_exact_owner_session_target_epoch_and_admission(self):
        self.enable()
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=SCOPE, admission_digest=ADMISSION,
            private_key=self.private, now=1000)
        args = dict(public_key=self.private.public_key(), owner=OWNER_A,
                    connection_hash=CONN_A, session_id=SESSION,
                    target_id=TARGET, scope_digest=SCOPE,
                    admission_digest=ADMISSION, max_issued_at=1000)
        binding = route.verify_admission_route(signed, **args)
        self.assertEqual((binding['protocol_version'], binding['route_epoch']), (2, 2))
        for key, wrong in (
            ('owner', OWNER_B),
            ('connection_hash', CONN_B),
            ('session_id', 'agws_' + 'f' * 48),
            ('target_id', 'other-core'),
            ('scope_digest', 'f' * 64),
            ('admission_digest', 'f' * 64),
        ):
            with self.subTest(key=key), self.assertRaises(route.RouteDenied):
                route.verify_admission_route(signed, **{**args, key: wrong})
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route(signed, **{**args, 'max_issued_at': 999})
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route(signed, **{
                **args, 'public_key': Ed25519PrivateKey.generate().public_key()
            })
        modified = {'binding': {**signed['binding'], 'route_epoch': 3},
                    'signature_ed25519': signed['signature_ed25519']}
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route(modified, **args)
        with self.assertRaises(route.RouteDenied):
            route.verify_admission_route({'binding': signed['binding']}, **args)

    def test_node_edge_verifies_python_core_exact_bytes(self):
        self.enable()
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=SCOPE, admission_digest=ADMISSION,
            private_key=self.private, now=1000)
        public_pem = self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        module_path = (MODULE.parents[3] / 'deployment' / 'linux' / 'abit-ai'
                       / 'agentic-gateway' / 'route-binding.cjs')
        js = """
const fs=require('node:fs');
const {verifyAdmissionRoute}=require(process.argv[1]);
const input=JSON.parse(fs.readFileSync(0,'utf8'));
verifyAdmissionRoute(input.value,input.expected);
process.stdout.write('verified\\n');
"""
        expected = {
            'publicKeyPem': public_pem, 'owner': OWNER_A,
            'connectionHash': CONN_A, 'sessionId': SESSION,
            'targetId': TARGET, 'scopeDigest': SCOPE,
            'admissionDigest': ADMISSION, 'maxIssuedAt': 1000,
        }
        def invoke(value):
            return subprocess.run(
                ['node', '-e', js, str(module_path)],
                input=json.dumps({'value': value, 'expected': expected}),
                text=True, capture_output=True, timeout=10, check=False,
            )
        valid = invoke(signed)
        self.assertEqual((valid.returncode, valid.stdout.strip()), (0, 'verified'), valid.stderr)
        bad = invoke({
            'binding': {**signed['binding'], 'target_id': 'other-core'},
            'signature_ed25519': signed['signature_ed25519'],
        })
        self.assertNotEqual(bad.returncode, 0)

    def test_v2_call_requires_pinned_route_and_exact_edge_hmac(self):
        self.enable()
        now = 1796225000
        scope = {'owner': OWNER_A, 'job_id': 'one-original-job'}
        admission = {'scope': scope, 'issued_at': now}
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=route._sha(route._json(scope).encode()),
            admission_digest=route._sha(route._json(admission).encode()),
            private_key=self.private, now=now)
        body = {
            'connection_hash': CONN_A, 'client_session_hash': 'f' * 64,
            'session_id': SESSION, 'call_id': 'call12345',
            'operation': 'context.read', 'arguments': {},
            'route_binding': signed,
        }
        secret = 'edge-secret-' + 'z' * 40
        def headers(value):
            stamp = str(now)
            signature = hmac.new(
                secret.encode(), (stamp + '\n' + route._json(value)).encode(),
                hashlib.sha256).hexdigest()
            return {'X-ABIT-Gateway-Time': stamp,
                    'X-ABIT-Gateway-Signature': signature}
        kwargs = dict(edge_secret=secret, public_key=self.private.public_key(),
                      pinned_route=signed, admission=admission, scope=scope,
                      target_id=TARGET, now=now)
        verified = route.verify_v2_call_envelope(body, headers(body), **kwargs)
        self.assertEqual(set(verified), route.V1_CALL_KEYS)
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(verified, headers(verified), **kwargs)
        changed = {**body, 'operation': 'repository.patch'}
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(changed, headers(body), **kwargs)
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(body, headers(body),
                                          **{**kwargs, 'target_id': 'other-core'})
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(body, headers(body),
                                          **{**kwargs, 'pinned_route': {'different': True}})
        oversized = {**body, 'arguments': {'padding': 'a' * 300001}}
        with self.assertRaises(route.RouteDenied):
            route.verify_v2_call_envelope(oversized, headers(oversized), **kwargs)

    def test_held_new_admission_denied_but_old_signed_target_stays_pinned(self):
        self.enable()
        signed = self.registry.sign_admission(
            owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
            scope_digest=SCOPE, admission_digest=ADMISSION,
            private_key=self.private, now=1000)
        held = self.registry.operator_cas(**self.command(
            state='held', expected_epoch=2, command_id='route-command-0003'))
        self.assertEqual(held['epoch'], 3)
        with self.assertRaises(route.RouteDenied):
            self.registry.sign_admission(
                owner=OWNER_A, connection_hash=CONN_A, session_id=SESSION,
                scope_digest=SCOPE, admission_digest=ADMISSION,
                private_key=self.private)
        pinned = route.verify_admission_route(
            signed, public_key=self.private.public_key(), owner=OWNER_A,
            connection_hash=CONN_A, session_id=SESSION, target_id=TARGET,
            scope_digest=SCOPE, admission_digest=ADMISSION)
        self.assertEqual(pinned['route_epoch'], 2)

    def test_private_file_and_bounded_identifiers(self):
        self.assertEqual((Path(self.temp.name) / 'route.sqlite').stat().st_mode & 0o777, 0o600)
        for change in (
            {'owner': 'bad owner'},
            {'connection_hash': 'x' * 64},
            {'target_id': 'http://127.0.0.1:9999'},
            {'state': 'enabled'},
            {'expected_epoch': True},
            {'command_id': 'short'},
        ):
            with self.subTest(change=change), self.assertRaises(route.RouteDenied):
                self.registry.operator_cas(**{**self.command(), **change})


    def _atomic_gateway_session(self, *, commit=True):
        from open_webui.utils import agentic_gateway_sessions as gateway
        self.enable()
        self.pin_synthetic_invocation('original-invocation-0001')
        scope = {'owner': OWNER_A, 'task_id': 'TASK-1', 'role': 'developer',
                 'invocation_id': 'original-invocation-0001'}
        admission = {'scope': scope, 'original': 'one-admission'}
        scope_json, admission_json = route._json(scope), route._json(admission)
        with gateway.connect(self.registry.database) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'INSERT INTO governance_gateway_session VALUES(?,?,?,?,?,NULL,?,?)',
                (SESSION, 'original-invocation-0001', scope_json, admission_json,
                 CONN_A, 'admitted', 1000),
            )
            signed = route.pin_admission_in_transaction(
                db, owner=OWNER_A, connection_hash=CONN_A,
                session_id=SESSION,
                scope_digest=route._sha(scope_json.encode()),
                admission_digest=route._sha(admission_json.encode()),
                target_id=TARGET, private_key=self.private, now=1000,
            )
            if commit:
                db.commit()
        return gateway, scope, admission, signed

    def test_gateway_session_and_route_pin_commit_or_rollback_together(self):
        gateway, scope, admission, signed = self._atomic_gateway_session(commit=False)
        with gateway.connect(self.registry.database) as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM governance_gateway_session WHERE session_id=?',
                (SESSION,),
            ).fetchone())
            self.assertIsNone(route.pinned_admission_route(db, SESSION))
        # A later original may be admitted once; its route bytes are retained.
        with gateway.connect(self.registry.database) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'INSERT INTO governance_gateway_session VALUES(?,?,?,?,?,NULL,?,?)',
                (SESSION, 'original-invocation-0001', route._json(scope),
                 route._json(admission), CONN_A, 'admitted', 1000),
            )
            pinned = route.pin_admission_in_transaction(
                db, owner=OWNER_A, connection_hash=CONN_A,
                session_id=SESSION, scope_digest=route._sha(route._json(scope).encode()),
                admission_digest=route._sha(route._json(admission).encode()),
                target_id=TARGET, private_key=self.private, now=1000,
            )
            with self.assertRaises(route.RouteDenied):
                route.pin_admission_in_transaction(
                    db, owner=OWNER_A, connection_hash=CONN_A,
                    session_id=SESSION, scope_digest=route._sha(route._json(scope).encode()),
                    admission_digest=route._sha(route._json(admission).encode()),
                    target_id=TARGET, private_key=self.private, now=1001,
                )
            db.commit()
        with gateway.connect(self.registry.database) as db:
            self.assertEqual(route.pinned_admission_route(db, SESSION), pinned)
            with self.assertRaises(Exception):
                db.execute('UPDATE governance_gateway_session_route SET binding_json=? '
                           'WHERE session_id=?', ('{}', SESSION))
            with self.assertRaises(Exception):
                db.execute('DELETE FROM governance_gateway_session_route WHERE session_id=?',
                           (SESSION,))
        self.assertEqual(pinned, signed)

    def test_v2_original_denies_v1_and_checks_target_before_duplicate_recovery(self):
        gateway, scope, admission, signed = self._atomic_gateway_session()
        now = 1796225000
        legacy = {
            'connection_hash': CONN_A, 'client_session_hash': 'f' * 64,
            'session_id': SESSION, 'call_id': 'call12345',
            'operation': 'context.read', 'arguments': {},
        }
        with self.assertRaises(ValueError):
            gateway._bound_v2_call(legacy, db_path=self.registry.database)
        with self.assertRaises(ValueError):
            gateway._original_call(legacy, db_path=self.registry.database)
        v2 = {**legacy, 'route_binding': signed}
        secret = 'edge-secret-' + 'z' * 40
        stamp = str(now)
        def auth(body, **changes):
            mac = hmac.new(
                secret.encode(), (stamp + '\n' + route._json(body)).encode(),
                hashlib.sha256,
            ).hexdigest()
            return {
                'headers': {'X-ABIT-Gateway-Time': stamp,
                            'X-ABIT-Gateway-Signature': mac},
                'edge_secret': secret, 'public_key': self.private.public_key(),
                'target_id': TARGET, **changes,
            }
        with patch.object(route.time, 'time', return_value=now):
            normalized, verified = gateway._bound_v2_call(
                v2, v2_auth=auth(v2), db_path=self.registry.database,
            )
            self.assertTrue(verified)
            self.assertEqual(normalized, legacy)
            completed = {
                'call_id': legacy['call_id'], 'state': 'completed',
                'result': {'ok': True}, 'replayed': True,
            }
            with patch.object(gateway, '_original_call', return_value=completed) as old:
                recovered = asyncio.run(gateway.call(
                    v2, bridge=None, project_gate=None, config={}, registry={},
                    db_path=self.registry.database, v2_auth=auth(v2),
                ))
            self.assertEqual(recovered, completed)
            self.assertTrue(old.call_args.kwargs['v2_verified'])
            with self.assertRaises(ValueError):
                gateway._bound_v2_call(
                    {**v2, 'route_binding': {'binding': {**signed['binding'],
                        'route_epoch': 3}, 'signature_ed25519': signed['signature_ed25519']}},
                    v2_auth=auth(v2), db_path=self.registry.database,
                )
            with self.assertRaises(ValueError):
                gateway._bound_v2_call(
                    v2, v2_auth=auth(v2, target_id='other-core'),
                    db_path=self.registry.database,
                )
            with self.assertRaises(ValueError):
                gateway._bound_v2_call(
                    v2, v2_auth=auth(v2, edge_secret='wrong-target-' + 'x' * 40),
                    db_path=self.registry.database,
                )
            with self.assertRaises(ValueError):
                gateway._bound_v2_call(
                    v2, v2_auth=auth(
                        v2, public_key=Ed25519PrivateKey.generate().public_key(),
                    ),
                    db_path=self.registry.database,
                )
            with self.assertRaises(ValueError):
                gateway._bound_v2_call(
                    v2, v2_auth=auth(v2, headers={}),
                    db_path=self.registry.database,
                )
        held = self.registry.operator_cas(**self.command(
            state='held', expected_epoch=2, command_id='route-command-0003'))
        self.assertEqual(held['epoch'], 3)
        with gateway.connect(self.registry.database) as db:
            self.assertEqual(route.pinned_admission_route(db, SESSION), signed)

    def test_held_route_fences_new_v2_intent_but_recovers_old_uncertain_call(self):
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_execution_fence, erp_status_write
        from contextlib import asynccontextmanager
        from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable
        from open_webui.utils.agentic_bridge import digest

        gateway, scope, _, signed = self._atomic_gateway_session()
        now = 1796225000
        secret = 'edge-secret-' + 'z' * 40
        body = {
            'connection_hash': CONN_A, 'client_session_hash': 'f' * 64,
            'session_id': SESSION, 'call_id': 'call12345',
            'operation': 'context.read', 'arguments': {},
            'route_binding': signed,
        }
        headers = gateway.edge_headers(body, secret, now=now)
        auth = {
            'headers': headers, 'edge_secret': secret,
            'public_key': self.private.public_key(), 'target_id': TARGET,
        }
        @asynccontextmanager
        async def isolated_lock(*args):
            yield
        held = self.registry.operator_cas(**self.command(
            state='held', expected_epoch=2, command_id='route-command-0003',
        ))
        self.assertEqual(held['epoch'], 3)
        with patch.object(route.time, 'time', return_value=now), patch.object(
            agentic_execution_fence, 'guard_client', return_value=None,
        ), patch.object(erp_status_write, 'task_write_lock', isolated_lock):
            with self.assertRaises(CapabilityUnavailable):
                asyncio.run(gateway.call(
                    body, bridge=None, project_gate=None, config={},
                    registry={}, db_path=self.registry.database, v2_auth=auth,
                ))
        with gateway.connect(self.registry.database) as db:
            self.assertEqual(db.execute(
                'SELECT COUNT(*) FROM governance_gateway_call WHERE session_id=?',
                (SESSION,),
            ).fetchone()[0], 0)
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,NULL,?,?)',
                (SESSION, body['call_id'], digest({
                    'operation': body['operation'], 'arguments': body['arguments'],
                }), body['operation'], 'uncertain', now, now),
            )
            db.commit()
        with patch.object(route.time, 'time', return_value=now), patch.object(
            agentic_execution_fence, 'guard_client', return_value=None,
        ), patch.object(erp_status_write, 'task_write_lock', isolated_lock):
            recovered = asyncio.run(gateway.call(
                body, bridge=None, project_gate=None, config={},
                registry={}, db_path=self.registry.database, v2_auth=auth,
            ))
        self.assertEqual(recovered, {
            'call_id': body['call_id'], 'state': 'uncertain',
            'result': None, 'replayed': True,
        })

    def test_existing_owner_unpinned_original_keeps_v1_admission_and_receipt(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_relay_scope

        self.enable()
        scope = {
            'owner': OWNER_A, 'account_id': 'a' * 64,
            'invocation_id': 'legacy-invocation-0001',
            'run_id': 'legacy-run-0001', 'work_packet_digest': 'c' * 64,
            'job_id': 'aibit_' + 'f' * 48, 'tool_scopes': ['context.read'],
        }
        async def authority(*args, **kwargs):
            return None
        with ExitStack() as stack:
            for item in (
                patch.object(gateway, '_authority', side_effect=authority),
                patch.object(gateway, '_profile',
                             return_value={'mcp_connection_hash': CONN_A}),
                patch.object(gateway, '_owned', return_value=None),
                patch.object(gateway, 'edge_secret', return_value='e' * 40),
            ):
                stack.enter_context(item)
            async def handler(*args, **kwargs):
                return {}
            operations = {'context.read': gateway.Operation(
                'context.read', frozenset({'developer'}), handler,
            )}
            old_proof = asyncio.run(gateway.proof(
                scope, bridge=None, project_gate=None, config={},
                registry=operations, db_path=self.registry.database,
            ))
            self.assertEqual(old_proof['protocol_version'], 1)
            stack.enter_context(patch.object(
                agentic_relay_scope, '_proof', return_value=old_proof,
            ))
            value = {
                'protocol_version': 1, 'scope': scope,
                'preflight_proof': old_proof, 'submission_proof': old_proof,
            }
            accepted = asyncio.run(gateway.admit(
                value, bridge=None, project_gate=None, config={},
                registry=operations, db_path=self.registry.database,
            ))
            self.assertNotIn('route_binding', accepted)
            self.assertEqual(gateway.original_receipt(
                value, db_path=self.registry.database,
            ), accepted)
            with gateway.connect(self.registry.database) as db:
                self.assertIsNone(route.pinned_admission_route(
                    db, old_proof['gateway_session_id'],
                ))

    def test_admit_pins_route_once_and_pinned_invocation_cannot_fall_back(self):
        from types import SimpleNamespace
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_relay_scope

        self.enable()
        self.pin_synthetic_invocation('original-invocation-0001')
        scope = {
            'owner': OWNER_A, 'account_id': 'a' * 64,
            'invocation_id': 'original-invocation-0001',
            'run_id': 'original-run-0001', 'work_packet_digest': 'c' * 64,
            'job_id': 'aibit_' + 'f' * 48, 'tool_scopes': ['context.read'],
        }
        async def authority(*args, **kwargs):
            return None
        v2_secret = 'target-only-' + 'v' * 40
        with patch.object(gateway, 'edge_secret', return_value='e' * 40):
            sid = gateway.session_id(scope, secret=v2_secret)
            fresh = int(__import__('time').time()) + 60
            proof = {'gateway_session_id': sid, 'expires_at': fresh, 'proof_id': 'proof-original-0001'}
            value = {
                'protocol_version': 1, 'scope': scope,
                'preflight_proof': proof, 'submission_proof': proof,
            }
            patches = [
                patch.object(gateway, '_authority', side_effect=authority),
                patch.object(gateway, '_profile',
                             return_value={'mcp_connection_hash': CONN_A}),
                patch.object(gateway, '_owned', return_value=None),
                patch.object(agentic_relay_scope, '_proof', return_value=proof),
            ]
            from contextlib import ExitStack
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                kwargs = dict(
                    bridge=None, project_gate=None, config={},
                    registry={'context.read': SimpleNamespace(capability='context.read')},
                    db_path=self.registry.database,
                )
                with self.assertRaises(ValueError):
                    asyncio.run(gateway.admit(value, **kwargs))
                with gateway.connect(self.registry.database) as db:
                    self.assertIsNone(db.execute(
                        'SELECT 1 FROM governance_gateway_session WHERE session_id=?',
                        (sid,),
                    ).fetchone())
                accepted = asyncio.run(gateway.admit(
                    value, **kwargs, route_signer=self.private,
                    route_target_id=TARGET, route_expected_epoch=2,
                    session_secret=v2_secret,
                ))
                self.assertEqual(accepted['route_binding']['binding']['route_epoch'], 2)
                repeated = asyncio.run(gateway.admit(
                    value, **kwargs, route_signer=self.private,
                    route_target_id=TARGET, route_expected_epoch=2,
                    session_secret=v2_secret,
                ))
                self.assertEqual(repeated, accepted)
                self.assertEqual(
                    gateway.original_receipt(value, db_path=self.registry.database,
                                             session_secret=v2_secret),
                    accepted,
                )
                with gateway.connect(self.registry.database) as db:
                    self.assertEqual(route.pinned_admission_route(db, sid),
                                     accepted['route_binding'])
                self.registry.operator_cas(**self.command(
                    state='held', expected_epoch=2,
                    command_id='route-command-0003'))
                self.assertEqual(asyncio.run(gateway.admit(
                    value, **kwargs, route_signer=self.private,
                    route_target_id=TARGET, route_expected_epoch=2,
                    session_secret=v2_secret,
                )), accepted)
                changed_scope = {**scope, 'invocation_id': 'different-original-0001'}
                changed_sid = gateway.session_id(changed_scope, secret=v2_secret)
                changed_proof = {'gateway_session_id': changed_sid, 'expires_at': fresh, 'proof_id': 'proof-new-0001'}
                changed = {
                    'protocol_version': 1, 'scope': changed_scope,
                    'preflight_proof': changed_proof,
                    'submission_proof': changed_proof,
                }
                with self.assertRaises(ValueError):
                    asyncio.run(gateway.admit(
                        changed, **kwargs, route_signer=self.private,
                        route_target_id=TARGET, route_expected_epoch=2,
                    session_secret=v2_secret,
                    ))
                with gateway.connect(self.registry.database) as db:
                    self.assertIsNone(db.execute(
                        'SELECT 1 FROM governance_gateway_session WHERE session_id=?',
                        (changed_sid,),
                    ).fetchone())

    def test_unpinned_v1_session_cannot_gain_v2_route_from_call(self):
        from open_webui.utils import agentic_gateway_sessions as gateway
        scope = {'owner': OWNER_A, 'task_id': 'TASK-1'}
        admission = {'scope': scope}
        with gateway.connect(self.registry.database) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(
                'INSERT INTO governance_gateway_session VALUES(?,?,?,?,?,NULL,?,?)',
                (SESSION, 'original-invocation-0001', route._json(scope),
                 route._json(admission), CONN_A, 'admitted', 1000),
            )
            db.commit()
        legacy = {
            'connection_hash': CONN_A, 'client_session_hash': 'f' * 64,
            'session_id': SESSION, 'call_id': 'call12345',
            'operation': 'context.read', 'arguments': {},
        }
        self.assertEqual(
            gateway._bound_v2_call(legacy, db_path=self.registry.database),
            (legacy, False),
        )
        with self.assertRaises(ValueError):
            gateway._bound_v2_call(
                {**legacy, 'route_binding': {}}, db_path=self.registry.database,
            )


    def test_v2_proof_offers_admit_and_original_receipt_survive_route_hold(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_relay_scope
        from open_webui.utils.agentic_bridge import digest

        self.enable()
        self.pin_synthetic_invocation('original-invocation-0001')
        secret = 'target-only-' + 'v' * 40
        scope = {
            'owner': OWNER_A, 'account_id': 'a' * 64,
            'invocation_id': 'original-invocation-0001',
            'run_id': 'original-run-0001', 'work_packet_digest': 'c' * 64,
            'job_id': 'aibit_' + 'f' * 48, 'tool_scopes': ['context.read'],
        }
        now = int(__import__('time').time())
        sid = gateway.session_id(scope, secret=secret)
        def proof(number):
            return {
                'protocol_version': 1, 'scope': scope,
                'scope_digest': digest(scope), 'gateway_session_id': sid,
                'proof_id': f'proof-original-{number:04d}',
                'issued_at': now, 'expires_at': now + 60,
            }
        first, final = proof(1), proof(2)
        with gateway.connect(self.registry.database) as db:
            preflight = route.sign_route_offer(
                db, proof=first, connection_hash=CONN_A, target_id=TARGET,
                private_key=self.private,
            )
            submission = route.sign_route_offer(
                db, proof=final, connection_hash=CONN_A, target_id=TARGET,
                private_key=self.private,
            )
        value = {
            'protocol_version': 2, 'scope': scope,
            'preflight_proof': first, 'submission_proof': final,
            'preflight_offer': preflight, 'submission_offer': submission,
        }
        async def authority(*args, **kwargs):
            return None
        patches = (
            patch.object(gateway, '_authority', side_effect=authority),
            patch.object(gateway, '_profile', return_value={'mcp_connection_hash': CONN_A}),
            patch.object(gateway, '_owned', return_value=None),
            patch.object(agentic_relay_scope, '_proof', side_effect=lambda p, *a, **k: p),
        )
        kwargs = dict(
            bridge=None, project_gate=None, config={},
            registry={'context.read': SimpleNamespace(capability='context.read')},
            route_signer=self.private, route_target_id=TARGET,
            route_edge_secret=secret, db_path=self.registry.database,
        )
        with ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            accepted = asyncio.run(gateway.admit_v2(value, **kwargs))
            self.assertEqual(accepted['protocol_version'], 2)
            receipt = accepted['admission_receipt']
            self.assertEqual(receipt['route_binding']['binding']['route_epoch'], 2)
            unsigned = {k: v for k, v in receipt.items()
                        if k not in {'route_binding', 'receipt_hmac_sha256'}}
            expected_mac = hmac.new(
                secret.encode(),
                gateway.ADMISSION_RECEIPT_DOMAIN_V2 + gateway.canonical(unsigned).encode(),
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(receipt['receipt_hmac_sha256'], expected_mac)
            self.assertEqual(asyncio.run(gateway.admit_v2(value, **kwargs)), accepted)
            self.assertEqual(gateway.original_receipt_v2(
                value, public_key=self.private.public_key(),
                route_target_id=TARGET, route_edge_secret=secret,
                config={}, db_path=self.registry.database,
            ), accepted)
            changed = {
                **value, 'submission_offer': {
                    **submission, 'signature_ed25519': '0' * 128,
                },
            }
            with self.assertRaises(ValueError):
                gateway.original_receipt_v2(
                    changed, public_key=self.private.public_key(),
                    route_target_id=TARGET, route_edge_secret=secret,
                    config={}, db_path=self.registry.database,
                )
            self.registry.operator_cas(**self.command(
                state='held', expected_epoch=2,
                command_id='route-command-0003',
            ))
            self.assertEqual(gateway.original_receipt_v2(
                value, public_key=self.private.public_key(),
                route_target_id=TARGET, route_edge_secret=secret,
                config={}, db_path=self.registry.database,
            ), accepted)

    def test_v2_offer_epoch_change_denies_new_session_without_partial_admission(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        from open_webui.utils import agentic_gateway_sessions as gateway
        from open_webui.utils import agentic_relay_scope
        from open_webui.utils.agentic_bridge import digest

        self.enable()
        self.pin_synthetic_invocation('original-invocation-0002')
        secret = 'target-only-' + 'v' * 40
        scope = {
            'owner': OWNER_A, 'account_id': 'a' * 64,
            'invocation_id': 'original-invocation-0002',
            'run_id': 'original-run-0002', 'work_packet_digest': 'c' * 64,
            'job_id': 'aibit_' + 'e' * 48, 'tool_scopes': ['context.read'],
        }
        now = int(__import__('time').time())
        sid = gateway.session_id(scope, secret=secret)
        first = {
            'protocol_version': 1, 'scope': scope,
            'scope_digest': digest(scope), 'gateway_session_id': sid,
            'proof_id': 'proof-epoch-first-0001',
            'issued_at': now, 'expires_at': now + 60,
        }
        final = {**first, 'proof_id': 'proof-epoch-final-0001'}
        with gateway.connect(self.registry.database) as db:
            offers = [
                route.sign_route_offer(
                    db, proof=item, connection_hash=CONN_A,
                    target_id=TARGET, private_key=self.private,
                ) for item in (first, final)
            ]
        self.registry.operator_cas(**self.command(
            state='held', expected_epoch=2,
            command_id='route-command-0003',
        ))
        value = {
            'protocol_version': 2, 'scope': scope,
            'preflight_proof': first, 'submission_proof': final,
            'preflight_offer': offers[0], 'submission_offer': offers[1],
        }
        async def authority(*args, **kwargs):
            return None
        with ExitStack() as stack:
            for item in (
                patch.object(gateway, '_authority', side_effect=authority),
                patch.object(gateway, '_profile', return_value={'mcp_connection_hash': CONN_A}),
                patch.object(gateway, '_owned', return_value=None),
                patch.object(agentic_relay_scope, '_proof', side_effect=lambda p, *a, **k: p),
            ):
                stack.enter_context(item)
            with self.assertRaises(ValueError):
                asyncio.run(gateway.admit_v2(
                    value, bridge=None, project_gate=None, config={},
                    registry={'context.read': SimpleNamespace(capability='context.read')},
                    route_signer=self.private, route_target_id=TARGET,
                    route_edge_secret=secret, db_path=self.registry.database,
                ))
        with gateway.connect(self.registry.database) as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM governance_gateway_session WHERE session_id=?',
                (sid,),
            ).fetchone())
            self.assertIsNone(route.pinned_admission_route(db, sid))

    def test_v2_event_inbox_is_separate_signed_idempotent_and_held(self):
        from contextlib import asynccontextmanager
        from unittest.mock import AsyncMock
        from open_webui.utils import agentic_canary_policy as canary
        from open_webui.utils import agentic_bridge as bridge_module
        from fastapi import HTTPException
        from open_webui.routers import agentic_owner_gateway as gateway
        from open_webui import owner_route_only
        from open_webui.utils import agentic_governance as ledger
        from open_webui.utils.agentic_bridge import canonical, digest, signing_headers

        owner = 'owner-identity-0001'
        project = 'PROJ-0091'
        secret = 'v2-event-secret-' + 's' * 40
        old_path = Path(self.temp.name) / 'old-primary.sqlite'
        with ledger.connect(old_path):
            pass
        self.registry.operator_cas(**self.command(owner=owner))
        self.registry.operator_cas(**self.command(
            owner=owner, state='enabled', expected_epoch=1,
            command_id='route-command-0002'))
        with ledger.connect(self.registry.database) as db:
            db.execute('INSERT INTO governance_agent VALUES(?,?,?,?,?,?)',
                       ('event-agent-0001', project, 'owner@example.test',
                        'developer', owner, 1))
        secret_file = Path(self.temp.name) / 'v2-event-secret'
        secret_file.write_text(secret + '\n')
        secret_file.chmod(0o600)
        base = {'schema_version': 1, 'type': 'project.changed',
                'project': project, 'task': '', 'revision': 'rev-1',
                'payload': {}, 'source_modified': 'modified-1'}
        binding = {'protocol_version': 2, 'project_id': project,
                   'owner_id': owner, 'target_id': TARGET, 'route_epoch': 2,
                   'event_body_sha256': digest(base)}
        body = {**base, 'route_binding': binding}
        body['event_id'] = 'erp-' + digest(body)

        class Request:
            def __init__(self, value, *, key=secret, raw=None):
                self.headers = signing_headers(value, key)
                self.raw = raw if raw is not None else canonical(value).encode()
            async def stream(self):
                yield self.raw

        def call(value, *, key=secret, raw=None):
            return asyncio.run(gateway.receive_erp_event_v2(
                Request(value, key=key, raw=raw)))

        @asynccontextmanager
        async def transport_only_readback(*args, **kwargs):
            yield None

        # Isolate signed HMAC/receipt transport here; the new canary test suite
        # exercises this same route with real transition/readback/pin guards.
        with patch.object(canary, 'is_private', return_value=False), \
             patch.object(canary, 'ingress_readback', side_effect=transport_only_readback), \
             patch.object(gateway, '_config', return_value={}), \
             patch.object(bridge_module, 'ERPBridge',
                          return_value=SimpleNamespace(close=AsyncMock())), \
             patch.object(ledger, 'path', return_value=self.registry.database), \
             patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}), \
             patch.object(owner_route_only, 'require_private_worker_boundary',
                          side_effect=gateway._v2_event_trust), \
             patch.multiple(gateway,
                 V2_EVENT_PROJECT_ID=project, V2_EVENT_OWNER_ID=owner,
                 V2_TARGET_ID=TARGET, V2_EVENT_SECRET_FILE=secret_file,
                 V2_EVENT_SECRET_SHA256=hashlib.sha256(secret.encode()).hexdigest(),
                 V2_EVENT_OLD_LEDGER_PATH=old_path,
                 V2_TRUST_OWNER_UID=os.geteuid()):
            with patch.object(owner_route_only, 'require_private_worker_boundary',
                              side_effect=RuntimeError('old primary PID changed')):
                with self.assertRaises(HTTPException) as drift:
                    call(body)
                self.assertEqual(drift.exception.status_code, 503)
            with ledger.connect(self.registry.database) as db:
                self.assertEqual(db.execute(
                    'SELECT count(*) FROM governance_inbox WHERE event_id=?',
                    (body['event_id'],)).fetchone()[0], 0)
            first = call(body)
            self.assertEqual((first['event_id'], first['durable'], first['duplicate']),
                             (body['event_id'], True, False))
            self.assertEqual(first['body_sha256'], digest(body))
            self.assertEqual(first['route_binding_sha256'], digest(binding))
            signature = first.pop('receipt_hmac_sha256')
            self.assertEqual(signature, hmac.new(
                secret.encode(), b'agov-erp-event-ack-v2\n' + canonical(first).encode(),
                hashlib.sha256).hexdigest())
            first['receipt_hmac_sha256'] = signature
            with ledger.connect(self.registry.database) as db:
                self.assertEqual(db.execute(
                    'SELECT count(*) FROM governance_inbox WHERE event_id=?',
                    (body['event_id'],)).fetchone()[0], 1)
            duplicate = call(body)
            self.assertTrue(duplicate['duplicate'])

            def read_original(*, params=None, key=secret, stamp=None,
                              signature=None, pairs=None):
                query = params or {
                    'event_id': body['event_id'],
                    'body_sha256': digest(body),
                    'route_binding_sha256': digest(binding),
                }
                timestamp = stamp or str(int(time.time()))
                signed = {**query, 'timestamp': timestamp}
                mac = hmac.new(
                    key.encode(),
                    b'agov-erp-event-read-v2\n' + canonical(signed).encode(),
                    hashlib.sha256,
                ).hexdigest()
                request = SimpleNamespace(
                    headers={
                        'x-abit-timestamp': timestamp,
                        'x-abit-event-id': query['event_id'],
                        'x-abit-receipt-read-signature': (
                            mac if signature is None else signature),
                    },
                    query_params=SimpleNamespace(
                        multi_items=lambda: list(query.items()) if pairs is None else pairs),
                )
                return asyncio.run(gateway.read_erp_event_receipt_v2(request))

            recovered = read_original()
            self.assertEqual(recovered['event_id'], body['event_id'])
            self.assertTrue(recovered['duplicate'])
            self.assertTrue(recovered['durable'])
            unsigned = {key: value for key, value in recovered.items()
                        if key != 'receipt_hmac_sha256'}
            self.assertEqual(recovered['receipt_hmac_sha256'], hmac.new(
                secret.encode(), b'agov-erp-event-ack-v2\n' + canonical(unsigned).encode(),
                hashlib.sha256).hexdigest())
            with self.assertRaises(HTTPException) as absent:
                read_original(params={
                    'event_id': 'erp-' + '0' * 64,
                    'body_sha256': digest(body),
                    'route_binding_sha256': digest(binding),
                })
            self.assertEqual(absent.exception.status_code, 404)
            with self.assertRaises(HTTPException) as changed:
                read_original(params={
                    'event_id': body['event_id'],
                    'body_sha256': '0' * 64,
                    'route_binding_sha256': digest(binding),
                })
            self.assertEqual(changed.exception.status_code, 409)
            for kwargs in (
                {'key': 'wrong-event-secret-' + 'x' * 40},
                {'signature': '0' * 64},
                {'stamp': str(int(time.time()) - 600)},
            ):
                with self.subTest(kwargs=kwargs), self.assertRaises(HTTPException) as denied:
                    read_original(**kwargs)
                self.assertEqual(denied.exception.status_code, 401)
            with self.assertRaises(HTTPException) as duplicated_query:
                read_original(pairs=[
                    ('event_id', body['event_id']),
                    ('body_sha256', digest(body)),
                    ('route_binding_sha256', digest(binding)),
                    ('event_id', body['event_id']),
                ])
            self.assertEqual(duplicated_query.exception.status_code, 409)
            with ledger.connect(self.registry.database) as db:
                self.assertEqual(db.execute(
                    'SELECT count(*) FROM governance_inbox WHERE event_id=?',
                    (body['event_id'],)).fetchone()[0], 1)
            for field, changed_value in (
                ('owner_id', 'other-owner-identity-0001'),
                ('target_id', 'other-core-target'),
                ('route_epoch', 3),
                ('event_body_sha256', '0' * 64),
            ):
                mutated = {**body, 'route_binding': {**binding, field: changed_value}}
                mutated['event_id'] = 'erp-' + digest({key: value for key, value in mutated.items()
                                                     if key != 'event_id'})
                with self.subTest(field=field), self.assertRaises(HTTPException) as denied:
                    call(mutated)
                self.assertEqual(denied.exception.status_code, 409)
            with self.assertRaises(HTTPException) as wrong_key:
                call(body, key='wrong-event-secret-' + 'x' * 40)
            self.assertEqual(wrong_key.exception.status_code, 409)
            with self.assertRaises(HTTPException) as oversized:
                call(body, raw=b' ' * 200_001)
            self.assertEqual(oversized.exception.status_code, 413)
            self.registry.operator_cas(**self.command(
                owner=owner, state='held', expected_epoch=2,
                command_id='route-command-0003'))
            self.assertTrue(call(body)['duplicate'])
            self.assertTrue(read_original()['duplicate'])
            changed = {**base, 'revision': 'rev-2', 'source_modified': 'modified-2'}
            new_binding = {**binding, 'event_body_sha256': digest(changed)}
            new_body = {**changed, 'route_binding': new_binding}
            new_body['event_id'] = 'erp-' + digest(new_body)
            with self.assertRaises(HTTPException) as held:
                call(new_body)
            self.assertEqual(held.exception.status_code, 409)
            with ledger.connect(old_path) as db:
                db.execute('INSERT INTO governance_agent VALUES(?,?,?,?,?,?)',
                           ('old-event-agent', project, 'old@example.test',
                            'developer', owner, 1))
            with self.assertRaises(HTTPException) as visible:
                call(body)
            self.assertEqual(visible.exception.status_code, 503)

    def test_v2_session_domain_remains_distinct_even_if_keys_match(self):
        from open_webui.utils import agentic_gateway_sessions as gateway

        scope = {'owner': OWNER_A, 'invocation_id': 'original-invocation-0001'}
        secret = 'same-key-' + 'q' * 40
        with patch.object(gateway, 'edge_secret', return_value=secret):
            legacy = gateway.session_id(scope)
            scoped = gateway.session_id(scope, secret=secret)
        self.assertNotEqual(legacy, scoped)
        self.assertEqual(scoped, gateway.session_id(scope, secret=secret))

    def test_v2_action_reply_uses_target_key_and_distinct_mac_domain(self):
        from open_webui.utils import agentic_gateway_sessions as gateway

        body = {
            'connection_hash': CONN_A, 'client_session_hash': 'f' * 64,
            'session_id': SESSION, 'call_id': 'call12345',
            'operation': 'context.read', 'arguments': {},
            'route_binding': {'binding': {'target_id': TARGET, 'route_epoch': 2},
                              'signature_ed25519': 'a' * 128},
        }
        result = {
            'call_id': body['call_id'], 'state': 'completed',
            'result': {'ok': True}, 'replayed': True,
        }
        stamp = '1796225000'
        secret = 'target-only-' + 'v' * 40
        wire, mac = gateway.signed_action_response(
            body, stamp, result, secret=secret,
        )
        v2_material = (
            gateway.ACTION_RESPONSE_DOMAIN_V2 + stamp.encode() + b'\n'
            + gateway.canonical(body).encode() + b'\n' + wire
        )
        self.assertEqual(
            mac, hmac.new(secret.encode(), v2_material, hashlib.sha256).hexdigest(),
        )
        self.assertNotEqual(
            mac, hmac.new(secret.encode(), v2_material.replace(
                gateway.ACTION_RESPONSE_DOMAIN_V2,
                gateway.ACTION_RESPONSE_DOMAIN,
                1,
            ), hashlib.sha256).hexdigest(),
        )
        self.assertNotEqual(
            mac, hmac.new(('wrong-target-' + 'v' * 40).encode(),
                          v2_material, hashlib.sha256).hexdigest(),
        )
        changed = {**body, 'route_binding': {
            **body['route_binding'],
            'binding': {**body['route_binding']['binding'], 'route_epoch': 3},
        }}
        self.assertNotEqual(
            mac, hmac.new(secret.encode(), (
                gateway.ACTION_RESPONSE_DOMAIN_V2 + stamp.encode() + b'\n'
                + gateway.canonical(changed).encode() + b'\n' + wire
            ), hashlib.sha256).hexdigest(),
        )


if __name__ == '__main__':
    unittest.main()
