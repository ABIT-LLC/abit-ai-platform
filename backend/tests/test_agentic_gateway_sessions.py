"""Real durable gateway journal and files; no provider or production config."""

from copy import deepcopy
from dataclasses import replace
import asyncio
import base64
import hashlib
import hmac
import json
import os
import socket
from pathlib import Path
import time
from unittest.mock import AsyncMock, Mock, patch

from test_agentic_controls_events import Fixture, P, T


class Gateway(Fixture):
    def setUp(self):
        super().setUp()
        self.m = self.load('agentic_gateway_sessions')
        self.ops = self.load('agentic_gateway_operations')
        self.status = self.load('erp_status_write')
        self.status.LOCK_ROOT = Path(self.temp.name) / 'task-locks'
        selector = patch.object(
            self.ops,
            'artifact_directory',
            side_effect=lambda row, config: Path(self.temp.name) / 'artifacts' / row['invocation_id'],
        )
        selector.start()
        self.addCleanup(selector.stop)
        self.primary = self.load('abitdot_primary')
        self.key = patch.object(self.m, 'edge_secret', return_value='fixture-edge-key-no-production-value-0001')
        self.key.start()
        self.addCleanup(self.key.stop)
        self.config = {
            'agentic_action_gateway': {
                'owners': {
                    'owner-fixture': {'account_id': 'a' * 64, 'dot_id': 'dot-fixture', 'mcp_connection_hash': 'b' * 64}
                }
            }
        }
        self.bridge.packet = AsyncMock(
            side_effect=lambda project, task, role, agent, *args: self.packet(task, role, project)
        )
        self.bridge.gateway_boundary = AsyncMock(
            side_effect=lambda scope: {
                'schema_version': 1,
                'project_id': scope['project_id'],
                'task_id': scope['task_id'],
                'role': scope['role'],
                'agent_id': scope['agent_id'],
                'boundary': self.m.BOUNDARY,
                'managed_resource_guards': True,
                'pre_filesystem_file_guard': True,
                'ordinary_owner_plugins_fenced': False,
            }
        )
        self.calls = 0

        async def handler(args, **kwargs):
            self.calls += 1
            return {'observed': args}

        self.registry = {'read.fixture': self.m.Operation('inspect_infrastructure', frozenset({'developer'}), handler)}

    def scope(self, row):
        role = row['target_role']
        packet = self.packet(row['erp_task'], role, row['erp_project'])
        run = self.bridge_module.stable_run_id(row['invocation_id'])
        key = self.primary.dot_primary_key('owner-fixture', row['agent_id'], run)
        return {
            'owner': 'owner-fixture',
            'account_id': 'a' * 64,
            'dot_id': 'dot-fixture',
            'project_id': P,
            'task_id': T,
            'role': role,
            'agent_id': row['agent_id'],
            'erp_user': self.users[role],
            'repository': packet['repository'],
            'environment': packet['environment'],
            'tool_scopes': sorted(packet['tool_scopes']),
            'work_packet_digest': self.bridge_module.packet_digest(packet),
            'invocation_id': row['invocation_id'],
            'run_id': run,
            'job_id': 'aibit_' + hashlib.sha256(('primary:' + key).encode()).hexdigest()[:48],
        }

    def kwargs(self):
        return dict(
            bridge=self.bridge, project_gate=self.gate, config=self.config, registry=self.registry, db_path=self.path
        )

    async def admitted(self, role='developer'):
        if role == 'developer':
            row = self.enqueue()
        else:
            packet = self.packet(T, role, P)
            ident = 'invocation-fixture-0001'
            self.g.enqueue(
                invocation_id=ident, project=P, task=T,
                from_role='erp', target_role=role,
                task_revision=packet['task_revision'], context='Fixture scope',
                work_packet=packet, gate=self.gate_value,
                actor='server-fixture', db_path=self.path,
            )
            row = self.g.find(ident, self.path, include_private=True)
        scope = self.scope(row)
        first = await self.m.proof(scope, **self.kwargs())
        self.row = self.g.claim_invocation(
            row['invocation_id'], scope['run_id'], gate=self.gate_value, db_path=self.path
        )
        self.g.mark_submitted(
            row['invocation_id'], scope['run_id'], self.row['lease_token'], gate=self.gate_value, db_path=self.path
        )
        final = await self.m.proof(scope, **self.kwargs())
        value = {'protocol_version': 1, 'scope': scope, 'preflight_proof': first, 'submission_proof': final}
        result = await self.m.admit(value, **self.kwargs())
        self.value = value
        self.body = {
            'connection_hash': 'b' * 64,
            'client_session_hash': 'c' * 64,
            'session_id': final['gateway_session_id'],
            'call_id': 'call-fixture-001',
            'operation': 'read.fixture',
            'arguments': {},
        }
        return result

    async def artifact_session(self, handler=None):
        operation = self.ops.registry('developer')['artifact.write']
        # Keep the actual registered writer/validator; only adapt its capability
        # to this fixture's existing immutable packet grant.
        self.registry = {'artifact.write': replace(
            operation, capability='inspect_infrastructure', handler=handler or operation.handler
        )}
        await self.admitted()
        self.body.update(operation='artifact.write', arguments={
            'name': 'evidence.txt', 'content_base64': base64.b64encode(b'actual evidence\n').decode()
        })

    def gateway_state(self):
        with self.m.connect(self.path) as db:
            return {
                'binding': db.execute('SELECT client_session_hash FROM governance_gateway_session').fetchone()[0],
                'calls': [tuple(row) for row in db.execute('SELECT * FROM governance_gateway_call')],
                'audit': [tuple(row) for row in db.execute('SELECT * FROM governance_gateway_audit')],
            }

    async def large_context_session(self):
        packet = self.packet()
        packet['tool_scopes'].append('read_project')
        packet['srs']['content'] = 'Frozen exact large source. ' * 2200
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        self.assertGreater(
            len(self.bridge_module.canonical(packet).encode()) + len('Fixture scope'.encode()), 24_000
        )
        self.packet = lambda *args: deepcopy(packet)
        registered = self.ops.registry('developer')
        self.registry['context.read'] = registered['context.read']
        self.registry['context.confirm'] = registered['context.confirm']

        async def writer(args, **kwargs):
            self.calls += 1
            return {'written': True}

        self.registry['write.fixture'] = self.m.Operation(
            'inspect_infrastructure', frozenset({'developer'}), writer, False
        )
        await self.admitted()
        read = {**self.body, 'call_id': 'large-read-001', 'operation': 'context.read'}
        confirm = {**self.body, 'call_id': 'large-confirm-001', 'operation': 'context.confirm'}
        write = {**self.body, 'call_id': 'large-write-001', 'operation': 'write.fixture'}
        return read, confirm, write

    async def paged_planning_session(self, *, large=True, page_count_override=None):
        from test_agentic_paged_backlog_v2 import PagedBacklog, PagedERP

        packet = self.packet(T, 'project_manager', P)
        packet['tool_scopes'] = ['read_project']
        packet['project_execution_policy'] = {'max_concurrency': 1}
        if large:
            packet['srs']['content'] = 'Frozen planning source. ' * 2200
        rows = PagedBacklog.rows(self, 501)
        next(item for item in rows if item['task_id'] == T)['task_revision'] = packet['task_revision']
        descriptor = PagedBacklog.descriptor(
            self, packet, rows, task=T, role='project_manager',
        )
        if page_count_override is not None:
            descriptor['page_count'] = page_count_override
            descriptor['capture_id'] = self.bridge_module.digest({
                key: value for key, value in descriptor.items()
                if key != 'capture_id'
            })
        packet['project_backlog'] = descriptor
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        self.packet = lambda *args: deepcopy(packet)
        paged = PagedERP(
            packet, rows, descriptor,
            PagedBacklog.descriptor(self, packet, rows, task='', role='project_manager'),
            self.bridge_module.digest,
        )
        paged.secret = self.bridge.secret
        original_request = self.bridge.request

        async def request(method, path, **kwargs):
            if path.endswith('get_project_backlog_page_v2'):
                return await paged.request(method, path, **kwargs)
            return await original_request(method, path, **kwargs)

        self.bridge.request = request
        operations = self.ops.registry('project_manager')
        self.registry = {
            name: operations[name]
            for name in ('context.read', 'context.confirm', 'context.backlog_page')
        }
        await self.admitted(role='project_manager')
        read = {**self.body, 'call_id': 'paged-full-read-001',
                'operation': 'context.read', 'arguments': {}}
        confirm = {**self.body, 'call_id': 'paged-confirm-001',
                   'operation': 'context.confirm', 'arguments': {}}
        page = {**self.body, 'call_id': 'paged-page-0000',
                'operation': 'context.backlog_page',
                'arguments': {'offset': 0, 'expected_capture_id': descriptor['capture_id']}}
        return packet, descriptor, paged, read, confirm, page

    @staticmethod
    def confirmation_arguments(read_body, read_receipt):
        result = read_receipt['result']
        return {
            'read_call_id': read_body['call_id'],
            'read_nonce': result['read_nonce'],
            'work_packet_digest': result['work_packet_digest'],
            'work_packet_sha256': result['work_packet_sha256'],
            'handoff_context_digest': result['handoff_context_digest'],
        }

    async def test_invalid_artifact_arguments_leave_no_intent_binding_audit_or_artifact(self):
        writer = AsyncMock(wraps=self.ops.artifact_write)
        await self.artifact_session(writer)
        before = self.gateway_state()
        invalid = (
            {'name': 'fingerprint-flow.mmd'},
            {'content_base64': 'not canonical base64!'},
            {'name': '../escape.txt'},
            {'name': 'active.svg', 'content_base64': base64.b64encode(
                b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
            ).decode()},
            {'content_base64': ''},
            {'content_base64': base64.b64encode(b'x' * (self.ops.MAX_BYTES + 1)).decode()},
            {'extra_argument': 'not permitted'},
        )
        for change in invalid:
            with self.subTest(change=next(iter(change))), self.assertRaises(ValueError):
                await self.m.call({**self.body, 'arguments': {**self.body['arguments'], **change}}, **self.kwargs())
            self.assertEqual(self.gateway_state(), before)
            writer.assert_not_awaited()
            self.assertFalse((Path(self.temp.name) / 'artifacts').exists())
        # Rejection did not reserve a call identity or bind a conversation.
        result = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(result['state'], 'completed')
        self.assertEqual(writer.await_count, 1)

    async def test_artifact_prevalidation_preserves_single_write_and_original_completed_receipt(self):
        writer = AsyncMock(wraps=self.ops.artifact_write)
        await self.artifact_session(writer)
        first = await self.m.call(self.body, **self.kwargs())
        before = self.gateway_state()
        validator = Mock(side_effect=AssertionError('Original receipt must precede new validation'))
        self.registry['artifact.write'] = replace(self.registry['artifact.write'], validate_arguments=validator)
        self.allowed = False
        replay = await self.m.call(self.body, **self.kwargs())
        self.assertTrue(replay['replayed'])
        self.assertEqual(first['result'], replay['result'])
        self.assertEqual(replay['state'], 'completed')
        self.assertEqual(writer.await_count, 1)
        validator.assert_not_called()
        self.assertEqual(before, self.gateway_state())
        self.assertEqual((self.ops.artifact_directory(self.row, self.config) / 'evidence.txt').read_bytes(), b'actual evidence\n')

    async def test_prevalidation_cannot_reset_or_reexecute_an_old_uncertain_artifact(self):
        writer = AsyncMock(wraps=self.ops.artifact_write)
        await self.artifact_session(writer)
        registered = self.registry['artifact.write']
        self.registry['artifact.write'] = replace(registered, validate_arguments=None)
        self.body['arguments']['name'] = 'old-flow.mmd'
        with self.assertRaisesRegex(ValueError, 'Unsupported evidence'):
            await self.m.call(self.body, **self.kwargs())
        before = self.gateway_state()
        validator = Mock(side_effect=AssertionError('Old uncertain receipt must remain authoritative'))
        self.registry['artifact.write'] = replace(registered, validate_arguments=validator)
        self.allowed = False
        replay = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(replay, {'call_id': self.body['call_id'], 'state': 'uncertain', 'result': None, 'replayed': True})
        self.assertEqual(before, self.gateway_state())
        self.assertEqual(writer.await_count, 1)
        validator.assert_not_called()
        self.assertFalse((Path(self.temp.name) / 'artifacts').exists())

    async def test_postwrite_value_error_and_lost_ack_remain_uncertain_without_replay(self):
        await self.artifact_session()
        original = self.registry['artifact.write']
        for index, error in enumerate((ValueError('Failure after filesystem effect'), ConnectionError('Lost ACK'))):
            async def wrote_then_failed(args, **kwargs):
                await self.ops.artifact_write(args, **kwargs)
                raise error

            writer = AsyncMock(side_effect=wrote_then_failed)
            self.registry['artifact.write'] = replace(original, handler=writer)
            body = {**self.body, 'call_id': 'postwrite-failure-' + str(index), 'arguments': {
                **self.body['arguments'], 'name': 'persisted-' + str(index) + '.txt'
            }}
            with self.assertRaises(type(error)):
                await self.m.call(body, **self.kwargs())
            before = self.gateway_state()
            replay = await self.m.call(body, **self.kwargs())
            self.assertEqual(replay['state'], 'uncertain')
            self.assertIsNone(replay['result'])
            self.assertTrue(replay['replayed'])
            self.assertEqual(before, self.gateway_state())
            self.assertEqual(writer.await_count, 1)
            self.assertEqual((self.ops.artifact_directory(self.row, self.config) / body['arguments']['name']).read_bytes(), b'actual evidence\n')

    async def test_current_authority_precedes_argument_validation(self):
        await self.artifact_session()
        validator = Mock()
        self.registry['artifact.write'] = replace(self.registry['artifact.write'], validate_arguments=validator)
        self.allowed = False
        before = self.gateway_state()
        with self.assertRaisesRegex(ValueError, 'revoked'):
            await self.m.call(self.body, **self.kwargs())
        validator.assert_not_called()
        self.assertEqual(before, self.gateway_state())

    async def test_context_can_read_full_detail_only_for_original_project_snapshot(self):
        packet=self.packet();expected={'task_id':'TASK-peer','task_revision':'peer-v1','owner_context_sha256':'owner-v1'}
        packet['project_backlog']={'tasks':[expected]}
        self.bridge.secret='fixture-only'
        self.bridge.erp.request=AsyncMock(return_value={'message':{**expected,'description':'Full original Task description'}})
        result=await self.ops.context({'task_id':'TASK-peer','expected_task_revision':'peer-v1'},
            row={'erp_project':P},packet=packet,config=self.config,bridge=self.bridge)
        self.assertTrue(result['read_only']);self.assertEqual(result['task']['description'],'Full original Task description')
        self.assertEqual(self.bridge.erp.request.call_args.kwargs['params']['project_id'],P)

    async def test_context_detail_rejects_other_project_unknown_task_and_stale_owner(self):
        expected={'task_id':'TASK-peer','task_revision':'peer-v1','owner_context_sha256':'owner-v1'}
        packet={**self.packet(),'project_backlog':{'tasks':[expected]}}
        self.bridge.secret='fixture-only';self.bridge.erp.request=AsyncMock()
        for task,revision in [('TASK-outside','peer-v1'),('TASK-peer','old-version')]:
            with self.assertRaisesRegex(ValueError,'current complete Project snapshot'):
                await self.ops.context({'task_id':task,'expected_task_revision':revision},
                    row={'erp_project':P},packet=packet,config=self.config,bridge=self.bridge)
        self.bridge.erp.request.assert_not_called()
        self.bridge.erp.request.return_value={'message':{**expected,'owner_context_sha256':'changed'}}
        with self.assertRaisesRegex(ValueError,'ownership changed'):
            await self.ops.context({'task_id':'TASK-peer','expected_task_revision':'peer-v1'},
                row={'erp_project':P},packet=packet,config=self.config,bridge=self.bridge)

    async def test_artifact_context_reports_actual_extensions_limits_and_immutable_names(self):
        await self.artifact_session()
        result = await self.ops.context({}, row=self.row, packet=self.packet(), config=self.config)
        from open_webui.utils.agentic_artifacts import EXTENSIONS

        constraints = result['operations']['artifact.write']['constraints']
        self.assertEqual(constraints['supported_extensions'], sorted(EXTENSIONS))
        self.assertEqual(constraints['max_decoded_bytes'], self.ops.MAX_BYTES)
        self.assertEqual(constraints['max_base64_characters'], (self.ops.MAX_BYTES + 2) // 3 * 4)
        self.assertEqual(constraints['filename_pattern'], self.ops.NAME.pattern)
        self.assertTrue(constraints['immutable'])
        self.assertNotIn('.mmd', constraints['supported_extensions'])
        self.assertIn('Mermaid', constraints['diagram_guidance'])
        self.assertIn('.md', constraints['diagram_guidance'])
        self.assertIn('.txt', constraints['diagram_guidance'])

    async def test_context_reports_resolved_template_without_exposing_server_paths_or_fallback(self):
        from test_agentic_project_profiles import template

        row = self.enqueue()
        packet = self.packet()
        profile = template()
        profile.update(repository=packet['repository'], environment=packet['environment'])
        config = {'agentic_repository_gateway': {'projects': {}, 'templates': {'reviewed': profile}}}
        before, original = deepcopy(config), deepcopy(packet)
        response = await self.ops.context({}, row=row, packet=packet, config=config, db_path=self.path)
        self.assertEqual(response['repository_registration'],
                         {'kind': 'template', 'template_id': 'reviewed', 'ready': True})
        self.assertEqual(response['repository_profile']['repository'], packet['repository'])
        self.assertEqual(response['repository_profile']['test_ids'], ['unit'])
        self.assertEqual(response['repository_profile']['test_acceptance_ids'], {'unit': ['AC-1']})
        self.assertNotIn('workspace_root', response['repository_profile'])
        self.assertNotIn('workspace_base', response['repository_profile'])
        self.assertEqual(response['operations']['artifact.write']['constraints']['max_decoded_bytes'], self.ops.MAX_BYTES)
        self.assertEqual(config, before)
        self.assertEqual(packet, original)
        config['agentic_repository_gateway']['projects'][packet['project_id']] = None
        denied = await self.ops.context({}, row=row, packet=packet, config=config, db_path=self.path)
        self.assertEqual(denied['repository_registration']['kind'], 'unconfigured')
        self.assertFalse(denied['repository_registration']['ready'])
        self.assertIsNone(denied['repository_profile']['repository'])
        self.assertEqual(denied['repository_profile']['test_ids'], [])

    async def test_argument_validator_requires_a_synchronous_trusted_callable(self):
        async def asynchronous(args):
            return None

        class AsyncValidator:
            async def __call__(self, args):
                return None

        await self.artifact_session()
        operation = self.registry['artifact.write']
        for validator in (False, {}, asynchronous, AsyncValidator()):
            with self.assertRaisesRegex(ValueError, 'synchronous'):
                replace(operation, validate_arguments=validator)

    async def test_exact_original_session_receipt_and_at_most_once_replay(self):
        result = await self.admitted()
        self.assertEqual(result, self.m.original_receipt(self.value, self.path))
        first = await self.m.call(self.body, **self.kwargs())
        second = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(first['state'], 'completed')
        self.assertTrue(second['replayed'])
        self.assertEqual(self.calls, 1)
        # Opening the same durable SQLite state in a fresh module cannot replay.
        fresh = self.load('agentic_gateway_sessions')
        again = await fresh.call(self.body, **self.kwargs())
        self.assertTrue(again['replayed'])
        self.assertEqual(self.calls, 1)

    async def test_admitted_context_returns_full_large_frozen_packet_and_original_handoff_once(self):
        from test_agentic_planning import backlog, task_row
        packet = self.packet()
        packet['tool_scopes'].append('read_project')
        packet['srs']['content'] = 'exact original SRS ' * 2500
        packet['project_backlog'] = backlog(P, [task_row(T if index == 0 else 'TASK-context-' + str(index).zfill(3),
            description='Full source description ' * 20) for index in range(122)])
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        original_packet = deepcopy(packet)
        self.packet = lambda *args: deepcopy(packet)
        reader = AsyncMock(wraps=self.ops.context)
        self.registry['context.read'] = replace(self.ops.registry('developer')['context.read'], handler=reader)
        await self.admitted()
        body = {**self.body, 'operation': 'context.read'}
        before = self.g.find(self.row['invocation_id'], self.path, include_private=True)
        first = await self.m.call(body, **self.kwargs())
        repeated = await self.m.call(body, **self.kwargs())
        self.assertEqual(first['state'], 'completed')
        self.assertTrue(repeated['replayed'])
        self.assertEqual(reader.await_count, 1)
        self.assertEqual(first['result'], repeated['result'])
        self.assertEqual(first['result']['work_packet'], original_packet)
        self.assertEqual(self.bridge_module.canonical(first['result']['work_packet']), before['work_packet'])
        self.assertEqual(first['result']['handoff_context'], before['context'])
        self.assertEqual(first['result']['work_packet_digest'], original_packet['content_sha256'])
        self.assertEqual(first['result']['work_packet_sha256'], before['packet_hash'])
        self.assertEqual(first['result']['handoff_context_digest'], self.bridge_module.digest(before['context']))
        self.assertEqual(first['result']['run_id'], before['automation_run_id'])
        self.assertEqual(len(first['result']['work_packet']['project_backlog']['tasks']), 122)
        after = self.g.find(self.row['invocation_id'], self.path, include_private=True)
        for key in ('work_packet', 'packet_hash', 'automation_run_id', 'lease_fence', 'submitted_at'):
            self.assertEqual(after[key], before[key])

    async def test_small_inline_packet_keeps_original_write_and_replay_without_confirmation(self):
        packet = self.packet()
        self.assertLessEqual(
            len(json.dumps(packet, ensure_ascii=False).encode()) + len('Fixture scope'.encode()), 24_000
        )

        async def writer(args, **kwargs):
            self.calls += 1
            return {'written': True}

        self.registry['write.fixture'] = self.m.Operation(
            'inspect_infrastructure', frozenset({'developer'}), writer, False
        )
        await self.admitted()
        body = {**self.body, 'operation': 'write.fixture'}
        first = await self.m.call(body, **self.kwargs())
        repeated = await self.m.call(body, **self.kwargs())
        self.assertEqual(first['state'], 'completed')
        self.assertTrue(repeated['replayed'])
        self.assertEqual(repeated['result'], first['result'])
        self.assertEqual(self.calls, 1)
        with self.m.connect(self.path) as db:
            operations = [row['operation'] for row in db.execute(
                'SELECT operation FROM governance_gateway_call ORDER BY created_at'
            )]
        self.assertEqual(operations, ['write.fixture'])

    async def test_large_reference_requires_completed_read_and_confirm_before_new_write(self):
        read, confirm, write = await self.large_context_session()
        before = self.gateway_state()
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

        first = await self.m.call(read, **self.kwargs())
        again = await self.m.call(read, **self.kwargs())
        self.assertEqual(first['state'], 'completed')
        self.assertTrue(again['replayed'])
        self.assertEqual(again['result'], first['result'])
        self.assertRegex(first['result']['read_nonce'], r'^[a-f0-9]{48}$')
        self.assertEqual(first['result']['work_packet'], self.packet())
        self.assertEqual(first['result']['work_packet_sha256'], self.row['packet_hash'])
        self.assertEqual(first['result']['handoff_context'], 'Fixture scope')
        self.assertEqual(first['result']['handoff_context_digest'],
                         self.bridge_module.digest('Fixture scope'))

        before = self.gateway_state()
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

        confirm['arguments'] = self.confirmation_arguments(read, first)
        accepted = await self.m.call(confirm, **self.kwargs())
        repeated = await self.m.call(confirm, **self.kwargs())
        self.assertEqual(accepted['state'], 'completed')
        self.assertTrue(repeated['replayed'])
        self.assertEqual(repeated['result'], accepted['result'])
        first_write = await self.m.call(write, **self.kwargs())
        repeated_write = await self.m.call(write, **self.kwargs())
        self.assertEqual(first_write['state'], 'completed')
        self.assertTrue(repeated_write['replayed'])
        self.assertEqual(self.calls, 1)

    async def test_large_reference_rejects_wrong_read_nonce_digests_and_owner_binding(self):
        read, confirm, write = await self.large_context_session()
        original = await self.m.call(read, **self.kwargs())
        correct = self.confirmation_arguments(read, original)
        def changed(value):
            return ('0' if value[0] != '0' else '1') + value[1:]

        changes = (
            {'read_nonce': changed(correct['read_nonce'])},
            {'work_packet_digest': changed(correct['work_packet_digest'])},
            {'work_packet_sha256': changed(correct['work_packet_sha256'])},
            {'handoff_context_digest': changed(correct['handoff_context_digest'])},
            {'read_call_id': 'other-read-001'},
        )
        for index, change in enumerate(changes):
            candidate = {**confirm, 'call_id': f'invalid-confirm-{index}',
                         'arguments': {**correct, **change}}
            before = self.gateway_state()
            with self.subTest(change=change), self.assertRaises(ValueError):
                await self.m.call(candidate, **self.kwargs())
            self.assertEqual(self.gateway_state(), before)
        for index, change in enumerate((
            {'connection_hash': 'f' * 64},
            {'client_session_hash': 'f' * 64},
        )):
            candidate = {**confirm, 'call_id': f'wrong-owner-confirm-{index}',
                         'arguments': correct, **change}
            before = self.gateway_state()
            with self.subTest(change=change), self.assertRaises(ValueError):
                await self.m.call(candidate, **self.kwargs())
            self.assertEqual(self.gateway_state(), before)
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.calls, 0)
        confirm['arguments'] = correct
        self.assertEqual((await self.m.call(confirm, **self.kwargs()))['state'], 'completed')
        self.assertEqual((await self.m.call(write, **self.kwargs()))['state'], 'completed')
        self.assertEqual(self.calls, 1)

    async def test_large_reference_tampered_read_receipt_cannot_confirm_or_write(self):
        read, confirm, write = await self.large_context_session()
        original = await self.m.call(read, **self.kwargs())
        confirm['arguments'] = self.confirmation_arguments(read, original)
        with self.m.connect(self.path) as db:
            saved = db.execute(
                'SELECT result_json FROM governance_gateway_call WHERE session_id=? AND call_id=?',
                (read['session_id'], read['call_id']),
            ).fetchone()
            tampered = json.loads(saved['result_json'])
            tampered['work_packet']['objective'] = 'tampered after read'
            db.execute(
                'UPDATE governance_gateway_call SET result_json=? WHERE session_id=? AND call_id=?',
                (self.bridge_module.canonical(tampered), read['session_id'], read['call_id']),
            )
            db.commit()
        before = self.gateway_state()
        with self.assertRaises(ValueError):
            await self.m.call(confirm, **self.kwargs())
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

    async def test_large_reference_tampered_confirm_receipt_cannot_authorize_write(self):
        read, confirm, write = await self.large_context_session()
        original = await self.m.call(read, **self.kwargs())
        confirm['arguments'] = self.confirmation_arguments(read, original)
        accepted = await self.m.call(confirm, **self.kwargs())
        self.assertEqual(accepted['state'], 'completed')
        with self.m.connect(self.path) as db:
            saved = db.execute(
                'SELECT result_json FROM governance_gateway_call WHERE session_id=? AND call_id=?',
                (confirm['session_id'], confirm['call_id']),
            ).fetchone()
            tampered = json.loads(saved['result_json'])
            tampered['work_packet_digest'] = '0' * 64
            db.execute(
                'UPDATE governance_gateway_call SET result_json=? WHERE session_id=? AND call_id=?',
                (self.bridge_module.canonical(tampered), confirm['session_id'], confirm['call_id']),
            )
            db.commit()
        before = self.gateway_state()
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

    async def test_large_reference_uncertain_read_does_not_authorize_confirm_or_replay(self):
        read, confirm, write = await self.large_context_session()
        reader = AsyncMock(wraps=self.ops.context)
        self.registry['context.read'] = replace(self.registry['context.read'], handler=reader)
        # The read response was validated before intent; fail after the intent
        # while generating its durable nonce, then preserve the uncertain call.
        with patch.object(self.m.secrets, 'token_hex',
                          side_effect=RuntimeError('lost nonce after intent')):
            with self.assertRaises(RuntimeError):
                await self.m.call(read, **self.kwargs())
        replay = await self.m.call(read, **self.kwargs())
        self.assertEqual(replay['state'], 'uncertain')
        self.assertTrue(replay['replayed'])
        self.assertIsNone(replay['result'])
        self.assertEqual(reader.await_count, 1)
        confirm['arguments'] = {
            'read_call_id': read['call_id'],
            'read_nonce': 'a' * 48,
            'work_packet_digest': self.bridge_module.packet_digest(self.packet()),
            'work_packet_sha256': self.row['packet_hash'],
            'handoff_context_digest': self.bridge_module.digest('Fixture scope'),
        }
        before = self.gateway_state()
        with self.assertRaises(ValueError):
            await self.m.call(confirm, **self.kwargs())
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

    async def test_large_multibyte_context_rejects_before_read_intent(self):
        packet = self.packet()
        packet['tool_scopes'].append('read_project')
        packet['srs']['content'] = 'x' * 125_000
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        self.assertLess(len(self.bridge_module.canonical(packet).encode()), 200_000)
        handoff = '😀' * 50_000
        self.assertEqual(len(handoff), 50_000)
        self.assertGreater(len(handoff.encode()), 175_000)
        self.packet = lambda *args: deepcopy(packet)

        def enqueue_large_context():
            ident = 'invocation-fixture-0001'
            self.g.enqueue(
                invocation_id=ident, project=P, task=T,
                from_role='project_manager', target_role='developer',
                task_revision=packet['task_revision'], context=handoff,
                work_packet=packet, gate=self.gate_value,
                actor='server-fixture', db_path=self.path,
            )
            return self.g.find(ident, self.path, include_private=True)

        self.enqueue = enqueue_large_context
        self.registry['context.read'] = self.ops.registry('developer')['context.read']
        await self.admitted()
        body = {**self.body, 'call_id': 'large-multibyte-read',
                'operation': 'context.read'}
        before = self.gateway_state()
        with self.assertRaisesRegex(ValueError, 'bounded response limit'):
            await self.m.call(body, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

    async def test_large_context_preflight_bounds_entire_owner_edge_response(self):
        packet = self.packet()
        packet['tool_scopes'].append('read_project')
        packet['srs']['content'] = 'x' * 30_000
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        row = {
            'context': '',
            'packet_hash': self.m.ledger.work_packet_digest(packet),
            'work_packet': self.bridge_module.canonical(packet),
            'target_role': 'developer',
            'invocation_id': 'invocation-envelope-001',
            'automation_run_id': 'run-envelope-001',
        }

        def returned(context):
            return {
                'work_packet': packet,
                'handoff_context': context,
                'invocation_id': row['invocation_id'],
                'run_id': row['automation_run_id'],
                'work_packet_digest': self.bridge_module.packet_digest(packet),
                'work_packet_sha256': row['packet_hash'],
                'handoff_context_digest': self.bridge_module.digest(context),
            }

        nonce = {'read_nonce': '0' * 48}
        pad = 300_001 - self.m._gateway_response_bytes(
            {**returned(''), **nonce}, call_id='x' * 160,
        )
        self.assertGreater(pad, 24_000)
        row['context'] = 'x' * pad
        result = returned(row['context'])
        self.assertLessEqual(
            len(self.bridge_module.canonical({**result, **nonce}).encode()), 300_000,
        )
        self.assertEqual(
            self.m._gateway_response_bytes({**result, **nonce}, call_id='x' * 160),
            300_001,
        )

        async def handler(args, **kwargs):
            return result

        operation = self.m.Operation(
            'read_project', frozenset({'developer'}), handler,
        )
        with self.assertRaisesRegex(ValueError, 'bounded response limit'):
            await self.m.preflight_large_context_read(
                row, packet, config={}, operation=operation,
            )
        with self.m.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM governance_gateway_call').fetchone()[0], 0)

    async def test_completed_result_cannot_overrun_owner_edge_envelope(self):
        await self.admitted()
        body = {**self.body, 'operation': 'read.fixture'}
        pad = 300_001 - self.m._gateway_response_bytes(
            {'blob': ''}, call_id=body['call_id'],
        )
        result = {'blob': 'x' * pad}
        self.assertLess(len(self.bridge_module.canonical(result).encode()), 300_000)
        self.assertEqual(
            self.m._gateway_response_bytes(result, call_id=body['call_id']), 300_001,
        )

        async def handler(args, **kwargs):
            self.calls += 1
            return result

        self.registry['read.fixture'] = self.m.Operation(
            'inspect_infrastructure', frozenset({'developer'}), handler,
        )
        with self.assertRaisesRegex(ValueError, 'bounded transport limit'):
            await self.m.call(body, **self.kwargs())
        replay = await self.m.call(body, **self.kwargs())
        self.assertEqual(replay['state'], 'uncertain')
        self.assertTrue(replay['replayed'])
        self.assertIsNone(replay['result'])
        self.assertEqual(self.calls, 1)

    async def test_large_reference_uncertain_confirm_never_releases_new_operations(self):
        read, confirm, write = await self.large_context_session()
        original = await self.m.call(read, **self.kwargs())
        confirm['arguments'] = self.confirmation_arguments(read, original)
        confirmer = AsyncMock(side_effect=RuntimeError('lost confirmation after intent'))
        self.registry['context.confirm'] = replace(self.registry['context.confirm'], handler=confirmer)
        with self.assertRaises(RuntimeError):
            await self.m.call(confirm, **self.kwargs())
        replay = await self.m.call(confirm, **self.kwargs())
        self.assertEqual(replay['state'], 'uncertain')
        self.assertTrue(replay['replayed'])
        self.assertIsNone(replay['result'])
        self.assertEqual(confirmer.await_count, 1)
        before = self.gateway_state()
        with self.assertRaises(ValueError):
            await self.m.call(write, **self.kwargs())
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)

    async def test_large_reference_old_call_receipt_replays_before_confirm_gate(self):
        read, confirm, write = await self.large_context_session()
        await self.m.call(read, **self.kwargs())
        historical = {'previous_effect': 'keep original receipt'}
        with self.m.connect(self.path) as db:
            db.execute(
                'INSERT INTO governance_gateway_call('
                'session_id,call_id,request_hash,operation,state,result_json,created_at,updated_at'
                ') VALUES(?,?,?,?,?,?,?,?)',
                (write['session_id'], write['call_id'],
                 self.bridge_module.digest({'operation': write['operation'],
                                            'arguments': write['arguments']}),
                 write['operation'], 'completed', self.bridge_module.canonical(historical),
                 int(time.time()), int(time.time())),
            )
            db.commit()
        before = self.gateway_state()
        replay = await self.m.call(write, **self.kwargs())
        self.assertEqual(replay['state'], 'completed')
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['result'], historical)
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.calls, 0)
        with self.assertRaises(ValueError):
            await self.m.call({**write, 'call_id': 'new-write-needs-confirm'}, **self.kwargs())
        self.assertEqual(self.calls, 0)

    async def test_paged_planning_owner_reads_all_501_rows_once_before_result_gate(self):
        packet, descriptor, paged, read, confirm, page = (
            await self.paged_planning_session()
        )
        self.assertTrue(self.m.large_reference_transport(self.row, packet))
        with self.assertRaises(self.m.CapabilityUnavailable):
            self.m.require_paged_backlog_observation(self.row, packet, self.path)
        with self.assertRaises(self.m.CapabilityUnavailable):
            await self.m.call(page, **self.kwargs())
        self.assertEqual(paged.calls, [])
        read_receipt = await self.m.call(read, **self.kwargs())
        self.assertEqual(read_receipt['state'], 'completed')
        with self.assertRaises(self.m.CapabilityUnavailable):
            self.m.require_paged_backlog_observation(self.row, packet, self.path)
        with self.assertRaises(self.m.CapabilityUnavailable):
            await self.m.call(page, **self.kwargs())
        confirm['arguments'] = self.confirmation_arguments(read, read_receipt)
        self.assertEqual((await self.m.call(confirm, **self.kwargs()))['state'],
                         'completed')
        with self.assertRaises(self.m.CapabilityUnavailable):
            self.m.require_paged_backlog_observation(self.row, packet, self.path)
        receipts = []
        for index, offset in enumerate(range(0, 501, 50)):
            body = {
                **page, 'call_id': f'paged-page-{index:04d}',
                'arguments': {'offset': offset,
                              'expected_capture_id': descriptor['capture_id']},
            }
            receipt = await self.m.call(body, **self.kwargs())
            self.assertEqual(receipt['state'], 'completed')
            self.assertEqual(receipt['result']['offset'], offset)
            receipts.append((body, receipt))
        self.assertEqual(len(paged.calls), 11)
        self.assertEqual([params['offset'] for path, params in paged.calls], list(range(0, 501, 50)))
        self.assertTrue(self.m.require_paged_backlog_observation(
            self.row, packet, self.path))
        first_body, first_receipt = receipts[0]
        replay = await self.m.call(first_body, **self.kwargs())
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['result'], first_receipt['result'])
        duplicate = {**first_body, 'call_id': 'paged-page-duplicate'}
        with self.assertRaises(self.m.CapabilityUnavailable):
            await self.m.call(duplicate, **self.kwargs())
        self.assertEqual(len(paged.calls), 11)
        wrong_conversation = {**page, 'call_id': 'paged-page-wrong-owner',
                              'client_session_hash': 'd' * 64}
        with self.assertRaises(ValueError):
            await self.m.call(wrong_conversation, **self.kwargs())
        self.assertEqual(len(paged.calls), 11)

    async def test_paged_planning_missing_and_tampered_receipts_fail_closed(self):
        packet, descriptor, paged, read, confirm, page = (
            await self.paged_planning_session(large=False)
        )
        self.assertFalse(self.m.large_reference_transport(self.row, packet))
        self.assertEqual((await self.m.call(read, **self.kwargs()))['state'],
                         'completed')
        with self.assertRaises(self.m.CapabilityUnavailable):
            self.m.require_paged_backlog_observation(self.row, packet, self.path)
        for index, offset in enumerate(range(0, 501, 50)):
            body = {
                **page, 'call_id': f'paged-page-{index:04d}',
                'arguments': {'offset': offset,
                              'expected_capture_id': descriptor['capture_id']},
            }
            self.assertEqual((await self.m.call(body, **self.kwargs()))['state'],
                             'completed')
        self.assertTrue(self.m.require_paged_backlog_observation(
            self.row, packet, self.path))
        with self.m.connect(self.path) as db:
            receipt = db.execute(
                "SELECT result_json FROM governance_gateway_call WHERE session_id=? "
                "AND call_id='paged-page-0001'",
                (page['session_id'],),
            ).fetchone()
            altered = json.loads(receipt['result_json'])
            altered['tasks'][0]['status'] = 'Working'
            db.execute(
                "UPDATE governance_gateway_call SET result_json=? WHERE session_id=? "
                "AND call_id='paged-page-0001'",
                (self.bridge_module.canonical(altered), page['session_id']),
            )
        with self.assertRaises(self.m.CapabilityUnavailable):
            self.m.require_paged_backlog_observation(self.row, packet, self.path)
        self.assertEqual(len(paged.calls), 11)

    async def test_paged_planning_uncertain_page_never_passes_or_replays(self):
        packet, descriptor, paged, read, confirm, page = (
            await self.paged_planning_session(large=False)
        )
        await self.m.call(read, **self.kwargs())

        async def lost_page(args, **kwargs):
            raise TimeoutError('Native page response uncertain after intent')

        original = self.registry['context.backlog_page']
        self.registry['context.backlog_page'] = replace(original, handler=lost_page)
        with self.assertRaises(TimeoutError):
            await self.m.call(page, **self.kwargs())
        replay = await self.m.call(page, **self.kwargs())
        self.assertEqual(replay['state'], 'uncertain')
        self.assertIsNone(replay['result'])
        with self.assertRaises(self.m.CapabilityUnavailable):
            self.m.require_paged_backlog_observation(self.row, packet, self.path)
        self.assertEqual(paged.calls, [])

    async def test_paged_planning_overbudget_capture_denied_before_gateway_admission(self):
        with self.assertRaisesRegex(ValueError, 'descriptor differs'):
            await self.paged_planning_session(
                large=False, page_count_override=221,
            )
        self.assertEqual(self.g.list_invocations(P, self.path), [])
        with self.m.connect(self.path) as db:
            self.assertEqual(
                db.execute('SELECT count(*) FROM governance_gateway_session').fetchone()[0],
                0,
            )

    async def test_current_task_human_owner_drift_without_modified_denies_new_gateway_call(self):
        from test_agentic_planning import backlog, task_row
        packet = self.packet()
        packet['project_backlog'] = backlog(P, [task_row(T, assignees=[self.users['developer']])])
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        current = deepcopy(packet)
        self.packet = lambda *args: deepcopy(packet)
        self.bridge.packet = AsyncMock(side_effect=lambda *args: deepcopy(current))
        await self.admitted()
        original = self.g.find(self.row['invocation_id'], self.path, include_private=True)
        first = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(first['state'], 'completed')
        self.assertEqual(self.calls, 1)
        row = current['project_backlog']['tasks'][0]
        row['assignees'].append('new-human@example.invalid')
        row['owner_context_sha256'] = 'c'*64
        current['project_backlog'] = backlog(P, current['project_backlog']['tasks'])
        current['content_sha256'] = self.bridge_module.packet_digest(current)
        self.assertEqual(current['source_modified'], packet['source_modified'])
        before = self.gateway_state()
        with self.assertRaisesRegex(ValueError, 'work packet changed'):
            await self.m.call({**self.body, 'call_id': 'human-owner-change'}, **self.kwargs())
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.gateway_state(), before)
        self.assertEqual(self.g.find(self.row['invocation_id'], self.path, include_private=True), original)

    async def test_unrelated_backlog_and_legitimate_ai_roles_keep_current_owner_authority(self):
        from test_agentic_planning import backlog, task_row
        packet = self.packet()
        packet['project_backlog'] = backlog(P, [task_row(T, assignees=[self.users['developer']])])
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        current = deepcopy(packet)
        self.packet = lambda *args: deepcopy(packet)
        self.bridge.packet = AsyncMock(side_effect=lambda *args: deepcopy(current))
        await self.admitted()
        owner = current['project_backlog']['tasks'][0]['owner_context_sha256']
        current['project_backlog']['tasks'][0]['assignees'] += [self.users['project_manager'], self.users['qa']]
        current['project_backlog'] = backlog(P, current['project_backlog']['tasks'] + [task_row('TASK-unrelated-work')])
        current['content_sha256'] = self.bridge_module.packet_digest(current)
        self.assertEqual(current['project_backlog']['tasks'][0]['owner_context_sha256'], owner)
        result = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(result['state'], 'completed')
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.g.find(self.row['invocation_id'], self.path, include_private=True)['work_packet'],
                         self.bridge_module.canonical(packet))

    async def test_existing_handler_keyword_contract_is_unchanged(self):
        async def exact_handler(args, *, row, packet, config, bridge, gateway_call_id, db_path):
            return {'original_call': gateway_call_id}

        self.registry['read.fixture'] = self.m.Operation(
            'inspect_infrastructure', frozenset({'developer'}), exact_handler
        )
        await self.admitted()
        result = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(result['result'], {'original_call': self.body['call_id']})

    async def test_optin_callback_reuses_canonical_authority_and_discards_after_hold(self):
        async def attachment_handler(args, *, check_authority, **kwargs):
            await check_authority()
            self.allowed = False
            await check_authority()
            return {'must_not_escape': True}

        self.registry['read.fixture'] = self.m.Operation(
            'inspect_infrastructure', frozenset({'developer'}), attachment_handler, requires_authority_callback=True
        )
        await self.admitted()
        with self.assertRaisesRegex(ValueError, 'revoked'):
            await self.m.call(self.body, **self.kwargs())
        with self.m.connect(self.path) as db:
            saved = db.execute('SELECT state,result_json FROM governance_gateway_call').fetchone()
        self.assertEqual(saved['state'], 'uncertain')
        self.assertIsNone(saved['result_json'])

    async def test_expired_proof_and_changed_scope_cannot_admit(self):
        await self.admitted()
        for change in ({'project_id': 'PROJ-other'}, {'role': 'qa'}, {'repository': 'https://github.com/other/repo'}):
            changed = deepcopy(self.value)
            changed['scope'].update(change)
            with self.assertRaises(ValueError):
                await self.m.admit(changed, **self.kwargs())
        changed = deepcopy(self.value)
        changed['submission_proof']['expires_at'] = int(time.time()) - 1
        with self.assertRaises(ValueError):
            await self.m.admit(changed, **self.kwargs())
        self.assertEqual(self.calls, 0)

    async def test_wrong_connection_conversation_operation_or_call_content_denied(self):
        await self.admitted()
        for change in ({'connection_hash': 'f' * 64}, {'operation': 'run_shell'}, {'session_id': 'other-job-session'}):
            with self.assertRaises(ValueError):
                await self.m.call({**self.body, **change}, **self.kwargs())
        await self.m.call(self.body, **self.kwargs())
        for change in ({'client_session_hash': 'f' * 64}, {'arguments': {'role': 'qa', 'project_id': 'PROJ-other'}}):
            with self.assertRaises(ValueError):
                await self.m.call({**self.body, **change}, **self.kwargs())
        self.assertEqual(self.calls, 1)

    async def test_current_lease_project_assignment_and_native_guard_rechecked_each_new_call(self):
        await self.admitted()
        self.allowed = False
        with self.assertRaises(ValueError):
            await self.m.call(self.body, **self.kwargs())
        self.allowed = True
        self.bridge.gateway_boundary.return_value = None
        self.bridge.gateway_boundary.side_effect = lambda scope: {'managed_resource_guards': False}
        with self.assertRaises(ValueError):
            await self.m.call(self.body, **self.kwargs())
        self.bridge.gateway_boundary.side_effect = None
        self.g.project_control(P, 'pause', actor='operator', db_path=self.path)
        with self.assertRaises(ValueError):
            await self.m.call(self.body, **self.kwargs())
        self.assertEqual(self.calls, 0)

    async def test_unknown_call_is_never_executed_again_and_receipt_survives_stop(self):
        await self.admitted()

        async def unknown(args, **kwargs):
            self.calls += 1
            raise ConnectionError('fixture lost acknowledgement')

        self.registry['read.fixture'] = self.m.Operation('inspect_infrastructure', frozenset({'developer'}), unknown)
        with self.assertRaises(ConnectionError):
            await self.m.call(self.body, **self.kwargs())
        self.g.project_control(P, 'stop', actor='operator', db_path=self.path)
        original = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(original['state'], 'uncertain')
        self.assertIsNone(original['result'])
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.m.original_receipt(self.value, self.path), self.m.receipt(self.value))

    async def test_signed_receipts_bind_original_request_and_preserve_response_body_limit(self):
        await self.admitted()
        admission = self.m.receipt(self.value)
        mac = admission.pop('receipt_hmac_sha256')
        expected = hmac.new(
            self.m.edge_secret().encode(),
            b'agov-admission-receipt-v1\n' + self.bridge_module.canonical(admission).encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(mac, expected)
        self.assertEqual(self.m.original_receipt(self.value, self.path)['receipt_hmac_sha256'], mac)

        stamp = str(int(time.time()))
        value = {'call_id': self.body['call_id'], 'state': 'completed',
                 'result': {'fraction': 1.25, 'large_integer': 9007199254740993},
                 'replayed': False}
        wire, signature = self.m.signed_action_response(self.body, stamp, value)
        material = (b'agov-action-response-v1\n' + stamp.encode() + b'\n'
                    + self.bridge_module.canonical(self.body).encode() + b'\n' + wire)
        self.assertEqual(
            signature,
            hmac.new(self.m.edge_secret().encode(), material, hashlib.sha256).hexdigest(),
        )
        self.assertIn(b'9007199254740993', wire)
        self.assertIn(b'1.25', wire)
        changed_stamp = str(int(stamp) + 1)
        changed_material = material.replace(stamp.encode() + b'\n', changed_stamp.encode() + b'\n', 1)
        self.assertNotEqual(
            signature,
            hmac.new(self.m.edge_secret().encode(), changed_material, hashlib.sha256).hexdigest(),
        )
        changed = {**self.body, 'arguments': {'other': True}}
        changed_material = (b'agov-action-response-v1\n' + stamp.encode() + b'\n'
                            + self.bridge_module.canonical(changed).encode() + b'\n' + wire)
        self.assertNotEqual(
            signature,
            hmac.new(self.m.edge_secret().encode(), changed_material, hashlib.sha256).hexdigest(),
        )
        with self.assertRaises(ValueError):
            self.m.signed_action_response(self.body, stamp, {**value, 'call_id': 'other-call-id'})
        with self.assertRaises(ValueError):
            self.m.signed_action_response(self.body, stamp, {**value, 'receipt_hmac_sha256': '0' * 64})

        near = {'call_id': self.body['call_id'], 'state': 'completed',
                'result': {'text': ''}, 'replayed': False}
        base = len(self.bridge_module.canonical(near).encode())
        near['result']['text'] = 'x' * (self.m.GATEWAY_WIRE_MAX_BYTES - base)
        bounded, _ = self.m.signed_action_response(self.body, stamp, near)
        self.assertEqual(len(bounded), self.m.GATEWAY_WIRE_MAX_BYTES)
        near['result']['text'] += 'x'
        with self.assertRaises(ValueError):
            self.m.signed_action_response(self.body, stamp, near)

    async def test_edge_mac_binds_actual_connection_metadata_body_and_freshness(self):
        await self.admitted()
        secret = self.m.edge_secret()
        headers = self.m.edge_headers(self.body, secret)
        self.assertEqual(self.m.verify_edge(self.body, headers, secret), self.body)
        for body, changed_headers in (
            ({**self.body, 'connection_hash': 'f' * 64}, headers),
            ({**self.body, 'arguments': {'operation': 'admin'}}, headers),
            (self.body, self.m.edge_headers(self.body, secret, now=int(time.time()) - 40)),
        ):
            with self.assertRaises(ValueError):
                self.m.verify_edge(body, changed_headers, secret)

    async def test_no_unauthenticated_profile_and_no_synthetic_global_scope_claim(self):
        row = self.enqueue()
        scope = self.scope(row)
        self.config['agentic_action_gateway']['owners']['owner-fixture']['account_id'] = 'f' * 64
        with self.assertRaises(ValueError):
            await self.m.proof(scope, **self.kwargs())
        self.config['agentic_action_gateway']['owners']['owner-fixture']['account_id'] = 'a' * 64
        result = await self.m.proof(scope, **self.kwargs())
        self.assertEqual(result['enforcement_mode'], 'governed_action_gateway')
        self.assertEqual(result['excluded_surfaces'], ['owner_account_plugins'])
        with self.m.connect(self.path) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM governance_gateway_session').fetchone()[0], 0)

    async def test_real_run_owned_evidence_immutable_bytes_and_symlink_denials(self):
        row = self.enqueue()
        config = {'agentic_artifact_roots': {P: str(Path(self.temp.name) / 'evidence')}}
        # Production artifact roots are fixed to ABIT-DEV-LINUX. Patch only this
        # selector for a private temporary unit fixture, never runtime policy.
        root = Path(self.temp.name) / 'evidence' / row['erp_task'] / row['invocation_id']
        with patch.object(self.ops, 'artifact_directory', return_value=root):
            args = {'name': 'test.txt', 'content_base64': base64.b64encode(b'actual evidence\n').decode()}
            first = await self.ops.artifact_write(args, row=row, config=config)
            second = await self.ops.artifact_write(args, row=row, config=config)
            self.assertEqual(first, second)
            with self.assertRaises(ValueError):
                await self.ops.artifact_write(
                    {**args, 'content_base64': base64.b64encode(b'different').decode()}, row=row, config=config
                )
            (root / 'link.txt').symlink_to(root / 'test.txt')
            with self.assertRaises(OSError):
                await self.ops.artifact_read({'name': 'link.txt'}, row=row, config=config)
            with self.assertRaises(ValueError):
                await self.ops.artifact_read({'name': '../test.txt'}, row=row, config=config)
            self.assertEqual((root / 'test.txt').read_bytes(), b'actual evidence\n')

    async def test_repository_write_cannot_select_root_escape_scope_or_override_precondition(self):
        row = self.enqueue()
        root = Path(self.temp.name) / 'repo'
        (root / 'src').mkdir(parents=True)
        (root / 'src' / 'feature.py').write_text('before\n')
        profile = {'allowed_paths': ['src']}
        with patch.object(self.ops, '_workspace', return_value=(root, profile)):
            base = {
                'path': 'src/feature.py',
                'expected_sha256': hashlib.sha256(b'before\n').hexdigest(),
                'content_base64': base64.b64encode(b'after\n').decode(),
            }
            await self.ops.repository_write(base, row=row, packet=self.packet(), config={})
            for change in (
                {'path': '../outside'},
                {'path': 'src/../outside'},
                {'path': 'src/.env'},
                {'path': '.git/config'},
                {'expected_sha256': '0' * 64},
                {'root': '/tmp'},
            ):
                with self.assertRaises(ValueError):
                    await self.ops.repository_write({**base, **change}, row=row, packet=self.packet(), config={})
            (root / 'src' / 'linked').symlink_to('/etc/passwd')
            with self.assertRaises(OSError):
                await self.ops.repository_read({'path': 'src/linked'}, row=row, packet=self.packet(), config={})
            self.assertEqual((root / 'src' / 'feature.py').read_bytes(), b'after\n')

    async def test_different_call_ids_cannot_race_original_filesystem_operations(self):
        await self.admitted()
        active = 0
        maximum = 0

        async def handler(args, **kwargs):
            nonlocal active, maximum
            active += 1
            maximum = max(maximum, active)
            await asyncio.sleep(0.03)
            active -= 1
            return {'observed': True}

        self.registry['read.fixture'] = self.m.Operation('inspect_infrastructure', frozenset({'developer'}), handler)
        results = await asyncio.gather(
            *(self.m.call({**self.body, 'call_id': 'parallel-call-' + str(n)}, **self.kwargs()) for n in range(2))
        )
        self.assertEqual(maximum, 1)
        self.assertEqual([r['state'] for r in results], ['completed', 'completed'])

    async def test_large_original_log_reads_are_chunked_and_invalid_svg_never_written(self):
        row = self.enqueue()
        value = b'x' * 300_000
        self.ops._store_artifact('large.txt', value, row=row, config={})
        first = await self.ops.artifact_read({'name': 'large.txt'}, row=row, config={})
        second = await self.ops.artifact_read({'name': 'large.txt', 'offset': first['next_offset']}, row=row, config={})
        self.assertLess(len(self.bridge_module.canonical(first).encode()), 300_000)
        self.assertEqual(base64.b64decode(first['content_base64']) + base64.b64decode(second['content_base64']), value)
        root = self.ops.artifact_directory(row, {})
        with self.assertRaises(ValueError):
            self.ops._store_artifact(
                'active.SVG',
                b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                row=row,
                config={},
            )
        self.assertFalse((root / 'active.SVG').exists())

    async def test_actual_test_namespace_denies_host_files_network_and_git_mutation(self):
        if not Path('/usr/bin/bwrap').is_file():
            self.skipTest('Official bubblewrap runtime not installed on this test host')
        from open_webui.utils.agentic_sandbox_budget import _delegation
        from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable
        try:
            _delegation()
        except CapabilityUnavailable as exc:
            self.skipTest(f'Actual namespace requires the approved delegated controller: {exc}')
        row = self.enqueue()
        root = Path(self.temp.name) / 'sandbox-repo'
        (root / '.git').mkdir(parents=True)
        (root / 'src').mkdir()
        (root / 'src' / 'feature.py').write_text('value = 1\n')
        (root / 'src' / '.env').write_text('SECRET_SENTINEL=not_for_the_test\n')
        # This test owns the only endpoint it probes; no production port is used.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(2)
            control_port = listener.getsockname()[1]
            # Prove reachability before a child connection failure can count as isolation.
            with socket.create_connection(('127.0.0.1', control_port), timeout=2):
                with listener.accept()[0]:
                    pass
            parent_netns = os.readlink('/proc/self/ns/net')
            self.assertRegex(parent_netns, r'^net:\[\d+\]$')
            code = (
                f"control_port = {control_port}\n"
                f"parent_netns = {parent_netns!r}\n"
                '''import json,os,socket
result={'host_hidden':not os.path.exists('/srv/abit-dev-linux'),'credential_hidden':not os.path.exists('/workspace/src/.env')}
result['network_namespace_isolated']=os.readlink('/proc/self/ns/net') != parent_netns
try:
 with socket.create_connection(('127.0.0.1',control_port),timeout=0.5):
  result['network_denied']=False
except OSError: result['network_denied']=True
try:
 open('/workspace/.git/probe','w').write('forbidden')
 result['git_read_only']=False
except OSError: result['git_read_only']=True
print(json.dumps(result))'''
            )
            (root / 'src' / 'isolation_probe.py').write_text(code)
            profile = {
                'tests': {'isolation': ['/usr/bin/python3', '/workspace/src/isolation_probe.py']},
                'test_paths': ['src'],
                'allowed_paths': ['src'],
            }
            with patch.object(self.ops, '_workspace', return_value=(root, profile)):
                result = await self.ops.repository_test({'test_id': 'isolation'}, row=row, packet=self.packet(), config={})
                self.assertEqual(result['exit_code'], 0, result['stderr'])
                self.assertEqual(
                    json.loads(result['stdout']),
                    {'host_hidden': True, 'network_denied': True, 'git_read_only': True,
                     'credential_hidden': True, 'network_namespace_isolated': True},
                )
                with self.assertRaises(ValueError):
                    await self.ops.repository_test(
                        {'test_id': 'isolation', 'command': '/bin/sh'}, row=row, packet=self.packet(), config={}
                    )
                with self.assertRaises(ValueError):
                    await self.ops.repository_test({'test_id': 'unregistered'}, row=row, packet=self.packet(), config={})
        self.assertFalse((root / '.git/probe').exists())

    async def test_pure_preflight_rejection_is_audited_and_replayed_without_execution(self):
        await self.admitted()
        validator = Mock(side_effect=self.m.CapabilityUnavailable('missing registration'))
        self.registry['read.fixture'] = replace(self.registry['read.fixture'], preflight=validator)
        first = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(first['result']['outcome'], 'rejected')
        self.assertEqual(first['result']['effects'], 'none')
        self.assertEqual(self.calls, 0)
        self.registry['read.fixture'] = replace(self.registry['read.fixture'], preflight=None)
        second = await self.m.call(self.body, **self.kwargs())
        self.assertTrue(second['replayed'])
        self.assertEqual(second['result'], first['result'])
        self.assertEqual(self.calls, 0)
        with self.m.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM governance_gateway_audit WHERE kind='preflight_rejected_no_effect'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM governance_gateway_audit WHERE kind='intent_fenced'").fetchone()[0], 0)

    async def test_handler_capability_failure_stays_uncertain_even_after_preflight(self):
        await self.admitted()
        handler = AsyncMock(side_effect=self.m.CapabilityUnavailable('late failure'))
        self.registry['read.fixture'] = replace(self.registry['read.fixture'], handler=handler, preflight=lambda *a, **k: None)
        with self.assertRaises(self.m.CapabilityUnavailable):
            await self.m.call(self.body, **self.kwargs())
        replay = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(replay['state'], 'uncertain')
        self.assertIsNone(replay['result'])
        self.assertEqual(handler.await_count, 1)

    async def test_actual_repository_registration_preflight_does_not_call_handler(self):
        for name in ('repository.prepare', 'repository.read'):
            with self.subTest(operation=name):
                operation = self.ops.registry('developer')[name]
                handler = AsyncMock(side_effect=AssertionError('must not execute'))
                self.registry = {name: replace(operation, capability='inspect_infrastructure', handler=handler)}
                # Each case has its own original immutable request identity.
                if not hasattr(self, 'body'):
                    await self.admitted()
                self.body.update(operation=name, call_id='preflight-' + name,
                                 arguments={} if name.endswith('prepare') else {'path': 'README.md'})
                result = await self.m.call(self.body, **self.kwargs())
                self.assertEqual(result['result']['effects'], 'none')
                handler.assert_not_awaited()

    async def test_old_uncertain_call_cannot_be_reclassified_by_new_preflight(self):
        await self.admitted()
        handler = AsyncMock(side_effect=RuntimeError('unknown effect'))
        self.registry['read.fixture'] = replace(self.registry['read.fixture'], handler=handler)
        with self.assertRaises(RuntimeError):
            await self.m.call(self.body, **self.kwargs())
        validator = Mock(side_effect=AssertionError('cannot inspect new config to classify old call'))
        self.registry['read.fixture'] = replace(self.registry['read.fixture'], preflight=validator)
        result = await self.m.call(self.body, **self.kwargs())
        self.assertEqual(result['state'], 'uncertain')
        validator.assert_not_called()
        self.assertEqual(handler.await_count, 1)
