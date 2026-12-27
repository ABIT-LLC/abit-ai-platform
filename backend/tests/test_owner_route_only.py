"""Fail-closed route-only Core startup and ASGI surface tests."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi import HTTPException

MODULE = Path(__file__).resolve().parents[1] / 'open_webui' / 'owner_route_only.py'
spec = importlib.util.spec_from_file_location('owner_route_only_under_test', MODULE)
assert spec and spec.loader
route = importlib.util.module_from_spec(spec)
spec.loader.exec_module(route)


class RouteOnlyStartup(unittest.IsolatedAsyncioTestCase):
    def test_import_surface_has_no_primary_app_or_ledger_initializer(self):
        tree = ast.parse(MODULE.read_text())
        imports = {n.module for n in tree.body if isinstance(n, ast.ImportFrom)}
        imports.update(alias.name for n in tree.body if isinstance(n, ast.Import)
                       for alias in n.names)
        self.assertNotIn('open_webui.main', imports)
        self.assertNotIn('open_webui.env', imports)
        self.assertNotIn('open_webui.utils.agentic_governance', imports)
        self.assertNotIn('open_webui.routers.agentic_governance', imports)

    def test_receipt_only_token_is_source_pinned_and_cannot_admit(self):
        from open_webui.routers import agentic_owner_gateway as gateway

        with patch.dict(os.environ, {'ABIT_CORE_STARTUP_PROFILE': 'owner_route_only'}):
            with tempfile.TemporaryDirectory(prefix='receipt-read-missing-', dir=os.environ['TMPDIR']) as missing:
                with patch.object(gateway, 'V2_RECEIPT_READ_TOKEN_FILE', Path(missing) / 'missing'):
                    with self.assertRaises(HTTPException) as absent:
                        gateway._receipt_read_auth('x' * 48)
                    self.assertEqual(absent.exception.status_code, 503)
            with tempfile.TemporaryDirectory(prefix='receipt-read-', dir=os.environ['TMPDIR']) as tmp:
                directory = Path(tmp)
                directory.chmod(0o2750)
                token_file = directory / 'receipt-token'
                token_file.write_text('r' * 48 + '\n')
                token_file.chmod(0o640)
                with patch.multiple(
                    gateway,
                    V2_RECEIPT_READ_TOKEN_FILE=token_file,
                    V2_RECEIPT_READ_TOKEN_SHA256=hashlib.sha256(b'r' * 48).hexdigest(),
                    V2_RECEIPT_READ_OWNER_UID=os.geteuid(),
                    V2_RECEIPT_READ_GROUP_GID=os.getegid(),
                ):
                    gateway._receipt_read_auth('r' * 48)
                    with self.assertRaises(HTTPException) as wrong:
                        gateway._receipt_read_auth('w' * 48)
                    self.assertEqual(wrong.exception.status_code, 401)
                    token_file.chmod(0o600)
                    with self.assertRaises(HTTPException) as changed:
                        gateway._receipt_read_auth('r' * 48)
                    self.assertEqual(changed.exception.status_code, 503)

    async def test_signed_gateway_call_preserves_one_original_id_and_reply(self):
        from contextlib import nullcontext
        import json
        from unittest.mock import AsyncMock, MagicMock
        from open_webui.routers import agentic_owner_gateway as owner_gateway
        from open_webui.utils import agentic_gateway_sessions as sessions
        from open_webui.utils import agentic_bridge as bridge_module
        from open_webui.utils import agentic_owner_worker as worker
        from open_webui.utils import agentic_gateway_operations as operations

        body = {
            'session_id': 'agws-' + 'a' * 48,
            'call_id': 'call-original-1',
            'operation': 'repository.read',
            'route_binding': {'binding': {'target_id': 'target-1', 'route_epoch': 2}},
        }
        request = SimpleNamespace(
            headers={'x-abit-gateway-time': '100'}, app=SimpleNamespace(),
        )

        async def stream():
            yield json.dumps(body).encode()

        request.stream = stream
        db = MagicMock()
        db.execute.return_value.fetchone.return_value = {
            'scope_json': json.dumps({'role': 'developer'}),
        }
        connection = MagicMock()
        connection.__enter__.return_value = db
        bridge = SimpleNamespace(close=AsyncMock())
        result = {'call_id': body['call_id'], 'state': 'completed'}
        with patch.object(owner_gateway, '_v2_route_trust', return_value={
                 'edge_secret': b'edge', 'public_key': b'public', 'target_id': 'target-1',
             }), patch.object(owner_gateway, '_config', return_value={}), \
             patch.object(sessions, '_bound_v2_call'), \
             patch.object(sessions, 'connect', return_value=connection), \
             patch.object(sessions, 'call', new_callable=AsyncMock) as call, \
             patch.object(sessions, 'signed_action_response',
                          return_value=(b'{"reply":true}', 'signed')) as sign, \
             patch.object(bridge_module, 'ERPBridge', return_value=bridge), \
             patch.object(worker, 'native_original_scope',
                          return_value=nullcontext()) as original, \
             patch.object(operations, 'registry', return_value={}):
            call.return_value = result
            response = await owner_gateway.gateway_call_v2(request)
        from open_webui.utils.agentic_bridge import digest
        self.assertEqual(original.call_args.args[0],
                         'agov-gateway-' + digest([body['session_id'], body['call_id']])[:48])
        self.assertEqual(original.call_args.kwargs,
                         {'target_id': 'target-1', 'route_epoch': 2})
        call.assert_awaited_once()
        sign.assert_called_once()
        bridge.close.assert_awaited_once()
        self.assertEqual(response.body, b'{"reply":true}')
        self.assertEqual(response.headers['x-abit-gateway-response-signature'], 'signed')

    def test_unpinned_startup_fails_before_core_import(self):
        with self.assertRaisesRegex(RuntimeError, 'operator pins'):
            route.require_route_only_startup({})

    def test_read_only_guard_uses_exact_private_authoritative_ledger(self):
        with tempfile.TemporaryDirectory(prefix='route-only-', dir=os.environ['TMPDIR']) as tmp:
            data = Path(tmp) / 'data'
            data.mkdir(mode=0o700)
            ledger = data / 'agentic-governance.sqlite'
            from open_webui.utils import agentic_gateway_sessions as gateway
            # Install the reviewed schema in a disposable authoritative ledger.
            with gateway.connect(ledger):
                pass
            ledger.chmod(0o600)
            private_webui = data / 'webui.db'
            private_webui.write_bytes(b'isolated fixture app database')
            private_webui.chmod(0o600)
            token = Path(tmp) / 'control-token-v2'
            token.write_text('x' * 48)
            token.chmod(0o600)
            config = Path(tmp) / 'erp-config.json'
            config.write_text('{}')
            config.chmod(0o600)
            values = {
                **route._REQUIRED_ENV,
                'DATA_DIR': str(data),
                'DATABASE_URL': 'sqlite:///' + str(data / 'webui.db'),
                'ABIT_ERP_CONTROL_TOKEN_FILE': str(token),
                'ABIT_ERP_TASK_RESOLUTION_CONFIG': str(config),
            }
            with patch.multiple(
                route, APPROVED_LEDGER_PATH=ledger,
                APPROVED_WEBUI_DATABASE_URL=values['DATABASE_URL'],
                APPROVED_CONTROL_TOKEN_FILE=token,
                APPROVED_ERP_CONFIG_FILE=config,
                APPROVED_OWNER_UID=os.geteuid(),
                PRIVATE_WORKER_SCHEMA_ENABLED=False,
            ):
                before = ledger.stat().st_mtime_ns
                self.assertEqual(route.require_route_only_startup(values), ledger)
                self.assertEqual(ledger.stat().st_mtime_ns, before)
                private_webui.chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, 'ownership or mode'):
                    route.require_route_only_startup(values)
                private_webui.chmod(0o600)
                for key, wrong in (
                    ('DATA_DIR', str(Path(tmp) / 'other')),
                    ('DATABASE_URL', 'sqlite:////tmp/other.db'),
                    ('ABIT_CORE_STARTUP_PROFILE', 'primary'),
                    ('ABIT_ORCH21_OWNER_ROUTE_PROTOCOL', '1'),
                    ('FROM_INIT_PY', 'True'),
                    ('ENABLE_DB_MIGRATIONS', 'True'),
                    ('ABIT_ERP_TASK_RESOLUTION_CONFIG', str(Path(tmp) / 'other.json')),
                    ('REDIS_URL', 'redis://127.0.0.1'),
                ):
                    with self.subTest(key=key), self.assertRaises(RuntimeError):
                        route.require_route_only_startup({**values, key: wrong})
                ledger.chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, 'ownership or mode'):
                    route.require_route_only_startup(values)
                ledger.chmod(0o600)
                (data / 'ollama.db').touch()
                with self.assertRaisesRegex(RuntimeError, 'legacy database rename'):
                    route.require_route_only_startup(values)
                (data / 'ollama.db').unlink()
                with sqlite3.connect(ledger) as db:
                    original = db.execute(
                        "SELECT sql FROM sqlite_master WHERE name='owner_route_invocation_no_legacy_claim'"
                    ).fetchone()[0]
                    db.execute('DROP TRIGGER owner_route_invocation_no_legacy_claim')
                    db.execute('CREATE TRIGGER owner_route_invocation_no_legacy_claim '
                               'BEFORE UPDATE ON governance_invocation BEGIN SELECT 1; END')
                # Its name is still present, but the old-primary fence is gone.
                with self.assertRaisesRegex(RuntimeError, 'installed fence differs'):
                    route.require_route_only_startup(values)
                with sqlite3.connect(ledger) as db:
                    db.execute('DROP TRIGGER owner_route_invocation_no_legacy_claim')
                    db.execute(original)
                self.assertEqual(route.require_route_only_startup(values), ledger)
                with sqlite3.connect(ledger) as db:
                    db.execute('ALTER TABLE owner_route ADD COLUMN bypass TEXT')
                with self.assertRaisesRegex(RuntimeError, 'installed fence differs'):
                    route.require_route_only_startup(values)

    def test_private_webui_store_is_not_old_primary_inode(self):
        with tempfile.TemporaryDirectory(prefix='private-webui-', dir=os.environ['TMPDIR']) as tmp:
            home = Path(tmp)
            old = home / 'old' / 'agentic-governance.sqlite'
            old.parent.mkdir(mode=0o700)
            old.write_bytes(b'old ledger')
            old_db = old.parent / 'webui.db'
            old_db.write_bytes(b'old app database')
            private = home / 'private' / 'agentic-governance.sqlite'
            private.parent.mkdir(mode=0o700)
            private.write_bytes(b'private ledger')
            private_db = private.parent / 'webui.db'
            private_db.write_bytes(b'private app database')
            private_db.chmod(0o600)
            proc = home / 'proc'
            process = proc / '12345'
            process.mkdir(parents=True)
            (process / 'root').symlink_to('/')
            with patch.multiple(route, APPROVED_LEDGER_PATH=private,
                                APPROVED_OWNER_UID=os.geteuid(), PROC_ROOT=proc):
                route._distinct_private_webui(old, 12345)
                private_db.unlink()
                os.link(old_db, private_db)
                private_db.chmod(0o600)
                with self.assertRaisesRegex(RuntimeError, 'Distinct private'):
                    route._distinct_private_webui(old, 12345)

    def test_future_worker_requires_live_old_primary_process_and_mount_identity(self):
        with tempfile.TemporaryDirectory(prefix='old-primary-', dir=os.environ['TMPDIR']) as tmp:
            home = Path(tmp)
            old = home / 'old.sqlite'
            old.write_bytes(b'synthetic old ledger')
            old.chmod(0o600)
            launcher = home / 'run-production.py'
            launcher.write_text('source-reviewed production launcher')
            launcher.chmod(0o660)
            python = Path('/fixed/python')
            proc = home / 'proc'
            process = proc / '12345'
            process.mkdir(parents=True)
            (process / 'status').write_text('Uid:\t' + '\t'.join(
                [str(os.geteuid())] * 4) + '\n')
            command = (str(python) + '\0' + str(launcher) + '\0').encode()
            (process / 'cmdline').write_bytes(command)
            fields = ['S'] + ['0'] * 18 + ['998877']
            (process / 'stat').write_text('12345 (python) ' + ' '.join(fields))
            (process / 'root').symlink_to('/')
            service = SimpleNamespace(stdout='MainPID=12345\nActiveState=active\n')
            with patch.multiple(
                    route, PROC_ROOT=proc, OLD_PRIMARY_PYTHON=python,
                    OLD_PRIMARY_LAUNCHER=launcher,
                    APPROVED_OWNER_UID=os.geteuid()), \
                 patch.object(route.subprocess, 'run', return_value=service) as show:
                original = route._running_primary_identity(old)
                self.assertEqual(original['pid'], 12345)
                self.assertEqual(original['start_ticks'], 998877)
                self.assertEqual(original['ledger_ino'], old.stat().st_ino)
                self.assertEqual(original['cmdline_sha256'],
                                 hashlib.sha256(command).hexdigest())
                self.assertEqual(original['launcher_sha256'],
                                 hashlib.sha256(launcher.read_bytes()).hexdigest())
                self.assertEqual(show.call_args.args[0][:3],
                                 ['systemctl', 'show', 'abit-ai.service'])
                (process / 'stat').write_text(
                    '12345 (python) ' + ' '.join(fields[:-1] + ['998878']))
                self.assertNotEqual(route._running_primary_identity(old), original)
                (process / 'stat').write_text('12345 (python) ' + ' '.join(fields))
                (process / 'cmdline').write_bytes(b'/wrong/python\0')
                with self.assertRaisesRegex(RuntimeError, 'identity is unavailable'):
                    route._running_primary_identity(old)
                (process / 'cmdline').write_bytes(command)
                (process / 'root').unlink()
                (process / 'root').symlink_to(home)
                with self.assertRaisesRegex(RuntimeError, 'identity is unavailable'):
                    route._running_primary_identity(old)
                (process / 'root').unlink()
                (process / 'root').symlink_to('/')
                bad_service = SimpleNamespace(stdout='MainPID=12345\nActiveState=inactive\n')
                with patch.object(route.subprocess, 'run', return_value=bad_service):
                    with self.assertRaisesRegex(RuntimeError, 'identity is unavailable'):
                        route._running_primary_identity(old)

    def test_future_worker_guard_is_held_without_reviewed_pid_and_denies_drift(self):
        from open_webui.routers import agentic_owner_gateway as gateway

        old = Path('/synthetic/old.sqlite')
        private = Path('/synthetic/private/agentic-governance.sqlite')
        snapshot = {
            'pid': 12345, 'start_ticks': 998877,
            'cmdline_sha256': 'a' * 64, 'launcher_sha256': 'b' * 64,
            'ledger_dev': 2, 'ledger_ino': 3,
        }
        with patch.multiple(
                route, APPROVED_LEDGER_PATH=private,
                APPROVED_OLD_PRIMARY_IDENTITY=None,
                PRIVATE_WORKER_SCHEMA_ENABLED=False), \
             patch.object(route, 'require_route_only_startup', return_value=private) as startup, \
             patch.object(gateway, '_v2_event_trust', return_value={}) as trust, \
             patch.object(gateway, 'V2_EVENT_OLD_LEDGER_PATH', old), \
             patch.object(route, '_running_primary_identity', return_value=snapshot) as process, \
             patch.object(route, '_distinct_private_webui') as private_db:
            with self.assertRaisesRegex(RuntimeError, 'identity is unavailable'):
                route.require_private_worker_boundary()
            startup.assert_not_called()
            route.APPROVED_OLD_PRIMARY_IDENTITY = snapshot
            with self.assertRaisesRegex(RuntimeError, 'identity is unavailable'):
                route.require_private_worker_boundary()
            route.PRIVATE_WORKER_SCHEMA_ENABLED = True
            self.assertEqual(route.require_private_worker_boundary(), {})
            startup.assert_called_once()
            trust.assert_called_once()
            self.assertEqual(process.call_count, 2)
            process.assert_any_call(old)
            private_db.assert_called_once_with(old, snapshot['pid'])
            route.APPROVED_OLD_PRIMARY_IDENTITY = {**snapshot, 'pid': 12346}
            with self.assertRaisesRegex(RuntimeError, 'identity changed'):
                route.require_private_worker_boundary()
            route.APPROVED_OLD_PRIMARY_IDENTITY = snapshot
            with patch.object(gateway, 'V2_EVENT_OLD_LEDGER_PATH', private):
                with self.assertRaisesRegex(RuntimeError, 'cannot share'):
                    route.require_private_worker_boundary()

    async def test_only_local_v2_http_and_dedicated_websocket_pass(self):
        called = []
        async def inner(scope, receive, send):
            called.append((scope['type'], scope['path']))
        app = route.OwnerRouteOnlyApp()
        app.inner = SimpleNamespace(__call__=inner)
        # A simple namespace is not callable; use a callable inner object.
        class Inner:
            async def __call__(self, scope, receive, send):
                await inner(scope, receive, send)
        app.inner = Inner()
        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': False}
        async def probe(kind, path, *, method='POST', client='127.0.0.1',
                        server='127.0.0.1'):
            sent = []
            async def send(value):
                sent.append(value)
            await app({'type': kind, 'path': path, 'method': method,
                       'client': (client, 1), 'server': (server, 8891)},
                      receive, send)
            return sent
        self.assertEqual(await probe('http', route.PREFIX + '/gateway/v2/proof'), [])
        self.assertEqual(await probe('http', route.PREFIX + '/gateway/v2/original-receipt'), [])
        self.assertEqual(await probe('http', route.PREFIX + '/events/v2'), [])
        self.assertEqual(await probe('http', route.EVENT_RECEIPT_PATH, method='GET'), [])
        self.assertEqual(called, [('http', route.PREFIX + '/gateway/v2/proof'),
                                  ('http', route.PREFIX + '/gateway/v2/original-receipt'),
                                  ('http', route.PREFIX + '/events/v2'),
                                  ('http', route.EVENT_RECEIPT_PATH)])
        for kwargs in (
            {'path': route.PREFIX + '/gateway/proof'},
            {'path': route.PREFIX + '/gateway/v2/proof', 'method': 'GET'},
            {'path': route.EVENT_RECEIPT_PATH, 'method': 'POST'},
            {'path': route.EVENT_RECEIPT_PATH, 'method': 'GET', 'client': '8.8.8.8'},
            {'path': route.PREFIX + '/gateway/v2/proof', 'client': '8.8.8.8'},
            {'path': route.PREFIX + '/gateway/v2/proof', 'server': '0.0.0.0'},
        ):
            path = kwargs.pop('path')
            response = await probe('http', path, **kwargs)
            self.assertEqual(response[0]['status'], 503)
        self.assertEqual(len(called), 4)
        self.assertEqual(await probe('websocket', route.WS_PATH), [])
        self.assertEqual(len(called), 5)
        blocked = await probe('websocket', route.PREFIX + '/erp-channel')
        self.assertEqual(blocked, [{'type': 'websocket.close', 'code': 4403}])

    async def test_asgi_lifespan_refuses_unset_production_pins(self):
        app = route.OwnerRouteOnlyApp()
        sent = []
        messages = iter(({'type': 'lifespan.startup'},))
        async def receive():
            return next(messages)
        async def send(value):
            sent.append(value)
        await app({'type': 'lifespan'}, receive, send)
        self.assertEqual(sent, [{
            'type': 'lifespan.startup.failed',
            'message': 'Approved owner route startup unavailable',
        }])
        self.assertIsNone(app.inner)

    async def test_startup_rechecks_fence_after_router_construction(self):
        app = route.OwnerRouteOnlyApp()
        sent = []
        async def receive():
            return {'type': 'lifespan.startup'}
        async def send(value):
            sent.append(value)
        with patch.object(route, 'require_route_only_startup',
                          side_effect=[Path('/tmp/fixture-ledger'),
                                       RuntimeError('installed fence differs')]) as guard, \
             patch.object(app, '_build_inner', return_value=object()):
            await app({'type': 'lifespan'}, receive, send)
        self.assertEqual(guard.call_count, 2)
        self.assertEqual(sent, [{'type': 'lifespan.startup.failed',
                                 'message': 'Approved owner route startup unavailable'}])
        self.assertIsNone(app.inner)

    async def test_startup_failure_records_safe_checkpoint_without_message(self):
        # Diagnostic must identify a fixed checkpoint for operators while
        # preserving fail-closed behaviour and never leaking an exception
        # class or message, either of which may be attacker-controlled.
        sensitive_class = type(
            'SensitiveSecretClassName', (RuntimeError,), {})
        cases = (
            # (expected checkpoint, guard kwargs, build side effect)
            ('startup_guard',
             {'side_effect': sensitive_class('sensitive /private/path')},
             None),
            ('build_inner',
             {'return_value': Path('/tmp/fixture-ledger')},
             sensitive_class('sensitive token detail')),
            ('startup_guard_recheck',
             {'side_effect': [Path('/tmp/fixture-ledger'),
                              sensitive_class('sensitive fence detail')]},
             None),
            ('guard_ledger_schema_fence',
             {'side_effect': route._StartupFailure(
                 'guard_ledger_schema_fence', 'sensitive fence detail')},
             None),
            ('router_route_trust',
             {'return_value': Path('/tmp/fixture-ledger')},
             route._StartupFailure(
                 'router_route_trust', 'sensitive route detail')),
            ('router_event_trust',
             {'return_value': Path('/tmp/fixture-ledger')},
             route._StartupFailure(
                 'router_event_trust', 'sensitive event detail')),
            ('router_receipt_token',
             {'return_value': Path('/tmp/fixture-ledger')},
             route._StartupFailure(
                 'router_receipt_token', 'sensitive receipt detail')),
            ('router_config',
             {'return_value': Path('/tmp/fixture-ledger')},
             route._StartupFailure(
                 'router_config', 'sensitive config detail')),
            ('router_channel',
             {'return_value': Path('/tmp/fixture-ledger')},
             route._StartupFailure(
                 'router_channel', 'sensitive channel detail')),
        )
        for checkpoint, guard_kwargs, build_side_effect in cases:
            with self.subTest(checkpoint=checkpoint):
                app = route.OwnerRouteOnlyApp()
                sent = []
                async def receive():
                    return {'type': 'lifespan.startup'}
                async def send(value):
                    sent.append(value)
                build_kwargs = (
                    {'side_effect': build_side_effect}
                    if build_side_effect is not None
                    else {'return_value': object()}
                )
                with patch.object(route, 'require_route_only_startup',
                                  **guard_kwargs), \
                     patch.object(app, '_build_inner', **build_kwargs), \
                     self.assertLogs(route.logger, level='ERROR') as logs:
                    await app({'type': 'lifespan'}, receive, send)
                self.assertEqual(sent, [{
                    'type': 'lifespan.startup.failed',
                    'message': 'Approved owner route startup unavailable',
                }])
                self.assertIsNone(app.inner)
                self.assertEqual(app.startup_failure, checkpoint)
                joined = '\n'.join(logs.output)
                self.assertIn(f'checkpoint={checkpoint}', joined)
                self.assertNotIn('sensitive', joined)
                self.assertNotIn('SensitiveSecretClassName', joined)
                self.assertNotIn('/private/path', joined)

    def test_specific_guard_checkpoint_is_fixed_and_allowlisted(self):
        with patch.object(route, 'APPROVED_OWNER_UID', os.geteuid()):
            with self.assertRaises(route._StartupFailure) as caught:
                route.require_route_only_startup({})
        self.assertEqual(caught.exception.checkpoint, 'guard_environment')
        self.assertIn(caught.exception.checkpoint,
                      route._STARTUP_CHECKPOINTS)
        # A non-allowlisted label can never become the diagnostic.
        manufactured = route._StartupFailure(
            'SensitiveSecretClassName', 'sensitive detail')
        self.assertEqual(manufactured.checkpoint, 'startup_guard')

    async def test_worker_disabled_and_boundary_failure_checkpoints(self):
        sensitive_class = type(
            'SensitiveWorkerClassName', (RuntimeError,), {})
        for embedded, expected_sent, expected_checkpoint in (
            (False, 'lifespan.startup.complete', None),
            (True, 'lifespan.startup.failed', 'embedded_worker_boundary'),
        ):
            with self.subTest(embedded=embedded):
                app = route.OwnerRouteOnlyApp()
                messages = iter(({'type': 'lifespan.startup'},
                                 {'type': 'lifespan.shutdown'}))
                sent = []
                async def receive():
                    return next(messages)
                async def send(value):
                    sent.append(value)
                inner = SimpleNamespace(
                    state=SimpleNamespace(agentic_execution_tasks=()))
                with patch.object(
                        route, 'require_route_only_startup',
                        return_value=Path('/tmp/fixture-ledger')), \
                     patch.object(
                        route, 'require_private_worker_boundary',
                        side_effect=sensitive_class(
                            'sensitive boundary detail')) as boundary, \
                     patch.object(route, 'EMBEDDED_WORKER_ENABLED', embedded), \
                     patch.object(app, '_build_inner', return_value=inner):
                    if embedded:
                        with self.assertLogs(
                                route.logger, level='ERROR') as logs:
                            await app._lifespan(receive, send)
                        joined = '\n'.join(logs.output)
                        self.assertIn(
                            'checkpoint=embedded_worker_boundary', joined)
                        self.assertNotIn('sensitive', joined)
                        self.assertNotIn('SensitiveWorkerClassName', joined)
                    else:
                        await app._lifespan(receive, send)
                        boundary.assert_not_called()
                self.assertEqual(sent[0]['type'], expected_sent)
                self.assertEqual(app.startup_failure, expected_checkpoint)
                if embedded:
                    self.assertIsNone(app.inner)

    async def test_logging_failure_preserves_fail_closed_asgi_surface(self):
        app = route.OwnerRouteOnlyApp()
        sent = []
        async def receive():
            return {'type': 'lifespan.startup'}
        async def send(value):
            sent.append(value)
        with patch.object(
                route, 'require_route_only_startup',
                side_effect=RuntimeError('sensitive guard detail')), \
             patch.object(route.logger, 'error',
                          side_effect=OSError('sensitive log detail')):
            await app({'type': 'lifespan'}, receive, send)
        self.assertEqual(sent, [{
            'type': 'lifespan.startup.failed',
            'message': 'Approved owner route startup unavailable',
        }])
        self.assertIsNone(app.inner)
        self.assertEqual(app.startup_failure, 'startup_guard')
        # Generic ASGI denial is unchanged after the logging failure.
        sent.clear()
        await app({'type': 'http', 'path': route.PREFIX + '/gateway/v2/proof',
                   'method': 'POST', 'client': ('127.0.0.1', 1),
                   'server': ('127.0.0.1', 8891)}, receive, send)
        self.assertEqual(sent[0]['status'], 503)
        sent.clear()
        await app({'type': 'websocket', 'path': route.WS_PATH,
                   'client': ('127.0.0.1', 1), 'server': ('127.0.0.1', 8891)},
                  receive, send)
        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4403}])


    async def test_route_process_does_not_start_a_second_worker(self):
        app = route.OwnerRouteOnlyApp()
        messages = iter(({'type': 'lifespan.startup'},
                         {'type': 'lifespan.shutdown'}))
        sent = []
        async def receive():
            return next(messages)
        async def send(value):
            sent.append(value)
        inner = SimpleNamespace(state=SimpleNamespace(agentic_execution_tasks=()))
        with patch.object(route, 'require_route_only_startup',
                          return_value=Path('/tmp/fixture-ledger')) as guard, \
             patch.object(route, 'require_private_worker_boundary',
                          side_effect=AssertionError('route tried to start worker')), \
             patch.object(route, 'OWNER_WORKER_ENABLED', True), \
             patch.object(route, 'EMBEDDED_WORKER_ENABLED', False), \
             patch.object(app, '_build_inner', return_value=inner):
            await app._lifespan(receive, send)
        self.assertEqual(guard.call_count, 2)
        self.assertEqual(sent, [{'type': 'lifespan.startup.complete'},
                                {'type': 'lifespan.shutdown.complete'}])
        self.assertIsNone(app.worker_task)

    async def test_unstarted_app_denies_every_http_and_websocket(self):
        app = route.OwnerRouteOnlyApp()
        sent = []
        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': False}
        async def send(value):
            sent.append(value)
        await app({'type': 'http', 'path': route.PREFIX + '/gateway/v2/proof',
                   'method': 'POST', 'client': ('127.0.0.1', 1),
                   'server': ('127.0.0.1', 8891)}, receive, send)
        self.assertEqual(sent[0]['status'], 503)
        sent.clear()
        await app({'type': 'websocket', 'path': route.WS_PATH,
                   'client': ('127.0.0.1', 1), 'server': ('127.0.0.1', 8891)},
                  receive, send)
        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4403}])

    def test_fixed_launcher_is_single_worker_local_without_proxy_headers(self):
        tree = ast.parse(MODULE.read_text())
        serve = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                     and n.name == 'serve')
        run = next(n for n in ast.walk(serve) if isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Attribute) and n.func.attr == 'run')
        keywords = {n.arg: ast.literal_eval(n.value) for n in run.keywords
                    if n.arg in {'host', 'port', 'workers', 'reload',
                                 'proxy_headers', 'lifespan'}}
        self.assertEqual(keywords, {
            'host': '127.0.0.1', 'port': 8891, 'workers': 1,
            'reload': False, 'proxy_headers': False, 'lifespan': 'on',
        })


if __name__ == '__main__':
    unittest.main()
