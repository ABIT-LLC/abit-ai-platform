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
            ):
                before = ledger.stat().st_mtime_ns
                self.assertEqual(route.require_route_only_startup(values), ledger)
                self.assertEqual(ledger.stat().st_mtime_ns, before)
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
        self.assertEqual(called, [('http', route.PREFIX + '/gateway/v2/proof'),
                                  ('http', route.PREFIX + '/gateway/v2/original-receipt'),
                                  ('http', route.PREFIX + '/events/v2')])
        for kwargs in (
            {'path': route.PREFIX + '/gateway/proof'},
            {'path': route.PREFIX + '/gateway/v2/proof', 'method': 'GET'},
            {'path': route.PREFIX + '/gateway/v2/proof', 'client': '8.8.8.8'},
            {'path': route.PREFIX + '/gateway/v2/proof', 'server': '0.0.0.0'},
        ):
            path = kwargs.pop('path')
            response = await probe('http', path, **kwargs)
            self.assertEqual(response[0]['status'], 503)
        self.assertEqual(len(called), 3)
        self.assertEqual(await probe('websocket', route.WS_PATH), [])
        self.assertEqual(len(called), 4)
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
