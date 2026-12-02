"""Exercise the actual held Core lifespan branch without importing live app state."""
from __future__ import annotations

import ast
import importlib.util
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

MAIN = Path(__file__).resolve().parents[1] / 'open_webui' / 'main.py'
HELPER = MAIN.parent / 'utils' / 'owner_sidecar_startup.py'
spec = importlib.util.spec_from_file_location('owner_sidecar_startup_under_test', HELPER)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
OWNER_SIDECAR_PROFILE = module.OWNER_SIDECAR_PROFILE
OwnerSidecarHoldMiddleware = module.OwnerSidecarHoldMiddleware
held_owner_sidecar_lifespan = module.held_owner_sidecar_lifespan
read_startup_profile = module.read_startup_profile


class OwnerSidecarStartup(unittest.IsolatedAsyncioTestCase):
    def test_profile_is_exact_and_unknown_values_fail_closed(self):
        self.assertEqual(read_startup_profile({}), 'primary')
        self.assertEqual(read_startup_profile({'ABIT_CORE_STARTUP_PROFILE': 'owner_sidecar'}), OWNER_SIDECAR_PROFILE)
        for value in ('', 'PRIMARY', 'sidecar', 'owner_sidecar '):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                read_startup_profile({'ABIT_CORE_STARTUP_PROFILE': value})

    def test_preimport_guard_requires_disposable_isolation(self):
        with TemporaryDirectory(prefix='abit-orch21-sidecar-smoke-', dir='/tmp') as location:
            root = Path(location)
            values = {
                'ABIT_CORE_SIDECAR_ISOLATION_ROOT': str(root),
                'DATA_DIR': str(root / 'data'),
                'STATIC_DIR': str(root / 'static'),
                'FRONTEND_BUILD_DIR': str(root / 'frontend'),
                'DATABASE_URL': 'sqlite:///' + str(root / 'data' / 'webui.db'),
                'PYTHON_DOTENV_DISABLED': '1',
                'FROM_INIT_PY': 'False',
                'ENABLE_DB_MIGRATIONS': 'False',
                'ENABLE_PERSISTENT_CONFIG': 'False',
                'ENABLE_OAUTH_PERSISTENT_CONFIG': 'False',
                'OFFLINE_MODE': 'True',
                'ENABLE_OTEL': 'False',
                'ENABLE_VERSION_UPDATE_CHECK': 'False',
            }
            module.require_held_sidecar_import_isolation(values)
            for key, wrong in (
                ('DATA_DIR', '/srv/abit-dev-linux/abit-ai/data'),
                ('DATABASE_URL', 'sqlite:////srv/abit-dev-linux/abit-ai/data/webui.db'),
                ('ENABLE_DB_MIGRATIONS', 'True'),
                ('PYTHON_DOTENV_DISABLED', '0'),
                ('REDIS_URL', 'redis://127.0.0.1:6379'),
            ):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    module.require_held_sidecar_import_isolation({**values, key: wrong})
            link = root.parent / ('abit-orch21-sidecar-smoke-link-' + root.name)
            link.symlink_to(root)
            try:
                with self.assertRaises(RuntimeError):
                    module.require_held_sidecar_import_isolation({
                        **values, 'ABIT_CORE_SIDECAR_ISOLATION_ROOT': str(link)
                    })
            finally:
                link.unlink()

    def test_preimport_guard_precedes_effectful_open_webui_imports(self):
        tree = ast.parse(MAIN.read_text())
        imports = [
            (index, node)
            for index, node in enumerate(tree.body)
            if isinstance(node, ast.ImportFrom) and node.module
            and node.module.startswith('open_webui.')
        ]
        self.assertEqual(imports[0][1].module, 'open_webui.utils.owner_sidecar_startup')
        guard = next(
            index for index, node in enumerate(tree.body)
            if isinstance(node, ast.If)
            and any(isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Name)
                    and n.func.id == 'require_held_sidecar_import_isolation'
                    for n in ast.walk(node))
        )
        self.assertLess(guard, next(index for index, node in imports
                                    if node.module == 'open_webui.config'))

    async def test_actual_lifespan_sidecar_branch_starts_no_consumers(self):
        tree = ast.parse(MAIN.read_text())
        node = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == 'lifespan')
        module = ast.Module(body=[node], type_ignores=[])
        class NoStartupCalls:
            def __getattr__(self, name):
                raise AssertionError(f'unexpected global startup call: {name}')
        ns = {
            'asynccontextmanager': asynccontextmanager,
            'FastAPI': object,
            'CORE_STARTUP_PROFILE': OWNER_SIDECAR_PROFILE,
            'OWNER_SIDECAR_PROFILE': OWNER_SIDECAR_PROFILE,
            'held_owner_sidecar_lifespan': held_owner_sidecar_lifespan,
            'asyncio': NoStartupCalls(),
        }
        exec(compile(module, str(MAIN), 'exec'), ns)
        app = SimpleNamespace(state=SimpleNamespace())
        async with ns['lifespan'](app):
            self.assertFalse(app.state.startup_complete)
            self.assertTrue(app.state.owner_sidecar_held)
            self.assertIsNone(app.state.redis)
        self.assertFalse(app.state.startup_complete)

    async def test_outer_hold_denies_all_http_and_websocket_before_inner_app(self):
        calls = []
        async def inner(scope, receive, send):
            calls.append(scope['type'])
        middleware = OwnerSidecarHoldMiddleware(inner)
        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': False}
        for path, method in (('/health', 'GET'), ('/ready', 'GET'), ('/api/v1/chats', 'POST')):
            sent = []
            async def send(event):
                sent.append(event)
            await middleware({'type': 'http', 'path': path, 'method': method}, receive, send)
            self.assertEqual(sent[0]['status'], 503)
            self.assertIn(b'no-store', sent[0]['headers'][1])
            self.assertEqual(sent[1]['type'], 'http.response.body')
        sent = []
        async def send_ws(event):
            sent.append(event)
        await middleware({'type': 'websocket', 'path': '/ws'}, receive, send_ws)
        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4403, 'reason': 'Owner sidecar admission held'}])
        self.assertEqual(calls, [])
        await middleware({'type': 'lifespan'}, receive, send_ws)
        self.assertEqual(calls, ['lifespan'])

    def test_hold_is_outermost_middleware_registration(self):
        tree = ast.parse(MAIN.read_text())
        assert_last = tree.body[-1]
        self.assertIsInstance(assert_last, ast.If)
        calls = [n for n in ast.walk(assert_last) if isinstance(n, ast.Call)]
        self.assertTrue(any(isinstance(n.func, ast.Attribute) and n.func.attr == 'add_middleware'
                            and n.args and isinstance(n.args[0], ast.Name)
                            and n.args[0].id == 'OwnerSidecarHoldMiddleware' for n in calls))


if __name__ == '__main__':
    unittest.main()
