"""Local Core v2 route process. Importing this module never imports the main app.

The operator must source-pin the authoritative ledger and the four trust files
before launching this process. The existing held owner_sidecar smoke profile
remains held and isolated; it is not a production route.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
from pathlib import Path
import sqlite3
import stat
from typing import Mapping

from fastapi import FastAPI, WebSocket

PROFILE = 'owner_route_only'
PREFIX = '/api/v1/agentic'
HTTP_PATHS = frozenset(PREFIX + '/gateway/v2/' + name
                       for name in ('proof', 'admit', 'receipt', 'original-receipt', 'call'))
WS_PATH = PREFIX + '/erp-channel/v2'

# Activation requires a reviewed source change with exact operator readbacks.
# Request bodies, .env, and CLI options cannot select these identities.
APPROVED_LEDGER_PATH = None
APPROVED_WEBUI_DATABASE_URL = None
APPROVED_CONTROL_TOKEN_FILE = None
APPROVED_ERP_CONFIG_FILE = None
APPROVED_OWNER_UID = None

_REQUIRED_ENV = {
    'ABIT_CORE_STARTUP_PROFILE': PROFILE,
    'PYTHON_DOTENV_DISABLED': '1',
    'FROM_INIT_PY': 'False',
    'ENABLE_DB_MIGRATIONS': 'False',
    'ENABLE_PERSISTENT_CONFIG': 'False',
    'ENABLE_OAUTH_PERSISTENT_CONFIG': 'False',
    'OFFLINE_MODE': 'True',
    'ENABLE_OTEL': 'False',
    'ENABLE_VERSION_UPDATE_CHECK': 'False',
}
_FORBIDDEN_ENV = ('REDIS_URL', 'WEBSOCKET_REDIS_URL', 'WEBSOCKET_MANAGER')


def _fixed_path(value, *, owner, mode, directory=False):
    if (not isinstance(value, Path) or not value.is_absolute()
            or '..' in value.parts or value.resolve() != value):
        raise RuntimeError('Owner route source path is not canonical')
    info = value.lstat()
    if (info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode
            or not (stat.S_ISDIR(info.st_mode) if directory
                    else stat.S_ISREG(info.st_mode))):
        raise RuntimeError('Owner route source path ownership or mode changed')
    return value


def require_route_only_startup(environ: Mapping[str, str] | None = None):
    """Read-only pre-import proof of the exact production Core identity."""
    values = os.environ if environ is None else environ
    if (type(APPROVED_OWNER_UID) is not int
            or APPROVED_OWNER_UID != os.geteuid()
            or not isinstance(APPROVED_WEBUI_DATABASE_URL, str)
            or not APPROVED_WEBUI_DATABASE_URL):
        raise RuntimeError('Approved owner route operator pins are unavailable')
    for key, expected in _REQUIRED_ENV.items():
        if values.get(key) != expected:
            raise RuntimeError(f'Owner route requires {key}={expected}')
    for key in _FORBIDDEN_ENV:
        if values.get(key, ''):
            raise RuntimeError(f'Owner route forbids {key}')
    ledger = _fixed_path(APPROVED_LEDGER_PATH, owner=APPROVED_OWNER_UID, mode=0o600)
    data = _fixed_path(ledger.parent, owner=APPROVED_OWNER_UID, mode=0o700,
                       directory=True)
    if ledger.name != 'agentic-governance.sqlite':
        raise RuntimeError('Owner route ledger name differs from Core')
    if values.get('DATA_DIR') != str(data):
        raise RuntimeError('Owner route DATA_DIR differs from source pin')
    if values.get('DATABASE_URL') != APPROVED_WEBUI_DATABASE_URL:
        raise RuntimeError('Owner route WebUI database differs from source pin')
    if (values.get('ABIT_ERP_CONTROL_TOKEN_FILE') != str(APPROVED_CONTROL_TOKEN_FILE)
            or values.get('ABIT_ERP_TASK_RESOLUTION_CONFIG') != str(APPROVED_ERP_CONFIG_FILE)):
        raise RuntimeError('Owner route ERP control paths differ from source pins')
    _fixed_path(APPROVED_CONTROL_TOKEN_FILE, owner=APPROVED_OWNER_UID, mode=0o600)
    _fixed_path(APPROVED_ERP_CONFIG_FILE, owner=APPROVED_OWNER_UID, mode=0o600)
    if (data / 'ollama.db').exists():
        raise RuntimeError('Owner route refuses a legacy database rename')
    # No initializer, migration, worker or transaction runs in this guard.
    uri = ledger.as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        db.execute('PRAGMA query_only=ON')
        present = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
    needed = {
        'governance_invocation', 'governance_gateway_session',
        'governance_gateway_session_route', 'owner_route',
    }
    if not needed <= present:
        raise RuntimeError('Owner route ledger schema is not installed')
    return ledger


def _loopback(host):
    try:
        return isinstance(host, str) and ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class OwnerRouteOnlyApp:
    """ASGI gate: one local v2 controller and one dedicated ERP reverse channel."""

    _headers = ((b'content-type', b'application/json'),
                (b'cache-control', b'no-store'))

    def __init__(self):
        self.inner = None

    def _build_inner(self):
        # This import follows the read-only guard, never open_webui.main.
        from open_webui.env import DATA_DIR
        from open_webui.utils.agentic_governance import path as ledger_path
        from open_webui.routers import agentic_owner_gateway as gateway
        from open_webui.utils.agentic_erp_runtime import configured_channel_v2

        if Path(DATA_DIR) != APPROVED_LEDGER_PATH.parent or ledger_path() != APPROVED_LEDGER_PATH:
            raise RuntimeError('Core gateway ledger path changed after pre-import guard')
        gateway._v2_route_trust()
        gateway._read_receipt_token()
        gateway._config()
        if configured_channel_v2() is None:
            raise RuntimeError('Dedicated ERP protocol 2 channel is unavailable')

        inner = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        inner.include_router(gateway.router, prefix=PREFIX)

        @inner.websocket(WS_PATH)
        async def erp_private_channel_v2(websocket: WebSocket):
            channel = configured_channel_v2()
            if channel is None:
                await websocket.close(code=4403)
                return
            await channel.endpoint(websocket)

        return inner

    async def _lifespan(self, receive, send):
        while True:
            message = await receive()
            if message['type'] == 'lifespan.startup':
                try:
                    require_route_only_startup()
                    self.inner = self._build_inner()
                except Exception:
                    self.inner = None
                    await send({'type': 'lifespan.startup.failed',
                                'message': 'Approved owner route startup unavailable'})
                    return
                await send({'type': 'lifespan.startup.complete'})
            elif message['type'] == 'lifespan.shutdown':
                if self.inner is not None:
                    tasks = tuple(getattr(self.inner.state, 'agentic_execution_tasks', ()))
                    if tasks:
                        # Drain the one original; never create a new call ID or replay.
                        await asyncio.gather(*tasks, return_exceptions=True)
                self.inner = None
                await send({'type': 'lifespan.shutdown.complete'})
                return

    async def __call__(self, scope, receive, send):
        kind = scope.get('type')
        if kind == 'lifespan':
            return await self._lifespan(receive, send)
        if kind == 'websocket':
            if (self.inner is None or scope.get('path') != WS_PATH
                    or not _loopback((scope.get('client') or (None,))[0])
                    or not _loopback((scope.get('server') or (None,))[0])):
                await send({'type': 'websocket.close', 'code': 4403})
                return
            return await self.inner(scope, receive, send)
        if kind == 'http':
            if (self.inner is None or scope.get('path') not in HTTP_PATHS
                    or scope.get('method') != 'POST'
                    or not _loopback((scope.get('client') or (None,))[0])
                    or not _loopback((scope.get('server') or (None,))[0])):
                await send({'type': 'http.response.start', 'status': 503,
                            'headers': self._headers})
                await send({'type': 'http.response.body',
                            'body': b'{"detail":"Owner route unavailable"}'})
                return
            return await self.inner(scope, receive, send)


app = OwnerRouteOnlyApp()


def serve():
    """Fixed local single-worker launcher; never use the primary WebUI launcher."""
    import uvicorn

    uvicorn.run(app, host='127.0.0.1', port=8891, workers=1,
                reload=False, proxy_headers=False, lifespan='on')


if __name__ == '__main__':
    serve()
