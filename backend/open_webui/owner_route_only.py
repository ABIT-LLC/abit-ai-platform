"""Local Core v2 route process. Importing this module never imports the main app.

The operator must source-pin the authoritative ledger and the four trust files
before launching this process. The existing held owner_sidecar smoke profile
remains held and isolated; it is not a production route.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
from pathlib import Path
import sqlite3
import stat
from typing import Mapping

from fastapi import FastAPI, WebSocket

PROFILE = 'owner_route_only'
PREFIX = '/api/v1/agentic'
HTTP_PATHS = frozenset(
    {PREFIX + '/gateway/v2/' + name
     for name in ('proof', 'admit', 'receipt', 'original-receipt', 'call')}
    | {PREFIX + '/events/v2'}
)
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
    'ABIT_ORCH21_OWNER_ROUTE_PROTOCOL': '2',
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

# SHA256 of exact sqlite_master.sql created by the reviewed ROUTE_SCHEMA_SQL.
# CREATE ... IF NOT EXISTS alone accepts a pre-existing same-name no-op fence.
# Any intentional schema change requires a reviewed update of these pins.
_ROUTE_SCHEMA_PINS = {
    'gateway_session_route_no_delete': ('trigger', 'governance_gateway_session_route', 'efd45774e23dc73868b0feee2d4b91b8a4606ffbd0408362569a55ab26552dc9'),
    'gateway_session_route_no_update': ('trigger', 'governance_gateway_session_route', '007a66d29df7f9c3ca67970b2270c8a3bfeb356295065b8f5e3ba2601c2f4e3b'),
    'governance_gateway_session_route': ('table', 'governance_gateway_session_route', '4678a551ebc96f548425b477184a60d99e7efc94500ef256cbf69c68b92bd80d'),
    'owner_route': ('table', 'owner_route', '9c899c00578fcfada7149cf2a10bdc662d4b9dc0b4cbea4a35149ed0d137b2f5'),
    'owner_route_command': ('table', 'owner_route_command', 'bfe3a97877239dd7a9370b4bb966395e8b9806284a2ce9d1204038ff212c38af'),
    'owner_route_command_no_delete': ('trigger', 'owner_route_command', 'c2565617ce493def58a66cc16a4b13b0a89fdeb43bab3eb6c216245df1a720bc'),
    'owner_route_command_no_update': ('trigger', 'owner_route_command', 'fd96e3e2c919c4740db89b519e7a7c8b509f56d5632749c62aa0a90b21577fd7'),
    'owner_route_held_no_new_invocation': ('trigger', 'governance_invocation', 'd04276a130e96926849da8558c30ff19488e255bc349cae357048a022cbae346'),
    'owner_route_invocation': ('table', 'owner_route_invocation', 'f549d5d7da43689ce4980e5a4e5a0bdd33d2679a87fe2685f3b195f983359239'),
    'owner_route_invocation_no_delete': ('trigger', 'owner_route_invocation', '4295a85a3e4093449c6d6196122d5b479fb954880b88192eb4cb31b15961bb7d'),
    'owner_route_invocation_no_legacy_claim': ('trigger', 'governance_invocation', '72522d8e43a4ec28a9ef87d3ea3294e369aa044a604a370846e01b024b2d89b7'),
    'owner_route_invocation_no_update': ('trigger', 'owner_route_invocation', '9db1b4b658a9dc15e5de6d4dcb3ae9d88e6723c524c43a09206e427ad9561ded'),
    'owner_route_pin_new_invocation': ('trigger', 'governance_invocation', '489004f34d4209d5226b6254648f9291fdbd94c229ac59ec2c323d9412acfa66'),
}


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
        db.execute('BEGIN')  # One read snapshot for table and fence identity.
        present = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        installed = {
            name: (kind, table, hashlib.sha256(sql.encode('utf-8')).hexdigest())
            for kind, name, table, sql in db.execute(
                "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE "
                "name LIKE 'owner_route%' OR name LIKE 'gateway_session_route%' "
                "OR name='governance_gateway_session_route'"
            ) if isinstance(sql, str)
        }
    needed = {'governance_invocation', 'governance_gateway_session'}
    if not needed <= present or installed != _ROUTE_SCHEMA_PINS:
        raise RuntimeError('Owner route ledger schema or installed fence differs')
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
        gateway._v2_event_trust()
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
                    inner = self._build_inner()
                    # Construction may open Core modules; recheck the immutable
                    # ledger snapshot immediately before exposing any route.
                    require_route_only_startup()
                    self.inner = inner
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
