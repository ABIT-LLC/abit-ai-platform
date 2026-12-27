"""Local Core v2 route process. Importing this module never imports the main app.

The operator must source-pin the authoritative ledger and the four trust files
before launching this process. The existing held owner_sidecar smoke profile
remains held and isolated; it is not a production route.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
from typing import Mapping

from fastapi import FastAPI, WebSocket

logger = logging.getLogger(__name__)

PROFILE = 'owner_route_only'
PREFIX = '/api/v1/agentic'
HTTP_PATHS = frozenset(
    {PREFIX + '/gateway/v2/' + name
     for name in ('proof', 'admit', 'receipt', 'original-receipt', 'call')}
    | {PREFIX + '/events/v2', PREFIX + '/events/v2/receipt'}
)
EVENT_RECEIPT_PATH = PREFIX + '/events/v2/receipt'
WS_PATH = PREFIX + '/erp-channel/v2'

# Activation requires a reviewed source change with exact operator readbacks.
# Request bodies, .env, and CLI options cannot select these identities.
APPROVED_LEDGER_PATH = Path('/srv/abit-dev-linux/abit-ai/data/owner-route-v2/agentic-governance.sqlite')
APPROVED_WEBUI_DATABASE_URL = 'sqlite:////srv/abit-dev-linux/abit-ai/data/owner-route-v2/webui.db'
APPROVED_CONTROL_TOKEN_FILE = Path('/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-control-token-v2')
APPROVED_ERP_CONFIG_FILE = Path('/srv/abit-dev-linux/abit-ai/data/owner-route-v2/erp-config.json')
APPROVED_OWNER_UID = 999

# The dedicated worker pins the already-running primary process, including
# its ledger inode and launcher. Identity drift holds new external effects.
OLD_PRIMARY_UNIT = 'abit-ai.service'
OLD_PRIMARY_LAUNCHER = Path('/srv/abit-dev-linux/abit-ai/deployment/run-production.py')
OLD_PRIMARY_PYTHON = Path('/srv/abit-dev-linux/abit-ai/venv/bin/python')
APPROVED_OLD_PRIMARY_IDENTITY = {
    'pid': 3940587,
    'start_ticks': 223207678,
    'cmdline_sha256': 'c6baac9b17d8e12e9d8a535cb09e7bdf375f9d383432121340ed62d8fb0805e5',
    'launcher_sha256': '6873f039b38ecaf7eebde16e0ff1d6436ddb78579e7ab88ca722f9d804d78397',
    'ledger_dev': 2049,
    'ledger_ino': 3701081,
}
# Source pins alone do not activate the route. Signed release and installed
# runtime readbacks are still required.
PRIVATE_WORKER_SCHEMA_ENABLED = True
OWNER_WORKER_ENABLED = True
# The dedicated v2 worker unit is the sole polling worker. The route process
# serves authenticated HTTP/WSS only and never claims an original.
EMBEDDED_WORKER_ENABLED = False
PROC_ROOT = Path('/proc')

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


# Fixed diagnostic checkpoints only. Never derive a diagnostic label from an
# exception class, message, path, or other runtime-controlled value.
_STARTUP_CHECKPOINTS = frozenset({
    'startup_guard', 'build_inner', 'startup_guard_recheck',
    'embedded_worker_boundary', 'embedded_worker_start',
    'guard_operator_pins', 'guard_environment', 'guard_paths',
    'guard_ledger_schema_fence', 'guard_legacy_database',
    'router_ledger_path', 'router_route_trust', 'router_event_trust',
    'router_receipt_token', 'router_config', 'router_channel',
})


class _StartupFailure(RuntimeError):
    """RuntimeError carrying only a fixed allowlisted checkpoint label."""

    def __init__(self, checkpoint, message):
        super().__init__(message)
        self.checkpoint = (
            checkpoint if checkpoint in _STARTUP_CHECKPOINTS
            else 'startup_guard'
        )


def _checkpoint_call(checkpoint, function, *args):
    try:
        return function(*args)
    except Exception:
        raise _StartupFailure(
            checkpoint, 'Owner route startup checkpoint unavailable',
        ) from None


def _fixed_path(value, *, owner, mode, directory=False,
                checkpoint='guard_paths'):
    if (not isinstance(value, Path) or not value.is_absolute()
            or '..' in value.parts or value.resolve() != value):
        raise _StartupFailure(
            checkpoint, 'Owner route source path is not canonical')
    info = value.lstat()
    if (info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode
            or not (stat.S_ISDIR(info.st_mode) if directory
                    else stat.S_ISREG(info.st_mode))):
        raise _StartupFailure(
            checkpoint,
            'Owner route source path ownership or mode changed')
    return value


def require_route_only_startup(environ: Mapping[str, str] | None = None):
    """Read-only pre-import proof of the exact production Core identity."""
    values = os.environ if environ is None else environ
    if (type(APPROVED_OWNER_UID) is not int
            or APPROVED_OWNER_UID != os.geteuid()
            or not isinstance(APPROVED_WEBUI_DATABASE_URL, str)
            or not APPROVED_WEBUI_DATABASE_URL):
        raise _StartupFailure('guard_operator_pins',
                              'Approved owner route operator pins are unavailable')
    for key, expected in _REQUIRED_ENV.items():
        if values.get(key) != expected:
            raise _StartupFailure('guard_environment',
                                  f'Owner route requires {key}={expected}')
    for key in _FORBIDDEN_ENV:
        if values.get(key, ''):
            raise _StartupFailure('guard_environment',
                                  f'Owner route forbids {key}')
    ledger = _fixed_path(APPROVED_LEDGER_PATH, owner=APPROVED_OWNER_UID, mode=0o600)
    data = _fixed_path(ledger.parent, owner=APPROVED_OWNER_UID, mode=0o700,
                       directory=True)
    if ledger.name != 'agentic-governance.sqlite':
        raise _StartupFailure('guard_paths',
                              'Owner route ledger name differs from Core')
    if values.get('DATA_DIR') != str(data):
        raise _StartupFailure('guard_paths',
                              'Owner route DATA_DIR differs from source pin')
    private_webui = data / 'webui.db'
    if (APPROVED_WEBUI_DATABASE_URL != 'sqlite:///' + str(private_webui)
            or values.get('DATABASE_URL') != APPROVED_WEBUI_DATABASE_URL):
        raise _StartupFailure('guard_paths',
                              'Owner route WebUI database differs from private source pin')
    _fixed_path(private_webui, owner=APPROVED_OWNER_UID, mode=0o600)
    if (values.get('ABIT_ERP_CONTROL_TOKEN_FILE') != str(APPROVED_CONTROL_TOKEN_FILE)
            or values.get('ABIT_ERP_TASK_RESOLUTION_CONFIG') != str(APPROVED_ERP_CONFIG_FILE)):
        raise _StartupFailure('guard_paths',
                              'Owner route ERP control paths differ from source pins')
    _fixed_path(APPROVED_CONTROL_TOKEN_FILE, owner=APPROVED_OWNER_UID, mode=0o600)
    _fixed_path(APPROVED_ERP_CONFIG_FILE, owner=APPROVED_OWNER_UID, mode=0o600)
    if (data / 'ollama.db').exists():
        raise _StartupFailure('guard_legacy_database',
                              'Owner route refuses a legacy database rename')
    # No initializer, migration, worker or transaction runs in this guard.
    try:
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
    except _StartupFailure:
        raise
    except Exception:
        raise _StartupFailure(
            'guard_ledger_schema_fence',
            'Owner route ledger schema or installed fence differs',
        ) from None
    needed = {'governance_invocation', 'governance_gateway_session'}
    expected_schema = (
        {name: pin for name, pin in _ROUTE_SCHEMA_PINS.items()
         if name != 'owner_route_invocation_no_legacy_claim'}
        if PRIVATE_WORKER_SCHEMA_ENABLED else _ROUTE_SCHEMA_PINS
    )
    if not needed <= present or installed != expected_schema:
        raise _StartupFailure('guard_ledger_schema_fence',
                              'Owner route ledger schema or installed fence differs')
    return ledger



def _running_primary_identity(old_ledger):
    """Read the live service and its mount view without opening writable state."""
    if (not isinstance(old_ledger, Path) or not old_ledger.is_absolute()
            or old_ledger.resolve() != old_ledger
            or type(APPROVED_OWNER_UID) is not int):
        raise RuntimeError('Old primary ledger source pin is unavailable')
    try:
        result = subprocess.run(
            ['systemctl', 'show', OLD_PRIMARY_UNIT,
             '-p', 'MainPID', '-p', 'ActiveState', '--no-pager'],
            capture_output=True, text=True, timeout=3, check=True,
        )
        properties = dict(
            line.split('=', 1) for line in result.stdout.splitlines() if '=' in line
        )
        if set(properties) != {'MainPID', 'ActiveState'} or properties['ActiveState'] != 'active':
            raise ValueError('Old primary service is not active')
        pid = int(properties['MainPID'])
        if pid <= 1:
            raise ValueError('Old primary service has no process')
        proc = PROC_ROOT / str(pid)
        status = (proc / 'status').read_text()
        uid_lines = [line for line in status.splitlines() if line.startswith('Uid:')]
        if len(uid_lines) != 1 or [int(item) for item in uid_lines[0].split()[1:]] != [APPROVED_OWNER_UID] * 4:
            raise ValueError('Old primary process user changed')
        raw_cmdline = (proc / 'cmdline').read_bytes()
        if raw_cmdline != (
            str(OLD_PRIMARY_PYTHON) + '\0' + str(OLD_PRIMARY_LAUNCHER) + '\0'
        ).encode('utf-8'):
            raise ValueError('Old primary launcher command changed')
        stat_fields = (proc / 'stat').read_text().rpartition(') ')[2].split()
        if len(stat_fields) < 20 or not stat_fields[19].isdigit():
            raise ValueError('Old primary process start time is unavailable')
        script_info = OLD_PRIMARY_LAUNCHER.lstat()
        if (not stat.S_ISREG(script_info.st_mode)
                or script_info.st_uid != APPROVED_OWNER_UID
                or stat.S_IMODE(script_info.st_mode) & 0o002):
            raise ValueError('Old primary launcher source changed')
        script_hash = hashlib.sha256(OLD_PRIMARY_LAUNCHER.read_bytes()).hexdigest()
        old_info = old_ledger.lstat()
        mounted = (proc / 'root' / old_ledger.relative_to('/')).stat()
        if (not stat.S_ISREG(old_info.st_mode)
                or old_info.st_uid != APPROVED_OWNER_UID
                or stat.S_IMODE(old_info.st_mode) != 0o600
                or (old_info.st_dev, old_info.st_ino) != (mounted.st_dev, mounted.st_ino)):
            raise ValueError('Old primary sees a different ledger inode')
        return {
            'pid': pid,
            'start_ticks': int(stat_fields[19]),
            'cmdline_sha256': hashlib.sha256(raw_cmdline).hexdigest(),
            'launcher_sha256': script_hash,
            'ledger_dev': old_info.st_dev,
            'ledger_ino': old_info.st_ino,
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError('Old primary process or ledger identity is unavailable') from None


def _distinct_private_webui(old_ledger, pid):
    """The new roster/Automation store is invisible to the old process."""
    private = _fixed_path(APPROVED_LEDGER_PATH.parent / 'webui.db',
                          owner=APPROVED_OWNER_UID, mode=0o600,
                          checkpoint='embedded_worker_boundary')
    old = old_ledger.parent / 'webui.db'
    try:
        old_info = old.lstat()
        mounted = (PROC_ROOT / str(pid) / 'root' / old.relative_to('/')).stat()
        if (not stat.S_ISREG(old_info.st_mode)
                or old_info.st_uid != APPROVED_OWNER_UID
                or (old_info.st_dev, old_info.st_ino)
                != (mounted.st_dev, mounted.st_ino)
                or (private.stat().st_dev, private.stat().st_ino)
                == (old_info.st_dev, old_info.st_ino)):
            raise ValueError('Private WebUI database is visible to the old primary')
    except (OSError, ValueError):
        raise _StartupFailure('embedded_worker_boundary',
                              'Distinct private WebUI database is unavailable') from None


def require_private_worker_boundary():
    """Fail closed before every future v2 worker ERP, model, or ledger effect.

    The signed release must source-pin the initial live process readback.
    This guard does not start a worker or process an inbox event.
    """
    from open_webui.routers import agentic_owner_gateway as gateway

    if (PRIVATE_WORKER_SCHEMA_ENABLED is not True
            or not isinstance(APPROVED_OLD_PRIMARY_IDENTITY, dict)
            or set(APPROVED_OLD_PRIMARY_IDENTITY) != {
                'pid', 'start_ticks', 'cmdline_sha256', 'launcher_sha256',
                'ledger_dev', 'ledger_ino'
            }
            or any(type(APPROVED_OLD_PRIMARY_IDENTITY[key]) is not int
                   or APPROVED_OLD_PRIMARY_IDENTITY[key] <= 0
                   for key in ('pid', 'start_ticks', 'ledger_dev', 'ledger_ino'))
            or any(not isinstance(APPROVED_OLD_PRIMARY_IDENTITY[key], str)
                   or len(APPROVED_OLD_PRIMARY_IDENTITY[key]) != 64
                   or any(ch not in '0123456789abcdef'
                          for ch in APPROVED_OLD_PRIMARY_IDENTITY[key])
                   for key in ('cmdline_sha256', 'launcher_sha256'))):
        raise _StartupFailure('embedded_worker_boundary',
                              'Reviewed old primary process identity is unavailable')
    require_route_only_startup()
    old_ledger = gateway.V2_EVENT_OLD_LEDGER_PATH
    if old_ledger == APPROVED_LEDGER_PATH:
        raise _StartupFailure('embedded_worker_boundary',
                              'Dedicated worker cannot share the old primary ledger')
    trust = _checkpoint_call('embedded_worker_boundary',
                             gateway._v2_event_trust)
    if _running_primary_identity(old_ledger) != APPROVED_OLD_PRIMARY_IDENTITY:
        raise _StartupFailure('embedded_worker_boundary',
                              'Old primary process or ledger identity changed')
    _distinct_private_webui(old_ledger, APPROVED_OLD_PRIMARY_IDENTITY['pid'])
    if _running_primary_identity(old_ledger) != APPROVED_OLD_PRIMARY_IDENTITY:
        raise _StartupFailure('embedded_worker_boundary',
                              'Old primary process changed during private database proof')
    return trust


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
        self.worker_task = None
        # Safe operator diagnostic only: one fixed allowlisted checkpoint.
        # Never store or expose an exception class or message, either of
        # which may contain attacker-controlled or sensitive detail.
        self.startup_failure = None

    def _build_inner(self):
        # This import follows the read-only guard, never open_webui.main.
        from open_webui.env import DATA_DIR
        from open_webui.utils.agentic_governance import path as ledger_path
        from open_webui.routers import agentic_owner_gateway as gateway
        from open_webui.utils.agentic_erp_runtime import configured_channel_v2

        if Path(DATA_DIR) != APPROVED_LEDGER_PATH.parent or _checkpoint_call(
                'router_ledger_path', ledger_path) != APPROVED_LEDGER_PATH:
            raise _StartupFailure(
                'router_ledger_path',
                'Core gateway ledger path changed after pre-import guard')
        _checkpoint_call('router_route_trust', gateway._v2_route_trust)
        _checkpoint_call('router_event_trust', gateway._v2_event_trust)
        _checkpoint_call('router_receipt_token', gateway._read_receipt_token)
        _checkpoint_call('router_config', gateway._config)
        if _checkpoint_call('router_channel', configured_channel_v2) is None:
            raise _StartupFailure(
                'router_channel',
                'Dedicated ERP protocol 2 channel is unavailable')

        inner = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        inner.include_router(gateway.router, prefix=PREFIX)

        @inner.websocket(WS_PATH)
        async def erp_private_channel_v2(websocket: WebSocket):
            channel = configured_channel_v2()
            if channel is None:
                await websocket.close(code=4403)
                return
            worker = getattr(inner.state, 'owner_route_worker', None)
            await channel.endpoint(
                websocket, on_ready=worker.wake if worker is not None else None,
            )

        return inner

    async def _lifespan(self, receive, send):
        while True:
            message = await receive()
            if message['type'] == 'lifespan.startup':
                stage = 'startup_guard'
                try:
                    require_route_only_startup()
                    stage = 'build_inner'
                    inner = self._build_inner()
                    # Construction may open Core modules; recheck the immutable
                    # ledger snapshot immediately before exposing any route.
                    stage = 'startup_guard_recheck'
                    require_route_only_startup()
                    if EMBEDDED_WORKER_ENABLED:
                        stage = 'embedded_worker_boundary'
                        require_private_worker_boundary()
                        stage = 'embedded_worker_start'
                        from open_webui.utils.agentic_owner_worker import OwnerWorker

                        worker = OwnerWorker(inner)
                        inner.state.owner_route_worker = worker
                        self.worker_task = asyncio.create_task(worker.run())
                    self.inner = inner
                    self.startup_failure = None
                except Exception as exc:
                    # Fail closed exactly as before. Record only a fixed
                    # allowlisted checkpoint; never log an exception class
                    # or message. A logging failure must not alter the
                    # fail-closed response below.
                    checkpoint = (
                        exc.checkpoint
                        if isinstance(exc, _StartupFailure)
                        and exc.checkpoint in _STARTUP_CHECKPOINTS
                        else stage
                    )
                    self.inner = None
                    self.startup_failure = checkpoint
                    try:
                        logger.error(
                            'owner route startup failed checkpoint=%s',
                            checkpoint,
                        )
                    except Exception:
                        pass
                    await send({'type': 'lifespan.startup.failed',
                                'message': 'Approved owner route startup unavailable'})
                    return
                await send({'type': 'lifespan.startup.complete'})
            elif message['type'] == 'lifespan.shutdown':
                if self.worker_task is not None:
                    self.worker_task.cancel()
                    await asyncio.gather(self.worker_task, return_exceptions=True)
                    self.worker_task = None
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
                    or scope.get('method') != (
                        'GET' if scope.get('path') == EVENT_RECEIPT_PATH else 'POST')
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
