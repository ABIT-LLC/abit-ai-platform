"""Held owner-sidecar profile with pre-import isolation requirements.

The profile cannot accept traffic until owner routing and worker partitioning are
installed. Its pre-import guard confines existing module initialization effects to
a disposable smoke directory.
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Mapping

PRIMARY_PROFILE = 'primary'
OWNER_SIDECAR_PROFILE = 'owner_sidecar'
STARTUP_PROFILE_ENV = 'ABIT_CORE_STARTUP_PROFILE'
ISOLATION_ROOT_ENV = 'ABIT_CORE_SIDECAR_ISOLATION_ROOT'


def read_startup_profile(environ: Mapping[str, str] | None = None) -> str:
    values = os.environ if environ is None else environ
    profile = values.get(STARTUP_PROFILE_ENV, PRIMARY_PROFILE)
    if profile not in (PRIMARY_PROFILE, OWNER_SIDECAR_PROFILE):
        raise RuntimeError('Unsupported Core startup profile')
    return profile


def require_held_sidecar_import_isolation(environ: Mapping[str, str] | None = None) -> None:
    """Reject a sidecar before importing modules that migrate or write data."""
    values = os.environ if environ is None else environ
    root_value = values.get(ISOLATION_ROOT_ENV, '')
    root = Path(root_value)
    if (not root.is_absolute() or root.parent != Path('/tmp')
            or not root.name.startswith('abit-orch21-sidecar-smoke-')
            or root.is_symlink() or not root.is_dir()):
        raise RuntimeError('Owner sidecar requires a disposable /tmp isolation root')
    for key, child in (
        ('DATA_DIR', 'data'),
        ('STATIC_DIR', 'static'),
        ('FRONTEND_BUILD_DIR', 'frontend'),
    ):
        value = values.get(key, '')
        path = Path(value)
        if not path.is_absolute() or path.resolve() != root / child:
            raise RuntimeError(f'Owner sidecar requires isolated {key}')
    expected_db = 'sqlite:///' + (root / 'data' / 'webui.db').as_posix()
    if values.get('DATABASE_URL') != expected_db:
        raise RuntimeError('Owner sidecar requires an isolated SQLite database')
    required = {
        'PYTHON_DOTENV_DISABLED': '1',
        'FROM_INIT_PY': 'False',
        'ENABLE_DB_MIGRATIONS': 'False',
        'ENABLE_PERSISTENT_CONFIG': 'False',
        'ENABLE_OAUTH_PERSISTENT_CONFIG': 'False',
        'OFFLINE_MODE': 'True',
        'ENABLE_OTEL': 'False',
        'ENABLE_VERSION_UPDATE_CHECK': 'False',
    }
    for key, expected in required.items():
        if values.get(key) != expected:
            raise RuntimeError(f'Owner sidecar requires {key}={expected}')
    for key in ('REDIS_URL', 'WEBSOCKET_REDIS_URL', 'WEBSOCKET_MANAGER', 'CUSTOM_NAME'):
        if values.get(key, ''):
            raise RuntimeError(f'Owner sidecar forbids {key}')


@asynccontextmanager
async def held_owner_sidecar_lifespan(app):
    """Yield without starting any global consumer or publishing an event."""
    app.state.startup_profile = OWNER_SIDECAR_PROFILE
    app.state.owner_sidecar_held = True
    app.state.startup_complete = False
    app.state.redis = None
    try:
        yield
    finally:
        app.state.startup_complete = False
        app.state.owner_sidecar_held = True


class OwnerSidecarHoldMiddleware:
    """Deny HTTP and WebSocket traffic before a trusted owner route exists."""

    _body = b'{"detail":"Owner sidecar admission is held"}'
    _headers = ((b'content-type', b'application/json'), (b'cache-control', b'no-store'))

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope.get('type')
        if kind == 'http':
            await send({'type': 'http.response.start', 'status': 503, 'headers': self._headers})
            await send({'type': 'http.response.body', 'body': self._body})
            return
        if kind == 'websocket':
            await send({'type': 'websocket.close', 'code': 4403, 'reason': 'Owner sidecar admission held'})
            return
        await self.app(scope, receive, send)
