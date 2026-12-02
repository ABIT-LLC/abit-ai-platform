"""Optional private ERP channel configuration; no implicit public fallback."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat

_CHANNEL = None
_FINGERPRINT = None
_CHANNEL_V2 = None
_FINGERPRINT_V2 = None
V2_CONTROL_FILE = Path('/srv/abit-dev-linux/abit-ai/config/erp-assignment/control-token-v2')


def configured_channel():
    global _CHANNEL, _FINGERPRINT
    source = os.getenv('ABIT_ERP_TASK_RESOLUTION_CONFIG')
    if not source:
        if _CHANNEL is not None:
            raise ValueError('ERP channel configuration disappeared; controlled service reload is required')
        return None
    config = json.loads(Path(source).read_text())
    if not isinstance(config, dict):
        raise ValueError('ERP server configuration must be an object')
    value = config.get('agentic_erp_channel', {})
    if not isinstance(value, dict) or (value and type(value.get('enabled')) is not bool):
        raise ValueError('ERP channel enabled flag must be an explicit boolean')
    if value.get('enabled') is not True:
        if _CHANNEL is not None:
            raise ValueError('ERP channel configuration changed; controlled service reload is required')
        return None
    if set(value) != {'enabled', 'bridge_id', 'site', 'service_user'}:
        raise ValueError('Private ERP channel configuration requires its exact approved identity')
    if value['site'] != 'erp.abit.ai' or value['service_user'] != 'ai-developer@abitcons.com':
        raise ValueError('Private ERP channel is restricted to the approved ERP site and service user')
    from open_webui.env import DATA_DIR
    from open_webui.utils.agentic_erp_channel import ChannelProfile, ReverseERPChannel
    from open_webui.utils.agentic_bridge import digest

    path = Path(
        os.getenv('ABIT_ERP_CONTROL_TOKEN_FILE', str(Path(DATA_DIR).parent / 'config/erp-assignment/control-token'))
    )
    secret = path.read_text().strip()
    if len(secret) < 32:
        raise ValueError('Private ERP channel server credential is unavailable')
    signature = digest([value, secret])
    if _CHANNEL is not None:
        if _FINGERPRINT != signature:
            raise ValueError('Private ERP channel identity changed; controlled service reload is required')
        return _CHANNEL
    _CHANNEL = ReverseERPChannel(ChannelProfile(**value), secret, request_timeout=8)
    _FINGERPRINT = signature
    return _CHANNEL


def _private_v2_control_secret():
    # Source-pinned file only. A caller or job cannot choose this credential.
    directory = os.open(V2_CONTROL_FILE.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(directory)
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) != 0o700):
            raise ValueError('Private ERP channel v2 credential directory is unavailable')
        fd = os.open(V2_CONTROL_FILE.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 256):
                raise ValueError('Private ERP channel v2 credential is unavailable')
            value = os.read(fd, 257).decode('ascii').strip()
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    if len(value) < 32:
        raise ValueError('Private ERP channel v2 credential is unavailable')
    return value


def configured_channel_v2():
    """Require one fixed native v2 channel in the route-only Core process."""
    global _CHANNEL_V2, _FINGERPRINT_V2
    source = os.getenv('ABIT_ERP_TASK_RESOLUTION_CONFIG')
    if not source:
        raise ValueError('Route-only Core requires its private ERP channel v2 configuration')
    path = Path(source)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError('Route-only ERP configuration path is not approved')
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError('Route-only ERP configuration is not private')
    config = json.loads(path.read_text())
    if not isinstance(config, dict):
        raise ValueError('Route-only ERP configuration must be an object')
    value = config.get('agentic_erp_channel_v2')
    if (not isinstance(value, dict)
            or set(value) != {'enabled', 'bridge_id', 'site', 'service_user',
                              'protocol_version', 'target_id'}
            or value.get('enabled') is not True
            or type(value.get('protocol_version')) is not int
            or value['protocol_version'] != 2):
        raise ValueError('Route-only Core requires its exact enabled ERP channel v2 identity')
    from open_webui.routers.agentic_owner_gateway import v2_public_trust
    from open_webui.utils.agentic_erp_channel import ChannelProfile, ReverseERPChannel, NativePostJournal
    from open_webui.utils.agentic_bridge import digest
    from open_webui.owner_route_only import APPROVED_LEDGER_PATH, require_private_worker_boundary

    if value['target_id'] != v2_public_trust()['target_id']:
        raise ValueError('Native ERP channel target differs from fixed Core route')
    legacy = config.get('agentic_erp_channel')
    if isinstance(legacy, dict) and legacy.get('enabled') is True and legacy.get('bridge_id') == value['bridge_id']:
        raise ValueError('Native ERP channel v2 requires a distinct bridge identity')
    profile = ChannelProfile(**value)
    private_identity = require_private_worker_boundary()
    if private_identity.get('target_id') != profile.target_id:
        raise ValueError('Native ERP channel target differs from private owner route')
    secret = _private_v2_control_secret()
    signature = digest([value, secret, str(APPROVED_LEDGER_PATH)])
    if _CHANNEL_V2 is not None:
        if _FINGERPRINT_V2 != signature:
            raise ValueError('Private ERP channel v2 identity changed; controlled service reload is required')
        return _CHANNEL_V2
    _CHANNEL_V2 = ReverseERPChannel(
        profile, secret, request_timeout=8,
        post_journal=NativePostJournal(APPROVED_LEDGER_PATH),
        require_private_boundary=require_private_worker_boundary,
    )
    _FINGERPRINT_V2 = signature
    return _CHANNEL_V2


def configured_transport():
    channel = configured_channel()
    return channel.transport() if channel is not None else None


def _governed_client(token_file, transport):
    import httpx
    from urllib.parse import quote
    from open_webui.utils.erp_task_resolution import ERPClient, ERP

    class GovernedERPClient(ERPClient):
        async def get(self, dt, name):
            # Governed Tasks are authoritative native resources. Legacy optional
            # AGENT_URL schema enrichment is outside this narrow channel contract.
            if dt == 'Task':
                path = '/api/resource/Task/' + quote(name, safe='')
                return (await self.request('GET', path))['data']
            return await super().get(dt, name)

    if transport is None:
        return GovernedERPClient(token_file)
    # The native receiver supplies its credential. This process never loads a
    # guest ERP API key for an authenticated reverse-channel request.
    client = GovernedERPClient.__new__(GovernedERPClient)
    client.client = httpx.AsyncClient(
        base_url=ERP, timeout=8, follow_redirects=False, transport=transport, trust_env=False
    )
    return client


def governed_client_v2(token_file):
    """Route-only Core never falls back to direct ERP HTTP, including outage."""
    channel = configured_channel_v2()
    return _governed_client(token_file, channel.transport())


def governed_client(token_file):
    """Preserve v1 selection except in the isolated route-only Core profile."""
    if os.getenv('ABIT_CORE_STARTUP_PROFILE') == 'owner_route_only':
        return governed_client_v2(token_file)
    return _governed_client(token_file, configured_transport())
