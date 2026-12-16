"""Only the authenticated signed owner route gateway.

This module is imported after the route-only startup guard. It has no model,
worker, main-app or migration imports at module import time.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import stat
import time
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field, ConfigDict
from typing import Literal

log = logging.getLogger(__name__)
router = APIRouter()


def _auth(control_secret: str) -> None:
    from open_webui.env import DATA_DIR

    if not control_secret or len(control_secret) < 32:
        raise HTTPException(401, "Invalid ERP Agentic Governance credential")
    secret_file = Path(os.getenv(
        "ABIT_ERP_CONTROL_TOKEN_FILE",
        str(Path(DATA_DIR).parent / "config/erp-assignment/control-token"),
    ))
    try:
        expected = secret_file.read_text().strip()
    except OSError:
        raise HTTPException(503, "ERP Agentic Governance credential unavailable") from None
    if len(expected) < 32 or not hmac.compare_digest(control_secret, expected):
        raise HTTPException(401, "Invalid ERP Agentic Governance credential")


def _config() -> dict:
    cfgpath = os.getenv('ABIT_ERP_TASK_RESOLUTION_CONFIG')
    if not cfgpath:
        raise HTTPException(503, "ERP task integration not configured")
    try:
        return json.loads(Path(cfgpath).read_text())
    except (OSError, ValueError):
        raise HTTPException(503, "ERP task configuration unavailable") from None


# Activation requires a reviewed source change with concrete operator pins.
# Request bodies and environment variables cannot choose route keys or targets.
V2_TARGET_ID = 'E28408DAF224F95B58BB722955E18119'
V2_SIGNING_KEY_FILE = Path('/srv/abit-dev-linux/abit-ai/data/owner-route-v2/signing-key.raw')
V2_SIGNING_KEY_SHA256 = '6d65550158b7ed851fc3f52c2a91e27f24816d302ccc3a7a12311e0ab1628dda'
V2_EDGE_KEY_FILE = Path('/srv/abit-dev-linux/abit-ai/data/owner-route-v2/edge-secret')
V2_EDGE_KEY_SHA256 = 'f968eef8a1802013504ffce610b2f93f711aa0460f6d46caa8841af0d2aa3748'
V2_TRUST_OWNER_UID = 999

# The distinct ERP event key and canary Project are source-bound. The event
# route still proves the private ledger and old-ledger absence at runtime.
V2_EVENT_PROJECT_ID = 'PROJ-0203'
V2_EVENT_OWNER_ID = '03519eef-e01d-4c45-8e07-266b35d0ac91'
V2_EVENT_SECRET_FILE = Path('/srv/abit-dev-linux/abit-ai/data/owner-route-v2/event-secret')
V2_EVENT_SECRET_SHA256 = '17e5eca567e530905672e6455b550bf904bd58f4bd3e467309e0d92183d2e3d2'
V2_EVENT_OLD_LEDGER_PATH = Path('/srv/abit-dev-linux/abit-ai/data/agentic-governance.sqlite')

# This token permits only a local read of one exact saved original receipt.
# It cannot admit a session or execute a call. Its hash is source-pinned.
V2_RECEIPT_READ_TOKEN_FILE = Path(
    '/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-receipt-read-token'
)
V2_RECEIPT_READ_TOKEN_SHA256 = 'c5f725727ee4ea48bc0abfbc5fdb9a43ec6326ce9092f55864b393e35aaa2def'
V2_RECEIPT_READ_OWNER_UID = 0
V2_RECEIPT_READ_GROUP_GID = 988


def _read_receipt_token():
    from open_webui.utils.agentic_tool_gateway import _open_dir

    path = V2_RECEIPT_READ_TOKEN_FILE
    if (os.getenv('ABIT_CORE_STARTUP_PROFILE') != 'owner_route_only'
            or not isinstance(path, Path) or not path.is_absolute()
            or '..' in path.parts or path.resolve() != path
            or not isinstance(V2_RECEIPT_READ_TOKEN_SHA256, str)
            or re.fullmatch(r'[a-f0-9]{64}', V2_RECEIPT_READ_TOKEN_SHA256) is None):
        raise HTTPException(503, 'Approved original receipt reader is unavailable')
    try:
        directory = _open_dir(path.parent)
        try:
            info = os.fstat(directory)
            if (info.st_uid != V2_RECEIPT_READ_OWNER_UID
                    or info.st_gid != V2_RECEIPT_READ_GROUP_GID
                    or stat.S_IMODE(info.st_mode) != 0o2750):
                raise ValueError('Receipt token parent changed')
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode)
                        or info.st_uid != V2_RECEIPT_READ_OWNER_UID
                        or info.st_gid != V2_RECEIPT_READ_GROUP_GID
                        or stat.S_IMODE(info.st_mode) != 0o640
                        or not 32 <= info.st_size <= 256):
                    raise ValueError('Receipt token metadata changed')
                raw = os.read(fd, 257)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        token = raw.decode('ascii').strip()
        if not 32 <= len(token) <= 256 or any(ch.isspace() for ch in token):
            raise ValueError('Receipt token syntax changed')
        if hashlib.sha256(token.encode('ascii')).hexdigest() != V2_RECEIPT_READ_TOKEN_SHA256:
            raise ValueError('Receipt token differs from source pin')
        return token
    except (OSError, UnicodeError, ValueError):
        raise HTTPException(503, 'Approved original receipt reader is unavailable') from None


def _receipt_read_auth(value):
    if not isinstance(value, str) or len(value) < 32:
        raise HTTPException(401, 'Original receipt reader credential is required')
    if not hmac.compare_digest(value, _read_receipt_token()):
        raise HTTPException(401, 'Original receipt reader credential is invalid')


def _v2_route_trust():
    if os.getenv('ABIT_CORE_STARTUP_PROFILE') != 'owner_route_only':
        raise HTTPException(503, 'Approved owner route process is unavailable')
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from open_webui.utils.agentic_owner_route_protocol import key_sha256
    from open_webui.utils.agentic_tool_gateway import _open_dir

    if (not isinstance(V2_TARGET_ID, str)
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}', V2_TARGET_ID) is None
            or not isinstance(V2_SIGNING_KEY_FILE, Path)
            or not isinstance(V2_EDGE_KEY_FILE, Path)
            or not isinstance(V2_SIGNING_KEY_SHA256, str)
            or re.fullmatch(r'[a-f0-9]{64}', V2_SIGNING_KEY_SHA256) is None
            or not isinstance(V2_EDGE_KEY_SHA256, str)
            or re.fullmatch(r'[a-f0-9]{64}', V2_EDGE_KEY_SHA256) is None
            or type(V2_TRUST_OWNER_UID) is not int
            or V2_TRUST_OWNER_UID != os.geteuid()):
        raise HTTPException(503, 'Approved owner route trust is unavailable')

    def private_bytes(path, max_size):
        if not path.is_absolute() or '..' in path.parts:
            raise ValueError('Owner route trust path is not canonical')
        directory = _open_dir(path.parent)
        try:
            info = os.fstat(directory)
            if (info.st_uid != V2_TRUST_OWNER_UID
                    or stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError('Owner route trust directory is not private')
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode)
                        or info.st_uid != V2_TRUST_OWNER_UID
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_size > max_size):
                    raise ValueError('Owner route trust file is not private')
                return os.read(fd, max_size + 1)
            finally:
                os.close(fd)
        finally:
            os.close(directory)

    try:
        signing_raw = private_bytes(V2_SIGNING_KEY_FILE, 32)
        edge_raw = private_bytes(V2_EDGE_KEY_FILE, 256)
        if len(signing_raw) != 32:
            raise ValueError('Owner route signing key length is invalid')
        signer = Ed25519PrivateKey.from_private_bytes(signing_raw)
        if key_sha256(signer.public_key()) != V2_SIGNING_KEY_SHA256:
            raise ValueError('Owner route signing key differs from pin')
        if hashlib.sha256(edge_raw).hexdigest() != V2_EDGE_KEY_SHA256:
            raise ValueError('Owner route edge key differs from pin')
        edge_secret = edge_raw.decode('ascii').strip()
        if len(edge_secret) < 32:
            raise ValueError('Owner route edge key is too short')
    except (OSError, UnicodeError, ValueError):
        raise HTTPException(503, 'Approved owner route trust is unavailable') from None
    return {
        'signer': signer, 'public_key': signer.public_key(),
        'target_id': V2_TARGET_ID, 'edge_secret': edge_secret,
    }


def _v2_event_trust():
    """Read only the pinned v2 event key and prove old-project invisibility."""
    from open_webui.utils import agentic_governance as ledger
    from open_webui.utils.agentic_tool_gateway import _open_dir

    if (os.getenv('ABIT_CORE_STARTUP_PROFILE') != 'owner_route_only'
            or not isinstance(V2_EVENT_PROJECT_ID, str)
            or re.fullmatch(r'PROJ-[A-Za-z0-9-]{1,60}', V2_EVENT_PROJECT_ID) is None
            or not isinstance(V2_EVENT_OWNER_ID, str)
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:@+-]{11,159}', V2_EVENT_OWNER_ID) is None
            or not isinstance(V2_TARGET_ID, str)
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}', V2_TARGET_ID) is None
            or not isinstance(V2_EVENT_SECRET_FILE, Path)
            or not isinstance(V2_EVENT_SECRET_SHA256, str)
            or re.fullmatch(r'[a-f0-9]{64}', V2_EVENT_SECRET_SHA256) is None
            or not isinstance(V2_EVENT_OLD_LEDGER_PATH, Path)
            or type(V2_TRUST_OWNER_UID) is not int
            or V2_TRUST_OWNER_UID != os.geteuid()):
        raise HTTPException(503, 'Approved ERP v2 event route is unavailable')
    try:
        secret_path = V2_EVENT_SECRET_FILE
        old_path = V2_EVENT_OLD_LEDGER_PATH
        if (not secret_path.is_absolute() or '..' in secret_path.parts
                or secret_path.resolve() != secret_path
                or not old_path.is_absolute() or '..' in old_path.parts
                or old_path.resolve() != old_path):
            raise ValueError('ERP v2 event source paths changed')
        directory = _open_dir(secret_path.parent)
        try:
            parent = os.fstat(directory)
            if (parent.st_uid != V2_TRUST_OWNER_UID
                    or stat.S_IMODE(parent.st_mode) != 0o700):
                raise ValueError('ERP v2 event key parent is not private')
            fd = os.open(secret_path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode)
                        or info.st_uid != V2_TRUST_OWNER_UID
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or not 32 <= info.st_size <= 256):
                    raise ValueError('ERP v2 event key metadata changed')
                raw = os.read(fd, 257)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        secret = raw.decode('ascii').strip()
        if (not 32 <= len(secret) <= 256 or any(ch.isspace() for ch in secret)
                or hashlib.sha256(secret.encode('ascii')).hexdigest() != V2_EVENT_SECRET_SHA256):
            raise ValueError('ERP v2 event key differs from source pin')
        old_info = old_path.lstat()
        new_info = ledger.path().stat()
        if (not stat.S_ISREG(old_info.st_mode)
                or old_info.st_uid != V2_TRUST_OWNER_UID
                or stat.S_IMODE(old_info.st_mode) != 0o600
                or (old_info.st_dev, old_info.st_ino) == (new_info.st_dev, new_info.st_ino)):
            raise ValueError('ERP v2 event ledger is not isolated from old primary')
        with sqlite3.connect(old_path.as_uri() + '?mode=ro', uri=True, timeout=2) as old:
            old.execute('PRAGMA query_only=ON')
            old.execute('BEGIN')
            tables = {row[0] for row in old.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if not {'governance_agent', 'governance_inbox', 'governance_invocation'} <= tables:
                raise ValueError('Old primary project inventory is unavailable')
            for table in ('governance_agent', 'governance_inbox', 'governance_invocation'):
                column = 'erp_project'
                if old.execute(f'SELECT 1 FROM {table} WHERE {column}=? LIMIT 1',
                               (V2_EVENT_PROJECT_ID,)).fetchone():
                    raise ValueError('ERP v2 project is visible to old primary')
    except (OSError, UnicodeError, ValueError, sqlite3.Error):
        raise HTTPException(503, 'Approved ERP v2 event route is unavailable') from None
    return {'project_id': V2_EVENT_PROJECT_ID, 'owner_id': V2_EVENT_OWNER_ID,
            'target_id': V2_TARGET_ID, 'secret': secret}


class GatewayProofV2Input(BaseModel):
    model_config = ConfigDict(extra='forbid')
    protocol_version: Literal[2]
    scope: dict
    scope_digest: str = Field(pattern=r'^[a-f0-9]{64}$')


class GatewayAdmissionV2Input(BaseModel):
    model_config = ConfigDict(extra='forbid')
    protocol_version: Literal[2]
    scope: dict
    preflight_proof: dict
    submission_proof: dict
    preflight_offer: dict
    submission_offer: dict



async def _erp_project(project: str, config: dict) -> dict:
    """Apply the same live Project and assignment gate as the primary Core."""
    from open_webui.utils.agentic_governance import PROJECT_ID
    from open_webui.utils.agentic_erp_runtime import governed_client as ERPClient
    from open_webui.utils.agentic_erp_channel import ERPReadUnavailable
    from open_webui.utils.agentic_preclaim_recovery import PreclaimERPUnavailable
    from open_webui.utils.agentic_project_policy import (
        REQUIRED_PROJECT_MANAGER, project_status_allowed,
        project_eligibility_reason,
    )

    if not PROJECT_ID.fullmatch(project):
        raise HTTPException(400, "Invalid ERP Project ID")
    erp = ERPClient(config["erp_token_file"])
    try:
        item = await erp.get("Project", project)
        if not project_status_allowed(item, project_id=project):
            raise HTTPException(409, "ERP Project is on hold, closed, or not active")
        if item.get("custom_agentic_governance_enabled") not in (1, True, "1"):
            raise HTTPException(403, "ERP Project is not opted into Agentic Governance")
        if item.get('custom_ai_project_manager_task_automation_enabled') not in (1, True, '1'):
            raise HTTPException(403, 'ERP Project AI Project Manager Task Automation checkbox is disabled')
        assignment = await erp.request(
            "GET", "/api/method/frappe.client.get_value",
            params={"doctype": "Project", "filters": project, "fieldname": "_assign"},
        )
        payload = assignment.get("message") or {}
        todos = [
            row
            async for row in erp.rows(
                "ToDo",
                ["name", "allocated_to", "reference_type", "reference_name", "status"],
                [
                    ["reference_type", "=", "Project"],
                    ["reference_name", "=", project],
                    ["allocated_to", "=", REQUIRED_PROJECT_MANAGER],
                    ["status", "=", "Open"],
                ],
            )
        ]
        reason = project_eligibility_reason(
            item, payload.get("_assign"), todos, project_id=project,
        )
        if reason:
            raise HTTPException(403, reason)
        return item
    except HTTPException:
        raise
    except ERPReadUnavailable as error:
        raise PreclaimERPUnavailable(error) from None
    except Exception as error:
        raise HTTPException(
            503, _erp_failure(error, "ERP Project status or assignment could not be verified")
        ) from None
    finally:
        await erp.client.aclose()


async def _gate(project_id, config):
    from open_webui.utils.agentic_project_policy import REQUIRED_PROJECT_MANAGER

    item = await _erp_project(project_id, config)
    return item, {
        'enabled': True,
        'pm_task_automation_enabled': True,
        'project_status': item['status'],
        'assigned_user': REQUIRED_PROJECT_MANAGER,
        'revision': str(item['modified']),
    }


def _erp_failure(error, context):
    from open_webui.utils.erp_status_write import ERPResponseError, ERPStateChanged

    if isinstance(error, (ERPResponseError, ERPStateChanged)):
        return context + ': ' + str(error)[:700]
    return context + ' (' + type(error).__name__ + ')'


def _spawn(app, coroutine):
    """Retain the one original test task until its durable receipt is settled."""
    tasks = getattr(app.state, 'agentic_execution_tasks', None)
    if tasks is None:
        tasks = set()
        app.state.agentic_execution_tasks = tasks
    task = asyncio.create_task(coroutine)
    tasks.add(task)

    def completed(done):
        tasks.discard(done)
        if done.cancelled():
            return
        error = done.exception()
        if error is not None:
            log.error('Original gateway action remains pending: %s', type(error).__name__)

    task.add_done_callback(completed)
    return task


def v2_public_trust():
    """Return only the fixed target identity and verification key to Core callers."""
    trust = _v2_route_trust()
    return {'target_id': trust['target_id'], 'public_key': trust['public_key']}


def verified_original_receipt_v2(value):
    """Read and authenticate the exact saved v2 receipt inside Core."""
    from open_webui.utils import agentic_gateway_sessions as gateway

    trust = _v2_route_trust()
    return gateway.original_receipt_v2(
        value, public_key=trust['public_key'],
        route_target_id=trust['target_id'],
        route_edge_secret=trust['edge_secret'], config=_config(),
    )


async def _gateway_v2_controller(operation, body):
    from open_webui.utils.agentic_bridge import ERPBridge, digest
    from open_webui.utils import agentic_gateway_sessions as gateway
    from open_webui.utils.agentic_gateway_operations import registry
    from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable

    trust = _v2_route_trust()
    config = _config()
    value = body.model_dump()
    if operation == 'receipt':
        try:
            return gateway.original_receipt_v2(
                value, public_key=trust['public_key'],
                route_target_id=trust['target_id'],
                route_edge_secret=trust['edge_secret'], config=config,
            )
        except (CapabilityUnavailable, ValueError, KeyError, TypeError):
            raise HTTPException(409, 'Exact original signed owner route receipt is unavailable') from None
    if operation == 'proof' and value['scope_digest'] != digest(value['scope']):
        raise HTTPException(409, 'Gateway scope fingerprint does not match')
    bridge = ERPBridge(config)
    try:
        operations = registry(value['scope'].get('role'))
        kwargs = dict(
            bridge=bridge, project_gate=_gate, config=config, registry=operations,
            route_signer=trust['signer'], route_target_id=trust['target_id'],
            route_edge_secret=trust['edge_secret'],
        )
        if operation == 'proof':
            return await gateway.proof_v2(value['scope'], **kwargs)
        return await gateway.admit_v2(value, **kwargs)
    except CapabilityUnavailable as error:
        if operation == 'proof':
            from open_webui.utils.agentic_relay_scope import gateway_proof_failure_detail
            raise HTTPException(424, gateway_proof_failure_detail(error)) from None
        raise HTTPException(424, str(error)) from None
    except HTTPException:
        raise
    except (ValueError, KeyError, TypeError):
        raise HTTPException(409, 'Signed owner route or native authority changed') from None
    except Exception as error:
        raise HTTPException(409, _erp_failure(error, 'Owner route validation failed')) from None
    finally:
        await bridge.close()


def _signed_v2_event_ack(body: dict, binding: dict, secret: str, *, duplicate: bool) -> dict:
    """Sign the same exact durable event receipt for POST and read-only recovery."""
    from open_webui.utils.agentic_bridge import canonical, digest

    ack = {
        'event_id': body['event_id'], 'durable': True, 'duplicate': duplicate,
        'project_id': binding['project_id'], 'owner_id': binding['owner_id'],
        'target_id': binding['target_id'], 'route_epoch': binding['route_epoch'],
        'body_sha256': digest(body), 'route_binding_sha256': digest(binding),
    }
    ack['receipt_hmac_sha256'] = hmac.new(
        secret.encode('ascii'),
        b'agov-erp-event-ack-v2\n' + canonical(ack).encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()
    return ack


@router.post('/events/v2', tags=['Agentic ERP route'], status_code=202)
async def receive_erp_event_v2(request: Request):
    """Persist an exact signed ERP event under the current owner-route canary permit.

    Enrollment atomically binds its first native opt-in event after matching the
    signed transition and fresh native baseline. Execution binds only the first
    exact adopted Task Start. An absent, expired or changed permit holds new
    intent. Original same-ID acknowledgements remain recoverable without replay.
    """
    from open_webui.utils import agentic_governance as ledger
    from open_webui.utils.agentic_bridge import canonical, digest, verify_event

    from open_webui.owner_route_only import require_private_worker_boundary

    # A stale old-service PID or a different ledger mount cannot accept new
    # intent, even if the source-pinned pathname still looks empty.
    try:
        trust = require_private_worker_boundary()
    except RuntimeError:
        raise HTTPException(503, 'Approved ERP v2 event route is unavailable') from None
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 200_000:
            raise HTTPException(413, 'ERP v2 event exceeds the existing inbox limit')

    def unique_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError('ERP v2 event has duplicate JSON fields')
        return result

    try:
        body = json.loads(raw, object_pairs_hook=unique_pairs,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
        if (not isinstance(body, dict)
                or set(body) != {'schema_version', 'type', 'project', 'task',
                                 'revision', 'payload', 'source_modified',
                                 'route_binding', 'event_id'}
                or type(body['schema_version']) is not int or body['schema_version'] != 1
                or body['type'] not in {'project.changed', 'project.control',
                                        'task.ready', 'backlog.ready', 'result.recorded'}
                or body['project'] != trust['project_id']
                or not isinstance(body['task'], str) or len(body['task']) > 70
                or not isinstance(body['revision'], str) or not 1 <= len(body['revision']) <= 100
                or not isinstance(body['source_modified'], str)
                or not 1 <= len(body['source_modified']) <= 100
                or not isinstance(body['payload'], dict) or len(body['payload']) > 50
                or not isinstance(body['event_id'], str)):
            raise ValueError('Exact ERP v2 event body required')
        binding = body['route_binding']
        base = {key: body[key] for key in ('schema_version', 'type', 'project',
                                           'task', 'revision', 'payload', 'source_modified')}
        if (not isinstance(binding, dict)
                or set(binding) != {'protocol_version', 'project_id', 'owner_id',
                                    'target_id', 'route_epoch', 'event_body_sha256'}
                or type(binding['protocol_version']) is not int
                or binding['protocol_version'] != 2
                or binding['project_id'] != trust['project_id']
                or binding['owner_id'] != trust['owner_id']
                or binding['target_id'] != trust['target_id']
                or type(binding['route_epoch']) is not int or binding['route_epoch'] < 1
                or binding['event_body_sha256'] != digest(base)
                or body['event_id'] != 'erp-' + digest({key: value for key, value in body.items()
                                                       if key != 'event_id'})
                or len(canonical(body).encode('utf-8')) > 200_000):
            raise ValueError('ERP v2 event route or immutable body differs')
        verify_event(body, dict(request.headers), trust['secret'])
        # A retained same-ID receipt is observable even after permit expiry or
        # phase replacement. New IDs require native GET readbacks before pinning.
        with ledger.connect() as db:
            prior = db.execute('SELECT 1 FROM governance_inbox WHERE event_id=?',
                               (body['event_id'],)).fetchone()
        if prior is not None:
            _, created = ledger.receive_v2_event(body)
        else:
            from open_webui.utils import agentic_canary_policy as canary
            from open_webui.utils.agentic_bridge import ERPBridge
            config = _config()
            bridge = ERPBridge(config)
            try:
                async with canary.ingress_readback(
                        body, bridge=bridge, project_gate=_gate, config=config):
                    _, created = ledger.receive_v2_event(body)
            finally:
                await bridge.close()
        if created:
            app = getattr(request, 'app', None)
            worker = getattr(getattr(app, 'state', None), 'owner_route_worker', None)
            if worker is not None:
                worker.wake()
    except HTTPException:
        raise
    except (ValueError, KeyError, TypeError) as error:
        from open_webui.utils.agentic_canary_policy import CanaryHeld
        if isinstance(error, CanaryHeld):
            raise HTTPException(503, {'code': error.code, 'message': 'Owner v2 canary admission is held'}) from None
        raise HTTPException(409, 'Exact signed ERP v2 event or route is unavailable') from None
    return _signed_v2_event_ack(body, binding, trust['secret'], duplicate=not created)


@router.get('/events/v2/receipt', tags=['Agentic ERP route'])
async def read_erp_event_receipt_v2(request: Request):
    """Read one exact original event receipt without repeating its POST."""
    from open_webui import owner_route_only
    from open_webui.utils import agentic_governance as ledger
    from open_webui.utils.agentic_bridge import canonical, digest

    try:
        trust = owner_route_only.require_private_worker_boundary()
    except RuntimeError:
        raise HTTPException(503, 'Approved ERP v2 event route is unavailable') from None
    pairs = list(request.query_params.multi_items())
    if (len(pairs) != 3 or {key for key, _ in pairs} != {
            'event_id', 'body_sha256', 'route_binding_sha256'}):
        raise HTTPException(409, 'Exact ERP v2 event receipt query is required')
    query = dict(pairs)
    event_id = query['event_id']
    body_hash = query['body_sha256']
    binding_hash = query['route_binding_sha256']
    if (re.fullmatch(r'erp-[a-f0-9]{64}', event_id) is None
            or re.fullmatch(r'[a-f0-9]{64}', body_hash) is None
            or re.fullmatch(r'[a-f0-9]{64}', binding_hash) is None):
        raise HTTPException(409, 'Exact ERP v2 event receipt identity is required')
    stamp = request.headers.get('x-abit-timestamp', '')
    signature = request.headers.get('x-abit-receipt-read-signature', '')
    if (request.headers.get('x-abit-event-id') != event_id
            or re.fullmatch(r'[0-9]{10}', stamp) is None
            or abs(time.time() - int(stamp)) > 300
            or re.fullmatch(r'[a-f0-9]{64}', signature) is None):
        raise HTTPException(401, 'ERP v2 event receipt read is unauthenticated')
    read_identity = {**query, 'timestamp': stamp}
    expected = hmac.new(
        trust['secret'].encode('ascii'),
        b'agov-erp-event-read-v2\n' + canonical(read_identity).encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise HTTPException(401, 'ERP v2 event receipt read is unauthenticated')
    try:
        path = ledger.path()
        with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2) as db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            row = db.execute(
                'SELECT erp_project,payload_hash,payload FROM governance_inbox WHERE event_id=?',
                (event_id,),
            ).fetchone()
    except (OSError, sqlite3.Error):
        raise HTTPException(503, 'ERP v2 original event receipt is unavailable') from None
    if row is None:
        raise HTTPException(404, 'ERP v2 original event receipt is absent')
    try:
        body = json.loads(row['payload'])
        binding = body['route_binding']
        if (type(body) is not dict or type(binding) is not dict
                or body.get('event_id') != event_id
                or body.get('project') != trust['project_id']
                or row['erp_project'] != trust['project_id']
                or binding.get('project_id') != trust['project_id']
                or binding.get('owner_id') != trust['owner_id']
                or binding.get('target_id') != trust['target_id']
                or type(binding.get('route_epoch')) is not int
                or binding['route_epoch'] < 1
                or row['payload_hash'] != body_hash
                or digest(body) != body_hash
                or digest(binding) != binding_hash):
            raise ValueError('Original ERP v2 event receipt differs')
    except (KeyError, TypeError, ValueError):
        raise HTTPException(409, 'ERP v2 original event receipt differs') from None
    return _signed_v2_event_ack(body, binding, trust['secret'], duplicate=True)


@router.post('/gateway/v2/proof', tags=['Agentic scoped gateway'])
async def gateway_proof_v2(body: GatewayProofV2Input,
                           x_abit_erp_control: str = Header(default='')):
    _auth(x_abit_erp_control)
    return await _gateway_v2_controller('proof', body)


@router.post('/gateway/v2/admit', tags=['Agentic scoped gateway'])
async def gateway_admit_v2(body: GatewayAdmissionV2Input,
                           x_abit_erp_control: str = Header(default='')):
    _auth(x_abit_erp_control)
    return await _gateway_v2_controller('admit', body)


@router.post('/gateway/v2/receipt', tags=['Agentic scoped gateway'])
async def gateway_receipt_v2(body: GatewayAdmissionV2Input,
                             x_abit_erp_control: str = Header(default='')):
    _auth(x_abit_erp_control)
    return await _gateway_v2_controller('receipt', body)


@router.post('/gateway/v2/original-receipt', tags=['Agentic scoped gateway'])
async def gateway_original_receipt_v2(
    body: GatewayAdmissionV2Input,
    x_abit_core_receipt_read: str = Header(default=''),
):
    _receipt_read_auth(x_abit_core_receipt_read)
    try:
        return verified_original_receipt_v2(body.model_dump())
    except HTTPException:
        raise
    except (ValueError, KeyError, TypeError):
        raise HTTPException(409, 'Exact original signed owner route receipt is unavailable') from None


@router.post('/gateway/v2/call', tags=['Agentic scoped gateway'])
async def gateway_call_v2(request: Request):
    """Execute or recover one signed target-bound action under a 300 KB cap."""
    from open_webui.utils import agentic_gateway_sessions as gateway
    from open_webui.utils.agentic_gateway_operations import registry
    from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable
    from open_webui.utils.agentic_bridge import ERPBridge, digest

    trust = _v2_route_trust()
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 300_000:
            raise HTTPException(413, 'Gateway request exceeds its size limit')
    try:
        body = json.loads(raw)
        v2_auth = {
            'headers': dict(request.headers),
            'edge_secret': trust['edge_secret'],
            'public_key': trust['public_key'],
            'target_id': trust['target_id'],
        }
        gateway._bound_v2_call(body, v2_auth=v2_auth)
    except (ValueError, TypeError, KeyError):
        raise HTTPException(401, 'Authenticated signed owner route envelope is required') from None
    config = _config()

    async def original_operation():
        bridge = ERPBridge(config)
        try:
            with gateway.connect() as db:
                row = db.execute(
                    'SELECT scope_json FROM governance_gateway_session WHERE session_id=?',
                    (body['session_id'],),
                ).fetchone()
            if not row:
                raise HTTPException(403, 'This gateway job capability has not been admitted')
            scope = json.loads(row['scope_json'])
            from open_webui.utils.agentic_owner_worker import native_original_scope

            binding = body['route_binding']['binding']
            original_id = 'agov-gateway-' + digest([body['session_id'], body['call_id']])[:48]
            with native_original_scope(
                original_id, target_id=binding['target_id'],
                route_epoch=binding['route_epoch'],
            ):
                return await gateway.call(
                    body, bridge=bridge, project_gate=_gate, config=config,
                    registry=registry(scope['role']), v2_auth=v2_auth,
                )
        except CapabilityUnavailable as error:
            raise HTTPException(424, str(error)) from None
        except HTTPException:
            raise
        except Exception as error:
            raise HTTPException(
                409, _erp_failure(error, 'Gateway action rejected; reconcile original call before retry')
            ) from None
        finally:
            await bridge.close()

    if body['operation'] == 'repository.test':
        original = _spawn(request.app, original_operation())
        done, _ = await asyncio.wait({original}, timeout=20)
        if done:
            result = original.result()
        else:
            result = {
                'call_id': body['call_id'], 'state': 'uncertain',
                'result': None, 'replayed': False,
            }
    else:
        result = await original_operation()
    try:
        wire, signature = gateway.signed_action_response(
            body, request.headers.get('x-abit-gateway-time'), result,
            secret=trust['edge_secret'],
        )
    except Exception:
        raise HTTPException(
            409, 'Gateway action receipt unavailable; reconcile the original call'
        ) from None
    return Response(
        content=wire, media_type='application/json',
        headers={'X-ABIT-Gateway-Response-Signature': signature},
    )
