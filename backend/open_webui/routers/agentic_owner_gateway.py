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
import stat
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
V2_TARGET_ID = None
V2_SIGNING_KEY_FILE = None
V2_SIGNING_KEY_SHA256 = None
V2_EDGE_KEY_FILE = None
V2_EDGE_KEY_SHA256 = None
V2_TRUST_OWNER_UID = None

# This token permits only a local read of one exact saved original receipt.
# It cannot admit a session or execute a call. SHA activation stays unset.
V2_RECEIPT_READ_TOKEN_FILE = Path(
    '/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-receipt-read-token'
)
V2_RECEIPT_READ_TOKEN_SHA256 = None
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
    from open_webui.utils.agentic_bridge import ERPBridge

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
