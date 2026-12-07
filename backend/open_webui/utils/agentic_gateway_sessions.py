"""Job-bound action gateway, independent of the owner's unrelated ChatGPT apps.

Only the authenticated controller admits sessions. The authenticated MCP edge
supplies connection/session identities; tool arguments cannot supply authority.
Every new action revalidates the original native ERP packet and current lease.
An uncertain action is never automatically executed a second time.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from open_webui.utils import agentic_governance as ledger
from open_webui.utils.agentic_bridge import canonical, digest, packet_digest, same_business_context, stable_run_id
from open_webui.utils.agentic_tool_gateway import CapabilityUnavailable, _owned

BOUNDARY = 'gateway_operations_and_managed_erp'
MODE = 'governed_action_gateway'
EXCLUDED = ['owner_account_plugins']
ID = re.compile(r'[A-Za-z0-9_.:@+-]{8,160}')
HASH = re.compile(r'[a-f0-9]{64}')
MANAGED = {'source_modified', 'packet_id', 'content_sha256', 'implementation_user', 'implementation_run_id'}
SECRET_FILE = Path('/var/lib/abit-ai-agentic-gateway/edge-token')
CURRENT_DB = ContextVar('abit_gateway_ledger_path', default=None)


@contextmanager
def connect(db_path=None):
    with ledger.connect(db_path) as db:
        db.executescript('''
          CREATE TABLE IF NOT EXISTS governance_gateway_session(
            session_id TEXT PRIMARY KEY,invocation_id TEXT NOT NULL UNIQUE,
            scope_json TEXT NOT NULL,admission_json TEXT NOT NULL,
            connection_hash TEXT NOT NULL,client_session_hash TEXT,
            state TEXT NOT NULL,created_at INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS governance_gateway_call(
            session_id TEXT NOT NULL,call_id TEXT NOT NULL,request_hash TEXT NOT NULL,
            operation TEXT NOT NULL,state TEXT NOT NULL,result_json TEXT,
            created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,
            PRIMARY KEY(session_id,call_id));
          CREATE TABLE IF NOT EXISTS governance_gateway_audit(
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,session_id TEXT NOT NULL,
            kind TEXT NOT NULL,body_json TEXT NOT NULL,created_at INTEGER NOT NULL);
        ''')
        from open_webui.utils.agentic_owner_route_protocol import ensure_route_schema
        ensure_route_schema(db)
        yield db


def _event(db, session, kind, body):
    db.execute(
        'INSERT INTO governance_gateway_audit(session_id,kind,body_json,created_at) VALUES(?,?,?,?)',
        (session, kind, canonical(body), int(time.time())),
    )


def large_reference_transport(row, packet):
    """Match the original Dot handoff threshold without widening transport."""
    from open_webui.utils.agentic_executor import INLINE_WORK_PACKET_MAX_BYTES

    return (
        len(json.dumps(packet, ensure_ascii=False).encode('utf-8'))
        + len(row['context'].encode('utf-8'))
        > INLINE_WORK_PACKET_MAX_BYTES
    )


def frozen_context_required(row, packet):
    """Original large-context and private canary reads both require confirmation."""
    from open_webui.utils import agentic_canary_policy as canary
    return canary.is_private() or large_reference_transport(row, packet)


GATEWAY_WIRE_MAX_BYTES = 300_000
ADMISSION_RECEIPT_DOMAIN = b'agov-admission-receipt-v1\n'
ACTION_RESPONSE_DOMAIN = b'agov-action-response-v1\n'
ADMISSION_RECEIPT_DOMAIN_V2 = b'agov-admission-receipt-v2\n'
ACTION_RESPONSE_DOMAIN_V2 = b'agov-action-response-v2\n'
SESSION_DOMAIN_V2 = 'agov-session-v2\n'


def _gateway_response_bytes(result, *, call_id):
    """Bound the full Core reply consumed by the fixed owner edge, not only result."""
    return len(canonical({
        'call_id': call_id, 'state': 'completed',
        'result': result, 'replayed': False,
    }).encode('utf-8'))


async def preflight_large_context_read(row, packet, *, config, bridge=None, db_path=None,
                                       operation=None):
    """Prove the entire read fits its existing response bound before any intent."""
    if not frozen_context_required(row, packet):
        return None
    if (ledger.work_packet_digest(packet) != row['packet_hash']
            or json.loads(row['work_packet']) != packet):
        raise CapabilityUnavailable('The original large WorkPacket digest changed')
    if operation is None:
        from open_webui.utils.agentic_gateway_operations import registry
        operation = registry(row['target_role'])['context.read']
    if not operation.read_only or operation.preflight is not None:
        raise CapabilityUnavailable('Frozen context preflight requires the trusted read-only handler')
    active_path = CURRENT_DB.set(db_path)
    try:
        result = await operation.handler(
            {}, row=row, packet=packet, config=config, bridge=bridge,
            gateway_call_id=None, db_path=db_path,
        )
    finally:
        CURRENT_DB.reset(active_path)
    if (
        not isinstance(result, dict)
        or result.get('work_packet') != packet
        or result.get('handoff_context') != row['context']
        or result.get('invocation_id') != row['invocation_id']
        or result.get('run_id') != row['automation_run_id']
        or result.get('work_packet_digest') != packet_digest(packet)
        or result.get('work_packet_sha256') != row['packet_hash']
        or result.get('handoff_context_digest') != digest(row['context'])
        or 'read_nonce' in result
    ):
        raise CapabilityUnavailable('Full context handler did not return the exact frozen handoff')
    if _gateway_response_bytes({**result, 'read_nonce': '0' * 48}, call_id='x' * 160) > GATEWAY_WIRE_MAX_BYTES:
        raise ValueError('Frozen context read exceeds the existing bounded response limit')
    return result


def _verify_full_context_read(db, sid, read_call_id, row, packet):
    """Read the immutable, same-session full packet receipt, never a task-detail read."""
    receipt = db.execute(
        'SELECT * FROM governance_gateway_call WHERE session_id=? AND call_id=?',
        (sid, read_call_id),
    ).fetchone()
    if (not receipt or receipt['operation'] != 'context.read'
            or receipt['state'] != 'completed'
            or receipt['request_hash'] != digest({'operation': 'context.read', 'arguments': {}})):
        raise CapabilityUnavailable('The complete frozen context has not been retrieved')
    try:
        result = json.loads(receipt['result_json'])
    except (TypeError, ValueError):
        raise CapabilityUnavailable('The frozen context read receipt is invalid') from None
    if (
        not isinstance(result, dict)
        or result.get('work_packet') != packet
        or result.get('handoff_context') != row['context']
        or result.get('invocation_id') != row['invocation_id']
        or result.get('run_id') != row['automation_run_id']
        or result.get('work_packet_digest') != packet_digest(packet)
        or result.get('work_packet_sha256') != row['packet_hash']
        or result.get('handoff_context_digest') != digest(row['context'])
        or not isinstance(result.get('read_nonce'), str)
        or not re.fullmatch(r'[a-f0-9]{48}', result['read_nonce'])
    ):
        raise CapabilityUnavailable('The frozen context read does not match the exact original handoff')
    return result


def _verify_context_confirm_arguments(db, sid, args, row, packet):
    read = _verify_full_context_read(db, sid, args['read_call_id'], row, packet)
    expected = {
        'read_call_id': args['read_call_id'],
        'read_nonce': read['read_nonce'],
        'work_packet_digest': read['work_packet_digest'],
        'work_packet_sha256': read['work_packet_sha256'],
        'handoff_context_digest': read['handoff_context_digest'],
    }
    if args != expected:
        raise CapabilityUnavailable('Frozen context confirmation differs from the retrieved packet')
    return expected


def _completed_context_confirmation(db, sid, row, packet):
    receipts = db.execute(
        "SELECT * FROM governance_gateway_call WHERE session_id=? AND operation='context.confirm' "
        "AND state='completed' ORDER BY created_at,call_id",
        (sid,),
    ).fetchall()
    if len(receipts) != 1:
        raise CapabilityUnavailable('The frozen context requires one exact owner confirmation')
    for receipt in receipts:
        try:
            result = json.loads(receipt['result_json'])
        except (TypeError, ValueError):
            raise CapabilityUnavailable('The frozen context confirmation receipt is invalid') from None
        if not isinstance(result, dict) or set(result) != {
            'context_confirmed', 'read_call_id', 'read_nonce', 'work_packet_digest',
            'work_packet_sha256', 'handoff_context_digest',
        } or result['context_confirmed'] is not True:
            raise CapabilityUnavailable('The frozen context confirmation receipt is invalid')
        args = {key: value for key, value in result.items() if key != 'context_confirmed'}
        if receipt['request_hash'] != digest({'operation': 'context.confirm', 'arguments': args}):
            raise CapabilityUnavailable('The frozen context confirmation request changed')
        _verify_context_confirm_arguments(db, sid, args, row, packet)
        return result
    raise CapabilityUnavailable('The frozen context has not been confirmed by its owner')


def require_large_context_confirmation(row, packet, db_path=None):
    """Fail closed before accepting a large reference-only AGOV RESULT."""
    if not frozen_context_required(row, packet):
        return False
    if ledger.work_packet_digest(packet) != row['packet_hash']:
        raise CapabilityUnavailable('The original large WorkPacket digest changed')
    with connect(db_path) as db:
        db.execute('BEGIN')
        session = db.execute(
            'SELECT * FROM governance_gateway_session WHERE invocation_id=?',
            (row['invocation_id'],),
        ).fetchone()
        if not session or not session['client_session_hash']:
            raise CapabilityUnavailable('The original owner did not confirm the frozen context')
        scope = json.loads(session['scope_json'])
        registered = next(
            (item for item in ledger.roster(row['erp_project'], db_path)
             if item['role'] == row['target_role'] and item['agent_id'] == row['agent_id']),
            None,
        )
        if (
            not registered
            or scope.get('owner') != registered['owner_id']
            or scope.get('project_id') != row['erp_project']
            or scope.get('task_id') != row['erp_task']
            or scope.get('role') != row['target_role']
            or scope.get('agent_id') != row['agent_id']
            or scope.get('erp_user') != registered['erp_user']
            or scope.get('repository') != packet['repository']
            or scope.get('environment') != packet['environment']
            or scope.get('tool_scopes') != sorted(packet['tool_scopes'])
            or scope.get('invocation_id') != row['invocation_id']
            or scope.get('run_id') != row['automation_run_id']
            or scope.get('work_packet_digest') != packet_digest(packet)
            or not HASH.fullmatch(session['connection_hash'])
            or not HASH.fullmatch(session['client_session_hash'])
        ):
            raise CapabilityUnavailable('Frozen context confirmation belongs to another original owner')
        _completed_context_confirmation(db, session['session_id'], row, packet)
    return True


def _completed_initial_context_read(db, sid, row, packet):
    """Require one completed original full read before enumerating native pages."""
    full_hash = digest({'operation': 'context.read', 'arguments': {}})
    reads = db.execute(
        "SELECT * FROM governance_gateway_call WHERE session_id=? AND operation='context.read' "
        "AND request_hash=?", (sid, full_hash),
    ).fetchall()
    if len(reads) != 1 or reads[0]['state'] != 'completed':
        raise CapabilityUnavailable('The original frozen context read is missing or unsettled')
    if frozen_context_required(row, packet):
        return _verify_full_context_read(db, sid, reads[0]['call_id'], row, packet)
    try:
        result = json.loads(reads[0]['result_json'])
    except (TypeError, ValueError):
        raise CapabilityUnavailable('The original frozen context read receipt is invalid') from None
    if (
        not isinstance(result, dict)
        or result.get('work_packet') != packet
        or result.get('handoff_context') != row['context']
        or result.get('invocation_id') != row['invocation_id']
        or result.get('run_id') != row['automation_run_id']
        or result.get('work_packet_digest') != packet_digest(packet)
        or result.get('work_packet_sha256') != row['packet_hash']
        or result.get('handoff_context_digest') != digest(row['context'])
        or 'read_nonce' in result
    ):
        raise CapabilityUnavailable('The original frozen context read changed')
    return result


def require_paged_backlog_observation(row, packet, db_path=None):
    """Planning result needs all exact owner-read page receipts, not model assertion."""
    descriptor = packet.get('project_backlog') or {}
    if (descriptor.get('schema_version') != 2
            or row['target_role'] not in {'solution_architect', 'project_manager'}):
        return False
    from open_webui.utils.agentic_bridge import validate_paged_backlog_descriptor
    from open_webui.utils.agentic_planning import verify_paged_backlog_pages

    if ledger.work_packet_digest(packet) != row['packet_hash']:
        raise CapabilityUnavailable('The original paged WorkPacket digest changed')
    validate_paged_backlog_descriptor(
        descriptor, row['erp_project'], row['erp_task'], row['target_role'],
        project_revision=packet['project_revision'], task_revision=packet['task_revision'],
        execution_policy=packet['project_execution_policy'],
    )
    if descriptor['page_count'] > 220:
        raise CapabilityUnavailable('Paged backlog exceeds the original gateway operation budget')
    with connect(db_path) as db:
        db.execute('BEGIN')
        session = db.execute(
            'SELECT * FROM governance_gateway_session WHERE invocation_id=?',
            (row['invocation_id'],),
        ).fetchone()
        if not session or session['state'] != 'admitted' or not session['client_session_hash']:
            raise CapabilityUnavailable('Original owner has not retrieved the paged backlog')
        try:
            scope = json.loads(session['scope_json'])
            admission = json.loads(session['admission_json'])
        except (TypeError, ValueError):
            raise CapabilityUnavailable('Original paged backlog admission is invalid') from None
        registered = next(
            (item for item in ledger.roster(row['erp_project'], db_path)
             if item['role'] == row['target_role'] and item['agent_id'] == row['agent_id']),
            None,
        )
        if (
            not registered
            or admission.get('scope') != scope
            or scope.get('owner') != registered['owner_id']
            or scope.get('project_id') != row['erp_project']
            or scope.get('task_id') != row['erp_task']
            or scope.get('role') != row['target_role']
            or scope.get('agent_id') != row['agent_id']
            or scope.get('erp_user') != registered['erp_user']
            or scope.get('repository') != packet['repository']
            or scope.get('environment') != packet['environment']
            or scope.get('tool_scopes') != sorted(packet['tool_scopes'])
            or scope.get('invocation_id') != row['invocation_id']
            or scope.get('run_id') != row['automation_run_id']
            or scope.get('work_packet_digest') != packet_digest(packet)
            or not HASH.fullmatch(session['connection_hash'])
            or not HASH.fullmatch(session['client_session_hash'])
        ):
            raise CapabilityUnavailable('Paged backlog observation belongs to another owner')
        sid = session['session_id']
        _completed_initial_context_read(db, sid, row, packet)
        if frozen_context_required(row, packet):
            _completed_context_confirmation(db, sid, row, packet)
        receipts = db.execute(
            "SELECT * FROM governance_gateway_call WHERE session_id=? "
            "AND operation='context.backlog_page'", (sid,),
        ).fetchall()
        if len(receipts) != descriptor['page_count']:
            raise CapabilityUnavailable('Planning owner did not retrieve every Project backlog page')
        pages = []
        offsets = set()
        for receipt in receipts:
            if receipt['state'] != 'completed':
                raise CapabilityUnavailable('An original Project backlog page read is unsettled')
            try:
                page = json.loads(receipt['result_json'])
            except (TypeError, ValueError):
                raise CapabilityUnavailable('An original Project backlog page receipt is invalid') from None
            if not isinstance(page, dict) or type(page.get('offset')) is not int:
                raise CapabilityUnavailable('An original Project backlog page receipt is invalid')
            offset = page['offset']
            if (offset in offsets or receipt['request_hash'] != digest({
                    'operation': 'context.backlog_page',
                    'arguments': {'offset': offset,
                                  'expected_capture_id': descriptor['capture_id']},
            })):
                raise CapabilityUnavailable('Original Project backlog page identity changed')
            offsets.add(offset)
            pages.append(page)
        pages.sort(key=lambda value: value['offset'])
        try:
            verify_paged_backlog_pages(descriptor, pages)
        except (KeyError, TypeError, ValueError) as error:
            raise CapabilityUnavailable('Original Project backlog page set is incomplete or changed') from error
    return True


def edge_secret():
    """One fixed server-owned transport key, never a model-selected path."""
    try:
        from open_webui.utils.agentic_tool_gateway import _open_dir

        fd = _open_dir(SECRET_FILE.parent)
        try:
            key = os.open(SECRET_FILE.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                info = os.fstat(key)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 256 or info.st_mode & 0o027:
                    raise CapabilityUnavailable('Gateway transport credential permissions are not protected')
                value = os.read(key, 257).decode('ascii').strip()
            finally:
                os.close(key)
        finally:
            os.close(fd)
        if len(value) < 32:
            raise CapabilityUnavailable('Gateway transport credential is unavailable')
        return value
    except (OSError, UnicodeError):
        raise CapabilityUnavailable('Gateway transport credential is unavailable') from None


def admission_receipt_mac(unsigned_receipt, *, secret=None):
    """Sign exact Core admission fields without exposing the transport key to Relay."""
    return hmac.new(
        (edge_secret() if secret is None else secret).encode(),
        (ADMISSION_RECEIPT_DOMAIN if secret is None else ADMISSION_RECEIPT_DOMAIN_V2)
        + canonical(unsigned_receipt).encode(),
        hashlib.sha256,
    ).hexdigest()


def signed_action_response(body, stamp, result, *, secret=None):
    """Return one bounded wire body and a MAC bound to its original edge request."""
    if (
        not isinstance(stamp, str) or not re.fullmatch(r'[0-9]{10}', stamp)
        or not isinstance(result, dict)
        or set(result) != {'call_id', 'state', 'result', 'replayed'}
        or result['call_id'] != body.get('call_id')
        or result['state'] not in {'completed', 'uncertain'}
        or type(result['replayed']) is not bool
    ):
        raise ValueError('Gateway action receipt is invalid')
    wire = canonical(result).encode('utf-8')
    if len(wire) > GATEWAY_WIRE_MAX_BYTES:
        raise ValueError('Gateway action receipt exceeds its bounded response limit')
    material = (
        (ACTION_RESPONSE_DOMAIN if secret is None else ACTION_RESPONSE_DOMAIN_V2)
        + stamp.encode('ascii') + b'\n'
        + canonical(body).encode('utf-8') + b'\n' + wire
    )
    signature = hmac.new((edge_secret() if secret is None else secret).encode(), material, hashlib.sha256).hexdigest()
    return wire, signature


def session_id(scope, *, secret=None):
    # A narrow, opaque job capability, not a public digest or ERP credential.
    # Only the admitted owner connection can bind/use it, and only while this
    # original invocation retains current native authority and its lease.
    key = edge_secret() if secret is None else secret
    if not isinstance(key, str) or len(key) < 32:
        raise CapabilityUnavailable('Target-specific gateway session key is unavailable')
    domain = 'agov-session\n' if secret is None else SESSION_DOMAIN_V2
    return (
        'agws_'
        + hmac.new(key.encode(), (domain + canonical(scope)).encode(), hashlib.sha256).hexdigest()[
            :48
        ]
    )


def edge_headers(body, secret, *, now=None):
    """HMAC is created only at the OAuth edge, never from a model tool argument."""
    if not isinstance(secret, str) or len(secret) < 32:
        raise CapabilityUnavailable('Authenticated gateway edge is not configured')
    stamp = str(int(time.time()) if now is None else int(now))
    signature = hmac.new(secret.encode(), (stamp + '\n' + canonical(body)).encode(), hashlib.sha256).hexdigest()
    return {'X-ABIT-Gateway-Time': stamp, 'X-ABIT-Gateway-Signature': signature}


def verify_edge(body, headers, secret, *, now=None):
    normalized = {k.lower(): v for k, v in headers.items()}
    stamp = str(normalized.get('x-abit-gateway-time', ''))
    if not re.fullmatch(r'[0-9]{10}', stamp) or abs(int(time.time() if now is None else now) - int(stamp)) > 30:
        raise ValueError('Gateway edge signature expired')
    expected = edge_headers(body, secret, now=int(stamp))['X-ABIT-Gateway-Signature']
    if not hmac.compare_digest(str(normalized.get('x-abit-gateway-signature', '')), expected):
        raise ValueError('Gateway edge authentication failed')
    if not isinstance(body, dict) or set(body) != {
        'connection_hash',
        'client_session_hash',
        'session_id',
        'call_id',
        'operation',
        'arguments',
    }:
        raise ValueError('Unsupported gateway edge envelope')
    for key in ('connection_hash', 'client_session_hash'):
        if not isinstance(body[key], str) or not HASH.fullmatch(body[key]):
            raise ValueError('Gateway requires authenticated connection and conversation identities')
    if any(not isinstance(body[k], str) or not ID.fullmatch(body[k]) for k in ('session_id', 'call_id')):
        raise ValueError('Invalid gateway session or idempotency reference')
    if not isinstance(body['arguments'], dict) or len(canonical(body).encode()) > 300_000:
        raise ValueError('Gateway request exceeds its structured boundary')
    return body


def _profile(config, scope):
    profile = (config.get('agentic_action_gateway') or {}).get('owners', {}).get(scope['owner'])
    if not isinstance(profile, dict) or profile.get('account_id') != scope['account_id']:
        raise CapabilityUnavailable('The existing owner/account has no authenticated action gateway profile')
    connection = profile.get('mcp_connection_hash')
    if not isinstance(connection, str) or not HASH.fullmatch(connection):
        raise CapabilityUnavailable('The existing MCP connection has not been verified for this owner')
    if profile.get('dot_id') != scope['dot_id']:
        raise CapabilityUnavailable('The action gateway is not linked to the registered abitdot')
    return profile


async def _authority(scope, *, bridge, project_gate, config, db_path=None, admitted=False):
    """No identity, repository, role, environment or grants come from tool input."""
    row = ledger.find(scope.get('invocation_id', ''), db_path, include_private=True)
    if not row:
        raise ValueError('Gateway invocation is not registered')
    registered = next(
        (
            x
            for x in ledger.roster(row['erp_project'], db_path)
            if x['agent_id'] == row['agent_id'] and x['role'] == row['target_role']
        ),
        None,
    )
    if not registered or registered['owner_id'] != scope.get('owner'):
        raise ValueError('Gateway invocation belongs to a different registered owner')
    if row['state'] not in ({'running'} if admitted else {'queued', 'running'}):
        raise ValueError('Gateway invocation is not eligible for admission or work')
    _, gate = await project_gate(row['erp_project'], config)
    if (
        gate.get('enabled') is not True
        or gate.get('pm_task_automation_enabled') is not True
        or gate.get('assigned_user') != 'ai-projects@abitcons.com'
        or gate.get('project_status') not in {'Open', 'Active', 'In Progress'}
    ):
        raise ValueError('ERP Project no longer authorizes governed actions')
    current = await bridge.packet(
        row['erp_project'], row['erp_task'], row['target_role'], row['agent_id'], row['task_revision']
    )
    original = json.loads(row['work_packet'])
    if not same_business_context(original, current, MANAGED):
        raise ValueError('ERP work packet changed before the gateway operation')
    from open_webui.utils.abitdot_primary import dot_primary_key

    expected = {
        'owner': registered['owner_id'],
        'account_id': scope.get('account_id'),
        'dot_id': scope.get('dot_id'),
        'project_id': row['erp_project'],
        'task_id': row['erp_task'],
        'role': row['target_role'],
        'agent_id': row['agent_id'],
        'erp_user': registered['erp_user'],
        'repository': original['repository'],
        'environment': original['environment'],
        'tool_scopes': sorted(original['tool_scopes']),
        'work_packet_digest': packet_digest(original),
        'invocation_id': row['invocation_id'],
        'run_id': stable_run_id(row['invocation_id']),
        'job_id': 'aibit_'
        + hashlib.sha256(
            (
                'primary:'
                + dot_primary_key(registered['owner_id'], row['agent_id'], stable_run_id(row['invocation_id']))
            ).encode()
        ).hexdigest()[:48],
    }
    if scope != expected:
        raise ValueError('Gateway scope differs from the original server-owned work packet')
    from open_webui.utils import agentic_canary_policy as canary
    canary.check_gateway(row, original)
    _profile(config, expected)
    boundary = await bridge.gateway_boundary(expected)
    if not isinstance(boundary, dict) or boundary != {
        'schema_version': 1,
        'project_id': expected['project_id'],
        'task_id': expected['task_id'],
        'role': expected['role'],
        'agent_id': expected['agent_id'],
        'boundary': BOUNDARY,
        'managed_resource_guards': True,
        'pre_filesystem_file_guard': True,
        'ordinary_owner_plugins_fenced': False,
    }:
        raise CapabilityUnavailable('ERP has not verified its actual loaded managed-resource guards')
    if admitted:
        from open_webui.utils.agentic_maintenance import require_active, path as maintenance_path

        require_active(
            'governed', row['invocation_id'], db_path=maintenance_path(Path(db_path).parent) if db_path else None
        )
        with connect(db_path) as db:
            live = _owned(db, row['invocation_id'])
        if live['automation_run_id'] != expected['run_id'] or live['lease_token'] != row['lease_token']:
            raise ValueError('Gateway action lost its original execution lease')
    return row, original


async def proof(scope, *, bridge, project_gate, config, registry, db_path=None,
                session_secret=None):
    """Read-only capability negotiation. It does not admit a session or run."""
    authority = await _authority(
        scope, bridge=bridge, project_gate=project_gate, config=config, db_path=db_path)
    from open_webui.utils import agentic_canary_policy as canary
    permit = canary.check_gateway(*authority, registry=registry) if canary.is_private() else None
    if session_secret is None:
        from open_webui.utils.agentic_owner_route_protocol import pinned_invocation_route
        with connect(db_path) as db:
            if pinned_invocation_route(db, scope['invocation_id']) is not None:
                raise ValueError('Owner-routed invocation requires a signed v2 proof')
    if not registry or any(not isinstance(x, Operation) for x in registry.values()):
        raise CapabilityUnavailable('No real gateway operation registry is installed')
    supported = {x.capability for x in registry.values()}
    if not set(scope['tool_scopes']) <= supported:
        raise CapabilityUnavailable('The packet requires an unsupported gateway capability')
    now = int(time.time())
    return {
        'protocol_version': 1,
        'scope': scope,
        'scope_digest': digest(scope),
        'enforced': True,
        'read_only': True,
        'default_deny': True,
        'enforcement_mode': MODE,
        'enforcement_boundary': BOUNDARY,
        'excluded_surfaces': EXCLUDED.copy(),
        'gateway_session_id': session_id(scope) if session_secret is None else session_id(scope, secret=session_secret),
        'enforced_tool_scopes': scope['tool_scopes'],
        'external_write_allowlist': sorted(
            {x.capability for name, x in registry.items()
             if not x.read_only and x.capability in scope['tool_scopes']
             and (permit is None or name in canary.READ_OPERATIONS)}
        ),
        'proof_id': 'agwp_' + secrets.token_hex(24),
        'issued_at': now,
        'expires_at': now + 60,
    }


async def admit(value, *, bridge, project_gate, config, registry, db_path=None,
                route_signer=None, route_target_id=None, route_expected_epoch=None,
                session_secret=None):
    """Authenticated relay only, after final ERP/lease checks and before Send."""
    from open_webui.utils.agentic_relay_scope import _proof

    if (
        not isinstance(value, dict)
        or set(value) != {'protocol_version', 'scope', 'preflight_proof', 'submission_proof'}
        or type(value['protocol_version']) is not int
        or value['protocol_version'] != 1
    ):
        raise ValueError('Invalid gateway admission envelope')
    scope = value['scope']
    # The initial proof is historical, not later submission authority.
    initial = value['preflight_proof']
    _proof(initial, scope, now=int(time.time()), fresh=False)
    final = _proof(value['submission_proof'], scope, now=int(time.time()), fresh=False)
    if final['expires_at'] <= int(time.time()):
        raise ValueError('Gateway proof expired while preparing the original browser submission')
    expected_sid = session_id(scope) if session_secret is None else session_id(scope, secret=session_secret)
    if initial['gateway_session_id'] != final['gateway_session_id'] or final['gateway_session_id'] != expected_sid:
        raise ValueError('Gateway session changed between preflight and submission')
    authority = await _authority(
        scope, bridge=bridge, project_gate=project_gate, config=config, db_path=db_path, admitted=True)
    from open_webui.utils import agentic_canary_policy as canary
    permit = canary.check_gateway(*authority, registry=registry) if canary.is_private() else None
    if permit is not None and any(proof.get('external_write_allowlist') != []
                                  for proof in (initial, final)):
        raise canary.CanaryHeld('canary_admission_has_write_allowance')
    if final['expires_at'] <= int(time.time()):
        raise ValueError('Gateway proof expired during native admission checks; no browser submission')
    # Re-check installed capabilities; a formerly available adapter can be revoked.
    if not set(scope['tool_scopes']) <= {v.capability for v in registry.values()}:
        raise CapabilityUnavailable('Gateway operation registry changed before admission')
    profile = _profile(config, scope)
    sid = expected_sid
    admission = canonical(value)
    from open_webui.utils.agentic_owner_route_protocol import (
        key_sha256, pinned_invocation_route, pin_admission_in_transaction,
        pinned_admission_route, verify_admission_route,
    )

    wants_v2 = (route_signer is not None or route_target_id is not None
                or route_expected_epoch is not None)
    if wants_v2 and (
        route_signer is None or route_target_id is None
        or type(route_expected_epoch) is not int or route_expected_epoch < 1
        or not isinstance(session_secret, str) or len(session_secret) < 32
    ):
        raise ValueError('Exact Core route signer, epoch, target and edge key are required')
    if not wants_v2 and session_secret is not None:
        raise ValueError('Target-specific session key requires a signed owner route')
    route = None
    with connect(db_path) as db:
        db.execute('BEGIN IMMEDIATE')
        old = db.execute('SELECT * FROM governance_gateway_session WHERE session_id=?', (sid,)).fetchone()
        if old:
            if old['admission_json'] != admission or old['connection_hash'] != profile['mcp_connection_hash']:
                raise ValueError('Original Dot gateway admission is immutable; no executor handoff is permitted')
            # The old original keeps its v1/v2 protocol and pinned target even
            # if a route registry epoch changes after admission.
            route = pinned_admission_route(db, sid)
            if (route is None) == wants_v2:
                raise ValueError('Original gateway protocol cannot be changed')
        else:
            invocation_route = pinned_invocation_route(db, scope['invocation_id'])
            if (invocation_route is None) == wants_v2:
                raise ValueError('Original invocation route protocol cannot be changed')
            if wants_v2 and (
                invocation_route['owner'] != scope['owner']
                or invocation_route['connection_hash'] != profile['mcp_connection_hash']
                or invocation_route['target_id'] != route_target_id
                or invocation_route['route_epoch'] != route_expected_epoch
                or invocation_route['key_sha256'] != key_sha256(route_signer.public_key())
            ):
                raise ValueError('Signed owner route differs from invocation cutover pin')
            _owned(db, scope['invocation_id'])
            db.execute(
                'INSERT INTO governance_gateway_session VALUES(?,?,?,?,?,NULL,?,?)',
                (
                    sid,
                    scope['invocation_id'],
                    canonical(scope),
                    admission,
                    profile['mcp_connection_hash'],
                    'admitted',
                    int(time.time()),
                ),
            )
            if wants_v2:
                route = pin_admission_in_transaction(
                    db, owner=scope['owner'],
                    connection_hash=profile['mcp_connection_hash'],
                    session_id=sid, scope_digest=digest(scope),
                    admission_digest=digest(value),
                    target_id=route_target_id, private_key=route_signer,
                    expected_epoch=route_expected_epoch,
                )
            _event(db, sid, 'admitted', {
                'scope_digest': digest(scope), 'job_id': scope['job_id'],
                **({'route_epoch': route['binding']['route_epoch']} if route else {}),
            })
        if route is not None:
            verify_admission_route(
                route, public_key=route_signer.public_key(),
                owner=scope['owner'], connection_hash=profile['mcp_connection_hash'],
                session_id=sid, target_id=route_target_id,
                scope_digest=digest(scope), admission_digest=digest(value),
                max_issued_at=int(time.time()) + 5,
            )
        db.commit()
    result = receipt(value, secret=session_secret) if session_secret is not None else receipt(value)
    return {**result, 'route_binding': route} if route is not None else result


def receipt(value, *, secret=None):
    scope, initial, final = value['scope'], value['preflight_proof'], value['submission_proof']
    unsigned = {
        'protocol_version': 1,
        'owner': scope['owner'],
        'account_id': scope['account_id'],
        'job_id': scope['job_id'],
        'invocation_id': scope['invocation_id'],
        'run_id': scope['run_id'],
        'work_packet_digest': scope['work_packet_digest'],
        'scope_digest': digest(scope),
        'preflight_proof_sha256': digest(initial),
        'submission_proof_sha256': digest(final),
        'proof_id': final['proof_id'],
        'gateway_session_id': final['gateway_session_id'],
        'enforcement_mode': MODE,
        'enforcement_boundary': BOUNDARY,
        'excluded_surfaces': EXCLUDED.copy(),
        'accepted': True,
    }
    return {**unsigned, 'receipt_hmac_sha256': (admission_receipt_mac(unsigned, secret=secret)
                                              if secret is not None else admission_receipt_mac(unsigned))}


def original_receipt(value, db_path=None, *, session_secret=None):
    """Read the exact accepted original after expiry/Stop; never re-admit it."""
    if not isinstance(value, dict) or not isinstance(value.get('scope'), dict):
        raise ValueError('Invalid original gateway reference')
    from open_webui.utils.agentic_owner_route_protocol import pinned_admission_route

    with connect(db_path) as db:
        row = db.execute(
            'SELECT session_id,admission_json FROM governance_gateway_session WHERE invocation_id=?',
            (value['scope'].get('invocation_id'),),
        ).fetchone()
        if not row or row['admission_json'] != canonical(value):
            raise ValueError('No exact original gateway admission receipt exists')
        route = pinned_admission_route(db, row['session_id'])
    if (route is None) != (session_secret is None):
        raise ValueError('Original gateway protocol cannot be changed')
    result = receipt(value, secret=session_secret) if session_secret is not None else receipt(value)
    return {**result, 'route_binding': route} if route is not None else result


async def proof_v2(scope, *, bridge, project_gate, config, registry,
                   route_signer, route_target_id, route_edge_secret, db_path=None):
    """Return one signed owner/target/epoch offer with a normal scoped proof."""
    from open_webui.utils.agentic_owner_route_protocol import sign_route_offer

    if (route_signer is None or route_target_id is None
            or not isinstance(route_edge_secret, str) or len(route_edge_secret) < 32):
        raise ValueError('Pinned v2 route signer, target and edge key are unavailable')
    original = await proof(
        scope, bridge=bridge, project_gate=project_gate, config=config,
        registry=registry, db_path=db_path, session_secret=route_edge_secret,
    )
    profile = _profile(config, scope)
    with connect(db_path) as db:
        db.execute('BEGIN')
        offer = sign_route_offer(
            db, proof=original, connection_hash=profile['mcp_connection_hash'],
            target_id=route_target_id, private_key=route_signer,
        )
    return {'protocol_version': 2, 'proof': original, 'route_offer': offer}


def _v2_admission_parts(value, *, public_key, connection_hash,
                        route_target_id, fresh):
    from open_webui.utils.agentic_owner_route_protocol import verify_route_offer

    if (not isinstance(value, dict) or set(value) != {
        'protocol_version', 'scope', 'preflight_proof', 'submission_proof',
        'preflight_offer', 'submission_offer',
    } or value['protocol_version'] != 2 or not isinstance(value['scope'], dict)):
        raise ValueError('Exact v2 gateway admission envelope required')
    scope = value['scope']
    first = verify_route_offer(
        value['preflight_offer'], proof=value['preflight_proof'],
        public_key=public_key, owner=scope['owner'],
        connection_hash=connection_hash, target_id=route_target_id,
        fresh=False,
    )
    final = verify_route_offer(
        value['submission_offer'], proof=value['submission_proof'],
        public_key=public_key, owner=scope['owner'],
        connection_hash=connection_hash, target_id=route_target_id,
        fresh=fresh,
    )
    for key in ('owner', 'connection_hash', 'target_id', 'route_epoch',
                'session_id', 'scope_digest', 'key_sha256'):
        if first[key] != final[key]:
            raise ValueError('Owner route changed between original proof and submission')
    inner = {
        'protocol_version': 1, 'scope': scope,
        'preflight_proof': value['preflight_proof'],
        'submission_proof': value['submission_proof'],
    }
    return inner, final['route_epoch']


async def admit_v2(value, *, bridge, project_gate, config, registry,
                   route_signer, route_target_id, route_edge_secret, db_path=None):
    """Commit the exact admission and route pin in one SQLite transaction."""
    if (route_signer is None or route_target_id is None
            or not isinstance(route_edge_secret, str) or len(route_edge_secret) < 32):
        raise ValueError('Pinned v2 route signer, target and edge key are unavailable')
    profile = _profile(config, value.get('scope') if isinstance(value, dict) else {})
    inner, epoch = _v2_admission_parts(
        value, public_key=route_signer.public_key(),
        connection_hash=profile['mcp_connection_hash'],
        route_target_id=route_target_id, fresh=True,
    )
    accepted = await admit(
        inner, bridge=bridge, project_gate=project_gate, config=config,
        registry=registry, db_path=db_path, route_signer=route_signer,
        route_target_id=route_target_id, route_expected_epoch=epoch,
        session_secret=route_edge_secret,
    )
    return {'protocol_version': 2, 'admission_receipt': accepted}


def original_receipt_v2(value, *, public_key, route_target_id, route_edge_secret,
                        config, db_path=None):
    """Recover the persisted original v2 binding without new admission."""
    if not isinstance(value, dict) or not isinstance(value.get('scope'), dict):
        raise ValueError('Exact v2 original reference required')
    profile = _profile(config, value['scope'])
    inner, _ = _v2_admission_parts(
        value, public_key=public_key,
        connection_hash=profile['mcp_connection_hash'],
        route_target_id=route_target_id, fresh=False,
    )
    accepted = original_receipt(inner, db_path=db_path, session_secret=route_edge_secret)
    if 'route_binding' not in accepted:
        raise ValueError('Original v2 route binding is missing')
    from open_webui.utils.agentic_owner_route_protocol import verify_admission_route
    verify_admission_route(
        accepted['route_binding'], public_key=public_key,
        owner=inner['scope']['owner'],
        connection_hash=profile['mcp_connection_hash'],
        session_id=session_id(inner['scope'], secret=route_edge_secret),
        target_id=route_target_id,
        scope_digest=digest(inner['scope']), admission_digest=digest(inner),
    )
    return {'protocol_version': 2, 'admission_receipt': accepted}


@dataclass(frozen=True)
class Operation:
    capability: str
    roles: frozenset[str]
    handler: object
    read_only: bool = True
    requires_authority_callback: bool = False
    validate_arguments: object | None = None
    preflight: object | None = None

    def __post_init__(self):
        if not callable(self.handler) or not self.roles:
            raise ValueError('Gateway operations require a trusted server handler and explicit roles')
        if self.preflight is not None and (not callable(self.preflight) or inspect.iscoroutinefunction(self.preflight)
                or inspect.iscoroutinefunction(getattr(self.preflight, '__call__', None))
                or inspect.isasyncgenfunction(self.preflight)):
            raise ValueError("Gateway preflight must be a trusted synchronous pure validator")
        validator = self.validate_arguments
        if validator is not None and (
            not callable(validator)
            or inspect.iscoroutinefunction(validator)
            or inspect.iscoroutinefunction(getattr(validator, '__call__', None))
            or inspect.isasyncgenfunction(validator)
        ):
            raise ValueError('Gateway argument validation requires a trusted synchronous callable')


def _bound_v2_call(body, *, v2_auth=None, db_path=None):
    """Verify a persisted v2 route before any duplicate receipt or action read.

    The route is read from the same SQLite snapshot as its original admission.
    The OAuth edge credentials, public key and local target are trusted server
    parameters, never action arguments. A v1 body on a v2 session is denied.
    """
    from open_webui.utils.agentic_owner_route_protocol import (
        V1_CALL_KEYS, pinned_admission_route, verify_v2_call_envelope,
    )

    if not isinstance(body, dict) or not isinstance(body.get('session_id'), str):
        raise ValueError('Invalid gateway call envelope')
    with connect(db_path) as db:
        db.execute('BEGIN')
        session = db.execute(
            'SELECT scope_json,admission_json FROM governance_gateway_session '
            'WHERE session_id=?', (body['session_id'],),
        ).fetchone()
        if session is None:
            raise ValueError('Gateway session has not been admitted')
        route = pinned_admission_route(db, body['session_id'])
        if route is None:
            if set(body) != V1_CALL_KEYS or v2_auth is not None:
                raise ValueError('Original v1 gateway protocol is immutable')
            return body, False
        admission = json.loads(session['admission_json'])
        scope = json.loads(session['scope_json'])
    if not isinstance(v2_auth, dict) or set(v2_auth) != {
        'headers', 'edge_secret', 'public_key', 'target_id',
    }:
        raise ValueError('Authenticated v2 route context is unavailable')
    normalized = verify_v2_call_envelope(
        body, v2_auth['headers'], edge_secret=v2_auth['edge_secret'],
        public_key=v2_auth['public_key'], pinned_route=route,
        admission=admission, scope=scope, target_id=v2_auth['target_id'],
    )
    return normalized, True


def _current_v2_route_for_new_call(db, session_id, scope):
    """A held or advanced owner route may recover receipts, but creates no work."""
    from open_webui.utils.agentic_owner_route_protocol import pinned_admission_route

    pinned = pinned_admission_route(db, session_id)
    if pinned is None:
        raise ValueError('Signed v2 route is absent from the original session')
    binding = pinned['binding']
    current = db.execute(
        'SELECT connection_hash,target_id,epoch,state,key_sha256 '
        'FROM owner_route WHERE owner=?', (scope['owner'],),
    ).fetchone()
    if (current is None or current['state'] != 'enabled'
            or current['connection_hash'] != binding['connection_hash']
            or current['target_id'] != binding['target_id']
            or current['epoch'] != binding['route_epoch']
            or current['key_sha256'] != binding['key_sha256']):
        raise CapabilityUnavailable('Owner route changed; only original call receipt recovery is allowed')


def _original_call(body, db_path=None, *, v2_verified=False):
    """Read only the exact admitted connection/conversation/request receipt."""
    from open_webui.utils.agentic_execution_fence import guard_client

    with connect(db_path) as db:
        db.execute('BEGIN')
        session=db.execute('SELECT * FROM governance_gateway_session WHERE session_id=?',(body['session_id'],)).fetchone()
        if (not session or session['connection_hash']!=body['connection_hash']
                or session['client_session_hash'] not in (None,body['client_session_hash'])):
            raise ValueError('Gateway original receipt belongs to another connection or conversation')
        from open_webui.utils.agentic_owner_route_protocol import pinned_admission_route
        if pinned_admission_route(db, body['session_id']) is not None and not v2_verified:
            raise ValueError('Signed v2 route is required for original receipt recovery')
        guard_client(db, session['invocation_id'], body['client_session_hash'])
        old=db.execute('SELECT * FROM governance_gateway_call WHERE session_id=? AND call_id=?',
                       (body['session_id'],body['call_id'])).fetchone()
        if not old:return None
        if old['request_hash']!=digest({k:body[k] for k in ('operation','arguments')}):
            raise ValueError('Gateway idempotency reference has different immutable content')
        return {'call_id':body['call_id'],'state':old['state'],
                'result':json.loads(old['result_json'] or 'null'),'replayed':True}


async def call(body, *, bridge, project_gate, config, registry, db_path=None,
               v2_auth=None):
    """Serialize the complete original action across processes, including I/O."""
    from open_webui.utils.erp_status_write import task_write_lock

    # Validate the immutable owner route even for an existing call receipt.
    # Never let a six-field v1 call recover or execute on a v2 owner session.
    body, v2_verified = _bound_v2_call(body, v2_auth=v2_auth, db_path=db_path)
    # A long original test already holds the write lock. Receipt recovery must
    # not wait for that lock or infer a business edit from lock contention.
    existing=_original_call(body,db_path,v2_verified=v2_verified)
    if existing is not None:
        return existing
    with connect(db_path) as db:
        session = db.execute(
            'SELECT scope_json FROM governance_gateway_session WHERE session_id=?', (body['session_id'],)
        ).fetchone()
        if not session:
            raise ValueError('Gateway session has not been admitted')
        task = json.loads(session['scope_json'])['task_id']
    async with task_write_lock(task):
        return await _call_locked(
            body, bridge=bridge, project_gate=project_gate, config=config,
            registry=registry, db_path=db_path, v2_verified=v2_verified
        )


async def _call_locked(body, *, bridge, project_gate, config, registry,
                       db_path=None, v2_verified=False):
    """Called only after verify_edge. Action receipts survive revocation/restart."""
    sid, cid = body['session_id'], body['call_id']
    from open_webui.utils.agentic_execution_fence import guard_client

    request_hash = digest({k: body[k] for k in ('operation', 'arguments')})
    with connect(db_path) as db:
        db.execute('BEGIN')
        session = db.execute('SELECT * FROM governance_gateway_session WHERE session_id=?', (sid,)).fetchone()
        if not session or session['connection_hash'] != body['connection_hash']:
            raise ValueError('Gateway session is not admitted for this authenticated connection')
        from open_webui.utils.agentic_owner_route_protocol import pinned_admission_route
        if pinned_admission_route(db, sid) is not None and not v2_verified:
            raise ValueError('Signed v2 route is required for original gateway action')
        if session['client_session_hash'] not in (None, body['client_session_hash']):
            raise ValueError('Gateway session is bound to another original conversation')
        scope = json.loads(session['scope_json'])
        guard_client(db, scope['invocation_id'], body['client_session_hash'])
        # Previously fenced results can be read after Stop, but never executed again.
        old = db.execute(
            'SELECT * FROM governance_gateway_call WHERE session_id=? AND call_id=?', (sid, cid)
        ).fetchone()
        if old:
            if old['request_hash'] != request_hash:
                raise ValueError('Gateway idempotency reference has different immutable content')
            return {
                'call_id': cid,
                'state': old['state'],
                'result': json.loads(old['result_json'] or 'null'),
                'replayed': True,
            }
        if v2_verified:
            _current_v2_route_for_new_call(db, sid, scope)
    op = registry.get(body['operation'])
    if not isinstance(op, Operation) or op.capability not in scope['tool_scopes'] or scope['role'] not in op.roles:
        raise CapabilityUnavailable('This original role has not been granted the requested gateway operation')
    row, packet = await _authority(
        scope, bridge=bridge, project_gate=project_gate, config=config, db_path=db_path, admitted=True
    )
    from open_webui.utils import agentic_canary_policy as canary
    canary.check_gateway(row, packet, operation=body['operation'],
                         arguments=body['arguments'], registry=registry)
    _profile(config, scope)
    # Trusted pure validation may reject a new request without reserving a call
    # or binding a conversation. Original receipts above remain authoritative.
    # Never infer that a handler exception after the intent had no side effect.
    if op.validate_arguments is not None:
        validated = op.validate_arguments(body['arguments'])
        if validated is not None:
            if inspect.iscoroutine(validated):
                validated.close()
            raise ValueError('Gateway argument validation must finish synchronously and return None')
    if body['operation'] == 'context.backlog_page':
        from open_webui.utils.agentic_bridge import validate_paged_backlog_descriptor

        descriptor = packet.get('project_backlog')
        validate_paged_backlog_descriptor(
            descriptor, row['erp_project'], row['erp_task'], row['target_role'],
            project_revision=packet['project_revision'], task_revision=packet['task_revision'],
            execution_policy=packet['project_execution_policy'],
        )
        if (body['arguments']['expected_capture_id'] != descriptor['capture_id']
                or descriptor['page_count'] > 220):
            raise CapabilityUnavailable('Paged backlog capture differs or exceeds its operation budget')
    prefetched_full_context = None
    if (body['operation'] == 'context.read' and body['arguments'] == {}
            and frozen_context_required(row, packet)):
        prefetched_full_context = await preflight_large_context_read(
            row, packet, config=config, bridge=bridge, db_path=db_path, operation=op
        )
    # Only trusted pure preflight failures establish no-effect evidence. Never
    # classify exceptions from the operation handler this way.
    rejection = None
    if op.preflight is not None:
        try:
            value = op.preflight(body['arguments'], row=row, packet=packet, config=config)
            if value is not None:
                if inspect.iscoroutine(value):
                    value.close()
                raise ValueError('Gateway preflight must synchronously return None')
        except CapabilityUnavailable:
            rejection = {'outcome': 'rejected', 'effects': 'none',
                         'error_code': 'repository_preflight_unavailable',
                         'stage': 'trusted_preflight'}
    with connect(db_path) as db:
        db.execute('BEGIN IMMEDIATE')
        if v2_verified:
            _current_v2_route_for_new_call(db, sid, scope)
        _owned(db, row['invocation_id'])
        canary.check_gateway(row, packet, db=db, operation=body['operation'],
                             arguments=body['arguments'], registry=registry)
        guard_client(db, row['invocation_id'], body['client_session_hash'])
        if frozen_context_required(row, packet):
            bound = db.execute(
                'SELECT client_session_hash FROM governance_gateway_session WHERE session_id=?',
                (sid,),
            ).fetchone()
            full_read = body['operation'] == 'context.read' and body['arguments'] == {}
            if full_read and db.execute(
                "SELECT 1 FROM governance_gateway_call WHERE session_id=? AND operation='context.read' "
                "AND request_hash=? LIMIT 1",
                (sid, digest({'operation': 'context.read', 'arguments': {}})),
            ).fetchone():
                raise CapabilityUnavailable('Replay the original full context read call ID')
            if not full_read:
                if not bound or bound['client_session_hash'] != body['client_session_hash']:
                    raise CapabilityUnavailable('The frozen context belongs to another original conversation')
                if body['operation'] == 'context.confirm':
                    _verify_context_confirm_arguments(db, sid, body['arguments'], row, packet)
                    if db.execute(
                        "SELECT 1 FROM governance_gateway_call WHERE session_id=? "
                        "AND operation='context.confirm' LIMIT 1", (sid,),
                    ).fetchone():
                        raise CapabilityUnavailable('Replay the original context confirmation call ID')
                else:
                    _completed_context_confirmation(db, sid, row, packet)
        elif body['operation'] == 'context.confirm':
            raise CapabilityUnavailable('Context confirmation requires an original reference or canary handoff')
        if body['operation'] == 'context.backlog_page':
            _completed_initial_context_read(db, sid, row, packet)
            if db.execute(
                "SELECT 1 FROM governance_gateway_call WHERE session_id=? "
                "AND operation='context.backlog_page' AND request_hash=? LIMIT 1",
                (sid, request_hash),
            ).fetchone():
                raise CapabilityUnavailable('Replay the original Project backlog page call ID')
        elif (body['operation'] == 'context.read' and body['arguments'] == {}
              and not frozen_context_required(row, packet)
              and (packet.get('project_backlog') or {}).get('schema_version') == 2
              and row['target_role'] in {'solution_architect', 'project_manager'}
              and db.execute(
                  "SELECT 1 FROM governance_gateway_call WHERE session_id=? "
                  "AND operation='context.read' AND request_hash=? LIMIT 1",
                  (sid, request_hash),
              ).fetchone()):
            raise CapabilityUnavailable('Replay the original full context read call ID')
        # CAS binds the first authenticated conversation without accepting a model identity.
        changed = db.execute(
            'UPDATE governance_gateway_session SET client_session_hash=? WHERE session_id=? AND state=? AND connection_hash=? AND (client_session_hash IS NULL OR client_session_hash=?)',
            (body['client_session_hash'], sid, 'admitted', body['connection_hash'], body['client_session_hash']),
        ).rowcount
        if changed != 1:
            raise ValueError('Gateway conversation binding was revoked or changed')
        prior = db.execute(
            'SELECT request_hash FROM governance_gateway_call WHERE session_id=? AND call_id=?', (sid, cid)
        ).fetchone()
        if prior:
            if prior['request_hash'] != request_hash:
                raise ValueError('Concurrent gateway idempotency content conflict')
            return {'call_id': cid, 'state': 'uncertain', 'result': None, 'replayed': True}
        if db.execute('SELECT COUNT(*) FROM governance_gateway_call WHERE session_id=?', (sid,)).fetchone()[0] >= 256:
            raise CapabilityUnavailable(
                'Original gateway session reached its bounded operation limit; preserve a checkpoint'
            )
        now = int(time.time())
        if rejection is not None:
            db.execute('INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,?,?,?)',
                       (sid, cid, request_hash, body['operation'], 'completed',
                        canonical(rejection), now, now))
            _event(db, sid, 'preflight_rejected_no_effect',
                   {'call_id': cid, 'request_hash': request_hash,
                    'operation': body['operation'], 'result_sha256': digest(rejection)})
            db.commit()
            return {'call_id': cid, 'state': 'completed', 'result': rejection, 'replayed': False}
        db.execute(
            'INSERT INTO governance_gateway_call VALUES(?,?,?,?,?,NULL,?,?)',
            (sid, cid, request_hash, body['operation'], 'uncertain', now, now),
        )
        _event(db, sid, 'intent_fenced', {'call_id': cid, 'request_hash': request_hash, 'operation': body['operation']})
        db.commit()
    # An exception/crash preserves uncertain. No generic automatic retry is safe.
    context = CURRENT_DB.set(db_path)
    try:
        extra = {}
        if op.requires_authority_callback:

            async def check_authority():
                return await _authority(
                    scope,
                    bridge=bridge,
                    project_gate=project_gate,
                    config=config,
                    db_path=db_path,
                    admitted=True,
                )

            extra['check_authority'] = check_authority
        result = prefetched_full_context if prefetched_full_context is not None else await op.handler(
            body['arguments'],
            row=row,
            packet=packet,
            config=config,
            bridge=bridge,
            gateway_call_id=cid,
            db_path=db_path,
            **extra,
        )
    finally:
        CURRENT_DB.reset(context)
    if (body['operation'] == 'context.read' and body['arguments'] == {}
            and frozen_context_required(row, packet)):
        if (
            not isinstance(result, dict)
            or result.get('work_packet') != packet
            or result.get('handoff_context') != row['context']
            or result.get('invocation_id') != row['invocation_id']
            or result.get('run_id') != row['automation_run_id']
            or result.get('work_packet_digest') != packet_digest(packet)
            or result.get('work_packet_sha256') != row['packet_hash']
            or result.get('handoff_context_digest') != digest(row['context'])
            or 'read_nonce' in result
        ):
            raise CapabilityUnavailable('Full context handler did not return the exact frozen handoff')
        result = {**result, 'read_nonce': secrets.token_hex(24)}
    encoded = canonical(result)
    if _gateway_response_bytes(result, call_id=cid) > GATEWAY_WIRE_MAX_BYTES:
        raise ValueError('Gateway response exceeds its bounded transport limit; original intent remains uncertain')
    with connect(db_path) as db:
        db.execute('BEGIN IMMEDIATE')
        changed = db.execute(
            'UPDATE governance_gateway_call SET state=?,result_json=?,updated_at=? WHERE session_id=? AND call_id=? AND state=? AND request_hash=?',
            ('completed', encoded, int(time.time()), sid, cid, 'uncertain', request_hash),
        ).rowcount
        if changed != 1:
            raise ValueError('Gateway original receipt changed during execution; reconcile without replay')
        _event(db, sid, 'completed', {'call_id': cid, 'result_sha256': digest(result)})
        db.commit()
    return {'call_id': cid, 'state': 'completed', 'result': result, 'replayed': False}
