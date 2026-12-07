"""Optional authenticated reverse HTTP channel to the fixed native ABiT ERP.

This carries existing ERP HTTP requests, not commands or model traffic.
Protocol 1 request IDs are ephemeral. Protocol 2 writes bind a durable original
operation identity to exact bytes before send; an uncertain write is held.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import default as mime_policy
import hmac
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

import httpx
from starlette.websockets import WebSocket, WebSocketDisconnect

MAX_FRAME = 4 * 1024 * 1024
MAX_BODY = 3_000_000
MAX_CONCURRENCY = 8
SITE = 'erp.abit.ai'
SERVICE_USER = 'ai-developer@abitcons.com'
IDENTITY = re.compile(r'[A-Za-z0-9_.:-]{8,160}')
REQUEST_HEADERS = frozenset(
    {'accept', 'content-type', 'x-abit-agentic-bridge', 'x-abit-timestamp', 'x-abit-event-id', 'x-abit-signature'}
)
RESPONSE_HEADERS = frozenset({'content-type', 'content-disposition'})
RESOURCE_TYPES = frozenset({'Project', 'Task', 'ToDo', 'File', 'User'})
RESERVED_DISPATCH_FIELDS = frozenset({'cmd', 'run_method', 'method'})
GET_RPCS = frozenset(
    {
        'frappe.auth.get_logged_user',
        'frappe.client.get_value',
        'abit_ai_assistant.agentic_control.get_work_packet',
        'abit_ai_assistant.agentic_control.get_project_backlog',
        'abit_ai_assistant.agentic_control.get_project_backlog_capture_v2',
        'abit_ai_assistant.agentic_control.get_project_backlog_page_v2',
        'abit_ai_assistant.agentic_control.get_project_task_snapshot',
        'abit_ai_assistant.agentic_control.get_result_receipt',
        'abit_ai_assistant.agentic_control.get_task_request_receipt',
        'abit_ai_assistant.agentic_control.get_backlog_release_receipt',
        'abit_ai_assistant.agentic_control_fence.get_control_intent',
        'abit_ai_assistant.agentic_control_fence.get_control_application_receipt',
        'abit_ai_assistant.agentic_approval_actions.get_action_approval',
        'abit_ai_assistant.agentic_pm_review.get_review_packet',
        'abit_ai_assistant.agentic_pm_review.get_review_evidence_receipt',
        'abit_ai_assistant.agentic_pm_review.download_review_evidence',
        'abit_ai_assistant.agentic_gateway_boundary.verify_boundary',
        'abit_ai_assistant.agentic_attachment_context.read_attachment_context',
        'abit_ai_assistant.agentic_it_plan.get_it_plan_binding_receipt',
        'abit_ai_assistant.agentic_it_plan.get_it_implementation_receipt',
        'abit_ai_assistant.agentic_dependency_verification.get_dependency_receipts',
        'abit_ai_assistant.agentic_it_plan.get_it_routine_implementation_receipt',
        'abit_ai_assistant.agentic_operations.get_controls_audit_receipt',
        'abit_ai_assistant.agentic_operations.get_controls_audit_current',
        'abit_ai_assistant.agentic_operations.get_controls_audit_for_qa',
        'abit_ai_assistant.project_agent_bindings.get_project_onboarding_context',
    }
)
POST_RPCS = frozenset(
    {
        'upload_file',
        'abit_ai_assistant.agentic_control.receive_result',
        'abit_ai_assistant.agentic_control.record_execution_observation',
        'abit_ai_assistant.agentic_control.create_agent_task',
        'abit_ai_assistant.agentic_it_plan.bind_it_plan',
        'abit_ai_assistant.agentic_operations.record_controls_audit',
        'abit_ai_assistant.agentic_control.release_backlog',
        'abit_ai_assistant.agentic_control.prepare_project_start',
        'abit_ai_assistant.agentic_control.prepare_task_start',
        'abit_ai_assistant.agentic_control.prepare_project_pickup',
        'abit_ai_assistant.agentic_control.recover_outbox',
        'abit_ai_assistant.agentic_control_fence.acknowledge_control',
        'abit_ai_assistant.agentic_approval_actions.request_action_approval',
        'abit_ai_assistant.agentic_approval_actions.get_action_approval',
        'abit_ai_assistant.agentic_approval_actions.consume_action_approval',
        'abit_ai_assistant.agentic_pm_review.receive_result',
        'abit_ai_assistant.agentic_pm_review.upload_review_evidence',
        'abit_ai_assistant.project_agent_bindings.bind_project_agent',
        'abit_ai_assistant.project_agent_bindings.verify_project_agent_binding',
    }
)


def _json(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def safe_headers(headers, allowed):
    result = {}
    for key, value in headers.items():
        key = key.lower()
        if key not in allowed:
            continue
        if not isinstance(value, str) or len(value.encode()) > 2048 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError('ERP channel header exceeds the fixed protocol')
        result[key] = value
    return result


def validate_path(method, path):
    """Exact native resource/RPC allowlist, repeated independently by the client."""
    if method not in {'GET', 'POST'} or not isinstance(path, str) or len(path) > 20000:
        raise ValueError('ERP channel method or path is not allowed')
    parts = urlsplit(path)
    if parts.scheme or parts.netloc or parts.fragment or not path.startswith('/') or '\\' in path:
        raise ValueError('ERP channel accepts only a fixed native relative path')
    decoded = unquote(parts.path)
    if any(ord(c) < 32 or ord(c) == 127 for c in decoded) or any(x in {'.', '..'} for x in decoded.split('/')):
        raise ValueError('ERP channel path is malformed')
    query = parse_qsl(parts.query, keep_blank_values=True, errors='strict', max_num_fields=200)
    if any(key.casefold() in RESERVED_DISPATCH_FIELDS for key, _ in query):
        raise ValueError('ERP channel reserved native dispatcher field is not allowed')
    if method == 'GET' and re.fullmatch(r'/private/files/[A-Za-z0-9_.-]+', decoded):
        return path
    if decoded.startswith('/api/resource/') and method == 'GET':
        segments = decoded[len('/api/resource/') :].split('/')
        if 1 <= len(segments) <= 2 and segments[0] in RESOURCE_TYPES and all(segments):
            return path
    prefix = '/api/method/'
    rpc = decoded[len(prefix) :] if decoded.startswith(prefix) else ''
    if rpc in (GET_RPCS if method == 'GET' else POST_RPCS):
        if rpc == 'upload_file' and parts.query:
            raise ValueError('ERP channel upload cannot carry query overrides')
        if rpc == 'frappe.client.get_value':
            query = parse_qs(parts.query)
            if query.get('doctype') not in [[x] for x in RESOURCE_TYPES]:
                raise ValueError('ERP channel get_value resource is not allowed')
        return path
    raise ValueError('ERP channel native operation is not allowed')


def validate_body(method, path, headers, body):
    """Match Frappe form_dict inputs before its cmd/resource/upload dispatch.

    Native Frappe16 dispatches form_dict.cmd before URL routing, run_method
    during resource reads, and upload_file.method inside its upload handler.
    Only supported unambiguous JSON/form formats cross this transport.
    """
    if method == 'GET':
        if body:
            raise ValueError('ERP channel GET cannot carry a body')
        return
    content_type = headers.get('content-type', '')
    media_type = content_type.split(';', 1)[0].strip().lower()
    fields = []
    files = []
    if media_type == 'application/json' or media_type.startswith('application/') and media_type.endswith('+json'):

        class Pairs(list):
            pass

        def invalid_constant(value):
            raise ValueError('Nonfinite JSON is unsupported')

        value = json.loads(body.decode('utf-8'), object_pairs_hook=Pairs, parse_constant=invalid_constant)
        if not isinstance(value, Pairs):
            raise ValueError('ERP channel RPC body must be a JSON object')
        fields = value
    elif media_type == 'application/x-www-form-urlencoded':
        fields = parse_qsl(body.decode('utf-8'), keep_blank_values=True, errors='strict', max_num_fields=200)
    elif media_type == 'multipart/form-data':
        message = BytesParser(policy=mime_policy).parsebytes(
            ('Content-Type: ' + content_type + '\r\nMIME-Version: 1.0\r\n\r\n').encode('ascii') + body
        )
        boundary = message.get_boundary()
        if (
            not message.is_multipart()
            or message.defects
            or not isinstance(boundary, str)
            or not re.fullmatch(r'[A-Za-z0-9\x27()+_,./:=?-]{1,200}', boundary)
            or not body.startswith(b'--' + boundary.encode() + b'\r\n')
            or not body.endswith(b'\r\n--' + boundary.encode() + b'--\r\n')
        ):
            raise ValueError('ERP channel multipart boundary is malformed')
        parts = list(message.iter_parts())
        if not 1 <= len(parts) <= 20:
            raise ValueError('ERP channel multipart field count exceeds its bound')
        for part in parts:
            dispositions = [value for key, value in part.raw_items() if key.lower() == 'content-disposition']
            if (
                part.is_multipart()
                or part.defects
                or len(dispositions) != 1
                or part.get_content_disposition() != 'form-data'
                or part.get('Content-Transfer-Encoding') is not None
                or re.search(r'(?:^|;)\s*(?:name|filename)\*', str(dispositions[0]), re.I)
            ):
                raise ValueError('ERP channel multipart part is unsupported')
            # Werkzeug and MIME parsers differ on malformed escaping/RFC2231.
            # Accept only the unambiguous shape emitted by our HTTP uploader.
            if not re.fullmatch(
                r'form-data;\s*name="[A-Za-z0-9_]+"(?:;\s*filename="[^"\\\r\n]*")?', dispositions[0], re.I
            ):
                raise ValueError('ERP channel multipart disposition is ambiguous')
            name = part.get_param('name', header='content-disposition')
            if not isinstance(name, str) or not name or len(name) > 128:
                raise ValueError('ERP channel multipart field name is malformed')
            if part.get_filename() is not None:
                files.append(name)
                fields.append((name, None))
            else:
                data = part.get_payload(decode=True)
                if not isinstance(data, bytes) or len(data) > 16384:
                    raise ValueError('ERP channel multipart scalar exceeds its bound')
                fields.append((name, data.decode('utf-8')))
    else:
        raise ValueError('ERP channel body encoding is unsupported')
    keys = [key for key, _ in fields]
    if any(key.casefold() in RESERVED_DISPATCH_FIELDS for key in keys):
        raise ValueError('ERP channel reserved native dispatcher field is not allowed')
    if len(keys) != len(set(keys)):
        raise ValueError('ERP channel duplicate body fields are not allowed')
    if urlsplit(path).path == '/api/method/upload_file':
        values = dict(fields)
        if (
            media_type != 'multipart/form-data'
            or set(values) != {'doctype', 'docname', 'is_private', 'file'}
            or files != ['file']
            or values['doctype'] != 'Task'
            or values['is_private'] != '1'
            or not isinstance(values['docname'], str)
            or not 1 <= len(values['docname']) <= 160
            or any(ord(c) < 32 for c in values['docname'])
        ):
            raise ValueError('ERP channel upload requires the exact private Task attachment envelope')


class ERPChannelError(httpx.TransportError):
    def __init__(self, message, *, request=None, outcome_uncertain=False):
        super().__init__(message, request=request)
        self.outcome_uncertain = outcome_uncertain


class ERPReadUnavailable(ERPChannelError):
    """Only an authenticated native GET transport outage, never an ERP verdict."""
    def __init__(self, code, *, request):
        if code not in {'native_channel_not_connected', 'native_read_interrupted'} or request.method != 'GET':
            raise ValueError('Typed ERP retry is restricted to fixed read transport failures')
        super().__init__('Native ERP read transport is temporarily unavailable', request=request)
        self.code = code


@dataclass(frozen=True)
class ChannelProfile:
    enabled: bool = False
    bridge_id: str = ''
    site: str = SITE
    service_user: str = SERVICE_USER
    protocol_version: int = 1
    target_id: str | None = None

    def __post_init__(self):
        if (
            type(self.enabled) is not bool
            or self.enabled
            and (
                not isinstance(self.bridge_id, str)
                or not IDENTITY.fullmatch(self.bridge_id)
                or self.site != SITE
                or self.service_user != SERVICE_USER
            )
            or type(self.protocol_version) is not int
            or self.protocol_version not in {1, 2}
            or (self.protocol_version == 1 and self.target_id is not None)
            or (self.protocol_version == 2 and (
                not isinstance(self.target_id, str)
                or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}', self.target_id) is None
            ))
        ):
            raise ValueError('Reverse ERP channel requires its exact configured native identity')


@dataclass(frozen=True)
class NativePostOperation:
    original_scope_id: str
    stable_step_id: str
    target_id: str
    route_epoch: int


_NATIVE_POST_OPERATION: ContextVar[NativePostOperation | None] = ContextVar(
    'native_erp_post_operation', default=None
)


@contextmanager
def native_post_operation(original_scope_id, stable_step_id, *, target_id, route_epoch):
    """Bind one logical v2 POST to its immutable ledger scope and step."""
    if (
        not isinstance(original_scope_id, str) or not IDENTITY.fullmatch(original_scope_id)
        or not isinstance(stable_step_id, str) or not IDENTITY.fullmatch(stable_step_id)
        or not isinstance(target_id, str)
        or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}', target_id) is None
        or type(route_epoch) is not int or route_epoch < 1
        or _NATIVE_POST_OPERATION.get() is not None
    ):
        raise ValueError('Native ERP POST requires one immutable owner-bound operation')
    token = _NATIVE_POST_OPERATION.set(
        NativePostOperation(original_scope_id, stable_step_id, target_id, route_epoch)
    )
    try:
        yield
    finally:
        _NATIVE_POST_OPERATION.reset(token)


_VOLATILE_SIGNATURE_HEADERS = frozenset({'x-abit-timestamp', 'x-abit-signature'})


def _request_fingerprint(method, path, headers, body):
    # A confirmed retry may rebuild a fresh timestamp/signature. It receives
    # only the saved response; prepared/sent/uncertain writes never resend.
    # Event ID, bridge credential, content type, path and exact body remain in
    # the immutable semantic fingerprint. First wire headers are audited below.
    body_hash = hashlib.sha256(body).hexdigest()
    stable_headers = sorted((key, value) for key, value in headers.items()
                            if key not in _VOLATILE_SIGNATURE_HEADERS)
    exact = _json([method, path, stable_headers, body_hash]).encode('utf-8')
    return hashlib.sha256(exact).hexdigest(), body_hash


class NativePostJournal:
    """Private SQLite intent table in the pre-existing authoritative Core ledger."""

    def __init__(self, path):
        if path is None:
            raise ValueError('Private native POST ledger source pin is unavailable')
        self.path = Path(path)
        self._connect().close()

    def _connect(self):
        path = self.path
        if not path.is_absolute():
            raise ValueError('Private native POST ledger path must be absolute')
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent = os.fstat(parent_fd)
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                    or stat.S_IMODE(parent.st_mode) != 0o700):
                raise ValueError('Private native POST ledger directory is unavailable')
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError('Private native POST ledger file is unavailable')
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        db = sqlite3.connect(str(path), timeout=5, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA synchronous=FULL')
            schema = '''CREATE TABLE native_post_v2 (
                original_scope_id TEXT NOT NULL,
                stable_step_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                route_epoch INTEGER NOT NULL,
                owner_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                request_id TEXT NOT NULL UNIQUE,
                fingerprint TEXT NOT NULL,
                body_sha256 TEXT NOT NULL,
                request_headers_sha256 TEXT NOT NULL,
                signature_header_presence INTEGER NOT NULL,
                phase TEXT NOT NULL CHECK(phase IN ('prepared','sent','confirmed','uncertain')),
                status INTEGER,
                response_headers TEXT,
                response_body BLOB,
                PRIMARY KEY(original_scope_id, stable_step_id)
            )'''
            installed = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='native_post_v2'"
            ).fetchone()
            if installed is None:
                db.execute(schema)
                installed = db.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='native_post_v2'"
                ).fetchone()
            if installed is None or installed['sql'] != schema:
                raise ValueError('Native ERP POST journal schema differs from reviewed source')
            extras = db.execute(
                "SELECT name FROM sqlite_master WHERE tbl_name='native_post_v2' "
                "AND type IN ('trigger','index') AND sql IS NOT NULL"
            ).fetchall()
            if extras:
                raise ValueError('Native ERP POST journal has unreviewed triggers or indexes')
            return db
        except BaseException:
            db.close()
            raise

    def prepare(self, operation, fingerprint, body_hash, request_headers, *, owner_id, project_id, allow_new):
        exact_headers = _json(sorted(request_headers.items())).encode('utf-8')
        headers_sha256 = hashlib.sha256(exact_headers).hexdigest()
        presence = ((1 if 'x-abit-timestamp' in request_headers else 0)
                    | (2 if 'x-abit-signature' in request_headers else 0))
        if presence not in {0, 3}:
            raise ValueError('Native ERP signed header pair is incomplete')
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(
                'SELECT * FROM native_post_v2 WHERE original_scope_id=? AND stable_step_id=?',
                (operation.original_scope_id, operation.stable_step_id),
            ).fetchone()
            if row is None:
                if not allow_new:
                    raise ERPChannelError('Authenticated native ERP channel is unavailable')
                ident = 'erp-post-' + secrets.token_hex(24)
                db.execute(
                    '''INSERT INTO native_post_v2
                    (original_scope_id, stable_step_id, target_id, route_epoch,
                     owner_id, project_id, request_id, fingerprint, body_sha256,
                     request_headers_sha256, signature_header_presence, phase)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,'prepared')''',
                    (operation.original_scope_id, operation.stable_step_id,
                     operation.target_id, operation.route_epoch, owner_id, project_id,
                     ident, fingerprint, body_hash, headers_sha256, presence),
                )
                db.execute('COMMIT')
                return ident, None
            if (row['target_id'] != operation.target_id
                    or row['route_epoch'] != operation.route_epoch
                    or row['owner_id'] != owner_id
                    or row['project_id'] != project_id
                    or row['fingerprint'] != fingerprint
                    or row['body_sha256'] != body_hash):
                raise ValueError('Original native ERP POST identity changed')
            if (not isinstance(row['request_headers_sha256'], str)
                    or re.fullmatch(r'[a-f0-9]{64}', row['request_headers_sha256']) is None
                    or type(row['signature_header_presence']) is not int
                    or row['signature_header_presence'] not in {0, 3}
                    or row['signature_header_presence'] != presence):
                raise ValueError('Original native ERP signed header audit changed')
            if row['phase'] != 'confirmed':
                raise ERPChannelError(
                    'Original native ERP HTTP outcome remains uncertain; reconcile its original receipt',
                    outcome_uncertain=True,
                )
            if (not isinstance(row['status'], int)
                    or not 200 <= row['status'] <= 599
                    or not isinstance(row['response_body'], bytes)
                    or len(row['response_body']) > MAX_BODY):
                raise ValueError('Confirmed native ERP response journal is malformed')
            headers = json.loads(row['response_headers'])
            if not isinstance(headers, dict) or safe_headers(headers, RESPONSE_HEADERS) != headers:
                raise ValueError('Confirmed native ERP response headers are malformed')
            db.execute('COMMIT')
            return row['request_id'], (row['status'], headers, row['response_body'])
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()

    def mark_sent(self, ident):
        self._advance(ident, 'sent', from_phase='prepared')

    def mark_uncertain(self, ident):
        self._advance(ident, 'uncertain', from_phase=('prepared', 'sent'))

    def _advance(self, ident, phase, *, from_phase):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            choices = (from_phase,) if isinstance(from_phase, str) else from_phase
            changed = db.execute(
                'UPDATE native_post_v2 SET phase=? WHERE request_id=? AND phase IN ('
                + ','.join('?' for _ in choices) + ')',
                (phase, ident, *choices),
            ).rowcount
            if changed != 1 and phase != 'uncertain':
                raise ValueError('Native ERP POST journal phase changed')
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()

    def confirm(self, ident, status, headers, body):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            changed = db.execute(
                '''UPDATE native_post_v2
                   SET phase='confirmed',status=?,response_headers=?,response_body=?
                   WHERE request_id=? AND phase='sent' ''',
                (status, _json(headers), bytes(body), ident),
            ).rowcount
            if changed != 1:
                raise ValueError('Native ERP POST journal cannot confirm a non-sent request')
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()


class _Connection:
    def __init__(self, websocket):
        self.websocket = websocket
        self.pending = {}
        self.send_lock = asyncio.Lock()


class ReverseERPChannel:
    def __init__(self, profile: ChannelProfile, control_secret: str, *, request_timeout=8,
                 post_journal=None, require_private_boundary=None):
        if profile.enabled and (not isinstance(control_secret, str) or len(control_secret) < 32):
            raise ValueError('Reverse ERP channel authentication is unavailable')
        self.profile = profile
        self._secret = control_secret
        self._post_journal = post_journal
        self._require_private_boundary = require_private_boundary
        self._connection = None
        self._registration = asyncio.Lock()
        self._slots = asyncio.Semaphore(MAX_CONCURRENCY)
        self.request_timeout = min(30, max(0.05, float(request_timeout)))

    def transport(self):
        return ReverseERPTransport(self)

    def status(self):
        return {
            'enabled': self.profile.enabled,
            'connected': self._connection is not None,
            'bridge_id': self.profile.bridge_id,
            'site': self.profile.site,
            'service_user': self.profile.service_user,
            'inflight': len(self._connection.pending) if self._connection else 0,
            **({'protocol_version': 2, 'target_id': self.profile.target_id}
               if self.profile.protocol_version == 2 else {}),
        }

    async def endpoint(self, websocket: WebSocket, *, on_ready=None):
        supplied = websocket.headers.get('x-abit-erp-control', '')
        if not self.profile.enabled or not hmac.compare_digest(str(supplied).encode(), self._secret.encode()):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        connection = None
        try:
            raw = await asyncio.wait_for(websocket.receive_text(), 5)
            if len(raw.encode()) > 2048:
                raise ValueError('Oversized ERP channel identity')
            hello = json.loads(raw)
            expected = {
                'type': 'hello',
                'protocol_version': self.profile.protocol_version,
                'bridge_id': self.profile.bridge_id,
                'site': self.profile.site,
                'service_user': self.profile.service_user,
                **({'target_id': self.profile.target_id}
                   if self.profile.protocol_version == 2 else {}),
            }
            if not isinstance(hello, dict) or type(hello.get('protocol_version')) is not int or hello != expected:
                raise ValueError('ERP channel native identity differs')
            async with self._registration:
                if self._connection is not None:
                    raise ValueError('An authenticated ERP channel is already active')
                connection = _Connection(websocket)
                self._connection = connection
            await websocket.send_text(_json({
                'type': 'ready', 'protocol_version': self.profile.protocol_version,
                **({'target_id': self.profile.target_id}
                   if self.profile.protocol_version == 2 else {}),
            }))
            if on_ready is not None:
                on_ready()  # Coalesce into the existing reconciliation loop.
            while True:
                raw = await websocket.receive_text()
                if len(raw.encode()) > MAX_FRAME:
                    raise ValueError('Oversized ERP response frame')
                response = json.loads(raw)
                if not isinstance(response, dict) or response.get('type') not in {'response', 'error'}:
                    raise ValueError('Malformed ERP response frame')
                ident = response.get('id')
                if not isinstance(ident, str) or not IDENTITY.fullmatch(ident):
                    raise ValueError('Malformed ERP response identity')
                pending = connection.pending.get(ident)
                if pending and not pending.done():
                    pending.set_result(response)
        except (WebSocketDisconnect, asyncio.TimeoutError, ValueError, TypeError, RuntimeError):
            try:
                await websocket.close(code=1008)
            except (RuntimeError, WebSocketDisconnect):
                pass
        finally:
            if connection is not None:
                async with self._registration:
                    if self._connection is connection:
                        self._connection = None
                for pending in connection.pending.values():
                    if not pending.done():
                        pending.set_result(None)

    async def request(self, request):
        if self.profile.protocol_version == 2:
            if self._require_private_boundary is None:
                raise ERPChannelError('Private native ERP route boundary is unavailable', request=request)
            try:
                private_identity = self._require_private_boundary()
                if (not isinstance(private_identity, dict)
                        or private_identity.get('target_id') != self.profile.target_id
                        or not isinstance(private_identity.get('owner_id'), str)
                        or not private_identity['owner_id']
                        or not isinstance(private_identity.get('project_id'), str)
                        or not private_identity['project_id']):
                    raise ValueError('Private native ERP target identity changed')
            except Exception:
                raise ERPChannelError(
                    'Private native ERP route boundary is unavailable', request=request
                ) from None
        url = request.url
        if url.scheme != 'https' or url.host != SITE or url.port not in (None, 443) or url.userinfo or url.fragment:
            raise ERPChannelError('Reverse channel destination is not the fixed ABiT ERP', request=request)
        try:
            path = validate_path(request.method, url.raw_path.decode('ascii'))
            headers = safe_headers(dict(request.headers), REQUEST_HEADERS)
        except (ValueError, UnicodeError) as error:
            raise ERPChannelError(str(error), request=request) from None
        body = bytearray()
        async for chunk in request.stream:
            body.extend(chunk)
            if len(body) > MAX_BODY:
                raise ERPChannelError('ERP channel request exceeds its 3MB bound', request=request)
        try:
            validate_body(request.method, path, headers, bytes(body))
        except (ValueError, UnicodeError, TypeError):
            raise ERPChannelError(
                'ERP channel body or native dispatcher field is not allowed', request=request
            ) from None
        v2_post = self.profile.protocol_version == 2 and request.method == 'POST'
        operation = _NATIVE_POST_OPERATION.get() if v2_post else None
        if v2_post and (operation is None or operation.target_id != self.profile.target_id):
            raise ERPChannelError('Native ERP POST has no owner-bound original operation', request=request)
        if v2_post and self._post_journal is None:
            raise ERPChannelError('Private native ERP POST ledger is unavailable', request=request)
        canary_error = None
        if v2_post:
            from open_webui.utils import agentic_canary_policy as canary
            try:
                canary.check_native_request(path, bytes(body), operation)
            except canary.CanaryHeld as error:
                # A confirmed original may still return its immutable receipt.
                # The journal must not create a new intent without a fresh permit.
                canary_error = error
        async with self._slots:
            connection = self._connection
            if not self.profile.enabled:
                raise ERPChannelError('Native ERP channel is disabled', request=request)
            if v2_post:
                fingerprint, body_hash = _request_fingerprint(
                    request.method, path, headers, bytes(body)
                )
                try:
                    ident, cached = self._post_journal.prepare(
                        operation, fingerprint, body_hash, headers,
                        owner_id=private_identity['owner_id'],
                        project_id=private_identity['project_id'],
                        allow_new=connection is not None and canary_error is None
                    )
                except ERPChannelError as error:
                    detail = (str(canary_error) if canary_error is not None
                              and not error.outcome_uncertain else str(error))
                    raise ERPChannelError(
                        detail, request=request, outcome_uncertain=error.outcome_uncertain
                    ) from None
                except (ValueError, sqlite3.Error, OSError):
                    raise ERPChannelError(
                        'Original native ERP POST identity or ledger is unavailable',
                        request=request, outcome_uncertain=True,
                    ) from None
                if cached is not None:
                    status, result_headers, data = cached
                    return httpx.Response(
                        status, headers=result_headers, content=data, request=request
                    )
                if canary_error is not None:
                    raise ERPChannelError(str(canary_error), request=request)
            else:
                ident = 'erp-http-' + secrets.token_hex(24)
            if connection is None:
                if request.method == 'GET':
                    raise ERPReadUnavailable('native_channel_not_connected', request=request)
                raise ERPChannelError('Authenticated native ERP channel is unavailable', request=request)
            future = asyncio.get_running_loop().create_future()
            connection.pending[ident] = future
            payload = {
                'type': 'request',
                'id': ident,
                'method': request.method,
                'path': path,
                'headers': headers,
                'body_base64': base64.b64encode(body).decode('ascii'),
            }
            try:
                async with connection.send_lock:
                    if self._connection is not connection:
                        if request.method == 'GET':
                            raise ERPReadUnavailable('native_read_interrupted', request=request)
                        raise ERPChannelError('Original native ERP channel disconnected', request=request)
                    if v2_post:
                        current_identity = self._require_private_boundary()
                        if (not isinstance(current_identity, dict)
                                or current_identity.get('target_id') != private_identity['target_id']
                                or current_identity.get('owner_id') != private_identity['owner_id']
                                or current_identity.get('project_id') != private_identity['project_id']):
                            raise ValueError('Private native ERP owner route changed before send')
                        canary.check_native_request(path, bytes(body), operation)
                        self._post_journal.mark_sent(ident)
                    await connection.websocket.send_text(_json(payload))
                response = await asyncio.wait_for(future, self.request_timeout)
                if response is None and request.method == 'GET':
                    raise ERPReadUnavailable('native_read_interrupted', request=request)
                if not response or response.get('type') == 'error':
                    raise ERPChannelError('Original native ERP HTTP outcome is unavailable', request=request)
                if set(response) != {'type', 'id', 'status', 'headers', 'body_base64'}:
                    raise ValueError('Malformed native ERP response')
                status = response['status']
                if not isinstance(status, int) or isinstance(status, bool) or not 200 <= status <= 599:
                    raise ValueError('Invalid native ERP HTTP status')
                if not isinstance(response['headers'], dict):
                    raise ValueError('Malformed native ERP response headers')
                result_headers = safe_headers(response['headers'], RESPONSE_HEADERS)
                data = base64.b64decode(response['body_base64'], validate=True)
                if len(data) > MAX_BODY:
                    raise ValueError('Native ERP response exceeds its 3MB bound')
                if v2_post:
                    self._post_journal.confirm(ident, status, result_headers, data)
                return httpx.Response(status, headers=result_headers, content=data, request=request)
            except asyncio.CancelledError:
                raise
            except ERPReadUnavailable:
                raise
            except (asyncio.TimeoutError, OSError, RuntimeError, sqlite3.Error) as error:
                if request.method == 'GET':
                    raise ERPReadUnavailable('native_read_interrupted', request=request) from None
                raise ERPChannelError(
                    'Original native ERP HTTP outcome is unavailable; reconcile its original receipt',
                    request=request, outcome_uncertain=True,
                ) from None
            except (ValueError, TypeError, ERPChannelError):
                raise ERPChannelError(
                    'Original native ERP HTTP outcome is unavailable; reconcile its original receipt',
                    request=request,
                    outcome_uncertain=request.method == 'POST',
                ) from None
            finally:
                if v2_post:
                    try:
                        self._post_journal.mark_uncertain(ident)
                    except (ValueError, sqlite3.Error, OSError):
                        # A sent record remains a safe hold if the ledger cannot be updated.
                        pass
                connection.pending.pop(ident, None)
                if not future.done():
                    future.cancel()


class ReverseERPTransport(httpx.AsyncBaseTransport):
    def __init__(self, channel):
        self.channel = channel

    async def handle_async_request(self, request):
        return await self.channel.request(request)

    async def aclose(self):
        # ERPClient instances share a long-lived server channel. Closing one
        # ordinary HTTP client must not close another client's authenticated WS.
        pass
