"""Separate protocol-2 native ABiT ERP reverse client; no shell/SQL/model execution.

Requires existing httpx and websockets packages. A reviewed deployment supplies
private API/control-token files. This program neither creates credentials nor
prints native requests, replies, credentials or exception details.
"""

from __future__ import annotations
import asyncio
import base64
import hashlib
import hmac
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import default as mime_policy
import json
import os
from pathlib import Path
import re
import stat
import sqlite3
import ssl
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

import httpx
import websockets

# This policy is repeated on both sides. The focused suite verifies exact parity.
MAX_FRAME = 4 * 1024 * 1024

MAX_BODY = 3_000_000

MAX_CONCURRENCY = 8

SITE = 'erp.abit.ai'

SERVICE_USER = 'ai-developer@abitcons.com'

# Reviewed source pins bind target, owner, epoch and private paths. Config,
# environment and CLI arguments cannot grant or change these identities.
APPROVED_OWNER_ID = '03519eef-e01d-4c45-8e07-266b35d0ac91'
APPROVED_TARGET_ID = 'E28408DAF224F95B58BB722955E18119'
APPROVED_ROUTE_EPOCH = 2
APPROVED_CONFIG_PATH = '/srv/erp/channel-v2-separate/config.json'
APPROVED_CONTROL_TOKEN_PATH = '/srv/erp/channel-v2-separate/control-token'
APPROVED_POST_JOURNAL_PATH = '/var/lib/abit-erp-agentic-channel-v2/post.sqlite'
V2_WSS = 'wss://127.0.0.1:18444/api/v1/agentic/erp-channel/v2'
V2_PATH = '/api/v1/agentic/erp-channel/v2'
V2_TLS_DIR = Path('/var/lib/abit-erp-agentic-channel-v2')
V2_SERVER_CA_FILE = Path('/var/lib/abit-erp-agentic-channel-v2/server-ca.pem')
V2_CLIENT_CERT_FILE = Path('/var/lib/abit-erp-agentic-channel-v2/client-cert.pem')
V2_CLIENT_KEY_FILE = Path('/var/lib/abit-erp-agentic-channel-v2/client-key.pem')
V2_SERVER_CA_SHA256 = '5609796520e77e4ffe29979b6a879528d5e9f98c65565f5655199df7fba0ed77'
V2_CLIENT_CERT_SHA256 = '308258bbe21f9cdb8ecd325d957478757d73feb880b566d515080574c5d65ae1'
V2_CLIENT_KEY_SHA256 = '544ab64a9d3349e3b5421ec792de6ef33af2abc7ec8a4098438f97e1a7bb705b'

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


def private_text(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError('ERP channel credential path must be server absolute')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 16384:
            raise ValueError('ERP channel credentials require a private regular server file')
        return os.read(fd, 16385).decode('utf-8').strip()
    finally:
        os.close(fd)


def _pinned_tls_file(path, expected, limit):
    if (not isinstance(path, Path) or path.parent != V2_TLS_DIR
            or re.fullmatch(r'[0-9a-f]{64}', expected or '') is None):
        raise ValueError('Reviewed guest v2 TLS file pin is unavailable')
    parent_fd = os.open(V2_TLS_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(parent_fd)
        if (parent.st_uid != os.geteuid() or parent.st_gid != os.getegid()
                or stat.S_IMODE(parent.st_mode) != 0o700):
            raise ValueError('Guest v2 TLS directory custody changed')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_gid != os.getegid()
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_nlink != 1 or not 0 < before.st_size <= limit):
                raise ValueError('Guest v2 TLS file custody changed')
            raw = os.read(fd, limit + 1)
            after = os.fstat(fd)
            if (len(raw) != before.st_size or after.st_dev != before.st_dev
                    or after.st_ino != before.st_ino
                    or after.st_mtime_ns != before.st_mtime_ns
                    or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected)):
                raise ValueError('Guest v2 TLS file digest changed')
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
    return path


def _v2_tls_context():
    ca = _pinned_tls_file(V2_SERVER_CA_FILE, V2_SERVER_CA_SHA256, 16384)
    cert = _pinned_tls_file(V2_CLIENT_CERT_FILE, V2_CLIENT_CERT_SHA256, 16384)
    key = _pinned_tls_file(V2_CLIENT_KEY_FILE, V2_CLIENT_KEY_SHA256, 8192)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(ca))
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    for path, digest, limit in ((ca, V2_SERVER_CA_SHA256, 16384),
                                (cert, V2_CLIENT_CERT_SHA256, 16384),
                                (key, V2_CLIENT_KEY_SHA256, 8192)):
        _pinned_tls_file(path, digest, limit)
    return context


@dataclass(frozen=True)
class ClientConfig:
    bridge_id: str
    local_base: str
    native_token_file: str
    control_token_file: str
    owner_id: str
    target_id: str
    route_epoch: int
    protocol_version: int = 2
    site: str = SITE
    service_user: str = SERVICE_USER

    def __post_init__(self):
        local = urlsplit(self.local_base)
        if (
            not IDENTITY.fullmatch(self.bridge_id)
            or not isinstance(APPROVED_OWNER_ID, str)
            or self.owner_id != APPROVED_OWNER_ID
            or not isinstance(APPROVED_TARGET_ID, str)
            or self.target_id != APPROVED_TARGET_ID
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}', self.target_id)
            or type(APPROVED_ROUTE_EPOCH) is not int
            or type(self.route_epoch) is not int
            or self.route_epoch != APPROVED_ROUTE_EPOCH
            or self.route_epoch < 1
            or type(self.protocol_version) is not int
            or self.protocol_version != 2
            or not isinstance(APPROVED_CONTROL_TOKEN_PATH, str)
            or self.control_token_file != APPROVED_CONTROL_TOKEN_PATH
            or self.site != SITE
            or self.service_user != SERVICE_USER
            or local.scheme != 'http'
            or local.hostname != '127.0.0.1'
            or not local.port
            or local.username
            or local.password
            or local.query
            or local.fragment
            or local.path not in {'', '/'}
        ):
            raise ValueError('ERP channel requires its reviewed fixed native localhost identity')


def _request_fingerprint(method, path, headers, body):
    body_hash = hashlib.sha256(body).hexdigest()
    exact = _json([method, path, sorted(headers.items()), body_hash]).encode('utf-8')
    return hashlib.sha256(exact).hexdigest(), body_hash


class GuestPostJournal:
    """Durable guest-side fence for the original Core request ID across reconnects."""

    def __init__(self, path):
        if path is None:
            raise ValueError('Private guest native POST journal source pin is unavailable')
        self.path = Path(path)
        self._connect().close()

    def _connect(self):
        path = self.path
        if not path.is_absolute():
            raise ValueError('Private guest native POST journal path must be absolute')
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent = os.fstat(parent_fd)
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                    or stat.S_IMODE(parent.st_mode) != 0o700):
                raise ValueError('Private guest native POST journal directory is unavailable')
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError('Private guest native POST journal file is unavailable')
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        db = sqlite3.connect(str(path), timeout=5, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA synchronous=FULL')
            schema = '''CREATE TABLE guest_post_v2 (
                request_id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                route_epoch INTEGER NOT NULL,
                owner_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                body_sha256 TEXT NOT NULL,
                phase TEXT NOT NULL CHECK(phase IN ('prepared','sent','confirmed','uncertain')),
                status INTEGER,
                response_headers TEXT,
                response_body BLOB
            )'''
            installed = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='guest_post_v2'"
            ).fetchone()
            if installed is None:
                db.execute(schema)
                installed = db.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='guest_post_v2'"
                ).fetchone()
            if installed is None or installed['sql'] != schema:
                raise ValueError('Native ERP POST journal schema differs from reviewed source')
            extras = db.execute(
                "SELECT name FROM sqlite_master WHERE tbl_name='guest_post_v2' "
                "AND type IN ('trigger','index') AND sql IS NOT NULL"
            ).fetchall()
            if extras:
                raise ValueError('Native ERP POST journal has unreviewed triggers or indexes')
            return db
        except BaseException:
            db.close()
            raise

    def prepare(self, ident, config, fingerprint, body_hash):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT * FROM guest_post_v2 WHERE request_id=?', (ident,)).fetchone()
            if row is None:
                db.execute(
                    '''INSERT INTO guest_post_v2
                    (request_id,target_id,route_epoch,owner_id,fingerprint,body_sha256,phase)
                    VALUES (?,?,?,?,?,?,'prepared')''',
                    (ident, config.target_id, config.route_epoch, config.owner_id,
                     fingerprint, body_hash),
                )
                db.execute('COMMIT')
                return 'new', None
            if (row['target_id'] != config.target_id
                    or row['route_epoch'] != config.route_epoch
                    or row['owner_id'] != config.owner_id
                    or row['fingerprint'] != fingerprint
                    or row['body_sha256'] != body_hash):
                raise ValueError('Original native ERP POST request identity changed')
            if row['phase'] != 'confirmed':
                db.execute('COMMIT')
                return row['phase'], None
            if (not isinstance(row['status'], int)
                    or not 200 <= row['status'] <= 599
                    or not isinstance(row['response_body'], bytes)
                    or len(row['response_body']) > MAX_BODY):
                raise ValueError('Confirmed native ERP response journal is malformed')
            headers = json.loads(row['response_headers'])
            if not isinstance(headers, dict) or safe_headers(headers, RESPONSE_HEADERS) != headers:
                raise ValueError('Confirmed native ERP response headers are malformed')
            db.execute('COMMIT')
            return 'confirmed', (row['status'], headers, row['response_body'])
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()

    def mark_sent(self, ident):
        self._advance(ident, 'sent', ('prepared',))

    def mark_uncertain(self, ident):
        self._advance(ident, 'uncertain', ('prepared', 'sent'))

    def _advance(self, ident, phase, choices):
        db = self._connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            changed = db.execute(
                'UPDATE guest_post_v2 SET phase=? WHERE request_id=? AND phase IN ('
                + ','.join('?' for _ in choices) + ')',
                (phase, ident, *choices),
            ).rowcount
            if changed != 1 and phase != 'uncertain':
                raise ValueError('Guest native ERP POST journal phase changed')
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
                '''UPDATE guest_post_v2
                   SET phase='confirmed',status=?,response_headers=?,response_body=?
                   WHERE request_id=? AND phase='sent' ''',
                (status, _json(headers), bytes(body), ident),
            ).rowcount
            if changed != 1:
                raise ValueError('Guest native ERP POST journal cannot confirm a non-sent request')
            db.execute('COMMIT')
        except BaseException:
            if db.in_transaction:
                db.execute('ROLLBACK')
            raise
        finally:
            db.close()


class NativeERPChannelClient:
    def __init__(self, config: ClientConfig, *, _test_channel_url=None,
                 _test_post_journal_path=None):
        self.config = config
        self.channel_url = V2_WSS
        if _test_channel_url is not None:
            parsed = urlsplit(_test_channel_url)
            if (
                parsed.scheme != 'ws'
                or parsed.hostname != '127.0.0.1'
                or not parsed.port
                or parsed.path != V2_PATH
                or parsed.query or parsed.fragment or parsed.username or parsed.password
            ):
                raise ValueError('Controlled protocol tests require a loopback channel')
            self.channel_url = _test_channel_url
        if _test_post_journal_path is not None and _test_channel_url is None:
            raise ValueError('Controlled guest journal tests require a loopback channel')
        journal_path = (_test_post_journal_path if _test_post_journal_path is not None
                        else APPROVED_POST_JOURNAL_PATH)
        self._post_journal = GuestPostJournal(journal_path) if journal_path is not None else None
        self._http = None

    async def dispatch(self, request):
        ident = request.get('id')
        if (
            set(request) != {'type', 'id', 'method', 'path', 'headers', 'body_base64'}
            or request.get('type') != 'request'
            or not isinstance(ident, str)
            or not IDENTITY.fullmatch(ident)
        ):
            raise ValueError('Malformed native ERP request frame')
        path = validate_path(request['method'], request['path'])
        if not isinstance(request['headers'], dict) or set(request['headers']) - REQUEST_HEADERS:
            raise ValueError('Unexpected native ERP request headers')
        headers = safe_headers(request['headers'], REQUEST_HEADERS)
        body = base64.b64decode(request['body_base64'], validate=True)
        if len(body) > MAX_BODY:
            raise ValueError('Native ERP request exceeds its fixed body protocol')
        validate_body(request['method'], path, headers, body)
        is_post = request['method'] == 'POST'
        if is_post:
            if self._post_journal is None:
                return {'type': 'error', 'id': ident, 'code': 'native_post_journal_unavailable'}
            fingerprint, body_hash = _request_fingerprint(request['method'], path, headers, body)
            try:
                phase, cached = self._post_journal.prepare(
                    ident, self.config, fingerprint, body_hash
                )
            except (ValueError, sqlite3.Error, OSError):
                return {'type': 'error', 'id': ident, 'code': 'native_post_identity_unavailable'}
            if cached is not None:
                status, result_headers, data = cached
                return {
                    'type': 'response', 'id': ident, 'status': status,
                    'headers': result_headers, 'body_base64': base64.b64encode(data).decode('ascii'),
                }
            if phase != 'new':
                return {'type': 'error', 'id': ident, 'code': 'native_http_outcome_unavailable'}
        try:
            if is_post:
                self._post_journal.mark_sent(ident)
            async with self._http.stream(request['method'], path, content=body, headers=headers) as response:
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX_BODY:
                        raise ValueError('Native ERP response exceeds its fixed body limit')
                result_headers = safe_headers(dict(response.headers), RESPONSE_HEADERS)
                if (type(response.status_code) is not int
                        or not 200 <= response.status_code <= 599):
                    raise ValueError('Native ERP HTTP status is outside the fixed protocol')
                if is_post:
                    self._post_journal.confirm(ident, response.status_code, result_headers, data)
                return {
                    'type': 'response',
                    'id': ident,
                    'status': response.status_code,
                    'headers': result_headers,
                    'body_base64': base64.b64encode(data).decode('ascii'),
                }
        except (httpx.HTTPError, ValueError, sqlite3.Error, OSError):
            # A native write might have committed. The same request ID will
            # never issue another POST; existing native receipts reconcile it.
            return {'type': 'error', 'id': ident, 'code': 'native_http_outcome_unavailable'}
        finally:
            if is_post:
                try:
                    self._post_journal.mark_uncertain(ident)
                except (ValueError, sqlite3.Error, OSError):
                    # A sent record is itself a durable no-replay hold.
                    pass

    async def run_once(self):
        if self._post_journal is None:
            raise ValueError('Private guest native POST journal source pin is unavailable')
        value = json.loads(private_text(self.config.native_token_file))
        if (
            not isinstance(value, dict)
            or set(value) != {'schema_version', 'erp_user', 'api_key', 'api_secret'}
            or type(value['schema_version']) is not int
            or value['schema_version'] != 1
            or value['erp_user'] != self.config.service_user
            or any(
                not isinstance(value[key], str) or not re.fullmatch(r'[A-Za-z0-9_-]{8,256}', value[key])
                for key in ['api_key', 'api_secret']
            )
        ):
            raise ValueError('Private native channel identity is unavailable')
        native = value['api_key'] + ':' + value['api_secret']
        control = private_text(self.config.control_token_file)
        if not re.fullmatch(r'[A-Za-z0-9_-]{8,256}:[A-Za-z0-9_-]{8,256}', native) or len(control) < 32:
            raise ValueError('Private native channel credentials are unavailable')
        tasks = set()

        async def authenticate(request):
            request.headers.pop('cookie', None)
            request.headers['Authorization'] = 'token ' + native
            request.headers['Host'] = self.config.site

        async with httpx.AsyncClient(
            base_url=self.config.local_base,
            timeout=8,
            trust_env=False,
            follow_redirects=False,
            headers={'Authorization': 'token ' + native, 'Host': self.config.site},
            event_hooks={'request': [authenticate]},
        ) as client:
            self._http = client
            async with client.stream('GET', '/api/method/frappe.auth.get_logged_user') as identity:
                data = bytearray()
                async for chunk in identity.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > 16384:
                        raise ValueError('Native API identity exceeded its fixed response bound')
                if identity.status_code != 200 or json.loads(data) != {'message': self.config.service_user}:
                    raise ValueError('Native API user did not match the configured service identity')
            try:
                tls_context = _v2_tls_context() if self.channel_url == V2_WSS else None
                async with websockets.connect(
                    self.channel_url,
                    ssl=tls_context,
                    additional_headers={'X-ABIT-ERP-Control': control},
                    proxy=None,
                    max_size=MAX_FRAME,
                    max_queue=8,
                    compression=None,
                    open_timeout=10,
                    ping_interval=20,
                    ping_timeout=20,
                    close_timeout=2,
                ) as channel:
                    await channel.send(
                        _json(
                            {
                                'type': 'hello',
                                'protocol_version': 2,
                                'bridge_id': self.config.bridge_id,
                                'site': self.config.site,
                                'service_user': self.config.service_user,
                                'target_id': self.config.target_id,
                            }
                        )
                    )
                    if json.loads(await asyncio.wait_for(channel.recv(), 5)) != {
                        'type': 'ready',
                        'protocol_version': 2,
                        'target_id': self.config.target_id,
                    }:
                        raise ValueError('Core did not accept the exact native ERP identity')
                    send_lock = asyncio.Lock()
                    seen = set()

                    async def process(request):
                        response = await self.dispatch(request)
                        async with send_lock:
                            await channel.send(_json(response))

                    async for raw in channel:
                        if not isinstance(raw, str) or len(raw.encode()) > MAX_FRAME or len(tasks) >= MAX_CONCURRENCY:
                            raise ValueError('Native ERP channel frame/concurrency exceeds its limit')
                        request = json.loads(raw)
                        if not isinstance(request, dict):
                            raise ValueError('Malformed native request')
                        ident = request.get('id')
                        if (
                            not isinstance(ident, str)
                            or not IDENTITY.fullmatch(ident)
                            or ident in seen
                            or len(seen) >= 4096
                        ):
                            raise ValueError('Native request identity is duplicate or exceeds the connection bound')
                        seen.add(ident)
                        task = asyncio.create_task(process(request))
                        tasks.add(task)
                        task.add_done_callback(tasks.discard)
                        # Observe completed protocol failures without logging
                        # raw native state or leaving unbounded task exceptions.
                        task.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                self._http = None


async def main(config_path):
    if (not isinstance(APPROVED_CONFIG_PATH, str)
            or config_path != APPROVED_CONFIG_PATH):
        raise ValueError('Approved v2 channel config path is unavailable')
    value = json.loads(private_text(config_path))
    if (not isinstance(value, dict)
            or set(value) != {'bridge_id', 'local_base', 'native_token_file',
                              'control_token_file', 'owner_id', 'target_id',
                              'route_epoch', 'protocol_version', 'site', 'service_user'}):
        raise ValueError('Private protocol-2 channel config is incomplete')
    config = ClientConfig(**value)
    client = NativeERPChannelClient(config)
    while True:
        try:
            await client.run_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Transport reconnect never resubmits prior native requests.
            print('ERP reverse channel unavailable; reconnecting', flush=True)
        await asyncio.sleep(5)


if __name__ == '__main__':
    import sys

    if len(sys.argv) != 2:
        raise SystemExit('Usage: erp_channel_client_v2.py /reviewed/private/channel-v2-config.json')
    asyncio.run(main(sys.argv[1]))
