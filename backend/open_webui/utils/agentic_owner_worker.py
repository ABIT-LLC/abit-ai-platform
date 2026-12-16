"""Held, private-ledger owner worker for one source-pinned ERP v2 Project.

The old primary process never opens this ledger. All new event intent is
HMAC-verified at ingress; this worker rechecks its immutable route and the old
process identity before every unit. Native POST and Relay transports must
independently journal each original request before this worker is activated.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
import hashlib
import json
import logging
import os
import re
import sqlite3
import stat

from open_webui.utils import agentic_governance as ledger
from open_webui.utils import agentic_canary_policy as canary

log = logging.getLogger(__name__)


class WorkerHeld(RuntimeError):
    """A new v2 effect cannot be safely started."""


_NATIVE_ORIGINAL = ContextVar('owner_route_native_original', default=None)
_NATIVE_ID = re.compile(r'[A-Za-z0-9_.:-]{8,160}\Z')


def native_step(kind, *identity):
    """Stable, explicit logical step; request bytes are journaled separately."""
    if not re.fullmatch(r'[a-z][a-z0-9-]{2,48}', kind) or not identity:
        raise ValueError('Original native step kind or identity is unavailable')
    encoded = json.dumps(identity, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
    return 'native-' + kind + '-' + hashlib.sha256(encoded.encode()).hexdigest()[:40]


@contextmanager
def native_original_scope(original_scope_id, *, target_id, route_epoch, bootstrap=False):
    """Carry one exact event, invocation, or signed gateway call into its POSTs."""
    from open_webui import owner_route_only

    if os.getenv('ABIT_CORE_STARTUP_PROFILE') != owner_route_only.PROFILE:
        yield
        return
    if (not isinstance(original_scope_id, str)
            or not _NATIVE_ID.fullmatch(original_scope_id)
            or not isinstance(target_id, str)
            or type(route_epoch) is not int or route_epoch < 1
            or type(bootstrap) is not bool
            or _NATIVE_ORIGINAL.get() is not None):
        raise WorkerHeld('Exact native original identity is unavailable')
    path, trust = _boundary()
    if trust['target_id'] != target_id:
        raise WorkerHeld('Native original target differs from source pin')
    if bootstrap:
        pending = _pending_event(path, trust)
        if (pending is None or pending['event_id'] != original_scope_id
                or pending['type'] != 'project.changed'
                or pending['route_binding']['route_epoch'] != route_epoch):
            raise WorkerHeld('First private Project event is unavailable')
    # Existing signed call receipts remain readable after a route is held.
    # New native effects recheck the enabled epoch in native_post_step.
    token = _NATIVE_ORIGINAL.set((original_scope_id, target_id, route_epoch, bootstrap))
    try:
        yield
    finally:
        _NATIVE_ORIGINAL.reset(token)


def native_post_step(step):
    """V1 remains unchanged; v2 cannot emit a POST outside one frozen original."""
    from open_webui import owner_route_only

    if os.getenv('ABIT_CORE_STARTUP_PROFILE') != owner_route_only.PROFILE:
        return nullcontext()
    original = _NATIVE_ORIGINAL.get()
    if original is None or not isinstance(step, str) or not _NATIVE_ID.fullmatch(step):
        raise WorkerHeld('Exact native POST scope or stable step is unavailable')
    path, trust = _boundary()
    if trust['target_id'] != original[1]:
        raise WorkerHeld('Native POST target differs from original')
    with ledger.connect(path) as db:
        route = _route(db, trust, bootstrap=original[3])
        if route['epoch'] != original[2]:
            raise WorkerHeld('Native POST route epoch changed')
    from open_webui.utils.agentic_erp_channel import native_post_operation

    return native_post_operation(original[0], step, target_id=original[1],
                                 route_epoch=original[2])


def _boundary():
    from open_webui import owner_route_only

    if owner_route_only.OWNER_WORKER_ENABLED is not True:
        raise WorkerHeld('Dedicated owner worker is source-held')
    trust = owner_route_only.require_private_worker_boundary()
    return owner_route_only.APPROVED_LEDGER_PATH, trust


def _route_ready():
    """A held unit is healthy but cannot start any original effect."""
    from open_webui.routers import agentic_owner_gateway as gateway

    path, trust = _boundary()
    with ledger.connect(path) as db:
        route = db.execute(
            'SELECT owner,target_id,epoch,state,key_sha256 FROM owner_route WHERE owner=?',
            (trust['owner_id'],),
        ).fetchone()
    if (route is None or route['target_id'] != trust['target_id']
            or route['key_sha256'] != gateway.V2_SIGNING_KEY_SHA256
            or type(route['epoch']) is not int or route['epoch'] < 1
            or route['state'] not in {'held', 'enabled'}):
        raise WorkerHeld('Private owner route CAS readback is unavailable')
    return route['state'] == 'enabled'


def _route(db, trust, *, bootstrap=False):
    route = db.execute(
        'SELECT owner,target_id,epoch,state FROM owner_route WHERE owner=?',
        (trust['owner_id'],),
    ).fetchone()
    owners = {row[0] for row in db.execute(
        'SELECT DISTINCT owner_id FROM governance_agent WHERE erp_project=?',
        (trust['project_id'],),
    )}
    if (route is None or route['state'] != 'enabled'
            or route['target_id'] != trust['target_id']):
        raise WorkerHeld('Dedicated Project route or roster is held')
    if owners != {trust['owner_id']}:
        if (not bootstrap or owners
                or db.execute('SELECT 1 FROM governance_invocation WHERE erp_project=? LIMIT 1',
                              (trust['project_id'],)).fetchone()
                or db.execute("SELECT 1 FROM governance_inbox WHERE erp_project=? AND state='processed' LIMIT 1",
                              (trust['project_id'],)).fetchone()):
            raise WorkerHeld('Dedicated Project roster is unavailable')
    return route


async def _private_gate(project, config):
    from open_webui.routers import agentic_governance as primary

    path, trust = _boundary()
    if project != trust['project_id']:
        raise WorkerHeld('Private ERP gate Project differs from source pin')
    with ledger.connect(path) as db:
        original = _NATIVE_ORIGINAL.get()
        _route(db, trust, bootstrap=bool(original and original[3]))
    return await primary._gate(project, config)


def _pending_event(path, trust):
    permit = canary.require_policy() if canary.is_private() else None
    with ledger.connect(path) as db:
        event = canary.bound_event(db, permit, required=False) if permit else None
        if permit is not None and event is None:
            return None
        event_id = event['event_id'] if event else None
        row = db.execute(
            """SELECT * FROM governance_inbox
               WHERE erp_project=? AND state='pending'
               AND (? IS NULL OR event_id=?)
               ORDER BY received_at,event_id LIMIT 1""",
            (trust['project_id'], event_id, event_id),
        ).fetchone()
    if row is None:
        return None
    try:
        event = json.loads(row['payload'])
        if not isinstance(event, dict):
            raise ValueError('Pinned event body is not an object')
        with ledger.connect(path) as db:
            route = _route(db, trust, bootstrap=event.get('type') == 'project.changed')
            canary.check_event(event, db, permit=permit)
        binding = event['route_binding']
        if (not isinstance(event, dict)
                or event['event_id'] != row['event_id']
                or event['project'] != row['erp_project']
                or hashlib.sha256(row['payload'].encode('utf-8')).hexdigest()
                != row['payload_hash']
                or not isinstance(binding, dict)
                or binding['project_id'] != trust['project_id']
                or binding['owner_id'] != trust['owner_id']
                or binding['target_id'] != trust['target_id']
                or type(binding['route_epoch']) is not int
                or binding['route_epoch'] != route['epoch']):
            raise ValueError('Pinned ERP v2 event changed after durable ingress')
    except (KeyError, TypeError, ValueError):
        raise WorkerHeld('Pinned ERP v2 event is unavailable') from None
    return event


def _queued_invocation(path, trust):
    with ledger.connect(path) as db:
        row = db.execute(
            """SELECT i.invocation_id,i.target_role,p.route_epoch FROM governance_invocation i
               JOIN owner_route_invocation p ON p.invocation_id=i.invocation_id
               WHERE i.erp_project=? AND i.state='queued'
                 AND i.automation_run_id IS NULL AND i.submitted_at IS NULL
                 AND p.owner=? AND p.target_id=?
               ORDER BY i.created_at,i.invocation_id LIMIT 1""",
            (trust['project_id'], trust['owner_id'], trust['target_id']),
        ).fetchone()
        if row is None:
            return None
        route = _route(db, trust)
        if row['route_epoch'] != route['epoch']:
            raise WorkerHeld('Pinned queued original belongs to another route epoch')
        if canary.is_private():
            original = db.execute('SELECT * FROM governance_invocation WHERE invocation_id=?',
                                  (row['invocation_id'],)).fetchone()
            canary.check_original(db, original)
    return dict(row)


def _no_unresolved_original(path, project, task=None):
    """A result/control event never replays an uncertain original."""
    with ledger.connect(path) as db:
        query = (
            "SELECT 1 FROM governance_invocation WHERE erp_project=? "
            "AND state IN ('running','uncertain','cancel_requested',"
            "'execution_finished','awaiting_approval')"
        )
        params = [project]
        if task:
            query += ' AND erp_task=?'
            params.append(task)
        if db.execute(query + ' LIMIT 1', params).fetchone():
            raise WorkerHeld('Original v2 execution requires exact receipt recovery')
    return []


def _recoverable_original(path, trust):
    """Select only one already submitted, route-pinned private original."""
    from open_webui.utils.agentic_bridge import stable_run_id

    with ledger.connect(path) as db:
        rows = db.execute(
            """SELECT i.*,p.owner AS route_owner,p.target_id AS pinned_target,
                      p.route_epoch AS pinned_epoch,p.key_sha256 AS pinned_key
               FROM governance_invocation i
               JOIN owner_route_invocation p ON p.invocation_id=i.invocation_id
               WHERE i.erp_project=? AND i.state IN
                    ('running','uncertain','execution_finished')
               ORDER BY i.created_at,i.invocation_id LIMIT 2""",
            (trust['project_id'],),
        ).fetchall()
    if not rows:
        return None
    if len(rows) != 1:
        raise WorkerHeld('Multiple unresolved private originals require separate reconciliation')
    with ledger.connect(path) as db:
        route = _route(db, trust)
    row = dict(rows[0])
    from open_webui.routers import agentic_owner_gateway as gateway

    if (row['route_owner'] != trust['owner_id']
            or row['pinned_target'] != trust['target_id']
            or row['pinned_epoch'] != route['epoch']
            or row['pinned_key'] != gateway.V2_SIGNING_KEY_SHA256
            or row['submitted_at'] is None or row['dispatch_attempts'] != 1
            or row['automation_run_id'] != stable_run_id(row['invocation_id'])):
        raise WorkerHeld('Submitted original or immutable owner route differs')
    return row


def _private_original_snapshot(path, trust, row):
    """Verify one stored v2 envelope against Core's exact signed admission."""
    from open_webui.utils.erp_dot_execution import primary_journal_path
    from open_webui.utils.abitdot_primary import (
        dot_primary_key, verify_saved_scope_receipt,
    )
    from open_webui.utils.agentic_bridge import digest
    from open_webui.utils.agentic_relay_scope import handoff_scope
    from open_webui.utils.agentic_relay_scope_v2 import core_original_receipt

    journal = primary_journal_path()
    if journal.parent != path.parent:
        raise WorkerHeld('Original private Dot journal differs from private ledger')
    try:
        info = journal.lstat()
    except OSError:
        raise WorkerHeld('Original private Dot journal is unavailable') from None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise WorkerHeld('Original private Dot journal ownership or mode differs')
    with sqlite3.connect(journal.as_uri() + '?mode=ro', uri=True) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        original = db.execute(
            'SELECT * FROM dot_primary_runs WHERE owner=? AND automation_id=? AND original_run_id=?',
            (trust['owner_id'], row['agent_id'], row['automation_run_id']),
        ).fetchone()
        original = dict(original) if original else None
    if original is None:
        raise WorkerHeld('Submitted v2 original has no durable Dot envelope')
    envelope = json.loads(original['envelope_json'])
    scope = envelope.get('governance_scope', {}).get('scope')
    if not isinstance(scope, dict):
        raise WorkerHeld('Submitted v2 original has no signed owner scope')
    expected = {
        'owner': trust['owner_id'], 'project_id': trust['project_id'],
        'invocation_id': row['invocation_id'], 'task_id': row['erp_task'],
        'agent_id': row['agent_id'], 'role': row['target_role'],
        'run_id': row['automation_run_id'], 'work_packet_digest': row['packet_hash'],
    }
    if (envelope.get('owner_id') != trust['owner_id']
            or envelope.get('automation_id') != row['agent_id']
            or envelope.get('run_id') != row['automation_run_id']
            or envelope.get('idempotency_key') != dot_primary_key(
                trust['owner_id'], row['agent_id'], row['automation_run_id'])
            or envelope.get('governance_scope', {}).get('protocol_version') != 2
            or any(scope.get(key) != value for key, value in expected.items())):
        raise WorkerHeld('Submitted v2 Dot envelope differs from private invocation')
    admitted = handoff_scope(envelope, scope['account_id'], fresh=False)
    signed = core_original_receipt(admitted)
    receipt = signed.get('admission_receipt') if isinstance(signed, dict) else None
    binding = receipt.get('route_binding', {}).get('binding') if isinstance(receipt, dict) else None
    if (not isinstance(signed, dict) or signed.get('protocol_version') != 2
            or not isinstance(binding, dict)
            or receipt.get('invocation_id') != row['invocation_id']
            or receipt.get('run_id') != row['automation_run_id']
            or receipt.get('work_packet_digest') != row['packet_hash']
            or receipt.get('owner') != trust['owner_id']
            or binding.get('owner') != trust['owner_id']
            or binding.get('target_id') != trust['target_id']
            or binding.get('route_epoch') != row['pinned_epoch']
            or binding.get('session_id') != admitted['submission_proof']['gateway_session_id']):
        raise WorkerHeld('Signed original admission receipt differs from private route')
    if original['status'] == 'delegated':
        if (not original['scope_receipt_json']
                or json.loads(original['scope_receipt_json']) != receipt):
            raise WorkerHeld('Saved provider receipt differs from signed original admission')
        verify_saved_scope_receipt(original)
    elif original['status'] not in {'unknown', 'unavailable', 'dispatching'}:
        raise WorkerHeld('Original Dot delivery state is not recoverable')
    return original, digest(receipt)


async def _read_only_publication(row, saved, bridge, path):
    """GET the exact ERP result receipt; never publish an unknown result."""
    from open_webui.utils.agentic_result_store import publication_receipt, get_result
    from open_webui.utils.agentic_publication_receipts import (
        observed_receipt, validate_saved_receipt,
    )
    from open_webui.utils.agentic_bridge import digest

    if (saved['invocation_id'] != row['invocation_id']
            or saved['run_id'] != row['automation_run_id']
            or saved['event'].get('invocation_id') != row['invocation_id']
            or saved['event'].get('run_id') != row['automation_run_id']
            or saved['event'].get('project_id') != row['erp_project']
            or saved['event'].get('task_id') != row['erp_task']
            or saved['phase'] not in {'pending', 'uncertain', 'published'}
            or digest(saved['result']) != saved['result_sha256']):
        raise WorkerHeld('Recorded private result differs from original invocation')
    if saved['phase'] == 'published':
        return validate_saved_receipt(saved)
    response = await bridge.erp.request(
        'GET', '/api/method/abit_ai_assistant.agentic_control.get_result_receipt',
        params={
            'event_id': saved['event']['event_id'],
            'project_id': saved['event']['project_id'],
            'task_id': saved['event']['task_id'],
        },
        headers={'X-ABIT-Agentic-Bridge': bridge.secret},
    )
    observed = observed_receipt(saved['event'], response)
    if observed is None:
        return None
    receipt, native_digest = observed
    publication_receipt(row['invocation_id'], receipt, path,
                        native_content_sha256=native_digest)
    return validate_saved_receipt(get_result(row['invocation_id'], path))


async def recover_one_original(app):
    """Observe or settle one exact submitted v2 original without reissuing it."""
    path, trust = _boundary()
    row = _recoverable_original(path, trust)
    if row is None:
        return None
    from open_webui.routers import agentic_governance as primary
    from open_webui.utils.agentic_bridge import ERPBridge
    from open_webui.utils.agentic_erp_runtime import configured_channel_v2
    from open_webui.utils.agentic_executor import DotAdapter
    from open_webui.utils.agentic_orchestrator import advance
    from open_webui.utils.agentic_recovery import recover_original
    from open_webui.utils.agentic_result_store import get_result

    if not configured_channel_v2().status()['connected']:
        raise WorkerHeld('Dedicated native ERP channel is disconnected')
    original, admission_digest = _private_original_snapshot(path, trust, row)
    config = primary._config()
    saved = get_result(row['invocation_id'], path)
    bridge = ERPBridge(config)
    try:
        with native_original_scope(row['invocation_id'], target_id=trust['target_id'],
                                   route_epoch=row['pinned_epoch']):
            if saved:
                if original['status'] != 'delegated':
                    raise WorkerHeld('Recorded result has no verified provider reply')
                receipt = await _read_only_publication(row, saved, bridge, path)
            else:
                if row['state'] == 'execution_finished':
                    raise WorkerHeld('Finished original has no saved result')
                receipt = await recover_original(
                    row['invocation_id'], config=config, project_gate=_private_gate,
                    bridge=bridge, app=app, db_path=path,
                    adapter=DotAdapter(app, db_path=path), submitted_v2=True,
                    submitted_v2_admission_digest=admission_digest,
                )
            if not receipt:
                return False
            # The result's exact original event/receipt is verified again
            # immediately before any successor can be created.
            verified = get_result(row['invocation_id'], path)
            if verified is None or verified['phase'] != 'published':
                raise WorkerHeld('Original publication receipt is unavailable')
            from open_webui.utils.agentic_publication_receipts import validate_saved_receipt

            if receipt != validate_saved_receipt(verified):
                raise WorkerHeld('Original publication receipt changed before advance')
            _boundary()
            if canary.is_private():
                # A saved original is evidence, never authority for a successor.
                return True
            async def dispatch(_invocation_id):
                return None
            await advance(
                row['invocation_id'], receipt, config=config,
                project_gate=_private_gate, dispatch=dispatch, db_path=path,
                bridge=bridge,
            )
            return True
    finally:
        await bridge.close()


async def process_one_event(app):
    """Process one durable event with the ordinary Core lifecycle on private DB."""
    path, trust = _boundary()
    event = _pending_event(path, trust)
    if event is None:
        return False
    from open_webui.routers import agentic_governance as primary
    from open_webui.utils.agentic_bridge import ERPBridge
    from open_webui.utils.agentic_events import process_event
    from open_webui.utils.agentic_orchestrator import scan_project
    from open_webui.utils.agentic_erp_runtime import configured_channel_v2

    channel = configured_channel_v2()
    if not channel.status()['connected']:
        raise WorkerHeld('Dedicated native ERP channel is disconnected')
    config = primary._config()

    async def dispatch(_invocation_id):
        # The next serialized tick performs a separate fenced claim.
        return None

    async def provision(project):
        _boundary()
        if project != trust['project_id']:
            raise WorkerHeld('ERP event Project differs from private worker')
        return await primary._provision_project(project, db_path=path)

    async def scan(project):
        _boundary()
        if project != trust['project_id']:
            raise WorkerHeld('ERP scan Project differs from private worker')
        if canary.is_private():
            return None  # Canary enrollment/execution never scans or picks another Task.
        return await scan_project(
            project, config=config, project_gate=_private_gate,
            dispatch=dispatch, db_path=path,
        )

    async def recover(project, task, explicit):
        _boundary()
        if project != trust['project_id']:
            raise WorkerHeld('ERP recovery Project differs from private worker')
        return _no_unresolved_original(path, project, task)

    _boundary()
    with native_original_scope(event['event_id'], target_id=trust['target_id'],
                               route_epoch=event['route_binding']['route_epoch'],
                               bootstrap=event['type'] == 'project.changed'):
        with canary.event_scope(event):
            await process_event(
                event['event_id'], event, config=config, project_gate=_private_gate,
                provision=provision, bridge_factory=ERPBridge, dispatch=dispatch,
                scan=scan, recover=recover, db_path=path,
            )
    return True


async def execute_one_invocation(app):
    """Run one unsubmitted pinned original; uncertain work remains held."""
    path, trust = _boundary()
    row = _queued_invocation(path, trust)
    if row is None:
        return False
    if row['target_role'] == 'it_manager':
        raise WorkerHeld('IT native execution needs a separately reviewed owner adapter')
    from open_webui.routers import agentic_governance as primary
    from open_webui.utils.agentic_executor import DotAdapter, execute
    from open_webui.utils.agentic_orchestrator import advance
    from open_webui.utils.agentic_erp_runtime import configured_channel_v2

    if not configured_channel_v2().status()['connected']:
        raise WorkerHeld('Dedicated native ERP channel is disconnected')
    config = primary._config()
    _boundary()
    with native_original_scope(row['invocation_id'], target_id=trust['target_id'],
                               route_epoch=row['route_epoch']):
        receipt = await execute(
            row['invocation_id'], project_gate=_private_gate, config=config,
            adapter=DotAdapter(app, db_path=path), db_path=path,
        )
        if receipt:
            _boundary()
            if canary.is_private():
                return True  # Preserve the one checkpoint; no handoff, fanout or continuation.
            async def dispatch(_invocation_id):
                return None  # The next tick claims the immutable successor.
            await advance(
                row['invocation_id'], receipt, config=config,
                project_gate=_private_gate, dispatch=dispatch, db_path=path,
            )
    return True


class OwnerWorker:
    """One serialized loop; neither import nor route construction starts it."""

    def __init__(self, app):
        self.app = app
        self.wakeup = asyncio.Event()
        self.task = None

    def wake(self):
        self.wakeup.set()

    async def tick(self):
        if not _route_ready():
            return False
        permit = canary.require_policy() if canary.is_private() else None
        if permit is not None and permit.phase == 'enrollment':
            return await process_one_event(self.app)
        recovered = await recover_one_original(self.app)
        if recovered is not None:
            return recovered
        if await process_one_event(self.app):
            return True
        return await execute_one_invocation(self.app)

    async def run(self):
        while True:
            self.wakeup.clear()
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception('Owner v2 original held for exact reconciliation')
            try:
                await asyncio.wait_for(self.wakeup.wait(), 5)
            except asyncio.TimeoutError:
                pass
