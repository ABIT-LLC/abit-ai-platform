"""Held, private-ledger owner worker for one source-pinned ERP v2 Project.

The old primary process never opens this ledger. All new event intent is
HMAC-verified at ingress; this worker rechecks its immutable route and the old
process identity before every unit. Native POST and Relay transports must
independently journal each original request before this worker is activated.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging

from open_webui.utils import agentic_governance as ledger

log = logging.getLogger(__name__)


class WorkerHeld(RuntimeError):
    """A new v2 effect cannot be safely started."""


def _boundary():
    from open_webui import owner_route_only

    if owner_route_only.OWNER_WORKER_ENABLED is not True:
        raise WorkerHeld('Dedicated owner worker is source-held')
    trust = owner_route_only.require_private_worker_boundary()
    return owner_route_only.APPROVED_LEDGER_PATH, trust


def _route(db, trust):
    route = db.execute(
        'SELECT owner,target_id,epoch,state FROM owner_route WHERE owner=?',
        (trust['owner_id'],),
    ).fetchone()
    owners = {row[0] for row in db.execute(
        'SELECT DISTINCT owner_id FROM governance_agent WHERE erp_project=?',
        (trust['project_id'],),
    )}
    if (route is None or route['state'] != 'enabled'
            or route['target_id'] != trust['target_id']
            or owners != {trust['owner_id']}):
        raise WorkerHeld('Dedicated Project route or roster is held')
    return route


def _pending_event(path, trust):
    with ledger.connect(path) as db:
        route = _route(db, trust)
        row = db.execute(
            """SELECT * FROM governance_inbox
               WHERE erp_project=? AND state='pending'
               ORDER BY received_at,event_id LIMIT 1""",
            (trust['project_id'],),
        ).fetchone()
    if row is None:
        return None
    try:
        event = json.loads(row['payload'])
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
        route = _route(db, trust)
        row = db.execute(
            """SELECT i.invocation_id,i.target_role FROM governance_invocation i
               JOIN owner_route_invocation p ON p.invocation_id=i.invocation_id
               WHERE i.erp_project=? AND i.state='queued'
                 AND i.automation_run_id IS NULL AND i.submitted_at IS NULL
                 AND p.owner=? AND p.target_id=? AND p.route_epoch=?
               ORDER BY i.created_at,i.invocation_id LIMIT 1""",
            (trust['project_id'], trust['owner_id'], trust['target_id'],
             route['epoch']),
        ).fetchone()
    return dict(row) if row else None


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
        return await scan_project(
            project, config=config, project_gate=primary._gate,
            dispatch=dispatch, db_path=path,
        )

    async def recover(project, task, explicit):
        _boundary()
        if project != trust['project_id']:
            raise WorkerHeld('ERP recovery Project differs from private worker')
        return _no_unresolved_original(path, project, task)

    _boundary()
    await process_event(
        event['event_id'], event, config=config, project_gate=primary._gate,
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
    receipt = await execute(
        row['invocation_id'], project_gate=primary._gate, config=config,
        adapter=DotAdapter(app, db_path=path), db_path=path,
    )
    if receipt:
        _boundary()
        async def dispatch(_invocation_id):
            return None  # The next tick claims the immutable successor.
        await advance(
            row['invocation_id'], receipt, config=config,
            project_gate=primary._gate, dispatch=dispatch, db_path=path,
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
