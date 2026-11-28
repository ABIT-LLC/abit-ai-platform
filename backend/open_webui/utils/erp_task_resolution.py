"""Persistent, opt-in ERPNext task intake for managed project agents."""
from open_webui.utils import agentic_maintenance as _agov_maintenance
import asyncio
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from html import escape
import json
from pathlib import Path
import sqlite3
import time
from urllib.parse import quote
from uuid import NAMESPACE_URL, uuid5

import httpx

from open_webui.utils.erp_workspace import WorkspaceConfigurationError, approved_workspace

ERP = 'https://erp.abit.ai'
ASSIGNEE = 'ai-developer@abitcons.com'
ASSIGNEE_NAME = 'ABIT AI Developer Agent'
LIMIT = 3
DURATION = 1200
DELIVERY_WAIT = 900
INTAKE = {'Open', 'Overdue'}
REOPENABLE = {'Completed', 'Pending Review', 'Failed'}
TERMINAL = REOPENABLE | {'Cancelled'}
EXECUTION_ID = 'custom_ai_relay_execution_id'
AGENT_URL = 'custom_abit_ai_agent_url'
DETAIL = 'custom_ai_relay_execution_detail'
RELAY_STATUS = 'custom_ai_relay_execution_status'


class Blocked(Exception):
    """An explicit prerequisite is missing."""


def key(*parts):
    return hashlib.sha256('\0'.join(map(str, parts)).encode()).hexdigest()


TASK_INPUTS = (
    'owner', 'project', 'type', 'subject', 'description', 'expected_time',
    'custom_chatgpt_project', 'custom_chatgpt_project_id', 'custom_acceptance_criteria',
    'custom_ai_dev_delivery_required',
)


def task_revision(task):
    inputs = {field: task.get(field) for field in TASK_INPUTS}
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, default=str).encode()).hexdigest()


def attempt_chat_url(attempt_id):
    return 'https://abit.ai/c/' + str(uuid5(NAMESPACE_URL, 'https://abit.ai/erp-attempt/' + attempt_id))


def execution_run_id(run):
    return key(ERP, run['agent'], run['cycle'])


def task_audit(task):
    try:
        audit = json.loads(task.get(DETAIL) or '{}')
        return audit if isinstance(audit, dict) else {}
    except (TypeError, ValueError):
        return {}


def audit_run_id(task):
    return task_audit(task).get('run_id')


def audit_status(task):
    return task_audit(task).get('status')


def agent_url(agent):
    return 'https://abit.ai/automations/' + agent


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec='seconds')


class ERPClient:
    def __init__(self, token_file):
        token = Path(token_file).read_text().strip()
        self.client = httpx.AsyncClient(base_url=ERP, timeout=8, follow_redirects=False,
                                        headers={'Authorization': 'token ' + token})

    async def request(self, method, path, **kwargs):
        retries = 2 if method == 'GET' else 0
        for attempt in range(retries + 1):
            try:
                response = await self.client.request(method, path, **kwargs)
                if response.is_error:
                    from open_webui.utils.erp_status_write import ERPResponseError
                    raise ERPResponseError(response)
                return response.json()
            except httpx.HTTPStatusError as error:
                if attempt == retries or error.response.status_code not in {408, 429, 500, 502, 503, 504}:
                    raise
            except httpx.TransportError:
                if attempt == retries:
                    raise
            await asyncio.sleep(attempt + 1)

    async def get(self, dt, name):
        doc = (await self.request('GET', f'/api/resource/{quote(dt, safe="")}/{quote(name, safe="")}'))['data']
        if dt == 'Task' and AGENT_URL not in doc:
            try:
                field = await self.get('Custom Field', 'Task-' + AGENT_URL)
            except httpx.HTTPStatusError as error:
                if error.response.status_code not in {403, 404}:
                    raise
            else:
                if (field.get('dt'), field.get('fieldname'), field.get('fieldtype'), field.get('options'),
                        field.get('hidden')) == ('Task', AGENT_URL, 'Data', 'URL', 0):
                    doc[AGENT_URL] = None
        return doc

    async def rows(self, dt, fields, filters):
        start = 0
        while True:
            result = (await self.request('GET', '/api/resource/' + quote(dt, safe=''), params={
                'fields': json.dumps(fields), 'filters': json.dumps(filters),
                'limit_page_length': 100, 'limit_start': start, 'order_by': 'name asc',
            }))['data']
            for row in result:
                yield row
            if len(result) < 100:
                return
            start += len(result)

    async def preflight(self):
        user = await self.get('User', ASSIGNEE)
        if (user.get('name'), user.get('full_name'), user.get('enabled')) != (ASSIGNEE, ASSIGNEE_NAME, 1):
            raise Blocked('ERP AI Developer assignment identity is unverified')
        field = await self.get('Property Setter', 'Task-status-options')
        if (field.get('doc_type'), field.get('field_name'), field.get('property')) != ('Task', 'status', 'options'):
            raise Blocked('ERP Task status override could not be verified')
        if not {'Working', 'Pending Review', 'Completed', 'Failed'} <= set(field['value'].splitlines()):
            raise Blocked('ERP Task requires Working, Pending Review and Failed status options')
        async for _ in self.rows('Workflow', ['name'], [['document_type', '=', 'Task'], ['is_active', '=', 1]]):
            raise Blocked('ERP Task has a workflow that requires explicit transition support')

    async def assignments(self, task_id=None):
        filters = [['reference_type', '=', 'Task'], ['status', '=', 'Open'], ['allocated_to', '=', ASSIGNEE]]
        if task_id:
            filters.append(['reference_name', '=', task_id])
        async for row in self.rows('ToDo', ['name', 'reference_name'], filters):
            yield row

    async def assigned(self, task):
        # The Task resource detail omits Frappe's internal _assign column.
        result = await self.request('GET', '/api/method/frappe.client.get_value', params={
            'doctype': 'Task', 'filters': task['name'], 'fieldname': '_assign',
        })
        if ASSIGNEE not in json.loads((result.get('message') or {}).get('_assign') or '[]'):
            return False
        async for _ in self.assignments(task['name']):
            return True
        return False

    async def save(self, task, changes):
        from open_webui.utils.erp_status_write import save_task
        return await save_task(self, task, changes)


    async def add_run_comment(self, task_id, run_id, text, chat_id):
        label = f'ABiT AI run {run_id}'
        filters = [
            ['reference_doctype', '=', 'Task'],
            ['reference_name', '=', task_id],
            ['comment_type', '=', 'Comment'],
            ['content', 'like', f'%{label}%'],
        ]
        # A previous POST can have committed even if its acknowledgement was lost.
        async for _ in self.rows('Comment', ['name'], filters):
            return
        from open_webui.utils.erp_activity_summary import activity_content
        content = activity_content(label, text)
        if chat_id:
            url = 'https://abit.ai/c/' + quote(chat_id, safe='')
            content += f'<p><a href="{url}">Open ABiT AI run</a></p>'
        author = (await self.request('GET', '/api/method/frappe.auth.get_logged_user'))['message']
        await self.request('POST', '/api/method/frappe.desk.form.utils.add_comment', json={
            'reference_doctype': 'Task', 'reference_name': task_id,
            'content': content, 'comment_email': author, 'comment_by': 'ABiT AI',
        })

class Store:
    """Read-only compatibility view of the retired ERP task execution ledger."""

    def __init__(self, path):
        self.path = Path(path)

    def get(self, task):
        if not self.path.is_file():
            return None
        uri = self.path.resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute('PRAGMA query_only=ON')
            try:
                row = db.execute('SELECT state FROM erp_runs WHERE task=?', (task,)).fetchone()
            except sqlite3.OperationalError as error:
                if 'no such table' in str(error).casefold():
                    return None
                raise
        return json.loads(row[0]) if row else None

    def history(self, task):
        if not self.path.is_file():
            return []
        uri = self.path.resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            db.execute('PRAGMA query_only=ON')
            try:
                rows = db.execute(
                    'SELECT state FROM erp_history WHERE task=? ORDER BY cycle', (task,)
                ).fetchall()
            except sqlite3.OperationalError as error:
                if 'no such table' in str(error).casefold():
                    return []
                raise
        return [json.loads(row[0]) for row in rows]
