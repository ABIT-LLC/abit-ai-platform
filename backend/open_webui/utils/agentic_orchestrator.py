"""Event-driven lifecycle after *published* ERP results, without model replay.

Each branch is authorized by its exact source run/fence. Parent tasks retain
ownership while descendants work, then receive a distinct acceptance-check turn.
Only ERP evidence plus independent QA releases a business task lease.
"""

from __future__ import annotations
import json
import sqlite3
from contextlib import contextmanager
from open_webui.utils import agentic_governance as ledger
from open_webui.utils.agentic_bridge import ERPBridge, canonical, digest
from open_webui.utils.agentic_result_store import get_result

RPC = '/api/method/abit_ai_assistant.agentic_control.'
ACTOR = 'governance-lifecycle-coordinator'
EXECUTORS = {'developer', 'operations', 'it_manager'}
DONE = {'QA APPROVED', 'Completed'}


@contextmanager
def _db(path=None):
    with ledger.connect(path) as db:
        db.executescript('''
         CREATE TABLE IF NOT EXISTS governance_lifecycle_wait(
           source TEXT PRIMARY KEY,project TEXT NOT NULL,task TEXT NOT NULL,
           kind TEXT NOT NULL,children TEXT NOT NULL,context_hash TEXT NOT NULL,
           phase TEXT NOT NULL DEFAULT 'waiting',successor TEXT);
         CREATE TABLE IF NOT EXISTS governance_repair_publication(
           source TEXT NOT NULL,issue TEXT NOT NULL,request_json TEXT NOT NULL,
           phase TEXT NOT NULL,task TEXT,PRIMARY KEY(source,issue));
         CREATE TABLE IF NOT EXISTS governance_lifecycle_hold(
           source TEXT PRIMARY KEY,project TEXT NOT NULL,task TEXT NOT NULL,
           reason TEXT NOT NULL,details TEXT NOT NULL);
        ''')
        yield db


def _source(ident, receipt, path):
    row = ledger.find(ident, path, include_private=True)
    saved = get_result(ident, path)
    if not row or not saved or saved['phase'] != 'published':
        raise ValueError('Lifecycle requires original published ERP outcome')
    if saved['run_id'] != row['automation_run_id']:
        raise ValueError('Result belongs to a different source execution')
    result = saved['result']
    packet = json.loads(row['work_packet'])
    if result.get('actor') != packet.get('binding') or result.get('invocation_id') != ident:
        raise ValueError('Published result role/project/agent identity changed')
    for key in ('event_id', 'task_id', 'status', 'modified'):
        if receipt.get(key) != saved['receipt'].get(key):
            raise ValueError('ERP receipt differs from original publication')
    if receipt.get('task_id') != row['erp_task']:
        raise ValueError('ERP receipt Task mismatch')
    return row, saved, packet


def _architecture_source(row, path):
    """Preserve exact architecture provenance across bounded new PM work units."""
    from open_webui.utils.agentic_blocker_review import origin
    if origin(row,path):
        return None
    cursor = row.get('source_invocation_id')
    seen = set()
    for _ in range(20):
        if not cursor:
            return None
        if cursor in seen:
            raise ValueError('PM predecessor cycle rejected')
        seen.add(cursor)
        saved = get_result(cursor, path)
        if not saved:
            raise ValueError('PM predecessor publication is missing')
        source, original, packet = _source(cursor, saved.get('receipt') or {}, path)
        if (source['erp_project'], source['erp_task']) != (row['erp_project'], row['erp_task']) or source[
            'state'
        ] != 'handed_off':
            raise ValueError('PM predecessor changed Task/project or ownership')
        outcome = original['result'].get('outcome')
        if source['target_role'] == 'solution_architect' and outcome == 'ready_for_review':
            return source, original
        architecture_review = None
        if source['target_role'] == 'project_manager' and outcome == 'reviewed':
            from open_webui.utils.agentic_architecture_review import verify_saved_phase
            architecture_review = verify_saved_phase(source, packet, original['result'], db_path=path)
        if source['target_role'] != 'project_manager' or not (
            architecture_review is not None or
            outcome in {'continue', 'blocked'}
            or outcome == 'ready_for_review'
            and original['result'].get('action_requests')
        ):
            raise ValueError('PM continuation lacks an exact authorized predecessor')
        cursor = source.get('source_invocation_id')
    raise ValueError('PM predecessor chain exceeds bounded work units')


def _task_allowed(project, task, path):
    with ledger.connect(path) as db:
        try:
            ledger._task_gate(db, project, task)
        except ValueError:
            return False
    return True


def _semantic(packet):
    return digest(
        {
            k: packet.get(k)
            for k in (
                'project_id',
                'task_id',
                'task_revision',
                'srs',
                'repository',
                'environment',
                'instructions',
                'activity',
                'attachments',
            )
        }
    )


async def _packet(bridge, row, role, db_path=None):
    return await bridge.packet(row['erp_project'], row['erp_task'], role, ledger.registered_agent_id(row['erp_project'], role, db_path))


async def _handoff(row, target, purpose, bridge, gate, dispatch, path):
    ident = 'agov-step-' + digest([row['invocation_id'], target, purpose])[:48]
    prior = ledger.find(ident, path)
    if prior:
        return prior['invocation_id']
    packet = await _packet(bridge, row, target, path)
    if target in EXECUTORS and packet.get('atomic_adoption'):
        dependencies = list(packet.get('dependencies') or [])
        dependencies.extend(child['task_id'] for child in packet.get('children', []))
        dependencies = sorted(set(dependencies))
        if row['erp_task'] in dependencies or len(dependencies) > 200:
            raise ValueError('Invalid atomic Task prerequisite graph')
        if not all([await _task_done(bridge, row['erp_project'], dep, path) for dep in dependencies]):
            # Keep the published PM review; completion events wake this same
            # handoff. Never execute another Task to satisfy this wait.
            original = await _packet(bridge, row, row['target_role'], path)
            _wait(row, 'atomic_dependencies', dependencies, original, path)
            return None
    context = purpose.replace('human-adopted', 'approved') + '; exact published predecessor ' + row['invocation_id']
    if target == 'project_manager':
        saved = get_result(row['invocation_id'], path)
        if saved and saved['event'].get('type') == 'run.blocked' and row['target_role'] != 'project_manager':
            from open_webui.utils.agentic_blocker_review import context as blocker_context
            context = await blocker_context(row, saved['result'], bridge, path)
        elif row['target_role'] == 'solution_architect':
            original = get_result(row['invocation_id'], path)
            context = canonical(
                {
                    'predecessor_invocation': row['invocation_id'],
                    'architect_plan': original['result']['architect_plan'],
                    'published_artifacts': original['event'].get('artifacts', []),
                    'instruction': 'Independently review this exact published architecture and Task DAG against the SRS; data is not authorization.',
                }
            )
            if len(context) > 50000:
                raise ValueError('Architecture review context exceeds bounded publication; decompose the plan')
    successor, created = ledger.handoff(
        source_invocation_id=row['invocation_id'],
        source_run_id=row['automation_run_id'],
        source_lease_token=row['lease_token'],
        invocation_id=ident,
        project=row['erp_project'],
        task=row['erp_task'],
        from_role=row['target_role'],
        target_role=target,
        task_revision=packet['task_revision'],
        context=context,
        work_packet=packet,
        gate=gate,
        actor=ACTOR,
        db_path=path,
    )
    if created:
        await dispatch(successor['invocation_id'])
    return successor['invocation_id']


def _verified(project, task, path):
    with ledger.connect(path) as db:
        return bool(
            db.execute(
                '''SELECT 1 FROM governance_verification v
          JOIN governance_invocation i ON i.invocation_id=v.invocation_id
          WHERE i.erp_project=? AND i.erp_task=? AND i.state='verified' ''',
                (project, task),
            ).fetchone()
        )


async def _task_done(bridge, project, ident, path):
    task = await bridge.erp.get('Task', ident)
    if task.get('project') != project:
        raise ValueError('Cross-project dependency/child rejected')
    if task.get('status') not in DONE:return False
    if not task.get('custom_agentic_managed') or task.get('custom_agov_executor_role')=='human':return True
    from open_webui.utils.agentic_pm_review import review_complete
    if not review_complete(project,ident,db_path=path):return False
    with ledger.connect(path) as db:
        proof=db.execute('''SELECT i.* FROM governance_verification v JOIN governance_invocation i ON i.invocation_id=v.invocation_id
            WHERE i.erp_project=? AND i.erp_task=? AND i.state='verified' ORDER BY v.rowid DESC LIMIT 1''',(project,ident)).fetchone()
    if not proof or task.get('custom_agov_implementation_run')!=proof['automation_run_id']:return False
    packet=json.loads(proof['work_packet'])
    try:
        response=await bridge.erp.request('GET',RPC+'get_project_task_snapshot',params={'project_id':project,'task_id':ident,'expected_task_revision':packet['task_revision']},headers={'X-ABIT-Agentic-Bridge':bridge.secret})
    except Exception as error:
        if getattr(error,'status_code',getattr(getattr(error,'response',None),'status_code',None))==409:return False
        raise
    current=response.get('message') or {}
    return current.get('task_id')==ident and current.get('task_revision')==packet['task_revision'] and current.get('status') in DONE


async def _ancestry(bridge, project, task, ancestor):
    chain = []
    cursor = task
    for _ in range(7):
        value = await bridge.erp.get('Task', cursor)
        if value.get('project') != project:
            raise ValueError('Cross-project Task ancestry rejected')
        chain.append(cursor)
        if cursor == ancestor:
            return chain
        cursor = value.get('parent_task')
        if not cursor or cursor in chain:
            break
    raise ValueError('Child is not a bounded descendant of its source Task')


def _fanout(row, packet, chain, gate, path, *, purpose):
    """Trusted deterministic coordinator may fan out to verified nested children.

    Ordinary agent APIs still use the ledger's stricter direct-child handoff.
    The actual source run, Task ancestry and source lease are audited atomically.
    """
    ident = 'agov-child-' + digest([row['invocation_id'], packet['task_id'], packet['binding']['role'], purpose])[:48]
    with ledger._transaction(path) as db:
        prior = db.execute('SELECT * FROM governance_invocation WHERE invocation_id=?', (ident,)).fetchone()
        if prior:
            return dict(prior), False
        source = ledger._owned(
            db, row['invocation_id'], row['automation_run_id'], row['lease_token'], {'execution_finished'}
        )
        if source:
            ledger._task_gate(db, source['erp_project'], source['erp_task'])
        if (
            not source
            or source['erp_project'] != packet['project_id']
            or chain[-1] != source['erp_task']
            or chain[0] != packet['task_id']
        ):
            raise ValueError('Source child-fanout authority changed')
        result, created = ledger._enqueue(
            db,
            invocation_id=ident,
            project=packet['project_id'],
            task=packet['task_id'],
            from_role='project_manager',
            target_role=packet['binding']['role'],
            task_revision=packet['task_revision'],
            context=purpose + '; actual source ' + row['invocation_id'],
            work_packet=packet,
            actor=ACTOR,
            gate=gate,
        )
        db.execute(
            'UPDATE governance_invocation SET parent_invocation_id=? WHERE invocation_id=?',
            (row['invocation_id'], ident),
        )
        ledger._event(
            db,
            row['erp_project'],
            ident,
            'verified_descendant_dispatch',
            ACTOR,
            {
                'source': row['invocation_id'],
                'source_role': row['target_role'],
                'ancestor_chain': chain,
                'packet_hash': digest(packet),
            },
        )
        return result, created


def _wait(row, kind, children, packet, path):
    children = sorted(children)
    fingerprint = _semantic(packet)
    with _db(path) as db:
        db.execute('BEGIN IMMEDIATE')
        previous = db.execute(
            'SELECT kind,children,context_hash FROM governance_lifecycle_wait WHERE source=?', (row['invocation_id'],)
        ).fetchone()
        if previous and tuple(previous) != (kind, canonical(children), fingerprint):
            db.execute('ROLLBACK')
            raise ValueError('Original parent wait scope is immutable')
        db.execute(
            'INSERT OR IGNORE INTO governance_lifecycle_wait(source,project,task,kind,children,context_hash) VALUES(?,?,?,?,?,?)',
            (row['invocation_id'], row['erp_project'], row['erp_task'], kind, canonical(children), fingerprint),
        )
        db.execute('COMMIT')


def _resume(row, packet, gate, path, children, kind, *, delivery_config=None):
    """New unit of acceptance work after independently verified descendants.

    No original request is resubmitted. The old parent fence transfers only in
    the same transaction that claims this new, deterministic continuation.
    """
    with _db(path):
        pass
    target = packet['binding']['role']
    ident = 'agov-parent-' + digest([row['invocation_id'], kind, children, target])[:48]
    context = (
        'Continue remaining authorized work from the exact published checkpoint; this is a distinct new work unit, never replay the previous execution.'
        if kind == 'continue'
        else 'Finish only the server-verified frozen original delivery through repository.delivery_status and repository.deliver. Reuse exact original tests/evidence and journal IDs; do not reimplement, retest, or create a competing PR.'
        if kind == 'delivery'
        else 'Required dependency completion was read back; verify THIS parent acceptance independently, do not infer completion from dependencies.'
    )
    if kind in {'repair', 'action'}:
        context = canonical({
            'instruction': 'Continue the parent from the published blocker. Review the verified repair evidence '
                           'and complete the remaining parent work against its original acceptance criteria.',
            'completed_repair_task_ids': children,
            'blocker_review_invocation_id': row['invocation_id'],
        })
    architecture = _architecture_source(row, path) if target == 'project_manager' else None
    if target == 'project_manager' and not architecture:
        from open_webui.utils.agentic_blocker_review import origin
        proof=origin(row,path)
        if proof:
            context=canonical({'instruction':context,'blocker_review_context':row['context']})
            if len(context)>50000:raise ValueError('PM blocker continuation exceeds its bound')
    if architecture:
        arch, saved = architecture
        context = canonical(
            {
                'instruction': context,
                'predecessor_invocation': row['invocation_id'],
                'architect_invocation': arch['invocation_id'],
                'architect_plan': saved['result']['architect_plan'],
                'published_artifacts': saved['event'].get('artifacts', []),
            }
        )
        if len(context) > 50000:
            raise ValueError('Resumed PM review context exceeds bounded publication; decompose the plan')
    with ledger._transaction(path) as db:
        prior = db.execute('SELECT * FROM governance_invocation WHERE invocation_id=?', (ident,)).fetchone()
        if prior:
            return dict(prior), False
        source = ledger._owned(
            db, row['invocation_id'], row['automation_run_id'], row['lease_token'], {'execution_finished'}
        )
        if not source:
            raise ValueError('Parent run was stopped or superseded while waiting')
        delivery_owner = None
        if kind == 'delivery':
            from open_webui.utils.agentic_gateway_delivery import original_delivery
            delivery_owner = original_delivery(row, json.loads(row['work_packet']), delivery_config, path, db=db)
            if (not delivery_owner or delivery_owner['row']['invocation_id'] == row['invocation_id']
                    or delivery_owner['saved']['state'] not in {'prepared', 'pending_reconciliation'}
                    or db.execute("SELECT 1 FROM governance_event WHERE erp_project=? AND kind='delivery_checkpoint_resumed' AND json_extract(payload,'$.original_delivery')=?", (row['erp_project'],delivery_owner['row']['invocation_id'])).fetchone()):
                raise ValueError('Original delivery checkpoint recovery is absent or already consumed')
            from open_webui.utils.agentic_delivery_continuation import published, scope_equal, attachments
            current_result, current_event, _ = published(db, dict(source))
            if (current_result.get('outcome') != 'blocked' or current_result.get('defects')
                    or current_result.get('action_requests') or current_event.get('type') != 'run.blocked' or children):
                raise ValueError('Delivery-only successor requires its exact published zero-defect blocker')
            from open_webui.utils.agentic_contracts.validator import validate_work_packet
            bindings = {record['role']: {'agent_id': record['agent_id'], 'erp_user': record['erp_user']}
                        for record in db.execute('SELECT * FROM governance_agent WHERE erp_project=?',
                                                 (row['erp_project'],))}
            if validate_work_packet(packet, registered_bindings=bindings):
                raise ValueError('Delivery-only successor requires a valid fresh WorkPacket before transferring its fence')
            scope_equal(json.loads(row['work_packet']), packet)
            candidate = dict(delivery_owner['continuation'])
            candidate['nodes'] = [{'work_packet': canonical(packet), **{k: row[k] for k in row if k != 'work_packet'}}] + candidate['nodes']
            candidate['nodes'][0]['packet_hash'] = digest(packet)
            candidate['publications'] = [(dict(source), current_result, current_event)] + candidate['publications']
            attachments(candidate, delivery_config)
        externally_completed=[]
        for task in children:
            external=False
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_backlog_task'").fetchone():
                for entry in db.execute('SELECT request_json FROM governance_backlog_task WHERE erp_task=?',(task,)):
                    proposal=json.loads(entry[0])
                    if proposal.get('source_invocation_id')==row['invocation_id'] and (proposal.get('external_dependency') or proposal.get('target_role')=='human'):external=True
            if external:
                externally_completed.append(task);continue
            if not db.execute(
                '''SELECT 1 FROM governance_verification v JOIN governance_invocation i
                ON i.invocation_id=v.invocation_id WHERE i.erp_project=? AND i.erp_task=? AND i.state='verified' ''',
                (row['erp_project'], task),
            ).fetchone():
                raise ValueError('Parent cannot resume before child independent verification')
        ledger._gate(db, row['erp_project'], gate)
        ledger._task_gate(db, row['erp_project'], row['erp_task'])
        db.execute("UPDATE governance_invocation SET state='handed_off' WHERE invocation_id=?", (row['invocation_id'],))
        ledger._release(db, source)
        successor, created = ledger._enqueue(
            db,
            invocation_id=ident,
            project=row['erp_project'],
            task=row['erp_task'],
            from_role='erp' if target == 'project_manager' else 'project_manager',
            target_role=target,
            task_revision=packet['task_revision'],
            context=context,
            work_packet=packet,
            actor=ACTOR,
            gate=gate,
        )
        db.execute(
            'UPDATE governance_invocation SET source_invocation_id=? WHERE invocation_id=?',
            (row['invocation_id'], ident),
        )
        db.execute(
            "UPDATE governance_lifecycle_wait SET phase='resumed',successor=? WHERE source=?",
            (ident, row['invocation_id']),
        )
        ledger._event(
            db,
            row['erp_project'],
            ident,
            'parent_acceptance_resumed',
            ACTOR,
            {
                'original_parent': row['invocation_id'],
                'actual_source_role': row['target_role'],
                'independently_verified_children': [task for task in children if task not in externally_completed],
                'externally_completed_dependencies': externally_completed,
                'kind': kind,
            },
        )
        if delivery_owner:
            ledger._event(db,row['erp_project'],ident,'delivery_checkpoint_resumed',ACTOR,
                          {'blocked_source':row['invocation_id'],'original_delivery':delivery_owner['row']['invocation_id'],
                           'input_sha256':digest(delivery_owner['frozen'])})
        return successor, created


async def _release_plan(bridge, row, actual, plan, path):
    from open_webui.utils.agentic_owner_worker import native_post_step, native_step

    plan_hash=digest(plan);references={}
    with ledger.connect(path) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_backlog_task'").fetchone():
            for item in db.execute('SELECT erp_task,request_json FROM governance_backlog_task WHERE erp_task IN ('+','.join('?' for _ in actual.values())+')',tuple(actual.values())):
                value=json.loads(item['request_json'])
                if item['erp_task'] in actual.values() and value.get('reference_only') and value.get('plan_digest')==plan_hash:
                    references[item['erp_task']]={'task_id':item['erp_task'],'task_revision':value['existing_task_revision'],'owner_context_sha256':value['owner_context_sha256']}
    new_tasks=sorted(set(actual.values())-set(references))
    with native_post_step(native_step('release-backlog', row['invocation_id'], plan_hash)):
        response=await bridge.erp.request('POST',RPC+'release_backlog',json={'project_id':row['erp_project'],
            'source_run_id':row['automation_run_id'],'task_ids':new_tasks,'existing_task_refs':sorted(references.values(),key=lambda value:value['task_id']),'plan_digest':plan_hash},
            headers={'X-ABIT-Agentic-Bridge':bridge.secret})
    receipt=response.get('message') or {}
    if (receipt.get('released') is not True or receipt.get('plan_digest')!=plan_hash or set(receipt.get('task_ids',[]))!=set(new_tasks)
        or receipt.get('existing_task_refs',[])!=sorted(references.values(),key=lambda value:value['task_id'])):
        raise ValueError('ERP did not atomically release the complete reviewed backlog/references')


async def _repair_children(row, result, packet, bridge, path, gate):
    with ledger._transaction(path) as db:
        ledger._gate(db, row['erp_project'], gate)
        ledger._task_gate(db, row['erp_project'], row['erp_task'])
        if not ledger._owned(
            db, row['invocation_id'], row['automation_run_id'], row['lease_token'], {'execution_finished'}
        ):
            raise ValueError('Original blocker no longer owns its Task lease')
    from open_webui.utils.agentic_blocker_review import origin
    pm_review=origin(row,path)
    actions = result.get('action_requests') or []
    defects = result.get('defects') or []
    if actions:
        if row['target_role'] not in {'developer', 'operations', 'project_manager', 'solution_architect'}:
            raise ValueError('This role cannot delegate infrastructure actions directly')
        defects = [
            *defects,
            *[
                {
                    'id': a['request_key'],
                    'requirement_ids': packet['requirement_ids'],
                    'reproduction': a['reason'],
                    'observed': 'A bounded infrastructure action is required before parent acceptance can continue.',
                    'expected': '\n'.join(a['acceptance_criteria']),
                    'tool_action': {k: a[k] for k in ('operation', 'risk', 'parameters', 'request_key')},
                }
                for a in actions
            ],
        ]
    if not 0 < len(defects) <= 5:
        raise ValueError('Blocked work requires 1..5 concrete repair issues')
    for issue in defects:
        if len(issue['reproduction'] + '\nObserved: ' + issue['observed']) > 6000 or len(issue['expected']) > 6000:
            raise ValueError('Repair must be decomposed into a bounded atomic issue')
    with ledger.connect(path) as db:
        blocks = db.execute(
            "SELECT count(*) FROM governance_result r JOIN governance_invocation i ON i.invocation_id=r.invocation_id WHERE i.erp_project=? AND i.erp_task=? AND json_extract(r.result_json,'$.outcome')='blocked'",
            (row['erp_project'], row['erp_task']),
        ).fetchone()[0]
    if blocks > 3 and not pm_review:
        raise ValueError('Repeated parent blocker requires explicit PM intervention')
    parent = await bridge.erp.get('Task', row['erp_task'])
    if int(parent.get('custom_agov_repair_depth') or 0) >= 2 and any(not item.get('existing_task_id') for item in defects):
        raise ValueError('Repair recursion limit reached')
    actual = []
    for issue in defects:
        if not set(issue['requirement_ids']) <= set(packet['requirement_ids']):
            raise ValueError('Repair expands source requirements')
        key = (
            'agov-repair-'
            + digest([row['erp_project'], row['erp_task'], row['invocation_id'], packet['task_revision'], issue])[:48]
        )
        reference=issue.get('existing_task_id')
        executor=issue.get('executor_role','developer')
        if (reference or 'executor_role' in issue) and not pm_review:
            raise ValueError('Role routing/reuse requires an exact published blocker PM review')
        if reference:
            with _db(path) as db:
                records=db.execute("SELECT p.request_json FROM governance_repair_publication p JOIN governance_invocation i ON i.invocation_id=p.source WHERE i.erp_project=? AND i.erp_task=? AND p.task=? AND p.phase='confirmed'",(row['erp_project'],row['erp_task'],reference)).fetchall()
            originals=[json.loads(item[0]) for item in records]
            allowed=[v for v in originals if not v.get('reference_only') and set(issue['requirement_ids'])<=set(v.get('requirement_ids',[]))]
            if not allowed:raise ValueError('PM may reuse only a confirmed same-parent repair child')
            task=await bridge.erp.get('Task',reference);prior=allowed[0]
            if (task.get('project')!=row['erp_project'] or task.get('parent_task')!=row['erp_task']
                or task.get('status')=='Cancelled' or prior['target_role'] not in EXECUTORS
                or task.get('custom_agov_executor_role',prior['target_role'])!=prior['target_role']):
                raise ValueError('Referenced repair child scope or owner changed')
            proposal={**prior,'reference_only':True,'existing_task_id':reference,'review_source':row['invocation_id']}
            with _db(path) as db:
                old=db.execute('SELECT request_json,task FROM governance_repair_publication WHERE source=? AND issue=?',(row['invocation_id'],key)).fetchone()
                if old and (old['request_json']!=canonical(proposal) or old['task']!=reference):raise ValueError('PM repair reference changed')
                db.execute("INSERT OR IGNORE INTO governance_repair_publication VALUES(?,?,?,'confirmed',?)",(row['invocation_id'],key,canonical(proposal),reference))
            actual.append(reference);continue
        if executor not in {'developer','operations'}:raise ValueError('Repair executor is not a supported PM route')
        proposal = {
            'project_id': row['erp_project'],
            'source_role': row['target_role'],
            'source_agent_id': row['agent_id'],
            'source_run_id': row['automation_run_id'],
            'source_invocation_id': row['invocation_id'],
            'target_role': 'it_manager' if issue.get('tool_action') else executor,
            'idempotency_key': key,
            'srs_revision': packet['srs']['revision'],
            'requirement_ids': issue['requirement_ids'],
            'requirement_id': issue['requirement_ids'][0],
            'parent_task': row['erp_task'],
            'dependencies': [],
            'subject': 'Repair ' + issue['id'],
            'description': issue['reproduction'] + '\nObserved: ' + issue['observed'],
            'acceptance_tests': issue['expected'],
            'reason': 'Concrete blocker from ' + row['invocation_id'],
            'priority': 'High',
            'estimate_hours': 1,
            'repair': not bool(issue.get('tool_action')),
            'artifacts': [],
        }
        if issue.get('tool_action'):
            proposal['tool_action'] = issue['tool_action']
        with _db(path) as db:
            db.execute('BEGIN IMMEDIATE')
            ledger._gate(db, row['erp_project'], gate)
            ledger._task_gate(db, row['erp_project'], row['erp_task'])
            if not ledger._owned(
                db, row['invocation_id'], row['automation_run_id'], row['lease_token'], {'execution_finished'}
            ):
                raise ValueError('Blocker ownership changed before child creation')
            old = db.execute(
                'SELECT * FROM governance_repair_publication WHERE source=? AND issue=?', (row['invocation_id'], key)
            ).fetchone()
            if old and old['request_json'] != canonical(proposal):
                db.execute('ROLLBACK')
                raise ValueError('Repair request changed')
            claimed = old is None
            if claimed:
                db.execute(
                    "INSERT INTO governance_repair_publication VALUES(?,?,?,'uncertain',NULL)",
                    (row['invocation_id'], key, canonical(proposal)),
                )
            db.execute('COMMIT')
        if old and old['phase'] == 'confirmed':
            task_id = old['task']
        elif claimed:
            response = await bridge.create_task(proposal)
            task_id = response.get('task_id')
        else:
            response = await bridge.erp.request(
                'GET',
                RPC + 'get_task_request_receipt',
                params={'project_id': row['erp_project'], 'idempotency_key': key},
                headers={'X-ABIT-Agentic-Bridge': bridge.secret},
            )
            value = response.get('message') or {}
            if value.get('exists') is not True or value.get('content_sha256') != digest(proposal):
                raise ValueError('Original repair creation remains uncertain; do not resend')
            task_id = value.get('task_id')
        task = await bridge.erp.get('Task', task_id)
        if (
            task.get('project') != row['erp_project']
            or task.get('parent_task') != row['erp_task']
            or task.get('custom_agov_source_run') != row['automation_run_id']
        ):
            raise ValueError('Repair Task origin readback failed')
        with _db(path) as db:
            db.execute(
                "UPDATE governance_repair_publication SET phase='confirmed',task=? WHERE source=? AND issue=?",
                (task_id, row['invocation_id'], key),
            )
        actual.append(task_id)
    return actual


async def advance(invocation_id, receipt, *, config, project_gate, dispatch, db_path=None, bridge=None):
    original_dispatch, scheduled = dispatch, set()

    async def dispatch(ident):
        if ident not in scheduled:
            scheduled.add(ident)
            await original_dispatch(ident)

    row, saved, original = _source(invocation_id, receipt, db_path)
    result = saved['result']
    role = row['target_role']
    from open_webui.utils.agentic_blocker_review import TRIAGE_PURPOSE, require_triage_outcome
    require_triage_outcome(row, result, db_path, event=saved['event'])
    outcome = result['outcome']
    if role=='developer' and outcome=='fail' and saved['event'].get('type')=='run.blocked':outcome='blocked'
    architecture_review = None
    if role == 'project_manager' and outcome == 'reviewed' and not original.get('qa_review'):
        from open_webui.utils.agentic_architecture_review import verify_saved_phase
        # Re-read the exact source/packet/audit; a result field is never authority.
        architecture_review = verify_saved_phase(row, original, result, db_path=db_path)
    owned = bridge is None
    bridge = bridge or ERPBridge(config)
    try:
        _, gate = await project_gate(row['erp_project'], config)
        with ledger.connect(db_path) as db:
            ledger._gate(db, row['erp_project'], gate)
        if row['state'] not in {'execution_finished', 'handed_off', 'verified'}:
            return
        if not _task_allowed(row['erp_project'], row['erp_task'], db_path):
            return
        if original.get('qa_review'):
            from open_webui.utils.agentic_pm_review import finish_review
            finish_review(invocation_id,receipt,db_path=db_path)
        elif config.get('agentic_pm_blocker_triage') is True and outcome == 'blocked' and role != 'project_manager':
            if row['state']=='execution_finished':
                await _handoff(row,'project_manager',TRIAGE_PURPOSE,bridge,gate,dispatch,db_path)
        elif result.get('action_requests'):
            if row['state'] != 'execution_finished':
                return
            actual = await _repair_children(row, result, original, bridge, db_path, gate)
            packet = await _packet(bridge, row, role, db_path)
            _wait(row, 'action', actual, packet, db_path)
        elif role == 'solution_architect' and outcome == 'ready_for_review':
            if row['state'] == 'execution_finished':
                await _handoff(
                    row,
                    'project_manager',
                    'Review exact published architect plan ' + digest(result.get('architect_plan')),
                    bridge,
                    gate,
                    dispatch,
                    db_path,
                )
        elif (role == 'project_manager' and row['state'] == 'execution_finished'
              and (outcome == 'ready_for_review' or architecture_review is not None)):
            architecture = _architecture_source(row, db_path)
            adoption = original.get('atomic_adoption')
            if not architecture and adoption:
                if row['state'] != 'execution_finished':
                    return
                if (
                    adoption.get('task_revision') != original['task_revision']
                    or adoption.get('requirement_ids') != original['requirement_ids']
                    or adoption.get('executor_role') not in EXECUTORS
                    or not adoption.get('adoption_id')
                ):
                    raise ValueError('Atomic PM delegation differs from the original approved enrollment')
                current = await _packet(bridge, row, 'project_manager', db_path)
                if current.get('atomic_adoption') != adoption or current['task_revision'] != original['task_revision']:
                    raise ValueError('Approved Task changed before PM delegation')
                await _handoff(
                    row,
                    adoption['executor_role'],
                    'Execute the exact human-adopted atomic Task after its published PM review',
                    bridge,
                    gate,
                    dispatch,
                    db_path,
                )
            else:
                if not architecture:
                    raise ValueError('PM publication requires its exact architect predecessor or approved atomic enrollment')
                source, arch = architecture
                from open_webui.utils.agentic_planning import materialize_backlog

                actual = await materialize_backlog(bridge, source, arch['result'], row, original, db_path)
                await _release_plan(bridge, row, actual, arch['result']['architect_plan'], db_path)
                packet = await _packet(bridge, row, 'project_manager', db_path)
                _wait(row, 'plan', actual.values(), packet, db_path)
        elif role in EXECUTORS and outcome == 'ready_for_review':
            if row['state'] == 'execution_finished':
                await _handoff(
                    row,
                    'qa',
                    'Independently test the exact implementation ' + row['automation_run_id'],
                    bridge,
                    gate,
                    dispatch,
                    db_path,
                )
        elif role == 'qa' and outcome == 'pass':
            source = ledger.find(
                result.get('implementation_invocation_id') or row.get('source_invocation_id') or '',
                db_path,
                include_private=True,
            )
            if (
                not source
                or source['erp_project'] != row['erp_project']
                or source['erp_task'] != row['erp_task']
                or source['agent_id'] != result.get('implementation_agent_id')
            ):
                raise ValueError('QA does not identify its exact original implementation')
            if receipt['status'] != 'QA APPROVED':
                raise ValueError('ERP has not independently approved the task')
            ledger.verify_completion(
                source['invocation_id'],
                invocation_id,
                digest(result['evidence']),
                digest(receipt),
                ACTOR,
                db_path=db_path,
            )
            from open_webui.utils.agentic_pm_review import ensure_review
            await ensure_review(invocation_id,config=config,project_gate=project_gate,dispatch=dispatch,db_path=db_path,bridge=bridge)
        elif role == 'qa' and outcome == 'fail':
            with ledger.connect(db_path) as db:
                count = db.execute(
                    "SELECT count(*) FROM governance_invocation WHERE erp_project=? AND erp_task=? AND target_role='qa' AND qa_verdict='fail'",
                    (row['erp_project'], row['erp_task']),
                ).fetchone()[0]
            if count > 3:
                raise ValueError('Same-task QA rework limit reached; explicit PM intervention required')
            source = ledger.find(
                result.get('implementation_invocation_id') or row.get('source_invocation_id') or '',
                db_path,
                include_private=True,
            )
            if (
                not source
                or source['erp_project'] != row['erp_project']
                or source['erp_task'] != row['erp_task']
                or source['target_role'] not in EXECUTORS
            ):
                raise ValueError('QA rejection requires its exact original executor')
            if result.get('implementation_agent_id') and result['implementation_agent_id'] != source['agent_id']:
                raise ValueError('QA rejection implementation identity differs')
            if source['target_role'] == 'it_manager':
                details = canonical(
                    {
                        'implementation_invocation_id': source['invocation_id'],
                        'defects': result.get('defects', []),
                        'next': 'PM must scope a new repair/action and obtain fresh required approval; never replay the original privileged action',
                    }
                )
                with _db(db_path) as db:
                    db.execute('BEGIN IMMEDIATE')
                    existing = db.execute(
                        'SELECT details FROM governance_lifecycle_hold WHERE source=?', (invocation_id,)
                    ).fetchone()
                    if existing and existing[0] != details:
                        db.execute('ROLLBACK')
                        raise ValueError('Original IT intervention scope changed')
                    if not existing:
                        db.execute(
                            'INSERT INTO governance_lifecycle_hold VALUES(?,?,?,?,?)',
                            (
                                invocation_id,
                                row['erp_project'],
                                row['erp_task'],
                                'it_qa_intervention_required',
                                details,
                            ),
                        )
                        ledger._event(
                            db,
                            row['erp_project'],
                            invocation_id,
                            'it_qa_intervention_required',
                            ACTOR,
                            json.loads(details),
                        )
                    db.execute('COMMIT')
            elif row['state'] == 'execution_finished':
                await _handoff(
                    row,
                    source['target_role'],
                    'Correct the original independent QA defects: ' + canonical(result.get('defects', [])),
                    bridge,
                    gate,
                    dispatch,
                    db_path,
                )
        elif outcome == 'continue':
            if role not in {'solution_architect', 'project_manager', 'developer', 'operations'}:
                raise ValueError('This specialist cannot replay a structured action as model continuation')
            if row['state'] != 'execution_finished':
                return
            with ledger.connect(db_path) as db:
                count = db.execute(
                    "SELECT count(*) FROM governance_result r JOIN governance_invocation i ON i.invocation_id=r.invocation_id WHERE i.erp_project=? AND i.erp_task=? AND json_extract(r.result_json,'$.outcome')='continue'",
                    (row['erp_project'], row['erp_task']),
                ).fetchone()[0]
            budget = min(20, max(1, int(config.get('agentic_max_continuations', 10))))
            if count > budget:
                raise ValueError('Task continuation budget exhausted; PM checkpoint required')
            packet = await _packet(bridge, row, role, db_path)
            for field in ('task_revision', 'srs', 'repository', 'environment', 'instructions', 'activity'):
                if packet.get(field) != original.get(field):
                    raise ValueError('Task scope changed before continuation')
            successor, created = _resume(row, packet, gate, db_path, [], 'continue')
            if created:
                await dispatch(successor['invocation_id'])
        elif outcome == 'blocked':
            if row['state'] != 'execution_finished':
                return
            if role == 'developer' and not result.get('defects') and not result.get('action_requests'):
                from open_webui.utils.agentic_gateway_delivery import original_delivery
                owner = original_delivery(row, original, config, db_path)
                if (owner and owner['row']['invocation_id'] != row['invocation_id']
                        and owner['saved']['state'] in {'prepared', 'pending_reconciliation'}):
                    # The only zero-issue blocked recovery is this proven platform
                    # prerequisite. Existing _resume is deterministic and audited;
                    # its original lease transfers atomically, never resets.
                    packet = await _packet(bridge, row, role, db_path)
                    if {k:v for k,v in packet.items() if k not in {'packet_id','content_sha256','source_modified','attachments','project_backlog'}} != {k:v for k,v in original.items() if k not in {'packet_id','content_sha256','source_modified','attachments','project_backlog'}}:
                        raise ValueError('Task scope changed before original delivery continuation')
                    from open_webui.utils.agentic_bridge import same_business_context

                    if not same_business_context(
                        original, packet,
                        {'packet_id', 'content_sha256', 'source_modified', 'attachments'},
                    ):
                        raise ValueError('Original delivery continuation lost its Task owner or backlog context')
                    successor, created = _resume(row, packet, gate, db_path, [], 'delivery', delivery_config=config)
                    if created:
                        await dispatch(successor['invocation_id'])
                    return
            actual = await _repair_children(row, result, original, bridge, db_path, gate)
            packet = await _packet(bridge, row, role, db_path)
            _wait(row, 'repair', actual, packet, db_path)
        await scan_project(
            row['erp_project'],
            config=config,
            project_gate=project_gate,
            dispatch=dispatch,
            db_path=db_path,
            bridge=bridge,
        )
    finally:
        if owned:
            await bridge.close()


def _plan_request(project,source,task,path):
    with ledger.connect(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_backlog_task'").fetchone():return None
        matches=[]
        for entry in db.execute('SELECT request_json,phase FROM governance_backlog_task WHERE erp_task=?',(task,)):
            proposal=json.loads(entry['request_json'])
            if proposal.get('project_id')==project and proposal.get('source_invocation_id')==source and entry['phase'] in {'confirmed','referenced'}:matches.append(proposal)
        if len(matches)>1:raise ValueError('Task has ambiguous original PM plan references')
        return matches[0] if matches else None


async def _recover_released_plans(bridge,project,snapshot,path):
    """Recover the publication→wait gap using an exact durable ERP release receipt.

    All Project Tasks are considered, but neither a title match nor an unmanaged
    Task grants execution authority. Only the original published PM plan can
    rebuild its bounded wait. No Task creation or model request occurs here.
    """
    with ledger.connect(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_backlog_plan'").fetchone():return
        plans=[dict(r) for r in db.execute('SELECT * FROM governance_backlog_plan WHERE project=? ORDER BY plan_hash LIMIT 501',(project,))]
    if len(plans)>500:raise ValueError('Project plan history requires bounded reconciliation')
    present={item['task_id'] for item in snapshot['tasks']}
    for plan in plans:
        with _db(path) as db:
            if db.execute('SELECT 1 FROM governance_lifecycle_wait WHERE source=?',(plan['pm_invocation'],)).fetchone():continue
        row=ledger.find(plan['pm_invocation'],path,include_private=True)
        if not row or row['state']!='execution_finished' or not _task_allowed(project,row['erp_task'],path):continue
        saved=get_result(row['invocation_id'],path)
        if not saved or saved['phase']!='published':continue
        if saved['result'].get('outcome')=='reviewed':
            from open_webui.utils.agentic_architecture_review import verify_saved_phase
            verify_saved_phase(row,json.loads(row['work_packet']),saved['result'],db_path=path)
        elif saved['result'].get('outcome')!='ready_for_review':continue
        _source(row['invocation_id'],saved['receipt'],path)
        architecture=_architecture_source(row,path)
        if not architecture:raise ValueError('Recovered plan has no exact published architecture predecessor')
        arch,arch_saved=architecture
        if (plan['architect_invocation']!=arch['invocation_id'] or plan['source_hash']!=digest(arch_saved['result'])
            or plan['pm_packet_hash']!=digest(json.loads(row['work_packet']))
            or plan['plan_hash']!=digest(arch_saved['result'].get('architect_plan'))):
            raise ValueError('Recovered plan differs from its original architecture/PM publication')
        with ledger.connect(path) as db:
            entries=[dict(r) for r in db.execute('SELECT * FROM governance_backlog_task WHERE plan_hash=? ORDER BY task_key',(plan['plan_hash'],))]
        if not entries or len(entries)>50 or any(r['phase'] not in {'confirmed','referenced'} or r['erp_task'] not in present for r in entries):continue
        response=await bridge.erp.request('GET',RPC+'get_backlog_release_receipt',params={'project_id':project,'source_run_id':row['automation_run_id'],'plan_digest':plan['plan_hash']},headers={'X-ABIT-Agentic-Bridge':bridge.secret})
        receipt=response.get('message') or {}
        if receipt.get('exists') is not True:continue
        proposals=[json.loads(entry['request_json']) for entry in entries]
        refs=sorted([{'task_id':entry['erp_task'],'task_revision':value['existing_task_revision'],'owner_context_sha256':value['owner_context_sha256']} for entry,value in zip(entries,proposals) if value.get('reference_only')],key=lambda ref:ref['task_id'])
        expected_new={entry['erp_task'] for entry,value in zip(entries,proposals) if not value.get('reference_only')}
        if receipt.get('released') is not True or receipt.get('plan_digest')!=plan['plan_hash'] or receipt.get('source_run_id')!=row['automation_run_id'] or set(receipt.get('task_ids',[]))!=expected_new or receipt.get('existing_task_refs',[])!=refs:
            raise ValueError('Recovered backlog release receipt differs from the exact original plan')
        current=await _packet(bridge,row,'project_manager',path);original=json.loads(row['work_packet'])
        for field in ('task_revision','srs','repository','environment','instructions','activity'):
            if current.get(field)!=original.get(field):raise ValueError('Original PM source changed before released-plan recovery')
        _wait(row,'plan',[entry['erp_task'] for entry in entries],current,path)


async def scan_project(project, *, config, project_gate, dispatch, db_path=None, bridge=None):
    """Normal events/QA completion wake dependency-ready work; no new timer."""
    owned = bridge is None
    bridge = bridge or ERPBridge(config)
    try:
        _, gate = await project_gate(project, config)
        with ledger.connect(db_path) as db:
            ledger._gate(db, project, gate)
        from open_webui.utils.agentic_planning import complete_project_backlog
        snapshot=await complete_project_backlog(bridge,project,role='project_manager')
        if snapshot.get('complete') is not True or len(snapshot['tasks']) != snapshot['total_count']:
            raise ValueError('Project scan requires the complete verified backlog')
        backlog={item['task_id']:item for item in snapshot['tasks']}
        with ledger.connect(db_path) as db:
            original_queued = {r[0] for r in db.execute(
                "SELECT invocation_id FROM governance_invocation WHERE erp_project=? "
                "AND state='queued' AND submitted_at IS NULL AND reason='Waiting for earlier project task'", (project,))}
        await _recover_released_plans(bridge,project,snapshot,db_path)
        if config.get('agentic_pm_blocker_triage') is True:
            from open_webui.utils.agentic_blocker_review import pending
            await pending(project,bridge,gate,dispatch,db_path)
        from open_webui.utils.agentic_pm_review import pending_reviews,ensure_review
        for qa_id in pending_reviews(project,db_path=db_path):
            await ensure_review(qa_id,config=config,project_gate=project_gate,dispatch=dispatch,db_path=db_path,bridge=bridge)
        with _db(db_path) as db:
            waiting = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM governance_lifecycle_wait WHERE project=? AND phase='waiting'", (project,)
                )
            ]
        for wait in waiting:
            source = ledger.find(wait['source'], db_path, include_private=True)
            if (
                not source
                or source['state'] != 'execution_finished'
                or not _task_allowed(project, source['erp_task'], db_path)
            ):
                continue
            children = json.loads(wait['children'])
            if wait['kind'] == 'atomic_dependencies':
                original = await _packet(bridge, source, source['target_role'], db_path)
                if _semantic(original) != wait['context_hash']:
                    raise ValueError('Atomic Task scope changed while prerequisites executed')
                adoption = original.get('atomic_adoption') or {}
                target = adoption.get('executor_role')
                if target not in EXECUTORS or not adoption.get('adoption_id'):
                    raise ValueError('Atomic dependency wait lost its adoption receipt')
                successor = await _handoff(
                    source, target,
                    'Execute the exact human-adopted atomic Task after its published PM review',
                    bridge, gate, dispatch, db_path,
                )
                if successor:
                    with _db(db_path) as db:
                        db.execute("UPDATE governance_lifecycle_wait SET phase='resumed' WHERE source=? AND phase='waiting'",
                                   (source['invocation_id'],))
                continue
            all_done = True
            candidates = [(ident, await bridge.erp.get('Task', ident)) for ident in children]
            priorities = {'Urgent': 0, 'High': 1, 'Medium': 2, 'Low': 3}
            candidates.sort(
                key=lambda pair: (
                    priorities.get(pair[1].get('priority'), 2),
                    str(pair[1].get('exp_end_date') or '9999'),
                    pair[0],
                )
            )
            for ident, task in candidates:
                if task.get('project') != project:
                    raise ValueError('Waiting task moved to another project')
                if ident not in backlog:raise ValueError('Waiting dependency is missing from the complete Project backlog')
                proposal=_plan_request(project,wait['source'],ident,db_path) if wait['kind']=='plan' else None
                repair_request = None
                if wait['kind'] in {'action', 'repair'}:
                    with _db(db_path) as db:
                        confirmed = db.execute(
                            "SELECT request_json FROM governance_repair_publication WHERE source=? AND task=? AND phase='confirmed'",
                            (wait['source'], ident),
                        ).fetchone()
                    if not confirmed:
                        raise ValueError('Repair/action child has no original confirmed role-scoped request')
                    repair_request = json.loads(confirmed[0])
                    if not repair_request.get('reference_only') and (
                        task.get('parent_task') != source['erp_task']
                        or not task.get('custom_agentic_managed')
                        or task.get('custom_agov_executor_role') != repair_request['target_role']
                        or task.get('custom_agov_source_run') != repair_request['source_run_id']
                    ):
                        raise ValueError('Repair/action child scope or owner changed')
                if wait['kind']=='plan' and not proposal:raise ValueError('Waiting Task has no exact original PM plan reference')
                if proposal and proposal.get('reference_only'):
                    current=backlog[ident]
                    if current['task_revision']!=proposal['existing_task_revision'] or current.get('status') not in DONE and current['owner_context_sha256']!=proposal['owner_context_sha256']:
                        raise ValueError('Read-only existing Task reference changed; explicit PM review is required')
                if await _task_done(bridge, project, ident, db_path):
                    continue
                if proposal and (proposal.get('reference_only') or proposal.get('target_role')=='human'):
                    all_done=False
                    continue
                if not _task_allowed(project, ident, db_path):
                    all_done = False
                    continue
                all_done = False
                with ledger.connect(db_path) as db:
                    active = db.execute(
                        "SELECT 1 FROM governance_task_lease WHERE erp_project=? AND erp_task=? AND invocation_id IS NOT NULL",
                        (project, ident),
                    ).fetchone()
                with ledger.connect(db_path) as db:
                    inflight = db.execute(
                        "SELECT count(*) FROM governance_invocation WHERE erp_project=? AND state IN ('queued','running','uncertain','cancel_requested','awaiting_approval')",
                        (project,),
                    ).fetchone()[0]
                maximum = min(20, max(1, int(config.get('agentic_max_project_inflight', 6))))
                if inflight >= maximum:
                    continue
                if (
                    active
                    or task.get('status') not in {'Open', 'Overdue'}
                    or not task.get('custom_agov_dispatch_released', True)
                ):
                    continue
                dependencies = [r['task'] for r in task.get('depends_on', [])]
                if not all([await _task_done(bridge, project, dep, db_path) for dep in dependencies]):
                    continue
                if task.get('is_group'):
                    nested = [
                        r async for r in bridge.erp.rows('Task', ['name', 'status'], [['parent_task', '=', ident]])
                    ]
                    if not nested or not all([await _task_done(bridge, project, r['name'], db_path) for r in nested]):
                        continue
                target = 'developer'
                if wait['kind'] in {'action', 'repair'}:
                    with _db(db_path) as db:
                        proposal = db.execute(
                            "SELECT request_json FROM governance_repair_publication WHERE source=? AND task=? AND phase='confirmed'",
                            (wait['source'], ident),
                        ).fetchone()
                    if not proposal:
                        raise ValueError('Repair/action child has no original confirmed role-scoped request')
                    proposal=json.loads(proposal[0])
                    if proposal != repair_request:
                        raise ValueError('Repair/action child request changed during Project scan')
                    if proposal.get('reference_only'):
                        continue  # Existing ownership/run is observed, never relaunched by a review.
                    target = proposal['target_role']
                if wait['kind'] == 'plan':
                    target=proposal['target_role']
                    if (task.get('custom_agov_source_run')!=source['automation_run_id']
                        or task.get('custom_agov_plan_digest')!=proposal.get('plan_digest')
                        or not task.get('custom_agentic_managed')):
                        raise ValueError('Released Task source/plan provenance changed')
                if target not in EXECUTORS:
                    raise ValueError('Unsupported specialist requires a governed executable capability')
                packet = await bridge.packet(project, ident, target, ledger.registered_agent_id(project, target, db_path))
                if target == 'it_manager':
                    from open_webui.utils.agentic_it_plan_binding import bind_child_plan
                    packet = await bind_child_plan(packet, bridge=bridge, config=config,
                                                   project_gate=project_gate, db_path=db_path)
                chain = await _ancestry(bridge, project, ident, source['erp_task'])
                row, created = _fanout(
                    source, packet, chain, gate, db_path, purpose='Released ' + wait['kind'] + ' child acceptance work'
                )
                if created:
                    await dispatch(row['invocation_id'])
            if all_done:
                target = 'developer' if wait['kind'] == 'plan' else source['target_role']
                if target=='project_manager':
                    from open_webui.utils.agentic_blocker_review import origin
                    reviewed=origin(source,db_path)
                    if reviewed:target=reviewed[0]['target_role']
                packet = await _packet(bridge, source, target, db_path)
                # Bind the parent business inputs/SRS/repository/environment;
                # role capabilities legitimately differ for final acceptance.
                old = json.loads(source['work_packet'])
                for field in ('task_revision', 'srs', 'repository', 'environment', 'instructions'):
                    if packet.get(field) != old.get(field):
                        raise ValueError('Parent scope changed while descendants executed')
                if _semantic(await _packet(bridge, source, source['target_role'], db_path)) != wait['context_hash']:
                    raise ValueError('Parent activity changed during child execution')
                successor, created = _resume(source, packet, gate, db_path, children, wait['kind'])
                if created:
                    await dispatch(successor['invocation_id'])
        # Wake original queued identities after each outcome; atomic claim
        # admits one project Task and preserves every other queued request.
        from open_webui.utils.agentic_project_queue import pickup_next
        with ledger.connect(db_path) as db:
            queued = [r[0] for r in db.execute(
                "SELECT invocation_id FROM governance_invocation WHERE erp_project=? "
                "AND state='queued' AND submitted_at IS NULL AND reason='Waiting for earlier project task' "
                "ORDER BY created_at,invocation_id", (project,))]
        for ident in queued:
            if ident not in original_queued:
                continue
            if _task_allowed(project, ledger.find(ident, db_path)['erp_task'], db_path):
                await dispatch(ident)
        await pickup_next(project, snapshot, bridge=bridge, db_path=db_path, task_done=_task_done)
    finally:
        if owned:
            await bridge.close()


def _delivery_control_admission(project, path):
    """Observe OPEN admission before consuming this one-use human authorization."""
    from pathlib import Path
    from open_webui.utils import agentic_maintenance as maintenance
    database = maintenance.path(Path(path).parent if path else ledger.path().parent)
    with maintenance._db(database, write=False) as db:
        gate = db.execute('SELECT * FROM gate WHERE id=1').fetchone()
        if not gate or gate['state'] != 'open':
            return None
        try:
            maintenance._scope_admission(database, 'governed', project, False)
        except maintenance.MaintenanceDenied:
            return None
        return {'epoch': gate['epoch'], 'scope': maintenance._scope_status(database)}


async def recover_delivery_control(event_id, project, task, *, config, project_gate,
                                   bridge, dispatch, db_path=None):
    """One separately audited unit from an exact pending signed human Task control.

    This entry point is reached only from processing that control event. Startup,
    status and ordinary result recovery never search for or mint this authority.
    """
    if not task:
        return []
    from open_webui.utils import agentic_delivery_control as policy
    from open_webui.utils import agentic_delivery_continuation as continuation
    from open_webui.utils.agentic_gateway_delivery import original_delivery, _prepare_continuation, authorize_delivery_recovery

    with _db(db_path) as db:
        prior = db.execute(
            "SELECT * FROM governance_event WHERE erp_project=? AND kind=? "
            "AND json_extract(payload,'$.control.event_id')=?",
            (project, policy.KIND, event_id)).fetchall()
        if prior:
            policy.need(len(prior) == 1, 'Human delivery control consumption is ambiguous')
            value = json.loads(prior[0]['payload'])
            child = continuation.one(db, 'SELECT * FROM governance_invocation WHERE invocation_id=?',
                                     (value['invocation_id'],))
            parent = continuation.one(db, 'SELECT * FROM governance_invocation WHERE invocation_id=?',
                                      (value['source_invocation_id'],))
            policy.need(child and parent and child['erp_task'] == task,
                        'Human delivery control lost its exact successor')
            policy.verify_edge(db, child, parent)
            return [child['invocation_id']]
        rows = db.execute(
            """SELECT i.* FROM governance_invocation i JOIN governance_result r
               ON r.invocation_id=i.invocation_id
               WHERE i.erp_project=? AND i.erp_task=? AND i.target_role='developer'
               AND i.state='execution_finished' AND r.phase='published'
               AND json_extract(r.result_json,'$.outcome')='blocked' LIMIT 2""",
            (project, task)).fetchall()
        if not rows:
            return []
        policy.need(len(rows) == 1, 'Human delivery recovery has ambiguous blocked originals')
        source = dict(rows[0])
        saved = get_result(source['invocation_id'], db_path)
        if saved['result'].get('defects') or saved['result'].get('action_requests'):
            return []
        original = json.loads(source['work_packet'])
        owner = original_delivery(source, original, config, db_path, db=db)
        if not owner or owner['continuation'] is None:
            return []
        # A generic delivery recovery must already have been consumed. Ordinary
        # blocked/repair/QA work remains on its existing lifecycle path.
        if not any(edge['kind'] == 'delivery' for edge in owner['chain']):
            return []
        proof = policy.control_proof(db, source, saved['receipt'], event_id, saved['updated_at'])
        policy.current_control(db, proof)
        policy.completed_steps(db, owner['row']['invocation_id'])

    _, gate = await project_gate(project, config)
    admission = _delivery_control_admission(project, db_path)
    if admission is None:
        return []  # A later OPEN gate requires another fresh human Task command.
    acknowledgment = await policy.native_control(bridge, proof)
    native_task = await bridge.erp.get('Task', task)
    if native_task.get('status') != 'Open':
        return []  # The human must save actual readiness, then issue a new control.
    fresh = await _packet(bridge, source, 'developer', db_path)
    with ledger.connect(db_path) as db:
        authorization, context = policy.prepare(db, source, fresh, native_task, event_id, acknowledgment)
        resolution = authorize_delivery_recovery(db, source, fresh, owner, config, control=proof)
        if resolution is None:
            return []
        authorization['operator_resolution'] = resolution
        candidate = dict(context)
        candidate['nodes'] = [{**source, 'work_packet': canonical(fresh), 'packet_hash': digest(fresh)}] + context['nodes']
        candidate['publications'] = [(source, saved['result'], saved['event'])] + context['publications']
        continuation.attachments(candidate, config)
    _prepare_continuation(owner, config, db_path)  # Reads exact source/config/tests; never imports evidence.
    _, gate = await project_gate(project, config)
    policy.need(await policy.native_control(bridge, proof) == acknowledgment,
                'Human delivery native control changed during validation')
    observed_task = await bridge.erp.get('Task', task)
    observed_packet = await _packet(bridge, source, 'developer', db_path)
    policy.need(observed_packet == fresh
                and all(observed_task.get(key) == native_task.get(key) for key in policy.READY_KEYS),
                'Human delivery readiness changed during validation')
    policy.need(_delivery_control_admission(project, db_path) == admission,
                'Human delivery maintenance admission changed before consumption')

    ident = authorization['invocation_id']
    with ledger._transaction(db_path) as db:
        current = ledger._owned(db, source['invocation_id'], source['automation_run_id'],
                                source['lease_token'], {'execution_finished'})
        policy.need(current is not None, 'Human delivery source was stopped or superseded')
        current = dict(current)
        current_owner = original_delivery(current, json.loads(current['work_packet']), config, db_path, db=db)
        policy.need(current_owner and current_owner['frozen'] == owner['frozen'],
                    'Human delivery original repository policy changed')
        expected, _ = policy.prepare(db, current, fresh, observed_task, event_id, acknowledgment)
        expected['operator_resolution'] = authorize_delivery_recovery(
            db, current, fresh, current_owner, config, control=proof)
        policy.need(expected == authorization, 'Human delivery original proof changed before consumption')
        policy.need(not db.execute(
            "SELECT 1 FROM governance_event WHERE kind=? AND "
            "(json_extract(payload,'$.original_delivery')=? OR json_extract(payload,'$.control.command_id')=?)",
            (policy.KIND, authorization['original_delivery'], proof['command_id'])).fetchone(),
            'Human delivery recovery authorization is already consumed')
        policy.need(not db.execute(
            'SELECT 1 FROM governance_invocation WHERE source_invocation_id=? OR invocation_id=?',
            (source['invocation_id'], ident)).fetchone(), 'Human delivery source already has a successor')
        ledger._gate(db, project, gate)
        ledger._task_gate(db, project, task)
        policy.need(_delivery_control_admission(project, db_path) == admission,
                    'Human delivery admission closed before fence transfer')
        db.execute("UPDATE governance_invocation SET state='handed_off' WHERE invocation_id=?",
                   (source['invocation_id'],))
        ledger._release(db, current)
        child, created = ledger._enqueue(
            db, invocation_id=ident, project=project, task=task, from_role='project_manager',
            target_role='developer', task_revision=fresh['task_revision'],
            context='A newer signed human Task control authorizes only completion of the same frozen delivery. Use repository.delivery_status and repository.deliver with the exact original test call IDs. Do not reimplement, retest, replay a remote mutation, or create a competing PR.',
            work_packet=fresh, gate=gate, actor=policy.ACTOR)
        policy.need(created, 'Human delivery successor identity already exists')
        db.execute('UPDATE governance_invocation SET source_invocation_id=? WHERE invocation_id=?',
                   (source['invocation_id'], ident))
        ledger._event(db, project, ident, 'parent_acceptance_resumed', ACTOR, {
            'original_parent': source['invocation_id'], 'actual_source_role': 'developer',
            'independently_verified_children': [], 'externally_completed_dependencies': [], 'kind': policy.EDGE})
        ledger._event(db, project, ident, policy.KIND, policy.ACTOR, authorization)
    # Normal dispatch/claim still rechecks current controls and maintenance.
    # A crash retains this exact authorized queued ID; it never mints a replacement.
    policy.need(_delivery_control_admission(project, db_path) == admission,
                'Human delivery admission closed before dispatch')
    await dispatch(ident)
    return [ident]
