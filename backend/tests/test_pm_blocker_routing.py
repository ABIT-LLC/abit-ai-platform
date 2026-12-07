import json,unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock
from copy import deepcopy
import test_agentic_orchestrator as fixture
P,T,GATE=fixture.P,fixture.T,fixture.GATE

class PMBlockers(unittest.IsolatedAsyncioTestCase):
    asyncSetUp=fixture.Lifecycle.asyncSetUp
    packet=fixture.Lifecycle.packet
    gate=fixture.Lifecycle.gate
    dispatch=fixture.Lifecycle.dispatch
    finish=fixture.Lifecycle.finish
    finish_existing=fixture.Lifecycle.finish_existing

    def blocked(self,existing=False,**kwargs):
        row,r=(self.finish_existing(**kwargs) if existing else self.finish(outcome='blocked',**kwargs))
        r['status']='Blocked'
        with self.g.connect(self.db) as db:
            old=db.execute('SELECT event_json FROM governance_result WHERE invocation_id=?',(row['invocation_id'],)).fetchone()
            event=json.loads(old[0]);event['type']='run.blocked';event['status']='Blocked'
            db.execute('UPDATE governance_result SET event_json=?,receipt_json=? WHERE invocation_id=?',(json.dumps(event),json.dumps(r),row['invocation_id']))
        self.bridge.erp.tasks[row['erp_task']].update(status='Blocked',custom_agov_active_run=row['automation_run_id'])
        return row,r

    async def advance(self,row,r):
        return await self.o.advance(row['invocation_id'],r,config={'agentic_pm_blocker_triage':True},project_gate=self.gate,dispatch=self.dispatch,db_path=self.db,bridge=self.bridge)

    def defect(self,**kw):
        return {'id':'fix-service','requirement_ids':['REQ-ONE'],'reproduction':'Observe failed service','observed':'Service unavailable','expected':'Service responds with verified evidence',**kw}

    async def review(self):
        row,r=self.blocked(extras={'defects':[self.defect()]})
        await self.advance(row,r)
        return row,self.sent[-1]

    async def test_blocked_result_starts_one_pm_and_no_automatic_developer_child(self):
        row,r=self.blocked(extras={'defects':[self.defect()]})
        await self.advance(row,r);await self.advance(row,r)
        self.assertEqual(1,len(self.sent));self.assertFalse(self.bridge.erp.creates)
        pm=self.g.find(self.sent[0],self.db,include_private=True)
        self.assertEqual('project_manager',pm['target_role'])
        self.assertEqual(row['invocation_id'],pm['source_invocation_id'])
        self.assertIn('source_result',json.loads(pm['context']))

    async def test_pm_routes_operational_repair_to_operations(self):
        source,ident=await self.review()
        pm,r=self.blocked(existing=True,ident=ident,outcome='blocked',extras={'defects':[self.defect(executor_role='operations')]})
        await self.advance(pm,r)
        self.assertEqual(1,len(self.bridge.erp.creates))
        self.assertEqual('operations',self.bridge.erp.creates[0][0]['target_role'])
        target=self.g.find(self.sent[-1],self.db)
        self.assertEqual('operations',target['target_role'])

    async def test_pm_reuses_existing_child_without_new_task_or_run(self):
        source,r=self.blocked(extras={'defects':[self.defect()]})
        children=await self.o._repair_children(source,{'defects':[self.defect()]},self.packet(),self.bridge,self.db,GATE)
        self.o._wait(source,'repair',children,self.packet(),self.db)
        await self.advance(source,r);ident=self.sent[-1];before=len(self.sent)
        pm,r=self.blocked(existing=True,ident=ident,outcome='blocked',extras={'defects':[self.defect(existing_task_id=children[0])]})
        await self.advance(pm,r);await self.advance(pm,r)
        self.assertEqual(1,len(self.bridge.erp.creates));self.assertEqual(before,len(self.sent))

    async def test_unconfirmed_or_cross_parent_reference_is_rejected(self):
        _,ident=await self.review()
        pm,r=self.blocked(existing=True,ident=ident,outcome='blocked',extras={'defects':[self.defect(existing_task_id='TASK-not-confirmed')]})
        with self.assertRaisesRegex(ValueError,'confirmed same-parent'):
            await self.advance(pm,r)
        self.assertFalse(self.bridge.erp.creates)

    async def test_non_triage_pm_cannot_select_executor(self):
        row,r=self.blocked(role='project_manager',extras={'defects':[self.defect(executor_role='operations')]})
        with self.assertRaisesRegex(ValueError,'exact published blocker PM review'):
            await self.advance(row,r)

    async def test_old_blocked_wait_is_backfilled_to_pm_once(self):
        source,r=self.blocked(extras={'defects':[self.defect()]})
        children=await self.o._repair_children(source,{'defects':[self.defect()]},self.packet(),self.bridge,self.db,GATE)
        self.o._wait(source,'repair',children,self.packet(),self.db)
        await self.o.scan_project(P,config={'agentic_pm_blocker_triage':True},project_gate=self.gate,dispatch=self.dispatch,db_path=self.db,bridge=self.bridge)
        self.assertEqual('project_manager',self.g.find(self.sent[-1],self.db)['target_role'])
        self.assertEqual(1,len(self.bridge.erp.creates))


    async def original_blocked_pm_start(self):
        original_packet = self.packet

        def native_revisions(task=T, role='developer'):
            packet = original_packet(task, role)
            packet['source_modified'] = 'native-task-version-1'
            packet['project_revision'] = GATE['revision']
            packet['content_sha256'] = self.b.packet_digest(packet)
            return packet

        # The shared lifecycle fixture omits native start-only revision fields.
        # Bind them before either predecessor or PM packet is frozen.
        self.packet = native_revisions
        source, ident = await self.review()
        row = self.g.claim_invocation(ident, self.b.stable_run_id(ident), gate=GATE, db_path=self.db)
        packet = json.loads(row['work_packet'])
        event = {
            'schema_version': 1, 'event_id': 'agov-start-' + self.b.digest(ident)[:48],
            'type': 'run.started', 'project_id': row['erp_project'], 'task_id': row['erp_task'],
            'task_revision': packet['task_revision'], 'run_id': row['automation_run_id'],
            'invocation_id': ident, 'role': row['target_role'], 'agent_id': row['agent_id'],
            'work_packet_digest': self.b.packet_digest(packet),
            'expected_modified': packet['source_modified'],
            'expected_project_revision': packet['project_revision'], 'artifacts': [],
        }
        receipt = {key: event[key] for key in ('event_id', 'task_id', 'run_id')}
        receipt.update(durable=True, status='Blocked', modified=packet['source_modified'])
        start = fixture.load('pm_blocker_start_receipt_parity', 'agentic_start_recovery.py')
        start.READINESS_ROOT = self.db.parent / 'absent-fixture-readiness'
        start.record_start_intent(row, event, self.db)
        return start, source, row, packet, event, receipt

    async def test_published_same_task_blocker_supports_original_pm_start_readback(self):
        start, source, row, packet, event, receipt = await self.original_blocked_pm_start()
        self.g.finish_execution(row['invocation_id'], row['automation_run_id'],
                                row['lease_token'], 'uncertain', db_path=self.db)
        original = self.g.find(row['invocation_id'], self.db, include_private=True)
        transport = SimpleNamespace(
            packet=AsyncMock(return_value=deepcopy(packet)),
            erp=SimpleNamespace(request=AsyncMock(return_value={'message': {
                **receipt, 'exists': True, 'content_sha256': self.b.digest(event)}})),
            secret='synthetic-offline-bridge',
        )
        self.assertEqual(await start.get_confirmed_start(
            original, transport, self.gate, {}, self.db), receipt)
        self.assertEqual(await start.get_confirmed_start(
            original, transport, self.gate, {}, self.db), receipt)
        transport.erp.request.assert_awaited_once()
        self.assertEqual(transport.erp.request.call_args.args[0], 'GET')
        self.assertEqual(start.original_start_receipt(original, self.db), receipt)
        with self.g.connect(self.db) as db:
            entry = dict(db.execute('SELECT * FROM governance_start WHERE invocation_id=?',
                                   (row['invocation_id'],)).fetchone())
        # This is the current transport-retry caller's keyword contract.
        self.assertEqual(start._receipt(entry, receipt, row=original, db_path=self.db), receipt)
        resumed = start.reclaim_same(row['invocation_id'], receipt, gate=GATE, db_path=self.db)
        self.assertEqual(resumed['automation_run_id'], original['automation_run_id'])
        self.assertIsNone(resumed['submitted_at'])
        self.assertEqual(len(self.g.list_invocations(P, self.db)), 2)
        self.assertEqual(self.sent, [row['invocation_id']])

    async def test_blocked_pm_receipt_requires_published_same_task_origin_and_exact_event(self):
        start, source, row, _, event, receipt = await self.original_blocked_pm_start()
        entry = {'event_json': json.dumps(event), 'event_sha256': self.b.digest(event)}
        with self.assertRaises(ValueError):
            start._receipt(entry, receipt)
        for changed in ({**row, 'source_invocation_id': None}, {**row, 'erp_task': 'OTHER-TASK'}):
            with self.assertRaises(ValueError):
                start._receipt(entry, receipt, row=changed, db_path=self.db)
        for damaged in ({**receipt, 'run_id': 'foreign-run'}, {**receipt, 'durable': False},
                        {**receipt, 'content_sha256': 'f' * 64}):
            with self.assertRaises(ValueError):
                start._receipt(entry, damaged, row=row, db_path=self.db)
        with self.g.connect(self.db) as db:
            db.execute("UPDATE governance_result SET phase='pending' WHERE invocation_id=?",
                       (source['invocation_id'],))
        with self.assertRaises(ValueError):
            start._receipt(entry, receipt, row=row, db_path=self.db)
        with self.g.connect(self.db) as db:
            self.assertIsNone(db.execute('SELECT receipt_json FROM governance_start WHERE invocation_id=?',
                                         (row['invocation_id'],)).fetchone()[0])
        self.assertEqual(self.g.find(row['invocation_id'], self.db)['state'], 'running')
        self.assertEqual(self.sent, [row['invocation_id']])
