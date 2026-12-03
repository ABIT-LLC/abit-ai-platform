"""Offline authenticated paged backlog v2 contract; no live ERP writes or jobs."""

from copy import deepcopy

from test_agentic_controls_events import Fixture, P, T
from test_agentic_planning import task_row


class PagedERP:
    def __init__(self, packet, rows, descriptor, project_descriptor, digest, excluded=()):
        self.erp = self
        self.secret = 'fixture-only-bridge'
        self.packet = packet
        self.rows = deepcopy(rows)
        self.descriptor = deepcopy(descriptor)
        self.project_descriptor = deepcopy(project_descriptor)
        self.digest = digest
        self.excluded = set(excluded)
        self.calls = []
        self.pages = []
        self.fault = None

    async def request(self, method, path, params=None, headers=None):
        assert method == 'GET'
        assert headers == {'X-ABIT-Agentic-Bridge': self.secret}
        self.calls.append((path, deepcopy(params)))
        if path.endswith('get_project_backlog_capture_v2'):
            descriptor = (self.project_descriptor if params['task_id'] == ''
                          else self.descriptor)
            return {'message': deepcopy(descriptor)}
        if path.endswith('get_project_backlog_page_v2'):
            descriptor = (self.project_descriptor if params['task_id'] == ''
                          else self.descriptor)
            if params['expected_capture_id'] != descriptor['capture_id']:
                raise ValueError('Native capture changed before page read')
            if any(params[key] != descriptor[key] for key in ('project_id', 'task_id', 'role')):
                raise ValueError('Native role or Task scope changed')
            offset = params['offset']
            rows = deepcopy(self.rows[offset:offset + 50])
            if self.fault == 'omit' and offset >= 50:
                rows = []
            elif self.fault == 'duplicate' and offset >= 50:
                rows = deepcopy(self.rows[:50])
            ids = {row['task_id'] for row in rows}
            excluded = sorted(ids & self.excluded)
            next_offset = offset + len(rows) if offset + len(rows) < len(self.rows) else None
            page = {
                **deepcopy(descriptor), 'offset': offset,
                'next_offset': next_offset, 'page_complete': next_offset is None,
                'tasks': rows, 'context_excluded_task_ids': excluded,
            }
            page['page_sha256'] = self.digest({
                'capture_id': descriptor['capture_id'], 'offset': offset,
                'tasks': rows, 'context_excluded_task_ids': excluded,
            })
            if self.fault == 'capture' and offset >= 50:
                page['capture_id'] = ('0' if page['capture_id'][0] != '0' else '1') + page['capture_id'][1:]
            elif self.fault == 'sha':
                page['page_sha256'] = ('0' if page['page_sha256'][0] != '0' else '1') + page['page_sha256'][1:]
            self.pages.append(deepcopy(page))
            return {'message': page}
        if path.endswith('get_project_task_snapshot'):
            selected = [row for row in self.rows if row['task_id'] == params['task_id']]
            if len(selected) != 1:
                raise ValueError('Native task detail is missing')
            actual = deepcopy(selected[0])
            if self.fault == 'owner':
                actual['owner_context_sha256'] = '0' * 64
            return {'message': actual}
        raise AssertionError('Unexpected native RPC: ' + path)


class PagedBacklog(Fixture):
    def setUp(self):
        super().setUp()
        self.planning = self.load('agentic_planning')
        self.ops = self.load('agentic_gateway_operations')

    def rows(self, count, *, excluded=False):
        values = [task_row(T)] + [
            task_row('TASK-paged-' + str(index).zfill(4))
            for index in range(count - 1)
        ]
        if excluded:
            values[1].update(managed=True, source_run_id='original-managed-run')
        return sorted(values, key=lambda row: row['task_id'])

    def descriptor(self, packet, rows, *, task=T, role='developer', excluded=()):
        exclude = sorted(excluded)
        semantic = [
            {key: row[key] for key in ('task_id', 'task_revision', 'owner_context_sha256')}
            for row in rows if row['task_id'] not in exclude
        ]
        source = [row for row in rows if row['task_id'] == task]
        if task:
            assert len(source) == 1
        value = {
            'schema_version': 2, 'mode': 'paged',
            'project_id': packet['project_id'], 'task_id': task, 'role': role,
            'project_revision': packet['project_revision'],
            'task_revision': packet['task_revision'] if task else 'project-only-scan-v1',
            'project_execution_policy': packet['project_execution_policy'],
            'total_count': len(rows), 'page_size': 50,
            'page_count': (len(rows) + 49) // 50,
            'snapshot_sha256': self.bridge_module.digest({
                'project_id': packet['project_id'],
                'project_execution_policy': packet['project_execution_policy'],
                'tasks': rows,
            }),
            'context_sha256': self.bridge_module.digest({
                'project_id': packet['project_id'], 'tasks': semantic,
            }),
            'context_excluded_count': len(exclude),
            'context_excluded_sha256': self.bridge_module.digest(exclude),
            'source_owner_context_sha256': source[0]['owner_context_sha256'] if task else None,
        }
        value['capture_id'] = self.bridge_module.digest(value)
        return value

    def source(self, count=501, *, excluded=False):
        packet = self.packet()
        packet['project_execution_policy'] = {'max_concurrency': 1}
        rows = self.rows(count, excluded=excluded)
        next(row for row in rows if row['task_id'] == T)['task_revision'] = packet['task_revision']
        omissions = [rows[1]['task_id']] if excluded else []
        descriptor = self.descriptor(packet, rows, excluded=omissions)
        packet['project_backlog'] = descriptor
        packet['content_sha256'] = self.bridge_module.packet_digest(packet)
        project_descriptor = self.descriptor(
            packet, rows, task='', role='project_manager', excluded=omissions,
        )
        bridge = PagedERP(packet, rows, descriptor, project_descriptor,
                          self.bridge_module.digest, omissions)
        return packet, rows, descriptor, bridge

    async def test_501_packet_descriptor_and_every_page_bind_exact_roots(self):
        packet, rows, descriptor, bridge = self.source(501, excluded=True)
        from open_webui.utils.agentic_contracts.validator import validate_work_packet

        self.assertEqual(validate_work_packet(packet), [])
        self.assertLess(len(self.bridge_module.canonical(packet).encode()), 200_000)
        self.assertEqual(
            self.bridge_module.validate_packet_identity(
                packet, P, T, 'developer', packet['binding']['agent_id'],
                packet['task_revision'],
            ), packet,
        )
        self.assertEqual(self.g._packet(packet, P, T, packet['task_revision'])[0], 1)
        snapshot = await self.planning.complete_project_backlog(
            bridge, P, T, role='developer', expected_descriptor=descriptor,
        )
        self.assertTrue(snapshot['complete'])
        self.assertEqual(snapshot['tasks'], rows)
        self.assertEqual(snapshot['context_excluded_task_ids'], [rows[1]['task_id']])
        self.assertEqual(snapshot['snapshot_sha256'], descriptor['snapshot_sha256'])
        self.assertEqual(snapshot['context_sha256'], descriptor['context_sha256'])
        pages = [params for path, params in bridge.calls if path.endswith('get_project_backlog_page_v2')]
        self.assertEqual(len(pages), 11)
        self.assertEqual([item['offset'] for item in pages], list(range(0, 501, 50)))
        self.assertTrue(all(item['expected_capture_id'] == descriptor['capture_id']
                            and item['role'] == 'developer' and item['task_id'] == T
                            for item in pages))

    async def test_1001_project_scan_uses_project_only_capture_and_final_offset(self):
        packet, rows, descriptor, bridge = self.source(1001)
        snapshot = await self.planning.complete_project_backlog(
            bridge, P, role='project_manager',
        )
        self.assertTrue(snapshot['complete'])
        self.assertEqual(len(snapshot['tasks']), 1001)
        self.assertEqual(snapshot['snapshot_sha256'], descriptor['snapshot_sha256'])
        self.assertEqual(snapshot['context_sha256'], descriptor['context_sha256'])
        self.assertEqual(bridge.calls[0][1],
                         {'project_id': P, 'task_id': '', 'role': 'project_manager'})
        pages = [params for path, params in bridge.calls if path.endswith('get_project_backlog_page_v2')]
        self.assertEqual(len(pages), 21)
        self.assertEqual(pages[-1]['offset'], 1000)
        self.assertTrue(all(item['expected_capture_id'] == bridge.project_descriptor['capture_id']
                            and item['task_id'] == '' and item['role'] == 'project_manager'
                            for item in pages))

    async def test_5000_task_native_cap_uses_100_complete_pages(self):
        packet, rows, descriptor, bridge = self.source(5000)
        self.assertEqual(descriptor['page_count'], 100)
        self.assertLess(len(self.bridge_module.canonical(packet).encode()), 200_000)
        snapshot = await self.planning.complete_project_backlog(
            bridge, P, T, role='developer', expected_descriptor=descriptor,
        )
        self.assertEqual(len(snapshot['tasks']), 5000)
        self.assertEqual(snapshot['tasks'], rows)
        self.assertEqual(snapshot['snapshot_sha256'], descriptor['snapshot_sha256'])
        self.assertEqual(snapshot['context_sha256'], descriptor['context_sha256'])
        pages = [
            params for path, params in bridge.calls
            if path.endswith('get_project_backlog_page_v2')
        ]
        self.assertEqual(len(pages), 100)
        self.assertEqual(pages[0]['offset'], 0)
        self.assertEqual(pages[-1]['offset'], 4950)
        self.assertTrue(all(
            item['expected_capture_id'] == descriptor['capture_id']
            for item in pages
        ))

    async def test_changed_capture_missing_or_duplicate_page_and_bad_sha_fail_closed(self):
        packet, rows, descriptor, bridge = self.source(501)
        for fault in ('capture', 'omit', 'duplicate', 'sha'):
            bridge.calls.clear()
            bridge.fault = fault
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                await self.planning.complete_project_backlog(
                    bridge, P, T, role='developer', expected_descriptor=descriptor,
                )
            self.assertTrue(bridge.calls)
            self.assertTrue(all(path.endswith('get_project_backlog_page_v2')
                                for path, _ in bridge.calls))

    async def test_pure_page_verifier_requires_exact_complete_frozen_capture(self):
        packet, rows, descriptor, bridge = self.source(501, excluded=True)
        snapshot = await self.planning.complete_project_backlog(
            bridge, P, T, role='developer', expected_descriptor=descriptor,
        )
        pages = deepcopy(bridge.pages)
        self.assertEqual(
            self.planning.validate_paged_backlog_page(
                pages[1], descriptor, 50, pages[0]['tasks'][-1]['task_id']),
            pages[1],
        )
        self.assertEqual(
            self.planning.verify_paged_backlog_pages(descriptor, pages), snapshot,
        )
        with self.assertRaises(ValueError):
            self.planning.verify_paged_backlog_pages(descriptor, pages[:-1])
        with self.assertRaises(ValueError):
            self.planning.verify_paged_backlog_pages(
                descriptor, [pages[0], pages[0], *pages[2:]],
            )
        changed = deepcopy(pages)
        changed[-1]['page_complete'] = False
        with self.assertRaises(ValueError):
            self.planning.verify_paged_backlog_pages(descriptor, changed)
        changed = deepcopy(pages)
        changed[0]['tasks'][0]['task_revision'] = 'stale'
        with self.assertRaises(ValueError):
            self.planning.verify_paged_backlog_pages(descriptor, changed)
        # The same rows, roots, count and number of pages cannot be re-chunked
        # into a non-greedy partition under the native capture descriptor.
        repartitioned = []
        offset = 0
        excluded_ids = set(snapshot['context_excluded_task_ids'])
        for size in [49, *([50] * 9), 2]:
            chunk = deepcopy(rows[offset:offset + size])
            omissions = [row['task_id'] for row in chunk
                         if row['task_id'] in excluded_ids]
            next_offset = offset + size if offset + size < len(rows) else None
            page = {
                **deepcopy(descriptor), 'offset': offset,
                'next_offset': next_offset, 'page_complete': next_offset is None,
                'tasks': chunk, 'context_excluded_task_ids': omissions,
            }
            page['page_sha256'] = self.bridge_module.digest({
                'capture_id': descriptor['capture_id'], 'offset': offset,
                'tasks': chunk, 'context_excluded_task_ids': omissions,
            })
            repartitioned.append(page)
            offset += size
        with self.assertRaisesRegex(ValueError, 'boundaries'):
            self.planning.verify_paged_backlog_pages(descriptor, repartitioned)
        with self.assertRaises(ValueError):
            self.planning.validate_paged_backlog_page(pages[0], {}, 0)

    async def test_wrong_role_or_scoped_owner_descriptor_fails_closed(self):
        packet, rows, descriptor, bridge = self.source(501)
        with self.assertRaises(ValueError):
            await self.planning.complete_project_backlog(
                bridge, P, T, role='qa', expected_descriptor=descriptor,
            )
        self.assertEqual(bridge.calls, [])
        changed = deepcopy(descriptor)
        changed['source_owner_context_sha256'] = '0' * 64
        changed['capture_id'] = self.bridge_module.digest({
            key: value for key, value in changed.items() if key != 'capture_id'
        })
        bridge.descriptor = deepcopy(changed)
        with self.assertRaisesRegex(ValueError, 'source Task revision or owner'):
            await self.planning.complete_project_backlog(
                bridge, P, T, role='developer', expected_descriptor=changed,
            )

    async def test_source_task_revision_must_match_verified_page_row(self):
        packet, rows, descriptor, bridge = self.source(501)
        changed = deepcopy(descriptor)
        changed['task_revision'] = ('0' if descriptor['task_revision'][0] != '0'
                                    else '1') + descriptor['task_revision'][1:]
        changed['capture_id'] = self.bridge_module.digest({
            key: value for key, value in changed.items() if key != 'capture_id'
        })
        bridge.descriptor = deepcopy(changed)
        with self.assertRaisesRegex(ValueError, 'source Task revision'):
            await self.planning.complete_project_backlog(
                bridge, P, T, role='developer', expected_descriptor=changed,
            )
        self.assertEqual(len([
            path for path, _ in bridge.calls
            if path.endswith('get_project_backlog_page_v2')
        ]), changed['page_count'])

    async def test_gateway_task_detail_requires_page_derived_row_and_current_owner(self):
        packet, rows, descriptor, bridge = self.source(501)
        target = rows[-1]
        row = {'erp_project': P, 'erp_task': T, 'target_role': 'developer'}
        args = {'task_id': target['task_id'],
                'expected_task_revision': target['task_revision']}
        result = await self.ops.context(
            args, row=row, packet=packet, config={}, bridge=bridge,
        )
        self.assertEqual(result['task'], target)
        self.assertTrue(result['read_only'])
        self.assertEqual(bridge.calls[-1][1]['task_id'], target['task_id'])
        bridge.fault = 'owner'
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            await self.ops.context(
                args, row=row, packet=packet, config={}, bridge=bridge,
            )
        bridge.fault = 'capture'
        with self.assertRaises(ValueError):
            await self.ops.context(
                args, row=row, packet=packet, config={}, bridge=bridge,
            )

    async def test_paged_business_context_preserves_unrelated_executor_work_but_fences_owner(self):
        packet, rows, descriptor, bridge = self.source(501)
        current = deepcopy(packet)
        current['project_backlog']['snapshot_sha256'] = '0' * 64
        current['project_backlog']['context_sha256'] = '1' * 64
        current['project_backlog']['capture_id'] = self.bridge_module.digest({
            key: value for key, value in current['project_backlog'].items()
            if key != 'capture_id'
        })
        current['content_sha256'] = self.bridge_module.packet_digest(current)
        ignored = {'source_modified', 'content_sha256'}
        self.assertTrue(self.bridge_module.same_business_context(packet, current, ignored))
        current['project_backlog']['source_owner_context_sha256'] = '0' * 64
        current['project_backlog']['capture_id'] = self.bridge_module.digest({
            key: value for key, value in current['project_backlog'].items()
            if key != 'capture_id'
        })
        current['content_sha256'] = self.bridge_module.packet_digest(current)
        self.assertFalse(self.bridge_module.same_business_context(packet, current, ignored))
