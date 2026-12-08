"""Bounded, owner-scoped repository patch behavior on isolated fixture files."""

import asyncio
import base64
from contextlib import asynccontextmanager
import errno
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
from unittest.mock import AsyncMock, MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_agentic_controls_events import Fixture


class _BudgetFile:
    def __init__(self, group, name):
        self.group, self.name = group, name

    def write_text(self, value):
        self.group.values[self.name] = value

    def read_text(self):
        return self.group.read_overrides.get(self.name, self.group.values.get(self.name, ''))

    def __str__(self):
        return '/fixture-owned-cgroup/' + self.name


class _BudgetGroup:
    """Cgroup semantics only; never creates files under /proc or /sys."""
    def __init__(self):
        self.values = {'cgroup.procs': ''}
        self.read_overrides = {}
        self.created = self.removed = False

    def __truediv__(self, name):
        return _BudgetFile(self, name)

    def mkdir(self, mode):
        self.created = True
        self.mode = mode

    def exists(self):
        return self.created and not self.removed

    def rmdir(self):
        self.removed = True


class RepositoryPatch(Fixture):
    def setUp(self):
        super().setUp()
        self.ops = self.load('agentic_gateway_operations')
        self.root = Path(self.temp.name) / 'repository'
        (self.root / 'src').mkdir(parents=True)
        self.profile = {'allowed_paths': ['src'], 'read_only_paths': ['src/protected.py']}
        self.row = {'target_role': 'developer'}

    def arguments(self, path, old, new):
        data = (self.root / path).read_bytes()
        return {
            'path': path,
            'expected_sha256': hashlib.sha256(data).hexdigest(),
            'edits': [{'old': old, 'new': new}],
        }

    def test_registered_only_for_developer_with_pure_argument_validation(self):
        operation = self.ops.registry('developer')['repository.patch']
        self.assertEqual(operation.roles, frozenset({'developer'}))
        self.assertFalse(operation.read_only)
        self.assertIs(operation.validate_arguments, self.ops.validate_repository_patch)
        for role in ('solution_architect', 'project_manager', 'qa', 'operations', 'it_manager'):
            self.assertNotIn('repository.patch', self.ops.registry(role))
        for bad in (
            {'path': 'src/a.py', 'expected_sha256': 'short', 'edits': [{'old': 'a', 'new': 'b'}]},
            {'path': 'src/a.py', 'expected_sha256': '0' * 64, 'edits': []},
            {'path': 'src/a.py', 'expected_sha256': '0' * 64, 'edits': [{'old': '', 'new': 'b'}]},
            {'path': 'src/a.py', 'expected_sha256': '0' * 64, 'edits': [{'old': 'a', 'new': 'x' * (self.ops.MAX_BYTES + 1)}]},
        ):
            with self.subTest(bad=bad['expected_sha256'][:6], count=len(bad['edits'])):
                with self.assertRaises(ValueError):
                    operation.validate_arguments(bad)

    async def test_large_source_reads_in_bounded_pages_and_patches_atomically(self):
        path = self.root / 'src' / 'feature.py'
        original = b'first\n' + b'x' * (self.ops.MAX_BYTES + 17) + b'\nlast\n'
        path.write_bytes(original)
        os.chmod(path, 0o600)
        args = self.arguments('src/feature.py', 'last\n', 'changed\n')
        with patch.object(self.ops, '_workspace', return_value=(self.root, self.profile)):
            first = await self.ops.repository_read(
                {'path': 'src/feature.py'}, row=self.row, packet={}, config={}
            )
            second = await self.ops.repository_read(
                {'path': 'src/feature.py', 'offset': first['next_offset']},
                row=self.row, packet={}, config={}
            )
            self.assertEqual(first['sha256'], args['expected_sha256'])
            self.assertEqual(len(base64.b64decode(first['content_base64'])), self.ops.MAX_BYTES)
            self.assertEqual(base64.b64decode(first['content_base64']) + base64.b64decode(second['content_base64']), original)
            self.assertIsNone(second['next_offset'])
            result = await self.ops.repository_patch(args, row=self.row, packet={}, config={})
        self.assertEqual(result['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertTrue(path.read_bytes().endswith(b'changed\n'))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list((self.root / 'src').glob('.agov-*')), [])

    async def test_stale_duplicate_read_only_and_private_paths_preserve_bytes(self):
        feature = self.root / 'src' / 'feature.py'
        feature.write_text('repeat repeat\n')
        protected = self.root / 'src' / 'protected.py'
        protected.write_text('unchanged\n')
        private = self.root / 'src' / '.env'
        private.write_text('fixture-private\n')
        original = feature.read_bytes()
        with patch.object(self.ops, '_workspace', return_value=(self.root, self.profile)):
            for args in (
                {**self.arguments('src/feature.py', 'repeat', 'new'), 'expected_sha256': '0' * 64},
                self.arguments('src/feature.py', 'repeat', 'new'),
                self.arguments('src/protected.py', 'unchanged', 'new'),
                self.arguments('src/.env', 'fixture-private', 'new'),
            ):
                with self.subTest(path=args['path']):
                    with self.assertRaises((ValueError, self.ops.CapabilityUnavailable)):
                        await self.ops.repository_patch(args, row=self.row, packet={}, config={})
        self.assertEqual(feature.read_bytes(), original)
        self.assertEqual(protected.read_text(), 'unchanged\n')
        self.assertEqual(private.read_text(), 'fixture-private\n')
        self.assertEqual(list((self.root / 'src').glob('.agov-*')), [])


    async def test_mkdir_read_only_reference_denies_before_any_directory_effect(self):
        protected = self.root / 'src' / 'reference'
        protected.mkdir()
        original = protected / 'kept.txt'
        original.write_bytes(b'original reference\n')
        self.profile['read_only_paths'] = ['src/reference']
        with patch.object(self.ops, '_workspace', return_value=(self.root, self.profile)):
            with patch.object(self.ops, '_open_dir', wraps=self.ops._open_dir) as opened:
                for relative in ('src/reference', 'src/reference/new/child'):
                    with self.subTest(path=relative), self.assertRaises(self.ops.CapabilityUnavailable):
                        await self.ops.repository_mkdir({'path': relative}, row=self.row, packet={}, config={})
                opened.assert_not_called()
            result = await self.ops.repository_mkdir({'path': 'src/editable'}, row=self.row, packet={}, config={})
        self.assertEqual(result, {'path': 'src/editable', 'created_or_reused': True})
        self.assertEqual(original.read_bytes(), b'original reference\n')
        self.assertEqual(list(protected.iterdir()), [original])
        self.assertTrue((self.root / 'src' / 'editable').is_dir())

    async def test_repository_test_routes_registered_limits_and_tmpfs_scratch_without_host_writes(self):
        resources = self.load('agentic_test_resources')
        budgets = self.load('agentic_sandbox_budget')
        delivery = self.load('agentic_gateway_delivery')
        original = self.root / 'src' / 'feature.py'
        original.write_bytes(b'fixture source\n')
        command = ['/usr/bin/python3', '-m', 'unittest']
        custom = {**resources.DEFAULT, 'memory_mb': 2048, 'address_space_mb': 4096,
                  'cpu_seconds': 60, 'wall_seconds': 90, 'file_mb': 0, 'processes': 96}
        for registered in (None, custom):
            with self.subTest(registered=registered is not None):
                profile = {**self.profile, 'tests': {'unit': command}, 'test_paths': ['src']}
                if registered is not None:
                    profile['test_resources'] = registered
                expected = registered or resources.DEFAULT
                observed = []

                @asynccontextmanager
                async def fixture_budget(**limits):
                    observed.append(limits)
                    yield '/fixture-owned-cgroup/cgroup.procs'

                process = AsyncMock(return_value={'exit_code': 0, 'stdout': 'passed', 'stderr': ''})
                with patch.object(self.ops, '_workspace', return_value=(self.root, profile)), \
                     patch.object(self.ops.Path, 'is_file', return_value=True), \
                     patch.object(delivery, 'snapshot_workspace', return_value={'sha256': 'a' * 64}), \
                     patch.object(budgets, 'budget', side_effect=fixture_budget), \
                     patch.object(self.ops, 'bounded_process', process), \
                     patch.object(self.ops, '_store_artifact', return_value={'fixture': True}):
                    result = await self.ops.repository_test(
                        {'test_id': 'unit'}, row=self.row, packet={}, config={}, gateway_call_id='fixture-call'
                    )
                self.assertEqual(observed, [{'memory_bytes': expected['memory_mb'] * 1024 * 1024,
                                             'processes': expected['processes']}])
                process.assert_awaited_once()
                argv, cwd = process.await_args.args
                self.assertEqual(cwd, self.root)
                self.assertEqual(process.await_args.kwargs, {
                    'seconds': expected['wall_seconds'], 'join_budget': '/fixture-owned-cgroup/cgroup.procs'})
                self.assertIn('--cpu=' + str(expected['cpu_seconds']), argv)
                self.assertIn('--as=' + str(expected['address_space_mb'] * 1024 * 1024), argv)
                self.assertIn('--fsize=' + ('unlimited' if expected['file_mb'] == 0
                                           else str(expected['file_mb'] * 1024 * 1024)), argv)
                self.assertIn('--unshare-all', argv)
                self.assertNotIn('--bind', argv)
                source = argv.index('/source')
                self.assertEqual(argv[source - 2], '--ro-bind')
                self.assertFalse(Path(argv[source - 1]).exists(), 'Sanitized input copy must be removed')
                self.assertIn(('--tmpfs', '/workspace'), list(zip(argv, argv[1:])))
                self.assertEqual(argv[-len(command):], command)
                self.assertEqual(result['repository_snapshot_sha256'], 'a' * 64)
                self.assertEqual(result['input_file_count'], 1)
                self.assertEqual(result['evidence'], {'fixture': True})
                self.assertEqual(original.read_bytes(), b'fixture source\n')

    async def test_invalid_registered_test_budget_stops_before_snapshot_or_process(self):
        resources = self.load('agentic_test_resources')
        for bad in ({'memory_mb': 2048}, {**resources.DEFAULT, 'memory_mb': True},
                    {**resources.DEFAULT, 'memory_mb': 8192},
                    {**resources.DEFAULT, 'cpu_seconds': 60, 'wall_seconds': 30}):
            with self.subTest(resource=bad):
                profile = {**self.profile, 'tests': {'unit': ['python3']}, 'test_resources': bad}
                with patch.object(self.ops, '_workspace', return_value=(self.root, profile)), \
                     patch.object(self.ops, '_test_snapshot') as snapshot, \
                     patch.object(self.ops, 'bounded_process', new_callable=AsyncMock) as process:
                    with self.assertRaises(ValueError):
                        await self.ops.repository_test({'test_id': 'unit'}, row=self.row, packet={}, config={})
                snapshot.assert_not_called()
                process.assert_not_awaited()

    async def test_sandbox_budget_rejects_nonregistered_limits_before_delegation(self):
        module = self.load('agentic_sandbox_budget')
        for memory, processes in ((True, 64), (536870913, 64), (4294967297, 64),
                                  (536870912, True), (536870912, 63), (536870912, 129)):
            with self.subTest(memory=memory, processes=processes):
                with patch.object(module, '_delegation') as delegation, \
                     patch.object(module, '_HIGH_MEMORY', asyncio.Semaphore(1)) as lease:
                    with self.assertRaises(module.CapabilityUnavailable):
                        async with module.budget(memory_bytes=memory, processes=processes):
                            self.fail('Invalid operator limits reached execution')
                    delegation.assert_not_called()
                    self.assertFalse(lease.locked())

    async def test_sandbox_budget_releases_lease_after_memory_probe_or_creation_failure(self):
        module = self.load('agentic_sandbox_budget')
        for failure in ('unreadable', 'missing', 'malformed', 'units', 'insufficient', 'delegation', 'mkdir'):
            with self.subTest(failure=failure):
                group, root, probe = _BudgetGroup(), MagicMock(), Mock()
                root.__truediv__.return_value = group
                probe.read_text.return_value = 'MemAvailable: 8388608 kB\n'
                if failure == 'unreadable':
                    probe.read_text.side_effect = OSError('fixture memory read denied')
                elif failure == 'missing':
                    probe.read_text.return_value = 'MemTotal: 8388608 kB\n'
                elif failure == 'malformed':
                    probe.read_text.return_value = 'MemAvailable: unknown kB\n'
                elif failure == 'units':
                    probe.read_text.return_value = 'MemAvailable: 8388608 bytes\n'
                elif failure == 'insufficient':
                    probe.read_text.return_value = 'MemAvailable: 1048576 kB\n'
                if failure == 'mkdir':
                    group.mkdir = Mock(side_effect=FileExistsError('fixture collision'))
                with patch.object(module, 'Path', return_value=probe), \
                     patch.object(module, '_HIGH_MEMORY', asyncio.Semaphore(1)) as lease, \
                     patch.object(module, '_delegation', return_value=root) as delegation:
                    if failure == 'delegation':
                        delegation.side_effect = module.CapabilityUnavailable('fixture delegation unavailable')
                    expected = FileExistsError if failure == 'mkdir' else module.CapabilityUnavailable
                    with self.assertRaises(expected):
                        async with module.budget(memory_bytes=2147483648, processes=96):
                            self.fail('Unavailable resource reservation reached execution')
                    self.assertFalse(lease.locked(), 'Every acquired high-memory lease must be released')
                    if failure not in {'delegation', 'mkdir'}:
                        delegation.assert_not_called()
                self.assertNotIn('cgroup.kill', group.values, 'An uncreated/colliding group must never be killed')

    async def test_sandbox_budget_verifies_limits_and_retains_lease_until_busy_cleanup_finishes(self):
        module = self.load('agentic_sandbox_budget')
        for memory, processes in ((536870912, 64), (2147483648, 96)):
            with self.subTest(memory=memory):
                group, root, probe = _BudgetGroup(), MagicMock(), Mock()
                root.__truediv__.return_value = group
                probe.read_text.return_value = 'MemAvailable: 8388608 kB\n'
                lease = asyncio.Semaphore(1)
                attempts = []

                def remove():
                    attempts.append(True)
                    self.assertEqual(lease.locked(), memory > 536870912)
                    self.assertEqual(group.values['cgroup.kill'], '1')
                    if len(attempts) == 1:
                        raise OSError(errno.EBUSY, 'fixture delayed descendant reap')
                    group.removed = True

                group.rmdir = Mock(side_effect=remove)
                with patch.object(module, 'Path', return_value=probe), \
                     patch.object(module, '_delegation', return_value=root), \
                     patch.object(module, '_HIGH_MEMORY', lease), \
                     patch.object(module.asyncio, 'sleep', new_callable=AsyncMock) as sleep:
                    async with module.budget(memory_bytes=memory, processes=processes) as join:
                        self.assertEqual(join, '/fixture-owned-cgroup/cgroup.procs')
                        self.assertEqual(group.mode, 0o700)
                        self.assertEqual(group.values['memory.max'], str(memory))
                        self.assertEqual(group.values['memory.swap.max'], '0')
                        self.assertEqual(group.values['pids.max'], str(processes))
                        self.assertEqual(lease.locked(), memory > 536870912)
                    sleep.assert_awaited_once_with(0.02)
                    self.assertFalse(lease.locked())
                    self.assertTrue(group.removed)
                    if memory == 536870912:
                        probe.read_text.assert_not_called()

    async def test_sandbox_budget_failure_and_cleanup_deadline_release_original_lease(self):
        module = self.load('agentic_sandbox_budget')
        for failure in ('body', 'verification', 'deadline', 'permission'):
            with self.subTest(failure=failure):
                group, root, probe = _BudgetGroup(), MagicMock(), Mock()
                root.__truediv__.return_value = group
                probe.read_text.return_value = 'MemAvailable: 8388608 kB\n'
                if failure == 'verification':
                    group.read_overrides['memory.swap.max'] = '1'
                elif failure == 'deadline':
                    group.values['cgroup.procs'] = '42'
                elif failure == 'permission':
                    group.rmdir = Mock(side_effect=PermissionError(errno.EACCES, 'fixture remove denied'))
                expected = {'body': RuntimeError, 'verification': module.CapabilityUnavailable,
                            'deadline': module.CapabilityUnavailable, 'permission': PermissionError}[failure]
                with patch.object(module, 'Path', return_value=probe), \
                     patch.object(module, '_delegation', return_value=root), \
                     patch.object(module, '_HIGH_MEMORY', asyncio.Semaphore(1)) as lease, \
                     patch.object(module.time, 'monotonic', side_effect=[0, 6]), \
                     patch.object(module.asyncio, 'sleep', new_callable=AsyncMock) as sleep:
                    with self.assertRaises(expected):
                        async with module.budget(memory_bytes=2147483648, processes=96):
                            if failure == 'body':
                                raise RuntimeError('fixture command failed')
                            if failure == 'verification':
                                self.fail('Unverified swap limit reached execution')
                    self.assertFalse(lease.locked())
                    self.assertEqual(group.values['cgroup.kill'], '1')
                    sleep.assert_not_awaited()
