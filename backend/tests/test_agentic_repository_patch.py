"""Bounded, owner-scoped repository patch behavior on isolated fixture files."""

import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_agentic_controls_events import Fixture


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
