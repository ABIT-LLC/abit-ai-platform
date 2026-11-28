"""Historical executor ownership remains fenced after CLI runtime retirement."""
import hashlib
import importlib.util
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'open_webui/utils/agentic_execution_fence.py'
package = types.ModuleType('open_webui')
package.__path__ = [str(SOURCE.parents[1])]
env = types.ModuleType('open_webui.env')
env.DATA_DIR = Path('/unused-test-data')
with patch.dict(sys.modules, {'open_webui': package, 'open_webui.env': env}):
    spec = importlib.util.spec_from_file_location('agentic_execution_fence_under_test', SOURCE)
    fence = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fence)
guard_client = fence.guard_client
historical_cli_owned = fence.historical_cli_owned


class HistoricalExecutorFenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'governance.sqlite'
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE governance_executor(invocation_id TEXT PRIMARY KEY, executor TEXT NOT NULL)')
            db.execute('CREATE TABLE governance_executor_event(sequence INTEGER PRIMARY KEY, invocation_id TEXT)')
            db.execute('CREATE TABLE governance_executor_checkpoint(checkpoint_id TEXT PRIMARY KEY, invocation_id TEXT)')
            db.execute("INSERT INTO governance_executor VALUES('historical-cli','codex')")
            db.execute("INSERT INTO governance_executor VALUES('dot-current','dot')")
            db.execute("INSERT INTO governance_executor_event VALUES(1,'historical-cli')")
            db.execute("INSERT INTO governance_executor_checkpoint VALUES('cp-1','historical-cli')")
            db.commit()

    def test_dot_cannot_take_over_historical_cli_owned_invocation(self):
        dot_hash = hashlib.sha256(b'dot-client-session').hexdigest()
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            with self.assertRaisesRegex(ValueError, 'not owned by the ABiTdot execution path'):
                guard_client(db, 'historical-cli', dot_hash)

    def test_historical_executor_cannot_be_used_by_any_client(self):
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            with self.assertRaisesRegex(ValueError, 'not owned by the ABiTdot execution path'):
                guard_client(db, 'historical-cli', 'historical-client-hash')

    def test_dot_owned_and_unrecorded_invocations_are_not_blocked(self):
        with sqlite3.connect(self.path) as db:
            db.row_factory = sqlite3.Row
            guard_client(db, 'dot-current', 'b' * 64)
            guard_client(db, 'new-invocation', 'c' * 64)

    def test_historical_cli_owned_invocation_is_detected_read_only(self):
        before = self.path.read_bytes()
        self.assertTrue(historical_cli_owned('historical-cli', self.path))
        self.assertFalse(historical_cli_owned('dot-current', self.path))
        self.assertFalse(historical_cli_owned('unknown', self.path))
        self.assertEqual(self.path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
