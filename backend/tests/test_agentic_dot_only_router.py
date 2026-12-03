"""The governed AI execution router has exactly one model executor: ABiTdot."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / 'open_webui'


class DotOnlyRouterTests(unittest.TestCase):
    def test_all_ai_roles_route_to_dot_and_it_remains_deterministic(self):
        source = (ROOT / 'routers' / 'agentic_governance.py').read_text()
        start = source.index('async def _deliver(')
        end = source.index('\n\nasync def ', start + 10)
        body = source[start:end]
        self.assertIn('from open_webui.utils.agentic_executor import DotAdapter', body)
        self.assertIn('adapter = DotAdapter(app)', body)
        self.assertNotIn('select_adapter', body)
        self.assertIn('ITAdapter', body)

    def test_router_has_no_executor_strategy_or_alternate_cli(self):
        source = (ROOT / 'routers' / 'agentic_governance.py').read_text()
        for retired in ('ExecutionPolicyInput', 'execution-policy', 'agentic_execution_engine',
                        'agentic_execution_router', 'codex_first', 'CodexAdapter'):
            self.assertNotIn(retired, source)

    def test_active_backend_has_no_executable_codex_engine(self):
        forbidden = ('agentic_codex', 'agentic_execution_engine', 'CodexAdapter', 'codex_first',
                     'cli_unavailable', 'abitdot_failover')
        hits = []
        for path in (ROOT / 'utils').glob('*.py'):
            source = path.read_text(errors='replace')
            for value in forbidden:
                if value in source:
                    hits.append((path.name, value))
        self.assertEqual(hits, [])


if __name__ == '__main__':
    unittest.main()
