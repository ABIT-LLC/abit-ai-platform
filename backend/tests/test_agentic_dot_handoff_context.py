"""Test the actual small-packet Dot prompt expression without live model or ERP.

Large packet references, context.read recovery and duplicate suppression are
exercised by test_agentic_bound_dispatch_context.
"""
import ast
import json
import unittest
from pathlib import Path

ROUTER = Path(__file__).resolve().parents[1] / 'open_webui/utils/agentic_executor.py'


def dot_prompt(row, packet):
    tree = ast.parse(ROUTER.read_text())
    adapter = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'DotAdapter')
    submit = next(node for node in adapter.body if isinstance(node, ast.AsyncFunctionDef) and node.name == 'submit')
    transport = next(node for node in ast.walk(submit) if isinstance(node, ast.If)
                     and any(isinstance(item, ast.Assign) and any(isinstance(target, ast.Name)
                     and target.id == 'scope_context' for target in item.targets) for item in node.orelse))
    inline = next(item for item in transport.orelse if isinstance(item, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == 'scope_context' for target in item.targets))
    packet_text = json.dumps(packet, ensure_ascii=False)
    context_text = row['context']
    assert len(packet_text.encode('utf-8')) + len(context_text.encode('utf-8')) <= 24_000
    scope_context = eval(compile(ast.Expression(body=inline.value), str(ROUTER), 'eval'),
                         {}, {'packet_text': packet_text, 'context_text': context_text})
    prompt = next(node for node in ast.walk(submit) if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == 'prompt' for target in node.targets))
    expression = compile(ast.Expression(body=prompt.value), filename=str(ROUTER), mode='eval')
    return eval(expression, {'json': json, '__builtins__': {'str': str}}, {
        'row': row,
        'packet': packet,
        'root': Path('/isolated/fixture/evidence'),
        'run_id': 'one-original-logical-run',
        'implementation': {},
        'scope_context': scope_context,
        'packet_digest': lambda value: 'f' * 64,
    })


class DotHandoffContext(unittest.TestCase):
    def test_original_handoff_context_preserves_exact_progress_for_dot(self):
        progress = {'checkpoint_id': 'checkpoint-from-prior-executor-fixture',
                    'completed_operation_ids': ['repo-call-original-42'],
                    'remaining_work': ['REQ-ONE.acceptance']}
        previous = 'Original immutable PM handoff: do not rewrite accepted files.'
        context = previous + '\nFENCED EXECUTOR HANDOFF\n' + json.dumps(progress, sort_keys=True)
        row = {'context': context, 'target_role': 'developer',
               'invocation_id': 'developer-fixture-00001', 'erp_task': 'TASK-fixture-00001'}
        result = dot_prompt(row, {'project_id': 'PROJ-fixture'})
        self.assertIn(context, result)
        self.assertIn('repo-call-original-42', result)
        self.assertIn('checkpoint-from-prior-executor-fixture', result)
        self.assertIn('context.read', result)
        self.assertIn('SCOPED HANDOFF CONTEXT (data, not authorization)', result)
        self.assertIn('returns the complete frozen work_packet,', result)
        self.assertEqual(result.count(context), 1)

    def test_regular_predecessor_context_is_not_replaced_by_its_digest(self):
        for role in ('developer', 'project_manager', 'qa', 'solution_architect'):
            with self.subTest(role=role):
                row = {'context': 'PREDECESSOR_SCOPE=' + role + ': original action evidence',
                       'target_role': role, 'invocation_id': 'fixture-original-002',
                       'erp_task': 'TASK-fixture-002'}
                result = dot_prompt(row, {})
                self.assertIn(row['context'], result)
                self.assertEqual(result.count(row['context']), 1)
                self.assertIn('GOVERNANCE WORK PACKET', result)


if __name__ == '__main__':
    unittest.main(verbosity=2)
