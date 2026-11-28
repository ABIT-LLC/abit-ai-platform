"""Legacy ERP scheduler and ChatGPT Project execution routes remain retired."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / 'open_webui'


class AutomationCLIRetirementTests(unittest.TestCase):
    def test_legacy_erp_standard_agent_is_blocked_before_generic_automation(self):
        source = (ROOT / 'utils' / 'automations.py').read_text()
        start = source.index('async def execute_automation(')
        end = source.index('\n\n####################', start)
        body = source[start:end]
        gate = body.index("if (automation.meta or {}).get('erp_standard_agent') is True:")
        attachments = body.index('resolve_automation_attachments', gate)
        self.assertLess(gate, attachments)
        self.assertIn('legacy_erp_scheduler_retired', body[gate:attachments])
        self.assertIn('native ERP project governance owns Start, pickup, execution and independent QA', body[gate:attachments])

    def test_legacy_project_management_model_is_blocked_before_generic_execution(self):
        source = (ROOT / 'utils' / 'automations.py').read_text()
        self.assertIn("automation.data.get('model_id') == 'omniroute.abit-chatgpt-relay/project-management'", source)
        self.assertIn('legacy_pm_model_retired', source)
        chat = (ROOT / 'routers' / 'chatgpt_relay.py').read_text()
        start = chat.index('async def complete_chat(')
        body = chat[start:]
        self.assertIn('raise HTTPException(', body)
        self.assertIn('410,', body)
        self.assertNotIn('dispatch(', body)

    def test_legacy_direct_erp_dot_runner_is_fail_closed(self):
        source = (ROOT / 'utils' / 'erp_dot_execution.py').read_text()
        start = source.index('async def run_erp_primary_dot(')
        end = source.index('\n\nasync def read_qa_evidence(', start)
        body = source[start:end]
        self.assertIn('legacy_erp_dot_execution_retired', body)
        self.assertNotIn('dispatch_task_dot(', body)
        self.assertNotIn('save_dot_reply(', body)

    def test_old_scheduler_resume_and_primary_runner_are_not_installed(self):
        self.assertFalse((ROOT / 'utils' / 'abitdot_primary_runner.py').exists())
        self.assertFalse((ROOT / 'utils' / 'erp_dot_resume.py').exists())
        source = (ROOT / 'utils' / 'automations.py').read_text()
        self.assertNotIn('start_held_runs', source)
        self.assertNotIn('run_primary_dot', source)

    def test_no_selected_model_fallback_for_retired_pm_model(self):
        source = (ROOT / 'main.py').read_text()
        self.assertIn("model_id != 'omniroute.abit-chatgpt-relay/project-management'", source)
        chat = (ROOT / 'utils' / 'chat.py').read_text()
        self.assertNotIn('model_fallback', chat)

    def test_historical_erp_store_is_read_only(self):
        source = (ROOT / 'utils' / 'erp_task_resolution.py').read_text()
        self.assertNotIn('class Resolver', source)
        self.assertNotIn('SECONDARY', source)


if __name__ == '__main__':
    unittest.main()
