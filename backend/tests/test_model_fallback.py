"""Regression fence for the retired secondary-model execution helper."""
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1] / 'open_webui'


class ModelFallbackRetirementTests(unittest.TestCase):
    def test_legacy_chat_metadata_helper_has_no_dispatch(self):
        source = (ROOT / 'utils' / 'model_fallback.py').read_text()
        self.assertNotIn('complete_with_fallback', source)
        self.assertNotIn('claim_postsubmit_handoff', source)
        namespace = {}
        exec(source, namespace)
        preserved = namespace['preserve_secondary_model'](
            {'params': {'fallback_model_id': 'historical'}}, {'params': {'temperature': 0.2}},
            {'params': {'temperature': 0.2}},
        )
        self.assertEqual(preserved['params'], {'temperature': 0.2, 'fallback_model_id': 'historical'})
        explicit = namespace['preserve_secondary_model'](
            {'params': {'fallback_model_id': 'historical'}},
            {'params': {'fallback_model_id': None}}, {'params': {'fallback_model_id': None}},
        )
        self.assertEqual(explicit['params'], {'fallback_model_id': None})

    def test_chat_completion_does_not_import_model_fallback(self):
        source = (ROOT / 'utils' / 'chat.py').read_text()
        self.assertNotIn('model_fallback', source)

    def test_scheduled_automations_never_attach_secondary_models(self):
        source = (ROOT / 'utils' / 'automations.py').read_text()
        start = source.index('def _automation_model_params(')
        end = source.index('\n\n', start)
        helper = source[start:end]
        self.assertNotIn('fallback_model_id', helper)
        namespace = {}
        exec(helper, namespace)
        automation = SimpleNamespace(data={'model_id': 'safe-model', 'fallback_model_id': 'retired-codex'})
        self.assertEqual(namespace['_automation_model_params'](automation), {})


if __name__ == '__main__':
    unittest.main()
