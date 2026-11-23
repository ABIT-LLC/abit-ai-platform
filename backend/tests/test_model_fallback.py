"""Regression fence for the retired secondary-model execution helper."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / 'open_webui'


class ModelFallbackRetirementTests(unittest.TestCase):
    def test_generic_fallback_helper_is_not_installed(self):
        self.assertFalse((ROOT / 'utils' / 'model_fallback.py').exists())

    def test_chat_completion_does_not_import_model_fallback(self):
        source = (ROOT / 'utils' / 'chat.py').read_text()
        self.assertNotIn('model_fallback', source)

    def test_scheduled_automations_never_attach_secondary_models(self):
        source = (ROOT / 'utils' / 'automations.py').read_text()
        self.assertNotIn('fallback_model_id', source)
        start = source.index('def _automation_model_params(')
        end = source.index('\n\n', start)
        self.assertIn('return {}', source[start:end])


if __name__ == '__main__':
    unittest.main()
