"""Linux Relay defaults and service-owned token-file validation."""
import os
import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException
from open_webui.routers import chatgpt_relay


class ChatGPTRelayLinuxConfigTests(unittest.TestCase):
    def test_linux_defaults_target_the_authenticated_local_relay(self):
        if os.name == "nt":
            self.skipTest("Linux-specific defaults")
        self.assertEqual(chatgpt_relay.CATALOG_URL, "http://127.0.0.1:8810")
        self.assertEqual(str(chatgpt_relay.MESSAGE_TOKEN_FILE), "/srv/abit-dev-linux/relay-runtime/secrets/relay.token")

    def test_explicit_url_and_token_file_overrides_are_retained(self):
        source = Path(chatgpt_relay.__file__).read_text()
        self.assertIn('os.environ.get("ABIT_CHATGPT_RELAY_URL", _DEFAULT_RELAY_URL)', source)
        self.assertIn('os.environ.get("ABIT_CHATGPT_RELAY_TOKEN_FILE", _DEFAULT_RELAY_TOKEN_FILE)', source)

    def test_valid_service_owned_token_is_read_without_exposing_it(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "relay.token"
            secret = "synthetic-test-token-not-a-real-credential-0123456789"
            path.write_text(secret)
            path.chmod(0o600)
            token, identity = chatgpt_relay._credentials(path)
            self.assertEqual(token, secret)
            self.assertEqual(len(identity), 64)

    def test_missing_unreadable_symlink_and_unsafe_mode_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(HTTPException) as missing:
                chatgpt_relay._credentials(root / "missing")
            self.assertEqual(missing.exception.status_code, 503)
            target = root / "target"
            target.write_text("synthetic-test-token-not-a-real-credential-0123456789")
            target.chmod(0o600)
            link = root / "link"
            link.symlink_to(target)
            with self.assertRaises(HTTPException):
                chatgpt_relay._credentials(link)
            target.chmod(0o644)
            with self.assertRaises(HTTPException):
                chatgpt_relay._credentials(target)
            target.chmod(0o000)
            with self.assertRaises(HTTPException):
                chatgpt_relay._credentials(target)

    def test_short_or_malformed_token_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "relay.token"
            path.write_text("short")
            path.chmod(0o600)
            with self.assertRaises(HTTPException) as error:
                chatgpt_relay._credentials(path)
            self.assertEqual(error.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
