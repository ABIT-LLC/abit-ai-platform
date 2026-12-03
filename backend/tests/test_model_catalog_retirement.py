"""The installed model catalog cannot import the retired Codex provider."""
import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

SOURCE = Path(__file__).resolve().parents[1] / "open_webui/utils/models.py"


class ModelCatalogRetirement(unittest.IsolatedAsyncioTestCase):
    async def test_base_model_listing_uses_current_providers_without_codex_import(self):
        tree = ast.parse(SOURCE.read_text())
        node = next(item for item in tree.body if isinstance(item, ast.AsyncFunctionDef)
                    and item.name == "get_all_base_models")
        async def provider(name):
            return [name]
        ns = {
            "Config": SimpleNamespace(get_many=AsyncMock(return_value={"openai.enable": True, "ollama.enable": True})),
            "fetch_openai_models": lambda *_: provider("openai"),
            "fetch_ollama_models": lambda *_: provider("ollama"),
            "get_function_models": lambda *_: provider("function"),
            "Request": object, "UserModel": object, "asyncio": asyncio,
        }
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE), "exec"), ns)
        with patch.dict("sys.modules", {"open_webui.utils.codex_cli": None}):
            self.assertEqual(await ns["get_all_base_models"](object()),
                             ["function", "openai", "ollama"])
        ns["Config"].get_many.assert_awaited_once_with("openai.enable", "ollama.enable")


if __name__ == "__main__":
    unittest.main()
