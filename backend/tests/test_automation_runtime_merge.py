"""Isolated checks for the retained generic automation runtime and retired ERP guards."""
from __future__ import annotations

import ast
import asyncio
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Optional
from unittest import IsolatedAsyncioTestCase, main
from unittest.mock import AsyncMock, Mock, patch
import sys

SOURCE = Path(__file__).resolve().parents[1] / "open_webui/utils/automations.py"


def load_functions(names, namespace):
    tree = ast.parse(SOURCE.read_text())
    nodes = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in names:
            node.decorator_list = []
            nodes.append(node)
    if {node.name for node in nodes} != set(names):
        raise AssertionError("Automation runtime function missing")
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), "exec"), namespace)
    return namespace


class AutomationRuntimeMerge(IsolatedAsyncioTestCase):
    async def test_due_claims_keep_exact_run_id_and_expire_old_claims(self):
        automation = SimpleNamespace(id="ordinary-automation")
        runs = SimpleNamespace(expire_claims=AsyncMock())
        automations = SimpleNamespace(claim_due=AsyncMock(return_value=[(automation, "scheduled-run-1")]))
        spawn = AsyncMock()

        @contextmanager
        def batch():
            yield

        @asynccontextmanager
        async def db():
            yield object()

        timers = ModuleType("open_webui.utils.timers")
        timers.claim_due_timers = AsyncMock(return_value=[])
        timers.execute_due_timer = AsyncMock()
        async def stop_after_poll(_seconds):
            raise asyncio.CancelledError()
        namespace = load_functions({"_scheduler_worker_loop"}, {
            "asyncio": SimpleNamespace(sleep=stop_after_poll, create_task=asyncio.create_task,
                                       CancelledError=asyncio.CancelledError),
            "time": SimpleNamespace(monotonic=lambda: 1.0, time_ns=lambda: 123),
            "random": SimpleNamespace(uniform=lambda *_: 0),
            "log": Mock(),
            "TIMER_POLL_INTERVAL": 1,
            "SCHEDULER_POLL_INTERVAL": 10,
            "_agov_maintenance": SimpleNamespace(automation_batch=batch),
            "Config": SimpleNamespace(get=AsyncMock(side_effect=lambda name: name == "automations.enable")),
            "AutomationRuns": runs,
            "Automations": automations,
            "get_async_db": db,
            "_spawn_claimed_automation": spawn,
        })
        app = object()
        with patch.dict(sys.modules, {timers.__name__: timers}):
            with self.assertRaises(asyncio.CancelledError):
                await namespace["_scheduler_worker_loop"](app)
        runs.expire_claims.assert_awaited_once_with(123)
        self.assertEqual(automations.claim_due.await_args.kwargs["limit"], 10)
        spawn.assert_awaited_once_with(app, automation, "scheduled-run-1")

    async def test_scheduled_renewal_and_terminal_receipt_do_not_replay(self):
        state = {"status": None}
        async def finish(run_id, status, **kwargs):
            if state["status"] is None:
                state["status"] = status
        runs = SimpleNamespace(renew_claim=AsyncMock(return_value=True),
                               finish_claim=AsyncMock(side_effect=finish))
        async def execute(app, automation, scheduled_run_id):
            self.assertEqual(scheduled_run_id, "scheduled-run-1")
            await runs.finish_claim(scheduled_run_id, "success")
        execute_mock = AsyncMock(side_effect=execute)
        namespace = load_functions({"execute_scheduled_automation"}, {
            "asyncio": asyncio, "SCHEDULED_RUN_LEASE_NS": 90_000_000_000,
            "AutomationRuns": runs, "execute_automation": execute_mock, "log": Mock(),
            "AutomationModel": object,
        })
        automation = SimpleNamespace(id="ordinary-automation")
        await namespace["execute_scheduled_automation"](object(), automation, "scheduled-run-1")
        await asyncio.sleep(0)
        self.assertEqual(state["status"], "success")
        execute_mock.assert_awaited_once()
        runs.renew_claim.return_value = False
        await namespace["execute_scheduled_automation"](object(), automation, "unclaimed-run")
        execute_mock.assert_awaited_once()

    async def test_scheduled_completion_requires_finished_original_message(self):
        async def handler(request, form_data, user):
            request.state.automation_completion_tasks.append(
                asyncio.create_task(asyncio.sleep(0, result={}))
            )
        chats = SimpleNamespace(get_message_by_id_and_message_id=AsyncMock(
            return_value={"done": True}
        ))
        namespace = load_functions({"_run_scheduled_completion"}, {
            "Chats": chats, "SimpleNamespace": SimpleNamespace,
        })
        app = SimpleNamespace(state=SimpleNamespace(CHAT_COMPLETION_HANDLER=handler))
        request = SimpleNamespace(state=SimpleNamespace())
        form = {"chat_id": "original-chat", "id": "original-message"}
        await namespace["_run_scheduled_completion"](app, request, form, object())
        chats.get_message_by_id_and_message_id.assert_awaited_once_with(
            "original-chat", "original-message"
        )
        chats.get_message_by_id_and_message_id.return_value = {"done": False}
        with self.assertRaisesRegex(RuntimeError, "did not finish"):
            await namespace["_run_scheduled_completion"](app, request, form, object())

    async def test_continuation_uses_completed_branch_and_rejects_running_response(self):
        namespace = load_functions({"_automation_chat_context"}, {})
        history = {"history": {"currentId": "a1", "messages": {
            "u1": {"role": "user", "content": "first", "parentId": None,
                   "files": [{"id": "owned-file"}]},
            "a1": {"role": "assistant", "content": "finished", "parentId": "u1",
                   "done": True},
        }}}
        parent, branch = namespace["_automation_chat_context"](history)
        self.assertEqual(parent, "a1")
        self.assertEqual(branch, [
            {"role": "user", "content": "first", "files": [{"id": "owned-file"}]},
            {"role": "assistant", "content": "finished"},
        ])
        history["history"]["messages"]["a1"]["done"] = False
        with self.assertRaisesRegex(RuntimeError, "still incomplete"):
            namespace["_automation_chat_context"](history)

    async def test_retired_erp_and_pm_rows_fail_before_provider_or_attachments(self):
        owner = SimpleNamespace(id="owner", role="admin")
        receipts = AsyncMock()
        attachments = AsyncMock()
        provider = AsyncMock()
        namespace = load_functions({"execute_automation"}, {
            "Optional": Optional, "AutomationModel": object,
            "_agov_maintenance": SimpleNamespace(record_pre_submission=receipts),
            "Users": SimpleNamespace(get_user_by_id=AsyncMock(return_value=owner)),
            "resolve_automation_attachments": attachments,
            "_record_run": AsyncMock(), "publish_event": AsyncMock(), "log": Mock(),
        })
        app = SimpleNamespace(state=SimpleNamespace(CHAT_COMPLETION_HANDLER=provider))
        erp = SimpleNamespace(id="erp-auto", user_id="owner", name="Old ERP",
                              meta={"erp_standard_agent": True}, data={"model_id": "ordinary"})
        pm = SimpleNamespace(id="pm-auto", user_id="owner", name="Old PM",
                             meta={}, data={"model_id": "omniroute.abit-chatgpt-relay/project-management"})
        access = ModuleType("open_webui.utils.access_control")
        access.has_permission = AsyncMock(return_value=True)
        with patch.dict(sys.modules, {access.__name__: access}):
            await namespace["execute_automation"](app, erp, scheduled_run_id="erp-run")
            await namespace["execute_automation"](app, pm, scheduled_run_id="pm-run")
        self.assertEqual([call.args[0] for call in receipts.await_args_list],
                         ["legacy_erp_scheduler_retired", "legacy_pm_model_retired"])
        self.assertEqual([call.kwargs["scheduled_run_id"] for call in receipts.await_args_list],
                         ["erp-run", "pm-run"])
        attachments.assert_not_awaited()
        provider.assert_not_awaited()


if __name__ == "__main__":
    main()
