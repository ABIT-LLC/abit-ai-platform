"""Live automation attempt/lease behavior with retired ERP work held in place.

The model is loaded into isolated in-memory SQLite. No application database,
scheduler, ERP endpoint or provider is started.
"""
import ast
import logging
import sys
import time
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from typing import Literal, Optional
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import sqlalchemy
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import column_property, declarative_base


SOURCE = Path(__file__).resolve().parents[1] / "open_webui" / "models" / "automations.py"


class AutomationModelParity(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(self.engine.dispose)
        sessions = async_sessionmaker(self.engine, expire_on_commit=False)

        @asynccontextmanager
        async def context(db=None):
            if db is not None:
                yield db
            else:
                async with sessions() as session:
                    yield session

        base = declarative_base()
        ns = dict(vars(sqlalchemy))
        ns.update(globals())
        ns.update(Base=base, get_async_db_context=context, json_text_variants=lambda value: [value])
        tree = ast.parse(SOURCE.read_text())
        nodes = [node for node in tree.body if not isinstance(node, (ast.Import, ast.ImportFrom))]
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), "exec"), ns)

        class User(base):
            __tablename__ = "user"
            id = sqlalchemy.Column(sqlalchemy.Text, primary_key=True)
            timezone = sqlalchemy.Column(sqlalchemy.Text)

        async with self.engine.begin() as conn:
            await conn.run_sync(base.metadata.create_all)
        self.ns = ns
        self.context = context
        self.user = User
        self.table = ns["AutomationTable"]()
        self.runs = ns["AutomationRunTable"]()

    def automation(self, ident, meta=None, *, continuation=True, attempt_limit=0):
        return self.ns["Automation"](
            id=ident,
            user_id="owner",
            name=ident,
            data={
                "prompt": "Fixture",
                "model_id": "fixture",
                "rrule": "FREQ=DAILY",
                "continue_previous_chat": continuation,
            },
            meta=meta,
            is_active=True,
            next_run_at=50,
            attempt_limit=attempt_limit,
            attempts_used=0,
            created_at=1,
            updated_at=1,
        )

    def run_record(self, ident, automation_id, lease_until=10):
        return self.ns["AutomationRun"](
            id=ident,
            automation_id=automation_id,
            status="running",
            lease_until=lease_until,
            created_at=1,
        )

    async def test_generic_claim_retains_attempt_lease_and_continuation_contract(self):
        rows = [
            self.automation("ordinary", attempt_limit=1),
            self.automation("continuation"),
            self.automation("independent", continuation=False),
            self.automation("erp-legacy-without-meta"),
            self.automation("marked-legacy", {"erp_standard_agent": True, "erp_task": "TASK-1"}),
            self.automation("managed-legacy", {"erp_managed": True, "erp_task": "TASK-2"}),
            self.automation("governance-only", {"governance_managed": True, "agentic_project": "PROJ-1"}),
        ]
        async with self.context() as db:
            db.add(self.user(id="owner", timezone="UTC"))
            db.add_all(rows)
            db.add_all([
                self.run_record("prior-continuation", "continuation", lease_until=time.time_ns() + 100_000_000_000),
                self.run_record("prior-independent", "independent", lease_until=time.time_ns() + 100_000_000_000),
            ])
            await db.commit()

        automations_module = ModuleType("open_webui.utils.automations")
        automations_module.next_run_ns = AsyncMock(return_value=300)
        recurrence_module = ModuleType("open_webui.utils.recurrence")
        recurrence_module.RecurrenceEvaluationTimeout = type("RecurrenceEvaluationTimeout", (Exception,), {})
        users_module = ModuleType("open_webui.models.users")
        users_module.User = self.user
        with patch.dict(sys.modules, {
            automations_module.__name__: automations_module,
            recurrence_module.__name__: recurrence_module,
            users_module.__name__: users_module,
        }):
            claimed = await self.table.claim_due(100, limit=10)

        self.assertEqual({"ordinary", "independent"}, {automation.id for automation, _ in claimed})
        self.assertTrue(all(isinstance(run_id, str) and run_id for _, run_id in claimed))
        automations_module.next_run_ns.assert_awaited_once()
        async with self.context() as db:
            stored = {
                ident: await db.get(self.ns["Automation"], ident)
                for ident in ("ordinary", "independent", "continuation",
                              "erp-legacy-without-meta", "marked-legacy", "managed-legacy",
                              "governance-only")
            }
            self.assertEqual((1, 100, None), (
                stored["ordinary"].attempts_used, stored["ordinary"].last_run_at,
                stored["ordinary"].next_run_at,
            ))
            self.assertEqual((1, 100, 300), (
                stored["independent"].attempts_used, stored["independent"].last_run_at,
                stored["independent"].next_run_at,
            ))
            for ident in ("continuation", "erp-legacy-without-meta", "marked-legacy",
                          "managed-legacy", "governance-only"):
                self.assertEqual((0, None, 50, 1), (
                    stored[ident].attempts_used, stored[ident].last_run_at,
                    stored[ident].next_run_at, stored[ident].updated_at,
                ))
            for _, run_id in claimed:
                run = await db.get(self.ns["AutomationRun"], run_id)
                self.assertEqual("running", run.status)
                self.assertGreater(run.lease_until, time.time_ns())

    async def test_expiration_preserves_historical_erp_leases_and_generic_expiration(self):
        async with self.context() as db:
            db.add_all([
                self.automation("ordinary"),
                self.automation("erp-legacy-without-meta"),
                self.automation("marked-legacy", {"erp_standard_agent": True, "erp_task": "TASK-1"}),
                self.automation("managed-legacy", {"erp_managed": True, "erp_task": "TASK-2"}),
                self.automation("governance-only", {"governance_managed": True, "agentic_project": "PROJ-1"}),
            ])
            db.add_all([
                self.run_record("ordinary-run", "ordinary"),
                self.run_record("prefix-run", "erp-legacy-without-meta"),
                self.run_record("marker-run", "marked-legacy"),
                self.run_record("managed-run", "managed-legacy"),
                self.run_record("governance-run", "governance-only"),
                self.run_record("orphan-prefix-run", "erp-orphan"),
            ])
            await db.commit()
        await self.runs.expire_claims(100)
        async with self.context() as db:
            generic = await db.get(self.ns["AutomationRun"], "ordinary-run")
            self.assertEqual(("error", None), (generic.status, generic.lease_until))
            for ident in ("prefix-run", "marker-run", "managed-run",
                          "governance-run", "orphan-prefix-run"):
                held = await db.get(self.ns["AutomationRun"], ident)
                self.assertEqual(("running", 10, None), (
                    held.status, held.lease_until, held.error,
                ))

    def test_additive_attachment_schema_keeps_live_editor_fields(self):
        form = self.ns["AutomationForm"](
            name="Fixture",
            attempt_limit=4,
            data={
                "prompt": "Fixture",
                "model_id": "primary",
                "fallback_model_id": "stored-legacy-choice",
                "continue_previous_chat": False,
                "rrule": "FREQ=DAILY",
                "attachments": [{"id": "existing-file"}],
            },
        )
        self.assertEqual((4, "stored-legacy-choice", False, "existing-file"), (
            form.attempt_limit, form.data.fallback_model_id,
            form.data.continue_previous_chat, form.data.attachments[0].id,
        ))
        with self.assertRaises(ValidationError):
            self.ns["AutomationForm"](
                name="Invalid",
                data={"prompt": "Fixture", "model_id": "primary", "rrule": "FREQ=DAILY",
                      "attachments": [{"id": "https://untrusted.invalid/file"}]},
            )


if __name__ == "__main__":
    unittest.main()
