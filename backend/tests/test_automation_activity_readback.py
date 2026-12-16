"""Owner-scoped activity SQL and nonmutating runtime observations.

Executed in Azure against isolated SQLite fixtures. No application startup,
production data, provider, ERP endpoint, scheduler or notification is used.
"""
from __future__ import annotations

import ast
import asyncio
import hashlib
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from sqlalchemy import JSON, BigInteger, Boolean, Column, Text, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

SOURCE = Path(__file__).resolve().parents[1] / "open_webui" / "utils"
Base = declarative_base()


class Automation(Base):
    __tablename__ = "fixture_automation"
    id = Column(Text, primary_key=True)
    user_id = Column(Text)
    name = Column(Text)
    folder_id = Column(Text)
    data = Column(JSON)
    meta = Column(JSON)
    is_active = Column(Boolean)
    is_stale = Column(Boolean)
    last_run_at = Column(BigInteger)
    next_run_at = Column(BigInteger)
    created_at = Column(BigInteger)


class AutomationRun(Base):
    __tablename__ = "fixture_run"
    id = Column(Text, primary_key=True)
    automation_id = Column(Text)
    chat_id = Column(Text)
    status = Column(Text)
    error = Column(Text)
    created_at = Column(BigInteger)


class Folder(Base):
    __tablename__ = "fixture_folder"
    id = Column(Text, primary_key=True)
    user_id = Column(Text)
    name = Column(Text)
    parent_id = Column(Text)


class Chat(Base):
    __tablename__ = "fixture_chat"
    id = Column(Text, primary_key=True)
    user_id = Column(Text)
    title = Column(Text)
    folder_id = Column(Text)
    created_at = Column(BigInteger)
    updated_at = Column(BigInteger)
    archived = Column(Boolean)
    chat = Column(JSON)
    meta = Column(JSON)


class ChatMessage(Base):
    __tablename__ = "fixture_message"
    id = Column(Text, primary_key=True)
    chat_id = Column(Text)
    user_id = Column(Text)
    role = Column(Text)
    content = Column(JSON)
    done = Column(Boolean)
    created_at = Column(BigInteger)
    updated_at = Column(BigInteger)


def load_helper(name, namespace):
    path = SOURCE / name
    tree = ast.parse(path.read_text())
    nodes = [
        node for node in tree.body
        if not (isinstance(node, ast.ImportFrom) and
                (node.module or "").startswith("open_webui"))
    ]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


class ReadOnlyRedis:
    def __init__(self, mappings, alive):
        self.mappings = mappings
        self.alive = alive
        self.checked = []
        self.mutations = []

    async def hkeys(self, key):
        assert key == "fixture:tasks"
        return list(self.mappings)

    async def hmget(self, key, ids):
        assert key == "fixture:tasks"
        return [self.mappings[value] for value in ids]

    def pipeline(self, transaction=False):
        assert transaction is False
        outer = self

        class Pipe:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            def exists(self, key):
                outer.checked.append(key)

            async def execute(self):
                return [outer.alive.get(key, False) for key in outer.checked]

        return Pipe()

    async def delete(self, *args):
        self.mutations.append(("delete", args))
        raise AssertionError("Activity reads must not delete Redis keys")

    async def hdel(self, *args):
        self.mutations.append(("hdel", args))
        raise AssertionError("Activity reads must not prune Redis hashes")


class ActivityReadback(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(self.engine.dispose)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        self.now = int(time.time())
        async with self.sessions() as db:
            db.add_all([
                Folder(id="own-folder", user_id="owner", name="Owned context"),
                Folder(id="foreign-folder", user_id="foreign", name="Private foreign context"),
            ])
            for ident, owner, folder in [
                ("a", "owner", "own-folder"), ("b", "owner", "own-folder"),
                ("c", "owner", "own-folder"), ("foreign", "foreign", "foreign-folder"),
            ]:
                db.add(Automation(
                    id=ident, user_id=owner, name="Agent " + ident, folder_id=folder,
                    data={"model_id": "fixture"}, meta={}, is_active=True, is_stale=False,
                    last_run_at=(self.now - 10) * 1_000_000_000, created_at=self.now * 1_000_000_000,
                ))
                db.add(Chat(
                    id="chat-" + ident, user_id=owner, title="Chat " + ident, folder_id=folder,
                    created_at=self.now, updated_at=self.now, archived=False,
                    chat={"meta": {"automation_id": ident}}, meta={},
                ))
            await db.commit()
        self.latest = AsyncMock(return_value={})
        common = {
            "Automation": Automation, "AutomationRun": AutomationRun,
            "AutomationRuns": SimpleNamespace(get_latest_batch=self.latest),
            "Chat": Chat, "ChatMessage": ChatMessage, "Folder": Folder,
            "DATA_DIR": Path(self.temp.name), "REDIS_TASKS_KEY": "fixture:tasks",
            "tasks": {}, "item_tasks": {},
            "redis_list_tasks": AsyncMock(side_effect=AssertionError("Pruning helper called")),
        }
        self.context = load_helper("context_map.py", dict(common))
        self.daily = load_helper("daily_activity.py", dict(common))
        self.user = SimpleNamespace(id="owner")

    async def context_map(self, redis=None):
        request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(redis=redis)))
        async with self.sessions() as db:
            return await self.context["get_context_map"](request, self.user, db)

    async def add_run(self, ident, automation_id="a", chat_id="chat-a", status="success", error=None):
        begin = int(datetime(2026, 12, 7, tzinfo=timezone.utc).timestamp())
        async with self.sessions() as db:
            db.add(AutomationRun(
                id=ident, automation_id=automation_id, chat_id=chat_id, status=status,
                error=error, created_at=(begin + 120) * 1_000_000_000,
            ))
            await db.commit()

    async def daily_summary(self):
        async with self.sessions() as db:
            return await self.daily["daily_activity"]("owner", db, date(2026, 12, 7), "UTC")

    async def test_redis_observation_filters_owners_and_checks_expiry_without_pruning(self):
        redis = ReadOnlyRedis(
            {b"owned-live": b"chat-a", b"owned-expired": b"chat-b", b"foreign-live": b"chat-foreign"},
            {"fixture:tasks:owned-live": True, "fixture:tasks:foreign-live": True},
        )
        result = await self.context_map(redis)
        states = {row["id"]: row["status"] for row in result["agents"]}
        self.assertEqual(states, {"automation:a": "running", "automation:b": "idle", "automation:c": "idle"})
        self.assertEqual(redis.checked, ["fixture:tasks:owned-live", "fixture:tasks:owned-expired"])
        self.assertEqual(redis.mutations, [])
        self.context["redis_list_tasks"].assert_not_awaited()
        self.assertEqual([row["id"] for row in result["contexts"]], ["own-folder"])
        self.assertEqual(set(self.latest.await_args.args[0]), {"a", "b", "c"})

    async def test_local_task_and_relay_reads_ignore_foreign_and_expired_activity(self):
        self.context["item_tasks"].update({
            "chat-a": ["active-owner"], "chat-b": ["finished-owner"], "chat-foreign": ["active-foreign"],
        })
        self.context["tasks"].update({
            "active-owner": SimpleNamespace(done=lambda: False),
            "finished-owner": SimpleNamespace(done=lambda: True),
            "active-foreign": SimpleNamespace(done=lambda: False),
        })
        path = Path(self.temp.name) / "aibit-chatgpt-relay.sqlite"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE jobs(chat_id TEXT, owner TEXT, status TEXT, updated_at INTEGER)")
            db.executemany("INSERT INTO jobs VALUES(?,?,?,?)", [
                ("chat-c", "owner", "running", self.now),
                ("chat-b", "foreign", "running", self.now),
                ("chat-b", "owner", "running", self.now - 120),
                ("chat-b", "owner", "queued", self.now),
            ])
            db.commit()
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        result = await self.context_map()
        self.assertEqual({row["id"]: row["status"] for row in result["agents"]}, {
            "automation:a": "running", "automation:b": "idle", "automation:c": "running",
        })
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)
        self.assertNotIn("foreign", str(result))

    async def test_only_recorded_owned_communications_create_edges(self):
        edges = self.context["communication_edges"](
            [("a", {"agent_communications": [
                {"status": "delivered", "target_agent_id": "b"},
                {"status": "pending", "target_agent_id": "c"},
                {"status": "sent", "target_agent_id": "foreign"},
            ]})],
            {"a": "automation:a", "b": "automation:b", "c": "automation:c", "foreign": "automation:foreign"},
            {"automation:a", "automation:b", "automation:c"},
        )
        self.assertEqual(edges, [{"source": "automation:a", "target": "automation:b", "label": "Agent communication"}])
        result = await self.context_map()
        self.assertEqual(result["edges"], [])  # Sharing a folder is not communication.

    async def test_failed_runtime_read_does_not_become_an_empty_healthy_snapshot(self):
        broken = ReadOnlyRedis({}, {})
        broken.hkeys = AsyncMock(side_effect=ConnectionError("Synthetic read outage"))
        with self.assertRaises(ConnectionError):
            await self.context_map(broken)

    async def test_daily_sql_checks_run_chat_and_message_owner_independently(self):
        await self.add_run("owned")
        await self.add_run("foreign-run", automation_id="foreign", chat_id="chat-foreign")
        await self.add_run("bad-chat-reference", chat_id="chat-foreign", status="error",
                           error='Failure api_key="fixturevalue"')
        begin = int(datetime(2026, 12, 7, tzinfo=timezone.utc).timestamp())
        async with self.sessions() as db:
            for ident, owner, chat_id, content, done, updated in [
                ("good", "owner", "chat-a", 'Reported checkpoint password="fixturepassword"', True, begin + 200),
                ("other-author", "foreign", "chat-a", "Foreign author private update", True, begin + 200),
                ("other-chat", "owner", "chat-foreign", "Foreign chat private update", True, begin + 200),
                ("unfinished", "owner", "chat-a", "Unfinished completion claim", False, begin + 200),
                ("rewritten", "owner", "chat-a", "Later rewritten history", True, begin + 90000),
            ]:
                db.add(ChatMessage(id=ident, chat_id=chat_id, user_id=owner, role="assistant",
                                   content=content, done=done, created_at=begin + 180, updated_at=updated))
            await db.commit()
        result = await self.daily_summary()
        self.assertEqual(result["totals"], {"runs": 2, "succeeded": 1, "failed": 1, "agents": 1})
        notes = result["agents"][0]["reported_updates"]
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0]["chat_href"], "/c/chat-a")
        self.assertIn("[redacted]", notes[0]["text"])
        for forbidden in ("fixturevalue", "fixturepassword", "Foreign author", "Foreign chat", "Unfinished", "rewritten"):
            self.assertNotIn(forbidden, str(result))

    async def test_nonterminal_runs_are_not_counted_as_success_or_verified_work(self):
        for ident, status in [("running", "running"), ("deferred", "deferred"), ("success", "success")]:
            await self.add_run(ident, status=status)
        result = await self.daily_summary()
        self.assertEqual(result["totals"], {"runs": 3, "succeeded": 1, "failed": 0, "agents": 1})
        self.assertIn("not", result["note"])
        self.assertEqual(result["agents"][0]["reported_updates"], [])

    def test_redacts_credential_values_before_summary_truncation(self):
        text = ('Checkpoint saved. {"api_key": "fixturekey", "password": "fixture pass", '
                '"secret": "fixture\\\"quotedsecret"} Authorization: Bearer fixture.bearer '
                'https://fixtureuser:fixturepassword@example.invalid/job?token=fixturequery '
                'client_secret=fixtureclient ' + "x" * 300)
        redacted = self.daily["redact_reported_secrets"](text)
        rendered = self.daily["normalize_reported_update"](text)
        self.assertIn("Checkpoint saved.", rendered)
        self.assertIn("[redacted]", rendered)
        for value in ("fixturekey", "fixture pass", "quotedsecret", "fixture.bearer",
                      "fixtureuser", "fixturepassword", "fixturequery", "fixtureclient"):
            self.assertNotIn(value, redacted)
            self.assertNotIn(value, rendered)
        self.assertLessEqual(len(rendered), 278)

    def test_redactor_preserves_noncredential_facts_and_normal_links(self):
        public = ("PROJ-0203: token_count=42; password_policy=reviewed; "
                  "secretariat=available; API documentation ready; https://example.invalid/tasks/42")
        self.assertEqual(self.daily["redact_reported_secrets"](public), public)
        self.assertEqual(self.daily["normalize_reported_update"]("All three recorded checks passed."),
                         "All three recorded checks passed.")


if __name__ == "__main__":
    unittest.main()
