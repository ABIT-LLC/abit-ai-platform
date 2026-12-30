"""AIBIT-owned ChatGPT browser relay: account-scoped catalog and durable jobs.

All verified AIBIT administrators may use the shared Linux browser session.
Local projects, jobs and conversation mappings remain scoped to each user. No ChatGPT credentials are returned to clients.
The separate SQLite ledger avoids changing Open WebUI's chat tables.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from urllib.parse import urlparse

import aiohttp
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, SecretStr
from fastapi.responses import JSONResponse
from open_webui.env import DATA_DIR
from open_webui.models.chats import Chats
from open_webui.models.folders import FolderForm, FolderUpdateForm, Folders
from open_webui.models.models import Models
from open_webui.utils.auth import get_verified_user
from open_webui.utils.chatgpt_relay_input import parse_explicit_user_turn, stage_images, cleanup_images

log = logging.getLogger(__name__)
class PrivateRelayResponse(JSONResponse):
    def __init__(self, *args, **kwargs):
        kwargs["headers"] = {**(kwargs.get("headers") or {}), "Cache-Control": "no-store"}
        super().__init__(*args, **kwargs)


router = APIRouter(default_response_class=PrivateRelayResponse)
_PROJECT_IMPORT_LOCK = asyncio.Lock()
MODEL_ID = "omniroute.abit-chatgpt-relay/project-management"
# An empty project ID denotes a general ChatGPT conversation in the ledger.
GENERAL_PROJECT_ID = ""
if os.name == "nt":
    _DEFAULT_RELAY_URL = "http://127.0.0.1:8819"
    _DEFAULT_RELAY_TOKEN_FILE = r"C:\ProgramData\ABiT\erp-chatgpt-relay.token"
else:
    _DEFAULT_RELAY_URL = "http://127.0.0.1:8810"
    _DEFAULT_RELAY_TOKEN_FILE = "/srv/abit-dev-linux/relay-runtime/secrets/relay.token"

CATALOG_URL = os.environ.get("ABIT_CHATGPT_RELAY_URL", _DEFAULT_RELAY_URL)
MESSAGE_URL = CATALOG_URL
TOKEN_FILE = Path(os.environ.get("ABIT_CHATGPT_RELAY_TOKEN_FILE", _DEFAULT_RELAY_TOKEN_FILE))
MESSAGE_TOKEN_FILE = TOKEN_FILE
LEDGER = Path(DATA_DIR) / "aibit-chatgpt-relay.sqlite"
PROJECT_ID = re.compile(r"^g-p-[A-Za-z0-9_-]{5,190}$")
JOB_ID = re.compile(r"^aibit_[a-f0-9]{48}$")
CONVERSATION_ID = re.compile(r"^[A-Za-z0-9_-]{5,190}$")
ACCOUNT_ID = re.compile(r"^[a-f0-9]{64}$")


def _credentials(token_file=TOKEN_FILE):
    # Never use a token supplied by a browser or request body.
    path = Path(token_file)
    try:
        if os.name == "nt":
            token = path.read_text(encoding="utf-8").strip()
        else:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or not info.st_mode & 0o400
                    or info.st_mode & 0o077
                    or not 32 <= info.st_size <= 4096
                ):
                    raise ValueError("Relay token file is not private and bounded")
                raw = os.read(fd, 4097)
                if len(raw) != info.st_size:
                    raise ValueError("Relay token file changed during read")
                token = raw.decode("utf-8").strip()
            finally:
                os.close(fd)
    except (OSError, UnicodeError, ValueError) as exc:
        raise HTTPException(503, "ChatGPT relay credentials are unavailable to AIBIT.") from exc
    if not 32 <= len(token) <= 4096:
        raise HTTPException(503, "ChatGPT relay is not connected.")
    # Connection fingerprint is retained for legacy-mapping reconciliation.
    # Active account identity is verified separately inside the browser.
    identity = hashlib.sha256(token.encode()).hexdigest()
    return token, identity


async def _authorized(user):
    model = await Models.get_model_by_id(MODEL_ID)
    if not model or user.role != "admin":
        raise HTTPException(403, "ChatGPT account access is not authorized.")
    return user


@contextmanager
def _db():
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(LEDGER), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS projects (
        owner TEXT NOT NULL, account TEXT NOT NULL, project_id TEXT NOT NULL,
        folder_id TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL,
        synced_at INTEGER NOT NULL,
        PRIMARY KEY(owner, account, project_id),
        UNIQUE(owner, folder_id)
    );
    CREATE TABLE IF NOT EXISTS bindings (
        owner TEXT NOT NULL, account TEXT NOT NULL, chat_id TEXT NOT NULL,
        project_id TEXT NOT NULL, conversation_id TEXT, conversation_url TEXT,
        PRIMARY KEY(owner, chat_id)
    );
    CREATE TABLE IF NOT EXISTS jobs (
        owner TEXT NOT NULL, account TEXT NOT NULL, job_id TEXT PRIMARY KEY,
        chat_id TEXT NOT NULL, project_id TEXT NOT NULL,
        message_hash TEXT NOT NULL, status TEXT NOT NULL,
        response TEXT, error TEXT, response_message_id TEXT,
        phase TEXT, created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_aibit_jobs_chat ON jobs(owner,chat_id,updated_at);
    CREATE TABLE IF NOT EXISTS sync_state (
        owner TEXT NOT NULL, account TEXT NOT NULL, updated_at INTEGER NOT NULL,
        count INTEGER NOT NULL, PRIMARY KEY(owner,account)
    );
    """)
    # Idempotent, additive migration. Existing job data is preserved.
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(jobs)")}
    if "response_message_id" not in columns:
        conn.execute("ALTER TABLE jobs ADD COLUMN response_message_id TEXT")
        conn.commit()
    if "phase" not in columns:
        conn.execute("ALTER TABLE jobs ADD COLUMN phase TEXT")
        conn.commit()
    if "conversation_url" not in columns:
        conn.execute("ALTER TABLE jobs ADD COLUMN conversation_url TEXT")
        conn.commit()
    try:
        yield conn
    finally:
        conn.close()


async def _relay(method, endpoint, token, payload=None, timeout=25, url=CATALOG_URL):
    timeout_config = aiohttp.ClientTimeout(total=timeout)
    try:
        async with aiohttp.ClientSession(timeout=timeout_config) as session:
            async with session.request(
                method, url + endpoint,
                headers={"Authorization": "Bearer " + token},
                json=payload if method == "POST" else None,
            ) as response:
                catalog_read = method == "GET" and endpoint in ("/account", "/projects")
                if response.status == 401 and not catalog_read:
                    raise HTTPException(503, "ChatGPT browser connection expired. Reconnect the relay.")
                if response.status >= 400:
                    # The owned-tab relay provides a stage-specific error
                    # message. Surface a tightly bounded, non-secret reason
                    # rather than discarding all 502 diagnostics.
                    try:
                        failure = await response.json()
                    except Exception:
                        failure = {}
                    reason = str(failure.get("message") or failure.get("error") or "") if isinstance(failure, dict) else ""
                    if catalog_read:
                        # The browser relay may wrap a signed-out session in a 502.
                        # Avoid proxy-generated 502 pages and keep upstream text private.
                        if reason.lower().startswith(("chatgpt authentication required", "chatgpt login required")):
                            raise HTTPException(409, "Sign in under Settings → ChatGPT account, then sync again.")
                        if response.status >= 500 or response.status == 401:
                            raise HTTPException(503, "ChatGPT connection unavailable. Check Settings → ChatGPT account.")
                    accepted = (
                        "navigation timed out",
                        "composer",
                        "login required",
                        "rate limit",
                        "busy",
                    "account",
                        "conversation",
                        "browser",
                        "pointer",
                        "sign-in",
                        "project",
                        "response",
                        "unavailable",
                        "timed out",
                    )
                    if not any(label in reason.lower() for label in accepted):
                        reason = "Unknown relay failure"
                    code = response.status if response.status in (400, 403, 409, 423) else 502
                    raise HTTPException(code, f"ChatGPT relay HTTP {response.status}: {reason[:240]}")
                try:
                    data = await response.json()
                except Exception as exc:
                    raise HTTPException(502, "ChatGPT relay returned invalid JSON.") from exc
                if not isinstance(data, dict):
                    raise HTTPException(502, "ChatGPT relay returned an invalid response.")
                return data
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        if method == "GET" and endpoint == "/projects":
            # Catalog reads are safe to retry, but never outlive the public proxy.
            # No local folders have been changed if this request times out.
            raise HTTPException(
                503,
                "ChatGPT project sync timed out: the browser is busy or unavailable. "
                "No projects were changed. Try again when the relay is ready.",
            ) from exc
        # A POST timeout is ambiguous. Never automatically resubmit it.
        raise HTTPException(504, "ChatGPT relay timed out; check job status before retrying.") from exc



def _verify_account(payload):
    account = payload.get("account_id") if isinstance(payload, dict) else None
    if not isinstance(account, str) or not ACCOUNT_ID.fullmatch(account):
        raise HTTPException(502, "ChatGPT relay did not verify the active account identity.")
    return account


async def _account_context(owner=None, allow_offline=False):
    token, _ = _credentials()
    try:
        payload = await _relay("GET", "/account", token, timeout=28)
        return token, _verify_account(payload), False
    except HTTPException:
        if not allow_offline or not owner:
            raise
        # Cached data belongs only to this AIBIT administrator. Never use an
        # offline account for sending, because its login may have changed.
        with _db() as db:
            row = db.execute(
                "SELECT account FROM sync_state WHERE owner=? ORDER BY updated_at DESC LIMIT 1",
                (owner,),
            ).fetchone()
        if not row:
            raise
        return token, row["account"], True


def _status(owner, account):
    with _db() as db:
        rows = db.execute(
            "SELECT count,updated_at FROM sync_state WHERE owner=? AND account=?",
            (owner, account),
        ).fetchone()
        count = db.execute(
            "SELECT count(*) FROM projects WHERE owner=? AND account=?",
            (owner, account),
        ).fetchone()[0]
    return {"count": count, "last_sync": rows["updated_at"] if rows else None,
            "cached": bool(rows)}


@router.get("/status")
async def status(user=Depends(get_verified_user)):
    await _authorized(user)
    _, account, offline = await _account_context(user.id, allow_offline=True)
    return {**_status(user.id, account), "offline": offline, "account_id": account}


@router.get("/projects")
async def get_projects(user=Depends(get_verified_user)):
    await _authorized(user)
    _, account, offline = await _account_context(user.id, allow_offline=True)
    with _db() as db:
        rows = db.execute(
            "SELECT project_id,folder_id,name,url,synced_at FROM projects "
            "WHERE owner=? AND account=? ORDER BY name,project_id",
            (user.id, account),
        ).fetchall()
    return {"projects": [dict(row) for row in rows], **_status(user.id, account), "offline": offline}


@router.post("/sync")
async def sync_projects(user=Depends(get_verified_user)):
    """Sync a complete project catalog. Reconnect on 409 login errors and retry unavailable reads later."""
    await _authorized(user)
    token, _ = _credentials()
    payload = await _relay("GET", "/projects", token, timeout=65)
    account = _verify_account(payload)
    if payload.get("ok") is not True or not isinstance(payload.get("projects"), list):
        raise HTTPException(502, "ChatGPT project catalog was incomplete; cached projects were kept.")
    if payload.get("complete") is not True:
        raise HTTPException(502, "Relay has not verified complete ChatGPT pagination; cached projects were preserved.")
    received = payload["projects"]
    projects = {}
    for row in received:
        if not isinstance(row, dict):
            raise HTTPException(502, "Malformed ChatGPT project catalog; no changes saved.")
        identifier = row.get("chatgpt_project_id") or row.get("id")
        name = row.get("name")
        if not isinstance(identifier, str) or not PROJECT_ID.fullmatch(identifier):
            raise HTTPException(502, "Invalid project ID from ChatGPT; no changes saved.")
        if not isinstance(name, str) or not (1 <= len(name.strip()) <= 180):
            raise HTTPException(502, "Invalid project name from ChatGPT; no changes saved.")
        projects[identifier] = name.strip()

    return await _import_project_catalog(user, account, projects)


async def _import_project_catalog(user, account, projects, instructions=None):
    instructions = instructions or {}
    async with _PROJECT_IMPORT_LOCK:
        # The relay's /projects implements cursor pagination internally. AIBIT
        # consumes only its complete response, never the ChatGPT sidebar.
        with _db() as db:
            existing = {row["project_id"]: row["folder_id"] for row in db.execute(
                "SELECT project_id,folder_id FROM projects WHERE owner=? AND account=?",
                (user.id, account),
            )}
            # Legacy AIBIT mappings used a credential fingerprint instead of the
            # verified ChatGPT account identity. Reconcile ONLY an exact project
            # ID confirmed in this complete authenticated catalog for this owner.
            # Never match by name, and never migrate another user's mapping.
            legacy_candidates = {}
            for row in db.execute(
                "SELECT project_id,folder_id,account FROM projects WHERE owner=? AND account<>?",
                (user.id, account),
            ):
                if row["project_id"] in projects and row["project_id"] not in existing:
                    legacy_candidates.setdefault(row["project_id"], []).append(
                        (row["folder_id"], row["account"])
                    )
        taken = set()
        timestamp = int(time.time())
        for identifier, name in sorted(projects.items()):
            visible_name = "ChatGPT - " + name
            if visible_name.casefold() in taken:
                visible_name += " [" + identifier[-8:] + "]"
            taken.add(visible_name.casefold())
            folder_id = existing.get(identifier)
            legacy = legacy_candidates.get(identifier) or []
            if not folder_id and len(legacy) == 1:
                # Same owner, same stable upstream project ID, verified membership.
                # Updating the mapping (not inserting a new local folder) preserves
                # chats, files, instructions, and the unique folder ID.
                candidate_id, previous_account = legacy[0]
                candidate = await Folders.get_folder_by_id_and_user_id(candidate_id, user.id)
                if candidate and (candidate.meta or {}).get("chatgpt_project_id") == identifier:
                    with _db() as db:
                        db.execute(
                            "UPDATE projects SET account=? WHERE owner=? AND account=? AND project_id=?",
                            (account, user.id, previous_account, identifier),
                        )
                        db.commit()
                    folder_id = candidate_id
            folder = await Folders.get_folder_by_id_and_user_id(folder_id, user.id) if folder_id else None
            # Different linked accounts may have identically named projects. Preserve
            # existing folders and chats rather than colliding or merging by name.
            named = await Folders.get_folder_by_parent_id_and_user_id_and_name(None, user.id, visible_name)
            if named and (not folder or named.id != folder.id):
                if (named.meta or {}).get("chatgpt_project_id") == identifier and (named.meta or {}).get("chatgpt_account") == account:
                    folder = named
                else:
                    visible_name += " [" + account[-6:] + "-" + identifier[-6:] + "]"
            if folder is None:
                folder = await Folders.insert_new_folder(
                    user.id,
                    FolderForm(
                        name=visible_name,
                        meta={"chatgpt_project_id": identifier, "chatgpt_account": account},
                        data={"model_ids": [MODEL_ID], **({"system_prompt": instructions[identifier]} if identifier in instructions else {})},
                    ),
                )
                if not folder:
                    raise HTTPException(500, "Could not create a local project folder; retry sync.")
            elif (folder.name != visible_name
                  or (folder.meta or {}).get("chatgpt_account") != account
                  or (folder.data or {}).get("model_ids") != [MODEL_ID]
                  or identifier in instructions):
                # Repair only this mapped ChatGPT folder; keep its instructions,
                # files and unrelated metadata while enforcing the relay model.
                updated = await Folders.update_folder_by_id_and_user_id(
                    folder.id, user.id,
                    FolderUpdateForm(
                        name=visible_name,
                        meta={**(folder.meta or {}), "chatgpt_project_id": identifier,
                              "chatgpt_account": account},
                        data={**(folder.data or {}), "model_ids": [MODEL_ID],
                              **({"system_prompt": instructions[identifier]} if identifier in instructions else {})},
                    ),
                )
                if updated is None:
                    raise HTTPException(409, "A synced project name conflicts with a local folder.")
            with _db() as db:
                db.execute(
                    "INSERT INTO projects(owner,account,project_id,folder_id,name,url,synced_at) "
                    "VALUES(?,?,?,?,?,?,?) ON CONFLICT(owner,account,project_id) "
                    "DO UPDATE SET folder_id=excluded.folder_id,name=excluded.name,"
                    "url=excluded.url,synced_at=excluded.synced_at",
                    (user.id, account, identifier, folder.id, name,
                     "https://chatgpt.com/g/" + identifier + "/project", timestamp),
                )
                db.commit()
        with _db() as db:
            db.execute(
                "INSERT INTO sync_state(owner,account,updated_at,count) VALUES(?,?,?,?) "
                "ON CONFLICT(owner,account) DO UPDATE SET updated_at=excluded.updated_at,count=excluded.count",
                (user.id, account, timestamp, len(projects)),
            )
            db.commit()
        return {"synced": len(projects), **_status(user.id, account), "account_id": account}


class ProjectCreateForm(BaseModel):
    name: str
    instructions: str = ""
    request_id: str


@router.post("/projects/create")
async def create_project(form: ProjectCreateForm, user=Depends(get_verified_user)):
    """The owned browser creates and verifies name/instructions under one lock."""
    await _authorized(user)
    name, instructions = form.name.strip(), form.instructions.strip()
    if (not 1 <= len(name) <= 120 or len(instructions) > 12000
            or re.search(r"[\x00-\x1f]", name)
            or not re.fullmatch(r"[a-fA-F0-9-]{36}", form.request_id)):
        raise HTTPException(400, "Invalid project name, instructions or creation request.")
    token, account, _ = await _account_context()
    created = await _relay("POST", "/projects/create-synced", token, {
        "name": name, "instructions": instructions, "owner": user.id,
        "request_id": form.request_id, "account_id": account,
    }, timeout=180)
    project = created.get("project")
    if not isinstance(project, dict):
        raise HTTPException(502, "ChatGPT returned an invalid project result. Retry the same creation request.")
    project_id = project.get("chatgpt_project_id") or project.get("id")
    if (created.get("ok") is not True or _verify_account(created) != account
            or created.get("instructions_saved") is not True
            or not isinstance(project_id, str) or not PROJECT_ID.fullmatch(project_id)
            or project.get("name") != name):
        raise HTTPException(502, "ChatGPT project was not fully verified. Retry the same creation request; do not create a second project.")
    await _import_project_catalog(user, account, {project_id: name}, {project_id: instructions})
    with _db() as db:
        mapped = db.execute(
            "SELECT folder_id FROM projects WHERE owner=? AND account=? AND project_id=?",
            (user.id, account, project_id),
        ).fetchone()
    if not mapped:
        raise HTTPException(502, "ChatGPT project exists but local mapping is incomplete. Retry the same request.")
    return {"ok": True, "project_id": project_id, "folder_id": mapped["folder_id"],
            "replayed": bool(created.get("replayed"))}


async def enforce_project_model(form_data, user):
    if form_data.get("model") == MODEL_ID:
        raise HTTPException(410, "The legacy project-management model is retired. Use the ABiTdot native governance workflow.")
    """Prevent alternate/direct/multi-model sends to a saved synchronized project."""
    model = form_data.get("model")
    entries = form_data.get("message_ids") or []
    alternatives = (list(entries) if isinstance(entries, dict) else
                    [row.get("model_id") for row in entries if isinstance(row, dict)])
    if model == MODEL_ID and not (form_data.get("model_item") or {}).get("direct") and all(mid == MODEL_ID for mid in alternatives):
        return
    chat_id = form_data.get("chat_id")
    folder_id = form_data.get("folder_id")
    if isinstance(chat_id, str) and await Chats.is_chat_owner(chat_id, user.id):
        # Saved scope wins over a spoofed or omitted folder_id in the request.
        folder_id = await Chats.get_chat_folder_id(chat_id, user.id)
        with _db() as db:
            binding = db.execute("SELECT project_id FROM bindings WHERE owner=? AND chat_id=?", (user.id, chat_id)).fetchone()
        if binding and binding["project_id"]:
            raise HTTPException(409, "ChatGPT Relay is locked for this synchronized project.")
    if isinstance(folder_id, str) and folder_id:
        folder = await Folders.get_folder_by_id(folder_id)
        if folder and (folder.meta or {}).get("chatgpt_project_id"):
            raise HTTPException(409, "ChatGPT Relay is locked for this synchronized project.")



@router.get("/account/status")
async def account_status(user=Depends(get_verified_user)):
    await _authorized(user)
    token, _ = _credentials()
    return await _relay("POST", "/account/relink/status", token, {"owner": user.id}, timeout=35)


class RelinkInput(BaseModel):
    kind: str
    x: float | None = None
    y: float | None = None
    text: SecretStr | None = None
    direction: int = 1
    key: str | None = None


@router.post("/account/relink/start")
async def start_account_relink(user=Depends(get_verified_user)):
    await _authorized(user)
    # The Chrome account session is shared: never switch it during active sends.
    with _db() as db:
        pending = db.execute(
            "SELECT count(*) FROM jobs WHERE status IN ('queued','running')"
        ).fetchone()[0]
    if pending:
        raise HTTPException(409, "Finish active ChatGPT Relay messages before changing accounts.")
    token, _ = _credentials()
    return await _relay("POST", "/account/relink/start", token, {"owner": user.id}, timeout=50)


@router.post("/account/relink/view")
async def view_account_relink(user=Depends(get_verified_user)):
    await _authorized(user)
    token, _ = _credentials()
    return await _relay("POST", "/account/relink/view", token, {"owner": user.id}, timeout=40)


@router.post("/account/relink/input")
async def input_account_relink(form: RelinkInput, user=Depends(get_verified_user)):
    await _authorized(user)
    token, _ = _credentials()
    return await _relay("POST", "/account/relink/input", token,
                        {"owner": user.id, **form.model_dump(exclude={"text"}),
                         "text": form.text.get_secret_value() if form.text else None}, timeout=40)


@router.post("/account/relink/cancel")
async def cancel_account_relink(user=Depends(get_verified_user)):
    await _authorized(user)
    token, _ = _credentials()
    return await _relay("POST", "/account/relink/cancel", token, {"owner": user.id}, timeout=30)



class RelayBrowserRequest(BaseModel):
    chat_id: str


class RelayBrowserInput(RelayBrowserRequest):
    kind: str
    x: float | None = None
    y: float | None = None
    direction: int = 1
    text: SecretStr | None = None
    key: str | None = None


async def _browser_scope(user, chat_id: str):
    """Resolve the exact user-owned ChatGPT conversation without browser locks.

    The ChatGPT send may hold the relay lock for several minutes waiting for
    approval, so this must only read the durable ledger. The relay itself
    independently checks the *current* logged-in account on every interaction.
    """
    await _authorized(user)
    if not isinstance(chat_id, str) or not chat_id or len(chat_id) > 200:
        raise HTTPException(404, "Saved AIBIT conversation was not found.")
    if not await Chats.is_chat_owner(chat_id, user.id):
        raise HTTPException(404, "Saved AIBIT conversation was not found.")
    with _db() as db:
        jobs = [dict(row) for row in db.execute(
            "SELECT * FROM jobs WHERE owner=? AND chat_id=? "
            "AND conversation_url IS NOT NULL ORDER BY created_at DESC,updated_at DESC",
            (user.id, chat_id),
        ).fetchall()]
        binding = db.execute(
            "SELECT account,project_id,conversation_url,conversation_id FROM bindings "
            "WHERE owner=? AND chat_id=?", (user.id, chat_id),
        ).fetchone()
    for job in jobs:
        url = _safe_conversation_url(job["conversation_url"], job["project_id"])
        if url and ACCOUNT_ID.fullmatch(job["account"]):
            return {"conversation_url": url, "account_id": job["account"]}
    if binding:
        url = _safe_conversation_url(binding["conversation_url"], binding["project_id"])
        if (url and ACCOUNT_ID.fullmatch(binding["account"])
                and _verified_conversation_url(url, binding["project_id"], binding["conversation_id"])):
            return {"conversation_url": url, "account_id": binding["account"]}
    raise HTTPException(409, "This chat has no verified relay conversation to display yet.")


async def _browser_command(user, chat_id: str, operation: str, form: RelayBrowserInput | None = None):
    payload = await _browser_scope(user, chat_id)
    if form is not None:
        payload.update(form.model_dump(exclude={"text", "chat_id"}))
        payload["text"] = form.text.get_secret_value() if form.text else None
    # Server-derived identity only: callers cannot choose another owner or chat.
    payload["owner"] = user.id
    payload["chat_id"] = chat_id
    token, _ = _credentials()
    try:
        return await _relay(
            "POST", "/browser/" + operation, token, payload,
            timeout=50 if operation == "open" else 32,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            503,
            "ChatGPT Relay browser operation failed; no alternate execution was attempted.",
        ) from exc



@router.post("/browser/open")
async def open_relay_browser(form: RelayBrowserRequest, user=Depends(get_verified_user)):
    return await _browser_command(user, form.chat_id, "open")


@router.post("/browser/view")
async def view_relay_browser(form: RelayBrowserRequest, user=Depends(get_verified_user)):
    return await _browser_command(user, form.chat_id, "view")


@router.post("/browser/input")
async def input_relay_browser(form: RelayBrowserInput, user=Depends(get_verified_user)):
    return await _browser_command(user, form.chat_id, "input", form)


def _job_record(owner, job_id):
    with _db() as db:
        record = db.execute(
            "SELECT * FROM jobs WHERE owner=? AND job_id=?", (owner, job_id)
        ).fetchone()
    return dict(record) if record else None


async def _recover_completed_reply(job):
    """Write an already completed upstream reply into its original AIBIT chat.

    Never create a new chat or invent a message: only update the saved assistant
    placeholder belonging to the recorded owner. This is idempotent on refresh.
    """
    if job["status"] != "completed" or not job.get("response_message_id"):
        return False
    chat = await Chats.get_chat_by_id_and_user_id(job["chat_id"], job["owner"])
    if not chat:
        return False
    original = await Chats.get_message_by_id_and_message_id(
        job["chat_id"], job["response_message_id"]
    )
    if not original or original.get("role") != "assistant":
        return False
    if original.get("content") == job["response"] and original.get("done"):
        return True
    # A partial produced by this exact relay job may be revised by ChatGPT.
    # Never overwrite another model's or another request's response.
    if (original.get("content") and original["content"] != job["response"]
            and not (original.get("model") == MODEL_ID and not original.get("done"))):
        return False
    patched = {**original, "content": job["response"], "done": True,
               "model": MODEL_ID, "id": job["response_message_id"]}
    return bool(await Chats.upsert_message_to_chat_by_id_and_message_id(
        job["chat_id"], job["response_message_id"], patched
    ))


def _verified_conversation_url(url, project_id, conversation_id):
    """Validate the exact ChatGPT conversation scope: general or synced project.

    Project URLs may use /g/g-p-ID-project-title/c/CONVERSATION.
    General conversations use /c/CONVERSATION without a project prefix.
    """
    if not isinstance(url, str) or not isinstance(conversation_id, str):
        return False
    try:
        parsed = urlparse(url)
        path = [segment for segment in parsed.path.strip("/").split("/") if segment]
    except Exception:
        return False
    if (parsed.scheme != "https" or parsed.hostname != "chatgpt.com"
            or not CONVERSATION_ID.fullmatch(conversation_id)):
        return False
    if project_id == GENERAL_PROJECT_ID:
        # General chats must be /c/ID. Never accept project-scoped URLs.
        return len(path) == 2 and path[0] == "c" and path[1] == conversation_id
    return (
        bool(PROJECT_ID.fullmatch(project_id))
        and len(path) == 4
        and path[0] == "g"
        and (path[1] == project_id or path[1].startswith(project_id + "-"))
        and path[2] == "c"
        and path[3] == conversation_id
    )


def _safe_conversation_url(url, project_id):
    """Return only a verified ChatGPT conversation link, without query secrets."""
    if not isinstance(url, str) or not isinstance(project_id, str):
        return None
    try:
        parsed = urlparse(url)
        # Reject credentials, lookalike domains, ports and ambiguous paths.
        if parsed.scheme != "https" or parsed.netloc != "chatgpt.com":
            return None
        path = parsed.path.rstrip("/")
        if "//" in path or any(ord(c) < 32 for c in url):
            return None
        conversation_id = path.rsplit("/", 1)[-1]
        if not _verified_conversation_url(url, project_id, conversation_id):
            return None
        return "https://chatgpt.com" + path
    except (ValueError, TypeError):
        return None


def _job_conversation_url(job):
    """Resolve only this owner's job or exact account/chat/project binding."""
    url = _safe_conversation_url(job.get("conversation_url"), job["project_id"])
    if url:
        return url
    with _db() as db:
        binding = db.execute(
            "SELECT conversation_url,conversation_id FROM bindings "
            "WHERE owner=? AND account=? AND chat_id=? AND project_id=?",
            (job["owner"], job["account"], job["chat_id"], job["project_id"]),
        ).fetchone()
    if binding and _verified_conversation_url(
        binding["conversation_url"], job["project_id"], binding["conversation_id"]
    ):
        return _safe_conversation_url(binding["conversation_url"], job["project_id"])
    return None




async def _persist_job_progress(job, event):
    if event.get("type") == "heartbeat":
        # Queued jobs must not be marked stale while the shared browser is
        # processing another user's turn; never claim a submission occurred.
        with _db() as db:
            db.execute(
                "UPDATE jobs SET updated_at=?,phase=COALESCE(phase,'waiting_for_browser') "
                "WHERE owner=? AND job_id=? AND status IN ('queued','running')",
                (int(time.time()), job["owner"], job["job_id"]),
            )
            db.commit()
        return
    data = event if event.get("type") == "status" else event
    phase = str(data.get("state") or ("receiving_response" if data.get("partial") else "running"))
    allowed = {"opening_project", "message_submitted", "waiting_for_response",
               "receiving_response", "running"}
    if phase not in allowed:
        phase = "running"
    # Save the URL as soon as the upstream acknowledges this submitted turn.
    # It must survive timeouts even when no assistant text has arrived yet.
    conversation_url = _safe_conversation_url(data.get("conversation_url"), job["project_id"])
    if (conversation_url and data.get("account_id") == job["account"]
            and phase in {"message_submitted", "waiting_for_response", "receiving_response"}):
        with _db() as db:
            db.execute(
                "UPDATE jobs SET conversation_url=? WHERE owner=? AND account=? AND job_id=? "
                "AND (conversation_url IS NULL OR conversation_url=?)",
                (conversation_url, job["owner"], job["account"], job["job_id"], conversation_url),
            )
            db.commit()
    part = data.get("response") if event.get("type") == "progress" else None
    if isinstance(part, str) and part:
        # Persist only a verified current-job snapshot into this owner's
        # existing assistant placeholder. Do not create additional messages.
        chat = await Chats.get_chat_by_id_and_user_id(job["chat_id"], job["owner"])
        if chat and job.get("response_message_id"):
            original = await Chats.get_message_by_id_and_message_id(
                job["chat_id"], job["response_message_id"]
            )
            if (original and original.get("role") == "assistant"
                    and not original.get("done")
                    and original.get("aibit_relay_job_id") in (None, job["job_id"])
                    and (not original.get("content") or original.get("model") == MODEL_ID)):
                await Chats.upsert_message_to_chat_by_id_and_message_id(
                    job["chat_id"], job["response_message_id"],
                    {**original, "content": part[:250000], "done": False,
                     "model": MODEL_ID, "aibit_relay_job_id": job["job_id"]},
                    touch=False,
                )
    with _db() as db:
        if isinstance(part, str) and part:
            db.execute(
                "UPDATE jobs SET status='running',phase=?,response=?,updated_at=? WHERE owner=? AND job_id=? "
                "AND status IN ('queued','running')",
                (phase, part[:250000], int(time.time()), job["owner"], job["job_id"]),
            )
        else:
            db.execute(
                "UPDATE jobs SET status='running',phase=?,updated_at=? WHERE owner=? AND job_id=? "
                "AND status IN ('queued','running')",
                (phase, int(time.time()), job["owner"], job["job_id"]),
            )
        db.commit()






def _reconcile_stale(job):
    """Keep historical uncertain jobs unchanged; never promote them to fallback-ready."""
    return job



@router.get("/jobs")
async def list_jobs(user=Depends(get_verified_user), chat_id: str | None = None):
    await _authorized(user)
    if chat_id is not None and not await Chats.is_chat_owner(chat_id, user.id):
        raise HTTPException(404, "Saved AIBIT conversation was not found.")
    # Job status is local owner-scoped evidence. Never acquire the shared
    # ChatGPT browser lock for a poll: a running generation owns that lock and
    # status polling must remain available while it is busy.
    with _db() as db:
        latest = db.execute(
            "SELECT account FROM sync_state WHERE owner=? ORDER BY updated_at DESC LIMIT 1",
            (user.id,),
        ).fetchone()
        account = latest["account"] if latest else None
        if chat_id is not None:
            # Opening an older chat must not depend on the last 15 global jobs
            # or on the user ever having synced a project for general chat.
            rows = [dict(row) for row in db.execute(
                "SELECT job_id FROM jobs WHERE owner=? AND chat_id=? ORDER BY created_at DESC",
                (user.id, chat_id),
            )]
        else:
            rows = [dict(row) for row in db.execute(
                "SELECT job_id FROM jobs WHERE owner=? AND account=? ORDER BY created_at DESC LIMIT 15",
                (user.id, account),
            )]
    result = []
    for row in rows:
        item = _job_record(user.id, row["job_id"])
        item = _reconcile_stale(item)
        if item["status"] == "completed":
            await _recover_completed_reply(item)
        public_job = {key: item[key] for key in (
            "job_id", "chat_id", "project_id", "status", "phase", "response", "error", "updated_at", "response_message_id", "created_at"
        )}
        public_job["conversation_url"] = _job_conversation_url(item)
        result.append(public_job)
    return {"jobs": result, "offline": False, "source": "local_job_ledger"}


async def complete_chat(form_data, metadata, user):
    """Retired project-management model; no browser or selected-model execution."""
    raise HTTPException(
        410,
        'The legacy project-management model is retired. Use the ABiTdot native governance workflow.',
    )
