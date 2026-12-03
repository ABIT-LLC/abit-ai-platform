"""Access to the shared ChatGPT account and its synchronized project folders."""
from __future__ import annotations

from fastapi import HTTPException

CHATGPT_PROJECT_ACCESS_MESSAGE = "ChatGPT projects are available only to abitcons.com users."


def can_use_chatgpt_projects(user) -> bool:
    """Use the authenticated profile's exact email domain; roles do not bypass it."""
    email = getattr(user, "email", None)
    if not isinstance(email, str):
        return False
    local, separator, domain = email.strip().rpartition("@")
    return bool(separator and local and "@" not in local and domain.casefold() == "abitcons.com")


def require_chatgpt_project_user(user):
    if not can_use_chatgpt_projects(user):
        raise HTTPException(403, CHATGPT_PROJECT_ACCESS_MESSAGE)


async def can_access_chatgpt_project_folder(user, folder, db=None, *, cache=None) -> bool:
    """Check the folder and its ancestors, including durable legacy relay mappings.

    Local folders stay available. Sharing, ownership and admin status cannot
    override the email-domain boundary. This performs no writes or relay calls.
    """
    if can_use_chatgpt_projects(user):
        return True
    from open_webui.models.folders import Folders
    from open_webui.utils.chatgpt_project_protection import (
        linked_project_folder_ids, ProjectProtectionUnavailableError,
    )
    cache = cache if cache is not None else {}
    seen = set()
    while folder and folder.id not in seen:
        seen.add(folder.id)
        if (folder.meta or {}).get("chatgpt_project_id"):
            return False
        if folder.user_id not in cache:
            try:
                cache[folder.user_id] = linked_project_folder_ids(folder.user_id)
            except ProjectProtectionUnavailableError as exc:
                raise HTTPException(503, "ChatGPT project access could not be verified.") from exc
        if folder.id in cache[folder.user_id]:
            return False
        folder = await Folders.get_folder_by_id(folder.parent_id, db=db) if folder.parent_id else None
    return True


async def require_chatgpt_project_folder_access(user, folder, db=None):
    if not await can_access_chatgpt_project_folder(user, folder, db=db):
        raise HTTPException(403, CHATGPT_PROJECT_ACCESS_MESSAGE)


async def filter_chatgpt_project_folders(user, folders, db=None):
    if can_use_chatgpt_projects(user):
        return folders
    cache = {}
    return [folder for folder in folders
            if await can_access_chatgpt_project_folder(user, folder, db=db, cache=cache)]
