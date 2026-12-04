"""One dedicated protocol-2 worker for the source-pinned private Core ledger.

The route service does not run a second worker. This launcher fails before a
claim if the staged runtime, old primary, private ledger, or worker source
identity differs. It never imports the serving primary application.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib
import os
from pathlib import Path
import stat

APPROVED_WORKER_MODULE = "open_webui.utils.agentic_owner_worker"
APPROVED_WORKER_SOURCE_SHA256 = "154d86196453b5e8be12ab5d5ea6e7ba91978a88f85223b5e10251feaba05af3"
APPROVED_RUNTIME_ROOT = Path("/srv/abit-dev-linux/abit-ai/releases/ABIT-ORCH-21-20261204-v2/runtime")


def _pinned_worker_source() -> Path:
    root = APPROVED_RUNTIME_ROOT
    path = root / "open_webui/utils/agentic_owner_worker.py"
    if (not root.is_absolute() or root.resolve(strict=True) != root
            or path.resolve(strict=True) != path):
        raise RuntimeError("Reviewed v2 runtime path changed")
    root_info = root.lstat()
    if (not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid not in (0, os.geteuid())
            or root_info.st_mode & 0o022):
        raise RuntimeError("Reviewed v2 runtime custody changed")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1
                or not 0 < info.st_size <= 1024 * 1024):
            raise RuntimeError("Reviewed v2 worker source custody changed")
        data = os.read(fd, info.st_size)
        after = os.fstat(fd)
        if (len(data) != info.st_size or after.st_size != info.st_size
                or after.st_mtime_ns != info.st_mtime_ns):
            raise RuntimeError("Reviewed v2 worker source changed during read")
    finally:
        os.close(fd)
    if hashlib.sha256(data).hexdigest() != APPROVED_WORKER_SOURCE_SHA256:
        raise RuntimeError("Reviewed v2 worker source digest changed")
    return path


def main() -> None:
    # Set the same private profile before any Core package import.
    os.environ.update({
        "ABIT_CORE_STARTUP_PROFILE": "owner_route_only",
        "ABIT_ORCH21_OWNER_ROUTE_PROTOCOL": "2",
        "PYTHON_DOTENV_DISABLED": "1",
        "FROM_INIT_PY": "False",
        "ENABLE_DB_MIGRATIONS": "False",
        "ENABLE_PERSISTENT_CONFIG": "False",
        "ENABLE_OAUTH_PERSISTENT_CONFIG": "False",
        "OFFLINE_MODE": "True",
        "ENABLE_OTEL": "False",
        "ENABLE_VERSION_UPDATE_CHECK": "False",
    })
    if len(os.getenv("WEBUI_SECRET_KEY", "")) < 32:
        raise SystemExit("Reviewed private Core secret is unavailable")
    for key in ("REDIS_URL", "WEBSOCKET_REDIS_URL", "WEBSOCKET_MANAGER"):
        os.environ.pop(key, None)
    source = _pinned_worker_source()
    from open_webui import owner_route_only as route
    if (not isinstance(route.APPROVED_LEDGER_PATH, Path)
            or not isinstance(route.APPROVED_CONTROL_TOKEN_FILE, Path)
            or not isinstance(route.APPROVED_ERP_CONFIG_FILE, Path)
            or not isinstance(route.APPROVED_WEBUI_DATABASE_URL, str)
            or route.OWNER_WORKER_ENABLED is not True
            or route.EMBEDDED_WORKER_ENABLED is not False):
        raise RuntimeError("Reviewed dedicated worker pins are unavailable")
    os.environ["DATA_DIR"] = str(route.APPROVED_LEDGER_PATH.parent)
    os.environ["DATABASE_URL"] = route.APPROVED_WEBUI_DATABASE_URL
    os.environ["ABIT_ERP_CONTROL_TOKEN_FILE"] = str(route.APPROVED_CONTROL_TOKEN_FILE)
    os.environ["ABIT_ERP_TASK_RESOLUTION_CONFIG"] = str(route.APPROVED_ERP_CONFIG_FILE)
    route.require_private_worker_boundary()
    module = importlib.import_module(APPROVED_WORKER_MODULE)
    if (Path(module.__file__).resolve(strict=True) != source
            or getattr(module, "OwnerWorker", None) is None):
        raise RuntimeError("Imported v2 worker source differs")
    from fastapi import FastAPI
    asyncio.run(module.OwnerWorker(FastAPI()).run())


if __name__ == "__main__":
    main()
