"""Fail-closed launcher for the separate local Core owner route process.

The source-pinned Core module owns ledger, database and trust identity. This
launcher never imports open_webui.main, runs migrations, or starts the primary
abit-ai.service.
"""
from __future__ import annotations

import os
from pathlib import Path


def main() -> None:
    # These values must be set before any Core package import.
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

    from open_webui.owner_route_only import (
        APPROVED_CONTROL_TOKEN_FILE, APPROVED_ERP_CONFIG_FILE,
        APPROVED_LEDGER_PATH, APPROVED_WEBUI_DATABASE_URL,
        require_route_only_startup, serve,
    )
    if (not isinstance(APPROVED_LEDGER_PATH, Path)
            or not isinstance(APPROVED_CONTROL_TOKEN_FILE, Path)
            or not isinstance(APPROVED_ERP_CONFIG_FILE, Path)
            or not isinstance(APPROVED_WEBUI_DATABASE_URL, str)):
        raise SystemExit("Reviewed Core owner route source pins are unavailable")
    os.environ["DATA_DIR"] = str(APPROVED_LEDGER_PATH.parent)
    os.environ["DATABASE_URL"] = APPROVED_WEBUI_DATABASE_URL
    os.environ["ABIT_ERP_CONTROL_TOKEN_FILE"] = str(APPROVED_CONTROL_TOKEN_FILE)
    os.environ["ABIT_ERP_TASK_RESOLUTION_CONFIG"] = str(APPROVED_ERP_CONFIG_FILE)
    # The Core module verifies owner UID, exact paths and installed ledger fence.
    require_route_only_startup()
    serve()


if __name__ == "__main__":
    main()
