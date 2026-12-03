"""Read-only fence for historical executor ownership; no executor selection or CLI runtime."""
from __future__ import annotations

import sqlite3
from hashlib import sha256
from pathlib import Path

from open_webui.env import DATA_DIR


def guard_client(db, invocation: str, client_hash: str) -> None:
    """Reject any historical non-Dot executor identity on a governed gateway call."""
    if db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_executor'"
    ).fetchone() is None:
        return
    current = db.execute(
        'SELECT executor FROM governance_executor WHERE invocation_id=?', (invocation,)
    ).fetchone()
    if current is None:
        return
    retired_client = sha256(('codex:' + invocation).encode()).hexdigest()
    if str(current['executor']).casefold() != 'dot' or client_hash == retired_client:
        raise ValueError('Invocation is not owned by the ABiTdot execution path')


def historical_cli_owned(invocation: str, db_path=None) -> bool:
    """Read-only check for a historical CLI-owned invocation; never starts or replays it."""
    path = Path(db_path) if db_path is not None else Path(DATA_DIR) / 'agentic-governance.sqlite'
    if not path.is_file():
        return False
    try:
        db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=2)
        try:
            table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_executor'"
            ).fetchone()
            if not table:
                return False
            row = db.execute(
                'SELECT executor FROM governance_executor WHERE invocation_id=?', (invocation,)
            ).fetchone()
            return bool(row and str(row[0]).casefold().startswith('codex'))
        finally:
            db.close()
    except (OSError, sqlite3.Error):
        return False
