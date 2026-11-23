"""Read-only fence preventing a retired non-Dot executor from using a governed gateway."""
from hashlib import sha256


def guard_client(db, invocation, client_hash):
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
    if current['executor'] != 'dot' or client_hash == retired_client:
        raise ValueError('Invocation is not owned by the ABiTdot execution path')
