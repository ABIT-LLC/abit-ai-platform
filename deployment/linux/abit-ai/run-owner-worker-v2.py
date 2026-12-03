"""Held launcher for a separate Core protocol-2 worker.

No approved worker module or source hash is pinned. Starting this unit must
fail before imports, lease claims or ERP mutations. The primary service and
all existing leases remain untouched.
"""
from __future__ import annotations

import os

APPROVED_WORKER_MODULE = None
APPROVED_WORKER_SOURCE_SHA256 = None


def main() -> None:
    os.environ["ABIT_ORCH21_OWNER_ROUTE_PROTOCOL"] = "2"
    raise SystemExit("Reviewed owner route v2 worker is unavailable")


if __name__ == "__main__":
    main()
