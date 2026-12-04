"""No standalone stop authority for the separate ERP protocol-2 channel.

The approved release operator must first reconcile the original journal and
then stop only the v2 guest unit through its signed route. Direct invocation is
always held; it never stops the serving protocol-1 unit or an ERP container.
"""
from __future__ import annotations

APPROVED_OWNER_ID = '03519eef-e01d-4c45-8e07-266b35d0ac91'
APPROVED_ROUTE_EPOCH = 2
V2_UNIT = "abit-erp-agentic-channel-v2.service"


def main() -> None:
    raise SystemExit("Guest v2 stop requires the approved operator route")


if __name__ == "__main__":
    main()
