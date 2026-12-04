"""Held guest entrypoint for the separate ERP protocol-2 reverse channel."""
from __future__ import annotations

import asyncio
from pathlib import Path

import erp_channel_client_v2 as client

# Only reviewed source changes may set these values. No CLI/environment fallback.
APPROVED_OWNER_ID = '03519eef-e01d-4c45-8e07-266b35d0ac91'
APPROVED_TARGET_ID = 'E28408DAF224F95B58BB722955E18119'
APPROVED_ROUTE_EPOCH = 2
APPROVED_CONFIG_PATH = '/srv/erp/channel-v2-separate/config.json'
APPROVED_CONTROL_TOKEN_PATH = '/srv/erp/channel-v2-separate/control-token'
APPROVED_CLIENT_PATH = '/srv/erp/channel-v2-separate/erp_channel_client_v2.py'
V2_WSS = "wss://127.0.0.1:18444/api/v1/agentic/erp-channel/v2"


def main() -> None:
    expected = (
        (APPROVED_OWNER_ID, client.APPROVED_OWNER_ID),
        (APPROVED_TARGET_ID, client.APPROVED_TARGET_ID),
        (APPROVED_ROUTE_EPOCH, client.APPROVED_ROUTE_EPOCH),
        (APPROVED_CONFIG_PATH, client.APPROVED_CONFIG_PATH),
        (APPROVED_CONTROL_TOKEN_PATH, client.APPROVED_CONTROL_TOKEN_PATH),
    )
    if (any(value is None or value != other for value, other in expected)
            or not isinstance(APPROVED_CLIENT_PATH, str)
            or Path(APPROVED_CLIENT_PATH).resolve() != Path(client.__file__).resolve()
            or client.V2_WSS != V2_WSS):
        raise SystemExit("Reviewed guest v2 source pins are unavailable")
    asyncio.run(client.main(APPROVED_CONFIG_PATH))


if __name__ == "__main__":
    main()
