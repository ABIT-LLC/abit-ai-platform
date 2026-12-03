#!/usr/bin/env python3
"""Opaque, bounded ERP v2 TLS bridge to the pinned guest-local SSH reverse port.

The forwarder cannot see HTTP, credentials or TLS plaintext. The ABIT Core
mTLS listener validates the client certificate and the Core validates HMAC,
owner and original event identity. This process never retries a request.
"""
from __future__ import annotations

import asyncio
import ipaddress

LISTEN_HOST = "172.19.0.1"
LISTEN_PORT = 18445
ALLOWED_NETWORK = ipaddress.ip_network("172.19.0.0/16")
UPSTREAM_HOST = "127.0.0.1"
UPSTREAM_PORT = 18444
MAX_CONNECTIONS = 16
MAX_BYTES_EACH_DIRECTION = 4194304
IDLE_TIMEOUT_SECONDS = 30
CONNECT_TIMEOUT_SECONDS = 3


class OpaqueBridge:
    def __init__(self, *, allowed_network=ALLOWED_NETWORK, upstream_host=UPSTREAM_HOST,
                 upstream_port=UPSTREAM_PORT, byte_limit=MAX_BYTES_EACH_DIRECTION):
        self.allowed_network = allowed_network
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.byte_limit = byte_limit
        self.active = 0

    async def _copy(self, source, destination):
        used = 0
        while True:
            chunk = await asyncio.wait_for(source.read(65536), IDLE_TIMEOUT_SECONDS)
            if not chunk:
                return
            used += len(chunk)
            if used > self.byte_limit:
                raise ValueError("private TLS bridge byte limit reached")
            destination.write(chunk)
            await asyncio.wait_for(destination.drain(), IDLE_TIMEOUT_SECONDS)

    async def handle(self, reader, writer):
        upstream = None
        try:
            peer = writer.get_extra_info("peername")
            if (not isinstance(peer, tuple) or not peer
                    or ipaddress.ip_address(peer[0]) not in self.allowed_network
                    or self.active >= MAX_CONNECTIONS):
                return
            self.active += 1
            try:
                upstream_reader, upstream = await asyncio.wait_for(
                    asyncio.open_connection(self.upstream_host, self.upstream_port),
                    CONNECT_TIMEOUT_SECONDS,
                )
                tasks = (asyncio.create_task(self._copy(reader, upstream)),
                         asyncio.create_task(self._copy(upstream_reader, writer)))
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                for task in done:
                    task.result()
            finally:
                self.active -= 1
        except (OSError, ValueError, asyncio.TimeoutError, ConnectionError):
            # An interrupted TLS stream is unknown to the caller; never retry.
            pass
        finally:
            if upstream is not None:
                upstream.close()
                try:
                    await upstream.wait_closed()
                except OSError:
                    pass
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def main():
    bridge = OpaqueBridge()
    server = await asyncio.start_server(
        bridge.handle, LISTEN_HOST, LISTEN_PORT, backlog=MAX_CONNECTIONS)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
