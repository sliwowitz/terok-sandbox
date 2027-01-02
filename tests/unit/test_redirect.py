# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The task boundary transports deliver the same stream but not the same socket."""

import asyncio
import socket

import pytest

from terok_sandbox.supervisor.redirect import _listen, receive

_LOOPBACK = "127.0.0.1"


@pytest.mark.needs_loopback
@pytest.mark.parametrize("mode", ["socket", "tcp"])
async def test_redirect_transports(mode: str) -> None:
    """Exercise real fd passing, payloads in both directions and shutdown."""
    with socket.socket() as reservation:
        reservation.bind((_LOOPBACK, 0))
        port = reservation.getsockname()[1]
    stop = asyncio.Event()
    transferred: list[tuple[int, int]] = []

    async def echo(stream: socket.socket, original: socket.socket) -> None:
        with stream, original:
            transferred.append((stream.family, original.getsockname()[1]))
            stream.setblocking(False)
            loop = asyncio.get_running_loop()
            await loop.sock_sendall(stream, await loop.sock_recv(stream, 512))

    host, task = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with host, task:
        bridge = asyncio.create_task(_listen(task, mode, port))
        listener = asyncio.create_task(receive(host, mode, echo, stop))
        async with asyncio.timeout(5):
            while True:
                if bridge.done():
                    await bridge
                try:
                    reader, writer = await asyncio.open_connection(_LOOPBACK, port)
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(0)
            writer.write(b"hello")
            assert await reader.readexactly(5) == b"hello"
            writer.close()
            await writer.wait_closed()
            assert transferred == [(socket.AF_UNIX if mode == "socket" else socket.AF_INET, port)]
            stop.set()
            await listener
            host.close()
            await bridge
