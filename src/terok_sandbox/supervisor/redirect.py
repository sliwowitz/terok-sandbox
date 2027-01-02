# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Receive redirected connections without ever joining the workload's network.

The stand-alone helper at the end runs under nsenter with *only* its network
namespace changed. Its stdout is a private Unix control socket inherited
from the supervisor, never a pathname or port accessible to the workload.

TCP mode transfers the listeners once and exits. In socket mode the helper
stays on the task side and relays each stream over its own anonymous Unix
socket. It lends the TCP descriptor for SO_ORIGINAL_DST only: neither HTTP
headers nor workload-supplied framing ever choose an outbound address.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine

    type Receiver = Callable[[socket.socket, socket.socket], Coroutine[object, object, None]]

_LOOPBACK = ("127.0.0.1", "::1")


async def launch_redirect(
    pid: int, mode: str, port: int, control: socket.socket
) -> asyncio.subprocess.Process:
    """Bind the Shield target in the task netns, not the supervisor's."""
    from terok_util import find_host_tool

    def tool(name: str) -> str:
        path = find_host_tool(name)
        if not path:
            raise RuntimeError(f"transparent interception requires {name}")
        return str(path)

    if pid <= 0:
        raise ValueError("Missing container init PID")
    prefix = [] if os.geteuid() == 0 else [tool("podman"), "unshare"]
    return await asyncio.create_subprocess_exec(
        *prefix,
        tool("nsenter"),
        "-t",
        str(pid),
        "-n",
        "--",
        sys.executable,
        "-I",
        "-S",
        str(Path(__file__).resolve()),
        mode,
        str(port),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=control.fileno(),
    )


async def receive(control: socket.socket, mode: str, handle: Receiver, stop: asyncio.Event) -> None:
    """Hand the engine a stream and the original TCP socket for each connection."""
    loop = asyncio.get_running_loop()
    active: set[asyncio.Task[None]] = set()

    def dispatch(stream: socket.socket, original: socket.socket) -> None:
        task = asyncio.create_task(handle(stream, original))
        active.add(task)
        task.add_done_callback(active.discard)

    def accept(listener: socket.socket) -> None:
        stream, _ = listener.accept()
        dispatch(stream, stream)

    with ExitStack() as stack:

        def received() -> None:
            _, fds, _, _ = socket.recv_fds(control, 1, 2)
            if len(fds) != 2:
                for fd in fds:
                    os.close(fd)
                loop.remove_reader(control)
                stop.set()
                return
            first, second = (socket.socket(fileno=fd) for fd in fds)
            if mode == "socket":
                dispatch(first, second)
            else:
                loop.remove_reader(control)
                for listener in (first, second):
                    stack.enter_context(listener)
                    listener.setblocking(False)
                    loop.add_reader(listener, accept, listener)
                    stack.callback(loop.remove_reader, listener.fileno())

        loop.add_reader(control, received)
        stack.callback(loop.remove_reader, control.fileno())
        await stop.wait()


async def _bridge(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, control: socket.socket
) -> None:
    """Relay opaque bytes with backpressure and preserve half-closes."""

    async def pump(source: asyncio.StreamReader, target: asyncio.StreamWriter) -> None:
        while chunk := await source.read(65536):
            target.write(chunk)
            await target.drain()
        target.write_eof()

    try:
        local, remote = socket.socketpair()
        with local, remote:
            socket.send_fds(
                control, [b"s"], [remote.fileno(), writer.get_extra_info("socket").fileno()]
            )
            remote.close()
            incoming, outgoing = await asyncio.open_unix_connection(sock=local)
            try:
                await asyncio.gather(pump(reader, outgoing), pump(incoming, writer))
            finally:
                outgoing.close()
    except OSError:
        pass
    finally:
        writer.close()


async def _listen(control: socket.socket, mode: str, port: int) -> None:
    """Run on the untrusted side of the boundary, with no access to proxy config."""
    with ExitStack() as stack:
        listeners = [
            stack.enter_context(socket.create_server((host, port), family=family))
            for host, family in zip(_LOOPBACK, (socket.AF_INET, socket.AF_INET6), strict=True)
        ]
        if mode == "tcp":
            socket.send_fds(control, [b"t"], [s.fileno() for s in listeners])
            return
        servers = [
            await asyncio.start_server(lambda r, w: _bridge(r, w, control), sock=s)
            for s in listeners
        ]
        try:
            control.setblocking(False)
            await asyncio.get_running_loop().sock_recv(control, 1)
        finally:
            for server in servers:
                server.close()


if __name__ == "__main__":
    with socket.socket(fileno=sys.stdout.fileno()) as channel, contextlib.suppress(ConnectionError):
        asyncio.run(_listen(channel, sys.argv[1], int(sys.argv[2])))
