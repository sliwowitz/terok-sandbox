# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Serve host applications through scoped sockets sharing one vault connection.

The caller supplies explicit scope/socket pairs. Every socket speaks ordinary
SSH-agent protocol, without a token handshake. An optional fallback applies
only when the primary scope has no key assignments, never after a signing error.
"""

from __future__ import annotations

import asyncio
import os
import signal
import socket
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from functools import partial
from pathlib import Path

from ..._util._net import validate_unix_socket_path
from ..daemon.token_broker import _TokenDB
from ..store.db import _require_user_scope
from .signer import _bind_hardened_unix, _DBKeyCache, _handle_local_connection

_CLIENT_CLOSE_GRACE_S = 1.0
"""How long buffered replies may drain before shutdown aborts their transports."""


def parse_listeners(values: Sequence[str], fallback_scope: str | None) -> dict[Path, str]:
    """Validate explicit ``SCOPE=SOCKET`` pairs without opening the vault."""
    if not values:
        raise ValueError("At least one --listen SCOPE=SOCKET is required")
    if fallback_scope is not None:
        _require_user_scope(fallback_scope)
    listeners: dict[Path, str] = {}
    for value in values:
        scope, separator, address = value.partition("=")
        if not separator or not address:
            raise ValueError(f"Expected --listen SCOPE=SOCKET, got {value!r}")
        _require_user_scope(scope)
        path = Path(address)
        validate_unix_socket_path(path)
        path = path.resolve()
        validate_unix_socket_path(path)
        if path in listeners:
            raise ValueError(f"Duplicate SSH-agent socket: {path}")
        listeners[path] = scope
    return listeners


async def serve_ssh(
    listeners: Mapping[Path, str],
    *,
    db_path: str,
    passphrase: str,
    fallback_scope: str | None = None,
) -> None:
    """Serve all listeners until SIGTERM/SIGINT; release clients, sockets and DB."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    db: _TokenDB | None = None
    paths = ExitStack()
    servers: list[asyncio.Server] = []
    clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}
    stopping = False
    try:
        db = _TokenDB(db_path, passphrase=passphrase)
        keys = _DBKeyCache(db, fallback_scope=fallback_scope)

        def connected(
            scope: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            """Track accepted sessions so shutdown also terminates active clients."""
            if stopping:
                writer.transport.abort()
                return
            task = asyncio.create_task(_handle_local_connection(reader, writer, scope, keys))
            clients[task] = writer
            task.add_done_callback(clients.pop)

        for path, scope in listeners.items():
            servers.append(
                await _bind_hardened_unix(str(path), partial(connected, scope), owner=paths)
            )
        _notify_ready()
        await stop.wait()
    finally:
        stopping = True
        paths.close()
        for server in servers:
            server.close()
        await _close_clients(dict(clients))
        for server in servers:
            await server.wait_closed()
        if db is not None:
            db.close()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)


async def _close_clients(clients: Mapping[asyncio.Task[None], asyncio.StreamWriter]) -> None:
    """Drain accepted clients briefly, then discard stalled replies so the vault can close."""
    for task, writer in clients.items():
        writer.close()
        task.cancel()
    closed = asyncio.gather(
        *clients, *(writer.wait_closed() for writer in clients.values()), return_exceptions=True
    )
    try:
        await asyncio.wait_for(asyncio.shield(closed), timeout=_CLIENT_CLOSE_GRACE_S)
    except TimeoutError:
        for writer in clients.values():
            writer.transport.abort()
        await closed


def _notify_ready() -> None:
    """Report readiness to systemd, when invoked by a ``Type=notify`` service."""
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
            notifier.sendto(b"READY=1", address)
