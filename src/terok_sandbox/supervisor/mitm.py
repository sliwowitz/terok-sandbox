# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Per-task transparent HTTP(S), behind the Shield filter and ahead of the vault.

Only the supervised child loads mitmproxy. The engine gets no database key
and no ambient listener. Every HTTP stream (including HTTP/2 multiplexed
streams) must earn either a broker route or an ordinary upstream connection.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import sys
import time
from functools import partial
from typing import TYPE_CHECKING

from mitmproxy import http, options
from mitmproxy.addons import core, next_layer, proxyserver, tlsconfig
from mitmproxy.connection import ConnectionState
from mitmproxy.master import Master
from mitmproxy.net.http.url import parse_authority
from mitmproxy.platform.linux import original_addr
from mitmproxy.proxy import commands, events, mode_specs, server
from mitmproxy.proxy.layers.modes import TransparentProxy

from ..integrations.shield import RELAY_ADDRESS, allows_http, is_relay_host
from ..vault.daemon.token_broker import AUTH_HEADERS
from .observation import Observation
from .redirect import receive

if TYPE_CHECKING:
    from pathlib import Path

    from .sidecar import SidecarConfig, SupervisorPaths

_HTTP = 80
_HTTPS = 443
_BROKER = ("vault.invalid", _HTTP)
_LOOPBACK = "127.0.0.1"


async def serve(cfg: SidecarConfig, paths: SupervisorPaths, stop: asyncio.Event) -> None:
    """Serve only inherited streams, never a regular or explicit proxy port."""
    if not cfg.mitm_dir or not cfg.shield_dir:
        raise ValueError("Missing task interception state")
    logger = logging.getLogger("mitmproxy")
    logger.propagate = False
    logger.addHandler(logging.NullHandler())
    master = _engine(cfg.mitm_dir)
    try:
        observer = Observation(cfg.mitm_dir, cfg.mitm_observability)
        accept = partial(
            _accept, master, cfg.shield_dir, cfg.tcp_port or paths.vault_socket, observer=observer
        )
        with socket.socket(fileno=sys.stdin.fileno()) as control:
            await receive(control, cfg.ipc_mode, accept, stop)
    finally:
        await master.done()


def _engine(directory: Path) -> Master:
    """Only protocol negotiation and TLS; no UI, onboarding, history, or scripts."""
    master = Master(options.Options(server=False, rawtcp=False, upstream_cert=False))
    master.addons.add(
        core.Core(), proxyserver.Proxyserver(), next_layer.NextLayer(), tlsconfig.TlsConfig()
    )
    master.options.update(confdir=str(directory), connection_strategy="lazy")
    return master


async def _accept(
    master: Master,
    policy: Path,
    broker: Path | int,
    stream: socket.socket,
    original: socket.socket,
    *,
    observer: Observation | None = None,
) -> None:
    """Take the peer and pre-NAT destination only from the kernel."""
    with original, stream:
        try:
            target = original_addr(original)
            if target[1] not in (_HTTP, _HTTPS):
                return
            peer = original.getpeername()[:2]
            if original is not stream:
                original.close()
            reader, writer = await asyncio.open_connection(sock=stream)
            try:
                handler = _Connection(
                    master, reader, writer, peer, target, policy, broker, observer
                )
                await handler.handle_client()
            finally:
                writer.close()
        except OSError:
            return


class _Connection(server.LiveConnectionHandler):
    """Adapt mitmproxy's transparent layers to the two trusted outbound paths."""

    def __init__(
        self,
        master: Master,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        peer: tuple[str, int],
        target: tuple[str, int],
        policy: Path,
        broker: Path | int,
        observer: Observation | None = None,
    ) -> None:
        super().__init__(reader, writer, master.options, mode_specs.ProxyMode.parse("transparent"))
        self.master = master
        self.policy = policy
        self.broker = broker
        self.observer = observer
        self.target = target
        self.approved: set[tuple[str, int]] = set()
        self.client.peername = peer
        self.client.sockname = target
        self.layer.context.server.address = target
        self.layer = TransparentProxy(self.layer.context)

    async def handle_hook(self, hook: commands.StartHook) -> None:
        """Authorize outside the addon dispatcher, which logs and swallows errors."""
        with self.timeout_watchdog.disarm():
            await self.master.addons.handle_lifecycle(hook)
            (flow,) = hook.args()
            if hook.name == "requestheaders":
                try:
                    self._authorize(flow)
                except (OSError, ValueError):
                    flow.kill()
            elif hook.name == "responseheaders":
                flow.response.stream = True
            elif hook.name == "websocket_message":
                del flow.websocket.messages[:-1]
            if self.observer and hook.name in (
                "requestheaders",
                "responseheaders",
                "websocket_message",
            ):
                self.observer.observe(hook.name, flow, self.target[1])

    def _authorize(self, flow: http.HTTPFlow) -> None:
        """Bind Host and :authority to TLS SNI and the original port on every stream."""
        request = flow.request
        address, port = self.target
        host = _authority(flow, port)
        synthetic = address == RELAY_ADDRESS
        credentials = [v for k in AUTH_HEADERS for v in request.headers.get_all(k)]
        phantom = any("terok-p-" in value or "terok-proxy-" in value for value in credentials)
        if synthetic or phantom:
            if (
                port != _HTTPS
                or len(credentials) != 1
                or not phantom
                or not is_relay_host(self.policy, host)
                or (synthetic and not allows_http(self.policy, host, address, port))
            ):
                raise ValueError("Not a provider request")
            request.scheme = "http"
            request.host, request.port = _BROKER
            request.host_header = host
            self.approved.add(_BROKER)
        elif allows_http(self.policy, host, address, port):
            self.approved.add(self.target)
        else:
            raise ValueError("Origin denied")
        request.stream = True

    async def open_connection(self, command: commands.OpenConnection) -> None:
        """Reject early TLS dials, opaque TCP and destinations chosen by the client."""
        connection = command.connection
        if connection.address not in self.approved or connection.transport_protocol != "tcp":
            await self.server_event(events.OpenConnectionCompleted(command, "Not authorized"))
        elif connection.address == _BROKER:
            await self._open_broker(command)
        else:
            await super().open_connection(command)

    async def _open_broker(self, command: commands.OpenConnection) -> None:
        """Supply a local stream to mitmproxy instead of resolving a provider or placeholder."""
        try:
            reader, writer = (
                await asyncio.open_connection(_LOOPBACK, self.broker)
                if isinstance(self.broker, int)
                else await asyncio.open_unix_connection(self.broker)
            )
        except OSError:
            await self.server_event(events.OpenConnectionCompleted(command, "Vault unavailable"))
            return
        connection = command.connection
        connection.state = ConnectionState.OPEN
        connection.timestamp_start = connection.timestamp_tcp_setup = time.time()
        self.transports[connection] = server.ConnectionIO(asyncio.current_task(), reader, writer)
        await self.server_event(events.OpenConnectionCompleted(command, None))
        await self.handle_connection(connection)


def _authority(flow: http.HTTPFlow, port: int) -> str:
    """Reject ambiguous HTTP/1 or HTTP/2 routing and protocol/port mismatches."""
    request = flow.request
    authority = request.host_header or ""
    host, explicit = parse_authority(authority, check=True)
    host = host.lower().removesuffix(".")
    headers = request.headers.get_all("host")
    if (
        not host
        or explicit not in (None, port)
        or (headers and headers != [authority])
        or (request.authority and not request.is_http2)
        or request.method == "CONNECT"
        or not request.path.startswith("/")
        or (port == _HTTPS) != flow.client_conn.tls
        or (port == _HTTPS and host != (flow.client_conn.sni or "").lower().removesuffix("."))
    ):
        raise ValueError("Invalid origin")
    return host
