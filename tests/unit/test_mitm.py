# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Exercise the optional engine over loopback, without containers or real credentials."""

import asyncio
import ssl
from pathlib import Path
from unittest.mock import patch

import pytest

from terok_sandbox.config import SandboxConfig
from terok_sandbox.config_schema import RawVaultSection
from terok_sandbox.supervisor.trust import task_trust

_HOST = "api.example.org"
_LOOPBACK = "127.0.0.1"
_PHANTOM = "terok-p-" + "7" * 32


def test_native_by_default() -> None:
    """The extra is unnecessary until a task explicitly asks for interception."""
    config = SandboxConfig()
    assert config.interception == "off"
    assert RawVaultSection(mitm_observability="off").mitm_scope == "providers"
    assert RawVaultSection.model_validate({"mitm_observability": False}).mitm_observability == "off"


@pytest.mark.parametrize(
    ("runtime", "experimental", "disabled"),
    [("krun", True, False), ("crun", False, False), ("crun", True, True)],
)
def test_unsupported_launch(runtime: str, experimental: bool, disabled: bool) -> None:
    """An explicit MITM request can never degrade to unshielded or native."""
    config = SandboxConfig(vault_proxy="mitm", experimental=experimental, shield_disabled=disabled)
    with pytest.raises(ValueError, match="requires"):
        config.validate_interception(runtime)


@pytest.mark.needs_loopback
@pytest.mark.parametrize("transport", ["socket", "tcp"])
async def test_transparent_tls(transport: str, tmp_path: Path) -> None:
    """A trusted TLS client reaches only the per-task broker, with its original authority."""
    pytest.importorskip("mitmproxy")
    from terok_sandbox.supervisor import mitm

    directory = tmp_path / "ca"
    bundle, trust = task_trust(directory)
    assert b"PRIVATE KEY" not in bundle.read_bytes()
    assert trust["CODEX_CA_CERTIFICATE"] == trust["SSL_CERT_FILE"]
    master = mitm._engine(directory)
    calls = []

    async def respond(reader, writer):
        calls.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        await writer.drain()
        writer.close()

    if transport == "tcp":
        broker = await asyncio.start_server(respond, _LOOPBACK, 0)
        endpoint = broker.sockets[0].getsockname()[1]
    else:
        endpoint = tmp_path / "broker.sock"
        broker = await asyncio.start_unix_server(respond, endpoint)

    async def relay(reader, writer):
        handler = mitm._Connection(
            master,
            reader,
            writer,
            writer.get_extra_info("peername"),
            (mitm.RELAY_ADDRESS, 443),
            tmp_path,
            endpoint,
        )
        await handler.handle_client()

    async def request(host, auth):
        reader, writer = await asyncio.open_connection(
            _LOOPBACK,
            listener.sockets[0].getsockname()[1],
            ssl=ssl.create_default_context(cafile=str(bundle)),
            server_hostname=_HOST,
        )
        writer.write(
            f"GET /events HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {auth}\r\nConnection: close\r\n\r\n".encode()
        )
        try:
            return await reader.read()
        finally:
            writer.close()

    listener = await asyncio.start_server(relay, _LOOPBACK, 0)
    try:
        async with broker, listener, asyncio.timeout(7):
            with (
                patch.object(mitm, "is_relay_host", return_value=True),
                patch.object(mitm, "allows_http", return_value=True),
            ):
                assert b"hello" in await request(_HOST, _PHANTOM)
                assert b"hello" not in await request("other.example.org", _PHANTOM)
                assert b"hello" not in await request(_HOST, "not-a-phantom")
            assert len(calls) == 1
            assert f"host: {_HOST}".encode() in calls[0].lower()
            assert _PHANTOM.encode() in calls[0]
    finally:
        await master.done()


@pytest.mark.needs_loopback
async def test_broker_checks_original_authority_and_route(tmp_path: Path) -> None:
    """A valid task token is not permission to inject on a different origin."""
    import json

    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer

    from terok_sandbox.vault.context import BrokerContext
    from terok_sandbox.vault.daemon import token_broker
    from terok_sandbox.vault.store.db import CredentialDB

    database = tmp_path / "test.db"
    db = CredentialDB(database, passphrase="test")
    db.store_credential("default", "example", {"key": "synthetic"})
    token = db.create_token("proj", "t1", "default", "example")
    db.close()
    routes = tmp_path / "routes.json"
    upstream = f"https://{_HOST}/api"
    routes.write_text(json.dumps({"example": {"upstream": upstream}}))
    app = token_broker._build_app(
        str(database),
        str(routes),
        broker_context=BrokerContext("proj", "t1", "default"),
        passphrase="test",
        transparent=True,
    )
    auth = {"Authorization": f"Bearer {token}", "Host": _HOST}
    async with TestClient(TestServer(app)) as client:
        with patch.object(token_broker, "_forward_http", return_value=web.Response()) as send:
            assert (
                await client.get("/api", headers=auth | {"Host": "other.example.org"})
            ).status == 403
            assert (await client.get("/private", headers=auth)).status == 403
            assert (await client.get("/api/events", headers=auth)).status == 200
            send.assert_awaited_once()
            assert send.await_args.kwargs["upstream_url"] == f"{upstream}/events"
            assert send.await_args.kwargs["headers"]["Authorization"] == "Bearer synthetic"

        # A redirect is a new task connection, never a second host-side dial.
        async def redirect(_request):
            raise web.HTTPFound(location="/storage")

        origin = web.Application()
        origin.router.add_get("/api", redirect)
        async with TestServer(origin) as upstream_server:
            session = app[token_broker._KEY_PROXY_CLIENT]
            reply = session.get(upstream_server.make_url("/api"), allow_redirects=False)
            with patch.object(session, "request", return_value=reply) as dial:
                response = await client.get("/api", headers=auth, allow_redirects=False)
                assert response.status == 302
                assert response.headers["Location"] == "/storage"
                dial.assert_called_once()


@pytest.mark.parametrize("mode", ["off", "metadata", "capture"])
def test_opt_in_history(tmp_path: Path, mode: str) -> None:
    """Only capture sees content; even then the history and each sample are bounded."""
    import base64
    import json
    from types import SimpleNamespace

    from terok_sandbox.supervisor import observation

    observer = observation.Observation(tmp_path, mode)
    request = SimpleNamespace(
        host_header=_HOST,
        method="POST",
        stream=True,
        headers={"Authorization": _PHANTOM},
        path="/?secret",
    )
    flow = SimpleNamespace(id="test", request=request, error=None)
    observer.observe("requestheaders", flow, 443)
    if mode == "off":
        assert not observer.path.exists()
        return
    assert observer.path.stat().st_mode & 0o777 == 0o600
    text = observer.path.read_text()
    assert _HOST in text and _PHANTOM not in text and "secret" not in text
    if mode == "metadata":
        assert request.stream is True
        return
    body = b"sample" * observation._MAX_SAMPLE
    assert request.stream(body) == body
    assert request.stream(body) == body
    header, data = observer.path.read_text().splitlines()
    assert json.loads(header)["method"] == "POST"
    assert base64.b64decode(json.loads(data)["base64"]) == body[: observation._MAX_SAMPLE]
    size = observer.path.stat().st_size
    with patch.object(observation, "_MAX_HISTORY", size):
        observer.observe("requestheaders", flow, 443)
    assert observer.path.stat().st_size == size


@pytest.mark.needs_loopback
async def test_forward_only_the_admitted_destination(tmp_path: Path) -> None:
    """Shared IPs do not confer hostname grants; no client-supplied name is dialled."""
    pytest.importorskip("mitmproxy")
    from terok_sandbox.supervisor import mitm

    target = ("192.0.2.90", 80)
    master = mitm._engine(tmp_path)
    connect = asyncio.open_connection
    dials = []

    async def upstream(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()
        writer.close()

    async def dial(address, port, **kwargs):
        dials.append((address, port))
        return await connect(_LOOPBACK, server.sockets[0].getsockname()[1])

    async def relay(reader, writer):
        handler = mitm._Connection(
            master,
            reader,
            writer,
            writer.get_extra_info("peername"),
            target,
            tmp_path,
            tmp_path / "unused",
        )
        await handler.handle_client()

    async def request():
        reader, writer = await connect(_LOOPBACK, listener.sockets[0].getsockname()[1])
        writer.write(f"GET / HTTP/1.1\r\nHost: {_HOST}\r\nConnection: close\r\n\r\n".encode())
        try:
            return await reader.read()
        finally:
            writer.close()

    server = await asyncio.start_server(upstream, _LOOPBACK, 0)
    listener = await asyncio.start_server(relay, _LOOPBACK, 0)
    try:
        async with server, listener, asyncio.timeout(7):
            with (
                patch.object(mitm, "allows_http", side_effect=[True, False]) as policy,
                patch.object(asyncio, "open_connection", side_effect=dial),
            ):
                assert b"200 OK" in await request()
                assert b"200 OK" not in await request()
                policy.assert_called_with(tmp_path, _HOST, *target)
                assert dials == [target]
    finally:
        await master.done()
