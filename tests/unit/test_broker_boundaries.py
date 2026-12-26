# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""A container's credential namespace remains authoritative throughout each connection."""

from __future__ import annotations

import asyncio
import json
from contextlib import closing
from dataclasses import asdict

import pytest
from aiohttp import ClientError, ClientSession, UnixConnector, WSMsgType, web
from aiohttp.test_utils import TestClient, TestServer, unused_port

from terok_sandbox import BrokerContext
from terok_sandbox.vault.daemon import CODEX_SHARED_OAUTH_MARKER, PHANTOM_CREDENTIALS_MARKER
from terok_sandbox.vault.daemon.token_broker import (
    TcpBind,
    UnixBind,
    VaultProxy,
    _build_app,
    _TokenDB,
)
from terok_sandbox.vault.store.db import CredentialDB

_CONTEXT = BrokerContext("project", "task", "project")
_PROVIDER = "anthropic"
_AUDIT_LOG = "credential_audit.jsonl"
_TIMEOUT = 3


@pytest.mark.parametrize(
    "context", [None, {"scope": "project", "subject": "task", "credential_set": "default"}]
)
def test_broker_entry_points_reject_untrusted_context_before_opening_vault(tmp_path, context):
    """Neither a missing identity nor a plain mapping can bypass the canonical context type."""
    db_path = tmp_path / "unopened.db"
    db_path_text, routes_path = str(db_path), str(tmp_path / "routes.json")
    bind = UnixBind(tmp_path / "vault.sock")
    with pytest.raises(ValueError, match="Missing broker context"):
        _build_app(db_path_text, routes_path, broker_context=context)
    with pytest.raises(ValueError, match="Missing broker context"):
        VaultProxy(db_path=db_path, broker_context=context, bind=bind)
    assert not db_path.exists()


@pytest.mark.parametrize("field", ["scope", "subject", "credential_set"])
@pytest.mark.parametrize("value", ["", " ", None, 42])
def test_context_rejects_missing_identity(field, value):
    """No empty/default inference can silently broaden broker authority."""
    identity = {**asdict(_CONTEXT), field: value}
    with pytest.raises(ValueError):
        BrokerContext(**identity)


@pytest.mark.parametrize("field", ["scope", "subject", "credential_set"])
def test_foreign_token_cannot_select_namespace(tmp_path, field):
    """Even a real live token cannot replace this container's trusted identity."""
    path = tmp_path / "vault.db"
    with closing(CredentialDB(path, passphrase="test")) as db:
        foreign = {**asdict(_CONTEXT), field: "foreign"}
        token = db.create_token(**foreign, provider=_PROVIDER)
        assert _TokenDB(str(path), passphrase="test").authorize(token, _CONTEXT) is None


def test_marker_requires_exact_live_provider_grant(tmp_path):
    """A marker is a provider selector, never an authorization fallback."""
    path = tmp_path / "vault.db"
    with closing(CredentialDB(path, passphrase="test")) as db:
        broker = _TokenDB(str(path), passphrase="test")
        assert broker.authorize(PHANTOM_CREDENTIALS_MARKER, _CONTEXT, accept_markers=True) is None
        db.create_token("project", "different-task", "project", _PROVIDER)
        db.create_token("project", "task", "default", _PROVIDER)
        db.create_token("project", "task", "project", "other-provider")
        assert broker.authorize(PHANTOM_CREDENTIALS_MARKER, _CONTEXT, accept_markers=True) is None
        token = db.create_token(**asdict(_CONTEXT), provider=_PROVIDER)
        assert broker.authorize(PHANTOM_CREDENTIALS_MARKER, _CONTEXT, accept_markers=True) == {
            **asdict(_CONTEXT),
            "provider": _PROVIDER,
        }
        assert broker.authorize(PHANTOM_CREDENTIALS_MARKER, _CONTEXT) is None
        assert broker.authorize(token, _CONTEXT) is not None
        db.revoke_tokens(_CONTEXT.scope, _CONTEXT.subject)
        assert broker.authorize(PHANTOM_CREDENTIALS_MARKER, _CONTEXT, accept_markers=True) is None
        assert broker.authorize(token, _CONTEXT) is None
        assert broker.authorize("unknown", _CONTEXT) is None


def _app(tmp_path, upstream, context, kind):
    """Seed two visibly different sets and return a scoped broker plus its live grant."""
    path = tmp_path / "vault.db"
    with closing(CredentialDB(path, passphrase="test")) as db:
        for credential_set in ("default", "project"):
            value = f"{credential_set}-secret"
            data = {"type": "oauth", "access_token": value} if kind == "oauth" else {"key": value}
            db.store_credential(credential_set, _PROVIDER, data)
        token = db.create_token(**asdict(context), provider=_PROVIDER)
    routes = tmp_path / "routes.json"
    routes.write_text(
        json.dumps({_PROVIDER: {"upstream": str(upstream.make_url("/")), "auth_header": "dynamic"}})
    )
    app = _build_app(
        str(path),
        str(routes),
        broker_context=context,
        audit_path=tmp_path / _AUDIT_LOG,
        passphrase="test",
        accept_markers=True,
    )
    return app, token


@pytest.mark.needs_loopback
@pytest.mark.asyncio
@pytest.mark.parametrize("marker", [PHANTOM_CREDENTIALS_MARKER, CODEX_SHARED_OAUTH_MARKER])
@pytest.mark.parametrize("over_tcp", [True, False], ids=["tcp", "socket"])
async def test_a_marker_counts_on_the_private_socket_only(tmp_path, marker, over_tcp):
    """Every local user reaches a TCP port and can read the marker in the source.

    The task's own token works on both, and the refusal says what to do.
    """
    path, routes = tmp_path / "vault.db", tmp_path / "routes.json"
    providers = ("anthropic", "openai")
    with closing(CredentialDB(path, passphrase="test")) as db:
        tokens = [db.create_token(**asdict(_CONTEXT), provider=name) for name in providers]
    routes.write_text(json.dumps({name: {"upstream": "http://127.0.0.1:1"} for name in providers}))
    socket_path = tmp_path / "vault.sock"
    bind = TcpBind("127.0.0.1", unused_port()) if over_tcp else UnixBind(socket_path)
    proxy = VaultProxy(
        db_path=path,
        broker_context=_CONTEXT,
        bind=bind,
        routes_path=routes,
        runtime_dir=tmp_path,
        passphrase="test",
    )
    url = f"http://127.0.0.1:{bind.port}/v1/messages" if over_tcp else "http://vault/v1/messages"
    await proxy.start()
    try:
        connector = None if over_tcp else UnixConnector(str(socket_path))
        async with ClientSession(connector=connector) as client:

            async def status(token):
                headers = {"Authorization": f"Bearer {token}"}
                async with client.get(url, headers=headers) as response:
                    return response.status, await response.text()

            code, text = await status(marker)
            assert (code == 401) is over_tcp
            assert ("recreate the task" in text) is over_tcp
            assert all([(await status(token))[0] != 401 for token in tokens])
    finally:
        await proxy.stop()


@pytest.mark.needs_loopback
@pytest.mark.asyncio
@pytest.mark.parametrize("credential_set", ["default", "project"])
@pytest.mark.parametrize("kind", ["oauth", "api_key"])
@pytest.mark.parametrize("marker", [False, True])
async def test_oauth_and_api_keys_use_same_container_set(tmp_path, credential_set, kind, marker):
    """Both auth types and both token forms select exactly the launch-authorized set."""

    async def echo(request):
        return web.json_response(dict(request.headers))

    upstream_app = web.Application()
    upstream_app.router.add_get("/", echo)
    async with TestServer(upstream_app) as upstream:
        context = BrokerContext("project", "task", credential_set)
        app, token = _app(tmp_path, upstream, context, kind)
        async with TestClient(TestServer(app)) as client:
            token = PHANTOM_CREDENTIALS_MARKER if marker else token
            response = await client.get("/", headers={"Authorization": f"Bearer {token}"})
            assert response.status == 200
            headers = await response.json()
            header = "Authorization" if kind == "oauth" else "x-api-key"
            expected = (
                f"Bearer {credential_set}-secret" if kind == "oauth" else f"{credential_set}-secret"
            )
            assert headers[header] == expected


@pytest.mark.needs_loopback
@pytest.mark.asyncio
@pytest.mark.parametrize("marker", [False, True])
async def test_revocation_disconnects_established_http_stream(tmp_path, marker):
    """Revocation closes an already-open response, not only future requests."""
    release = asyncio.Event()

    async def stream(request):
        response = web.StreamResponse()
        await response.prepare(request)
        await response.write(b"ready")
        await release.wait()
        return response

    upstream_app = web.Application()
    upstream_app.router.add_get("/", stream)
    async with TestServer(upstream_app) as upstream:
        app, token = _app(tmp_path, upstream, _CONTEXT, "api_key")
        async with TestClient(TestServer(app)) as client:
            token = PHANTOM_CREDENTIALS_MARKER if marker else token
            response = await client.get("/", headers={"Authorization": f"Bearer {token}"})
            assert await response.content.readexactly(5) == b"ready"
            try:
                with closing(CredentialDB(tmp_path / "vault.db", passphrase="test")) as db:
                    db.revoke_tokens(_CONTEXT.scope, _CONTEXT.subject)
                remaining_response = response.read()
                with pytest.raises(ClientError):
                    await asyncio.wait_for(remaining_response, _TIMEOUT)
                denied = await client.get("/", headers={"Authorization": f"Bearer {token}"})
                assert denied.status == 401
            finally:
                release.set()


@pytest.mark.needs_loopback
@pytest.mark.asyncio
@pytest.mark.parametrize("marker", [False, True])
async def test_revocation_closes_both_websocket_legs(tmp_path, marker):
    """An idle websocket cannot keep its credentials alive after task revocation."""
    closed = asyncio.Event()

    async def websocket(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        try:
            async for message in ws:
                await ws.send_str(message.data)
        finally:
            closed.set()
        return ws

    upstream_app = web.Application()
    upstream_app.router.add_get("/", websocket)
    async with TestServer(upstream_app) as upstream:
        app, token = _app(tmp_path, upstream, _CONTEXT, "oauth")
        async with TestClient(TestServer(app)) as client:
            token = PHANTOM_CREDENTIALS_MARKER if marker else token
            ws = await client.ws_connect("/", headers={"Authorization": f"Bearer {token}"})
            await ws.send_str("ready")
            assert (await ws.receive()).data == "ready"
            with closing(CredentialDB(tmp_path / "vault.db", passphrase="test")) as db:
                db.revoke_tokens(_CONTEXT.scope, _CONTEXT.subject)
            message = await asyncio.wait_for(ws.receive(), _TIMEOUT)
            assert message.type in {WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.ERROR}
            await asyncio.wait_for(closed.wait(), _TIMEOUT)
            await ws.close()
    audit = (tmp_path / _AUDIT_LOG).read_text().splitlines()
    assert [json.loads(line)["outcome"] for line in audit] == ["websocket_open", "websocket_closed"]


@pytest.mark.needs_loopback
@pytest.mark.asyncio
async def test_revocation_while_the_log_opens_still_closes_it(tmp_path, monkeypatch):
    """A session revoked before its first line is on disk leaves both lines all the same."""
    outcomes = []
    opening = asyncio.Event()

    async def _write(_writer, entry):
        outcomes.append(entry["outcome"])
        if entry["outcome"] == "websocket_open":
            opening.set()
            await asyncio.Event().wait()

    async def websocket(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for _message in ws:
            pass
        return ws

    monkeypatch.setattr("terok_sandbox.vault.daemon.audit.AuditWriter.write", _write)
    upstream_app = web.Application()
    upstream_app.router.add_get("/", websocket)
    async with TestServer(upstream_app) as upstream:
        app, token = _app(tmp_path, upstream, _CONTEXT, "oauth")
        async with TestClient(TestServer(app)) as client:
            ws = await client.ws_connect("/", headers={"Authorization": f"Bearer {token}"})
            await asyncio.wait_for(opening.wait(), _TIMEOUT)
            with closing(CredentialDB(tmp_path / "vault.db", passphrase="test")) as db:
                db.revoke_tokens(_CONTEXT.scope, _CONTEXT.subject)
            message = await asyncio.wait_for(ws.receive(), _TIMEOUT)
            assert message.type in {WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.ERROR}
            await ws.close()
    assert outcomes == ["websocket_open", "websocket_closed"]
