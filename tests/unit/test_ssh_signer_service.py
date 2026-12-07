# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""One host signer serves independent sockets with live, exclusive scope fallback."""

from __future__ import annotations

import asyncio
import signal
import socket
import struct
from contextlib import asynccontextmanager, closing
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from terok_sandbox.commands.ssh import _handle_ssh_serve
from terok_sandbox.vault.ssh import service
from terok_sandbox.vault.ssh.keypair import generate_keypair
from terok_sandbox.vault.ssh.signer import (
    SSH_AGENT_FAILURE,
    SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENTC_REQUEST_IDENTITIES,
    SSH_AGENTC_SIGN_REQUEST,
    _DBKeyCache,
    _pack_string,
    _read_msg,
    _unpack_string,
    _write_msg,
)
from terok_sandbox.vault.store.db import CredentialDB
from tests.constants import MOCK_BASE

_ROOT = "@computeMCP"
_TARGET = "@computeMCP.freyja"
_OTHER = "@computeMCP.other"
_PASSPHRASE = "test"
_TIMEOUT = 5


def _seed(db: CredentialDB, scope: str) -> tuple[int, bytes]:
    """Store and assign a real signing key to a scope."""
    key = generate_keypair("ed25519", comment=scope)
    key_id = db.store_ssh_key(
        key_type=key.key_type,
        private_der=key.private_der,
        public_blob=key.public_blob,
        comment=key.comment,
        fingerprint=key.fingerprint,
    )
    db.assign_ssh_key(scope, key_id)
    return key_id, key.public_blob


@asynccontextmanager
async def _running(monkeypatch, db_path: Path, listeners: dict[Path, str]):
    """Start the real service, then cancel it and require complete socket cleanup."""
    ready = asyncio.Event()
    monkeypatch.setattr(service, "_notify_ready", ready.set)
    task = asyncio.create_task(
        service.serve_ssh(
            listeners, db_path=str(db_path), passphrase=_PASSPHRASE, fallback_scope=_ROOT
        )
    )
    try:
        await asyncio.wait_for(ready.wait(), _TIMEOUT)
        yield
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, _TIMEOUT)
        assert all(not path.exists() for path in listeners)


async def _request(reader, writer, message: int, payload: bytes = b"") -> tuple[int, bytes]:
    """Round-trip one ordinary SSH-agent request without a token prefix."""
    _write_msg(writer, message, payload)
    await writer.drain()
    return await asyncio.wait_for(_read_msg(reader), _TIMEOUT)


async def _identities(reader, writer) -> list[bytes]:
    """List the public blobs visible through the connected socket."""
    kind, payload = await _request(reader, writer, SSH_AGENTC_REQUEST_IDENTITIES)
    assert kind == SSH_AGENT_IDENTITIES_ANSWER
    count = struct.unpack_from(">I", payload)[0]
    blobs = []
    offset = 4
    for _ in range(count):
        blob, offset = _unpack_string(memoryview(payload), offset)
        _, offset = _unpack_string(memoryview(payload), offset)
        blobs.append(blob)
    return blobs


@pytest.mark.asyncio
async def test_live_fallback_is_exclusive_and_stops_active_clients(tmp_path, monkeypatch):
    """Target assignment changes apply before every list/sign, including open sessions."""
    db_path = tmp_path / "vault.db"
    paths = {tmp_path / "root.sock": _ROOT, tmp_path / "target.sock": _TARGET}
    with closing(CredentialDB(db_path, passphrase=_PASSPHRASE)) as db:
        _, default_blob = _seed(db, _ROOT)
        target_id, target_blob = _seed(db, _OTHER)
        async with _running(monkeypatch, db_path, paths):
            reader, writer = await asyncio.open_unix_connection(str(tmp_path / "target.sock"))
            root_reader, root_writer = await asyncio.open_unix_connection(
                str(tmp_path / "root.sock")
            )
            assert all(path.stat().st_mode & 0o777 == 0o600 for path in paths)
            assert await _identities(reader, writer) == [default_blob]
            db.assign_ssh_key(_TARGET, target_id)
            assert await _identities(reader, writer) == [target_blob]
            assert await _identities(root_reader, root_writer) == [default_blob]
            request = _pack_string(default_blob) + _pack_string(b"challenge") + struct.pack(">I", 0)
            assert (await _request(reader, writer, SSH_AGENTC_SIGN_REQUEST, request))[
                0
            ] == SSH_AGENT_FAILURE
            db.unassign_ssh_key(_TARGET, target_id)
            assert (await _request(reader, writer, SSH_AGENTC_SIGN_REQUEST, request))[
                0
            ] == SSH_AGENT_SIGN_RESPONSE
            assert await _identities(reader, writer) == [default_blob]
        assert await asyncio.wait_for(reader.read(), _TIMEOUT) == b""
        assert await asyncio.wait_for(root_reader.read(), _TIMEOUT) == b""
        writer.close()
        root_writer.close()
        await writer.wait_closed()
        await root_writer.wait_closed()


def test_corrupt_primary_records_do_not_enable_fallback():
    """A broken assigned key is an error, not an absent target scope."""
    db = MagicMock()
    db.load_ssh_keys_for_scope.return_value = [MagicMock(id=1)]
    with patch("terok_sandbox.vault.ssh.signer._decode_record", side_effect=ValueError("bad key")):
        assert _DBKeyCache(db, fallback_scope=_ROOT).get(_TARGET) == []
    db.load_ssh_keys_for_scope.assert_called_once_with(_TARGET)


def test_db_failure_does_not_enable_fallback():
    """An unreadable scope never broadens the available key set."""
    db = MagicMock()
    db.load_ssh_keys_for_scope.side_effect = RuntimeError("DB unavailable")
    with pytest.raises(RuntimeError, match="DB unavailable"):
        _DBKeyCache(db, fallback_scope=_ROOT).get(_TARGET)
    db.load_ssh_keys_for_scope.assert_called_once_with(_TARGET)


@pytest.mark.asyncio
async def test_failed_second_bind_cleans_first_socket_and_closes_db(tmp_path, monkeypatch):
    """A partial startup cannot leave a working signer behind."""
    first, blocked = tmp_path / "first.sock", tmp_path / "blocked.sock"
    blocked.write_text("not a socket")
    db = MagicMock()
    monkeypatch.setattr(service, "_TokenDB", lambda *args, **kwargs: db)
    ready = MagicMock()
    monkeypatch.setattr(service, "_notify_ready", ready)
    with pytest.raises(RuntimeError, match="non-socket"):
        await service.serve_ssh(
            {first: _ROOT, blocked: _TARGET}, db_path="unused", passphrase="test"
        )
    assert not first.exists()
    assert blocked.read_text() == "not a socket"
    ready.assert_not_called()
    db.close.assert_called_once()


@pytest.mark.asyncio
async def test_signal_releases_database_and_socket(tmp_path, monkeypatch):
    """The process stop signal takes the same orderly teardown path."""
    db = MagicMock()
    monkeypatch.setattr(service, "_TokenDB", lambda *args, **kwargs: db)
    loop = asyncio.get_running_loop()
    handlers = {}
    monkeypatch.setattr(
        loop, "add_signal_handler", lambda sig, action: handlers.update({sig: action})
    )
    remove = MagicMock()
    monkeypatch.setattr(loop, "remove_signal_handler", remove)
    monkeypatch.setattr(service, "_notify_ready", lambda: handlers[signal.SIGTERM]())
    path = tmp_path / "agent.sock"
    await service.serve_ssh({path: _ROOT}, db_path="unused", passphrase="test")
    assert not path.exists()
    db.close.assert_called_once()
    assert remove.call_count == 2


@pytest.mark.asyncio
async def test_shutdown_closes_accepted_client_before_handler_is_scheduled(tmp_path, monkeypatch):
    """A session accepted immediately before stop cannot evade client cleanup."""
    monkeypatch.setattr(service, "_TokenDB", MagicMock())
    loop = asyncio.get_running_loop()
    handlers = {}
    monkeypatch.setattr(
        loop, "add_signal_handler", lambda sig, action: handlers.update({sig: action})
    )
    monkeypatch.setattr(loop, "remove_signal_handler", MagicMock())
    writer = MagicMock()
    server = MagicMock(wait_closed=AsyncMock())

    async def bind(path, connected):
        connected(MagicMock(), writer)
        return server

    monkeypatch.setattr(service, "_bind_hardened_unix", bind)
    monkeypatch.setattr(service, "_notify_ready", lambda: handlers[signal.SIGTERM]())
    await service.serve_ssh({tmp_path / "agent.sock": _ROOT}, db_path="unused", passphrase="test")
    writer.close.assert_called_once()
    server.close.assert_called_once()
    server.wait_closed.assert_awaited_once()


@pytest.mark.asyncio
async def test_shutdown_refuses_accept_callbacks_delivered_after_close(tmp_path, monkeypatch):
    """An accept already queued by the loop cannot start a session during shutdown."""
    monkeypatch.setattr(service, "_TokenDB", MagicMock())
    loop = asyncio.get_running_loop()
    handlers = {}
    monkeypatch.setattr(
        loop, "add_signal_handler", lambda sig, action: handlers.update({sig: action})
    )
    monkeypatch.setattr(loop, "remove_signal_handler", MagicMock())
    writer = MagicMock()
    handle = AsyncMock()
    monkeypatch.setattr(service, "_handle_local_connection", handle)

    async def bind(path, connected):
        return MagicMock(close=lambda: connected(MagicMock(), writer), wait_closed=AsyncMock())

    monkeypatch.setattr(service, "_bind_hardened_unix", bind)
    monkeypatch.setattr(service, "_notify_ready", lambda: handlers[signal.SIGTERM]())
    await service.serve_ssh({tmp_path / "agent.sock": _ROOT}, db_path="unused", passphrase="test")
    writer.close.assert_called_once()
    handle.assert_not_called()


@pytest.mark.asyncio
async def test_failed_vault_open_never_binds_or_announces_readiness(tmp_path, monkeypatch):
    """A failed vault startup restores signal handlers without exposing any listener."""
    monkeypatch.setattr(
        service, "_TokenDB", MagicMock(side_effect=RuntimeError("vault unavailable"))
    )
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "add_signal_handler", MagicMock())
    remove = MagicMock()
    monkeypatch.setattr(loop, "remove_signal_handler", remove)
    bind = AsyncMock()
    ready = MagicMock()
    monkeypatch.setattr(service, "_bind_hardened_unix", bind)
    monkeypatch.setattr(service, "_notify_ready", ready)
    with pytest.raises(RuntimeError, match="vault unavailable"):
        await service.serve_ssh(
            {tmp_path / "agent.sock": _ROOT}, db_path="unused", passphrase="test"
        )
    bind.assert_not_called()
    ready.assert_not_called()
    assert remove.call_count == 2


@pytest.mark.asyncio
async def test_failed_readiness_notification_releases_bound_socket(tmp_path, monkeypatch):
    """A broken service-manager channel cannot leave a hidden signer serving keys."""
    db = MagicMock()
    monkeypatch.setattr(service, "_TokenDB", lambda *args, **kwargs: db)
    monkeypatch.setattr(service, "_notify_ready", MagicMock(side_effect=OSError("notify failed")))
    path = tmp_path / "agent.sock"
    with pytest.raises(OSError, match="notify failed"):
        await service.serve_ssh({path: _ROOT}, db_path="unused", passphrase="test")
    assert not path.exists()
    db.close.assert_called_once()


@pytest.mark.asyncio
async def test_existing_signer_socket_is_not_replaced(tmp_path, monkeypatch):
    """Starting the same listener twice cannot silently disconnect its first owner."""
    path = tmp_path / "agent.sock"
    first = await asyncio.start_unix_server(lambda reader, writer: writer.close(), str(path))
    inode = path.stat().st_ino
    monkeypatch.setattr(service, "_TokenDB", MagicMock())
    try:
        with pytest.raises(ValueError, match="already listening"):
            await service.serve_ssh({path: _ROOT}, db_path="unused", passphrase="test")
        assert path.stat().st_ino == inode
        assert first.is_serving()
    finally:
        first.close()
        await first.wait_closed()


@pytest.mark.asyncio
async def test_failed_socket_hardening_removes_partial_bind(tmp_path, monkeypatch):
    """A bind that fails before returning its server still releases its socket."""
    from terok_sandbox._util import _net
    from terok_sandbox.vault.ssh.signer import _bind_hardened_unix

    monkeypatch.setattr(_net, "harden_socket", MagicMock(side_effect=PermissionError("chmod")))
    path = tmp_path / "agent.sock"
    with pytest.raises(PermissionError, match="chmod"):
        await _bind_hardened_unix(str(path), lambda reader, writer: None)
    assert not path.exists()


@pytest.mark.asyncio
async def test_no_primary_or_default_keys_closes_client_without_crashing(tmp_path, monkeypatch):
    """An empty key set denies signing while leaving the service available."""
    db_path = tmp_path / "vault.db"
    CredentialDB(db_path, passphrase=_PASSPHRASE).close()
    path = tmp_path / "agent.sock"
    async with _running(monkeypatch, db_path, {path: _TARGET}):
        reader, writer = await asyncio.open_unix_connection(str(path))
        assert await asyncio.wait_for(reader.read(), _TIMEOUT) == b""
        writer.close()
        await writer.wait_closed()


@pytest.mark.parametrize("address", ["", "missing-equals", "@app=relative.sock", "%host=socket"])
def test_listener_validation_rejects_bad_addresses(address):
    """Invalid scope/socket pairs fail before unlocking or binding."""
    with pytest.raises(ValueError):
        service.parse_listeners([address], None)


def test_listener_validation_preserves_case_and_full_target_names(tmp_path):
    """Scope length does not constrain an independently supplied short socket path."""
    path = tmp_path / "agent.sock"
    scope = "@computeMCP." + "A" * 64
    assert service.parse_listeners([f"{scope}={path}"], _ROOT) == {path: scope}


def test_listener_validation_rejects_duplicate_and_oversized_paths(tmp_path):
    """Endpoint identity and the actual Unix address length are checked separately."""
    path = tmp_path / "agent.sock"
    with pytest.raises(ValueError, match="Duplicate"):
        service.parse_listeners([f"{_ROOT}={path}", f"{_TARGET}={path}"], None)
    with pytest.raises(ValueError, match="too long"):
        service.parse_listeners([f"{_ROOT}={tmp_path / ('x' * 108)}"], None)
    with pytest.raises(ValueError, match="At least one"):
        service.parse_listeners([], None)
    with pytest.raises(ValueError, match="reserved"):
        service.parse_listeners([f"{_ROOT}={path}"], "%host")


@pytest.mark.parametrize("abstract", [False, True])
def test_readiness_notification_and_no_systemd_case(tmp_path, monkeypatch, abstract):
    """Readiness uses the standard notification channel, never an extra daemon."""
    path = tmp_path / "notify.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        receiver.bind(f"\0{path}" if abstract else str(path))
        receiver.settimeout(_TIMEOUT)
        monkeypatch.setenv("NOTIFY_SOCKET", f"@{path}" if abstract else str(path))
        service._notify_ready()
        assert receiver.recv(128) == b"READY=1"
    monkeypatch.delenv("NOTIFY_SOCKET")
    service._notify_ready()


def test_serve_cli_unlocks_noninteractively_and_passes_config(tmp_path, monkeypatch):
    """The CLI stays a thin adapter around the service and normal unlock policy."""
    cfg = MagicMock(db_path=tmp_path / "vault.db")
    cfg.resolve_passphrase.return_value = _PASSPHRASE
    run = AsyncMock()
    monkeypatch.setattr(service, "serve_ssh", run)
    monkeypatch.setattr(asyncio, "run", lambda coro: coro.close())
    with patch("terok_util.harden_self") as harden, patch("terok_util.configure"):
        path = tmp_path / "agent.sock"
        _handle_ssh_serve(listen=[f"{_TARGET}={path}"], fallback_scope=_ROOT, cfg=cfg)
    cfg.resolve_passphrase.assert_called_once_with(prompt_on_tty=False)
    harden.assert_called_once()
    run.assert_called_once_with(
        {path: _TARGET}, db_path=str(cfg.db_path), passphrase=_PASSPHRASE, fallback_scope=_ROOT
    )


def test_serve_cli_reports_locked_vault_without_starting_signer(monkeypatch):
    """Missing unlock material fails immediately instead of blocking for a prompt."""
    cfg = MagicMock()
    cfg.resolve_passphrase.return_value = None
    with (
        patch("terok_util.harden_self"),
        patch("terok_util.configure"),
        patch.object(service, "serve_ssh") as run,
        pytest.raises(SystemExit, match="Vault is locked"),
    ):
        _handle_ssh_serve(listen=[f"{_ROOT}={MOCK_BASE / 'agent.sock'}"], cfg=cfg)
    run.assert_not_called()
