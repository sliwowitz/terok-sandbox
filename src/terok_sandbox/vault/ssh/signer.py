# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""SSH signer — signs with vault-stored private keys on behalf of clients.

Implements the `SSH agent protocol`_ in two deployment flavours that share
one connection handler:

- **Container-facing** (``start_ssh_signer``) — TCP or Unix, guarded by a
  phantom-token handshake so a compromised container can't impersonate
  another: the token must be one issued to the container's own task.
  Scope is resolved from the token.  A key signs an SSH login or a git
  signature and nothing else (see ``_signing_purpose``).
- **Host-local, per-scope** (``start_ssh_signer_local``) — one Unix socket
  per scope at mode 0600.  Scope is fixed at bind time and the UID-gated
  filesystem permissions are the whole access control — host processes
  don't cross a trust boundary.

Private keys live in ``credentials.db`` (``ssh_keys`` table) as unencrypted
PKCS#8 DER and never touch the filesystem; the ``_DBKeyCache`` reloads them
only when the DB version counter advances.

.. _SSH agent protocol: https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent
"""

from __future__ import annotations

import asyncio
import logging
import os
import struct
import sys
from collections.abc import Awaitable, Callable
from contextlib import ExitStack, suppress
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.hashes import SHA256, SHA512
from cryptography.hazmat.primitives.serialization import load_der_private_key
from terok_util import sanitize_tty

from ..context import BrokerContext
from ..store.db import SSHKeyRecord

_logger = logging.getLogger("terok-ssh-agent")

# ---------------------------------------------------------------------------
# SSH agent protocol constants
# ---------------------------------------------------------------------------

SSH_AGENT_FAILURE = 5
SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH_AGENT_IDENTITIES_ANSWER = 12
SSH_AGENTC_SIGN_REQUEST = 13
SSH_AGENT_SIGN_RESPONSE = 14

# Sign request flag bits
SSH_AGENT_RSA_SHA2_256 = 0x02
SSH_AGENT_RSA_SHA2_512 = 0x04

#: Message number of a login request (RFC 4252 section 6), the byte that
#: follows the session identifier in the data an SSH client asks to sign.
_SSH_MSG_USERAUTH_REQUEST = 50

#: Public-key login methods: RFC 4252 section 7, and OpenSSH's variant that
#: appends the server's host key.
_LOGIN_METHODS = {b"publickey": 0, b"publickey-hostbound-v00@openssh.com": 1}

#: Opening bytes of a file signature (OpenSSH ``PROTOCOL.sshsig``), and the
#: namespace git writes into the ones it makes for commits and tags.
_SSHSIG_MAGIC = b"SSHSIG"
_GIT_NAMESPACE = b"git"

_HANDSHAKE_TIMEOUT = 5.0  # seconds
_MSG_MAX_LEN = 256 * 1024  # 256 KiB — generous for sign requests

_LOCAL_SOCKET_MODE = 0o600


# ---------------------------------------------------------------------------
# Wire format helpers
# ---------------------------------------------------------------------------


def _pack_string(data: bytes) -> bytes:
    """Pack *data* as an SSH wire-format string: ``[4-byte len][data]``."""
    return struct.pack(">I", len(data)) + data


def _unpack_string(buf: memoryview, offset: int) -> tuple[bytes, int]:
    """Unpack an SSH string from *buf* at *offset*.  Returns ``(data, new_offset)``.

    Raises ``ValueError`` if the encoded length exceeds the remaining buffer.
    """
    if offset + 4 > len(buf):
        raise ValueError(f"Buffer too short for string header at offset {offset}")
    (slen,) = struct.unpack_from(">I", buf, offset)
    start = offset + 4
    end = start + slen
    if end > len(buf):
        raise ValueError(f"String length {slen} exceeds buffer (remaining {len(buf) - start})")
    return bytes(buf[start:end]), end


def _unpack_strings(data: bytes, offset: int, count: int) -> tuple[list[bytes], int]:
    """Unpack *count* consecutive SSH strings, as ``_unpack_string`` does one."""
    view, strings = memoryview(data), []
    for _ in range(count):
        string, offset = _unpack_string(view, offset)
        strings.append(string)
    return strings, offset


async def _read_msg(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    """Read one SSH agent message.  Returns ``(msg_type, payload)``."""
    raw_len = await reader.readexactly(4)
    (msg_len,) = struct.unpack(">I", raw_len)
    if msg_len < 1 or msg_len > _MSG_MAX_LEN:
        raise ValueError(f"Invalid message length: {msg_len}")
    body = await reader.readexactly(msg_len)
    return body[0], body[1:]


def _write_msg(writer: asyncio.StreamWriter, msg_type: int, payload: bytes = b"") -> None:
    """Write one SSH agent message."""
    body = bytes([msg_type]) + payload
    writer.write(struct.pack(">I", len(body)) + body)


# ---------------------------------------------------------------------------
# Key cache — DB-backed, version-counter invalidation
# ---------------------------------------------------------------------------


_ResolvedKey = tuple[Ed25519PrivateKey | RSAPrivateKey, bytes, str]
"""(private_key, pub_blob, comment) — one loaded keypair."""


class _DBKeyCache:
    """Resolves SSH keys per scope on every call — no in-memory cache.

    In the per-container-supervisor model the supervisor's lifetime is
    bounded by the container's, and ``terok auth`` changes the DB
    asynchronously while the supervisor is running.  An in-memory
    cache would buy negligible latency (the SQLite read is local) and
    cost a propagation delay between an ``auth`` write and the next
    sign — so the supervisor reads on every request.

    The class name is kept for API stability; ``_DBKeyCache`` is a
    thin resolver wrapper over ``_TokenDB`` with no cache to invalidate.
    """

    def __init__(self, token_db: Any, *, fallback_scope: str | None = None) -> None:
        self._token_db = token_db
        self._fallback_scope = fallback_scope

    def get(self, scope: str) -> list[_ResolvedKey]:
        """Resolve assigned keys, using the optional fallback only for an empty scope.

        Select records from one fresh DB snapshot before decoding so concurrent
        reassignment or a malformed key cannot enable broader fallback keys.
        """
        records = self._token_db.load_ssh_keys_for_scope(scope, fallback_scope=self._fallback_scope)
        resolved: list[_ResolvedKey] = []
        for record in records:
            try:
                resolved.append(_decode_record(record))
            except ValueError as exc:
                _logger.error(
                    "Failed to decode SSH key id=%d for scope %r: %s",
                    record.id,
                    scope,
                    exc,
                )
        return resolved


def _decode_record(record: SSHKeyRecord) -> _ResolvedKey:
    """Decode ``record.private_der`` (unencrypted PKCS#8) into a private key object."""
    key = load_der_private_key(record.private_der, password=None)
    if not isinstance(key, (Ed25519PrivateKey, RSAPrivateKey)):
        raise ValueError(f"Unsupported key type: {type(key).__name__}")
    return key, record.public_blob, record.comment


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


def _signing_purpose(data: bytes, key_blob: bytes) -> str | None:
    """Name what a signature over *data* is for, or ``None`` when it is neither known use.

    An agent signs whatever bytes it is given, so a client that chooses them
    freely can have the key vouch for anything that takes an SSH signature.
    Both uses a task has are self-describing: an SSH login names itself and
    the key it logs in with, a git signature carries git's own namespace.
    """
    if data.startswith(_SSHSIG_MAGIC):
        return "git signature" if _is_git_signature(data) else None
    return "SSH login" if _is_login_request(data, key_blob) else None


def _is_git_signature(data: bytes) -> bool:
    """Whether *data* is one whole ``SSHSIG`` blob in git's namespace."""
    try:
        (namespace, _reserved, _hash, _digest), end = _unpack_strings(data, len(_SSHSIG_MAGIC), 4)
    except ValueError:
        return False
    return namespace == _GIT_NAMESPACE and end == len(data)


def _is_login_request(data: bytes, key_blob: bytes) -> bool:
    """Whether *data* is one whole public-key login request for the key *key_blob*."""
    try:
        (_session,), offset = _unpack_strings(data, 0, 1)
        if data[offset : offset + 1] != bytes([_SSH_MSG_USERAUTH_REQUEST]):
            return False
        (_user, service, method), offset = _unpack_strings(data, offset + 1, 3)
        if service != b"ssh-connection" or method not in _LOGIN_METHODS:
            return False
        if data[offset : offset + 1] != b"\x01":  # "has signature": TRUE in signed data
            return False
        (_algorithm, key, *_host_key), end = _unpack_strings(
            data, offset + 1, 2 + _LOGIN_METHODS[method]
        )
    except ValueError:
        return False
    return key == key_blob and end == len(data)


def _sign(key: Ed25519PrivateKey | RSAPrivateKey, data: bytes, flags: int) -> bytes:
    """Sign *data* and return the SSH wire-format signature blob.

    The signature blob is ``[string: algorithm][string: raw signature]``.
    """
    if isinstance(key, Ed25519PrivateKey):
        raw_sig = key.sign(data)
        return _pack_string(b"ssh-ed25519") + _pack_string(raw_sig)

    # RSA: prefer RFC 8332 RSA-SHA2 algorithms; fall back to SHA-256 when the
    # client requests no specific hash.  Legacy ssh-rsa (SHA-1) is not offered:
    # OpenSSH 8.7+ rejects SHA-1 signatures, and SHA-1 is no longer collision
    # resistant.  Clients still asking for ssh-rsa are served with SHA-256
    # signatures labelled ``rsa-sha2-256`` (the widest compatible choice).
    algo: bytes
    hash_cls: SHA512 | SHA256
    if flags & SSH_AGENT_RSA_SHA2_512:
        algo, hash_cls = b"rsa-sha2-512", SHA512()
    else:
        algo, hash_cls = b"rsa-sha2-256", SHA256()
    raw_sig = key.sign(data, PKCS1v15(), hash_cls)
    return _pack_string(algo) + _pack_string(raw_sig)


# ---------------------------------------------------------------------------
# Connection handlers
# ---------------------------------------------------------------------------


def _peer_label(writer: asyncio.StreamWriter) -> str:
    """Return a useful human-readable label for the peer end of a connection.

    ``writer.get_extra_info("peername")`` is empty for Unix-socket
    clients that don't bind a filesystem name (the common case), so
    bare ``"from %s"`` logs render as ``"from "`` — useless when
    triaging where a stray connection is coming from.

    For Unix sockets, query ``SO_PEERCRED`` for the peer's pid+uid+gid
    and read ``/proc/<pid>/comm`` (best-effort) for the program name.
    For TCP, fall back to the ``(host, port)`` tuple.  ``"<unknown>"``
    on any failure — logging must never throw on a connection close.
    """
    import socket as _socket

    try:
        sock = writer.get_extra_info("socket")
        if sock is not None and sock.family == _socket.AF_UNIX:
            cred_struct = sock.getsockopt(_socket.SOL_SOCKET, _socket.SO_PEERCRED, 12)
            pid, uid, gid = struct.unpack("3i", cred_struct)
            comm = ""
            try:
                with Path(f"/proc/{pid}/comm").open(encoding="utf-8") as fh:
                    # ``comm`` is peer-controllable via prctl(PR_SET_NAME);
                    # neutralise C0/ANSI/etc. before it lands in log
                    # output to keep CWE-117 (log injection) closed.
                    comm = sanitize_tty(fh.read().strip())[:64]
            except OSError:
                pass
            tail = f" ({comm})" if comm else ""
            return f"unix peer pid={pid} uid={uid} gid={gid}{tail}"
        peer = writer.get_extra_info("peername")
        if isinstance(peer, tuple) and len(peer) >= 2:
            return f"{peer[0]}:{peer[1]}"
        if peer:
            return str(peer)
    except Exception:  # noqa: BLE001  # nosec B110 - logging must never raise
        pass
    return "<unknown>"


async def _read_handshake(reader: asyncio.StreamReader) -> str | None:
    """Read the phantom-token handshake prefix.

    Returns the token string, or ``None`` on invalid input.
    """
    try:
        raw_len = await asyncio.wait_for(reader.readexactly(4), timeout=_HANDSHAKE_TIMEOUT)
    except (TimeoutError, asyncio.IncompleteReadError):
        return None
    (token_len,) = struct.unpack(">I", raw_len)
    if token_len < 1 or token_len > 1024:
        return None
    try:
        raw_token = await asyncio.wait_for(
            reader.readexactly(token_len), timeout=_HANDSHAKE_TIMEOUT
        )
    except (TimeoutError, asyncio.IncompleteReadError):
        return None
    return raw_token.decode("utf-8", errors="replace")


async def _resolve_scope_from_token(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    token_db: Any,
    context: BrokerContext,
) -> tuple[str, str] | None:
    """Authenticate the connection and retain its token for per-request revocation checks."""
    peer = _peer_label(writer)
    token = await _read_handshake(reader)
    if not token:
        _logger.info("Handshake failed (no token) from %s", peer)
        return None
    token_info = token_db.lookup_token(token)
    if token_info is None:
        _logger.warning("Invalid SSH agent token from %s", peer)
        return None
    if token_info.get("provider") != "ssh":
        _logger.warning("Token provider %r is not 'ssh', rejecting", token_info.get("provider"))
        return None
    if not context.owns(token_info):
        _logger.warning("SSH agent token from %s was issued to another task, rejecting", peer)
        return None
    return token_info["scope"], token


async def _serve_agent_session(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    scope: str,
    key_cache: _DBKeyCache,
    *,
    authorize: Callable[[], bool] | None = None,
) -> None:
    """Run the agent message loop for a connection bound to *scope*.

    With *authorize* the client is a container: it is asked before every
    request, and a key signs only for a purpose ``_signing_purpose`` knows.
    """
    peer = _peer_label(writer)
    if not key_cache.get(scope):
        _logger.warning("No SSH keys assigned to scope %r", scope)
        return
    while True:
        try:
            msg_type, payload = await _read_msg(reader)
        except (asyncio.IncompleteReadError, ValueError):
            break

        if authorize is not None and not authorize():
            _write_msg(writer, SSH_AGENT_FAILURE)
            await writer.drain()
            return
        keys = key_cache.get(scope)
        key_by_blob = {pub_blob: (priv, comment) for priv, pub_blob, comment in keys}

        if msg_type == SSH_AGENTC_REQUEST_IDENTITIES:
            _logger.info("Identity request for scope %r — returning %d key(s)", scope, len(keys))
            body = struct.pack(">I", len(keys))
            for _priv, pub_blob, comment in keys:
                body += _pack_string(pub_blob)
                body += _pack_string(comment.encode("utf-8"))
            _write_msg(writer, SSH_AGENT_IDENTITIES_ANSWER, body)

        elif msg_type == SSH_AGENTC_SIGN_REQUEST:
            try:
                mv = memoryview(payload)
                req_blob, off = _unpack_string(mv, 0)
                sign_data, off = _unpack_string(mv, off)
                if off + 4 > len(mv):
                    raise ValueError("Payload too short for flags field")
                (flags,) = struct.unpack_from(">I", mv, off)
            except (ValueError, struct.error) as exc:
                _logger.warning("Malformed sign request from %s: %s", peer, exc)
                _write_msg(writer, SSH_AGENT_FAILURE)
            else:
                match = key_by_blob.get(req_blob)
                if match is None:
                    _logger.warning(
                        "Sign request for unknown key from %s (scope %r) — no matching key blob",
                        peer,
                        scope,
                    )
                    _write_msg(writer, SSH_AGENT_FAILURE)
                elif (
                    purpose := _signing_purpose(sign_data, req_blob)
                ) is None and authorize is not None:
                    _logger.warning(
                        "Sign request from %s (scope %r) is neither an SSH login nor a git "
                        "signature — refusing",
                        peer,
                        scope,
                    )
                    _write_msg(writer, SSH_AGENT_FAILURE)
                else:
                    _logger.info(
                        "Sign request (%s) fulfilled for scope %r key %r",
                        purpose or "other data",
                        scope,
                        match[1],
                    )
                    sig_blob = _sign(match[0], sign_data, flags)
                    _write_msg(writer, SSH_AGENT_SIGN_RESPONSE, _pack_string(sig_blob))

        else:
            _write_msg(writer, SSH_AGENT_FAILURE)

        await writer.drain()


async def _handle_container_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    token_db: Any,
    key_cache: _DBKeyCache,
    context: BrokerContext,
) -> None:
    """Container-facing connection: handshake → scope → agent session."""
    try:
        identity = await _resolve_scope_from_token(reader, writer, token_db, context)
        if identity is None:
            return
        scope, token = identity

        def authorized() -> bool:
            """Check the live token before every identity or signature request."""
            grant = token_db.lookup_token(token)
            return grant is not None and grant.get("provider") == "ssh" and context.owns(grant)

        await _serve_agent_session(reader, writer, scope, key_cache, authorize=authorized)
    except Exception:
        _logger.exception("SSH agent connection error from %s", _peer_label(writer))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001  # nosec B110 - best-effort writer drain in finally
            pass


async def _handle_local_connection(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    scope: str,
    key_cache: _DBKeyCache,
) -> None:
    """Host-local connection: scope is fixed at bind time, no handshake."""
    try:
        await _serve_agent_session(reader, writer, scope, key_cache)
    except Exception:
        _logger.exception("SSH agent connection error on local socket for scope %r", scope)
    finally:
        writer.close()
        try:
            # Service shutdown cancels sessions before waiting on this shared close future.
            await asyncio.shield(writer.wait_closed())
        except Exception:  # noqa: BLE001  # nosec B110 - best-effort writer drain in finally
            pass


# ---------------------------------------------------------------------------
# Server factories
# ---------------------------------------------------------------------------


async def start_ssh_signer(
    db_path: str,
    host: str | None = None,
    port: int | None = None,
    socket_path: str | None = None,
    *,
    broker_context: BrokerContext,
    passphrase: str | None = None,
) -> asyncio.Server:
    """Start the container-facing SSH signer (token-gated).

    Args:
        db_path: Path to the vault sqlite3 database (phantom tokens + SSH keys).
        host: Bind address for TCP (typically ``"127.0.0.1"``).
        port: TCP port to listen on.
        socket_path: Unix socket path to listen on.
        broker_context: The container's task; a token issued to another one is refused.
        passphrase: Pre-resolved SQLCipher passphrase.  Confined supervisor
            children supply it after resolving the operator policy before
            Landlock is installed.

    Returns:
        The running [`asyncio.Server`][asyncio.Server] — caller is responsible for closing it.

    Raises:
        ValueError: If neither TCP (host+port) nor socket_path is provided.
    """
    from ..daemon.token_broker import _TokenDB

    token_db = _TokenDB(db_path, passphrase=passphrase)
    key_cache = _DBKeyCache(token_db)

    async def _on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Handle an incoming SSH agent connection (token-gated)."""
        await _handle_container_connection(reader, writer, token_db, key_cache, broker_context)

    if socket_path:
        server = await _bind_hardened_unix(socket_path, _on_connect)
        _logger.info("SSH signer listening on %s", socket_path)
    elif host is not None and port is not None:
        server = await asyncio.start_server(_on_connect, host, port)
        _logger.info("SSH signer listening on %s:%d", host, port)
    else:
        raise ValueError("Either socket_path or host+port must be provided")
    return server


async def start_ssh_signer_local(
    *, scope: str, socket_path: Path, db_path: str, passphrase: str | None = None
) -> asyncio.Server:
    """Start a host-local SSH signer bound to a single scope.

    The returned server listens on a mode-0600 Unix socket; same-UID
    filesystem permissions are the whole access control.  No token
    handshake — every accepted connection immediately enters the agent
    message loop with *scope* as its fixed identity source.

    A pre-resolved *passphrase* opens the vault directly, keeping the bind
    off any slow keystore tier; ``None`` walks the resolution chain.
    """
    from ..daemon.token_broker import _TokenDB

    token_db = _TokenDB(db_path, passphrase=passphrase)
    key_cache = _DBKeyCache(token_db)

    async def _on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Handle an incoming host-local SSH agent connection."""
        await _handle_local_connection(reader, writer, scope, key_cache)

    server = await _bind_hardened_unix(str(socket_path), _on_connect, mode=_LOCAL_SOCKET_MODE)
    _logger.info("SSH signer listening on %s for scope %r", socket_path, scope)
    return server


async def _bind_hardened_unix(
    path_str: str,
    on_connect: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None] | None],
    *,
    mode: int | None = None,
    owner: ExitStack | None = None,
) -> asyncio.Server:
    """Bind an owner-only socket; an explicit owner claims only unoccupied paths."""
    import socket as _socket

    from terok_sandbox._util._net import harden_socket, prepare_socket_path
    from terok_sandbox._util._selinux import socket_selinux_context

    path = Path(path_str)
    if owner is None:
        prepare_socket_path(path)
    else:
        # bind() itself arbitrates competing host services, even before listen().
        path.parent.mkdir(parents=True, exist_ok=True)
    # Bind+listen synchronously inside the SELinux context — the
    # socket-creation-context is process-scoped, so awaiting inside the
    # context manager could leak ``terok_socket_t`` onto sockets created
    # by unrelated coroutines running during the await.
    sock = None
    identity = None
    try:
        with socket_selinux_context():
            sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            sock.bind(str(path))
            identity = path.lstat()
            harden_socket(path)
            if mode is not None:
                os.chmod(path, mode)
            sock.listen(128)
        server = await asyncio.start_unix_server(on_connect, sock=sock)
        # From 3.13 asyncio removes its own socket by inode on server.close().
        if owner is not None and sys.version_info < (3, 13):
            owner.callback(_unlink_owned_socket, path, identity)
        return server
    except BaseException:
        if sock is not None:
            sock.close()
        if identity is not None:
            _unlink_owned_socket(path, identity)
        raise


def _unlink_owned_socket(path: Path, identity: os.stat_result) -> None:
    """Unlink only this bind's node, never a later occupant of its pathname."""
    with suppress(FileNotFoundError):
        if os.path.samestat(path.lstat(), identity):
            path.unlink()
