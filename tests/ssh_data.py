# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""The bytes SSH clients ask an agent to sign, built field by field."""

from terok_sandbox.vault.ssh.signer import _pack_string


def login_request(
    key_blob: bytes,
    *,
    service: bytes = b"ssh-connection",
    method: bytes = b"publickey",
    host_key: bytes = b"",
) -> bytes:
    """A public-key login (RFC 4252 section 7) for *key_blob*, host-bound when *host_key* is given."""
    return (
        _pack_string(b"session-id")
        + bytes([50])
        + b"".join(map(_pack_string, (b"git", service, method)))
        + b"\x01"
        + _pack_string(b"ssh-ed25519")
        + _pack_string(key_blob)
        + (_pack_string(host_key) if host_key else b"")
    )


def file_signature(namespace: bytes) -> bytes:
    """A file signature request (OpenSSH ``PROTOCOL.sshsig``) in *namespace*."""
    return b"SSHSIG" + b"".join(map(_pack_string, (namespace, b"", b"sha512", b"digest")))
