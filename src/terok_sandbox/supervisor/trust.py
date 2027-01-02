# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""One private issuer per task. Only the public trust bundle crosses into the task."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

_CONTAINER_BUNDLE = "/etc/terok-task-ca.pem"
_TRUST_ENV = (
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "CODEX_CA_CERTIFICATE",
)


def task_trust(directory: Path) -> tuple[Path, dict[str, str]]:
    """Retain the public Web PKI alongside the task issuer for direct traffic."""
    import certifi
    from mitmproxy.certs import CertStore

    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    CertStore.from_store(directory, "mitmproxy", 2048)
    bundle = directory / "trust.pem"
    issuer = (directory / "mitmproxy-ca-cert.pem").read_bytes()
    bundle.write_bytes(certifi.contents().encode("ascii") + b"\n" + issuer)
    bundle.chmod(0o644)
    return bundle, dict.fromkeys(_TRUST_ENV, _CONTAINER_BUNDLE)
