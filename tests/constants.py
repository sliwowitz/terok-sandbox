# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Shared test constants: filesystem paths, IPs, and ports.

Centralises magic literals so they can be changed in one place.
All mock paths live under ``MOCK_BASE`` to avoid polluting real directories.
"""

from pathlib import Path

# ── Placeholder directories ──────────────────────────────────────────────────

MOCK_BASE = Path("/tmp/terok-testing")
"""Root for synthetic filesystem paths used by mocked tests."""

MOCK_HOST_BIN = MOCK_BASE / "bin"
"""Synthetic host tools selected for mocked runtime subprocesses."""

MOCK_TASK_DIR = MOCK_BASE / "tasks" / "42"
"""Fake per-task directory used by shield adapter tests."""

MOCK_CONFIG_ROOT = Path("/home/user/.config/terok")
"""Fake XDG-style config root used by path-related tests."""

FAKE_GATE_DIR = MOCK_BASE / "gate"
"""Fake gate mirror path used by gate-server tests."""

FAKE_STATE_DIR = MOCK_BASE / "state"
"""Fake state root used by gate-server related tests."""

FAKE_TEROK_STATE_DIR = MOCK_BASE / "terok-state"
"""Fake state root used by token-file path tests."""

# ── Real containers (integration tests) ──────────────────────────────────────

PODMAN_BASE_IMAGE = "docker.io/library/alpine:latest"
"""Minimal image real-podman integration tests launch containers from."""

PODMAN_PULL_TIMEOUT = 300
"""Seconds allowed for the one-per-session base-image pull."""

MISSING_PODMAN_INIT = (
    b'Error: lookup init binary: exec: "catatonit": executable file not found in $PATH\n'
)
"""Podman's default init-helper lookup failure, before container creation."""

# ── Nonexistent / missing paths ──────────────────────────────────────────────

NONEXISTENT_DIR = Path("/nonexistent")
"""Guaranteed-missing absolute path used for missing-file behavior tests."""

NONEXISTENT_TOKENS_PATH = NONEXISTENT_DIR / "tokens.json"
"""Missing gate token store path used by token-store tests."""

MISSING_TOKENS_PATH = MOCK_BASE / "does-not-exist" / "tokens.json"
"""Absent token-store path with a writable parent used by token-lock tests."""

SYSTEM_RUNTIME_ROOT = Path("/run")
"""System runtime tree that service confinement must never grant wholesale."""

# ── Network constants ────────────────────────────────────────────────────────

LOCALHOST = "127.0.0.1"
"""Loopback address used for bind/connect in tests."""

CONTAINER_HOSTNAME = "host.containers.internal"
"""Hostname Podman exposes for reaching services on the host."""

DOCKER_HOSTNAME = "host.docker.internal"
"""Second hostname Podman exposes for the host."""

PASTA_HOST_LOOPBACK = "169.254.1.2"
"""Address that pasta maps to the host's loopback."""

SLIRP_GATEWAY = "10.0.2.2"
"""Default slirp4netns gateway address."""

GATE_PORT = 9418
"""Default gate server port."""

FAKE_PEER_PORT = 12345
"""Arbitrary port for fake client_address tuples."""

LOCALHOST_PEER = (LOCALHOST, FAKE_PEER_PORT)
"""Fake peer address for HTTP handler tests."""

DESTINATION_IP = "203.0.113.10"
"""TEST-NET-3 (RFC 5737) address standing in for a destination shield resolved."""

FAKE_SERVICE_PORTS = (21001, 21002, 21003)
"""Per-container vault-proxy, SSH-signer and git-gate ports a TCP-mode sidecar records."""

DRIFTED_SERVICE_PORTS = (22001, 22002, 22003)
"""The same three ports as today's config names them, since drifted from ``FAKE_SERVICE_PORTS``."""

# ── Shield policy targets and container identity ─────────────────────────────

PROMOTED_DOMAIN = "registry.example.com"
"""An ordinary host a promotion allows — rotation-prone on a static DNS tier."""

SECURITY_TIER_DOMAIN = "api.provider.example.com"
"""A vault-relayed provider host: the t20 security tier refuses it, an override reaches it."""

LAN_HOST_IP = "192.168.1.50"
"""An RFC 1918 address standing in for a host on the operator's LAN: a live allow refuses it."""

FAKE_CONTAINER_ID = "0123456789AB" + "cdef" * 13
"""A full 64-hex podman container id, in mixed case podman itself never writes."""

FAKE_CONTAINER_SHORT_ID = "0123456789ab"
"""The 12-character lowercase short id of ``FAKE_CONTAINER_ID`` every per-container surface keys on."""

FAKE_CONTAINER_NAME = "demo-task-7"
"""The podman name of ``FAKE_CONTAINER_ID``'s container — a third spelling, unlike either id."""

# ── Matrix capability probes ─────────────────────────────────────────────────

PUBLIC_DNS_PROBE = ("1.1.1.1", 53)
"""Public DNS endpoint the matrix 'internet' capability probe connects to."""

# ── Addresses by how far inside the host's network they lie ──────────────────

PUBLIC_ADDRESSES = ("8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8")
"""Globally routable, the last one IPv4 written as IPv6."""

PRIVATE_ADDRESSES = ("10.0.0.5", "172.16.0.5", LAN_HOST_IP, "100.64.0.5", "fd00::5")
"""A LAN, a carrier's or VPN's shared space, an IPv6 ULA."""

HOST_ADDRESSES = (LOCALHOST, "0.0.0.0", "169.254.169.254", "::1", "fe80::1", "::ffff:127.0.0.1")
"""The host itself: loopback, the unspecified address, link-local with cloud metadata."""

SECOND_LOOPBACK = "127.0.0.2"
"""A second address servers can bind on, to stand in for a remote host."""
