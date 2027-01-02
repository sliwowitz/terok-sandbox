# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Image-selected identity and nested storage semantics without a container runtime."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
from terok_util import GuestIdentity

from terok_sandbox import RunSpec, Sandbox, Sharing, VolumeSpec, validate_host_mount_target
from terok_sandbox.runtime.podman import PodmanContainer, PodmanRuntime
from tests.constants import MOCK_BASE

GUEST = GuestIdentity("builder", "/srv/build", 2301, 3402)
TARGET = f"{GUEST.home}/profile"
GUEST_ENV = {
    "TEROK_GUEST_USER": GUEST.name,
    "TEROK_GUEST_HOME": GUEST.home,
    "TEROK_GUEST_UID": str(GUEST.uid),
    "TEROK_GUEST_GID": str(GUEST.gid),
}


def _spec(**overrides) -> RunSpec:
    """A minimal task whose account differs from its bootstrap process."""
    return RunSpec(
        **(
            {
                "container_name": "guest-task",
                "image": "guest-image",
                "guest": GUEST,
                "env": {},
                "volumes": (),
                "task_dir": MOCK_BASE / "guest-task",
                "command": ("bash",),
            }
            | overrides
        )
    )


@pytest.mark.parametrize("bootstrap_root", [False, True])
def test_launch_maps_guest_and_selects_process_separately(bootstrap_root: bool) -> None:
    """Root setup never changes the host-to-agent mapping or recorded account."""
    with (
        patch.object(Sandbox, "pre_start_args", return_value=[]),
        patch("terok_sandbox.sandbox.podman_userns_args", return_value=[]) as mapping,
    ):
        argv = Sandbox()._build_cmd(_spec(bootstrap_root=bootstrap_root))
    mapping.assert_called_once_with(guest=GUEST)
    assert argv[argv.index("--user") + 1] == ("0:0" if bootstrap_root else "2301:3402")
    assert f"HOME={GUEST.home}" in argv
    assert all(f"{key}={value}" in argv for key, value in GUEST_ENV.items())


@pytest.mark.parametrize("args", [("--user", "root"), ("--user=42",), ("-u42",), ("-u", "42")])
def test_freeform_process_user_cannot_disagree(args: tuple[str, ...]) -> None:
    """Only the typed guest/bootstrap choice owns process identity."""
    with pytest.raises(ValueError, match="bootstrap_root"):
        Sandbox()._build_cmd(_spec(extra_args=args))


def test_conflicting_home_is_rejected() -> None:
    """Changing HOME alone cannot silently redirect native state."""
    with patch.object(Sandbox, "pre_start_args", return_value=[]):
        with pytest.raises(ValueError, match="identity environment"):
            Sandbox()._build_cmd(_spec(env={"HOME": "/wrong-home"}))


@pytest.mark.parametrize("read_only,suffix", [(False, ""), (True, ":ro")])
def test_operator_bind_can_leave_selinux_labels_alone(read_only: bool, suffix: str) -> None:
    """No relabeling is a first-class choice, independent of read-only access."""
    source = MOCK_BASE / "operator-data"
    volume = VolumeSpec(source, TARGET, sharing=Sharing.NONE, read_only=read_only)
    assert volume.to_mount_arg() == f"{source}:{TARGET}{suffix}"


@pytest.mark.parametrize(
    "destination",
    [
        "/",
        "/run",
        "/run/terok/vault/child",
        "/usr/local/share",
        "/usr/local/share/terok-sandbox/bridges/child",
    ],
)
def test_operator_bind_cannot_cover_runtime_channels(destination: str) -> None:
    """Both covering ancestors and descendants collide with runtime-owned paths."""
    with pytest.raises(ValueError, match="managed"):
        validate_host_mount_target(destination)


@pytest.mark.parametrize("destination", ["/workspace", "/run/terok-other", TARGET])
def test_operator_bind_checks_complete_path_components(destination: str) -> None:
    """Prefix-like directory names do not collide with runtime channels."""
    validate_host_mount_target(destination)


@pytest.mark.parametrize(
    "destination", ["relative", "//run", "/run/../run", "/run/./terok", "/a:b"]
)
def test_operator_bind_rejects_ambiguous_destinations(destination: str) -> None:
    """Normalization cannot provide another spelling of a reserved subtree."""
    with pytest.raises(ValueError, match="normalized absolute"):
        validate_host_mount_target(destination)


@pytest.mark.parametrize("child_kind", ["empty", "missing", "live"])
@pytest.mark.parametrize("child_first", [False, True])
def test_sealed_parent_excludes_every_covered_child(
    tmp_path: Path, child_kind: str, child_first: bool
) -> None:
    """A private/empty/absent child must not reveal the parent's hidden contents."""
    parent = tmp_path / "parent"
    (parent / "hidden").mkdir(parents=True)
    sentinel = parent / "hidden" / "must-not-copy"
    sentinel.write_text("hidden parent state")
    (parent / "visible").write_text("visible state")
    child = tmp_path / "child"
    if child_kind != "missing":
        child.mkdir()
    volumes = (
        VolumeSpec(parent, TARGET),
        VolumeSpec(child, f"{TARGET}/hidden", live=child_kind == "live"),
    )
    if child_first:
        volumes = tuple(reversed(volumes))
    captured: list[tarfile.TarInfo] = []

    def capture(argv, *, input=None, stdin=None, **_kwargs) -> None:
        """Read the actual archives while their temporary file is still open."""
        assert "--archive=false" in argv
        data = input if input is not None else stdin.read()
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            captured.extend(archive.getmembers())

    with (
        patch.object(Sandbox, "create"),
        patch.object(Sandbox, "start"),
        patch.object(Sandbox, "_exec_podman", side_effect=capture),
    ):
        Sandbox().run(_spec(sealed=True, bootstrap_root=True, volumes=volumes))
    assert not any(entry.name.endswith("must-not-copy") for entry in captured)
    assert any(entry.name.endswith("visible") for entry in captured)
    assert all((entry.uid, entry.gid) == (GUEST.uid, GUEST.gid) for entry in captured)
    assert sentinel.read_text() == "hidden parent state"


def test_sealed_copy_cannot_write_into_a_live_parent(tmp_path: Path) -> None:
    """A copy is not a private overlay if its destination lies on a live host tree."""
    volumes = (VolumeSpec(tmp_path, TARGET, live=True), VolumeSpec(tmp_path, f"{TARGET}/private"))
    with patch.object(Sandbox, "create") as create:
        with pytest.raises(ValueError, match="beneath a live"):
            Sandbox().run(_spec(sealed=True, volumes=volumes))
    create.assert_not_called()


@pytest.mark.parametrize("mode", ["exec", "stdio", "login"])
def test_attached_processes_use_guest_not_bootstrap_root(mode: str) -> None:
    """All attachment routes explicitly select the recorded numeric user and group."""
    runtime = PodmanRuntime()
    container = PodmanContainer("guest-task", runtime=runtime)
    proc = MagicMock()
    proc.wait.return_value = 0
    with (
        patch.object(PodmanContainer, "env", new_callable=PropertyMock, return_value=GUEST_ENV),
        patch("terok_sandbox.runtime.podman.run_captured") as capture,
        patch("terok_sandbox.runtime.podman.subprocess.Popen", return_value=proc) as popen,
        patch("terok_sandbox.runtime.podman._start_stdio_pumps", return_value=[]),
    ):
        if mode == "exec":
            runtime.exec(container, ["agent"])
            argv = capture.call_args.args[0]
        elif mode == "stdio":
            runtime.exec_stdio(container, ["agent"], stdin=io.BytesIO(), stdout=io.BytesIO())
            argv = popen.call_args.args[0]
        else:
            argv = container.login_command(command=("bash",))
    assert argv[argv.index("--user") + 1] == "2301:3402"
