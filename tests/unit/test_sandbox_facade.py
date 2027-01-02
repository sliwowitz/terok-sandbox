# SPDX-FileCopyrightText: 2026 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Sandbox facade class."""

from __future__ import annotations

import dataclasses
import json
import shutil
import stat
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, call, patch

import pytest

from terok_sandbox import BrokerContext, GpuConfigError, SandboxConfig
from terok_sandbox.launch import PerContainerResources, write_sidecar
from terok_sandbox.runtime import ContainerInspection, ContainerRemoveResult
from terok_sandbox.runtime.gpu import check_gpu_error
from terok_sandbox.runtime.podman import redact_env_args, unshielded_network_args
from terok_sandbox.sandbox import (
    READY_MARKER,
    LifecycleHooks,
    RunSpec,
    Sandbox,
    Sharing,
    VolumeSpec,
)
from terok_sandbox.supervisor.sidecar import (
    _LOCK_NAME as SIDECAR_LOCK_NAME,
    load_sidecar,
    wired_services,
)
from tests.constants import (
    CONTAINER_HOSTNAME,
    DOCKER_HOSTNAME,
    DRIFTED_SERVICE_PORTS,
    FAKE_CONTAINER_ID,
    FAKE_SERVICE_PORTS,
    MISSING_PODMAN_INIT,
    MOCK_BASE,
    MOCK_TASK_DIR,
    PASTA_HOST_LOOPBACK,
    SLIRP_GATEWAY,
)

if TYPE_CHECKING:
    from terok_sandbox import ClearanceMode
    from terok_sandbox.config_schema import ServicesMode

MOCK_HOST_DIR = MOCK_BASE / "host-dir"
SEALED_CONFIG_TARGET = "/home/dev/.config/agent"


def _make_spec(**overrides) -> RunSpec:
    """Build a RunSpec with sensible defaults, overridden by **overrides."""
    defaults: dict = {
        "container_name": "test-ctr",
        "image": "alpine:latest",
        "env": {"A": "1"},
        "volumes": (VolumeSpec(MOCK_HOST_DIR, "/ctr"),),
        "command": ("bash",),
        "task_dir": MOCK_TASK_DIR,
    }
    defaults.update(overrides)
    return RunSpec(**defaults)


@pytest.mark.parametrize("verb", ["run", "create"])
@pytest.mark.parametrize("aslr_control", [False, True])
@pytest.mark.parametrize("perf", [False, True])
@pytest.mark.parametrize("runtime", [None, "crun"])
def test_seccomp_wiring(
    tmp_path: Path, verb: str, aslr_control: bool, perf: bool, runtime: str | None
) -> None:
    """Both creation paths combine requested grants without changing caps or NNP."""
    cfg = SandboxConfig(state_dir=tmp_path, aslr_control=aslr_control)
    security_args = ["--security-opt", f"seccomp={tmp_path / 'profile.json'}"]
    with (
        patch("terok_sandbox.sandbox.seccomp_args", return_value=security_args) as profile,
        patch("terok_sandbox.sandbox.Sandbox.pre_start_args", return_value=[]),
    ):
        sandbox = Sandbox(cfg)
        caps = ("perfmon",) if perf else ()
        cmd = sandbox._build_cmd(_make_spec(unrestricted=False, caps=caps, runtime=runtime), verb)
    if aslr_control or perf:
        profile.assert_called_once_with(
            sandbox.task_state_dir("test-ctr"),
            aslr_control=aslr_control,
            perf=perf,
            runtime=runtime,
        )
        assert security_args[1] in cmd
    else:
        profile.assert_not_called()
        assert not any(arg.startswith("seccomp=") for arg in cmd)
        assert not sandbox.task_state_dir("test-ctr").exists()
    assert "no-new-privileges" in cmd
    if perf:
        assert cmd[cmd.index("--cap-add") + 1] == "perfmon"
    else:
        assert "--cap-add" not in cmd


@pytest.mark.parametrize("verb", ["run", "create"])
@pytest.mark.parametrize(("aslr_control", "perf"), [(True, False), (False, True), (True, True)])
def test_seccomp_rejects_krun(tmp_path: Path, verb: str, aslr_control: bool, perf: bool) -> None:
    """A host filter cannot grant syscalls inside a microVM guest."""
    sandbox = Sandbox(SandboxConfig(state_dir=tmp_path / "state", aslr_control=aslr_control))
    spec = _make_spec(runtime="krun", caps=("perfmon",) if perf else ())
    existing_paths = set(tmp_path.rglob("*"))
    with (
        patch("terok_sandbox.sandbox.seccomp_args") as profile,
        patch("terok_sandbox.sandbox.Sandbox.pre_start_args") as shield,
        patch("subprocess.run") as probe,
    ):
        with pytest.raises(SystemExit, match="not supported.*krun"):
            sandbox._build_cmd(spec, verb)
    profile.assert_not_called()
    shield.assert_not_called()
    probe.assert_not_called()
    assert set(tmp_path.rglob("*")) == existing_paths


@pytest.mark.parametrize("verb", ["run", "create"])
@pytest.mark.parametrize(("aslr_control", "perf"), [(True, False), (False, True), (True, True)])
def test_seccomp_rejects_default_krun(
    tmp_path: Path, verb: str, aslr_control: bool, perf: bool
) -> None:
    """A host-default microVM runtime fails before profile writes or shield setup."""
    baseline = tmp_path / "host-profile.json"
    baseline.write_text('{"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}')
    sandbox = Sandbox(SandboxConfig(state_dir=tmp_path / "state", aslr_control=aslr_control))
    spec = _make_spec(caps=("perfmon",) if perf else ())
    existing_paths = set(tmp_path.rglob("*"))
    with (
        patch("subprocess.run", return_value=MagicMock(stdout=f"krun\n{baseline}\n")) as probe,
        patch("terok_sandbox.sandbox.Sandbox.pre_start_args") as shield,
        pytest.raises(SystemExit, match="not supported.*krun"),
    ):
        sandbox._build_cmd(spec, verb)
    probe.assert_called_once()
    assert probe.call_args.args[0][:3] == ["podman", "info", "--format"]
    shield.assert_not_called()
    assert set(tmp_path.rglob("*")) == existing_paths


@pytest.mark.parametrize("verb", ["run", "create"])
@pytest.mark.parametrize(("aslr_control", "perf"), [(True, False), (False, True), (True, True)])
def test_seccomp_discovers_explicit_crun(
    tmp_path: Path, verb: str, aslr_control: bool, perf: bool
) -> None:
    """Discovery and launch use the same explicit runtime rather than the host default."""
    baseline = tmp_path / "host-profile.json"
    baseline.write_text('{"defaultAction": "SCMP_ACT_ERRNO", "syscalls": []}')
    sandbox = Sandbox(SandboxConfig(state_dir=tmp_path / "state", aslr_control=aslr_control))
    spec = _make_spec(runtime="crun", caps=("perfmon",) if perf else ())
    with (
        patch("subprocess.run", return_value=MagicMock(stdout=f"crun\n{baseline}\n")) as probe,
        patch("terok_sandbox.sandbox.Sandbox.pre_start_args", return_value=[]),
    ):
        cmd = sandbox._build_cmd(spec, verb)
    probe.assert_called_once()
    assert probe.call_args.args[0][:4] == ["podman", "--runtime", "crun", "info"]
    assert cmd[cmd.index("--runtime") + 1] == "crun"
    profile_path = sandbox.task_state_dir("test-ctr") / "seccomp.json"
    assert profile_path.is_file()
    assert f"seccomp={profile_path}" in cmd


@pytest.mark.parametrize("verb", ["run", "create"])
@pytest.mark.parametrize(("aslr_control", "perf"), [(True, False), (False, True), (True, True)])
@pytest.mark.parametrize("name", ["", ".", "..", "../escape", "a/b", "a\\b", "a\0b", "absolute"])
def test_seccomp_rejects_unsafe_names(
    tmp_path: Path, verb: str, aslr_control: bool, perf: bool, name: str
) -> None:
    """Unsafe names cannot discover or write profiles or start shield setup."""
    if name == "absolute":
        name = str(tmp_path / "escape")
    sandbox = Sandbox(SandboxConfig(state_dir=tmp_path / "state", aslr_control=aslr_control))
    spec = _make_spec(container_name=name, caps=("perfmon",) if perf else ())
    existing_paths = set(tmp_path.rglob("*"))
    with (
        patch("terok_sandbox.runtime.seccomp.default_seccomp_profile") as discover,
        patch("terok_sandbox.sandbox.Sandbox.pre_start_args") as shield,
        patch("subprocess.run") as probe,
        pytest.raises(ValueError, match="unsafe container name"),
    ):
        sandbox._build_cmd(spec, verb)
    discover.assert_not_called()
    shield.assert_not_called()
    probe.assert_not_called()
    assert set(tmp_path.rglob("*")) == existing_paths


@pytest.mark.parametrize("verb", ["run", "create"])
@pytest.mark.parametrize("aslr_control", [False, True])
@pytest.mark.parametrize("caps", [("sys_admin",), ("perfmon", "sys_admin")])
def test_seccomp_rejects_invalid_caps_before_setup(
    tmp_path: Path, verb: str, aslr_control: bool, caps: tuple[str, ...]
) -> None:
    """Invalid capabilities cannot create profiles or start shield setup."""
    sandbox = Sandbox(SandboxConfig(state_dir=tmp_path / "state", aslr_control=aslr_control))
    spec = _make_spec(caps=caps)
    existing_paths = set(tmp_path.rglob("*"))
    with (
        patch("terok_sandbox.runtime.seccomp.default_seccomp_profile") as discover,
        patch("terok_sandbox.sandbox.Sandbox.pre_start_args") as shield,
        patch("subprocess.run") as probe,
        pytest.raises(ValueError, match="sys_admin.*not in allowlist"),
    ):
        sandbox._build_cmd(spec, verb)
    discover.assert_not_called()
    shield.assert_not_called()
    probe.assert_not_called()
    assert set(tmp_path.rglob("*")) == existing_paths


class TestRunSpec:
    """Verify RunSpec dataclass."""

    def test_frozen(self) -> None:
        spec = _make_spec()
        assert spec.container_name == "test-ctr"
        assert spec.gpus is None
        assert spec.extra_args == ()

    def test_positional_construction_is_refused(self) -> None:
        """kw_only: a new field can never silently re-bind a positional argument."""
        with pytest.raises(TypeError):
            RunSpec("test-ctr", "alpine:latest")  # type: ignore[misc]

    def test_security_defaults(self) -> None:
        """New security fields default to permissive-but-safe values."""
        spec = _make_spec()
        assert spec.unrestricted is True

    def test_egress_projection_defaults_empty(self) -> None:
        """The generated-tier fields default to empty tuples (no projection)."""
        spec = _make_spec()
        assert spec.security_deny == ()
        assert spec.provider_allow == ()
        assert spec.project_allow == ()
        assert spec.override == ()

    def test_egress_projection_carries_through(self) -> None:
        """Every generated tier survives the frozen dataclass round-trip."""
        spec = _make_spec(
            security_deny=("blocked.example",),
            relay_only=("api.anthropic.com",),
            relay_hosts=("api.anthropic.com",),
            interception="off",
            provider_allow=("telemetry.example",),
            project_allow=("github.com",),
            override=("api.foo.com",),
        )
        assert spec.security_deny == ("blocked.example",)
        assert spec.relay_only == ("api.anthropic.com",)
        assert spec.project_allow == ("github.com",)
        assert spec.override == ("api.foo.com",)
        assert spec.provider_allow == ("telemetry.example",)

    def test_restricted_mode(self) -> None:
        """Restricted spec carries through the frozen dataclass."""
        spec = _make_spec(unrestricted=False)
        assert spec.unrestricted is False

    def test_resource_limits_default_none(self) -> None:
        """Memory and CPU limits default to None (unlimited)."""
        spec = _make_spec()
        assert spec.memory is None
        assert spec.cpus is None

    def test_resource_limits_carry_through(self) -> None:
        """Explicit limits survive the frozen dataclass round-trip."""
        spec = _make_spec(memory="4g", cpus="2.0")
        assert spec.memory == "4g"
        assert spec.cpus == "2.0"

    def test_runtime_defaults_none(self) -> None:
        """``runtime`` defaults to None (inherits Podman's configured default)."""
        assert _make_spec().runtime is None

    def test_runtime_carries_through(self) -> None:
        """Explicit runtime survives the frozen dataclass round-trip."""
        assert _make_spec(runtime="krun").runtime == "krun"

    def test_annotations_default_empty(self) -> None:
        """``annotations`` defaults to an empty mapping."""
        assert dict(_make_spec().annotations) == {}

    def test_annotations_carry_through(self) -> None:
        """Explicit annotations survive the frozen dataclass round-trip."""
        from types import MappingProxyType

        spec = _make_spec(
            annotations=MappingProxyType({"dossier.meta_path": "/var/lib/terok/tasks/t1.json"})
        )
        assert spec.annotations["dossier.meta_path"] == "/var/lib/terok/tasks/t1.json"

    def test_annotations_mutable_input_is_detached(self) -> None:
        """A caller's mutable dict can't mutate the spec after construction.

        ``MappingProxyType`` is the public type but callers may legitimately
        pass a plain dict (Pydantic / JSON-load / tests).  The post-init
        snapshot keeps the frozen guarantee intact.
        """
        from types import MappingProxyType

        live: dict[str, str] = {"k": "v1"}
        spec = _make_spec(annotations=live)  # plain dict accepted
        live["k"] = "v2"  # caller-side mutation
        live["new"] = "x"
        assert spec.annotations["k"] == "v1"
        assert "new" not in spec.annotations
        assert isinstance(spec.annotations, MappingProxyType)


class TestReadyMarker:
    """Verify READY_MARKER constant."""

    def test_matches_init_script_output(self) -> None:
        assert "init complete" in READY_MARKER


class TestSandbox:
    """Verify Sandbox facade delegates correctly."""

    def test_default_config(self) -> None:
        s = Sandbox()
        assert s.config is not None

    def test_custom_config(self) -> None:
        from terok_sandbox.config import SandboxConfig

        cfg = SandboxConfig()
        s = Sandbox(config=cfg)
        assert s.config is cfg

    def test_gate_url(self) -> None:
        s = Sandbox()
        base = s.config.gate_base_path
        repo = base / "my-project"
        url = s.gate_url(repo, "tok123")
        assert "tok123@" in url
        assert "my-project" in url
        assert url.startswith("http://")

    def test_mint_gate_token(self) -> None:
        s = Sandbox()
        token = s.mint_gate_token()
        assert token.startswith("terok-g-")

    def test_shield_down_delegates(self) -> None:
        with patch("terok_sandbox.integrations.shield.ShieldManager") as Mgr:
            s = Sandbox()
            s.shield_down("ctr", "ctr-uuid", MOCK_TASK_DIR)
            Mgr.assert_called_once_with(MOCK_TASK_DIR, s.config)
            Mgr.return_value.down.assert_called_once_with("ctr", "ctr-uuid")

    def test_pre_start_args_delegates(self) -> None:
        from terok_shield import ShieldRuntime

        with patch("terok_sandbox.integrations.shield.ShieldManager") as Mgr:
            Mgr.return_value.pre_start.return_value = ["--hook"]
            s = Sandbox()
            result = s.pre_start_args("ctr", MOCK_TASK_DIR)
            assert result == ["--hook"]
            Mgr.assert_called_once_with(
                MOCK_TASK_DIR,
                s.config,
                runtime=ShieldRuntime.DEFAULT,
                loopback_ports_override=None,
            )
            Mgr.return_value.pre_start.assert_called_once_with(
                "ctr",
                security_deny=(),
                relay_only=(),
                relay_hosts=(),
                interception="off",
                provider_allow=(),
                project_allow=(),
                override=(),
            )

    def test_pre_start_args_threads_egress_projection(self) -> None:
        """Every generated tier reaches ShieldManager.pre_start verbatim."""
        with patch("terok_sandbox.integrations.shield.ShieldManager") as Mgr:
            Mgr.return_value.pre_start.return_value = ["--hook"]
            s = Sandbox()
            s.pre_start_args(
                "ctr",
                MOCK_TASK_DIR,
                security_deny=("blocked.example",),
                relay_only=("api.anthropic.com", "api.openai.com"),
                relay_hosts=("api.anthropic.com", "api.openai.com"),
                interception="off",
                provider_allow=("telemetry.example",),
                project_allow=("github.com",),
                override=("api.foo.com",),
            )
            Mgr.return_value.pre_start.assert_called_once_with(
                "ctr",
                security_deny=("blocked.example",),
                relay_only=("api.anthropic.com", "api.openai.com"),
                relay_hosts=("api.anthropic.com", "api.openai.com"),
                interception="off",
                provider_allow=("telemetry.example",),
                project_allow=("github.com",),
                override=("api.foo.com",),
            )

    def test_shield_refresh_delegates(self) -> None:
        """shield_refresh maps the runtime and threads every tier to ShieldManager.refresh."""
        from terok_shield import ShieldRuntime

        with patch("terok_sandbox.integrations.shield.ShieldManager") as Mgr:
            s = Sandbox()
            s.shield_refresh(
                "ctr",
                MOCK_TASK_DIR,
                runtime="krun",
                security_deny=("blocked.example",),
                relay_only=("api.anthropic.com",),
                relay_hosts=("api.anthropic.com",),
                provider_allow=("telemetry.example",),
                project_allow=("github.com",),
                override=("api.foo.com",),
            )
            Mgr.assert_called_once_with(
                MOCK_TASK_DIR,
                s.config,
                runtime=ShieldRuntime.KRUN,
            )
            Mgr.return_value.refresh.assert_called_once_with(
                "ctr",
                security_deny=("blocked.example",),
                relay_only=("api.anthropic.com",),
                relay_hosts=(),
                interception="off",
                provider_allow=("telemetry.example",),
                project_allow=("github.com",),
                override=("api.foo.com",),
            )

    def test_shield_reload_delegates_and_returns_the_posture(self) -> None:
        """shield_reload maps the runtime, threads every tier and hands back ShieldManager.reload's answer."""
        from terok_shield import ShieldRuntime, ShieldState

        with patch("terok_sandbox.integrations.shield.ShieldManager") as Mgr:
            Mgr.return_value.reload.return_value = ShieldState.UP
            s = Sandbox()
            held = s.shield_reload(
                "ctr",
                MOCK_TASK_DIR,
                runtime="krun",
                security_deny=("blocked.example",),
                relay_only=("api.anthropic.com",),
                relay_hosts=("api.anthropic.com",),
                provider_allow=("telemetry.example",),
                project_allow=("github.com",),
                override=("api.foo.com",),
            )
            assert held is ShieldState.UP
            Mgr.assert_called_once_with(
                MOCK_TASK_DIR,
                s.config,
                runtime=ShieldRuntime.KRUN,
            )
            Mgr.return_value.reload.assert_called_once_with(
                "ctr",
                security_deny=("blocked.example",),
                relay_only=("api.anthropic.com",),
                relay_hosts=(),
                interception="off",
                provider_allow=("telemetry.example",),
                project_allow=("github.com",),
                override=("api.foo.com",),
            )

    def test_build_cmd_threads_projection_from_runspec(self) -> None:
        """A RunSpec's egress projection reaches pre_start_args during command assembly."""
        spec = _make_spec(
            security_deny=("blocked.example",),
            relay_only=("api.anthropic.com",),
            relay_hosts=("api.anthropic.com",),
            interception="off",
            provider_allow=("telemetry.example",),
            project_allow=("github.com",),
            override=("api.foo.com",),
        )
        s = Sandbox()
        with patch.object(Sandbox, "pre_start_args", return_value=["--hook"]) as psa:
            cmd = s._build_cmd(spec)
        assert "--hook" in cmd
        _, kwargs = psa.call_args
        # All four tiers, not just the roster-derived pair: dropping either
        # authored tier on the way to pre_start_args is the same defect.
        assert kwargs["security_deny"] == ("blocked.example",)
        assert kwargs["relay_only"] == ("api.anthropic.com",)
        assert kwargs["provider_allow"] == ("telemetry.example",)
        assert kwargs["project_allow"] == ("github.com",)
        assert kwargs["override"] == ("api.foo.com",)

    def test_pre_start_args_maps_krun_runtime_to_shield_enum(self) -> None:
        """``runtime="krun"`` flows through as ``ShieldRuntime.KRUN``."""
        from terok_shield import ShieldRuntime

        with patch("terok_sandbox.integrations.shield.ShieldManager") as Mgr:
            Mgr.return_value.pre_start.return_value = ["--hook"]
            s = Sandbox()
            s.pre_start_args("ctr", MOCK_TASK_DIR, runtime="krun")
            Mgr.assert_called_once_with(
                MOCK_TASK_DIR,
                s.config,
                runtime=ShieldRuntime.KRUN,
                loopback_ports_override=None,
            )

    def test_stop_halts_containers_and_keeps_them(self) -> None:
        """``Sandbox.stop`` stops every named container and removes nothing."""
        s = Sandbox()
        handles = {"c1": MagicMock(), "c2": MagicMock()}
        with (
            patch.object(s.runtime, "container", side_effect=handles.get) as container,
            patch.object(s.runtime, "force_remove") as remove,
        ):
            s.stop(["c1", "c2"], timeout=5)

        assert container.call_args_list == [call("c1"), call("c2")]
        for handle in handles.values():
            handle.stop.assert_called_once_with(timeout=5)
        remove.assert_not_called()

    def test_rm_force_removes_containers(self) -> None:
        """``Sandbox.rm`` wraps names in container handles and force-removes."""
        s = Sandbox()
        results = [
            ContainerRemoveResult(name="c1", removed=True),
            ContainerRemoveResult(name="c2", removed=False, error="in use"),
        ]
        with patch.object(s.runtime, "force_remove", return_value=results) as remove:
            assert s.rm(["c1", "c2"]) == results

        handles = remove.call_args[0][0]
        assert [c.name for c in handles] == ["c1", "c2"]

    def test_start_ensures_runtime_dir_then_delegates(self) -> None:
        """``Sandbox.start`` rebuilds the /run/terok bind source before starting.

        The dir lives on the reboot-wiped runtime tmpfs and the supervisor
        removes it on every stop, so a restart must recreate it or
        ``podman start`` fails on the missing mount source.  Orchestrators
        call this one method and stay ignorant of the precondition.
        """
        s = Sandbox()
        run_dir = s.config.container_runtime_dir("ctr")
        assert not run_dir.exists()

        with patch.object(s.runtime, "container") as container:
            s.start("ctr")

        assert run_dir.is_dir()
        assert (run_dir.stat().st_mode & 0o777) == 0o700
        assert container.call_args_list == [call("ctr"), call("ctr")]
        container.return_value.inspect.assert_called_once_with()
        container.return_value.start.assert_called_once_with()

    def test_stream_logs_uses_ready_marker(self) -> None:
        """``Sandbox.stream_logs`` delegates to the container's stream_initial_logs."""
        from terok_sandbox.runtime.podman import PodmanContainer

        with patch.object(PodmanContainer, "stream_initial_logs", return_value=True) as mock:
            result = Sandbox().stream_logs("ctr", timeout=30.0)
            assert result is True
            check_fn = mock.call_args[0][0]
            assert check_fn(">> init complete")
            assert not check_fn("still waiting")

    def test_run_builds_podman_command(self) -> None:
        """Sandbox.run() assembles and executes a podman run command."""
        with (
            patch("subprocess.run") as mock_run,
            patch("terok_sandbox.sandbox.shlex"),
            patch("builtins.print"),
            patch(
                "terok_sandbox.integrations.shield.ShieldManager.pre_start",
                return_value=["--annotation", "test=1"],
            ),
        ):
            s = Sandbox()
            spec = _make_spec()
            s.run(spec)

        mock_run.assert_called_once()
        cmd = mock_run.call_args[0][0]
        assert cmd[:3] == ["podman", "run", "-d"]
        assert "--name" in cmd
        assert "test-ctr" in cmd
        assert "-v" in cmd
        assert "-e" in cmd
        assert "alpine:latest" in cmd

    @pytest.mark.parametrize("verb", ["run", "create"])
    def test_gate_remote_reaches_only_podman(
        self, verb: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Neither the launch log nor a failure without stderr exposes the gate token."""
        sandbox = Sandbox()
        token = "terok-g-test"
        url = sandbox.gate_url(sandbox.config.gate_base_path / "demo.git", token)

        def fail(cmd: list[str], **kwargs) -> None:
            assert f"GATE_REMOTE_URL={url}" in cmd
            raise subprocess.CalledProcessError(125, cmd)

        with (
            patch("subprocess.run", side_effect=fail),
            patch.object(sandbox, "pre_start_args", return_value=[]),
            pytest.raises(SystemExit) as caught,
        ):
            getattr(sandbox, verb)(_make_spec(env={"GATE_REMOTE_URL": url}))

        log = capsys.readouterr().out
        assert "GATE_REMOTE_URL=<redacted>" in log
        assert token not in log
        assert token not in str(caught.value)
        assert token not in str(caught.value.__cause__)

    def test_run_retains_container_by_default(self) -> None:
        """Without ephemeral, the assembled command carries no --rm."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec())

        assert "--rm" not in mock_run.call_args[0][0]

    def test_run_ephemeral_adds_rm_flag(self) -> None:
        """spec.ephemeral flows through as podman --rm."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec(ephemeral=True))

        assert "--rm" in mock_run.call_args[0][0]

    @pytest.mark.parametrize("verb", ["run", "create"])
    def test_launch_requests_podman_owned_init(self, verb: str) -> None:
        """Podman resolves its helper; sandbox does not guess host paths."""
        with (
            patch("subprocess.run") as mock_run,
            patch("terok_sandbox.sandbox.warn_user") as warn,
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            getattr(Sandbox(), verb)(_make_spec())

        mock_run.assert_called_once()
        assert "--init" in mock_run.call_args[0][0]
        warn.assert_not_called()

    @pytest.mark.parametrize("verb", ["run", "create"])
    def test_missing_init_warns_and_retries_only_the_command(
        self, verb: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Fallback changes only the owned flag, not hooks or payload arguments."""
        missing = subprocess.CalledProcessError(125, "podman", stderr=MISSING_PODMAN_INIT)
        hooks = LifecycleHooks(pre_start=MagicMock(), post_start=MagicMock())
        with (
            patch("subprocess.run", side_effect=[missing, MagicMock()]) as mock_run,
            patch(
                "terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]
            ) as prepare,
        ):
            getattr(Sandbox(), verb)(
                _make_spec(command=("echo", "--init"), extra_args=("--publish", "8080:80")),
                hooks=hooks,
            )

        first, retry = (c.args[0] for c in mock_run.call_args_list)
        expected = first.copy()
        expected[expected.index("--init")] = "--init=false"
        assert retry == expected
        assert retry[-1] == "--init"
        prepare.assert_called_once()
        hooks.pre_start.assert_called_once()
        assert hooks.post_start.call_count == (verb == "run")
        warning = capsys.readouterr().err
        assert warning.count("continuing without init") == 1
        assert "catatonit" in warning
        assert "shutdown" in warning

    @pytest.mark.parametrize(
        "extra_args",
        [
            ("--init",),
            ("--init=false",),
            ("--init-path", str(MOCK_BASE / "catatonit")),
            (f"--init-path={MOCK_BASE / 'catatonit'}",),
            ("--pod", "new:test"),
            ("--pod=existing",),
            ("--pod-id-file", str(MOCK_BASE / "pod")),
            (f"--pod-id-file={MOCK_BASE / 'pod'}",),
            ("--replace",),
            ("--replace=false",),
            ("--detach=false",),
            ("--detach",),
            ("-d=false",),
            ("-itd=false",),
        ],
    )
    def test_init_fallback_does_not_replay_caller_lifecycle_flags(self, extra_args) -> None:
        """Do not override explicit init choices or repeat pod/replacement effects."""
        missing = subprocess.CalledProcessError(125, "podman", stderr=MISSING_PODMAN_INIT)
        with (
            patch("subprocess.run", side_effect=missing) as mock_run,
            patch("terok_sandbox.sandbox.warn_user") as warn,
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(SystemExit, match="lookup init binary"),
        ):
            Sandbox().run(_make_spec(extra_args=extra_args))
        mock_run.assert_called_once()
        warn.assert_not_called()

    def test_failed_init_fallback_is_not_retried(self) -> None:
        """A second failure propagates with the normal launch error contract."""
        missing = subprocess.CalledProcessError(125, "podman", stderr=MISSING_PODMAN_INIT)
        with (
            patch("subprocess.run", side_effect=missing) as mock_run,
            patch("terok_sandbox.sandbox.warn_user") as warn,
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(SystemExit, match="lookup init binary"),
        ):
            Sandbox().run(_make_spec())
        assert mock_run.call_count == 2
        warn.assert_called_once()

    @pytest.mark.parametrize(
        ("code", "stderr"),
        [
            (1, MISSING_PODMAN_INIT),
            (125, b"Error: image not found"),
            (125, b"Error: OCI hook failed: " + MISSING_PODMAN_INIT),
            (125, b"Error: OCI hook failed:\n" + MISSING_PODMAN_INIT),
            (
                125,
                f"Error: container-init binary not found on the host: stat {MOCK_BASE / 'init'}".encode(),
            ),
        ],
    )
    def test_other_launch_failures_never_disable_init(self, code: int, stderr: bytes) -> None:
        """No init downgrade for explicit configuration errors or generic failures."""
        failure = subprocess.CalledProcessError(code, "podman", stderr=stderr)
        with (
            patch("subprocess.run", side_effect=failure) as mock_run,
            patch("terok_sandbox.sandbox.warn_user") as warn,
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(SystemExit) as caught,
        ):
            Sandbox().run(_make_spec())
        assert caught.value.__cause__ is failure
        mock_run.assert_called_once()
        warn.assert_not_called()

    def test_non_launch_command_never_retries_for_init(self) -> None:
        """The shared subprocess boundary also handles commands unrelated to init."""
        missing = subprocess.CalledProcessError(125, "podman", stderr=MISSING_PODMAN_INIT)
        with (
            patch("subprocess.run", side_effect=missing) as mock_run,
            pytest.raises(SystemExit, match="lookup init binary"),
        ):
            Sandbox()._exec_podman(["podman", "cp", "-", "ctr:/"], input=b"archive")
        mock_run.assert_called_once()

    def test_run_omits_hostname_by_default(self) -> None:
        """Without an explicit hostname, --hostname is absent (podman picks one)."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec())

        cmd = mock_run.call_args[0][0]
        assert "--hostname" not in cmd

    def test_run_passes_hostname_when_set(self) -> None:
        """spec.hostname flows through as --hostname <value>."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec(hostname="myproj-cli-k3v8h"))

        cmd = mock_run.call_args[0][0]
        assert "--hostname" in cmd
        assert cmd[cmd.index("--hostname") + 1] == "myproj-cli-k3v8h"

    def test_run_omits_runtime_flag_by_default(self) -> None:
        """Without spec.runtime, --runtime is absent (inherits Podman's configured default)."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec())

        assert "--runtime" not in mock_run.call_args[0][0]

    def test_run_emits_runtime_flag(self) -> None:
        """spec.runtime='krun' flows through as --runtime krun."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec(runtime="krun"))

        cmd = mock_run.call_args[0][0]
        assert "--runtime" in cmd
        assert cmd[cmd.index("--runtime") + 1] == "krun"

    def test_run_emits_annotations(self) -> None:
        """spec.annotations flow through as --annotation k=v entries."""
        from types import MappingProxyType

        annotations = MappingProxyType(
            {
                "dossier.meta_path": "/var/lib/terok/tasks/t1.json",
                "krun.cpus": "2",
            },
        )
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec(annotations=annotations))

        cmd = mock_run.call_args[0][0]
        # Each annotation produces a "--annotation k=v" pair.
        emitted = [cmd[i + 1] for i, t in enumerate(cmd) if t == "--annotation"]
        assert "dossier.meta_path=/var/lib/terok/tasks/t1.json" in emitted
        assert "krun.cpus=2" in emitted

    def test_run_rejects_unknown_runtime(self) -> None:
        """A runtime outside the allowlist never reaches the podman argv.

        Podman's ``--runtime`` accepts a path to a binary — a caller
        who controls [`RunSpec.runtime`][terok_sandbox.sandbox.RunSpec]
        with no allowlist could make podman execute an arbitrary host
        binary as part of container creation.  Refused names raise
        before ``podman`` is invoked.
        """
        from unittest.mock import patch

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(ValueError, match="not in allowlist"),
        ):
            Sandbox().run(_make_spec(runtime="evil"))
        mock_run.assert_not_called()

    def test_run_rejects_path_shaped_runtime(self) -> None:
        """A path-shaped ``--runtime`` value is the prime escalation vector."""
        from unittest.mock import patch

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(ValueError, match="paths and whitespace"),
        ):
            Sandbox().run(_make_spec(runtime="/tmp/evil-runtime"))  # noqa: S108
        mock_run.assert_not_called()

    def test_run_rejects_unknown_annotation_key(self) -> None:
        """Annotations are runtime control plane — unrecognised keys are rejected."""
        from types import MappingProxyType
        from unittest.mock import patch

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(ValueError, match="not in allowlist"),
        ):
            Sandbox().run(_make_spec(annotations=MappingProxyType({"evil.toggle": "1"})))
        mock_run.assert_not_called()

    def test_validate_runtime_rejects_non_string(self) -> None:
        """Defensive guard: the validator demands a real ``str``.

        Callers that bypass type-checked construction (Pydantic load
        with a bad schema, JSON hydration, future plugin) could pass
        ``None`` or an int.  Direct unit test on the validator so the
        defensive branch is covered without going through ``Sandbox.run``.
        """
        from terok_sandbox.sandbox import _validate_runtime

        with pytest.raises(ValueError, match="must be a string"):
            _validate_runtime(42)  # type: ignore[arg-type]

    def test_validate_runtime_rejects_whitespace_padded(self) -> None:
        """``\" krun \"`` is not a runtime name even though ``krun`` is.

        Separate from the path-shaped check so the whitespace branch is
        exercised independently of the ``/``/``\\`` rejection.
        """
        from terok_sandbox.sandbox import _validate_runtime

        with pytest.raises(ValueError, match="paths and whitespace"):
            _validate_runtime(" krun")
        with pytest.raises(ValueError, match="paths and whitespace"):
            _validate_runtime("krun\t")

    def test_validate_annotations_rejects_non_string_value(self) -> None:
        """Defensive guard: annotation values must be ``str``.

        Same rationale as ``_validate_runtime`` — non-CLI construction
        paths shouldn't be able to slip an int or ``None`` through.
        """
        from terok_sandbox.sandbox import _validate_annotations

        with pytest.raises(ValueError, match="must be a string"):
            _validate_annotations({"dossier.meta_path": 2})  # type: ignore[dict-item]

    def test_run_rejects_annotation_value_with_control_chars(self) -> None:
        """Control chars in an annotation value would split the --annotation argv."""
        from types import MappingProxyType
        from unittest.mock import patch

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
            pytest.raises(ValueError, match="control character"),
        ):
            Sandbox().run(
                _make_spec(
                    annotations=MappingProxyType(
                        {"dossier.meta_path": "/var/lib/t.json\ndossier.meta_path=/etc/shadow"}
                    )
                )
            )
        mock_run.assert_not_called()

    def test_run_restricted_adds_no_new_privileges(self) -> None:
        """Restricted spec adds --security-opt no-new-privileges."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            s = Sandbox()
            s.run(_make_spec(unrestricted=False))

        cmd = mock_run.call_args[0][0]
        assert "--security-opt" in cmd
        assert "no-new-privileges" in cmd

    def test_run_unrestricted_skips_no_new_privileges(self) -> None:
        """Unrestricted spec does not add --security-opt."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            s = Sandbox()
            s.run(_make_spec(unrestricted=True))

        cmd = mock_run.call_args[0][0]
        assert "no-new-privileges" not in " ".join(cmd)

    def test_run_disabled_shield_uses_unshielded_args(self) -> None:
        """The kill-switch path uses unshielded_network_args when cfg.shield_disabled is set."""
        from terok_sandbox.config import SandboxConfig

        cfg = SandboxConfig(shield_disabled=True)
        with (
            patch("subprocess.run"),
            patch("builtins.print"),
            patch(
                "terok_sandbox.sandbox.unshielded_network_args",
                return_value=["--network", "pasta:-T,9418"],
            ) as mock_unshielded,
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start") as mock_shield,
        ):
            s = Sandbox(config=cfg)
            s.run(_make_spec())

        mock_unshielded.assert_called_once()
        mock_shield.assert_not_called()

    @pytest.mark.parametrize("shield_disabled", [False, True])
    def test_hosts_file_reaches_podman(
        self, shield_disabled: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Shielded and unshielded launches both pass the configured base."""
        monkeypatch.setattr("terok_util.podman._podman_version", lambda: (5, 4))
        cfg = SandboxConfig(shield_disabled=shield_disabled, hosts_file="image")
        with (
            patch("terok_sandbox.sandbox.unshielded_network_args", return_value=[]),
            patch("terok_sandbox.sandbox.Sandbox.pre_start_args", return_value=[]),
        ):
            cmd = Sandbox(cfg)._build_cmd(_make_spec(), "run")

        assert cmd[cmd.index("--hosts-file") + 1] == "image"

    @pytest.mark.parametrize(
        ("network_mode", "address"),
        [("pasta", PASTA_HOST_LOOPBACK), ("slirp4netns", SLIRP_GATEWAY)],
    )
    def test_unshielded_args_pin_both_host_aliases(self, network_mode: str, address: str) -> None:
        """Neither name of the host keeps an address podman detected."""
        with (
            patch("terok_sandbox.runtime.podman.os.geteuid", return_value=1000),
            patch(
                "terok_sandbox.runtime.podman._detect_rootless_network_mode",
                return_value=network_mode,
            ),
        ):
            args = unshielded_network_args(None)

        assert f"{CONTAINER_HOSTNAME}:{address}" in args
        assert f"{DOCKER_HOSTNAME}:{address}" in args

    def test_run_refuses_when_shield_setup_fails(self) -> None:
        """A failing ``shield.pre_start`` aborts the launch with a diagnostic ``ShieldSetupError``.

        Soft-failing past shield setup would launch the container with
        unfiltered egress under a config that explicitly asked for
        shielding — exactly the silent-fallback shape the loud-failure
        principle exists to prevent.  The remedy is the CLI's to name:
        the library message carries no command hint.
        """
        from terok_sandbox import ShieldSetupError

        spec = _make_spec()
        cause = FileNotFoundError("nft")
        with (
            patch("subprocess.run") as mock_run,
            patch(
                "terok_sandbox.integrations.shield.ShieldManager.pre_start",
                side_effect=cause,
            ),
            pytest.raises(ShieldSetupError) as exc_info,
        ):
            Sandbox().run(spec)

        message = str(exc_info.value)
        assert "Shield setup failed" in message
        assert spec.container_name in message
        assert "unfiltered egress" in message
        assert "terok" not in message
        assert exc_info.value.container_name == spec.container_name
        assert exc_info.value.cause is cause
        mock_run.assert_not_called()

    def test_run_fires_lifecycle_hooks(self) -> None:
        """Sandbox.run() calls pre_start before podman and post_start after."""
        call_order: list[str] = []

        def track_pre() -> None:
            call_order.append("pre_start")

        def track_post() -> None:
            call_order.append("post_start")

        hooks = LifecycleHooks(pre_start=track_pre, post_start=track_post)

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            # Track podman call position
            def track_podman(*args, **kwargs) -> None:
                call_order.append("podman")

            mock_run.side_effect = track_podman
            s = Sandbox()
            s.run(_make_spec(), hooks=hooks)

        assert call_order == ["pre_start", "podman", "post_start"]

    def test_run_raises_system_exit_on_failure(self) -> None:
        """Sandbox.run() raises SystemExit for non-GPU podman failures."""
        exc = subprocess.CalledProcessError(1, ["podman", "run"])
        exc.stderr = b"image not found"
        with (
            patch("subprocess.run", side_effect=exc),
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            s = Sandbox()
            with pytest.raises(SystemExit, match="image not found"):
                s.run(_make_spec())

    def test_run_raises_gpu_error_on_cdi_failure(self) -> None:
        """Sandbox.run() raises GpuConfigError for CDI-related failures."""
        exc = subprocess.CalledProcessError(1, ["podman", "run"])
        exc.stderr = b"Error: nvidia.com/gpu=all: CDI device not found"
        with (
            patch("subprocess.run", side_effect=exc),
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            s = Sandbox()
            with pytest.raises(GpuConfigError):
                s.run(_make_spec())

    def test_memory_in_podman_cmd(self) -> None:
        """--memory flag appears in the assembled podman command."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec(memory="4g"))

        cmd = mock_run.call_args[0][0]
        idx = cmd.index("--memory")
        assert cmd[idx + 1] == "4g"

    @pytest.mark.parametrize("verb", ["run", "create"])
    @pytest.mark.parametrize("size", ["2g", "0"])
    def test_shm_size_in_podman_cmd(self, verb: str, size: str) -> None:
        """Both launch paths pass an explicit shared memory size, including zero."""
        with patch.object(Sandbox, "pre_start_args", return_value=[]):
            cmd = Sandbox()._build_cmd(_make_spec(shm_size=size), verb)
        assert cmd[cmd.index("--shm-size") + 1] == size

    def test_cpus_in_podman_cmd(self) -> None:
        """--cpus flag appears in the assembled podman command."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec(cpus="2.0"))

        cmd = mock_run.call_args[0][0]
        idx = cmd.index("--cpus")
        assert cmd[idx + 1] == "2.0"

    def test_no_limits_omits_flags(self) -> None:
        """Omitted resource limits leave Podman's defaults in effect."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec())

        cmd = mock_run.call_args[0][0]
        assert "--memory" not in cmd
        assert "--shm-size" not in cmd
        assert "--cpus" not in cmd

    def test_caps_in_podman_cmd(self, tmp_path: Path) -> None:
        """Each grantable cap appears as a ``--cap-add`` pair."""
        security_args = ["--security-opt", f"seccomp={tmp_path / 'profile.json'}"]
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.sandbox.seccomp_args", return_value=security_args) as profile,
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            sandbox = Sandbox()
            sandbox.run(_make_spec(caps=("perfmon",)))

        cmd = mock_run.call_args[0][0]
        profile.assert_called_once_with(
            sandbox.task_state_dir("test-ctr"), aslr_control=False, perf=True, runtime=None
        )
        assert security_args[1] in cmd
        assert "no-new-privileges" not in cmd
        idx = cmd.index("--cap-add")
        assert cmd[idx + 1] == "perfmon"

    def test_no_caps_omits_flag(self) -> None:
        """No ``--cap-add`` appears for the default empty caps."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(_make_spec())

        assert "--cap-add" not in mock_run.call_args[0][0]

    def test_unlisted_cap_rejected(self) -> None:
        """A cap outside GRANTABLE_CAPS raises before podman is invoked."""
        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            with pytest.raises(ValueError, match="sys_admin.*not in allowlist"):
                Sandbox().run(_make_spec(caps=("sys_admin",)))
        mock_run.assert_not_called()


class TestVolumeSpec:
    """Verify VolumeSpec dataclass."""

    def test_to_mount_arg_shared_default(self) -> None:
        vol = VolumeSpec(Path("/host/data"), "/container/data")
        assert vol.to_mount_arg() == "/host/data:/container/data:z"

    def test_to_mount_arg_private(self) -> None:
        from terok_sandbox.sandbox import Sharing

        vol = VolumeSpec(Path("/host/ws"), "/workspace", sharing=Sharing.PRIVATE)
        assert vol.to_mount_arg() == "/host/ws:/workspace:Z"

    def test_to_mount_arg_read_only(self) -> None:
        vol = VolumeSpec(Path("/host/cred"), "/home/dev/.claude/.credentials.json", read_only=True)
        assert vol.to_mount_arg() == "/host/cred:/home/dev/.claude/.credentials.json:z,ro"

    def test_to_mount_arg_read_only_private(self) -> None:
        from terok_sandbox.sandbox import Sharing

        vol = VolumeSpec(Path("/h"), "/c", sharing=Sharing.PRIVATE, read_only=True)
        assert vol.to_mount_arg() == "/h:/c:Z,ro"

    def test_frozen(self) -> None:
        vol = VolumeSpec(Path("/a"), "/b")
        with pytest.raises(AttributeError):
            vol.host_path = Path("/c")  # type: ignore[misc]


class TestSandboxSealed:
    """Verify sealed isolation mode (create → copy → start)."""

    def test_sealed_run_uses_create_copy_start(self, tmp_path: Path) -> None:
        """Sealed mode calls create, copy_to for each volume, then start."""
        # Create a real host dir with a marker file so copy_to triggers
        host_dir = tmp_path / "config"
        host_dir.mkdir()
        (host_dir / "marker.txt").write_text("hello")

        spec = _make_spec(
            sealed=True,
            volumes=(VolumeSpec(host_dir, "/home/dev/.terok", sharing=Sharing.PRIVATE),),
        )

        with (
            patch.object(Sandbox, "create") as mock_create,
            patch.object(Sandbox, "_ensure_parents") as mock_ensure,
            patch.object(Sandbox, "copy_to") as mock_copy,
            patch.object(Sandbox, "start") as mock_start,
        ):
            s = Sandbox()
            s.run(spec)

        mock_create.assert_called_once()
        mock_ensure.assert_called_once()
        mock_copy.assert_called_once_with("test-ctr", host_dir, "/home/dev/.terok")
        mock_start.assert_called_once()

    def test_sealed_run_skips_missing_host_dirs(self, tmp_path: Path) -> None:
        """Sealed mode skips copy_to when host_path doesn't exist."""
        missing = tmp_path / "nonexistent"
        spec = _make_spec(
            sealed=True,
            volumes=(VolumeSpec(missing, "/home/dev/.config"),),
        )

        with (
            patch.object(Sandbox, "create"),
            patch.object(Sandbox, "_ensure_parents"),
            patch.object(Sandbox, "copy_to") as mock_copy,
            patch.object(Sandbox, "start"),
        ):
            Sandbox().run(spec)

        mock_copy.assert_not_called()

    @pytest.mark.parametrize("native_exists", [False, True])
    @pytest.mark.parametrize("overlay_first", [False, True])
    def test_task_file_overlays_directory_contents(
        self, tmp_path: Path, native_exists: bool, overlay_first: bool
    ) -> None:
        """A task file replaces the directory's native file regardless of volume order."""
        shared = tmp_path / "shared"
        shared.mkdir()
        native = shared / "AGENTS.md"
        if native_exists:
            native.write_text("Native instructions")
        task_file = tmp_path / "instructions.md"
        task_file.write_text("Task instructions")
        directory = VolumeSpec(shared, SEALED_CONFIG_TARGET)
        overlay = VolumeSpec(
            task_file, f"{SEALED_CONFIG_TARGET}/AGENTS.md", read_only=True, sharing=Sharing.PRIVATE
        )
        volumes = (overlay, directory) if overlay_first else (directory, overlay)
        container_root = tmp_path / "container"

        def copy_to(_container: str, source: Path, destination: str) -> None:
            """Model Podman's directory merge and regular-file replacement semantics."""
            target = container_root / destination.lstrip("/")
            if source.is_dir():
                shutil.copytree(source, target, dirs_exist_ok=True)
            else:
                shutil.copyfile(source, target)

        with (
            patch.object(Sandbox, "create"),
            patch.object(Sandbox, "_ensure_parents"),
            patch.object(Sandbox, "copy_to", side_effect=copy_to) as mock_copy,
            patch.object(Sandbox, "start"),
        ):
            Sandbox().run(_make_spec(sealed=True, volumes=volumes))

        assert mock_copy.call_args_list == [
            call("test-ctr", shared, directory.container_path),
            call("test-ctr", task_file, overlay.container_path),
        ]
        injected = container_root / overlay.container_path.lstrip("/")
        assert injected.read_text() == "Task instructions"
        if native_exists:
            assert native.read_text() == "Native instructions"
        else:
            assert not native.exists()

    @pytest.mark.parametrize("nested_file_exists", [False, True])
    def test_only_redundant_file_overlays_are_skipped(
        self, tmp_path: Path, nested_file_exists: bool
    ) -> None:
        """A deeper directory can replace a file that an outer directory already supplied."""
        outer = tmp_path / "outer"
        (outer / "nested").mkdir(parents=True)
        source = outer / "nested" / "credentials"
        source.write_text("Outer credentials")
        nested = tmp_path / "nested"
        nested.mkdir()
        if nested_file_exists:
            (nested / source.name).write_text("Different credentials")
        outer_volume = VolumeSpec(outer, SEALED_CONFIG_TARGET)
        nested_volume = VolumeSpec(nested, f"{SEALED_CONFIG_TARGET}/nested")
        overlay = VolumeSpec(
            source, f"{nested_volume.container_path}/{source.name}", read_only=True
        )

        with (
            patch.object(Sandbox, "create"),
            patch.object(Sandbox, "_ensure_parents"),
            patch.object(Sandbox, "copy_to") as mock_copy,
            patch.object(Sandbox, "start"),
        ):
            Sandbox().run(_make_spec(sealed=True, volumes=(overlay, nested_volume, outer_volume)))

        expected = [
            call("test-ctr", outer, outer_volume.container_path),
            call("test-ctr", nested, nested_volume.container_path),
        ]
        if nested_file_exists:
            expected.append(call("test-ctr", source, overlay.container_path))
        assert mock_copy.call_args_list == expected

    def test_ensure_parents_creates_directory_tree(self, tmp_path: Path) -> None:
        """_ensure_parents injects a tar with all ancestor directories.

        Uses real directories as host_path so the dir-target detection
        works (file volumes skip pre-creating the target itself — see
        the matching unit on file-volume behaviour).
        """
        import tarfile as _tarfile

        host_a = tmp_path / "a"
        host_a.mkdir()
        host_b = tmp_path / "b"
        host_b.mkdir()
        volumes = (
            VolumeSpec(host_a, "/home/dev/.config/gh"),
            VolumeSpec(host_b, "/workspace"),
        )

        with patch.object(Sandbox, "_exec_podman") as mock_exec:
            Sandbox()._ensure_parents("ctr", volumes)

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][0]
        assert cmd == ["podman", "cp", "-", "ctr:/"]

        # Verify the tar payload contains expected directories
        tar_bytes = mock_exec.call_args[1]["input"]
        with _tarfile.open(fileobj=__import__("io").BytesIO(tar_bytes), mode="r") as tar:
            names = sorted(m.name for m in tar.getmembers())
            assert "home" in names
            assert "home/dev" in names
            assert "home/dev/.config" in names
            assert "home/dev/.config/gh" in names
            assert "workspace" in names
            # All entries are directories owned by uid 1000
            for m in tar.getmembers():
                assert m.isdir()
                assert m.uid == 1000

    def test_ensure_parents_skips_file_target_itself(self, tmp_path: Path) -> None:
        """File volume targets are NOT pre-created as directories.

        For a file-shaped host path like ``/tmp/foo.sh`` landing at
        ``/run/terok/bridge.sh``, only ``run/terok`` should appear in
        the tar — pre-creating ``run/terok/bridge.sh`` as a directory
        would make the later ``copy_to`` land *inside* it.
        """
        import tarfile as _tarfile

        host_file = tmp_path / "bridge.sh"
        host_file.write_text("#!/bin/sh\n")
        volumes = (VolumeSpec(host_file, "/run/terok/bridge.sh"),)

        with patch.object(Sandbox, "_exec_podman") as mock_exec:
            Sandbox()._ensure_parents("ctr", volumes)

        tar_bytes = mock_exec.call_args[1]["input"]
        with _tarfile.open(fileobj=__import__("io").BytesIO(tar_bytes), mode="r") as tar:
            names = sorted(m.name for m in tar.getmembers())
            assert "run" in names
            assert "run/terok" in names
            assert "run/terok/bridge.sh" not in names

    def test_ensure_parents_noop_for_empty_volumes(self) -> None:
        """_ensure_parents does nothing when there are no volumes."""
        with patch.object(Sandbox, "_exec_podman") as mock_exec:
            Sandbox()._ensure_parents("ctr", ())

        mock_exec.assert_not_called()

    def test_sealed_create_omits_volume_flags(self) -> None:
        """podman create in sealed mode has no -v flags."""
        spec = _make_spec(sealed=True)

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().create(spec)

        cmd = mock_run.call_args[0][0]
        assert cmd[:2] == ["podman", "create"]
        assert "-v" not in cmd

    def test_shared_run_includes_volume_flags(self) -> None:
        """podman run in shared mode includes -v flags from VolumeSpec."""
        spec = _make_spec(sealed=False)

        with (
            patch("subprocess.run") as mock_run,
            patch("builtins.print"),
            patch("terok_sandbox.integrations.shield.ShieldManager.pre_start", return_value=[]),
        ):
            Sandbox().run(spec)

        cmd = mock_run.call_args[0][0]
        assert "-v" in cmd
        vol_idx = cmd.index("-v")
        assert cmd[vol_idx + 1] == f"{MOCK_HOST_DIR}:/ctr:z"


class TestSandboxCopyTo:
    """Verify ``Sandbox.copy_to`` delegates through the runtime."""

    def test_copy_to_directory(self, tmp_path: Path) -> None:
        """Directories use the ``src/.`` form to copy contents into *dest*."""
        src = tmp_path / "config"
        src.mkdir()
        with patch("terok_sandbox.runtime.podman.subprocess.run") as mock_run:
            Sandbox().copy_to("my-ctr", src, "/dest")

        cmd = mock_run.call_args[0][0]
        assert cmd == ["podman", "cp", f"{src}/.", "my-ctr:/dest"]

    def test_copy_to_file(self, tmp_path: Path) -> None:
        """Files are copied directly without the ``/.`` suffix."""
        src = tmp_path / "prompt.txt"
        src.write_text("hello")
        with patch("terok_sandbox.runtime.podman.subprocess.run") as mock_run:
            Sandbox().copy_to("my-ctr", src, "/dest/prompt.txt")

        cmd = mock_run.call_args[0][0]
        assert cmd == ["podman", "cp", str(src), "my-ctr:/dest/prompt.txt"]


class TestSandboxStart:
    """Verify ``Sandbox.start`` delegates through the runtime."""

    @pytest.fixture(autouse=True)
    def _retained_container(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Model the saved mounts without running a real Podman inspection."""
        monkeypatch.setattr(
            "terok_sandbox.runtime.podman.PodmanContainer.inspect",
            lambda _: ContainerInspection(FAKE_CONTAINER_ID, "exited", None, {}, ()),
        )

    def test_start_invokes_podman_start(self) -> None:
        """The runtime ``Container.start`` drives ``podman start``."""
        with patch("terok_sandbox.runtime.podman.subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stderr="")
            Sandbox().start("my-ctr")

        cmd = mock_run.call_args[0][0]
        assert cmd == ["podman", "start", "my-ctr"]

    def test_start_fires_post_start_hook(self) -> None:
        """``post_start`` fires after a successful start."""
        hook_called = False

        def on_post_start() -> None:
            nonlocal hook_called
            hook_called = True

        hooks = LifecycleHooks(post_start=on_post_start)
        with patch("terok_sandbox.runtime.podman.subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stderr="")
            Sandbox().start("my-ctr", hooks=hooks)

        assert hook_called

    def test_start_shouts_when_supervision_check_fails(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A failed supervision check surfaces loudly on stderr — but start still succeeds."""
        from pathlib import Path

        from terok_sandbox import supervision

        vault = supervision.ServiceEndpoint("vault", socket=Path("/run/x/vault.sock"))
        bad = supervision.SupervisionStatus("my-ctr", (vault,), (vault,), Path("/s/logs/hook.log"))
        monkeypatch.setattr(supervision, "verify_supervision", lambda *a, **k: bad)

        with patch("terok_sandbox.runtime.podman.subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stderr="")
            Sandbox().start("my-ctr")  # must not raise — soft-fail preserved

        assert "never bound" in capsys.readouterr().err


class TestLifecycleHooks:
    """Verify LifecycleHooks dataclass."""

    def test_all_none_by_default(self) -> None:
        hooks = LifecycleHooks()
        assert hooks.pre_start is None
        assert hooks.post_start is None
        assert hooks.post_ready is None
        assert hooks.post_stop is None

    def test_partial_construction(self) -> None:
        """Hooks can be partially specified."""
        fn = MagicMock()
        hooks = LifecycleHooks(pre_start=fn)
        assert hooks.pre_start is fn
        assert hooks.post_start is None

    def test_frozen(self) -> None:
        hooks = LifecycleHooks()
        with pytest.raises(AttributeError):
            hooks.pre_start = lambda: None  # type: ignore[misc]


class TestGpuConfigError:
    """Verify CDI error detection."""

    @pytest.mark.parametrize(
        ("stderr", "expects_raise"),
        [
            (b"Error: nvidia.com/gpu=all: device not found", True),
            (b"Error: cdi.k8s.io: registry not configured", True),
            (b"Error: CDI device injection failed", True),
            (b"Error: image not found", False),
            (b"", False),
            (None, False),
        ],
        ids=["nvidia-device", "cdi-k8s", "uppercase-cdi", "unrelated", "empty", "none"],
    )
    def test_check_gpu_error(self, stderr: bytes | None, expects_raise: bool) -> None:
        """check_gpu_error raises only for CDI patterns."""
        exc = subprocess.CalledProcessError(1, ["podman", "run"])
        exc.stderr = stderr
        if expects_raise:
            with pytest.raises(GpuConfigError):
                check_gpu_error(exc)
        else:
            check_gpu_error(exc)  # should not raise


class TestRedactEnvArgs:
    """Verify sensitive environment variable redaction."""

    def test_redacts_token_keys(self) -> None:
        cmd = ["podman", "run", "-e", "API_TOKEN=secret123", "-e", "PATH=/usr/bin"]
        result = redact_env_args(cmd)
        assert "API_TOKEN=<redacted>" in result
        assert "PATH=/usr/bin" in result

    def test_redacts_code_repo(self) -> None:
        cmd = ["-e", "CODE_REPO=http://tok@host:9418/repo"]
        result = redact_env_args(cmd)
        assert "CODE_REPO=<redacted>" in result

    def test_redacts_clone_from(self) -> None:
        cmd = ["-e", "CLONE_FROM=http://tok@host:9418/repo"]
        result = redact_env_args(cmd)
        assert "CLONE_FROM=<redacted>" in result

    def test_preserves_non_sensitive(self) -> None:
        cmd = ["-e", "TASK_ID=abc123"]
        result = redact_env_args(cmd)
        assert result == ["-e", "TASK_ID=abc123"]


class TestTaskStateDir:
    """Verify the per-container state-dir derivation on the facade."""

    @pytest.mark.parametrize("name", ["my-task", "task_42.example", "01"])
    def test_task_state_dir_under_sandbox_runs(self, tmp_path: Path, name: str) -> None:
        """Safe names resolve under ``{state_dir}/sandbox/runs/{container}``."""
        cfg = SandboxConfig(state_dir=tmp_path / "state")
        sandbox = Sandbox(cfg)
        assert sandbox.task_state_dir(name) == tmp_path / "state" / "sandbox" / "runs" / name

    @pytest.mark.parametrize("name", ["", ".", "..", "../escape", "a/b", "a\\b", "a\0b"])
    def test_task_state_dir_rejects_unsafe_names(self, tmp_path: Path, name: str) -> None:
        """The public state-path boundary rejects unsafe names even without ASLR."""
        sandbox = Sandbox(SandboxConfig(state_dir=tmp_path / "state"))
        existing_paths = set(tmp_path.rglob("*"))
        with pytest.raises(ValueError, match="unsafe container name"):
            sandbox.task_state_dir(name)
        assert set(tmp_path.rglob("*")) == existing_paths


def _tcp_cfg(tmp_path: Path, clearance: ClearanceMode) -> SandboxConfig:
    """A TCP-mode config rooted in *tmp_path*, every port pinned so nothing is allocated."""
    vault_port, signer_port, gate_port = FAKE_SERVICE_PORTS
    return SandboxConfig(
        state_dir=tmp_path / "state",
        runtime_dir=tmp_path / "run",
        vault_dir=tmp_path / "vault",
        services_mode="tcp",
        token_broker_port=vault_port,
        ssh_signer_port=signer_port,
        gate_port=gate_port,
        clearance=clearance,
    )


def _drifted_cfg(tmp_path: Path, services_mode: ServicesMode) -> SandboxConfig:
    """Today's config for `_tcp_cfg`'s ``state_dir``, drifted in everything a sidecar records.

    Only ``state_dir`` is shared, because the sidecar's path derives from it.
    The ports, the runtime and vault dirs and the desktop-keyring policy all differ,
    and for ``socket`` the transport too: a refresh that rebuilt any field
    from config, rather than keep the file's, would show.
    """
    vault_port, signer_port, gate_port = DRIFTED_SERVICE_PORTS
    return SandboxConfig(
        state_dir=tmp_path / "state",
        runtime_dir=tmp_path / "run-now",
        vault_dir=tmp_path / "vault-now",
        services_mode=services_mode,
        token_broker_port=vault_port,
        ssh_signer_port=signer_port,
        gate_port=gate_port,
        credentials_use_desktop_keyring=True,
        clearance="prompt",
    )


def _launch_sidecar(cfg: SandboxConfig, tmp_path: Path) -> Path:
    """Write ``myc``'s sidecar exactly as a TCP-mode launch with a wired gate writes it."""
    vault_port, signer_port, gate_port = FAKE_SERVICE_PORTS
    path = write_sidecar(
        "myc",
        broker_context=BrokerContext("proj", "7", "default"),
        cfg=cfg,
        task_dir=tmp_path,
        interception=cfg.interception,
        per_container=PerContainerResources(
            container_runtime_dir=cfg.container_runtime_dir("myc"),
            token_broker_port=vault_port,
            ssh_signer_port=signer_port,
            gate_port=gate_port,
        ),
        scope_id="proj",
        project_id="proj",
        task_id="7",
        dossier_path=tmp_path / "dossier.json",
        gate_base_path=str(tmp_path / "gate"),
        gate_token="terok-g-refresh",
        gate_port=gate_port,
        allow_debugger=True,
    )
    assert path is not None
    return path


@pytest.mark.parametrize("required", [False, True])
def test_required_confinement_travels_from_config_to_the_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, required: bool
) -> None:
    """A supervisor child cannot read config.yml, so creation writes the setting down for it."""
    config = tmp_path / "config.yml"
    config.write_text(f"services:\n  require_confinement: {str(required).lower()}\n")
    monkeypatch.setenv("TEROK_CONFIG_FILE", str(config))
    sidecar = load_sidecar(_launch_sidecar(_tcp_cfg(tmp_path, "prompt"), tmp_path))
    assert sidecar is not None
    assert sidecar.require_confinement is required


class TestClearanceRefresh:
    """``clearance_refresh`` — what a restart calls before ``podman start``.

    The clearance mode reaches a supervisor only through the sidecar, which
    a restart reuses; without the refresh a changed ``services.clearance``
    would reach a task only when it is recreated.  The sidecar also holds
    the gate token and the ports the container's immutable env was created
    with, so the refresh may change that one field and nothing else.
    """

    @pytest.mark.parametrize(
        ("created", "refreshed"), [("prompt", "mute"), ("mute", "off"), ("off", "prompt")]
    )
    def test_refreshed_sidecar_is_the_one_creation_writes_for_that_mode(
        self, tmp_path: Path, created: ClearanceMode, refreshed: ClearanceMode
    ) -> None:
        """Byte for byte: as if the container had been created under the new setting."""
        path = _launch_sidecar(_tcp_cfg(tmp_path, created), tmp_path)
        Sandbox(_tcp_cfg(tmp_path, created)).clearance_refresh("myc", clearance=refreshed)
        after_refresh = path.read_bytes()
        _launch_sidecar(_tcp_cfg(tmp_path, refreshed), tmp_path)
        assert after_refresh == path.read_bytes()

    @pytest.mark.parametrize("services_mode", ["tcp", "socket"])
    def test_keeps_what_the_file_recorded_not_what_config_says_now(
        self, tmp_path: Path, services_mode: ServicesMode
    ) -> None:
        """Only ``clearance`` follows today's config; every other field stays as recorded.

        The ports and tokens must keep matching the container's immutable env,
        which today's config no longer describes: the refresh runs through a
        ``Sandbox`` whose config has drifted in all but ``state_dir``.  Same
        keys, same order, same values — bar ``clearance``.
        """
        path = _launch_sidecar(_tcp_cfg(tmp_path, "prompt"), tmp_path)
        recorded = json.loads(path.read_text())
        Sandbox(_drifted_cfg(tmp_path, services_mode)).clearance_refresh("myc", clearance="off")
        refreshed = json.loads(path.read_text())
        assert refreshed == {**recorded, "clearance": "off"}
        assert list(refreshed) == list(recorded)

    @pytest.mark.parametrize(
        ("created", "refreshed"), [(None, "2h"), ("2h", "never"), ("2h", None)]
    )
    def test_prompt_lifetime_follows_todays_config(
        self, tmp_path: Path, created: str | None, refreshed: str | None
    ) -> None:
        """``clearance.verdict_ttl`` travels the way the mode does, so a restart refreshes it too.

        Byte for byte, the refreshed sidecar is the one creation writes under
        today's config.  A container created before the lifetime was recorded
        gets it this way at its next start.
        """
        cfg = _tcp_cfg(tmp_path, "prompt")
        path = _launch_sidecar(dataclasses.replace(cfg, clearance_verdict_ttl=created), tmp_path)
        today = dataclasses.replace(cfg, clearance_verdict_ttl=refreshed)
        Sandbox(today).clearance_refresh("myc", clearance="prompt")
        after_refresh = path.read_bytes()
        assert json.loads(after_refresh)["clearance_verdict_ttl"] == refreshed
        _launch_sidecar(today, tmp_path)
        assert after_refresh == path.read_bytes()

    @pytest.mark.parametrize("mode", ["prompt", "mute", "off"])
    def test_supervisor_parses_the_new_mode_and_nothing_else(
        self, tmp_path: Path, mode: ClearanceMode
    ) -> None:
        """Round trip through the supervisor's own parser; ``off`` drops the clearance arm."""
        cfg = _tcp_cfg(tmp_path, "prompt")
        path = _launch_sidecar(cfg, tmp_path)
        before = load_sidecar(path)
        assert before is not None
        Sandbox(cfg).clearance_refresh("myc", clearance=mode)
        after = load_sidecar(path)
        assert after == dataclasses.replace(before, clearance=mode)
        assert ("clearance" in wired_services(after)) is (mode != "off")

    def test_refuses_a_container_without_a_sidecar(self, tmp_path: Path) -> None:
        """Nothing to refresh is an error, and no sidecar is conjured up for it."""
        cfg = _tcp_cfg(tmp_path, "prompt")
        sandbox = Sandbox(cfg)
        with pytest.raises(FileNotFoundError, match="no sidecar to refresh"):
            sandbox.clearance_refresh("myc", clearance="off")
        assert not cfg.sidecar_path("myc").parent.exists()

    def test_refuses_a_symlinked_sidecar(self, tmp_path: Path) -> None:
        """A link planted at the sidecar path is refused; the file it points at stays intact."""
        cfg = _tcp_cfg(tmp_path, "prompt")
        victim = _launch_sidecar(cfg, tmp_path).rename(tmp_path / "victim.json")
        before = victim.read_bytes()
        cfg.sidecar_path("myc").symlink_to(victim)
        sandbox = Sandbox(cfg)
        with pytest.raises(OSError, match="symlink"):
            sandbox.clearance_refresh("myc", clearance="off")
        assert cfg.sidecar_path("myc").is_symlink()
        assert victim.read_bytes() == before

    def test_rewrite_keeps_the_sidecar_private(self, tmp_path: Path) -> None:
        """0600 even over a looser leftover, with no temp file beside it."""
        cfg = _tcp_cfg(tmp_path, "prompt")
        path = _launch_sidecar(cfg, tmp_path)
        path.chmod(0o644)
        Sandbox(cfg).clearance_refresh("myc", clearance="mute")
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        # Nothing beside the sidecar but the directory's lock file — no temp file left.
        assert sorted(entry.name for entry in path.parent.iterdir()) == sorted(
            [SIDECAR_LOCK_NAME, "myc.json"]
        )

    @pytest.mark.parametrize("value", ["OFF", "silent", None], ids=repr)
    def test_rejects_an_unknown_mode(self, tmp_path: Path, value: object) -> None:
        """The ``ClearanceMode`` vocabulary is enforced at the call, not just by type checkers."""
        cfg = _tcp_cfg(tmp_path, "prompt")
        path = _launch_sidecar(cfg, tmp_path)
        before = path.read_bytes()
        sandbox = Sandbox(cfg)
        with pytest.raises(ValueError, match="unknown clearance mode"):
            sandbox.clearance_refresh("myc", clearance=value)  # type: ignore[arg-type]
        assert path.read_bytes() == before

    @pytest.mark.parametrize("name", ["", ".", "..", "../escape", "a/b", "a\\b", "a\0b"])
    def test_rejects_an_unsafe_container_name(self, tmp_path: Path, name: str) -> None:
        """A path-shaped name never becomes a path under the sidecar directory."""
        sandbox = Sandbox(_tcp_cfg(tmp_path, "prompt"))
        with pytest.raises(ValueError, match="unsafe container name"):
            sandbox.clearance_refresh(name, clearance="off")
        assert not (tmp_path / "state").exists()


def test_native_stays_native_when_mitm_is_requested(tmp_path: Path) -> None:
    """Legacy tasks without a sidecar and native sidecars need no MITM prerequisites."""
    cfg = _tcp_cfg(tmp_path, "off")
    sandbox = Sandbox(dataclasses.replace(cfg, vault_proxy="mitm", experimental=False))
    assert sandbox.mitm_preflight("myc") == "off"
    sidecar = _launch_sidecar(cfg, tmp_path)
    assert sandbox.mitm_preflight("myc") == "off"
    sidecar.write_text("{}")
    with pytest.raises(ValueError, match="Unreadable supervisor sidecar"):
        sandbox.mitm_preflight("myc")


@pytest.mark.parametrize("scope", ["providers", "all"])
def test_shield_retains_interception_despite_config_drift(tmp_path: Path, scope: str) -> None:
    """Restart and reload keep a MITM container's original scope and live relay hosts."""
    cfg = dataclasses.replace(
        _tcp_cfg(tmp_path, "off"), experimental=True, vault_proxy="mitm", mitm_scope=scope
    )
    (tmp_path / "shield").mkdir()
    directory = cfg.mitm_dir("myc")
    directory.mkdir(parents=True)
    (directory / "mitmproxy-ca.pem").touch()
    (directory / "trust.pem").touch()
    hosts = ("api.anthropic.com",)
    with (
        patch("importlib.util.find_spec"),
        patch("terok_sandbox.integrations.shield.Shield") as shield,
        patch("terok_sandbox.integrations.shield.recorded_interception", return_value=scope),
    ):
        _launch_sidecar(cfg, tmp_path)
        Sandbox(dataclasses.replace(cfg, vault_proxy="native")).shield_refresh(
            "myc", tmp_path, relay_hosts=hosts
        )
        other_scope = "all" if scope == "providers" else "providers"
        Sandbox(dataclasses.replace(cfg, mitm_scope=other_scope)).shield_reload(
            "myc", tmp_path, relay_hosts=hosts
        )
        for operation in (shield.return_value.refresh, shield.return_value.reload):
            assert operation.call_args.kwargs["interception"] == scope
            assert operation.call_args.kwargs["relay_hosts"] == hosts


def test_missing_sidecar_cannot_downgrade_a_shield_bundle(tmp_path: Path) -> None:
    """Even if the sidecar and CA disappear, Shield can still identify a MITM task."""
    sandbox = Sandbox(_tcp_cfg(tmp_path, "off"))
    with (
        patch("terok_sandbox.integrations.shield.Shield") as shield,
        patch("terok_sandbox.integrations.shield.recorded_interception", return_value="providers"),
    ):
        for operation in (sandbox.shield_refresh, sandbox.shield_reload):
            with pytest.raises(ValueError, match="Shield interception"):
                operation("myc", tmp_path)
        shield.assert_not_called()


def test_mitm_wiring_and_retained_settings(tmp_path: Path) -> None:
    """Only trust crosses into the task; scope and key survive a restart, not teardown."""
    pytest.importorskip("mitmproxy")
    from terok_sandbox.launch import remove_container_state

    cfg = dataclasses.replace(_tcp_cfg(tmp_path, "off"), experimental=True, vault_proxy="mitm")
    spec = _make_spec(container_name="myc", task_dir=tmp_path, interception=cfg.interception)
    sidecar_path = _launch_sidecar(cfg, tmp_path)
    sidecar = load_sidecar(sidecar_path)
    assert sidecar and "mitm" in wired_services(sidecar)
    assert sidecar.shield_dir == tmp_path / "shield"
    assert sidecar.mitm_dir == cfg.mitm_dir("myc")
    sandbox = Sandbox(cfg)
    with patch.object(Sandbox, "pre_start_args", return_value=[]) as prepare:
        command = sandbox._build_cmd(spec)
    assert prepare.call_args.kwargs["interception"] == "providers"
    mounts = [arg for arg in command if str(sidecar.mitm_dir) in arg]
    assert len(mounts) == 1 and "trust.pem:" in mounts[0] and mounts[0].endswith(",ro")
    native = dataclasses.replace(cfg, vault_proxy="native")
    with pytest.raises(ValueError, match="recreate"):
        Sandbox(native).mitm_preflight("myc")
    sidecar.shield_dir.mkdir()
    assert Sandbox(native).mitm_preflight("myc") == "providers"
    blocked = Sandbox(dataclasses.replace(native, experimental=False), runtime=MagicMock())
    with patch.object(blocked._desktop, "refresh") as refresh:
        with pytest.raises(ValueError, match="experimental"):
            blocked.start("myc")
        refresh.assert_not_called()
    with pytest.raises(ValueError, match="Shield"):
        Sandbox(dataclasses.replace(native, shield_disabled=True)).mitm_preflight("myc")
    with (
        patch("importlib.util.find_spec", return_value=None),
        pytest.raises(ValueError, match="extra"),
    ):
        Sandbox(native).mitm_preflight("myc")
    with pytest.raises(ValueError, match="recreate"):
        Sandbox(dataclasses.replace(native, services_mode="socket")).mitm_preflight("myc")
    with pytest.raises(ValueError, match="recreate"):
        Sandbox(dataclasses.replace(native, mitm_observability="capture")).mitm_preflight("myc")
    (sidecar.mitm_dir / "trust.pem").unlink()
    with pytest.raises(ValueError, match="recreate"):
        sandbox.mitm_preflight("myc")
    sidecar_path.unlink()
    with pytest.raises(ValueError, match="Missing MITM supervisor sidecar"):
        sandbox.mitm_preflight("myc")
    remove_container_state("myc", cfg=cfg)
    assert not sidecar.mitm_dir.exists()
