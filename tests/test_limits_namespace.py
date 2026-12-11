from __future__ import annotations

import os
import subprocess
import sys

import pytest

from agent_sandbox import SandboxPolicy
from agent_sandbox.limits import (
    apply_rlimits,
    backend_label,
    close_windows_job,
    create_windows_job,
    fallback_warning,
    kill_process_group,
    set_process_group,
    terminate_windows_job,
)
from agent_sandbox.namespace import (
    CLONE_NEWIPC,
    CLONE_NEWNET,
    CLONE_NEWNS,
    CLONE_NEWUTS,
    unshare_namespaces,
)

_IS_WINDOWS = os.name == "nt"


def test_backend_label_and_warning() -> None:
    label = backend_label()
    if _IS_WINDOWS:
        assert "logical" in label
        assert "not a kernel isolation boundary" in fallback_warning()
    else:
        assert "linux" in label or "multiprocessing" in label


def test_policy_quota_validation() -> None:
    with pytest.raises(ValueError):
        SandboxPolicy(cpu_time_seconds=0)
    with pytest.raises(ValueError):
        SandboxPolicy(max_file_descriptors=0)
    with pytest.raises(ValueError):
        SandboxPolicy(max_output_bytes=0)
    with pytest.raises(ValueError):
        SandboxPolicy(timeout_seconds=0)


def test_rlimits_import_fallback(monkeypatch) -> None:
    def fail_import(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr("importlib.import_module", fail_import)
    warnings: list[str] = []
    apply_rlimits(SandboxPolicy(), warnings)
    if _IS_WINDOWS:
        assert warnings == []
    else:
        assert warnings


def test_process_group_windows_or_posix(monkeypatch) -> None:
    if not _IS_WINDOWS:
        monkeypatch.setattr(os, "setsid", lambda: None)
    warnings: list[str] = []
    assert set_process_group(warnings) is not _IS_WINDOWS


def test_kill_process_group_on_windows() -> None:
    if _IS_WINDOWS:
        with pytest.raises(OSError):
            kill_process_group(12345)
    else:
        with pytest.raises(OSError):
            kill_process_group(999_999_999)


def test_namespace_flag_constants() -> None:
    assert CLONE_NEWNS == 0x00020000
    assert CLONE_NEWIPC == 0x08000000
    assert CLONE_NEWUTS == 0x04000000
    assert CLONE_NEWNET == 0x40000000


def test_non_linux_namespace_is_noop() -> None:
    if not _IS_WINDOWS:
        pytest.skip("verified on Windows fallback")
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is False
    assert warnings == []


def test_linux_unshare_success_and_failure(monkeypatch) -> None:
    import agent_sandbox.namespace as namespace

    class FakeLibc:
        def __init__(self, result: int) -> None:
            self.unshare = lambda flags: result

    monkeypatch.setattr(namespace.platform, "system", lambda: "Linux")
    monkeypatch.setattr(namespace, "_libc", lambda: FakeLibc(0))
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is True
    assert warnings == []

    monkeypatch.setattr(namespace, "_libc", lambda: FakeLibc(-1))
    warnings = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is False
    assert warnings


def test_unshare_allows_network_branch(monkeypatch) -> None:
    import agent_sandbox.namespace as namespace

    class FakeLibc:
        def __init__(self) -> None:
            self.flags = None
            self.unshare = lambda flags: setattr(self, "flags", flags) or 0

    fake = FakeLibc()
    monkeypatch.setattr(namespace.platform, "system", lambda: "Linux")
    monkeypatch.setattr(namespace, "_libc", lambda: fake)
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=True, warnings=warnings) is True
    assert fake.flags is not None
    assert not fake.flags & CLONE_NEWNET


def test_libc_load_and_true_failure(monkeypatch) -> None:
    import agent_sandbox.namespace as namespace

    class FakeLibc:
        def __init__(self) -> None:
            self.unshare = lambda flags: 0

    monkeypatch.setattr(namespace, "_libc", lambda: FakeLibc())
    assert namespace._libc() is not None
    monkeypatch.setattr(namespace.platform, "system", lambda: "Linux")
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is True


def test_last_error_is_cross_platform() -> None:
    from agent_sandbox.limits import _last_error

    assert isinstance(_last_error(), int)


def test_rlimit_application_with_fake_resource(monkeypatch) -> None:
    import importlib

    import agent_sandbox.limits as limits

    class FakeResource:
        RLIM_INFINITY = -1
        RLIMIT_AS = 1
        RLIMIT_CPU = 2
        RLIMIT_NOFILE = 3
        RLIMIT_CORE = 4
        RLIMIT_FSIZE = 5

        def __init__(self, fail: bool = False) -> None:
            self.values: list[tuple[int, tuple[int, int]]] = []
            self.fail = fail

        def getrlimit(self, kind: int) -> tuple[int, int]:
            if self.fail:
                raise OSError("nope")
            return (100, self.RLIM_INFINITY)

        def setrlimit(self, kind: int, value: tuple[int, int]) -> None:
            self.values.append((kind, value))

    fake = FakeResource()
    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    monkeypatch.setattr(importlib, "import_module", lambda name: fake)
    warnings: list[str] = []
    limits.apply_rlimits(SandboxPolicy(memory_limit_mb=64), warnings)
    assert len(fake.values) == 5
    assert warnings == []

    bad = FakeResource(fail=True)
    monkeypatch.setattr(importlib, "import_module", lambda name: bad)
    warnings = []
    limits.apply_rlimits(SandboxPolicy(), warnings)
    assert len(warnings) == 5


def test_posix_process_group_and_kill(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    monkeypatch.setattr(os, "setsid", lambda: None, raising=False)
    warnings: list[str] = []
    assert limits.set_process_group(warnings) is True

    def broken_setsid() -> None:
        raise OSError("no")

    monkeypatch.setattr(os, "setsid", broken_setsid)
    warnings = []
    assert limits.set_process_group(warnings) is False
    assert warnings

    killed: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append((pid, sig)), raising=False)
    limits.kill_process_group(12, sig=9)
    assert killed == [(12, 9)]

    monkeypatch.delattr(os, "killpg", raising=False)
    with pytest.raises(OSError):
        limits.kill_process_group(12)


def test_kernel32_rejects_non_windows(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    with pytest.raises(OSError):
        limits._kernel32()


def test_backend_label_linux(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_LINUX", True)
    assert "linux" in limits.backend_label()
    assert limits.fallback_warning() == ""


def test_nonwindows_resource_import_warning(monkeypatch) -> None:
    import importlib

    import agent_sandbox.limits as limits

    def fail(name: str) -> object:
        raise ImportError(name)

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    monkeypatch.setattr(importlib, "import_module", fail)
    warnings: list[str] = []
    limits.apply_rlimits(SandboxPolicy(), warnings)
    assert warnings


def test_rlimit_finite_hard_and_missing_fsize(monkeypatch) -> None:
    import importlib

    import agent_sandbox.limits as limits

    class FakeResource:
        RLIM_INFINITY = -1
        RLIMIT_AS = 1
        RLIMIT_CPU = 2
        RLIMIT_NOFILE = 3
        RLIMIT_CORE = 4

        def __init__(self) -> None:
            self.values = []

        def getrlimit(self, kind: int) -> tuple[int, int]:
            return (10, 20)

        def setrlimit(self, kind: int, value: tuple[int, int]) -> None:
            self.values.append(value)

    fake = FakeResource()
    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    monkeypatch.setattr(importlib, "import_module", lambda name: fake)
    limits.apply_rlimits(SandboxPolicy(memory_limit_mb=64), [])
    assert fake.values[0] == (20, 20)


def test_setsid_missing(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    monkeypatch.delattr(os, "setsid", raising=False)
    warnings: list[str] = []
    assert limits.set_process_group(warnings) is False
    assert warnings


class _FakeKernel32:
    def __init__(
        self,
        *,
        create: int = 1,
        setinfo: int = 1,
        open_process: int = 1,
        assign: int = 1,
        terminate: int = 1,
        close: int = 1,
    ) -> None:
        self.CreateJobObjectW = lambda *args: create
        self.SetInformationJobObject = lambda *args: setinfo
        self.OpenProcess = lambda *args: open_process
        self.AssignProcessToJobObject = lambda *args: assign
        self.TerminateJobObject = lambda *args: terminate
        self.CloseHandle = lambda *args: close


def test_windows_job_failure_branches(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", True)
    policy = SandboxPolicy(memory_limit_mb=64)

    for fake, needle in (
        (_FakeKernel32(create=0), "CreateJobObjectW"),
        (_FakeKernel32(setinfo=0), "SetInformationJobObject"),
        (_FakeKernel32(open_process=0), "OpenProcess"),
        (_FakeKernel32(assign=0), "AssignProcessToJobObject"),
    ):
        warnings: list[str] = []
        monkeypatch.setattr(limits, "_kernel32", lambda fake=fake: fake)
        assert limits.create_windows_job(1234, policy, warnings) is None
        assert any(needle in item for item in warnings)

    warnings = []
    monkeypatch.setattr(limits, "_kernel32", lambda: _FakeKernel32(terminate=0))
    limits.terminate_windows_job(1, warnings)
    assert any("TerminateJobObject" in item for item in warnings)

    warnings = []
    monkeypatch.setattr(limits, "_kernel32", lambda: _FakeKernel32(close=0))
    limits.close_windows_job(1, warnings)
    assert any("CloseHandle" in item for item in warnings)


def test_windows_active_process_limit_for_venv_launcher() -> None:
    import agent_sandbox.limits as limits

    assert limits._windows_active_process_limit("C:/py/python.exe", None) == 1
    assert (
        limits._windows_active_process_limit("C:/venv/Scripts/python.exe", "C:/py/python.exe") == 2
    )
    assert limits._windows_active_process_limit("C:/py/python.exe", "C:/py/python.exe") == 1


def test_create_windows_job_nonwindows(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    warnings: list[str] = []
    assert limits.create_windows_job(1, SandboxPolicy(), warnings) is None


def test_windows_job_limits_child() -> None:
    if not _IS_WINDOWS:
        pytest.skip("Windows Job Object test")
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    warnings: list[str] = []
    job = create_windows_job(process.pid, SandboxPolicy(memory_limit_mb=64), warnings)
    try:
        assert job is not None
        terminate_windows_job(job, warnings)
        process.wait(timeout=5)
    finally:
        process.kill()
        process.wait(timeout=5)
    close_windows_job(None, warnings)
    terminate_windows_job(None, warnings)


def test_namespace_libc_errors_and_os_error(monkeypatch) -> None:
    import agent_sandbox.namespace as namespace

    class FakeCDLL:
        def __init__(self, *args, **kwargs) -> None:
            pass

    monkeypatch.setattr(namespace.ctypes, "CDLL", FakeCDLL)
    assert namespace._libc() is not None
    assert "errno" in namespace._os_error(10**100)

    def fail_libc() -> object:
        raise OSError("no libc")

    monkeypatch.setattr(namespace.platform, "system", lambda: "Linux")
    monkeypatch.setattr(namespace, "_libc", fail_libc)
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is False
    assert warnings


def test_last_error_fallback(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits.ctypes, "get_errno", lambda: 42)
    assert limits._last_error() == 42
    monkeypatch.delattr(limits.ctypes, "get_errno", raising=False)
    assert limits._last_error() == 0


def test_getsid_already_leader_and_failure(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    monkeypatch.setattr(os, "setsid", lambda: None, raising=False)
    monkeypatch.setattr(os, "getpid", lambda: 42)
    monkeypatch.setattr(os, "getsid", lambda pid: 42, raising=False)
    warnings: list[str] = []
    assert limits.set_process_group(warnings) is True

    def broken_getsid(pid: int) -> int:
        raise OSError("no")

    monkeypatch.setattr(os, "getsid", broken_getsid)
    monkeypatch.setattr(os, "setsid", lambda: None, raising=False)
    assert limits.set_process_group(warnings) is True


def test_fake_seccomp_module_is_gone() -> None:
    import importlib

    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("agent_sandbox.kernel")
