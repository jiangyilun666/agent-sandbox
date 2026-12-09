from __future__ import annotations

import os
import subprocess
import sys

import pytest

from agent_sandbox import SandboxPolicy
from agent_sandbox.kernel import (
    SECCOMP_MODE_FILTER,
    blocked_syscall_names,
    blocked_syscall_numbers,
    build_filter,
    install_seccomp,
    os_error,
    unshare_namespaces,
)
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

_IS_WINDOWS = os.name == "nt"


def test_backend_label_and_warning() -> None:
    label = backend_label()
    if _IS_WINDOWS:
        assert "multiprocessing" in label
        assert "weaker" in fallback_warning()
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


def test_seccomp_filter_construction() -> None:
    numbers = blocked_syscall_numbers(allow_network=False, arch="x86_64")
    assert 59 in numbers  # execve
    assert 56 in numbers  # clone
    assert 41 in numbers  # socket
    program = build_filter(numbers)
    assert program[0][0] == 0x20
    assert program[-1] == (0x06, 0, 0, 0x7FFF0000)
    assert any(bpf[3] == numbers[0] for bpf in program[1:-1])


def test_network_block_toggle() -> None:
    denied = blocked_syscall_names(allow_network=False)
    allowed = blocked_syscall_names(allow_network=True)
    assert "socket" in denied
    assert "socket" not in allowed
    assert "execve" in allowed
    assert SECCOMP_MODE_FILTER == 2


def test_arch_numbers_and_unknown_arch() -> None:
    arm = blocked_syscall_numbers(allow_network=False, arch="aarch64")
    assert 221 in arm  # execve
    assert 198 in arm  # socket
    assert blocked_syscall_numbers(allow_network=False, arch="mips") == []


def test_os_error_format() -> None:
    assert "EPERM" in os_error(1)


def test_non_linux_kernels_are_noops() -> None:
    if not _IS_WINDOWS:
        pytest.skip("verified on Windows fallback")
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is False
    assert install_seccomp(allow_network=False, warnings=warnings) is False
    assert warnings == []


def test_linux_unshare_success_and_failure(monkeypatch) -> None:
    import agent_sandbox.kernel as kernel

    class FakeLibc:
        def __init__(self, result: int) -> None:
            self.unshare = lambda flags: result

    monkeypatch.setattr(kernel.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kernel, "_libc", lambda: FakeLibc(0))
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is True
    assert warnings == []

    monkeypatch.setattr(kernel, "_libc", lambda: FakeLibc(-1))
    warnings = []
    assert unshare_namespaces(allow_network=False, warnings=warnings) is False
    assert warnings


def test_linux_seccomp_success_and_failure(monkeypatch) -> None:
    import agent_sandbox.kernel as kernel

    class FakeLibc:
        def __init__(self, results: list[int]) -> None:
            values = iter(results)
            self.prctl = lambda *args: next(values)

    monkeypatch.setattr(kernel.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kernel, "_libc", lambda: FakeLibc([0, 0]))
    warnings: list[str] = []
    assert install_seccomp(allow_network=False, warnings=warnings) is True
    assert warnings == []

    monkeypatch.setattr(kernel, "_libc", lambda: FakeLibc([-1, 0]))
    warnings = []
    assert install_seccomp(allow_network=False, warnings=warnings) is False

    monkeypatch.setattr(kernel, "_libc", lambda: FakeLibc([0, -1]))
    warnings = []
    assert install_seccomp(allow_network=False, warnings=warnings) is False
    assert len(warnings) == 1


def test_linux_unsupported_arch(monkeypatch) -> None:
    import agent_sandbox.kernel as kernel

    monkeypatch.setattr(kernel.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kernel, "_architecture", lambda: "mips")
    warnings: list[str] = []
    assert install_seccomp(allow_network=False, warnings=warnings) is False
    assert "unsupported architecture" in warnings[0]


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


def test_create_windows_job_nonwindows(monkeypatch) -> None:
    import agent_sandbox.limits as limits

    monkeypatch.setattr(limits, "_IS_WINDOWS", False)
    warnings: list[str] = []
    assert limits.create_windows_job(1, SandboxPolicy(), warnings) is None


def test_architecture_detection(monkeypatch) -> None:
    import agent_sandbox.kernel as kernel

    monkeypatch.setattr(kernel.platform, "machine", lambda: "arm64")
    assert kernel._architecture() == "aarch64"
    monkeypatch.setattr(kernel.platform, "machine", lambda: "x86_64")
    assert kernel._architecture() == "x86_64"
    monkeypatch.setattr(kernel.platform, "machine", lambda: "mips")
    assert kernel._architecture() == "mips"


def test_libc_loads(monkeypatch) -> None:
    import agent_sandbox.kernel as kernel

    class FakeCDLL:
        def __init__(self, *args, **kwargs) -> None:
            pass

    monkeypatch.setattr(kernel.ctypes, "CDLL", FakeCDLL)
    assert kernel._libc() is not None


def test_unshare_allows_network_branch(monkeypatch) -> None:
    import agent_sandbox.kernel as kernel

    class FakeLibc:
        def __init__(self) -> None:
            self.unshare = lambda flags: 0

    monkeypatch.setattr(kernel.platform, "system", lambda: "Linux")
    monkeypatch.setattr(kernel, "_libc", lambda: FakeLibc())
    warnings: list[str] = []
    assert unshare_namespaces(allow_network=True, warnings=warnings) is True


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
