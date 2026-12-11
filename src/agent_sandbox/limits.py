"""Process-group, rlimit and Windows Job Object controls."""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from typing import Any, Optional

from .policy import SandboxPolicy

_IS_WINDOWS = sys.platform == "win32"
_IS_LINUX = sys.platform.startswith("linux")


def _last_error() -> int:
    """Read errno through a cross-platform ctypes accessor.

    The Windows-only last-error accessor is intentionally not used; Linux
    must be able to import and call this module without an AttributeError.
    """

    getter = getattr(ctypes, "get_errno", None)
    return int(getter()) if getter is not None else 0


def backend_label() -> str:
    if _IS_LINUX:
        return "linux-namespaces+logical-vfs"
    return "logical-vfs-fallback"


def fallback_warning() -> str:
    if _IS_LINUX:
        return ""
    return (
        "Linux namespace mitigation is unavailable on "
        f"{platform.system() or sys.platform}; V5 logical sandbox only. "
        "This is not a kernel isolation boundary and requires explicit "
        "allow_degraded authorization."
    )


def apply_rlimits(policy: SandboxPolicy, warnings: list[str]) -> None:
    """Apply POSIX resource limits in the worker process."""

    try:
        import importlib

        resource: Any = importlib.import_module("resource")
    except ImportError:
        if not _IS_WINDOWS:
            warnings.append("resource module unavailable; rlimits were not applied")
        return

    def set_limit(kind: int, value: int, name: str) -> None:
        try:
            soft, hard = resource.getrlimit(kind)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(kind, (value, value if hard == resource.RLIM_INFINITY else hard))
        except (OSError, ValueError) as exc:
            warnings.append(f"could not apply {name}: {exc}")

    memory = policy.memory_limit_mb * 1024 * 1024
    set_limit(resource.RLIMIT_AS, memory, "RLIMIT_AS")
    set_limit(resource.RLIMIT_CPU, policy.cpu_time_seconds, "RLIMIT_CPU")
    set_limit(resource.RLIMIT_NOFILE, policy.max_file_descriptors, "RLIMIT_NOFILE")
    set_limit(resource.RLIMIT_CORE, 0, "RLIMIT_CORE")
    if hasattr(resource, "RLIMIT_FSIZE"):
        set_limit(resource.RLIMIT_FSIZE, 0, "RLIMIT_FSIZE")


def set_process_group(warnings: list[str]) -> bool:
    """Put the worker into its own POSIX session/process group."""

    if _IS_WINDOWS:
        return False
    setsid = getattr(os, "setsid", None)
    if setsid is None:
        warnings.append("os.setsid is unavailable; process-group cleanup is weaker")
        return False
    getsid = getattr(os, "getsid", None)
    if getsid is not None:
        try:
            if getsid(0) == os.getpid():
                return True
        except OSError:
            pass
    try:
        setsid()
        return True
    except OSError as exc:
        warnings.append(f"could not create a new session: {exc}")
        return False


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _kernel32() -> Any:
    if not _IS_WINDOWS:
        raise OSError("Windows Job Objects are unavailable")
    return ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]


def _windows_active_process_limit(executable: str, base_executable: Optional[str]) -> int:
    """Return the job slot count the worker tree needs.

    A venv ``python.exe`` on Windows is a launcher that starts the real
    interpreter as a child. With an active-process limit of 1 that child
    cannot be created ("Unable to create process using ..."), so a venv gets
    one extra slot. Outside a venv the worker is the real interpreter and one
    slot is enough.
    """

    if not base_executable:
        return 1
    try:
        in_venv = os.path.normcase(os.path.abspath(executable)) != os.path.normcase(
            os.path.abspath(base_executable)
        )
    except OSError:
        return 1
    return 2 if in_venv else 1


def create_windows_job(
    pid: int,
    policy: SandboxPolicy,
    warnings: list[str],
) -> Optional[int]:
    """Limit and own a Windows worker process tree.

    Closing the job with ``KILL_ON_JOB_CLOSE`` is the Windows analogue of
    killing a POSIX process group.
    """

    if not _IS_WINDOWS:
        return None
    kernel32 = _kernel32()
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        warnings.append(f"CreateJobObjectW failed: {_last_error()}")
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (
        0x00000100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | 0x00000008  # JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    )
    # A venv ``python.exe`` on Windows is a launcher that starts the real
    # interpreter as a child process, which needs one extra job slot.
    info.BasicLimitInformation.ActiveProcessLimit = _windows_active_process_limit(
        sys.executable, getattr(sys, "_base_executable", None)
    )
    info.ProcessMemoryLimit = policy.memory_limit_mb * 1024 * 1024
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
        warnings.append(f"SetInformationJobObject failed: {_last_error()}")
        kernel32.CloseHandle(job)
        return None

    process = kernel32.OpenProcess(0x0100 | 0x0001, False, pid)
    if not process:
        warnings.append(f"OpenProcess failed: {_last_error()}")
        kernel32.CloseHandle(job)
        return None
    try:
        if not kernel32.AssignProcessToJobObject(job, process):
            warnings.append(f"AssignProcessToJobObject failed: {_last_error()}")
            kernel32.CloseHandle(job)
            return None
    finally:
        kernel32.CloseHandle(process)
    return int(job)


def terminate_windows_job(job: Optional[int], warnings: list[str]) -> None:
    if not _IS_WINDOWS or job is None:
        return
    kernel32 = _kernel32()
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    if not kernel32.TerminateJobObject(job, 1):
        warnings.append(f"TerminateJobObject failed: {_last_error()}")
    kernel32.CloseHandle(job)


def close_windows_job(job: Optional[int], warnings: list[str]) -> None:
    if not _IS_WINDOWS or job is None:
        return
    kernel32 = _kernel32()
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    if not kernel32.CloseHandle(job):
        warnings.append(f"CloseHandle(job) failed: {_last_error()}")


def kill_process_group(pid: int, *, sig: int = 9) -> None:
    if _IS_WINDOWS:
        raise OSError("process groups are unavailable on Windows")
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        raise OSError("os.killpg is unavailable")
    killpg(pid, sig)


__all__ = [
    "apply_rlimits",
    "backend_label",
    "close_windows_job",
    "create_windows_job",
    "fallback_warning",
    "kill_process_group",
    "set_process_group",
    "terminate_windows_job",
]
