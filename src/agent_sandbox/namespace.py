"""Optional Linux namespace mitigation for the V5 logical sandbox.

This module deliberately contains no seccomp/BPF code and makes no claim to be
a kernel isolation boundary.  It only attempts ``unshare(2)`` as defence in
depth; the caller must fail closed (or require explicit degraded authorization)
when the call is unavailable or rejected by the kernel.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform

CLONE_NEWNS = 0x00020000
CLONE_NEWIPC = 0x08000000
CLONE_NEWUTS = 0x04000000
CLONE_NEWNET = 0x40000000

NAMESPACE_UNAVAILABLE = "Linux namespaces are unavailable; V5 is running as a logical sandbox only"


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _os_error(code: int) -> str:
    try:
        return os.strerror(code or errno.EPERM)
    except (ValueError, OverflowError):
        return f"errno {code}"


def unshare_namespaces(*, allow_network: bool, warnings: list[str]) -> bool:
    """Attempt to unshare mount/IPC/UTS (and optionally network) namespaces.

    Returns ``True`` only when the kernel accepted the whole request.  On any
    other platform or failure the function returns ``False`` and the caller is
    responsible for fail-closed behavior.
    """

    if not platform.system().lower().startswith("linux"):
        return False
    flags = CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS
    if not allow_network:
        flags |= CLONE_NEWNET
    try:
        libc = _libc()
    except OSError as exc:
        warnings.append(f"unable to load libc for namespace mitigation: {exc}")
        return False
    libc.unshare.argtypes = [ctypes.c_int]
    libc.unshare.restype = ctypes.c_int
    result = int(libc.unshare(flags))
    if result != 0:
        code = int(ctypes.get_errno())
        warnings.append(
            f"unshare(CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWIPC|CLONE_NEWUTS) failed: {_os_error(code)}"
        )
        return False
    return True


__all__ = [
    "CLONE_NEWIPC",
    "CLONE_NEWNS",
    "CLONE_NEWNET",
    "CLONE_NEWUTS",
    "NAMESPACE_UNAVAILABLE",
    "unshare_namespaces",
]
