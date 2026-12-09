"""Linux kernel isolation: namespaces + seccomp-BPF through ctypes.

The filter is intentionally a denylist of high-risk syscalls.  It is installed
with ``prctl(PR_SET_NO_NEW_PRIVS)`` followed by
``prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)``.  No libseccomp development
headers or Python packages are required: the BPF program is constructed with
the same structs the kernel consumes.
"""

from __future__ import annotations

import ctypes
import errno
import platform
from typing import Iterable

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

CLONE_NEWNS = 0x00020000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWNET = 0x40000000

BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_RET = 0x06

SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

_NR = {
    "x86_64": {
        "read": 0,
        "write": 1,
        "open": 2,
        "close": 3,
        "stat": 4,
        "fstat": 5,
        "lstat": 6,
        "poll": 7,
        "lseek": 8,
        "mmap": 9,
        "mprotect": 10,
        "munmap": 11,
        "brk": 12,
        "rt_sigaction": 13,
        "rt_sigprocmask": 14,
        "ioctl": 16,
        "readv": 19,
        "writev": 20,
        "access": 21,
        "pipe": 22,
        "select": 23,
        "sched_yield": 24,
        "dup": 32,
        "dup2": 33,
        "nanosleep": 35,
        "getpid": 39,
        "socket": 41,
        "connect": 42,
        "accept": 43,
        "sendto": 44,
        "recvfrom": 45,
        "sendmsg": 46,
        "recvmsg": 47,
        "shutdown": 48,
        "bind": 49,
        "listen": 50,
        "getsockname": 51,
        "getpeername": 52,
        "socketpair": 53,
        "setsockopt": 54,
        "getsockopt": 55,
        "clone": 56,
        "fork": 57,
        "vfork": 58,
        "execve": 59,
        "exit": 60,
        "wait4": 61,
        "kill": 62,
        "uname": 63,
        "fcntl": 72,
        "fsync": 74,
        "fdatasync": 75,
        "getcwd": 79,
        "chdir": 80,
        "rename": 82,
        "mkdir": 83,
        "rmdir": 84,
        "creat": 85,
        "link": 86,
        "unlink": 87,
        "symlink": 88,
        "readlink": 89,
        "chmod": 90,
        "chown": 92,
        "getuid": 102,
        "getgid": 104,
        "setuid": 105,
        "setgid": 106,
        "geteuid": 107,
        "getegid": 108,
        "setpgid": 109,
        "getppid": 110,
        "setsid": 112,
        "setreuid": 113,
        "setregid": 114,
        "getgroups": 115,
        "setgroups": 116,
        "setresuid": 117,
        "getresuid": 118,
        "setresgid": 119,
        "getresgid": 120,
        "getpgid": 121,
        "getsid": 124,
        "rt_sigpending": 127,
        "rt_sigtimedwait": 128,
        "rt_sigqueueinfo": 129,
        "sigaltstack": 131,
        "statfs": 137,
        "prctl": 157,
        "arch_prctl": 158,
        "setrlimit": 160,
        "chroot": 161,
        "acct": 163,
        "settimeofday": 164,
        "mount": 165,
        "umount2": 166,
        "swapon": 167,
        "swapoff": 168,
        "reboot": 169,
        "sethostname": 170,
        "setdomainname": 171,
        "iopl": 172,
        "ioperm": 173,
        "init_module": 175,
        "delete_module": 176,
        "quotactl": 179,
        "gettid": 186,
        "futex": 202,
        "sched_getaffinity": 204,
        "set_thread_area": 205,
        "io_setup": 206,
        "io_destroy": 207,
        "io_getevents": 208,
        "io_submit": 209,
        "io_cancel": 210,
        "getdents64": 217,
        "set_tid_address": 218,
        "clock_gettime": 228,
        "clock_getres": 229,
        "exit_group": 231,
        "epoll_wait": 232,
        "epoll_ctl": 233,
        "tgkill": 234,
        "utimes": 235,
        "openat": 257,
        "mkdirat": 258,
        "mknodat": 259,
        "fchownat": 260,
        "futimesat": 261,
        "newfstatat": 262,
        "unlinkat": 263,
        "renameat": 264,
        "linkat": 265,
        "symlinkat": 266,
        "readlinkat": 267,
        "fchmodat": 268,
        "faccessat": 269,
        "pselect6": 270,
        "ppoll": 271,
        "unshare": 272,
        "set_robust_list": 273,
        "get_robust_list": 274,
        "splice": 275,
        "tee": 276,
        "sync_file_range": 277,
        "vmsplice": 278,
        "utimensat": 280,
        "epoll_pwait": 281,
        "signalfd": 282,
        "timerfd_create": 283,
        "eventfd": 284,
        "fallocate": 285,
        "timerfd_settime": 286,
        "timerfd_gettime": 287,
        "accept4": 288,
        "signalfd4": 289,
        "eventfd2": 290,
        "epoll_create1": 291,
        "dup3": 292,
        "pipe2": 293,
        "inotify_init1": 294,
        "preadv": 295,
        "pwritev": 296,
        "rt_tgsigqueueinfo": 297,
        "perf_event_open": 298,
        "recvmmsg": 299,
        "fanotify_init": 300,
        "prlimit64": 302,
        "name_to_handle_at": 303,
        "open_by_handle_at": 304,
        "clock_adjtime": 305,
        "syncfs": 306,
        "sendmmsg": 307,
        "setns": 308,
        "getcpu": 309,
        "process_vm_readv": 310,
        "process_vm_writev": 311,
        "kcmp": 312,
        "finit_module": 313,
        "sched_setattr": 314,
        "sched_getattr": 315,
        "renameat2": 316,
        "seccomp": 317,
        "getrandom": 318,
        "memfd_create": 319,
        "kexec_file_load": 320,
        "bpf": 321,
        "execveat": 322,
        "userfaultfd": 323,
        "membarrier": 324,
        "mlock2": 325,
        "copy_file_range": 326,
        "preadv2": 327,
        "pwritev2": 328,
        "pkey_mprotect": 329,
        "pkey_alloc": 330,
        "pkey_free": 331,
        "statx": 332,
        "io_pgetevents": 333,
        "rseq": 334,
        "pidfd_send_signal": 424,
        "io_uring_setup": 425,
        "io_uring_enter": 426,
        "io_uring_register": 427,
        "open_tree": 428,
        "move_mount": 429,
        "fsopen": 430,
        "fsconfig": 431,
        "fsmount": 432,
        "fspick": 433,
        "pidfd_open": 434,
        "clone3": 435,
        "close_range": 436,
        "openat2": 437,
        "pidfd_getfd": 438,
        "faccessat2": 439,
        "process_madvise": 440,
        "epoll_pwait2": 441,
        "mount_setattr": 442,
        "quotactl_fd": 443,
        "landlock_create_ruleset": 444,
        "landlock_add_rule": 445,
        "landlock_restrict_self": 446,
        "memfd_secret": 447,
        "process_mrelease": 448,
        "futex_waitv": 449,
        "set_mempolicy_home_node": 450,
    },
    "aarch64": {
        "openat": 56,
        "close": 57,
        "stat": 80,
        "fstat": 80,
        "lseek": 62,
        "read": 63,
        "write": 64,
        "readv": 65,
        "writev": 66,
        "mmap": 222,
        "mprotect": 226,
        "munmap": 215,
        "brk": 214,
        "rt_sigaction": 134,
        "rt_sigprocmask": 135,
        "ioctl": 29,
        "getpid": 172,
        "socket": 198,
        "socketpair": 199,
        "bind": 200,
        "listen": 201,
        "accept": 202,
        "connect": 203,
        "getsockname": 204,
        "getpeername": 205,
        "sendto": 206,
        "recvfrom": 207,
        "setsockopt": 208,
        "getsockopt": 209,
        "shutdown": 210,
        "sendmsg": 211,
        "recvmsg": 212,
        "clone": 220,
        "execve": 221,
        "exit": 93,
        "wait4": 260,
        "kill": 129,
        "uname": 160,
        "fcntl": 25,
        "fsync": 82,
        "getcwd": 17,
        "chdir": 49,
        "rename": 82,
        "mkdir": 34,
        "rmdir": 35,
        "unlink": 35,
        "readlink": 78,
        "chmod": 52,
        "chown": 55,
        "getuid": 174,
        "getgid": 176,
        "setuid": 146,
        "setgid": 144,
        "setsid": 157,
        "setgroups": 159,
        "prctl": 167,
        "setrlimit": 164,
        "chroot": 51,
        "mount": 40,
        "umount2": 39,
        "swapon": 224,
        "swapoff": 225,
        "reboot": 142,
        "sethostname": 161,
        "init_module": 105,
        "delete_module": 106,
        "futex": 98,
        "clock_gettime": 113,
        "exit_group": 94,
        "unshare": 97,
        "setns": 268,
        "process_vm_readv": 270,
        "process_vm_writev": 271,
        "perf_event_open": 241,
        "open_by_handle_at": 265,
        "name_to_handle_at": 264,
        "kexec_load": 104,
        "kexec_file_load": 294,
        "bpf": 280,
        "userfaultfd": 282,
        "execveat": 281,
        "seccomp": 277,
        "getrandom": 278,
        "memfd_create": 279,
        "clone3": 435,
        "openat2": 437,
        "io_uring_setup": 425,
        "io_uring_enter": 426,
        "io_uring_register": 427,
        "mount_setattr": 442,
        "landlock_create_ruleset": 444,
        "landlock_add_rule": 445,
        "landlock_restrict_self": 446,
        "pidfd_open": 434,
        "pidfd_getfd": 438,
    },
}

_NETWORK_NAMES = frozenset(
    {
        "accept",
        "accept4",
        "bind",
        "connect",
        "getpeername",
        "getsockname",
        "getsockopt",
        "listen",
        "recvfrom",
        "recvmmsg",
        "recvmsg",
        "sendmmsg",
        "sendmsg",
        "sendto",
        "setsockopt",
        "shutdown",
        "socket",
        "socketpair",
    }
)

_BLOCKED_NAMES = frozenset(
    {
        "acct",
        "add_key",
        "bpf",
        "chroot",
        "clone",
        "clone3",
        "delete_module",
        "execve",
        "execveat",
        "finit_module",
        "fork",
        "init_module",
        "io_uring_enter",
        "io_uring_register",
        "io_uring_setup",
        "kexec_file_load",
        "kexec_load",
        "keyctl",
        "landlock_add_rule",
        "landlock_create_ruleset",
        "landlock_restrict_self",
        "memfd_secret",
        "mount",
        "mount_setattr",
        "name_to_handle_at",
        "open_by_handle_at",
        "open_tree",
        "perf_event_open",
        "pidfd_getfd",
        "pidfd_open",
        "pivot_root",
        "process_vm_readv",
        "process_vm_writev",
        "ptrace",
        "reboot",
        "request_key",
        "seccomp",
        "setns",
        "settimeofday",
        "swapoff",
        "swapon",
        "umount2",
        "unshare",
        "userfaultfd",
        "vfork",
    }
)


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def _architecture() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    return machine


def blocked_syscall_names(*, allow_network: bool) -> set[str]:
    names = set(_BLOCKED_NAMES)
    if not allow_network:
        names.update(_NETWORK_NAMES)
    return names


def blocked_syscall_numbers(*, allow_network: bool, arch: str | None = None) -> list[int]:
    architecture = arch or _architecture()
    table = _NR.get(architecture)
    if table is None:
        return []
    names = blocked_syscall_names(allow_network=allow_network)
    return sorted({table[name] for name in names if name in table})


def build_filter(numbers: Iterable[int]) -> list[tuple[int, int, int, int]]:
    """Build the BPF program as (code, jt, jf, k) tuples."""

    program: list[tuple[int, int, int, int]] = [
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 0)  # seccomp_data.nr
    ]
    for number in numbers:
        program.append((BPF_JMP | BPF_JEQ | BPF_K, 0, 1, number))
        program.append((BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM))
    program.append((BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
    return program


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def unshare_namespaces(*, allow_network: bool, warnings: list[str]) -> bool:
    """Unshare network (unless explicitly allowed), mount, IPC and UTS NS."""

    if not platform.system().lower().startswith("linux"):
        return False
    flags = CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS
    if not allow_network:
        flags |= CLONE_NEWNET
    libc = _libc()
    libc.unshare.argtypes = [ctypes.c_int]
    libc.unshare.restype = ctypes.c_int
    result = int(libc.unshare(flags))
    if result != 0:
        code = ctypes.get_errno()
        warnings.append(
            f"unshare(CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWIPC|CLONE_NEWUTS) failed: {os_error(code)}"
        )
        return False
    return True


def install_seccomp(*, allow_network: bool, warnings: list[str]) -> bool:
    """Install a seccomp-BPF denylist filter with prctl."""

    if not platform.system().lower().startswith("linux"):
        return False
    arch = _architecture()
    if arch not in _NR:
        warnings.append(f"seccomp unavailable: unsupported architecture {arch!r}")
        return False
    numbers = blocked_syscall_numbers(allow_network=allow_network, arch=arch)
    instructions = build_filter(numbers)
    filter_array = (_SockFilter * len(instructions))(
        *(_SockFilter(code, jt, jf, k) for code, jt, jf, k in instructions)
    )
    program = _SockFprog(len(instructions), filter_array)
    libc = _libc()
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        code = ctypes.get_errno()
        warnings.append(f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os_error(code)}")
        return False
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(program), 0, 0) != 0:
        code = ctypes.get_errno()
        warnings.append(f"prctl(PR_SET_SECCOMP) failed: {os_error(code)}")
        return False
    return True


def os_error(code: int) -> str:
    return f"errno {code}: {errno.errorcode.get(code, 'UNKNOWN')}"


__all__ = [
    "SECCOMP_MODE_FILTER",
    "blocked_syscall_names",
    "blocked_syscall_numbers",
    "build_filter",
    "install_seccomp",
    "unshare_namespaces",
]
