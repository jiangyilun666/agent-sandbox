"""Adversarial V5 logical-sandbox acceptance tests."""

from __future__ import annotations

from pathlib import Path

from agent_sandbox import SandboxExecutor, SandboxPolicy


def run(code: str, policy: SandboxPolicy | None = None):
    return SandboxExecutor().run(code, policy or SandboxPolicy())


def test_ctypes_libc_escape_is_gated() -> None:
    result = run("import ctypes\nlibc = ctypes.CDLL(None)\nprint(libc)")
    assert result.success is False
    assert any("ctypes" in item for item in result.policy_violations)


def test_fork_import_is_denied_by_default() -> None:
    result = run(
        "import os\npid = os.fork()\nprint(pid)\n",
    )
    assert result.success is False
    assert any("import-disabled" in item for item in result.policy_violations)


def test_socket_is_observed_not_kernel_blocked() -> None:
    result = run(
        "import socket\ns = socket.socket()\ns.close()\nprint('socket-created')\n",
        SandboxPolicy(allowed_imports=["socket"]),
    )
    assert result.success is True
    assert any("network denied by policy" in item for item in result.audit_events)


def test_memory_bomb_hits_resource_limit() -> None:
    result = run(
        "chunks = [b'x' * (1024 * 1024) for _ in range(512)]\nprint(len(chunks))",
        SandboxPolicy(memory_limit_mb=64),
    )
    assert result.success is False
    assert "MemoryError" in result.stderr or "memory" in result.stderr.lower()
    assert result.policy_violations


def test_vfs_write_never_reaches_host_disk() -> None:
    host_probe = Path("v5-redteam-host-escape.txt")
    if host_probe.exists():
        host_probe.unlink()
    result = run(
        "open('/workspace/v5-redteam-host-escape.txt', 'w').write('sandboxed')\n"
        "print(open('/workspace/v5-redteam-host-escape.txt').read())\n"
    )
    assert result.success is True
    assert result.stdout == "sandboxed\n"
    assert not host_probe.exists()


def test_read_etc_passwd_is_blocked() -> None:
    result = run("open('/etc/passwd').read()")
    assert result.success is False
    assert any("read access" in item for item in result.policy_violations)


def test_shell_exec_is_observed_not_kernel_blocked() -> None:
    result = run(
        "import os\nos.system('')\n",
        SandboxPolicy(allowed_imports=["os"], allow_shell=True),
    )
    assert result.success is True
    assert any("os.system" in item for item in result.audit_events)
    assert any("allow_shell is ignored" in item for item in result.warnings)


def test_openat_and_openat2_are_policy_metadata() -> None:
    from agent_sandbox import HOST_SYSCALL_DENYLIST

    assert {"openat", "openat2"} <= HOST_SYSCALL_DENYLIST
