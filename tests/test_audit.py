from __future__ import annotations

import sys

import pytest

from agent_sandbox.audit import AuditGuard
from agent_sandbox.errors import SandboxViolationError


def make_guard(
    *,
    allowed_imports: list[str] | None = None,
    allow_network: bool = False,
) -> tuple[AuditGuard, list[str]]:
    violations: list[str] = []
    guard = AuditGuard(
        violations,
        allowed_imports=allowed_imports or [],
        allow_network=allow_network,
    )
    return guard, violations


@pytest.mark.parametrize("event", ["ctypes.dlopen", "ctypes.dlsym", "ctypes.cdata"])
def test_ctypes_events_are_denied(event: str) -> None:
    guard, violations = make_guard()
    with pytest.raises(SandboxViolationError, match="ctypes"):
        guard._hook(event, ())
    assert violations


def test_socket_is_denied_unless_network_is_allowed() -> None:
    guard, _ = make_guard()
    with pytest.raises(SandboxViolationError):
        guard._hook("socket.__new__", (None,))
    allowed, _ = make_guard(allow_network=True)
    allowed._hook("socket.__new__", (None,))


@pytest.mark.parametrize(
    "event",
    [
        "os.system",
        "subprocess.Popen",
        "os.fork",
        "os.exec",
        "os.posix_spawn",
        "os.kill",
        "os.chroot",
        "os.putenv",
        "sys.addaudithook",
        "resource.setrlimit",
    ],
)
def test_process_and_privileged_events_are_denied(event: str) -> None:
    guard, violations = make_guard()
    with pytest.raises(SandboxViolationError):
        guard._hook(event, ())
    assert violations


def test_imports_are_checked_against_the_allowlist() -> None:
    guard, violations = make_guard(allowed_imports=["os"])
    guard._hook("import", ("os",))
    with pytest.raises(SandboxViolationError):
        guard._hook("import", ("socket",))
    with pytest.raises(SandboxViolationError):
        guard._hook("import", ("ctypes",))
    assert violations


def test_exec_is_allowed_only_in_internal_context() -> None:
    guard, _ = make_guard()
    with guard.internal():
        guard._hook("exec", ())
    with pytest.raises(SandboxViolationError):
        guard._hook("exec", ())


def test_unknown_events_pass_through() -> None:
    guard, violations = make_guard()
    guard._hook("object.__getattr__", (object(), "x"))
    assert violations == []


def test_internal_nesting_restores_state() -> None:
    guard, _ = make_guard()
    with guard.internal():
        with guard.internal():
            guard._hook("exec", ())
    with pytest.raises(SandboxViolationError):
        guard._hook("exec", ())


def test_install_calls_sys_addaudithook(monkeypatch) -> None:
    captured = []
    monkeypatch.setattr(sys, "addaudithook", captured.append)
    guard, _ = make_guard()
    guard.install()
    assert captured
    assert callable(captured[0])
