from __future__ import annotations

import sys

import pytest

from agent_sandbox.audit import AuditGuard


def make_guard(
    *,
    allowed_imports: list[str] | None = None,
    allow_network: bool = False,
) -> tuple[AuditGuard, list[str]]:
    events: list[str] = []
    guard = AuditGuard(
        events,
        allowed_imports=allowed_imports or [],
        allow_network=allow_network,
    )
    return guard, events


@pytest.mark.parametrize("event", ["ctypes.dlopen", "ctypes.dlsym", "ctypes.cdata"])
def test_ctypes_events_are_observed(event: str) -> None:
    guard, events = make_guard()
    guard._hook(event, ())
    assert any(event in item for item in events)


def test_socket_is_observed_with_policy_detail() -> None:
    guard, events = make_guard()
    guard._hook("socket.__new__", (None,))
    assert any("network denied by policy" in item for item in events)

    allowed, allowed_events = make_guard(allow_network=True)
    allowed._hook("socket.__new__", (None,))
    assert any("allowed by policy" in item for item in allowed_events)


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
def test_process_and_privileged_events_are_observed(event: str) -> None:
    guard, events = make_guard()
    guard._hook(event, ())
    assert any(event in item for item in events)


def test_imports_are_recorded_against_the_allowlist() -> None:
    guard, events = make_guard(allowed_imports=["os"])
    guard._hook("import", ("os",))
    guard._hook("import", ("socket",))
    guard._hook("import", ("ctypes",))
    assert any("os" in item for item in events)
    assert any("unlisted import 'socket'" in item for item in events)
    assert any("unlisted import 'ctypes'" in item for item in events)


def test_exec_is_observed() -> None:
    guard, events = make_guard()
    guard._hook("exec", ())
    assert "exec" in events


def test_unknown_events_pass_through() -> None:
    guard, events = make_guard()
    guard._hook("object.__getattr__", (object(), "x"))
    assert events == []


def test_install_calls_sys_addaudithook(monkeypatch) -> None:
    captured = []
    monkeypatch.setattr(sys, "addaudithook", captured.append)
    guard, _ = make_guard()
    guard.install()
    assert captured
    assert callable(captured[0])


def test_event_cap_is_bounded() -> None:
    guard, events = make_guard()
    for _ in range(600):
        guard._hook("os.fork", ())
    assert len(events) == 512
