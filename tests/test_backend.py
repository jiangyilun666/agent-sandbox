from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace

import pytest

from agent_sandbox.backend import (
    _make_result,
    _read_available,
    _run_multiprocessing,
    _run_subprocess,
    _spawn_main_safe,
    _terminate_multiprocessing,
    _terminate_popen,
    run_isolated,
)
from agent_sandbox.policy import SandboxPolicy


def test_spawn_main_safe_detection(tmp_path, monkeypatch) -> None:
    script = tmp_path / "main.py"
    script.write_text("print('x')", encoding="utf-8")
    monkeypatch.setitem(sys.modules, "__main__", SimpleNamespace(__file__=str(script)))
    assert _spawn_main_safe() is True

    exe = tmp_path / "main.exe"
    exe.write_bytes(b"x")
    monkeypatch.setitem(sys.modules, "__main__", SimpleNamespace(__file__=str(exe)))
    assert _spawn_main_safe() is False

    monkeypatch.setitem(sys.modules, "__main__", SimpleNamespace())
    assert _spawn_main_safe() is False

    monkeypatch.setitem(sys.modules, "__main__", SimpleNamespace(__file__="<stdin>"))
    assert _spawn_main_safe() is False


def test_make_result() -> None:
    warnings: list[str] = []
    result = _make_result(
        {
            "success": True,
            "stdout": "out",
            "stderr": "err",
            "policy_violations": ["v"],
            "exit_code": 0,
            "backend": "test",
            "warnings": ["w", "w"],
            "degraded": True,
            "audit_events": ["os.system"],
            "credentials_masked": 2,
        },
        warnings,
    )
    assert result.to_dict() == {
        "success": True,
        "stdout": "out",
        "stderr": "err",
        "policy_violations": ["v"],
        "exit_code": 0,
        "backend": "test",
        "warnings": ["w"],
        "degraded": True,
        "audit_events": ["os.system"],
        "credentials_masked": 2,
    }


class _Conn:
    def __init__(self, value: object) -> None:
        self.value = value

    def poll(self, timeout: float) -> bool:
        return True

    def recv(self) -> object:
        return self.value


def test_read_available() -> None:
    assert _read_available(_Conn({"x": 1})) == {"x": 1}
    assert _read_available(_Conn("not-a-dict")) is None

    class Bad:
        def poll(self, timeout: float) -> bool:
            raise EOFError

    assert _read_available(Bad()) is None


def test_run_isolated_uses_subprocess_fallback(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.backend._spawn_main_safe", lambda: False)
    result = run_isolated("print('fallback')", SandboxPolicy(timeout_seconds=5))
    assert result.success is True
    assert result.stdout == "fallback\n"
    assert result.backend


def test_run_isolated_rejects_policy_type() -> None:
    with pytest.raises(TypeError):
        run_isolated("print(1)", object())  # type: ignore[arg-type]


class _FakeConn:
    def __init__(self, value: object | None = None) -> None:
        self.value = value
        self.closed = False

    def poll(self, timeout: float) -> bool:
        return self.value is not None

    def recv(self) -> object:
        return self.value

    def close(self) -> None:
        self.closed = True


class _FakeProcess:
    def __init__(self, *, alive: bool = False, exitcode: int | None = 0) -> None:
        self.pid = 1234
        self._alive = alive
        self.exitcode = exitcode
        self.killed = False

    def start(self) -> None:
        pass

    def is_alive(self) -> bool:
        return self._alive

    def kill(self) -> None:
        self.killed = True
        self._alive = False

    def join(self, timeout: float | None = None) -> None:
        self._alive = False


def test_run_multiprocessing_success(monkeypatch) -> None:
    class FakeContext:
        def Pipe(self, duplex: bool):
            return (
                _FakeConn(
                    {
                        "success": True,
                        "stdout": "",
                        "stderr": "",
                        "policy_violations": [],
                        "exit_code": 0,
                        "backend": "fake",
                        "warnings": [],
                    }
                ),
                _FakeConn(),
            )

        def Process(self, *args, **kwargs):
            return _FakeProcess()

    monkeypatch.setattr(
        "agent_sandbox.backend.multiprocessing.get_context",
        lambda name: FakeContext(),
    )
    monkeypatch.setattr("agent_sandbox.backend._IS_WINDOWS", False)
    monkeypatch.setattr("agent_sandbox.backend._IS_POSIX", False)
    result = _run_multiprocessing(
        "print(1)",
        SandboxPolicy(timeout_seconds=0.1),
        filename="<x>",
    )
    assert result.success is True


def test_run_multiprocessing_timeout_and_crash(monkeypatch) -> None:
    class FakeContext:
        def Pipe(self, duplex: bool):
            return _FakeConn(None), _FakeConn()

        def Process(self, *args, **kwargs):
            return _FakeProcess(alive=True)

    monkeypatch.setattr(
        "agent_sandbox.backend.multiprocessing.get_context",
        lambda name: FakeContext(),
    )
    monkeypatch.setattr("agent_sandbox.backend._IS_WINDOWS", False)
    monkeypatch.setattr("agent_sandbox.backend._IS_POSIX", False)
    result = _run_multiprocessing(
        "print(1)",
        SandboxPolicy(timeout_seconds=0.01),
        filename="<x>",
    )
    assert result.exit_code == 124

    class DeadContext(FakeContext):
        def Process(self, *args, **kwargs):
            return _FakeProcess(alive=False, exitcode=1)

    monkeypatch.setattr(
        "agent_sandbox.backend.multiprocessing.get_context",
        lambda name: DeadContext(),
    )
    result = _run_multiprocessing(
        "print(1)",
        SandboxPolicy(timeout_seconds=0.01),
        filename="<x>",
    )
    assert result.success is False
    assert result.policy_violations


def test_run_subprocess_no_output_and_bad_pickle(monkeypatch) -> None:
    class FakePopen:
        pid = 1234
        returncode = 1

        def __init__(self, *args, **kwargs) -> None:
            pass

        def communicate(self, payload, timeout):
            return b"", b"worker stderr"

        def poll(self):
            return 1

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 1

    monkeypatch.setattr("agent_sandbox.backend.subprocess.Popen", FakePopen)
    monkeypatch.setattr("agent_sandbox.backend._IS_WINDOWS", False)
    result = _run_subprocess("print(1)", SandboxPolicy(), filename="<x>")
    assert result.success is False
    assert "worker stderr" in result.stderr

    class BadPicklePopen(FakePopen):
        def communicate(self, payload, timeout):
            return b"not-pickle", b""

    monkeypatch.setattr("agent_sandbox.backend.subprocess.Popen", BadPicklePopen)
    result = _run_subprocess("print(1)", SandboxPolicy(), filename="<x>")
    assert result.success is False
    assert "invalid worker result" in result.stderr

    class StringPopen(FakePopen):
        def communicate(self, payload, timeout):
            import pickle

            return pickle.dumps("not-a-dict"), b""

    monkeypatch.setattr("agent_sandbox.backend.subprocess.Popen", StringPopen)
    result = _run_subprocess("print(1)", SandboxPolicy(), filename="<x>")
    assert result.success is False
    assert "invalid worker result type" in result.stderr


def test_terminate_helpers(monkeypatch) -> None:

    called: list[str] = []

    class Process:
        pid = 123
        killed = False

        def is_alive(self) -> bool:
            return True

        def kill(self) -> None:
            self.killed = True

        def poll(self):
            return None

        def wait(self, timeout=None) -> int:
            return 0

    monkeypatch.setattr("agent_sandbox.backend._IS_POSIX", True)
    monkeypatch.setattr(
        "agent_sandbox.backend.kill_process_group",
        lambda pid, sig: called.append(f"killpg:{pid}:{sig}"),
    )
    monkeypatch.setattr(
        "agent_sandbox.backend.terminate_windows_job",
        lambda job, warnings: called.append(f"job:{job}"),
    )
    process = Process()
    _terminate_multiprocessing(process, 7, [])
    assert process.killed
    assert called

    popen = Process()
    _terminate_popen(popen, 7, [])  # type: ignore[arg-type]
    assert popen.killed


def test_run_subprocess_finally_kills_live_process(monkeypatch) -> None:
    class FakePopen:
        pid = 1234

        def __init__(self, *args, **kwargs) -> None:
            pass

        def communicate(self, payload, timeout):
            import pickle

            return (
                pickle.dumps(
                    {
                        "success": True,
                        "stdout": "",
                        "stderr": "",
                        "policy_violations": [],
                        "exit_code": 0,
                        "backend": "x",
                        "warnings": [],
                    }
                ),
                b"",
            )

        def poll(self):
            return None

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr("agent_sandbox.backend.subprocess.Popen", FakePopen)
    monkeypatch.setattr("agent_sandbox.backend._IS_WINDOWS", False)
    monkeypatch.setattr("agent_sandbox.backend._IS_POSIX", False)
    result = _run_subprocess("print(1)", SandboxPolicy(), filename="<x>")
    assert result.success is True


def test_run_subprocess_timeout(monkeypatch) -> None:
    class FakePopen:
        pid = 1234

        def __init__(self, *args, **kwargs) -> None:
            pass

        def communicate(self, payload, timeout):
            raise subprocess.TimeoutExpired("x", timeout)

        def poll(self):
            return None

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr("agent_sandbox.backend.subprocess.Popen", FakePopen)
    monkeypatch.setattr("agent_sandbox.backend._IS_WINDOWS", False)
    monkeypatch.setattr("agent_sandbox.backend._IS_POSIX", False)
    result = _run_subprocess(
        "while True: pass",
        SandboxPolicy(timeout_seconds=0.01),
        filename="<x>",
    )
    assert result.exit_code == 124
