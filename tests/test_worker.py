from __future__ import annotations

import io
import pickle
import sys
from pathlib import Path

import pytest

from agent_sandbox import _stdio_worker
from agent_sandbox.errors import SandboxViolationError
from agent_sandbox.memfs import MemoryFileSystem
from agent_sandbox.policy import SandboxPolicy
from agent_sandbox.worker import (
    _drain_globals,
    _execute,
    _guarded_alloc,
    _make_import,
    _resolve,
    _validate,
    build_builtins,
    execute_payload,
    format_exception,
    trusted_sys_path,
    worker_main,
)


def direct(
    source: str,
    policy: SandboxPolicy | None = None,
    **kwargs,
) -> dict:
    return _execute(
        source,
        policy or SandboxPolicy(allowed_read_paths=["/"], allowed_write_paths=["/"]),
        "<sandbox>",
        "direct-test",
        [],
        install_audit=False,
        **kwargs,
    )


def test_format_exception_includes_frames() -> None:
    try:
        raise ValueError("boom")
    except ValueError as exc:
        text = format_exception(exc)
    assert "ValueError: boom" in text
    assert "sandbox frames" in text


def test_trusted_sys_path_excludes_site_packages() -> None:
    paths = trusted_sys_path()
    assert paths
    assert trusted_sys_path() == paths
    assert all("site-packages" not in path for path in paths)


def test_build_builtins_and_import_hook() -> None:
    policy = SandboxPolicy(allowed_imports=["os"])
    fs = MemoryFileSystem(policy)
    violations: list[str] = []
    safe = build_builtins(fs, policy, violations)
    assert safe["open"].__self__ is fs
    assert "eval" not in safe
    assert "exec" not in safe
    assert "compile" not in safe
    assert safe["__import__"]("os") is not None
    with pytest.raises(SandboxViolationError):
        safe["__import__"]("ctypes")
    assert violations


def test_safe_getattr_blocks_dangerous_names() -> None:
    policy = SandboxPolicy()
    fs = MemoryFileSystem(policy)
    safe = build_builtins(fs, policy, [])
    assert safe["getattr"]("abc", "upper")() == "ABC"
    with pytest.raises(SandboxViolationError):
        safe["getattr"]((), "__class__")


def test_guarded_alloc_raises_memory_error() -> None:
    guarded = _guarded_alloc(bytearray, SandboxPolicy(memory_limit_mb=1), "bytearray")
    with pytest.raises(MemoryError):
        guarded(2 * 1024 * 1024)
    assert guarded(3) == bytearray(3)


def test_make_import_relative_and_denied() -> None:
    violations: list[str] = []
    imp = _make_import(violations, ["os"])
    with pytest.raises(SandboxViolationError):
        imp("os", level=1)
    with pytest.raises(SandboxViolationError):
        imp("socket")
    assert len(violations) == 2


def test_drain_globals() -> None:
    namespace = {"a": 1, "b": object()}
    _drain_globals(namespace)
    assert namespace == {}


def test_format_exception_without_traceback() -> None:
    text = format_exception(RuntimeError("plain"))
    assert "RuntimeError: plain" in text


def test_validate_code_paths() -> None:
    code, violations = _validate("print('x')", "<sandbox>", SandboxPolicy())
    assert code is not None
    assert violations == []

    code, violations = _validate("eval('1')", "<sandbox>", SandboxPolicy())
    assert code is None
    assert violations

    code, violations = _validate("def broken(:", "<sandbox>", SandboxPolicy())
    assert code is None
    assert violations


def test_direct_execute_success() -> None:
    result = direct("print('hello')\nprint(6 * 7)")
    assert result["success"] is True, result
    assert result["stdout"] == "hello\n42\n"
    assert result["backend"] == "direct-test"


def test_direct_execute_memory_vfs() -> None:
    policy = SandboxPolicy(initial_files={"/workspace/in.txt": "seed"})
    result = direct(
        "print(open('/workspace/in.txt').read())\n"
        "open('/workspace/out.txt', 'w').write('out')\n"
        "print(open('/workspace/out.txt').read())",
        policy,
    )
    assert result["success"] is True
    assert result["stdout"] == "seed\nout\n"


def test_direct_execute_import_and_vfs() -> None:
    result = direct(
        "import os\nprint(os.getcwd())\nos.mkdir('/workspace/x')\nprint(os.listdir('/workspace'))",
        SandboxPolicy(allowed_imports=["os"]),
    )
    assert result["success"] is True
    assert "x" in result["stdout"]


def test_direct_execute_exceptions() -> None:
    assert direct("raise SystemExit(3)")["exit_code"] == 3
    assert direct("raise SystemExit")["success"] is True
    assert direct("raise SystemExit('bye')")["exit_code"] == 1
    assert direct("raise KeyboardInterrupt")["exit_code"] == 130
    assert "ValueError" in direct("print('before')\nraise ValueError('boom')")["stderr"]


def test_direct_execute_memory_and_output_limits() -> None:
    memory = direct(
        "bytearray(512 * 1024 * 1024)",
        SandboxPolicy(memory_limit_mb=64),
    )
    assert memory["success"] is False
    assert "MemoryError" in memory["stderr"]

    output = direct("print('x' * 100)", SandboxPolicy(max_output_bytes=10))
    assert "truncated" in output["stdout"]
    assert output["warnings"]


def test_direct_execute_violation_and_destructor() -> None:
    denied = direct("open('/etc/passwd').read()", SandboxPolicy())
    assert denied["success"] is False
    assert denied["policy_violations"]

    destructor = direct(
        "class Evil:\n"
        "    def __init__(self):\n"
        "        self.open = open\n"
        "    def __del__(self):\n"
        "        try:\n"
        "            self.open('/etc/passwd').read()\n"
        "        except PermissionError:\n"
        "            pass\n"
        "evil = Evil()\n",
        SandboxPolicy(),
    )
    assert destructor["success"] is False


def test_execute_payload_branches(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.worker.set_process_group", lambda warnings: False)
    monkeypatch.setattr("agent_sandbox.worker.apply_rlimits", lambda policy, warnings: None)
    monkeypatch.setattr(
        "agent_sandbox.worker.unshare_namespaces",
        lambda **kwargs: False,
    )
    monkeypatch.setattr(
        "agent_sandbox.worker._execute",
        lambda source, policy, filename, backend, warnings, **kwargs: {
            "success": True,
            "stdout": "",
            "stderr": "",
            "policy_violations": [],
            "exit_code": 0,
            "backend": "fake",
            "warnings": warnings,
        },
    )
    result = execute_payload(
        {
            "code": "print(1)",
            "filename": "<x>",
            "policy": SandboxPolicy(allow_shell=True),
        }
    )
    assert result["success"] is True
    assert any("allow_shell" in item for item in result["warnings"])


def test_worker_main_success_and_crash(monkeypatch) -> None:
    sent: list[dict] = []

    class FakeConn:
        def send(self, value: dict) -> None:
            sent.append(value)

        def close(self) -> None:
            sent.append({"closed": True})

    monkeypatch.setattr(
        "agent_sandbox.worker.execute_payload",
        lambda payload: {
            "success": True,
            "stdout": "x",
            "stderr": "",
            "policy_violations": [],
            "exit_code": 0,
            "backend": "test",
            "warnings": [],
        },
    )
    worker_main(FakeConn(), {})  # type: ignore[arg-type]
    assert sent[0]["success"] is True
    assert sent[1] == {"closed": True}

    sent.clear()

    def fail(payload: dict) -> dict:
        raise RuntimeError("boom")

    monkeypatch.setattr("agent_sandbox.worker.execute_payload", fail)
    worker_main(FakeConn(), {})  # type: ignore[arg-type]
    assert sent[0]["success"] is False
    assert "boom" in sent[0]["stderr"]


def test_stdio_worker_main(monkeypatch) -> None:
    payload = {"code": "print(1)", "filename": "<x>", "policy": SandboxPolicy()}
    fake_in = type("FakeIn", (), {})()
    fake_in.buffer = io.BytesIO(pickle.dumps(payload))
    fake_out = type("FakeOut", (), {})()
    fake_out.buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", fake_in)
    monkeypatch.setattr(sys, "stdout", fake_out)
    monkeypatch.setattr(
        "agent_sandbox._stdio_worker.execute_payload",
        lambda value: {
            "success": True,
            "stdout": "",
            "stderr": "",
            "policy_violations": [],
            "exit_code": 0,
            "backend": "test",
            "warnings": [],
        },
    )
    assert _stdio_worker.main() == 0
    result = pickle.loads(fake_out.buffer.getvalue())
    assert result["success"] is True


def test_resolve_failure_and_format_fallback(monkeypatch) -> None:
    class Bad:
        def resolve(self, strict: bool) -> Path:
            raise OSError("bad")

    assert _resolve(Bad()) is None  # type: ignore[arg-type]

    def broken_format(*args: object, **kwargs: object) -> str:
        raise RuntimeError("no")

    monkeypatch.setattr("agent_sandbox.worker.traceback.format_exception_only", broken_format)
    text = format_exception(RuntimeError("plain"))
    assert "RuntimeError" in text


def test_validate_compile_and_bytecode_errors(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.worker.check_code", lambda *args, **kwargs: [])
    code, violations = _validate("def broken(:", "<x>", SandboxPolicy())
    assert code is None
    assert violations

    code, violations = _validate("import ctypes", "<x>", SandboxPolicy())
    assert code is None
    assert violations


def test_direct_gate_and_stderr_truncation() -> None:
    gate = direct("eval('1')")
    assert gate["success"] is False
    assert gate["policy_violations"]

    result = direct(
        "raise ValueError('x' * 500)",
        SandboxPolicy(max_output_bytes=50),
    )
    assert "truncated" in result["stderr"]
    assert result["warnings"]


def test_direct_execute_with_audit_install(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.audit.AuditGuard.install", lambda self: None)
    result = _execute(
        "print('audit')",
        SandboxPolicy(),
        "<x>",
        "direct",
        [],
        install_audit=True,
    )
    assert result["success"] is True


def test_import_error_branch() -> None:
    violations: list[str] = []
    imp = _make_import(violations, ["not_a_real_module_name"])
    with pytest.raises(SandboxViolationError):
        imp("not_a_real_module_name")
    assert violations


def test_execute_payload_linux_and_process_group(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.worker.set_process_group", lambda warnings: True)
    monkeypatch.setattr("agent_sandbox.worker.apply_rlimits", lambda policy, warnings: None)
    monkeypatch.setattr("agent_sandbox.worker.unshare_namespaces", lambda **kwargs: True)
    monkeypatch.setattr(
        "agent_sandbox.worker.backend_label",
        lambda: "linux-namespaces+logical-vfs",
    )
    monkeypatch.setattr(
        "agent_sandbox.worker._execute",
        lambda source, policy, filename, backend, warnings, **kwargs: {
            "success": True,
            "stdout": "",
            "stderr": "",
            "policy_violations": [],
            "exit_code": 0,
            "backend": backend,
            "warnings": warnings,
        },
    )
    monkeypatch.setattr("agent_sandbox.worker.sys.platform", "linux")
    result = execute_payload({"code": "print(1)", "filename": "<x>", "policy": SandboxPolicy()})
    assert result["backend"].startswith("linux")
    assert result["degraded"] is False


def test_execute_payload_fails_closed_without_degraded_authorization(monkeypatch) -> None:
    from agent_sandbox.errors import SandboxDegradedError

    monkeypatch.setattr("agent_sandbox.worker.unshare_namespaces", lambda **kwargs: False)
    called = False

    def fake_execute(*args, **kwargs):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr("agent_sandbox.worker._execute", fake_execute)
    payload = {
        "code": "open('/workspace/should-not-exist', 'w').write('x')",
        "filename": "<x>",
        "policy": SandboxPolicy(allow_degraded=False),
    }
    with pytest.raises(SandboxDegradedError):
        execute_payload(payload)
    assert called is False


def test_linux_namespace_failure_fails_closed(monkeypatch) -> None:
    from agent_sandbox.errors import SandboxDegradedError

    monkeypatch.setattr("agent_sandbox.worker.sys.platform", "linux")
    monkeypatch.setattr("agent_sandbox.worker.unshare_namespaces", lambda **kwargs: False)
    with pytest.raises(SandboxDegradedError):
        execute_payload(
            {
                "code": "print('never')",
                "filename": "<x>",
                "policy": SandboxPolicy(allow_degraded=False),
            }
        )


def test_worker_main_send_failure(monkeypatch) -> None:
    class BadConn:
        def send(self, value: dict) -> None:
            raise OSError("send")

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        "agent_sandbox.worker.execute_payload",
        lambda payload: {
            "success": True,
            "stdout": "",
            "stderr": "",
            "policy_violations": [],
            "exit_code": 0,
            "backend": "test",
            "warnings": [],
        },
    )
    worker_main(BadConn(), {})  # type: ignore[arg-type]


def test_stdio_worker_failure_is_fail_closed(monkeypatch) -> None:
    payload = {"code": "print(1)", "filename": "<x>", "policy": SandboxPolicy()}
    fake_in = type("FakeIn", (), {})()
    fake_in.buffer = io.BytesIO(pickle.dumps(payload))
    fake_out = type("FakeOut", (), {})()
    fake_out.buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", fake_in)
    monkeypatch.setattr(sys, "stdout", fake_out)

    def fail(payload: dict) -> dict:
        raise RuntimeError("degraded")

    monkeypatch.setattr("agent_sandbox._stdio_worker.execute_payload", fail)
    assert _stdio_worker.main() == 1
    result = pickle.loads(fake_out.buffer.getvalue())
    assert result["success"] is False
    assert result["degraded"] is True
    assert result["warnings"]


def test_stdio_worker_degraded_error_is_concise(monkeypatch) -> None:
    from agent_sandbox.errors import SandboxDegradedError

    payload = {"code": "print(1)", "filename": "<x>", "policy": SandboxPolicy()}
    fake_in = type("FakeIn", (), {})()
    fake_in.buffer = io.BytesIO(pickle.dumps(payload))
    fake_out = type("FakeOut", (), {})()
    fake_out.buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", fake_in)
    monkeypatch.setattr(sys, "stdout", fake_out)
    monkeypatch.setattr(
        "agent_sandbox._stdio_worker.execute_payload",
        lambda payload: (_ for _ in ()).throw(SandboxDegradedError("no namespace")),
    )
    assert _stdio_worker.main() == 1
    result = pickle.loads(fake_out.buffer.getvalue())
    assert "SandboxDegradedError: no namespace" in result["stderr"]
    assert "sandbox frames" not in result["stderr"]


def test_linux_namespace_failure_authorized_degrades(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.worker.sys.platform", "linux")
    monkeypatch.setattr("agent_sandbox.worker.unshare_namespaces", lambda **kwargs: False)
    monkeypatch.setattr("agent_sandbox.worker.set_process_group", lambda warnings: True)
    monkeypatch.setattr("agent_sandbox.worker.apply_rlimits", lambda policy, warnings: None)
    monkeypatch.setattr(
        "agent_sandbox.worker._execute",
        lambda source, policy, filename, backend, warnings, **kwargs: {
            "success": True,
            "stdout": "",
            "stderr": "",
            "policy_violations": [],
            "exit_code": 0,
            "backend": backend,
            "warnings": warnings,
        },
    )
    result = execute_payload(
        {
            "code": "print(1)",
            "filename": "<x>",
            "policy": SandboxPolicy(allow_degraded=True),
        }
    )
    assert result["degraded"] is True
    assert result["backend"] == "logical-vfs-fallback"
