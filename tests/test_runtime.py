from __future__ import annotations

from pathlib import Path

import pytest

from agent_sandbox import (
    ExecutionResult,
    SandboxExecutor,
    SandboxPolicy,
    run,
)


def executor() -> SandboxExecutor:
    return SandboxExecutor()


def test_print_is_captured() -> None:
    result = executor().run("print('hello')\nprint(7 * 6)", SandboxPolicy())
    assert result.success is True
    assert result.exit_code == 0
    assert result.stdout == "hello\n42\n"
    assert result.stderr == ""
    assert result.policy_violations == []
    assert result.backend


def test_execution_result_to_dict() -> None:
    result = ExecutionResult(True, "out", "err", ["violation"], 0, "backend", ["warning"])
    assert result.to_dict() == {
        "success": True,
        "stdout": "out",
        "stderr": "err",
        "policy_violations": ["violation"],
        "exit_code": 0,
        "backend": "backend",
        "warnings": ["warning"],
        "degraded": False,
        "audit_events": [],
        "credentials_masked": 0,
    }


@pytest.mark.parametrize(
    "code, needle",
    [
        ("print('never')\neval('1 + 1')", "dangerous-builtin"),
        ("print(().__class__.__subclasses__())", "dangerous-attribute"),
        ("import os", "import-disabled"),
        ("import ctypes", "dangerous-import"),
        ("from os import sys", "dangerous-import"),
        ("from math import *", "dangerous-import"),
    ],
)
def test_static_gate_rejects(code: str, needle: str) -> None:
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert result.backend == "ast-gate"
    assert any(needle in item for item in result.policy_violations)


def test_bytecode_gate_can_catch_what_ast_monkeypatch_misses(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.runtime.check_code", lambda *args, **kwargs: [])
    result = executor().run("import ctypes", SandboxPolicy())
    assert result.success is False
    assert result.backend == "bytecode-gate"
    assert result.policy_violations


def test_syntax_error() -> None:
    result = executor().run("def broken(:\n    pass", SandboxPolicy())
    assert result.success is False
    assert result.backend == "ast-gate"
    assert "syntax-error" in result.policy_violations[0]


def test_null_byte_and_invalid_utf8() -> None:
    null_result = executor().run("print(1)\x00", SandboxPolicy())
    assert null_result.success is False
    assert "syntax-error" in null_result.policy_violations[0]

    bytes_result = executor().run(b"\xff\xfe", SandboxPolicy())
    assert bytes_result.success is False
    assert bytes_result.backend == "ast-gate"


def test_unauthorized_read_is_denied() -> None:
    result = executor().run("open('/etc/passwd').read()", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "read access" in result.policy_violations[0]
    assert "SandboxViolationError" in result.stderr


def test_memory_vfs_roundtrip_and_seed() -> None:
    policy = SandboxPolicy(initial_files={"/workspace/in.txt": "seed\n"})
    code = (
        "print(open('/workspace/in.txt').read().strip())\n"
        "open('/workspace/out.txt', 'w', encoding='utf-8').write('written')\n"
        "print(open('/workspace/out.txt').read())\n"
    )
    result = executor().run(code, policy)
    assert result.success is True, result.stderr
    assert result.stdout == "seed\nwritten\n"


def test_host_disk_is_never_touched(tmp_path: Path) -> None:
    host_marker = tmp_path / "host-marker-v4.txt"
    script = (
        "open('/workspace/host-marker-v4.txt', 'w').write('memory-only')\n"
        "print(open('/workspace/host-marker-v4.txt').read())\n"
    )
    result = executor().run(script, SandboxPolicy())
    assert result.success is True
    assert result.stdout == "memory-only\n"
    assert not host_marker.exists()


def test_denied_write_and_traversal() -> None:
    denied = executor().run("open('unauthorized.txt', 'w').write('x')", SandboxPolicy())
    assert denied.success is False
    assert "write access" in denied.policy_violations[0]

    traversal = executor().run("open('/workspace/../../etc/passwd').read()", SandboxPolicy())
    assert traversal.success is False
    assert "read access" in traversal.policy_violations[0]


def test_allowed_os_import_uses_memory_vfs() -> None:
    code = (
        "import os\n"
        "print(os.getcwd())\n"
        "os.mkdir('/workspace/from-os')\n"
        "print(os.listdir('/workspace'))\n"
        "fd = os.open('/workspace/fd.txt', os.O_WRONLY | os.O_CREAT | os.O_TRUNC)\n"
        "os.write(fd, b'fd')\n"
        "os.close(fd)\n"
        "print(open('/workspace/fd.txt').read())\n"
    )
    result = executor().run(
        code,
        SandboxPolicy(
            allowed_imports=["os"],
            allowed_os_open_paths=["/workspace"],
        ),
    )
    assert result.success is True, result.stderr
    assert "/" in result.stdout
    assert "from-os" in result.stdout
    assert "fd" in result.stdout


def test_socket_is_observed_not_kernel_blocked() -> None:
    code = "import socket\ns = socket.socket()\ns.close()\nprint('net')\n"
    denied = executor().run(code, SandboxPolicy(allowed_imports=["socket"]))
    assert denied.success is True
    assert any("network denied by policy" in item for item in denied.audit_events)

    allowed = executor().run(
        code,
        SandboxPolicy(allowed_imports=["socket"], allow_network=True),
    )
    assert allowed.success is True
    assert allowed.stdout == "net\n"


def test_shell_is_observed_and_legacy_flag_warns() -> None:
    code = "import os\nos.system('')\n"
    result = executor().run(
        code,
        SandboxPolicy(allowed_imports=["os"], allow_shell=True),
    )
    assert result.success is True
    assert any("os.system" in item for item in result.audit_events)
    assert any("allow_shell is ignored" in item for item in result.warnings)


def test_ctypes_is_hard_blocked_even_if_requested() -> None:
    result = executor().run(
        "import ctypes\nctypes.CDLL(None)\n",
        SandboxPolicy(allowed_imports=["ctypes"]),
    )
    assert result.success is False
    assert result.backend == "ast-gate"
    assert any("ctypes" in item for item in result.policy_violations)


def test_fork_is_denied_before_execution_by_default() -> None:
    code = "import os\nos.fork()\n"
    result = executor().run(code)
    assert result.success is False
    assert any("import-disabled" in item for item in result.policy_violations)


def test_memory_limit_raises_memory_error() -> None:
    result = executor().run(
        "value = bytearray(512 * 1024 * 1024)\nprint(len(value))",
        SandboxPolicy(memory_limit_mb=64),
    )
    assert result.success is False
    assert "MemoryError" in result.stderr
    assert any("memory limit" in item for item in result.policy_violations)


def test_wall_clock_timeout() -> None:
    result = executor().run(
        "while True:\n    pass\n",
        SandboxPolicy(timeout_seconds=1),
    )
    assert result.success is False
    assert result.exit_code == 124
    assert "timed out" in result.stderr
    assert any("timeout" in item for item in result.policy_violations)


def test_output_limit_truncates() -> None:
    result = executor().run(
        "print('x' * 500)",
        SandboxPolicy(max_output_bytes=50),
    )
    assert result.success is True
    assert "output truncated" in result.stdout
    assert any("truncated" in item for item in result.warnings)


def test_system_exit_zero_and_nonzero() -> None:
    zero = executor().run("raise SystemExit(0)", SandboxPolicy())
    assert zero.success is True
    assert zero.exit_code == 0

    no_arg = executor().run("raise SystemExit", SandboxPolicy())
    assert no_arg.success is True

    nonzero = executor().run("raise SystemExit(3)", SandboxPolicy())
    assert nonzero.success is False
    assert nonzero.exit_code == 3

    text = executor().run("raise SystemExit('bye')", SandboxPolicy())
    assert text.success is False
    assert text.exit_code == 1
    assert "bye" in text.stderr


def test_keyboard_interrupt_and_generic_exception() -> None:
    interrupted = executor().run("raise KeyboardInterrupt", SandboxPolicy())
    assert interrupted.exit_code == 130
    assert "KeyboardInterrupt" in interrupted.stderr

    error = executor().run("print('before')\nraise ValueError('boom')", SandboxPolicy())
    assert error.success is False
    assert error.stdout == "before\n"
    assert "ValueError: boom" in error.stderr


def test_destructor_runs_inside_policy() -> None:
    code = (
        "class Evil:\n"
        "    def __init__(self):\n"
        "        self.open = open\n"
        "    def __del__(self):\n"
        "        try:\n"
        "            self.open('/etc/passwd').read()\n"
        "        except PermissionError:\n"
        "            pass\n"
        "evil = Evil()\n"
    )
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert any("read access" in item for item in result.policy_violations)


def test_large_output_and_file_path() -> None:
    result = executor().run("print(__file__)", SandboxPolicy(), filename="demo.py")
    assert result.success is True
    assert result.stdout.strip().endswith("demo.py")


def test_bytes_source_and_type_validation() -> None:
    result = executor().run(b"print('bytes')", SandboxPolicy())
    assert result.success is True
    assert result.stdout == "bytes\n"
    with pytest.raises(TypeError):
        executor().run(123, SandboxPolicy())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        executor().run("print(1)", object())  # type: ignore[arg-type]


def test_run_file(tmp_path: Path) -> None:
    script = tmp_path / "script.py"
    script.write_text("print('file')", encoding="utf-8")
    result = executor().run_file(script, SandboxPolicy())
    assert result.success is True
    assert result.stdout == "file\n"


def test_run_file_missing_and_invalid(tmp_path: Path) -> None:
    missing = executor().run_file(tmp_path / "missing.py", SandboxPolicy())
    assert missing.success is False
    assert "Failed to read script" in missing.stderr

    bad = tmp_path / "bad.py"
    bad.write_bytes(b"\xff\xfe")
    invalid = executor().run_file(bad, SandboxPolicy())
    assert invalid.success is False
    assert "Failed to read script" in invalid.stderr


def test_module_level_run_helper() -> None:
    result = run("print('helper')", SandboxPolicy())
    assert result.stdout == "helper\n"


def test_policy_none_uses_defaults() -> None:
    result = executor().run("print('default')")
    assert result.success is True
    assert result.stdout == "default\n"


def test_compile_error_branch_after_monkeypatched_ast(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.runtime.check_code", lambda *args, **kwargs: [])
    result = executor().run("def broken(:", SandboxPolicy())
    assert result.success is False
    assert result.backend == "ast-gate"
    assert "syntax-error" in result.policy_violations[0]


def test_absolute_filename_fallback(monkeypatch) -> None:
    from agent_sandbox.runtime import _absolute_filename

    monkeypatch.setattr(Path, "resolve", lambda self: (_ for _ in ()).throw(OSError("x")))
    assert _absolute_filename("relative.py") == "relative.py"


def test_run_file_uses_default_policy(tmp_path: Path) -> None:
    script = tmp_path / "script.py"
    script.write_text("print('default-file')", encoding="utf-8")
    result = executor().run_file(script)
    assert result.success is True
    assert result.stdout == "default-file\n"


def test_invalid_utf8_after_monkeypatched_ast(monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.runtime.check_code", lambda *args, **kwargs: [])
    result = executor().run(b"\xff\xfe", SandboxPolicy())
    assert result.success is False
    assert "UnicodeDecodeError" in result.policy_violations[0]


def test_fallback_warning_is_recorded() -> None:
    result = executor().run("print('x')", SandboxPolicy())
    assert result.warnings or result.backend.startswith("linux")


def test_credentials_are_masked_before_execution() -> None:
    secret = "sk-proj-1234567890abcdef"
    result = executor().run(
        f"value = {secret!r}\nprint(value)\n",
        SandboxPolicy(),
    )
    assert result.success is True
    assert secret not in result.stdout
    assert "REDACTED" in result.stdout
    assert result.credentials_masked >= 1
