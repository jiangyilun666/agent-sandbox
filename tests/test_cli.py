from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from agent_sandbox.cli import _print_stream, build_parser, main


def write_script(directory: Path, name: str, source: str) -> Path:
    path = directory / name
    path.write_text(source, encoding="utf-8")
    return path


def test_build_parser_requires_command() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


def test_check_safe_human(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "safe.py", "print('safe')\n")
    assert main(["check", str(script)]) == 0
    captured = capsys.readouterr()
    assert "OK" in captured.out
    assert captured.err == ""


def test_check_ast_and_bytecode_human(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "bad.py", "eval('1')\n")
    assert main(["check", str(script)]) == 1
    assert "dangerous-builtin" in capsys.readouterr().err

    imported = write_script(tmp_path, "imported.py", "import os\n")
    assert main(["check", str(imported)]) == 1
    assert "import-disabled" in capsys.readouterr().err

    allowed = write_script(tmp_path, "allowed.py", "import os\nprint(os.getcwd())\n")
    assert main(["check", str(allowed), "--allow-import", "os"]) == 0
    assert "OK" in capsys.readouterr().out


def test_check_json_safe_and_dangerous(tmp_path: Path, capsys) -> None:
    safe = write_script(tmp_path, "safe.py", "print('safe')\n")
    assert main(["check", str(safe), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["safe"] is True
    assert payload["violations"] == []
    assert payload["exit_code"] == 0

    bad = write_script(tmp_path, "bad.py", "eval('1')\n")
    assert main(["check", str(bad), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["safe"] is False
    assert payload["violations"][0]["stage"] == "ast"


def test_check_missing_file(tmp_path: Path, capsys) -> None:
    assert main(["check", str(tmp_path / "missing.py")]) == 1
    assert "cannot read script" in capsys.readouterr().err

    assert main(["check", str(tmp_path / "missing.py"), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["safe"] is False
    assert payload["violations"][0]["stage"] == "io"
    assert payload["exit_code"] == 1


def test_check_invalid_utf8(tmp_path: Path, capsys) -> None:
    script = tmp_path / "bad.py"
    script.write_bytes(b"\xff\xfe")
    assert main(["check", str(script)]) == 1
    assert "cannot read script" in capsys.readouterr().err


def test_run_safe_human_and_json(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "safe.py", "print('hello', end='')\n")
    assert main(["run", str(script)]) == 0
    captured = capsys.readouterr()
    assert captured.out == "hello\n"
    if sys.platform == "win32":
        assert "sandbox warning" in captured.err

    assert main(["run", str(script), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is True
    assert payload["stdout"] == "hello"
    assert payload["backend"]
    assert payload["script"] == str(script)


def test_print_stream_empty_and_missing_newline(capsys) -> None:
    _print_stream("", sys.stdout)
    _print_stream("x", sys.stdout)
    assert capsys.readouterr().out == "x\n"


def test_run_caught_violation_prints_summary(tmp_path: Path, capsys) -> None:
    script = write_script(
        tmp_path,
        "caught.py",
        "try:\n    open('/etc/passwd')\nexcept PermissionError:\n    pass\n",
    )
    assert main(["run", str(script)]) == 1
    captured = capsys.readouterr()
    assert "sandbox:" in captured.err


def test_run_options_are_forwarded(tmp_path: Path, capsys) -> None:
    script = write_script(
        tmp_path,
        "options.py",
        "print(open('/workspace/ok.txt').read())\n",
    )
    policy_dir = tmp_path / "virtual"
    assert (
        main(
            [
                "run",
                str(script),
                "--allow-read",
                str(policy_dir),
                "--allow-write",
                str(policy_dir),
                "--cpu-seconds",
                "2",
                "--max-fds",
                "32",
                "--json",
            ]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False


def test_check_bytecode_only_and_syntax_branches(tmp_path: Path, capsys, monkeypatch) -> None:
    script = write_script(tmp_path, "ctypes.py", "import ctypes\n")
    monkeypatch.setattr("agent_sandbox.cli.check_code", lambda *args, **kwargs: [])
    assert main(["check", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["violations"][0]["stage"] == "bytecode"

    syntax = write_script(tmp_path, "syntax.py", "def broken(:\n")
    monkeypatch.setattr("agent_sandbox.cli.check_code", lambda *args, **kwargs: [])
    assert main(["check", str(syntax)]) == 1
    assert "syntax" in capsys.readouterr().err


def test_check_bytecode_human(tmp_path: Path, capsys, monkeypatch) -> None:
    script = write_script(tmp_path, "ctypes.py", "import ctypes\n")
    monkeypatch.setattr("agent_sandbox.cli.check_code", lambda *args, **kwargs: [])
    assert main(["check", str(script)]) == 1
    assert "IMPORT_NAME" in capsys.readouterr().err


def test_run_denied_read_human_and_json(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "read.py", "open('/etc/passwd').read()\n")
    assert main(["run", str(script)]) == 1
    captured = capsys.readouterr()
    assert "read access" in captured.err

    assert main(["run", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["policy_violations"]
    assert payload["exit_code"] == 1


def test_run_gate_rejection(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "eval.py", "eval('1 + 1')\n")
    assert main(["run", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["backend"] == "ast-gate"
    assert payload["policy_violations"][0].startswith("ast:")


def test_run_import_gate_and_allowed_import(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "imported.py", "import os\nprint(os.getcwd())\n")
    assert main(["run", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["backend"] == "ast-gate"

    assert main(["run", str(script), "--allow-import", "os", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is True
    assert "/" in payload["stdout"]


def test_run_missing_and_invalid_file(tmp_path: Path, capsys) -> None:
    assert main(["run", str(tmp_path / "missing.py")]) == 1
    assert "cannot read script" in capsys.readouterr().err

    assert main(["run", str(tmp_path / "missing.py"), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert "cannot read script" in payload["stderr"]

    bad = tmp_path / "bad.py"
    bad.write_bytes(b"\xff\xfe")
    assert main(["run", str(bad)]) == 1
    assert "cannot read script" in capsys.readouterr().err


def test_run_resource_options(tmp_path: Path, capsys) -> None:
    script = write_script(
        tmp_path,
        "memory.py",
        "value = bytearray(512 * 1024 * 1024)\nprint(len(value))\n",
    )
    assert (
        main(
            [
                "run",
                str(script),
                "--memory-mb",
                "64",
                "--timeout",
                "5",
                "--json",
            ]
        )
        == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert "MemoryError" in payload["stderr"]


def test_run_timeout_option(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "loop.py", "while True:\n    pass\n")
    assert main(["run", str(script), "--timeout", "1", "--json"]) == 124
    payload = json.loads(capsys.readouterr().out)
    assert payload["exit_code"] == 124
    assert "timed out" in payload["stderr"]


def test_unknown_command_raises() -> None:
    with pytest.raises(SystemExit):
        main(["unknown"])


def test_attest_emits_json(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "safe.py", "print('ok')\n")
    assert (
        main(
            [
                "attest",
                str(script),
                "--allow-degraded",
                "--allow-os-open",
                "/workspace",
                "--max-fds",
                "32",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "agent-sandbox.attestation/v5"
    assert payload["verdict"] == "allow"
    assert payload["predicate"]["staticChecksPassed"] is True


def test_attest_denies_dangerous_script(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "bad.py", "eval('1')\n")
    assert main(["attest", str(script), "--allow-degraded"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "deny"
