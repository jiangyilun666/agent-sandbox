from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_sandbox.cli import build_parser, main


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


def test_check_dangerous_human(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "bad.py", "eval('1')\n")
    assert main(["check", str(script)]) == 1
    captured = capsys.readouterr()
    assert "dangerous-builtin" in captured.err
    assert "dangerous construct" in captured.err


def test_check_json_safe(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "safe.py", "print('safe')\n")
    assert main(["check", str(script), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["safe"] is True
    assert payload["exit_code"] == 0
    assert payload["violations"] == []


def test_check_json_dangerous(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "bad.py", "exec('x = 1')\n")
    assert main(["check", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["safe"] is False
    assert payload["violations"][0]["code"] == "dangerous-builtin"


def test_check_missing_file(tmp_path: Path, capsys) -> None:
    assert main(["check", str(tmp_path / "missing.py")]) == 1
    assert "cannot read script" in capsys.readouterr().err


def test_check_missing_file_json(tmp_path: Path, capsys) -> None:
    assert main(["check", str(tmp_path / "missing.py"), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["safe"] is False
    assert payload["violations"][0]["code"] == "io-error"
    assert payload["exit_code"] == 1


def test_check_invalid_utf8(tmp_path: Path, capsys) -> None:
    script = tmp_path / "bad.py"
    script.write_bytes(b"\xff\xfe")
    assert main(["check", str(script)]) == 1
    assert "cannot read script" in capsys.readouterr().err


def test_run_safe_human(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "safe.py", "print('hello', end='')\n")
    assert main(["run", str(script)]) == 0
    captured = capsys.readouterr()
    assert captured.out == "hello\n"
    assert captured.err == ""


def test_run_safe_json(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "safe.py", "print('json')\n")
    assert main(["run", str(script), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is True
    assert payload["stdout"] == "json\n"
    assert payload["policy_violations"] == []
    assert payload["script"] == str(script)


def test_run_denied_read_human(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "read.py", "open('/etc/passwd').read()\n")
    assert main(["run", str(script)]) == 1
    captured = capsys.readouterr()
    assert "SandboxViolationError" in captured.err
    assert "read access" in captured.err


def test_run_denied_json(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "read.py", "open('/etc/passwd').read()\n")
    assert main(["run", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["exit_code"] == 1
    assert payload["policy_violations"]


def test_run_static_rejection_json(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "eval.py", "eval('1 + 1')\n")
    assert main(["run", str(script), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert payload["policy_violations"][0].startswith("static:")


def test_run_static_rejection_human_does_not_duplicate_message(tmp_path: Path, capsys) -> None:
    script = write_script(tmp_path, "eval.py", "eval('1 + 1')\n")
    assert main(["run", str(script)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("dangerous-builtin") == 1


def test_run_caught_violation_prints_summary(tmp_path: Path, capsys) -> None:
    source = "try:\n    open('/etc/passwd')\nexcept PermissionError:\n    print('caught')\n"
    script = write_script(tmp_path, "caught.py", source)
    assert main(["run", str(script)]) == 1
    captured = capsys.readouterr()
    assert captured.out == "caught\n"
    assert "sandbox:" in captured.err
    assert "read access" in captured.err


def test_run_with_allowed_paths(tmp_path: Path, capsys) -> None:
    data = tmp_path / "data.txt"
    data.write_text("allowed", encoding="utf-8")
    source = (
        f"print(open({str(data)!r}, encoding='utf-8').read())\n"
        f"open({str(tmp_path / 'out.txt')!r}, 'w', encoding='utf-8').write('x')\n"
    )
    script = write_script(tmp_path, "paths.py", source)
    assert (
        main(
            [
                "run",
                str(script),
                "--allow-read",
                str(tmp_path),
                "--allow-write",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert capsys.readouterr().out == "allowed\n"
    assert (tmp_path / "out.txt").read_text(encoding="utf-8") == "x"


def test_run_missing_file(tmp_path: Path, capsys) -> None:
    assert main(["run", str(tmp_path / "missing.py")]) == 1
    assert "cannot read script" in capsys.readouterr().err


def test_run_missing_file_json(tmp_path: Path, capsys) -> None:
    assert main(["run", str(tmp_path / "missing.py"), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["success"] is False
    assert "cannot read script" in payload["stderr"]
    assert payload["exit_code"] == 1


def test_run_invalid_utf8(tmp_path: Path, capsys) -> None:
    script = tmp_path / "bad.py"
    script.write_bytes(b"\xff\xfe")
    assert main(["run", str(script)]) == 1
    assert "cannot read script" in capsys.readouterr().err


def test_unknown_command_raises() -> None:
    with pytest.raises(SystemExit):
        main(["unknown"])
