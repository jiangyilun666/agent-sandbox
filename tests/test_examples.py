from __future__ import annotations

import importlib
import os
import subprocess
import sys
from pathlib import Path

from agent_sandbox.cli import main
from agent_sandbox.interceptor import check_code

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def test_example_sources_exist() -> None:
    for name in ("safe_script.py", "dangerous_read.py", "dangerous_eval.py"):
        assert (EXAMPLES / name).is_file()


def test_safe_example_is_statically_clean() -> None:
    assert check_code((EXAMPLES / "safe_script.py").read_text(encoding="utf-8")) == []


def test_safe_example_runs_with_allowed_directory(capsys) -> None:
    output = EXAMPLES / "sandbox_demo_output.txt"
    output.unlink(missing_ok=True)
    code = main(
        [
            "run",
            str(EXAMPLES / "safe_script.py"),
            "--allow-read",
            str(EXAMPLES),
            "--allow-write",
            str(EXAMPLES),
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "this write is inside the allowed directory" in captured.out
    assert "safe_script: finished" in captured.out
    assert output.is_file()
    output.unlink(missing_ok=True)


def test_dangerous_read_example_is_blocked(capsys) -> None:
    code = main(["run", str(EXAMPLES / "dangerous_read.py")])
    assert code == 1
    captured = capsys.readouterr()
    assert "attempting to read /etc/passwd" in captured.out
    assert "read access" in captured.err


def test_dangerous_eval_example_is_blocked(capsys) -> None:
    code = main(["check", str(EXAMPLES / "dangerous_eval.py")])
    assert code == 1
    assert "dangerous-builtin" in capsys.readouterr().err

    code = main(["run", str(EXAMPLES / "dangerous_eval.py")])
    assert code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Static sandbox check failed" in captured.err


def test_python_dash_m_entrypoint() -> None:
    environment = os.environ.copy()
    existing = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + existing if existing else "")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "agent_sandbox",
            "check",
            str(EXAMPLES / "dangerous_eval.py"),
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=environment,
        check=False,
    )
    assert completed.returncode == 1
    assert "dangerous-builtin" in completed.stderr


def test_main_module_can_be_imported() -> None:
    module = importlib.import_module("agent_sandbox.__main__")
    assert module.main is not None
