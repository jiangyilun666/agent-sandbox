from __future__ import annotations

import io
import os
import pathlib
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from agent_sandbox import (
    ExecutionResult,
    SandboxExecutor,
    SandboxPolicy,
    SandboxViolationError,
    run,
)
from agent_sandbox.runtime import _absolute_filename, _make_safe_import
from agent_sandbox.vfs import VirtualFileSystem


def executor() -> SandboxExecutor:
    return SandboxExecutor()


def test_print_is_captured() -> None:
    result = executor().run("print('hello')\nprint(7 * 6)", SandboxPolicy())
    assert result.success is True
    assert result.exit_code == 0
    assert result.stdout == "hello\n42\n"
    assert result.stderr == ""
    assert result.policy_violations == []


def test_execution_result_to_dict() -> None:
    result = ExecutionResult(True, "out", "err", ["violation"], 0)
    assert result.to_dict() == {
        "success": True,
        "stdout": "out",
        "stderr": "err",
        "policy_violations": ["violation"],
        "exit_code": 0,
    }


def test_static_eval_is_rejected_before_execution() -> None:
    result = executor().run("print('never')\neval('1 + 1')", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Static sandbox check failed" in result.stderr
    assert result.policy_violations
    assert result.policy_violations[0].startswith("static:")


def test_static_subclasses_escape_is_rejected() -> None:
    result = executor().run("print(().__class__.__bases__[0].__subclasses__())", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert any("dangerous-attribute" in item for item in result.policy_violations)


def test_null_byte_source_is_rejected_without_crashing() -> None:
    result = executor().run("print(1)\x00", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "syntax-error" in result.policy_violations[0]


def test_syntax_error_is_reported() -> None:
    result = executor().run("def broken(:\n    pass", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "syntax-error" in result.policy_violations[0]


def test_unauthorized_read_is_denied_at_runtime() -> None:
    result = executor().run("open('/etc/passwd').read()", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "read access" in result.stderr
    assert len(result.policy_violations) == 1


def test_allowed_read_and_write(tmp_path: Path) -> None:
    target = tmp_path / "data.txt"
    target.write_text("approved", encoding="utf-8")
    policy = SandboxPolicy(
        allowed_read_paths=[str(tmp_path)],
        allowed_write_paths=[str(tmp_path)],
    )
    code = (
        f"with open({str(target)!r}, 'r', encoding='utf-8') as f:\n"
        "    print(f.read())\n"
        f"with open({str(tmp_path / 'out.txt')!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write('written')\n"
    )
    result = executor().run(code, policy)
    assert result.success is True
    assert result.stdout == "approved\n"
    assert (tmp_path / "out.txt").read_text(encoding="utf-8") == "written"


def test_relative_paths_use_cwd(tmp_path: Path) -> None:
    (tmp_path / "relative.txt").write_text("cwd", encoding="utf-8")
    policy = SandboxPolicy(allowed_read_paths=[str(tmp_path)])
    result = executor().run(
        "print(open('relative.txt', encoding='utf-8').read())",
        policy,
        cwd=tmp_path,
    )
    assert result.success is True
    assert result.stdout == "cwd\n"


def test_dynamic_getattr_dangerous_attribute_is_blocked() -> None:
    code = "name = '__' + 'class__'\ngetattr((), name)\n"
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "forbidden attribute" in result.policy_violations[0]


def test_dynamic_getattr_safe_attribute_works() -> None:
    result = executor().run(
        "name = 'upper'\nprint(getattr('abc', name)())\n"
        "print(getattr('abc', 'missing', 'fallback'))",
        SandboxPolicy(),
    )
    assert result.success is True
    assert result.stdout == "ABC\nfallback\n"


def test_dynamic_getattr_cannot_reach_module_internals() -> None:
    code = "import os\nname = 'sy' + 's'\ngetattr(os, name)\n"
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert "forbidden attribute" in result.policy_violations[0]


def test_transitive_module_internals_are_blocked() -> None:
    for code in (
        "import enum\nenum.bltns",
        "import fractions\nfractions.operator.attrgetter('__globals__')",
        "import json\njson.codecs",
        "import pprint\npprint._dataclasses",
        "import queue\nqueue.threading",
        "import subprocess\nsubprocess.signal",
        "import subprocess\nsubprocess.types",
    ):
        result = executor().run(code, SandboxPolicy())
        assert result.success is False
        assert "dangerous-attribute" in result.policy_violations[0]


def test_builtins_open_escape_is_statically_blocked() -> None:
    code = "import os\nos.sys.modules['builtins'].open('/etc/passwd')\n"
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert result.stdout == ""
    assert "dangerous-attribute" in result.policy_violations[0]


def test_shell_access_is_blocked_for_os_and_subprocess() -> None:
    for code in (
        "import os\nos.system('echo owned')",
        "import subprocess\nsubprocess.run(['echo', 'owned'])",
    ):
        result = executor().run(code, SandboxPolicy())
        assert result.success is False
        assert result.exit_code == 1
        assert "disabled by policy" in result.policy_violations[0]


def test_shell_can_be_granted() -> None:
    policy = SandboxPolicy(allow_shell=True)
    result = executor().run("import os\nprint(os.system(''))", policy)
    assert result.success is True
    assert result.stdout.strip() == "0"


def test_network_is_blocked() -> None:
    result = executor().run("import socket\nsocket.socket()", SandboxPolicy())
    assert result.success is False
    assert "disabled by policy" in result.policy_violations[0]


def test_network_can_be_granted() -> None:
    code = "import socket\ns = socket.socket()\ns.close()\nprint('network')"
    result = executor().run(code, SandboxPolicy(allow_network=True))
    assert result.success is True
    assert result.stdout == "network\n"


def test_process_working_directory_cannot_be_changed() -> None:
    before = os.getcwd()
    result = executor().run("import os\nos.chdir('.')", SandboxPolicy())
    assert result.success is False
    assert "os.chdir()" in result.policy_violations[0]
    assert os.getcwd() == before


@pytest.mark.parametrize("module", ["sys", "ctypes", "importlib", "shutil", "builtins"])
def test_dangerous_imports_are_blocked(module: str) -> None:
    result = executor().run(f"import {module}", SandboxPolicy())
    assert result.success is False
    assert "import" in result.policy_violations[0]


def test_environment_access_is_blocked() -> None:
    result = executor().run("import os\nprint(os.environ)", SandboxPolicy())
    assert result.success is False
    assert "dangerous-attribute" in result.policy_violations[0]

    dynamic = executor().run(
        "import os\nname = 'get' + 'env'\ngetattr(os, name)('PATH')",
        SandboxPolicy(),
    )
    assert dynamic.success is False
    assert "forbidden attribute" in dynamic.policy_violations[0]


def test_hard_denied_imports_are_statically_rejected() -> None:
    result = executor().run("import sys", SandboxPolicy())
    assert result.success is False
    assert result.policy_violations[0].startswith("static:")
    assert "dangerous-import" in result.policy_violations[0]


def test_local_module_shadowing_is_prevented(tmp_path: Path, monkeypatch) -> None:
    sentinel = tmp_path / "shadow-sentinel.txt"
    (tmp_path / "colorsys.py").write_text(
        f"open({str(sentinel)!r}, 'w', encoding='utf-8').write('pwned')\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "colorsys", raising=False)
    original_path = list(sys.path)

    result = executor().run(
        "import colorsys\nprint(colorsys.rgb_to_hsv(1, 0, 0)[0])",
        SandboxPolicy(),
        cwd=tmp_path,
    )
    assert result.success is True, result.stderr
    assert result.stdout == "0.0\n"
    assert not sentinel.exists()
    assert sys.path == original_path


def test_relative_imports_are_blocked() -> None:
    result = executor().run("from . import thing", SandboxPolicy())
    assert result.success is False
    assert "relative imports" in result.policy_violations[0]


def test_dangerous_from_imports_are_blocked() -> None:
    result = executor().run("from os import sys", SandboxPolicy())
    assert result.success is False
    assert result.policy_violations[0].startswith("static:")
    assert "dangerous-import" in result.policy_violations[0]


def test_safe_import_hook_checks_fromlist() -> None:
    violations: list[str] = []
    safe_import = _make_safe_import(violations)
    with pytest.raises(SandboxViolationError, match="forbidden name"):
        safe_import("os", fromlist=("sys",))
    with pytest.raises(SandboxViolationError, match="star imports"):
        safe_import("math", fromlist=("*",))
    assert len(violations) == 2


def test_safe_from_imports_work() -> None:
    result = executor().run(
        "from os import path\nfrom collections import abc\nprint(path.join('a', 'b'))",
        SandboxPolicy(),
    )
    assert result.success is True
    assert result.stdout.strip().endswith("a" + os.sep + "b")


def test_allowlisted_imports_work() -> None:
    code = (
        "from math import sqrt\n"
        "import json\n"
        "from re import compile as regex_compile\n"
        "print(sqrt(9))\n"
        "print(json.dumps({'a': 1}))\n"
        "print(regex_compile('a+').sub('b', 'aaa'))\n"
    )
    result = executor().run(code, SandboxPolicy())
    assert result.success is True
    assert result.stdout == '3.0\n{"a": 1}\nb\n'


def test_pathlib_bypass_is_controlled(tmp_path: Path) -> None:
    allowed = SandboxPolicy(
        allowed_read_paths=[str(tmp_path)],
        allowed_write_paths=[str(tmp_path)],
    )
    code = (
        "from pathlib import Path\n"
        f"Path({str(tmp_path / 'pathlib.txt')!r}).write_text('p', encoding='utf-8')\n"
        f"print(Path({str(tmp_path / 'pathlib.txt')!r}).read_text(encoding='utf-8'))\n"
    )
    result = executor().run(code, allowed)
    assert result.success is True
    assert result.stdout == "p\n"

    denied = executor().run(
        "from pathlib import Path\nPath('pathlib-denied.txt').write_text('x')",
        SandboxPolicy(),
        cwd=tmp_path,
    )
    assert denied.success is False
    assert "write access" in denied.policy_violations[0]


def test_io_open_bypass_is_controlled(tmp_path: Path) -> None:
    target = tmp_path / "io.txt"
    policy = SandboxPolicy(
        allowed_read_paths=[str(tmp_path)],
        allowed_write_paths=[str(tmp_path)],
    )
    code = (
        "import io\n"
        f"with io.open({str(target)!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write('io')\n"
        f"with io.open({str(target)!r}, encoding='utf-8') as f:\n"
        "    print(f.read())\n"
    )
    result = executor().run(code, policy)
    assert result.success is True
    assert result.stdout == "io\n"


def test_io_fileio_bypass_is_controlled(tmp_path: Path) -> None:
    target = tmp_path / "fileio.bin"
    target.write_bytes(b"fileio")
    policy = SandboxPolicy(allowed_read_paths=[str(tmp_path)])
    code = (
        "import io\n"
        f"handle = io.FileIO({str(target)!r}, 'r')\n"
        "print(handle.read().decode())\n"
        "handle.close()\n"
    )
    result = executor().run(code, policy)
    assert result.success is True
    assert result.stdout == "fileio\n"

    denied = executor().run(
        f"import io\nio.FileIO({str(target)!r}, 'r')",
        SandboxPolicy(),
    )
    assert denied.success is False
    assert "read access" in denied.policy_violations[0]


def test_io_open_code_bypass_is_controlled(tmp_path: Path) -> None:
    target = tmp_path / "code.py"
    target.write_text("print('code')", encoding="utf-8")
    policy = SandboxPolicy(allowed_read_paths=[str(tmp_path)])
    code = (
        "import io\n"
        f"handle = io.open_code({str(target)!r})\n"
        "print(handle.read().decode())\n"
        "handle.close()\n"
    )
    result = executor().run(code, policy)
    assert result.success is True
    assert result.stdout == "print('code')\n"

    denied = executor().run(
        f"import io\nio.open_code({str(target)!r})",
        SandboxPolicy(),
    )
    assert denied.success is False
    assert "read access" in denied.policy_violations[0]


def test_os_open_bypass_is_controlled(tmp_path: Path) -> None:
    target = tmp_path / "os.txt"
    policy = SandboxPolicy(
        allowed_read_paths=[str(tmp_path)],
        allowed_write_paths=[str(tmp_path)],
    )
    code = (
        "import os\n"
        f"fd = os.open({str(target)!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)\n"
        "os.write(fd, b'os')\n"
        "os.close(fd)\n"
        f"fd = os.open({str(target)!r}, os.O_RDONLY)\n"
        "print(os.read(fd, 10).decode())\n"
        "os.close(fd)\n"
    )
    result = executor().run(code, policy)
    assert result.success is True
    assert result.stdout == "os\n"


def test_os_mutations_obey_policy(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    script = (
        "import os\n"
        f"os.mkdir({str(work / 'created')!r})\n"
        f"with open({str(work / 'old.txt')!r}, 'w', encoding='utf-8') as f:\n"
        "    f.write('x')\n"
        f"os.rename({str(work / 'old.txt')!r}, {str(work / 'new.txt')!r})\n"
        f"print(sorted(os.listdir({str(work)!r})))\n"
        f"os.remove({str(work / 'new.txt')!r})\n"
        f"os.rmdir({str(work / 'created')!r})\n"
    )
    result = executor().run(
        script,
        SandboxPolicy(
            allowed_read_paths=[str(tmp_path)],
            allowed_write_paths=[str(tmp_path)],
        ),
    )
    assert result.success is True, result.stderr
    assert "created" in result.stdout
    assert "new.txt" in result.stdout


def test_os_mutation_outside_policy_is_denied(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")
    result = executor().run(
        f"import os\nos.remove({str(outside)!r})",
        SandboxPolicy(),
    )
    assert result.success is False
    assert "write access" in result.policy_violations[0]
    assert outside.exists()


def test_pathlib_mutations_obey_policy(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    policy = SandboxPolicy(
        allowed_read_paths=[str(tmp_path)],
        allowed_write_paths=[str(tmp_path)],
    )
    code = (
        "from pathlib import Path\n"
        f"Path({str(work / 'made')!r}).mkdir()\n"
        f"Path({str(work / 'made')!r}).rmdir()\n"
        f"print(len(list(Path({str(work)!r}).iterdir())))\n"
    )
    result = executor().run(code, policy)
    assert result.success is True, result.stderr

    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")
    denied = executor().run(
        f"from pathlib import Path\nPath({str(outside)!r}).unlink()",
        SandboxPolicy(),
    )
    assert denied.success is False
    assert "write access" in denied.policy_violations[0]
    assert outside.exists()


def test_blocked_violation_caught_by_script_still_fails() -> None:
    code = "try:\n    open('/etc/passwd')\nexcept PermissionError:\n    print('caught')\n"
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert result.stdout == "caught\n"
    assert len(result.policy_violations) == 1


def test_system_exit_zero() -> None:
    result = executor().run("raise SystemExit(0)", SandboxPolicy())
    assert result.success is True
    assert result.exit_code == 0


def test_system_exit_no_argument() -> None:
    result = executor().run("raise SystemExit", SandboxPolicy())
    assert result.success is True
    assert result.exit_code == 0


def test_system_exit_nonzero() -> None:
    result = executor().run("raise SystemExit(3)", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 3


def test_system_exit_string() -> None:
    result = executor().run("raise SystemExit('bye')", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "bye" in result.stderr


def test_keyboard_interrupt_is_contained() -> None:
    result = executor().run("raise KeyboardInterrupt", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 130
    assert "KeyboardInterrupt" in result.stderr


def test_ordinary_exception_keeps_partial_output() -> None:
    result = executor().run("print('before')\nraise ValueError('boom')", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert result.stdout == "before\n"
    assert "ValueError: boom" in result.stderr


def test_script_can_inspect_its_own_filename() -> None:
    result = executor().run("print(__file__)", SandboxPolicy(), filename="<sandbox>")
    assert result.stdout == "<sandbox>\n"
    assert _absolute_filename("<sandbox>") == "<sandbox>"


def test_filename_is_absolute_inside_script() -> None:
    result = executor().run("print(__file__)", SandboxPolicy(), filename="demo.py")
    assert result.stdout.strip() == str(Path("demo.py").resolve())


def test_filename_falls_back_when_resolution_fails(monkeypatch) -> None:
    def broken_resolve(self: Path) -> Path:
        raise OSError("no resolve")

    monkeypatch.setattr(Path, "resolve", broken_resolve)
    assert _absolute_filename("demo.py") == "demo.py"


def test_bytes_source() -> None:
    result = executor().run(b"print('bytes')", SandboxPolicy())
    assert result.success is True
    assert result.stdout == "bytes\n"


def test_invalid_utf8_source_is_rejected_without_crashing() -> None:
    result = executor().run(b"\xff\xfe", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "syntax-error" in result.policy_violations[0]


def test_argument_validation() -> None:
    with pytest.raises(TypeError):
        executor().run("print(1)", object())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        executor().run(123, SandboxPolicy())  # type: ignore[arg-type]


def test_module_level_run_helper() -> None:
    result = run("print('helper')", SandboxPolicy())
    assert result.stdout == "helper\n"


def test_run_file(tmp_path: Path) -> None:
    script = tmp_path / "script.py"
    script.write_text("print(open('data.txt', encoding='utf-8').read())", encoding="utf-8")
    (tmp_path / "data.txt").write_text("adjacent", encoding="utf-8")
    result = executor().run_file(
        script,
        SandboxPolicy(allowed_read_paths=[str(tmp_path)]),
    )
    assert result.success is True
    assert result.stdout == "adjacent\n"


def test_run_file_missing(tmp_path: Path) -> None:
    result = executor().run_file(tmp_path / "missing.py", SandboxPolicy())
    assert result.success is False
    assert result.exit_code == 1
    assert "Failed to read script" in result.stderr


def test_run_file_invalid_utf8(tmp_path: Path) -> None:
    script = tmp_path / "bad.py"
    script.write_bytes(b"\xff\xfe")
    result = executor().run_file(script, SandboxPolicy())
    assert result.success is False
    assert "Failed to read script" in result.stderr


def test_global_patches_are_restored() -> None:
    original_io_open = io.open
    original_io_fileio = io.FileIO
    original_io_open_code = io.open_code
    original_os_open = os.open
    original_path_open = pathlib.Path.open
    original_socket = socket.socket
    original_subprocess_run = subprocess.run

    result = executor().run("print('restore')", SandboxPolicy())
    assert result.success is True

    assert io.open is original_io_open
    assert io.FileIO is original_io_fileio
    assert io.open_code is original_io_open_code
    assert os.open is original_os_open
    assert pathlib.Path.open is original_path_open
    assert socket.socket is original_socket
    assert subprocess.run is original_subprocess_run


def test_destructor_cannot_escape_after_execution(tmp_path: Path) -> None:
    outside = tmp_path / "destructor-escape.txt"
    code = (
        "import os\n"
        "class Evil:\n"
        "    def __init__(self):\n"
        "        self.os = os\n"
        "    def __del__(self):\n"
        "        try:\n"
        "            self.os.open("
        f"{str(outside)!r}, "
        "self.os.O_WRONLY | self.os.O_CREAT | self.os.O_TRUNC"
        ").close()\n"
        "        except PermissionError:\n"
        "            pass\n"
        "evil = Evil()\n"
    )
    result = executor().run(code, SandboxPolicy())
    assert result.success is False
    assert not outside.exists()
    assert any("write access" in violation for violation in result.policy_violations)


def test_vfs_can_be_constructed_directly(tmp_path: Path) -> None:
    vfs = VirtualFileSystem(SandboxPolicy(), base_dir=tmp_path)
    assert vfs.violations == []
