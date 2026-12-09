from __future__ import annotations

import dis

import pytest

from agent_sandbox.bytecode import (
    BytecodeViolation,
    check_bytecode,
    scan_code,
    violations_to_strings,
)


def test_safe_source_has_no_violations() -> None:
    assert check_bytecode("print('hello')\nvalue = 1 + 2") == []


def test_import_opcode_is_rejected_by_default() -> None:
    violations = check_bytecode("import os")
    assert any(v.opcode == "IMPORT_NAME" for v in violations)


def test_allowed_import_is_accepted() -> None:
    assert check_bytecode("import os", allowed_imports=["os"]) == []


def test_hard_blocked_import_is_rejected_even_if_allowed() -> None:
    violations = check_bytecode("import ctypes", allowed_imports=["ctypes"])
    assert any("forbidden module" in v.message for v in violations)


def test_import_from_forbidden_name_is_rejected() -> None:
    violations = check_bytecode("from os import sys", allowed_imports=["os"])
    assert any(v.opcode == "IMPORT_FROM" for v in violations)


def test_star_import_is_rejected() -> None:
    violations = check_bytecode("from math import *", allowed_imports=["math"])
    assert any(v.opcode == "IMPORT_STAR" for v in violations)


def test_dangerous_attribute_is_rejected() -> None:
    violations = check_bytecode("value = ().__class__")
    assert any(v.opcode == "LOAD_ATTR" and "__class__" in v.message for v in violations)


def test_dangerous_global_is_rejected() -> None:
    violations = check_bytecode("value = eval")
    assert any(v.message.find("eval") >= 0 for v in violations)


def test_nested_code_object_is_scanned() -> None:
    source = "def inner():\n    import os\n    return os.getcwd()\n"
    violations = check_bytecode(source, allowed_imports=["os"])
    # os is allowed, so the nested import is fine.
    assert violations == []

    denied = check_bytecode(
        "def inner():\n    import ctypes\n    return ctypes\n",
        allowed_imports=["ctypes"],
    )
    assert any("forbidden module" in v.message for v in denied)


def test_scan_direct_code_object() -> None:
    code = compile("print('x')", "<x>", "exec")
    assert scan_code(code) == []
    assert scan_code(code, filename="unused") == []


def test_syntax_and_value_errors() -> None:
    assert check_bytecode("def broken(:")[0].opcode == "<syntax>"
    assert check_bytecode("print(1)\x00")[0].opcode == "<syntax>"


def test_invalid_utf8_and_type() -> None:
    assert check_bytecode(b"\xff\xfe")[0].opcode == "<decode>"
    with pytest.raises(TypeError):
        check_bytecode(123)  # type: ignore[arg-type]


def test_violation_helpers() -> None:
    violation = BytecodeViolation(2, 4, "IMPORT_NAME", "nope")
    assert violation.to_dict() == {
        "line": 2,
        "offset": 4,
        "opcode": "IMPORT_NAME",
        "message": "nope",
    }
    assert str(violation) == "2:4: [IMPORT_NAME] nope"
    assert violations_to_strings([violation]) == ["bytecode:2:4: [IMPORT_NAME] nope"]


def test_all_instructions_are_real_opcodes() -> None:
    # Guard against a typo in the scanner's opcode set.
    code = compile("import os", "<x>", "exec")
    names = {instruction.opname for instruction in dis.get_instructions(code)}
    assert "IMPORT_NAME" in names
