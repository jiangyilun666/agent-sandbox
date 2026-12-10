from __future__ import annotations

import pytest

from agent_sandbox.interceptor import (
    DANGEROUS_ATTRIBUTES,
    DANGEROUS_BUILTINS,
    DANGEROUS_NAMES,
    Interceptor,
    StaticInterceptor,
    StaticViolation,
    check,
    check_code,
    check_source,
    is_dangerous_attribute,
    violations_to_strings,
)


def test_safe_source_has_no_violations() -> None:
    assert check_code("print('hello')\nvalue = 1 + 2") == []


def test_bytes_source_is_supported() -> None:
    assert check_code(b"print('hello')") == []


def test_non_string_source_is_rejected() -> None:
    with pytest.raises(TypeError):
        check_code(123)  # type: ignore[arg-type]


def test_syntax_error_is_reported_as_violation() -> None:
    violations = check_code("def broken(:\n    pass\n", filename="broken.py")
    assert len(violations) == 1
    assert violations[0].code == "syntax-error"
    assert violations[0].line == 1
    assert "SyntaxError" in violations[0].message


def test_null_byte_source_is_reported_as_violation() -> None:
    violations = check_code("print(1)\x00")
    assert len(violations) == 1
    assert violations[0].code == "syntax-error"
    assert "ValueError" in violations[0].message or "SyntaxError" in violations[0].message


def test_invalid_utf8_source_is_reported_as_violation() -> None:
    violations = check_code(b"\xff\xfe")
    assert len(violations) == 1
    assert violations[0].code == "syntax-error"
    assert "UnicodeDecodeError" in violations[0].message


@pytest.mark.parametrize("name", sorted(DANGEROUS_BUILTINS))
def test_dangerous_builtin_references_are_rejected(name: str) -> None:
    violations = check_code(f"value = {name}\n")
    assert any(v.code == "dangerous-builtin" for v in violations)


def test_dangerous_builtin_call_is_rejected() -> None:
    violations = check_code('eval("1 + 1")')
    assert len(violations) == 1
    assert violations[0].line == 1
    assert violations[0].column == 1
    assert violations[0].code == "dangerous-builtin"


def test_builtins_name_is_rejected() -> None:
    violations = check_code("print(__builtins__)")
    assert len(violations) == 1
    assert violations[0].code == "dangerous-name"


@pytest.mark.parametrize(
    "attribute",
    [
        "__subclasses__",
        "__globals__",
        "__code__",
        "__bases__",
        "__class__",
        "__dict__",
        "__base__",
        "__reduce__",
        "CDLL",
        "dlopen",
    ],
)
def test_dangerous_attributes_are_rejected(attribute: str) -> None:
    violations = check_code(f"value = ().{attribute}")
    assert any(v.code == "dangerous-attribute" and attribute in v.message for v in violations)


def test_getattr_with_dangerous_literal_is_rejected() -> None:
    violations = check_code("getattr((), '__class__')")
    assert len(violations) == 1
    assert violations[0].code == "dangerous-getattr"


@pytest.mark.parametrize("helper", ["setattr", "delattr"])
def test_mutating_helpers_with_dangerous_literal_are_rejected(helper: str) -> None:
    violations = check_code(f"{helper}(object(), '__class__', None)")
    assert any(v.code == "dangerous-getattr" for v in violations)


def test_getattr_with_bytes_literal_is_rejected() -> None:
    violations = check_code("getattr((), b'__globals__')")
    assert len(violations) == 1
    assert violations[0].code == "dangerous-getattr"


def test_getattr_with_undecodable_bytes_is_ignored_by_static_checker() -> None:
    assert check_code(r"getattr((), b'\xff')") == []


def test_getattr_with_safe_literal_is_allowed() -> None:
    assert check_code("getattr('abc', 'upper')") == []


def test_getattr_with_dynamic_name_is_left_to_runtime_guard() -> None:
    assert check_code("name = 'upper'\ngetattr('abc', name)") == []


def test_getattr_with_too_few_arguments_is_left_to_python() -> None:
    assert check_code("getattr(())") == []


def test_getattr_with_non_string_literal_is_left_to_python() -> None:
    assert check_code("getattr((), 42)") == []


def test_re_compile_is_not_mistaken_for_the_builtin() -> None:
    assert check_code("import re\nre.compile('a+')", allowed_imports=["re"]) == []
    assert (
        check_code(
            "from re import compile as regex_compile\nregex_compile('a+')",
            allowed_imports=["re"],
        )
        == []
    )


def test_imports_are_disabled_by_default() -> None:
    violations = check_code("import os\nos.getcwd()")
    assert any(v.code == "import-disabled" for v in violations)


def test_allowed_import_is_accepted() -> None:
    assert check_code("import os\nprint(os.getcwd())", allowed_imports=["os"]) == []


def test_hard_blocked_import_cannot_be_enabled() -> None:
    violations = check_code("import ctypes", allowed_imports=["ctypes"])
    assert any("forbidden module" in v.message for v in violations)


@pytest.mark.parametrize(
    "source",
    [
        "from os import sys",
        "from os import sys as sneaky",
        "from dataclasses import inspect",
        "from fractions import operator",
        "from socket import _socket",
    ],
)
def test_dangerous_from_imports_are_rejected(source: str) -> None:
    violations = check_code(source, allowed_imports=["os", "dataclasses", "fractions", "socket"])
    assert any(v.code == "dangerous-import" for v in violations)


def test_star_imports_are_rejected() -> None:
    violations = check_code("from math import *", allowed_imports=["math"])
    assert len(violations) == 1
    assert violations[0].code == "dangerous-import"


def test_relative_imports_are_rejected() -> None:
    violations = check_code("from . import sibling", allowed_imports=["os"])
    assert any("relative imports" in v.message for v in violations)


def test_safe_from_import_is_allowed() -> None:
    assert (
        check_code("from os import path\nfrom math import sqrt", allowed_imports=["os", "math"])
        == []
    )


@pytest.mark.parametrize(
    "source",
    [
        "import sys",
        "import ctypes.util",
        "import codecs",
        "import dataclasses",
        "import signal",
        "import typing",
        "from sys import path",
        "from importlib import import_module",
        "from . import sibling",
    ],
)
def test_dangerous_module_imports_are_rejected(source: str) -> None:
    violations = check_code(
        source,
        allowed_imports=["sys", "ctypes", "codecs", "dataclasses", "signal", "typing", "importlib"],
    )
    assert any(v.code == "dangerous-import" for v in violations)


def test_conditionally_allowed_modules_are_not_statically_rejected() -> None:
    source = "import os\nimport socket\nimport subprocess"
    assert check_code(source, allowed_imports=["os", "socket", "subprocess"]) == []


@pytest.mark.parametrize(
    "attribute",
    [
        "sys",
        "builtins",
        "modules",
        "_socket",
        "_io",
        "inspect",
        "operator",
        "threading",
        "bltns",
        "codecs",
        "_dataclasses",
        "environ",
        "getenv",
        "signal",
        "_types",
    ],
)
def test_module_internal_attributes_are_rejected(attribute: str) -> None:
    violations = check_code(f"import os\nos.{attribute}", allowed_imports=["os"])
    assert any(v.code == "dangerous-attribute" and attribute in v.message for v in violations)


def test_violation_helpers() -> None:
    violation = StaticViolation(2, 3, "dangerous-builtin", "nope")
    assert violation.to_dict() == {
        "line": 2,
        "column": 3,
        "code": "dangerous-builtin",
        "message": "nope",
    }
    assert str(violation) == "2:3: [dangerous-builtin] nope"
    assert violations_to_strings([violation]) == ["ast:2:3: [dangerous-builtin] nope"]


def test_aliases_cover_same_checker() -> None:
    assert check_source("eval('1')")[0].code == "dangerous-builtin"
    assert check("eval('1')")[0].code == "dangerous-builtin"
    assert StaticInterceptor().check("eval('1')")[0].code == "dangerous-builtin"
    assert Interceptor().check("eval('1')")[0].code == "dangerous-builtin"


def test_dangerous_name_helpers() -> None:
    assert "__subclasses__" in DANGEROUS_ATTRIBUTES
    assert "__subclasses__" in DANGEROUS_NAMES
    assert is_dangerous_attribute("__subclasses__")
    assert not is_dangerous_attribute("upper")
    assert not is_dangerous_attribute(42)
