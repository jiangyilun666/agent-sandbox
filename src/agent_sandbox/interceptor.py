"""AST layer of the V4 dual-layer code gate.

The AST pass runs before compilation and rejects dangerous builtins, dangerous
attributes and any import that is not explicitly enabled by the policy.
The bytecode pass in :mod:`agent_sandbox.bytecode` is the second gate.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Iterable

DANGEROUS_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})

DANGEROUS_ATTRIBUTES = frozenset(
    {
        "__base__",
        "__bases__",
        "__builtins__",
        "__class__",
        "__closure__",
        "__code__",
        "__defaults__",
        "__delattr__",
        "__dict__",
        "__func__",
        "__getattribute__",
        "__globals__",
        "__import__",
        "__kwdefaults__",
        "__loader__",
        "__module__",
        "__mro__",
        "__reduce__",
        "__reduce_ex__",
        "__self__",
        "__setattr__",
        "__spec__",
        "__subclasses__",
        "__traceback__",
        "__wrapped__",
        "_builtins",
        "_current_frames",
        "_ctypes",
        "_dataclasses",
        "_execvpe",
        "_fork_exec",
        "_getframe",
        "_io",
        "_locale",
        "_os",
        "_posixsubprocess",
        "_socket",
        "_spawnvef",
        "_subprocess",
        "_sys",
        "_thread",
        "_types",
        "_warnings",
        "_winapi",
        "CFUNCTYPE",
        "CDLL",
        "LibraryLoader",
        "OleDLL",
        "POINTER",
        "PyDLL",
        "WinDLL",
        "WINFUNCTYPE",
        "ag_code",
        "ag_frame",
        "bltns",
        "builtins",
        "cdata",
        "cdll",
        "codecs",
        "copyreg",
        "cr_code",
        "cr_frame",
        "dlopen",
        "dlsym",
        "environ",
        "environb",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "getenv",
        "gi_code",
        "gi_frame",
        "inspect",
        "linecache",
        "locale",
        "modules",
        "msvcrt",
        "operator",
        "putenv",
        "pythonapi",
        "signal",
        "sys",
        "tb_frame",
        "tb_next",
        "threading",
        "types",
        "unsetenv",
        "warnings",
        "windll",
    }
)

DANGEROUS_NAMES = DANGEROUS_ATTRIBUTES

# Import roots that are denied even when a caller explicitly asks for them.
DANGEROUS_MODULES = frozenset(
    {
        "_ctypes",
        "_io",
        "_posixsubprocess",
        "_socket",
        "_subprocess",
        "_thread",
        "_winapi",
        "asyncio",
        "builtins",
        "code",
        "codecs",
        "codeop",
        "copyreg",
        "ctypes",
        "dataclasses",
        "gc",
        "importlib",
        "inspect",
        "linecache",
        "locale",
        "marshal",
        "msvcrt",
        "multiprocessing",
        "operator",
        "pickle",
        "pkgutil",
        "pty",
        "runpy",
        "shutil",
        "signal",
        "site",
        "sys",
        "tempfile",
        "threading",
        "typing",
        "warnings",
        "zoneinfo",
    }
)

_ATTRIBUTE_BUILTINS = frozenset({"getattr", "setattr", "delattr"})


def is_dangerous_attribute(name: object) -> bool:
    return isinstance(name, str) and name in DANGEROUS_NAMES


def _allowed_roots(allowed_imports: Iterable[str]) -> frozenset[str]:
    return frozenset(str(name).split(".", 1)[0] for name in allowed_imports)


@dataclass(frozen=True)
class StaticViolation:
    line: int
    column: int
    code: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "line": self.line,
            "column": self.column,
            "code": self.code,
            "message": self.message,
        }

    def __str__(self) -> str:
        return f"{self.line}:{self.column}: [{self.code}] {self.message}"


class _Visitor(ast.NodeVisitor):
    def __init__(self, allowed_imports: frozenset[str]) -> None:
        self.allowed_imports = allowed_imports
        self.violations: list[StaticViolation] = []

    def _add(self, node: ast.AST, code: str, message: str) -> None:
        self.violations.append(
            StaticViolation(
                line=getattr(node, "lineno", 1),
                column=getattr(node, "col_offset", 0) + 1,
                code=code,
                message=message,
            )
        )

    def _check_import_root(self, node: ast.AST, module: str) -> None:
        root = module.split(".", 1)[0]
        if root in DANGEROUS_MODULES:
            self._add(node, "dangerous-import", f"import of forbidden module {module!r}")
        elif root not in self.allowed_imports:
            self._add(
                node,
                "import-disabled",
                f"imports are disabled for {module!r}; add it to allowed_imports explicitly",
            )

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in DANGEROUS_BUILTINS:
            self._add(node, "dangerous-builtin", f"use of forbidden builtin {node.id!r}")
        elif node.id == "__builtins__":
            self._add(node, "dangerous-name", "access to '__builtins__' is forbidden")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if is_dangerous_attribute(node.attr):
            self._add(
                node,
                "dangerous-attribute",
                f"access to forbidden attribute {node.attr!r}",
            )
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_import_root(node, alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            self._add(node, "dangerous-import", "relative imports are forbidden")
            return
        module = node.module or ""
        self._check_import_root(node, module)
        for alias in node.names:
            if alias.name == "*":
                self._add(node, "dangerous-import", "star imports are forbidden")
            elif is_dangerous_attribute(alias.name):
                self._add(
                    node,
                    "dangerous-import",
                    f"import of forbidden name {alias.name!r}",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in _ATTRIBUTE_BUILTINS:
            literal = _literal_attribute(node)
            if literal is not None and is_dangerous_attribute(literal):
                self._add(
                    node,
                    "dangerous-getattr",
                    f"{node.func.id}() with forbidden attribute {literal!r}",
                )
        self.generic_visit(node)


def _literal_attribute(node: ast.Call) -> str | None:
    if len(node.args) < 2:
        return None
    candidate = node.args[1]
    if isinstance(candidate, ast.Constant):
        value = candidate.value
        if isinstance(value, bytes):
            try:
                return value.decode("utf-8")
            except UnicodeDecodeError:
                return None
        if isinstance(value, str):
            return value
    return None


def check_code(
    code: str | bytes,
    filename: str = "<sandbox>",
    *,
    allowed_imports: Iterable[str] = (),
) -> list[StaticViolation]:
    if isinstance(code, bytes):
        try:
            code = code.decode("utf-8")
        except UnicodeDecodeError as exc:
            return [
                StaticViolation(
                    line=1,
                    column=1,
                    code="syntax-error",
                    message=f"UnicodeDecodeError: {exc}",
                )
            ]
    if not isinstance(code, str):
        raise TypeError("code must be str or bytes")

    try:
        tree = ast.parse(code, filename=filename, mode="exec")
    except SyntaxError as exc:
        return [
            StaticViolation(
                line=exc.lineno or 1,
                column=exc.offset or 1,
                code="syntax-error",
                message=f"SyntaxError: {exc.msg}",
            )
        ]
    except ValueError as exc:
        return [
            StaticViolation(
                line=1,
                column=1,
                code="syntax-error",
                message=f"ValueError: {exc}",
            )
        ]

    visitor = _Visitor(_allowed_roots(allowed_imports))
    visitor.visit(tree)
    return visitor.violations


def check_source(
    code: str | bytes,
    filename: str = "<sandbox>",
    *,
    allowed_imports: Iterable[str] = (),
) -> list[StaticViolation]:
    return check_code(code, filename=filename, allowed_imports=allowed_imports)


def violations_to_strings(violations: Iterable[StaticViolation]) -> list[str]:
    return [f"ast:{violation}" for violation in violations]


class StaticInterceptor:
    def check(
        self,
        code: str | bytes,
        filename: str = "<sandbox>",
        *,
        allowed_imports: Iterable[str] = (),
    ) -> list[StaticViolation]:
        return check_code(code, filename=filename, allowed_imports=allowed_imports)


check = check_code
Interceptor = StaticInterceptor


__all__ = [
    "DANGEROUS_ATTRIBUTES",
    "DANGEROUS_BUILTINS",
    "DANGEROUS_MODULES",
    "DANGEROUS_NAMES",
    "Interceptor",
    "StaticInterceptor",
    "StaticViolation",
    "check",
    "check_code",
    "check_source",
    "is_dangerous_attribute",
    "violations_to_strings",
]
