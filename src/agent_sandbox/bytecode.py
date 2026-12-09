"""Bytecode-level second gate.

``dis.get_instructions`` exposes the already-compiled ``co_code`` stream.  The
scanner walks nested code objects (functions, classes, comprehensions), so an
attacker cannot hide an import or attribute load inside a ``MAKE_FUNCTION``.
"""

from __future__ import annotations

import dis
import types
from dataclasses import dataclass
from typing import Iterable

from .interceptor import (
    DANGEROUS_ATTRIBUTES,
    DANGEROUS_BUILTINS,
    DANGEROUS_MODULES,
)

_IMPORT_OPS = frozenset({"IMPORT_NAME", "IMPORT_FROM", "IMPORT_STAR"})
_ATTR_OPS = frozenset({"LOAD_ATTR", "LOAD_METHOD", "STORE_ATTR", "DELETE_ATTR"})
_GLOBAL_OPS = frozenset({"LOAD_GLOBAL", "LOAD_NAME"})


@dataclass(frozen=True)
class BytecodeViolation:
    line: int
    offset: int
    opcode: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "line": self.line,
            "offset": self.offset,
            "opcode": self.opcode,
            "message": self.message,
        }

    def __str__(self) -> str:
        return f"{self.line}:{self.offset}: [{self.opcode}] {self.message}"


def _line_number(instruction: dis.Instruction) -> int:
    positions = getattr(instruction, "positions", None)
    if positions is not None and positions.lineno is not None:
        return int(positions.lineno)
    if instruction.starts_line is not None:
        return int(instruction.starts_line)
    return 0


def _allowed_roots(allowed_imports: Iterable[str]) -> frozenset[str]:
    return frozenset(str(name).split(".", 1)[0] for name in allowed_imports)


def _scan(
    code: types.CodeType,
    allowed: frozenset[str],
    out: list[BytecodeViolation],
) -> None:
    for instruction in dis.get_instructions(code):
        opname = instruction.opname
        line = _line_number(instruction)
        arg = instruction.argval
        if opname == "IMPORT_NAME":
            module = str(arg)
            root = module.split(".", 1)[0]
            if root in DANGEROUS_MODULES:
                out.append(
                    BytecodeViolation(
                        line=line,
                        offset=instruction.offset,
                        opcode=opname,
                        message=f"bytecode import of forbidden module {module!r}",
                    )
                )
            elif root not in allowed:
                out.append(
                    BytecodeViolation(
                        line=line,
                        offset=instruction.offset,
                        opcode=opname,
                        message=(f"bytecode import {module!r} is not in allowed_imports"),
                    )
                )
        elif opname == "IMPORT_FROM":
            name = str(arg)
            if name in DANGEROUS_ATTRIBUTES:
                out.append(
                    BytecodeViolation(
                        line=line,
                        offset=instruction.offset,
                        opcode=opname,
                        message=f"bytecode import of forbidden name {name!r}",
                    )
                )
        elif opname == "IMPORT_STAR":
            out.append(
                BytecodeViolation(
                    line=line,
                    offset=instruction.offset,
                    opcode=opname,
                    message="star imports are forbidden at bytecode level",
                )
            )
        elif opname in _ATTR_OPS and str(arg) in DANGEROUS_ATTRIBUTES:
            out.append(
                BytecodeViolation(
                    line=line,
                    offset=instruction.offset,
                    opcode=opname,
                    message=f"bytecode access to forbidden attribute {arg!r}",
                )
            )
        elif opname in _GLOBAL_OPS and (str(arg) in DANGEROUS_BUILTINS or arg == "__builtins__"):
            out.append(
                BytecodeViolation(
                    line=line,
                    offset=instruction.offset,
                    opcode=opname,
                    message=f"bytecode reference to forbidden name {arg!r}",
                )
            )

    for constant in code.co_consts:
        if isinstance(constant, types.CodeType):
            _scan(constant, allowed, out)


def scan_code(
    code: types.CodeType,
    *,
    filename: str = "<sandbox>",
    allowed_imports: Iterable[str] = (),
) -> list[BytecodeViolation]:
    """Scan a compiled code object and all nested code objects."""

    out: list[BytecodeViolation] = []
    _scan(code, _allowed_roots(allowed_imports), out)
    if filename:
        # Kept as an explicit parameter for API symmetry with the AST checker.
        pass
    return out


def check_bytecode(
    source: str | bytes,
    *,
    filename: str = "<sandbox>",
    allowed_imports: Iterable[str] = (),
) -> list[BytecodeViolation]:
    if isinstance(source, bytes):
        try:
            source = source.decode("utf-8")
        except UnicodeDecodeError as exc:
            return [
                BytecodeViolation(
                    line=1,
                    offset=0,
                    opcode="<decode>",
                    message=f"UnicodeDecodeError: {exc}",
                )
            ]
    if not isinstance(source, str):
        raise TypeError("source must be str or bytes")
    try:
        code = compile(source, filename, "exec")
    except SyntaxError as exc:
        return [
            BytecodeViolation(
                line=exc.lineno or 1,
                offset=exc.offset or 0,
                opcode="<syntax>",
                message=f"SyntaxError: {exc.msg}",
            )
        ]
    except ValueError as exc:
        return [
            BytecodeViolation(
                line=1,
                offset=0,
                opcode="<syntax>",
                message=f"ValueError: {exc}",
            )
        ]
    return scan_code(code, filename=filename, allowed_imports=allowed_imports)


def violations_to_strings(violations: Iterable[BytecodeViolation]) -> list[str]:
    return [f"bytecode:{violation}" for violation in violations]


__all__ = [
    "BytecodeViolation",
    "check_bytecode",
    "scan_code",
    "violations_to_strings",
]
