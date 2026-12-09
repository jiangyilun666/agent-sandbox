"""agent-sandbox V4: kernel-assisted, memory-only agent execution sandbox."""

from __future__ import annotations

from .audit import AuditGuard
from .backend import run_isolated
from .bytecode import BytecodeViolation, check_bytecode, scan_code
from .errors import SandboxBackendError, SandboxLimitError, SandboxViolationError
from .interceptor import (
    DANGEROUS_ATTRIBUTES,
    DANGEROUS_BUILTINS,
    DANGEROUS_MODULES,
    StaticViolation,
    check,
    check_code,
    check_source,
)
from .memfs import MemoryFile, MemoryFileSystem, VirtualFileSystem
from .policy import SandboxPolicy
from .result import ExecutionResult
from .runtime import SandboxExecutor, run

__version__ = "4.0.0"

__all__ = [
    "AuditGuard",
    "BytecodeViolation",
    "DANGEROUS_ATTRIBUTES",
    "DANGEROUS_BUILTINS",
    "DANGEROUS_MODULES",
    "ExecutionResult",
    "MemoryFile",
    "MemoryFileSystem",
    "SandboxBackendError",
    "SandboxExecutor",
    "SandboxLimitError",
    "SandboxPolicy",
    "SandboxViolationError",
    "StaticViolation",
    "VirtualFileSystem",
    "__version__",
    "check",
    "check_bytecode",
    "check_code",
    "check_source",
    "run",
    "run_isolated",
    "scan_code",
]
