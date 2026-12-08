"""Public package facade for agent-sandbox."""

from __future__ import annotations

from .errors import SandboxViolationError
from .interceptor import (
    DANGEROUS_ATTRIBUTES,
    DANGEROUS_BUILTINS,
    DANGEROUS_MODULES,
    StaticViolation,
    check,
    check_code,
    check_source,
)
from .policy import SandboxPolicy
from .runtime import ExecutionResult, SandboxExecutor, run
from .vfs import VFS, SafeOpen, SandboxedOpen, VirtualFileSystem

__version__ = "0.1.0"

__all__ = [
    "DANGEROUS_ATTRIBUTES",
    "DANGEROUS_BUILTINS",
    "DANGEROUS_MODULES",
    "ExecutionResult",
    "SafeOpen",
    "SandboxExecutor",
    "SandboxPolicy",
    "SandboxViolationError",
    "SandboxedOpen",
    "StaticViolation",
    "VFS",
    "VirtualFileSystem",
    "__version__",
    "check",
    "check_code",
    "check_source",
    "run",
]
