"""agent-sandbox V5: logical policy enforcement and attestation engine."""

from __future__ import annotations

from .attestation import (
    ENVELOPE_SCHEMA,
    did_key,
    generate_attestation,
    public_key_from_seed,
    sign_attestation,
)
from .audit import AuditGuard
from .backend import run_isolated
from .bytecode import BytecodeViolation, check_bytecode, scan_code
from .credentials import CredentialVault
from .errors import (
    SandboxBackendError,
    SandboxDegradedError,
    SandboxLimitError,
    SandboxViolationError,
)
from .hint import load_policy_from_hint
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
from .policy import HOST_SYSCALL_DENYLIST, SandboxPolicy
from .result import ExecutionResult
from .runtime import SandboxExecutor, run

__version__ = "5.0.1"

__all__ = [
    "AuditGuard",
    "BytecodeViolation",
    "DANGEROUS_ATTRIBUTES",
    "DANGEROUS_BUILTINS",
    "DANGEROUS_MODULES",
    "CredentialVault",
    "ENVELOPE_SCHEMA",
    "ExecutionResult",
    "HOST_SYSCALL_DENYLIST",
    "MemoryFile",
    "MemoryFileSystem",
    "SandboxBackendError",
    "SandboxDegradedError",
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
    "did_key",
    "generate_attestation",
    "load_policy_from_hint",
    "public_key_from_seed",
    "run",
    "run_isolated",
    "scan_code",
    "sign_attestation",
]
