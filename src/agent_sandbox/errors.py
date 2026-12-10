"""Exceptions and limits shared by the V5 logical sandbox."""

from __future__ import annotations


class SandboxViolationError(PermissionError):
    """Raised when sandboxed code attempts an action denied by policy."""


class SandboxLimitError(SandboxViolationError):
    """Raised when a resource/quota limit is exceeded."""


class SandboxBackendError(RuntimeError):
    """Raised when the isolation backend cannot be started."""


class SandboxDegradedError(SandboxBackendError):
    """Raised when a degraded logical-only mode was not explicitly authorized."""


__all__ = [
    "SandboxBackendError",
    "SandboxDegradedError",
    "SandboxLimitError",
    "SandboxViolationError",
]
