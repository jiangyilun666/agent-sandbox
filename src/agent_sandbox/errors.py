"""Exceptions raised by the sandbox."""

from __future__ import annotations


class SandboxViolationError(PermissionError):
    """Raised when sandboxed code attempts an action denied by policy.

    Subclassing :class:`PermissionError` keeps the exception familiar to
    ordinary Python code while making it distinguishable from a genuine
    filesystem permission problem.
    """


__all__ = ["SandboxViolationError"]
