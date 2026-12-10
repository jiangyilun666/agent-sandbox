"""V5 public executor: logical policy gates plus a disposable worker."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .backend import run_isolated
from .bytecode import scan_code
from .bytecode import violations_to_strings as bytecode_strings
from .credentials import CredentialVault, merge, scan_text
from .interceptor import check_code
from .interceptor import violations_to_strings as ast_strings
from .policy import SandboxPolicy
from .result import ExecutionResult

_BACKEND_DESCRIPTION = (
    "V5 logical sandbox: AST/bytecode policy, memory VFS and attestation "
    "(not a kernel isolation boundary)"
)


def _gate_failure(
    violations: list[str],
    backend: str,
    *,
    warnings: list[str] | None = None,
) -> ExecutionResult:
    return ExecutionResult(
        success=False,
        stdout="",
        stderr=f"{_BACKEND_DESCRIPTION}\nGate rejected the program:\n" + "\n".join(violations),
        policy_violations=violations,
        exit_code=1,
        backend=backend,
        warnings=warnings or [],
    )


class SandboxExecutor:
    """Execute Python source under the V5 logical-policy model.

    The executor does not claim OS isolation.  It enforces import/attribute
    policy, redirects file I/O into a memory VFS and can optionally request a
    Linux namespace as defence in depth.  When that namespace is unavailable,
    the policy must explicitly set ``allow_degraded=True`` or the worker fails
    closed with ``SandboxDegradedError``.
    """

    def run(
        self,
        code: str | bytes,
        policy: SandboxPolicy | None = None,
        filename: str = "<sandbox>",
    ) -> ExecutionResult:
        if policy is None:
            policy = SandboxPolicy()
        if not isinstance(policy, SandboxPolicy):
            raise TypeError("policy must be a SandboxPolicy")
        if not isinstance(code, (str, bytes)):
            raise TypeError("code must be str or bytes")

        if isinstance(code, bytes):
            try:
                source = code.decode("utf-8")
            except UnicodeDecodeError as exc:
                return _gate_failure(
                    [f"ast:syntax-error: UnicodeDecodeError: {exc}"],
                    "ast-gate",
                )
        else:
            source = code

        vault = merge([CredentialVault.from_environment(), scan_text(source)])
        masked_source = vault.mask_text(source)

        ast_violations = check_code(
            masked_source,
            filename=filename,
            allowed_imports=policy.allowed_imports,
        )
        if ast_violations:
            result = _gate_failure(ast_strings(ast_violations), "ast-gate")
            result.credentials_masked = vault.masked_count
            return result

        try:
            compiled = compile(masked_source, filename, "exec")
        except (SyntaxError, ValueError) as exc:
            result = _gate_failure([f"ast:syntax-error: {exc}"], "ast-gate")
            result.credentials_masked = vault.masked_count
            return result
        bytecode_violations = scan_code(
            compiled,
            filename=filename,
            allowed_imports=policy.allowed_imports,
        )
        if bytecode_violations:
            result = _gate_failure(
                bytecode_strings(bytecode_violations),
                "bytecode-gate",
            )
            result.credentials_masked = vault.masked_count
            return result

        result = run_isolated(
            masked_source,
            policy,
            filename=_absolute_filename(filename),
        )
        result.credentials_masked = max(result.credentials_masked, vault.masked_count)
        return result

    def run_file(
        self,
        path: str | os.PathLike[str],
        policy: SandboxPolicy | None = None,
        *,
        encoding: str = "utf-8",
    ) -> ExecutionResult:
        script = Path(path)
        try:
            source = script.read_text(encoding=encoding)
        except (OSError, UnicodeError) as exc:
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=f"Failed to read script {str(script)!r}: {exc}",
                policy_violations=[],
                exit_code=1,
                backend="host-input",
                warnings=[],
            )
        return self.run(
            source,
            policy if policy is not None else SandboxPolicy(),
            filename=str(script.resolve()),
        )


def _absolute_filename(filename: str) -> str:
    if filename.startswith("<") and filename.endswith(">"):
        return filename
    try:
        return str(Path(filename).resolve())
    except (OSError, RuntimeError):
        return filename


def run(
    code: str | bytes,
    policy: SandboxPolicy | None = None,
    filename: str = "<sandbox>",
    **kwargs: Any,
) -> ExecutionResult:
    return SandboxExecutor().run(code, policy, filename=filename, **kwargs)


__all__ = [
    "ExecutionResult",
    "SandboxExecutor",
    "run",
]
