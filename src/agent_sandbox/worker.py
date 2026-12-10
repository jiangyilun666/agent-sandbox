"""Disposable worker process for the V5 logical sandbox.

The worker owns the only copy of the in-memory VFS.  It applies import/AST
policy, can optionally request a Linux namespace as defence in depth, scrubs
known credentials from its environment and records audit events for the
attestation receipt.  It is not a kernel isolation boundary.
"""

from __future__ import annotations

import builtins
import gc
import io
import sys
import sysconfig
import traceback
from contextlib import redirect_stderr, redirect_stdout
from multiprocessing.connection import Connection
from pathlib import Path
from types import CodeType
from typing import Any, Callable, Optional

from .audit import AuditGuard
from .bytecode import scan_code
from .bytecode import violations_to_strings as bytecode_strings
from .credentials import CredentialVault
from .errors import SandboxDegradedError, SandboxViolationError
from .interceptor import (
    DANGEROUS_MODULES,
    check_code,
    is_dangerous_attribute,
)
from .interceptor import (
    violations_to_strings as ast_strings,
)
from .limits import (
    apply_rlimits,
    backend_label,
    fallback_warning,
    set_process_group,
)
from .memfs import MemoryFileSystem
from .namespace import unshare_namespaces
from .policy import HOST_SYSCALL_DENYLIST, SandboxPolicy

_REAL_IMPORT = builtins.__import__

_SAFE_BUILTIN_NAMES = (
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BufferError",
    "EOFError",
    "Ellipsis",
    "Exception",
    "ImportError",
    "IndexError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "NameError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PermissionError",
    "RuntimeError",
    "StopIteration",
    "SyntaxError",
    "SystemExit",
    "TypeError",
    "UnicodeError",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    "__build_class__",
    "abs",
    "all",
    "any",
    "ascii",
    "bin",
    "bool",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "complex",
    "dict",
    "divmod",
    "enumerate",
    "filter",
    "float",
    "format",
    "frozenset",
    "hash",
    "hex",
    "id",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "list",
    "map",
    "max",
    "min",
    "next",
    "object",
    "oct",
    "ord",
    "pow",
    "print",
    "property",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "zip",
)

_TRUSTED_SYS_PATH: Optional[list[str]] = None


def _resolve(path: Path) -> Optional[Path]:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None


def trusted_sys_path() -> list[str]:
    """Cache stdlib-only sys.path entries to defeat local module shadowing."""

    global _TRUSTED_SYS_PATH
    if _TRUSTED_SYS_PATH is not None:
        return list(_TRUSTED_SYS_PATH)
    roots: list[Path] = []
    for key in ("stdlib", "platstdlib"):
        value = sysconfig.get_path(key)
        if value:
            resolved = _resolve(Path(value))
            if resolved is not None:
                roots.append(resolved)
    excluded: list[Path] = []
    for key in ("purelib", "platlib"):
        value = sysconfig.get_path(key)
        if value:
            resolved = _resolve(Path(value))
            if resolved is not None:
                excluded.append(resolved)
    base = _resolve(Path(sys.base_prefix))
    dll = _resolve(Path(sys.base_prefix) / "DLLs")
    trusted: list[str] = []
    for entry in sys.path:
        if not entry:
            continue
        candidate = _resolve(Path(entry))
        if candidate is None:
            continue
        if any(candidate == root or root in candidate.parents for root in excluded):
            continue
        if any(candidate == root or root in candidate.parents for root in roots):
            trusted.append(entry)
        elif dll is not None and candidate == dll:
            trusted.append(entry)
        elif base is not None and candidate == base / "Lib":
            trusted.append(entry)
    _TRUSTED_SYS_PATH = trusted
    return list(trusted)


def _make_import(violations: list[str], allowed_imports: list[str]) -> Callable[..., Any]:
    allowed = frozenset(allowed_imports)

    def safe_import(
        name: str,
        globals: Optional[dict[str, Any]] = None,
        locals: Optional[dict[str, Any]] = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> Any:
        if level:
            _deny_import(name, "relative imports are forbidden", violations)
        root = name.split(".", 1)[0]
        if root in DANGEROUS_MODULES or root not in allowed:
            _deny_import(name, "module is not in allowed_imports", violations)
        try:
            return _REAL_IMPORT(name, globals, locals, fromlist, level)
        except ImportError as exc:
            _deny_import(name, f"import failed: {exc}", violations)

    return safe_import


def _deny_import(name: str, reason: str, violations: list[str]) -> None:
    message = f"Sandbox denied import of {name!r}: {reason}"
    violations.append(message)
    raise SandboxViolationError(message)


def _make_getattr(violations: list[str]) -> Callable[..., Any]:
    def safe_getattr(obj: object, name: object, *default: object) -> Any:
        if isinstance(name, str) and is_dangerous_attribute(name):
            message = f"Sandbox denied access to forbidden attribute {name!r}"
            violations.append(message)
            raise SandboxViolationError(message)
        return getattr(obj, name, *default)  # type: ignore[call-overload]

    return safe_getattr


def _guarded_alloc(
    original: Callable[..., Any],
    policy: SandboxPolicy,
    name: str,
) -> Callable[..., Any]:
    limit = policy.memory_limit_mb * 1024 * 1024

    def guarded(*args: object, **kwargs: object) -> Any:
        if args and isinstance(args[0], int) and args[0] > limit:
            raise MemoryError(f"{name} allocation exceeds policy limit")
        return original(*args, **kwargs)

    return guarded


def build_builtins(
    fs: MemoryFileSystem,
    policy: SandboxPolicy,
    violations: list[str],
) -> dict[str, Any]:
    safe: dict[str, Any] = {name: getattr(builtins, name) for name in _SAFE_BUILTIN_NAMES}
    safe["open"] = fs.open
    safe["getattr"] = _make_getattr(violations)
    safe["__import__"] = _make_import(violations, policy.allowed_imports)
    safe["bytearray"] = _guarded_alloc(builtins.bytearray, policy, "bytearray")
    safe["bytes"] = _guarded_alloc(builtins.bytes, policy, "bytes")
    return safe


def format_exception(exc: BaseException) -> str:
    """Format without linecache/source reads (those may touch the host)."""

    try:
        head = "".join(traceback.format_exception_only(type(exc), exc)).rstrip()
    except Exception:
        head = f"{type(exc).__name__}: {exc}"
    frames: list[str] = []
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        frames.append(f"  at {code.co_filename}:{tb.tb_lineno} in {code.co_name}")
        tb = tb.tb_next
    if frames:
        return head + "\n  sandbox frames:\n" + "\n".join(frames) + "\n"
    return head + "\n"


def _drain_globals(namespace: dict[str, Any]) -> None:
    namespace.clear()
    gc.collect()


def _validate(
    source: str,
    filename: str,
    policy: SandboxPolicy,
) -> tuple[Optional[CodeType], list[str]]:
    ast_violations = check_code(source, filename=filename, allowed_imports=policy.allowed_imports)
    if ast_violations:
        return None, ast_strings(ast_violations)
    try:
        code = compile(source, filename, "exec")
    except (SyntaxError, ValueError) as exc:
        return None, [f"ast:syntax-error: {exc}"]
    bytecode_violations = scan_code(code, filename=filename, allowed_imports=policy.allowed_imports)
    if bytecode_violations:
        return None, bytecode_strings(bytecode_violations)
    return code, []


def _execute(
    source: str,
    policy: SandboxPolicy,
    filename: str,
    backend: str,
    warnings: list[str],
    *,
    install_audit: bool = True,
) -> dict[str, Any]:
    violations: list[str] = []
    code, gate_violations = _validate(source, filename, policy)
    if gate_violations:
        return {
            "success": False,
            "stdout": "",
            "stderr": "Static/bytecode gate rejected the program:\n" + "\n".join(gate_violations),
            "policy_violations": gate_violations,
            "exit_code": 1,
            "backend": "static-gate",
            "warnings": warnings,
            "degraded": False,
            "audit_events": [],
            "credentials_masked": 0,
        }

    fs = MemoryFileSystem(policy, on_violation=violations.append)
    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    exit_code = 0
    audit_events: list[str] = []
    audit = AuditGuard(
        audit_events,
        allowed_imports=policy.allowed_imports,
        allow_network=policy.allow_network,
    )
    safe_builtins = build_builtins(fs, policy, violations)
    globals_dict: dict[str, Any] = {
        "__name__": "__main__",
        "__file__": filename,
        "__package__": None,
        "__spec__": None,
        "__doc__": None,
        "__builtins__": safe_builtins,
    }

    try:
        original_path = list(sys.path)
        sys.path[:] = trusted_sys_path()
        try:
            with fs.installed(), redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                if install_audit:
                    audit.install()
                try:
                    assert code is not None
                    exec(code, globals_dict)  # noqa: S102 - the entire point
                finally:
                    _drain_globals(globals_dict)
        finally:
            sys.path[:] = original_path
    except SystemExit as exc:
        value = exc.code
        if value is None:
            exit_code = 0
        elif isinstance(value, int):
            exit_code = value
        else:
            stderr_buffer.write(f"{value}\n")
            exit_code = 1
    except SandboxViolationError as exc:
        message = str(exc)
        if message not in violations:
            violations.append(message)
        stderr_buffer.write(f"\nSandboxViolationError: {message}\n")
        exit_code = 1
    except MemoryError as exc:
        message = f"MemoryError: {exc or 'memory limit exceeded'}"
        violations.append("resource: memory limit exceeded")
        stderr_buffer.write(f"\n{message}\n")
        exit_code = 1
    except KeyboardInterrupt:
        stderr_buffer.write("\nKeyboardInterrupt\n")
        exit_code = 130
    except BaseException as exc:
        stderr_buffer.write(format_exception(exc))
        exit_code = 1

    if violations and exit_code == 0:
        exit_code = 1
    success = exit_code == 0 and not violations
    stdout_text = stdout_buffer.getvalue()
    stderr_text = stderr_buffer.getvalue()
    if len(stdout_text) > policy.max_output_bytes:
        stdout_text = stdout_text[: policy.max_output_bytes] + "\n...[output truncated]...\n"
        warnings.append("stdout was truncated by max_output_bytes")
    if len(stderr_text) > policy.max_output_bytes:
        stderr_text = stderr_text[: policy.max_output_bytes] + "\n...[output truncated]...\n"
        warnings.append("stderr was truncated by max_output_bytes")
    return {
        "success": success,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "policy_violations": violations,
        "exit_code": exit_code,
        "backend": backend,
        "warnings": warnings,
        "degraded": False,
        "audit_events": audit_events,
        "credentials_masked": 0,
    }


def execute_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Execute a payload in the current process (used by the worker/tests)."""

    policy: SandboxPolicy = payload["policy"]
    source: str = payload["code"]
    filename: str = payload.get("filename", "<sandbox>")
    warnings: list[str] = []

    vault = CredentialVault.from_environment()
    vault.scrub_environment()

    degraded = False
    if sys.platform.startswith("linux"):
        namespace_ok = unshare_namespaces(
            allow_network=policy.allow_network,
            warnings=warnings,
        )
        if not namespace_ok:
            if not policy.allow_degraded:
                raise SandboxDegradedError(
                    "Linux namespace mitigation unavailable and allow_degraded is not set; "
                    "refusing to execute a non-isolated logical sandbox"
                )
            warnings.append(fallback_warning())
            degraded = True
            backend = "logical-vfs-fallback"
        else:
            backend = backend_label()
    else:
        if not policy.allow_degraded:
            raise SandboxDegradedError(
                "kernel-level isolation is unavailable on this platform and "
                "allow_degraded is not set; refusing to execute"
            )
        warnings.append(fallback_warning())
        degraded = True
        backend = "logical-vfs-fallback"

    if policy.allow_shell:
        warnings.append(
            "allow_shell is ignored as a guarantee: imports remain policy-gated "
            "and pure-Python execution cannot enforce shell isolation"
        )
    set_process_group(warnings)
    apply_rlimits(policy, warnings)

    result = _execute(source, policy, filename, backend, warnings)
    result["degraded"] = degraded
    result["credentials_masked"] = max(result.get("credentials_masked", 0), vault.masked_count)
    result["host_syscall_denylist"] = sorted(HOST_SYSCALL_DENYLIST)
    return result


def worker_main(conn: Connection, payload: dict[str, Any]) -> None:
    """Entry point in the spawned child process."""

    try:
        result = execute_payload(payload)
    except BaseException as exc:
        if isinstance(exc, SandboxDegradedError):
            stderr = f"SandboxDegradedError: {exc}\n"
            startup_warning = "worker refused to start without explicit degraded authorization"
        else:
            stderr = format_exception(exc)
            startup_warning = "worker crashed before sandbox startup completed"
        result = {
            "success": False,
            "stdout": "",
            "stderr": stderr,
            "policy_violations": [f"backend-error: {exc}"],
            "exit_code": 1,
            "backend": "logical-vfs-fallback",
            "warnings": [startup_warning],
            "degraded": True,
            "audit_events": [],
            "credentials_masked": 0,
        }
    try:
        conn.send(result)
    except Exception:
        pass
    finally:
        conn.close()


__all__ = [
    "build_builtins",
    "execute_payload",
    "format_exception",
    "trusted_sys_path",
    "worker_main",
]
