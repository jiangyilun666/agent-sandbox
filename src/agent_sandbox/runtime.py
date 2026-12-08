"""The runtime that executes Python code under a ``SandboxPolicy``.

The executor combines three layers:

* the AST interceptor from :mod:`agent_sandbox.interceptor`;
* a restricted set of builtins and importable modules;
* temporary module patches for filesystem, shell and network capabilities.

The module patches are process-global, so executions are serialised with a
re-entrant lock.  They are always restored in a ``finally`` block.
"""

from __future__ import annotations

import builtins
import gc
import io
import os
import pathlib
import socket
import subprocess
import sys
import sysconfig
import threading
import traceback
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from .errors import SandboxViolationError
from .interceptor import check_code, is_dangerous_attribute, violations_to_strings
from .policy import SandboxPolicy
from .vfs import VirtualFileSystem

_REAL_IMPORT = builtins.__import__

# Shell-related functions that are replaced when ``allow_shell`` is false.
_SHELL_OS_FUNCTIONS = (
    "abort",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "fork",
    "forkpty",
    "kill",
    "killpg",
    "popen",
    "posix_spawn",
    "posix_spawnp",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "startfile",
    "system",
    "_exit",
    "_execvpe",
    "_spawnvef",
)

_SHELL_SUBPROCESS_FUNCTIONS = (
    "Popen",
    "call",
    "check_call",
    "check_output",
    "getoutput",
    "getstatusoutput",
    "run",
    "_fork_exec",
)

# These mutate process-global state rather than a file.  They are blocked even
# when shell access is granted: a sandboxed snippet must not change the host's
# working directory or root.
_PROCESS_OS_FUNCTIONS = ("chdir", "fchdir", "chroot", "register_at_fork")

# Network entry points.  Blocking ``socket.socket`` is the important one;
# the others are aliases or higher-level conveniences that would otherwise
# leak a little more information before failing.
_NETWORK_SOCKET_FUNCTIONS = (
    "SocketType",
    "create_connection",
    "create_server",
    "fromfd",
    "fromshare",
    "getaddrinfo",
    "gethostbyaddr",
    "gethostbyname",
    "gethostbyname_ex",
    "getnameinfo",
    "socket",
    "socketpair",
)

# Filesystem mutation and directory-listing entry points that must obey the
# same policy roots as open().  The implementations live on the VFS.
_VFS_OS_FUNCTIONS = (
    "chmod",
    "link",
    "listdir",
    "makedirs",
    "mkdir",
    "remove",
    "removedirs",
    "rename",
    "renames",
    "replace",
    "rmdir",
    "scandir",
    "symlink",
    "truncate",
    "unlink",
    "utime",
)

# ``socket.socket`` is replaced by a function, so keep the class name too.
_SAFE_IMPORT_ROOTS = frozenset(
    {
        "abc",
        "array",
        "base64",
        "binascii",
        "bisect",
        "calendar",
        "cmath",
        "collections",
        "colorsys",
        "contextlib",
        "copy",
        "csv",
        "datetime",
        "decimal",
        "difflib",
        "enum",
        "fractions",
        "functools",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "io",
        "itertools",
        "json",
        "math",
        "numbers",
        "os",
        "pathlib",
        "pprint",
        "queue",
        "random",
        "re",
        "secrets",
        "socket",
        "statistics",
        "string",
        "struct",
        "subprocess",
        "textwrap",
        "time",
        "unicodedata",
        "uuid",
    }
)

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

_PATCH_LOCK = threading.RLock()


@dataclass
class ExecutionResult:
    """Outcome of one sandboxed execution."""

    success: bool
    stdout: str
    stderr: str
    policy_violations: list[str] = field(default_factory=list)
    exit_code: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "success": self.success,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "policy_violations": list(self.policy_violations),
            "exit_code": self.exit_code,
        }


@dataclass
class _Patches:
    saved: list[tuple[Any, str, Any]] = field(default_factory=list)

    def apply(self, target: Any, name: str, replacement: Any) -> None:
        if hasattr(target, name):
            self.saved.append((target, name, getattr(target, name)))
            setattr(target, name, replacement)

    def restore(self) -> None:
        for target, name, original in reversed(self.saved):
            setattr(target, name, original)
        self.saved.clear()


class SandboxExecutor:
    """Execute Python source inside the logical sandbox."""

    def run(
        self,
        code: str | bytes,
        policy: SandboxPolicy,
        filename: str = "<sandbox>",
        *,
        cwd: str | os.PathLike[str] | None = None,
    ) -> ExecutionResult:
        if not isinstance(policy, SandboxPolicy):
            raise TypeError("policy must be a SandboxPolicy")
        if not isinstance(code, (str, bytes)):
            raise TypeError("code must be str or bytes")

        static_violations = check_code(code, filename=filename)
        if static_violations:
            messages = violations_to_strings(static_violations)
            stderr = "Static sandbox check failed:\n" + "\n".join(
                str(violation) for violation in static_violations
            )
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=stderr,
                policy_violations=messages,
                exit_code=1,
            )
        if isinstance(code, bytes):
            code = code.decode("utf-8")

        base_dir = Path(cwd if cwd is not None else os.getcwd())
        violations: list[str] = []
        vfs = VirtualFileSystem(
            policy,
            base_dir=base_dir,
            on_violation=violations.append,
        )

        safe_builtins = self._build_builtins(vfs, violations)
        globals_dict: dict[str, Any] = {
            "__name__": "__main__",
            "__file__": _absolute_filename(filename),
            "__package__": None,
            "__spec__": None,
            "__doc__": None,
            "__builtins__": safe_builtins,
        }

        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()
        exit_code = 0

        try:
            compiled = compile(code, filename, "exec")
            with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
                with _patched_environment(vfs, policy, violations):
                    try:
                        exec(compiled, globals_dict)  # noqa: S102 - intentional execution
                    finally:
                        # Destructors must run while the VFS and module patches
                        # are still active.  Otherwise a ``__del__`` method could
                        # call the restored ``os.open`` after execution.
                        _drain_globals(globals_dict)
        except SystemExit as exc:
            exit_code = _system_exit_code(exc, stderr_buffer)
        except SandboxViolationError as exc:
            message = str(exc)
            if message not in violations:
                violations.append(message)
            stderr_buffer.write(f"\nSandboxViolationError: {message}\n")
            exit_code = 1
        except KeyboardInterrupt:
            stderr_buffer.write("\nKeyboardInterrupt\n")
            exit_code = 130
        except BaseException:
            stderr_buffer.write(traceback.format_exc())
            exit_code = 1

        if violations and exit_code == 0:
            exit_code = 1
        success = exit_code == 0 and not violations
        return ExecutionResult(
            success=success,
            stdout=stdout_buffer.getvalue(),
            stderr=stderr_buffer.getvalue(),
            policy_violations=violations,
            exit_code=exit_code,
        )

    def run_file(
        self,
        path: str | os.PathLike[str],
        policy: SandboxPolicy,
        *,
        encoding: str = "utf-8",
    ) -> ExecutionResult:
        script = Path(path)
        try:
            code = script.read_text(encoding=encoding)
        except (OSError, UnicodeError) as exc:
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=f"Failed to read script {str(script)!r}: {exc}",
                policy_violations=[],
                exit_code=1,
            )
        return self.run(
            code,
            policy,
            filename=str(script.resolve()),
            cwd=script.resolve().parent,
        )

    def _build_builtins(
        self,
        vfs: VirtualFileSystem,
        violations: list[str],
    ) -> dict[str, Any]:
        safe: dict[str, Any] = {name: getattr(builtins, name) for name in _SAFE_BUILTIN_NAMES}
        safe["open"] = vfs.open
        safe["getattr"] = _make_safe_getattr(violations)
        safe["__import__"] = _make_safe_import(violations)
        return safe


def _absolute_filename(filename: str) -> str:
    if filename.startswith("<") and filename.endswith(">"):
        return filename
    try:
        return str(Path(filename).resolve())
    except (OSError, RuntimeError):
        return filename


def _system_exit_code(exc: SystemExit, stderr_buffer: io.StringIO) -> int:
    value = exc.code
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    stderr_buffer.write(f"{value}\n")
    return 1


def _drain_globals(namespace: dict[str, Any]) -> None:
    """Drop script globals and run destructors under the active patches."""

    namespace.clear()
    gc.collect()


def _make_safe_getattr(violations: list[str]) -> Callable[..., Any]:
    def safe_getattr(obj: object, name: object, *default: object) -> Any:
        if isinstance(name, str) and is_dangerous_attribute(name):
            message = f"Sandbox denied access to forbidden attribute {name!r}"
            violations.append(message)
            raise SandboxViolationError(message)
        return getattr(obj, name, *default)

    return safe_getattr


def _make_safe_import(violations: list[str]) -> Callable[..., Any]:
    def safe_import(
        name: str,
        globals: Optional[dict[str, Any]] = None,
        locals: Optional[dict[str, Any]] = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> Any:
        if level != 0:
            _deny_import(name, level, "relative imports are not permitted", violations)
        root = name.split(".", 1)[0]
        if root not in _SAFE_IMPORT_ROOTS:
            _deny_import(
                name,
                level,
                "module is not on the sandbox import allow-list",
                violations,
            )
        for imported_name in fromlist or ():
            if imported_name == "*":
                _deny_import(
                    name,
                    level,
                    "star imports are not permitted",
                    violations,
                )
            if is_dangerous_attribute(imported_name):
                _deny_import(
                    name,
                    level,
                    f"import of forbidden name {imported_name!r} is not permitted",
                    violations,
                )
        return _REAL_IMPORT(name, globals, locals, fromlist, level)

    return safe_import


def _deny_import(
    name: str,
    level: int,
    reason: str,
    violations: list[str],
) -> None:
    display = "." * level + name
    message = f"Sandbox denied import of {display!r}: {reason}"
    violations.append(message)
    raise SandboxViolationError(message)


def _blocker(label: str, violations: list[str]) -> Callable[..., Any]:
    def blocked(*args: object, **kwargs: object) -> Any:
        message = f"Sandbox denied {label}: capability is disabled by policy"
        violations.append(message)
        raise SandboxViolationError(message)

    return blocked


def _is_under(root: Path, path: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _resolve_path(path: Path) -> Optional[Path]:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None


def _trusted_sys_path() -> list[str]:
    """Return only interpreter-owned import locations.

    Without this, a sandboxed script that can write into its working directory
    could plant ``json.py`` (or any other allow-listed module name) and have the
    import machinery execute that file with the *real* builtins.
    """

    roots: list[Path] = []
    for key in ("stdlib", "platstdlib"):
        value = sysconfig.get_path(key)
        if value:
            resolved = _resolve_path(Path(value))
            if resolved is not None:
                roots.append(resolved)

    excluded: list[Path] = []
    for key in ("purelib", "platlib"):
        value = sysconfig.get_path(key)
        if value:
            resolved = _resolve_path(Path(value))
            if resolved is not None:
                excluded.append(resolved)

    base_prefix = _resolve_path(Path(sys.base_prefix))
    dll_dir = _resolve_path(Path(sys.base_prefix) / "DLLs")
    zip_path = _resolve_path(
        Path(sys.base_prefix) / f"python{sys.version_info.major}{sys.version_info.minor}.zip"
    )

    trusted: list[str] = []
    for entry in sys.path:
        if not entry:
            continue
        candidate = _resolve_path(Path(entry))
        if candidate is None:
            continue
        if any(_is_under(root, candidate) for root in excluded):
            continue
        if any(_is_under(root, candidate) for root in roots):
            trusted.append(entry)
        elif dll_dir is not None and candidate == dll_dir:
            trusted.append(entry)
        elif zip_path is not None and candidate == zip_path:
            trusted.append(entry)
        elif base_prefix is not None and candidate == base_prefix / "Lib":
            trusted.append(entry)
    return trusted


@contextmanager
def _patched_environment(
    vfs: VirtualFileSystem,
    policy: SandboxPolicy,
    violations: list[str],
) -> Iterator[None]:
    def path_open(
        instance: object,
        mode: str = "r",
        buffering: int = -1,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
    ):
        return vfs.pathlib_open(instance, mode, buffering, encoding, errors, newline)

    patches = _Patches()
    original_sys_path = list(sys.path)
    with _PATCH_LOCK:
        try:
            sys.path[:] = _trusted_sys_path()
            # Filesystem entry points.  ``open``/``io.open``/``Path.open``/
            # ``os.open`` are all covered so a script cannot sidestep the VFS
            # by using a different spelling of the same operation.
            patches.apply(io, "open", vfs.open)
            patches.apply(io, "FileIO", vfs.fileio)
            patches.apply(io, "open_code", vfs.open_code)
            patches.apply(os, "open", vfs.open_os)
            patches.apply(pathlib.Path, "open", path_open)
            for name in _VFS_OS_FUNCTIONS:
                patches.apply(os, name, getattr(vfs, name))
            for name in _PROCESS_OS_FUNCTIONS:
                patches.apply(
                    os,
                    name,
                    _blocker(f"os.{name}()", violations),
                )

            if not policy.allow_shell:
                for name in _SHELL_OS_FUNCTIONS:
                    patches.apply(
                        os,
                        name,
                        _blocker(f"os.{name}()", violations),
                    )
                for name in _SHELL_SUBPROCESS_FUNCTIONS:
                    patches.apply(
                        subprocess,
                        name,
                        _blocker(f"subprocess.{name}()", violations),
                    )

            if not policy.allow_network:
                for name in _NETWORK_SOCKET_FUNCTIONS:
                    patches.apply(
                        socket,
                        name,
                        _blocker(f"socket.{name}()", violations),
                    )

            yield
        finally:
            try:
                patches.restore()
            finally:
                sys.path[:] = original_sys_path


def run(
    code: str | bytes,
    policy: SandboxPolicy,
    filename: str = "<sandbox>",
    **kwargs: Any,
) -> ExecutionResult:
    """Convenience wrapper around :meth:`SandboxExecutor.run`."""

    return SandboxExecutor().run(code, policy, filename=filename, **kwargs)


__all__ = [
    "ExecutionResult",
    "SandboxExecutor",
    "run",
]
