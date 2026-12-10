"""Capability, import and resource policy for the V5 logical sandbox."""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Optional, Union

PathLike = Union[str, bytes, "os.PathLike[str]", "os.PathLike[bytes]"]
DEFAULT_VIRTUAL_PATHS = ("/workspace", "/tmp")
HOST_SYSCALL_DENYLIST = frozenset({"openat", "openat2"})
DEGRADED_ENV = "AGENT_SANDBOX_ALLOW_DEGRADED"


def _degraded_default() -> bool:
    """Explicit environment authorization for logical-only execution.

    The default is deny.  Setting ``AGENT_SANDBOX_ALLOW_DEGRADED=1`` is an
    intentional operator action; the CLI's ``--allow-degraded`` flag is the
    preferred per-execution form.
    """

    return os.environ.get(DEGRADED_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def normalise_virtual_path(path: PathLike, cwd: str = "/") -> str:
    """Normalise a path inside the in-memory file system.

    The VFS is POSIX-shaped even on Windows.  Relative paths are resolved
    against ``cwd`` and ``..`` can never escape ``/``.
    """

    try:
        raw = os.fsdecode(os.fspath(path))
    except TypeError as exc:
        raise TypeError("virtual path must be str, bytes or os.PathLike") from exc
    if "\x00" in raw:
        raise ValueError("virtual path may not contain NUL bytes")
    raw = raw.replace("\\", "/")
    if not raw.startswith("/"):
        raw = posixpath.join(cwd or "/", raw)
    normalised = posixpath.normpath(raw)
    if normalised in ("", ".", "//"):
        normalised = "/"
    if not normalised.startswith("/"):
        normalised = "/" + normalised
    return normalised.rstrip("/") or "/"


def _normalise_paths(paths: Optional[Iterable[PathLike]], field_name: str) -> list[str]:
    if paths is None:
        return []
    if isinstance(paths, (str, bytes, os.PathLike)):
        raise TypeError(f"{field_name} must be an iterable of paths, not a single path")
    result: list[str] = []
    for path in paths:
        result.append(normalise_virtual_path(path))
    return list(dict.fromkeys(result))


def _normalise_imports(imports: Optional[Iterable[str]]) -> list[str]:
    if imports is None:
        return []
    if isinstance(imports, str):
        imports = [imports]
    result: list[str] = []
    for module in imports:
        if not isinstance(module, str):
            raise TypeError("allowed_imports entries must be strings")
        root = module.strip().split(".", 1)[0]
        if root:
            result.append(root)
    return list(dict.fromkeys(result))


def _normalise_files(
    files: Optional[Mapping[PathLike, Union[str, bytes]]],
) -> dict[str, bytes]:
    if files is None:
        return {}
    if not isinstance(files, Mapping):
        raise TypeError("initial_files must be a mapping of path -> str/bytes")
    result: dict[str, bytes] = {}
    for path, content in files.items():
        key = normalise_virtual_path(path)
        if isinstance(content, str):
            result[key] = content.encode("utf-8")
        elif isinstance(content, bytes):
            result[key] = content
        else:
            raise TypeError("initial_files values must be str or bytes")
    return result


def _receipt_number(value: float) -> Union[int, str]:
    """Render a policy number for the receipt's RFC 8785-narrow JSON.

    A receipt is canonical JSON: agent-deal re-canonicalizes it to verify the
    Ed25519 signature, and that encoder rejects every float, so the summary may
    not carry one.  Integral values become ``int``; fractional values keep full
    precision as ``repr`` text (``0.01`` -> ``"0.01"``) so no rounding creeps
    into ``policy_sha256``.
    """

    number = float(value)
    if number.is_integer():
        return int(number)
    return repr(number)


@dataclass
class SandboxPolicy:
    """Capabilities and quotas for one isolated execution.

    File paths are paths in the in-memory VFS, not host paths.  By default an
    agent gets a writable ``/workspace`` and ``/tmp``; nothing outside those
    virtual trees is reachable.  Imports are disabled by default.

    V5 is a logical sandbox, not a kernel isolation boundary.  ``allow_degraded``
    is the explicit authorization required when the optional Linux namespace
    mitigation is unavailable.  Without it the worker fails closed with
    ``SandboxDegradedError``.
    """

    allowed_read_paths: list[str] = field(default_factory=lambda: list(DEFAULT_VIRTUAL_PATHS))
    allowed_write_paths: list[str] = field(default_factory=lambda: list(DEFAULT_VIRTUAL_PATHS))
    # Explicit allowlist for the low-level, memfs-wrapped ``os.open`` API.
    # Empty means os.open is denied for every path.
    allowed_os_open_paths: list[str] = field(default_factory=list)
    allow_network: bool = False
    # Kept for source compatibility.  V5 never treats this as a kernel guarantee;
    # dangerous imports remain denied by default.
    allow_shell: bool = False
    allowed_imports: list[str] = field(default_factory=list)
    # Required before the worker may continue on a non-Linux host or when the
    # optional namespace mitigation fails.  Default deny; an operator may set
    # AGENT_SANDBOX_ALLOW_DEGRADED=1 or use the CLI flag.
    allow_degraded: bool = field(default_factory=_degraded_default)
    memory_limit_mb: int = 256
    cpu_time_seconds: int = 5
    max_file_descriptors: int = 64
    timeout_seconds: float = 10.0
    max_output_bytes: int = 262_144
    initial_files: dict[str, bytes] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.allowed_read_paths = _normalise_paths(self.allowed_read_paths, "allowed_read_paths")
        self.allowed_write_paths = _normalise_paths(self.allowed_write_paths, "allowed_write_paths")
        self.allowed_os_open_paths = _normalise_paths(
            self.allowed_os_open_paths, "allowed_os_open_paths"
        )
        self.allowed_imports = _normalise_imports(self.allowed_imports)
        self.initial_files = _normalise_files(
            self.initial_files  # type: ignore[arg-type]
        )
        self.allow_network = bool(self.allow_network)
        self.allow_shell = bool(self.allow_shell)
        self.allow_degraded = bool(self.allow_degraded)
        for name in (
            "memory_limit_mb",
            "cpu_time_seconds",
            "max_file_descriptors",
            "max_output_bytes",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

    def summary(self) -> dict[str, object]:
        """Non-secret, JSON-serialisable policy snapshot for attestations."""

        return {
            "allowed_read_paths": list(self.allowed_read_paths),
            "allowed_write_paths": list(self.allowed_write_paths),
            "allowed_os_open_paths": list(self.allowed_os_open_paths),
            "allow_network": self.allow_network,
            "allow_shell": self.allow_shell,
            "allow_degraded": self.allow_degraded,
            "allowed_imports": list(self.allowed_imports),
            "memory_limit_mb": self.memory_limit_mb,
            "cpu_time_seconds": self.cpu_time_seconds,
            "max_file_descriptors": self.max_file_descriptors,
            "timeout_seconds": _receipt_number(self.timeout_seconds),
            "max_output_bytes": self.max_output_bytes,
            "initial_file_count": len(self.initial_files),
        }


__all__ = [
    "DEFAULT_VIRTUAL_PATHS",
    "DEGRADED_ENV",
    "HOST_SYSCALL_DENYLIST",
    "PathLike",
    "SandboxPolicy",
    "normalise_virtual_path",
]
