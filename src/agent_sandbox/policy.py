"""Capability, import and resource policy for the V4 sandbox."""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Optional, Union

PathLike = Union[str, bytes, "os.PathLike[str]", "os.PathLike[bytes]"]
DEFAULT_VIRTUAL_PATHS = ("/workspace", "/tmp")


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


@dataclass
class SandboxPolicy:
    """Capabilities and quotas for one isolated execution.

    File paths are paths in the in-memory VFS, not host paths.  By default an
    agent gets a writable ``/workspace`` and ``/tmp``; nothing outside those
    virtual trees is reachable.  Imports are disabled by default.
    """

    allowed_read_paths: list[str] = field(default_factory=lambda: list(DEFAULT_VIRTUAL_PATHS))
    allowed_write_paths: list[str] = field(default_factory=lambda: list(DEFAULT_VIRTUAL_PATHS))
    allow_network: bool = False
    # Kept for source compatibility.  V4 seccomp/audit always denies shell and
    # process creation; the worker emits a warning when this is set.
    allow_shell: bool = False
    allowed_imports: list[str] = field(default_factory=list)
    memory_limit_mb: int = 256
    cpu_time_seconds: int = 5
    max_file_descriptors: int = 64
    timeout_seconds: float = 10.0
    max_output_bytes: int = 262_144
    initial_files: dict[str, bytes] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.allowed_read_paths = _normalise_paths(self.allowed_read_paths, "allowed_read_paths")
        self.allowed_write_paths = _normalise_paths(self.allowed_write_paths, "allowed_write_paths")
        self.allowed_imports = _normalise_imports(self.allowed_imports)
        self.initial_files = _normalise_files(
            self.initial_files  # type: ignore[arg-type]
        )
        self.allow_network = bool(self.allow_network)
        self.allow_shell = bool(self.allow_shell)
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


__all__ = [
    "DEFAULT_VIRTUAL_PATHS",
    "PathLike",
    "SandboxPolicy",
    "normalise_virtual_path",
]
