"""The capability policy that drives every sandbox decision."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Iterable, Optional, Union

PathLike = Union[str, bytes, "os.PathLike[str]", "os.PathLike[bytes]"]


def _normalise_paths(paths: Optional[Iterable[PathLike]], field_name: str) -> list[str]:
    """Return a defensive, string-only copy of a path list."""

    if paths is None:
        return []
    if isinstance(paths, (str, bytes, os.PathLike)):
        raise TypeError(f"{field_name} must be an iterable of paths, not a single path")
    result: list[str] = []
    for path in paths:
        if not isinstance(path, (str, bytes, os.PathLike)):
            raise TypeError(f"{field_name} entries must be str, bytes or os.PathLike")
        result.append(os.fsdecode(os.fspath(path)))
    return result


@dataclass
class SandboxPolicy:
    """Capabilities granted to one sandbox execution.

    An empty list means *no* filesystem access of that kind.  The defaults
    therefore describe a fully locked-down process: no file reads, no file
    writes, no network and no shell.
    """

    allowed_read_paths: list[str] = field(default_factory=list)
    allowed_write_paths: list[str] = field(default_factory=list)
    allow_network: bool = False
    allow_shell: bool = False

    def __post_init__(self) -> None:
        self.allowed_read_paths = _normalise_paths(self.allowed_read_paths, "allowed_read_paths")
        self.allowed_write_paths = _normalise_paths(self.allowed_write_paths, "allowed_write_paths")
        self.allow_network = bool(self.allow_network)
        self.allow_shell = bool(self.allow_shell)


__all__ = ["PathLike", "SandboxPolicy"]
