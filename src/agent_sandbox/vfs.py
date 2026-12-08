"""A policy-enforcing virtual file system.

Python code sees ordinary ``open`` semantics, but every path is canonicalised
with :meth:`pathlib.Path.resolve` before it is compared with the policy roots.
That catches ``..`` traversal and symlink escapes (including symlinks in a
parent directory) as long as the filesystem does not change between the check
and the eventual system call.
"""

from __future__ import annotations

import builtins
import io
import os
from pathlib import Path
from typing import Any, Callable, Optional

from .errors import SandboxViolationError
from .policy import SandboxPolicy

_BUILTIN_OPEN = builtins.open
_ORIGINAL_OS_OPEN = os.open
_ORIGINAL_FILEIO = io.FileIO
_ORIGINAL_OPEN_CODE = io.open_code

_OS_ORIGINALS: dict[str, Callable[..., Any]] = {
    name: getattr(os, name)
    for name in (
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
    if hasattr(os, name)
}


def _within(root: Path, target: Path) -> bool:
    """Return ``True`` when *target* is *root* or lives below it."""

    try:
        target.relative_to(root)
    except ValueError:
        return False
    return True


def _safe_resolve(path: Path) -> Optional[Path]:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None


class VirtualFileSystem:
    """Callable replacement for :func:`open` plus path-checking helpers."""

    def __init__(
        self,
        policy: SandboxPolicy,
        base_dir: str | os.PathLike[str] | None = None,
        on_violation: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.policy = policy
        raw_base = Path(base_dir if base_dir is not None else os.getcwd())
        self.base_dir = _safe_resolve(raw_base)
        if self.base_dir is None:
            self.base_dir = Path(os.path.abspath(os.fspath(raw_base)))
        self.on_violation = on_violation
        self.violations: list[str] = []
        self._read_roots = self._make_roots(policy.allowed_read_paths)
        self._write_roots = self._make_roots(policy.allowed_write_paths)

    def _make_roots(self, roots: list[str]) -> tuple[Path, ...]:
        result: list[Path] = []
        for root in roots:
            candidate = Path(root)
            if not candidate.is_absolute():
                candidate = self.base_dir / candidate
            resolved = _safe_resolve(candidate)
            if resolved is not None:
                result.append(resolved)
        return tuple(result)

    def _deny(self, message: str) -> None:
        self.violations.append(message)
        if self.on_violation is not None:
            self.on_violation(message)
        raise SandboxViolationError(message)

    def _absolute_unresolved(self, file: object) -> tuple[Path, str]:
        """Return an absolute path without following its final symlink."""

        if isinstance(file, int):
            self._deny("Sandbox denied file-descriptor based filesystem access")
        try:
            raw = os.fspath(file)  # type: ignore[arg-type]
        except TypeError as exc:
            raise TypeError("path must be str, bytes or os.PathLike") from exc
        if isinstance(raw, bytes):
            raw = os.fsdecode(raw)
        if not raw:
            raw = "."
        if "\x00" in raw:
            self._deny(f"Sandbox denied filesystem path containing NUL byte: {raw!r}")
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.base_dir / candidate
        return candidate, raw

    def _resolve_target(self, file: object) -> tuple[Path, str]:
        candidate, raw = self._absolute_unresolved(file)
        resolved = _safe_resolve(candidate)
        if resolved is None:
            self._deny(f"Sandbox denied open of unresolvable path: {raw!r}")
        return resolved, raw

    @staticmethod
    def _mode_requirements(mode: str) -> tuple[bool, bool]:
        if not isinstance(mode, str):
            raise TypeError("open() mode must be str")
        read = "r" in mode or "+" in mode
        write = any(character in mode for character in "wax+")
        if not read and not write:
            # An invalid/empty mode is left for the real open() to reject, but
            # it is treated as read-only for permission purposes.
            read = True
        return read, write

    def check_path(self, path: object, *, read: bool = False, write: bool = False) -> Path:
        """Validate *path* for the requested access and return it resolved."""

        resolved, raw = self._resolve_target(path)
        if read and not any(_within(root, resolved) for root in self._read_roots):
            self._deny(f"Sandbox denied read access to {raw!r}: path is outside allowed_read_paths")
        if write and not any(_within(root, resolved) for root in self._write_roots):
            self._deny(
                f"Sandbox denied write access to {raw!r}: path is outside allowed_write_paths"
            )
        return resolved

    def open(
        self,
        file: object,
        mode: str = "r",
        buffering: int = -1,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
        closefd: bool = True,
        opener: Optional[Callable[..., int]] = None,
    ):
        """Policy-checking replacement for the builtin ``open``."""

        if opener is not None:
            self._deny("Sandbox denied open() with a custom opener")
        needs_read, needs_write = self._mode_requirements(mode)
        resolved = self.check_path(file, read=needs_read, write=needs_write)
        return _BUILTIN_OPEN(
            resolved,
            mode,
            buffering,
            encoding,
            errors,
            newline,
            closefd,
            opener,
        )

    def __call__(self, *args: object, **kwargs: object):
        return self.open(*args, **kwargs)

    def pathlib_open(
        self,
        path: object,
        mode: str = "r",
        buffering: int = -1,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
    ):
        """Policy-checking replacement for :meth:`pathlib.Path.open`."""

        return self.open(
            path,
            mode,
            buffering,
            encoding,
            errors,
            newline,
        )

    def open_os(
        self,
        path: object,
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: Optional[int] = None,
    ) -> int:
        """Policy-checking replacement for :func:`os.open`."""

        if dir_fd is not None:
            self._deny("Sandbox denied os.open() with dir_fd")
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        needs_write = bool(flags & write_flags)
        needs_read = not bool(flags & os.O_WRONLY)
        if flags & os.O_RDWR:
            needs_read = True
        if flags & os.O_WRONLY:
            needs_read = False
        resolved = self.check_path(path, read=needs_read, write=needs_write)
        return _ORIGINAL_OS_OPEN(resolved, flags, mode)

    def fileio(
        self,
        file: object,
        mode: str = "r",
        closefd: bool = True,
        opener: Optional[Callable[..., int]] = None,
    ):
        """Policy-checking replacement for :class:`io.FileIO`."""

        if opener is not None:
            self._deny("Sandbox denied io.FileIO() with a custom opener")
        needs_read, needs_write = self._mode_requirements(mode)
        resolved = self.check_path(file, read=needs_read, write=needs_write)
        return _ORIGINAL_FILEIO(resolved, mode, closefd, opener)

    def open_code(self, path: object):
        """Policy-checking replacement for :func:`io.open_code`."""

        resolved = self.check_path(path, read=True)
        return _ORIGINAL_OPEN_CODE(os.fspath(resolved))

    def _reject_dir_fd(self, dir_fd: Optional[int], operation: str) -> None:
        if dir_fd is not None:
            self._deny(f"Sandbox denied {operation} with dir_fd")

    def remove(self, path: object, *, dir_fd: Optional[int] = None) -> None:
        self._reject_dir_fd(dir_fd, "os.remove()")
        self.check_path(path, write=True)
        target, _ = self._absolute_unresolved(path)
        return _OS_ORIGINALS["remove"](target)

    def unlink(self, path: object, *, dir_fd: Optional[int] = None) -> None:
        self._reject_dir_fd(dir_fd, "os.unlink()")
        self.check_path(path, write=True)
        target, _ = self._absolute_unresolved(path)
        return _OS_ORIGINALS["unlink"](target)

    def rmdir(self, path: object, *, dir_fd: Optional[int] = None) -> None:
        self._reject_dir_fd(dir_fd, "os.rmdir()")
        self.check_path(path, write=True)
        target, _ = self._absolute_unresolved(path)
        return _OS_ORIGINALS["rmdir"](target)

    def mkdir(
        self,
        path: object,
        mode: int = 0o777,
        *,
        dir_fd: Optional[int] = None,
    ) -> None:
        self._reject_dir_fd(dir_fd, "os.mkdir()")
        resolved = self.check_path(path, write=True)
        return _OS_ORIGINALS["mkdir"](resolved, mode)

    def makedirs(self, name: object, mode: int = 0o777, exist_ok: bool = False) -> None:
        resolved = self.check_path(name, write=True)
        return _OS_ORIGINALS["makedirs"](resolved, mode, exist_ok)

    def removedirs(self, name: object) -> None:
        resolved = self.check_path(name, write=True)
        return _OS_ORIGINALS["removedirs"](resolved)

    def rename(
        self,
        src: object,
        dst: object,
        *,
        src_dir_fd: Optional[int] = None,
        dst_dir_fd: Optional[int] = None,
    ) -> None:
        self._reject_dir_fd(src_dir_fd, "os.rename()")
        self._reject_dir_fd(dst_dir_fd, "os.rename()")
        self.check_path(src, write=True)
        self.check_path(dst, write=True)
        src_target, _ = self._absolute_unresolved(src)
        dst_target, _ = self._absolute_unresolved(dst)
        return _OS_ORIGINALS["rename"](src_target, dst_target)

    def replace(
        self,
        src: object,
        dst: object,
        *,
        src_dir_fd: Optional[int] = None,
        dst_dir_fd: Optional[int] = None,
    ) -> None:
        self._reject_dir_fd(src_dir_fd, "os.replace()")
        self._reject_dir_fd(dst_dir_fd, "os.replace()")
        self.check_path(src, write=True)
        self.check_path(dst, write=True)
        src_target, _ = self._absolute_unresolved(src)
        dst_target, _ = self._absolute_unresolved(dst)
        return _OS_ORIGINALS["replace"](src_target, dst_target)

    def renames(self, old: object, new: object) -> None:
        self.check_path(old, write=True)
        self.check_path(new, write=True)
        old_target, _ = self._absolute_unresolved(old)
        new_target, _ = self._absolute_unresolved(new)
        return _OS_ORIGINALS["renames"](old_target, new_target)

    def chmod(
        self,
        path: object,
        mode: int,
        *,
        dir_fd: Optional[int] = None,
        follow_symlinks: bool = True,
    ) -> None:
        self._reject_dir_fd(dir_fd, "os.chmod()")
        resolved = self.check_path(path, write=True)
        return _OS_ORIGINALS["chmod"](
            resolved,
            mode,
            follow_symlinks=follow_symlinks,
        )

    def truncate(self, path: object, length: int) -> None:
        resolved = self.check_path(path, write=True)
        return _OS_ORIGINALS["truncate"](resolved, length)

    def utime(
        self,
        path: object,
        times: object = None,
        *,
        ns: object = None,
        dir_fd: Optional[int] = None,
        follow_symlinks: bool = True,
    ) -> None:
        self._reject_dir_fd(dir_fd, "os.utime()")
        resolved = self.check_path(path, write=True)
        if ns is None:
            return _OS_ORIGINALS["utime"](
                resolved,
                times,
                follow_symlinks=follow_symlinks,
            )
        return _OS_ORIGINALS["utime"](
            resolved,
            times,
            ns=ns,
            follow_symlinks=follow_symlinks,
        )

    def listdir(self, path: object = ".") -> list[str]:
        resolved = self.check_path(path, read=True)
        return _OS_ORIGINALS["listdir"](resolved)

    def scandir(self, path: object = "."):
        resolved = self.check_path(path, read=True)
        return _OS_ORIGINALS["scandir"](resolved)

    def symlink(
        self,
        src: object,
        dst: object,
        target_is_directory: bool = False,
        *,
        dir_fd: Optional[int] = None,
    ) -> None:
        self._reject_dir_fd(dir_fd, "os.symlink()")
        resolved_dst = self.check_path(dst, write=True)
        raw_src = os.fsdecode(os.fspath(src))
        return _OS_ORIGINALS["symlink"](
            raw_src,
            resolved_dst,
            target_is_directory=target_is_directory,
        )

    def link(
        self,
        src: object,
        dst: object,
        *,
        src_dir_fd: Optional[int] = None,
        dst_dir_fd: Optional[int] = None,
        follow_symlinks: bool = True,
    ) -> None:
        self._reject_dir_fd(src_dir_fd, "os.link()")
        self._reject_dir_fd(dst_dir_fd, "os.link()")
        # A hard link shares the inode with its source.  Requiring write access
        # to both ends prevents linking a read-only file into a writable area
        # and then modifying it through the new name.
        resolved_src = self.check_path(src, read=True, write=True)
        resolved_dst = self.check_path(dst, write=True)
        return _OS_ORIGINALS["link"](
            resolved_src,
            resolved_dst,
            follow_symlinks=follow_symlinks,
        )


# Friendly aliases used by older code examples and by the runtime.
VFS = VirtualFileSystem
SafeOpen = VirtualFileSystem
SandboxedOpen = VirtualFileSystem


__all__ = [
    "SafeOpen",
    "SandboxedOpen",
    "VFS",
    "VirtualFileSystem",
]
