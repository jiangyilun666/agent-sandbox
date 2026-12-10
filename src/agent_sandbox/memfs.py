"""Pure in-memory virtual filesystem for V5.

No sandboxed operation touches the host filesystem: ``open``, ``os.open``,
``io.open``, ``pathlib.Path.open``, directory listing, deletion, rename and
stat calls are all redirected into Python dictionaries / ``BytesIO`` buffers.
The data lives only in the disposable worker process and dies with it.
"""

from __future__ import annotations

import builtins
import io
import os
import pathlib
import posixpath
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Optional

from .errors import SandboxViolationError
from .policy import SandboxPolicy, normalise_virtual_path

_ORIGINAL_BUILTINS_OPEN = builtins.open
_ORIGINAL_IO_OPEN = io.open
_ORIGINAL_IO_FILEIO = io.FileIO
_ORIGINAL_IO_OPEN_CODE = io.open_code
_ORIGINAL_OS_CLOSE = os.close
_ORIGINAL_OS_READ = os.read
_ORIGINAL_OS_WRITE = os.write
_ORIGINAL_OS_LSEEK = os.lseek
_ORIGINAL_OS_FSTAT = os.fstat
_ORIGINAL_PATH_OPEN = pathlib.Path.open


def _under(root: str, path: str) -> bool:
    if root == "/":
        return True
    return path == root or path.startswith(root + "/")


def _read_mode(mode: str) -> tuple[bool, bool, bool, bool]:
    if not isinstance(mode, str):
        raise TypeError("open() mode must be str")
    if not mode:
        raise ValueError("empty mode")
    binary = "b" in mode
    plus = "+" in mode
    read = "r" in mode or plus
    write = any(character in mode for character in "wax") or plus
    create = any(character in mode for character in "wax")
    if not read and not write:
        raise ValueError(f"invalid mode: {mode!r}")
    return read, write, binary, create


class MemoryFile:
    """File-like object backed by a ``BytesIO`` and persisted to the VFS."""

    def __init__(
        self,
        fs: "MemoryFileSystem",
        path: str,
        mode: str,
        initial: bytes,
        encoding: Optional[str],
        errors: Optional[str],
        newline: Optional[str],
    ) -> None:
        self._fs = fs
        self._path = path
        self._mode = mode
        self._binary = "b" in mode
        self._readable = "r" in mode or "+" in mode
        self._writable = any(character in mode for character in "wax+")
        self._raw = io.BytesIO(initial)
        if self._binary:
            self._stream: Any = self._raw
        else:
            self._stream = io.TextIOWrapper(
                self._raw,
                encoding=encoding or "utf-8",
                errors=errors or "strict",
                newline=newline,
            )
        if "a" in mode:
            self._stream.seek(0, io.SEEK_END)

    @property
    def name(self) -> str:
        return self._path

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def closed(self) -> bool:
        return bool(self._stream.closed)

    @property
    def encoding(self) -> Optional[str]:
        return getattr(self._stream, "encoding", None)

    @property
    def errors(self) -> Optional[str]:
        return getattr(self._stream, "errors", None)

    @property
    def newlines(self) -> object:
        return getattr(self._stream, "newlines", None)

    def readable(self) -> bool:
        return self._readable

    def writable(self) -> bool:
        return self._writable

    def seekable(self) -> bool:
        return bool(self._stream.seekable())

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        raise io.UnsupportedOperation("memory files have no file descriptor")

    def flush(self) -> None:
        if self.closed:
            return
        self._stream.flush()
        if self._writable:
            self._fs._store(self._path, self._raw.getvalue())

    def _persist(self) -> None:
        self._stream.flush()
        if self._writable:
            self._fs._store(self._path, self._raw.getvalue())

    def write(self, data: Any) -> int:
        if not self._writable:
            raise io.UnsupportedOperation("not writable")
        result = self._stream.write(data)
        self._persist()
        return int(result)

    def read(self, size: int = -1) -> Any:
        if not self._readable:
            raise io.UnsupportedOperation("not readable")
        return self._stream.read(size)

    def readline(self, size: int = -1) -> Any:
        if not self._readable:
            raise io.UnsupportedOperation("not readable")
        return self._stream.readline(size)

    def readlines(self, hint: int = -1) -> Any:
        if not self._readable:
            raise io.UnsupportedOperation("not readable")
        return self._stream.readlines(hint)

    def readinto(self, buffer: Any) -> Any:
        if not self._readable:
            raise io.UnsupportedOperation("not readable")
        return self._stream.readinto(buffer)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return int(self._stream.seek(offset, whence))

    def tell(self) -> int:
        return int(self._stream.tell())

    def truncate(self, size: Optional[int] = None) -> int:
        if not self._writable:
            raise io.UnsupportedOperation("not writable")
        result = self._stream.truncate(size)
        self._persist()
        return int(result)

    def writelines(self, lines: Any) -> None:
        if not self._writable:
            raise io.UnsupportedOperation("not writable")
        self._stream.writelines(lines)
        self._persist()

    def close(self) -> None:
        if self.closed:
            return
        try:
            self.flush()
        finally:
            self._stream.close()

    def __enter__(self) -> "MemoryFile":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def __iter__(self) -> "MemoryFile":
        return self

    def __next__(self) -> Any:
        if not self._readable:
            raise io.UnsupportedOperation("not readable")
        return next(self._stream)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def __repr__(self) -> str:
        return f"<MemoryFile {self._path!r} mode={self._mode!r}>"

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


@dataclass
class VirtualDirEntry:
    fs: "MemoryFileSystem"
    name: str
    path: str

    def is_dir(self) -> bool:
        return self.fs.isdir(self.path)

    def is_file(self) -> bool:
        return self.fs.isfile(self.path)

    def is_symlink(self) -> bool:
        return False

    def stat(self) -> os.stat_result:
        return self.fs.stat(self.path)

    def inode(self) -> int:
        return 0


class VirtualScandir:
    def __init__(self, entries: list[VirtualDirEntry]) -> None:
        self._entries = entries
        self._iterator = iter(entries)
        self.closed = False

    def __iter__(self) -> "VirtualScandir":
        return self

    def __next__(self) -> VirtualDirEntry:
        return next(self._iterator)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> "VirtualScandir":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class MemoryFileSystem:
    """Policy-aware in-memory VFS with POSIX-like paths."""

    def __init__(
        self,
        policy: SandboxPolicy,
        on_violation: Callable[[str], None] | None = None,
    ) -> None:
        self.policy = policy
        self.on_violation = on_violation
        self.violations: list[str] = []
        self._files: dict[str, bytes] = {}
        self._dirs: set[str] = {"/", "/workspace", "/tmp", "/sandbox", "/etc"}
        self._fds: dict[int, MemoryFile] = {}
        self._next_fd = 1000
        self._cwd = "/"
        for path, content in policy.initial_files.items():
            normalised = normalise_virtual_path(path)
            self._ensure_parents(normalised)
            self._files[normalised] = content

    @property
    def cwd(self) -> str:
        return self._cwd

    def snapshot(self) -> dict[str, bytes]:
        return dict(self._files)

    def _normalise(self, path: object) -> str:
        if isinstance(path, int):
            raise SandboxViolationError("Sandbox denied file-descriptor based VFS access")
        try:
            return normalise_virtual_path(path, self._cwd)  # type: ignore[arg-type]
        except TypeError as exc:
            raise TypeError("path must be str, bytes or os.PathLike") from exc

    def _deny(self, message: str) -> None:
        self.violations.append(message)
        if self.on_violation is not None:
            self.on_violation(message)
        raise SandboxViolationError(message)

    def _access(self, path: str, *, read: bool = False, write: bool = False) -> None:
        if read and not any(_under(root, path) for root in self.policy.allowed_read_paths):
            self._deny(f"Sandbox denied read access to {path!r}: outside allowed_read_paths")
        if write and not any(_under(root, path) for root in self.policy.allowed_write_paths):
            self._deny(f"Sandbox denied write access to {path!r}: outside allowed_write_paths")

    def _ensure_parents(self, path: str) -> None:
        parent = posixpath.dirname(path) or "/"
        while parent not in ("", "/"):
            self._dirs.add(parent)
            parent = posixpath.dirname(parent)
        self._dirs.add("/")

    def _ensure_dir(self, path: str) -> None:
        self._ensure_parents(path)
        self._dirs.add(path)

    def _store(self, path: str, data: bytes) -> None:
        self._ensure_parents(path)
        self._files[path] = data

    def exists(self, path: object) -> bool:
        normalised = self._normalise(path)
        return normalised in self._files or normalised in self._dirs

    def isdir(self, path: object) -> bool:
        return self._normalise(path) in self._dirs

    def isfile(self, path: object) -> bool:
        return self._normalise(path) in self._files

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
    ) -> MemoryFile:
        if opener is not None:
            self._deny("Sandbox denied open() with a custom opener")
        path = self._normalise(file)
        read, write, _binary, create = _read_mode(mode)
        self._access(path, read=read, write=write)
        exists = path in self._files
        if path in self._dirs:
            raise IsADirectoryError(path)
        if "x" in mode and exists:
            raise FileExistsError(path)
        if "r" in mode and not exists:
            raise FileNotFoundError(path)
        if "w" in mode:
            initial = b""
            self._store(path, initial)
        elif exists:
            initial = self._files[path]
        else:
            if write or create:
                initial = b""
                self._store(path, initial)
            else:
                raise FileNotFoundError(path)
        return MemoryFile(self, path, mode, initial, encoding, errors, newline)

    def fileio(
        self,
        file: object,
        mode: str = "r",
        closefd: bool = True,
        opener: Optional[Callable[..., int]] = None,
    ) -> MemoryFile:
        binary_mode = mode if "b" in mode else mode + "b"
        return self.open(file, binary_mode, closefd=closefd, opener=opener)

    def open_code(self, path: object) -> MemoryFile:
        return self.open(path, "rb")

    def os_open(
        self,
        path: object,
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: Optional[int] = None,
    ) -> int:
        if dir_fd is not None:
            self._deny("Sandbox denied os.open() with dir_fd")
        normalised = self._normalise(path)
        if not any(_under(root, normalised) for root in self.policy.allowed_os_open_paths):
            self._deny(
                f"Sandbox denied os.open({normalised!r}): path is not in allowed_os_open_paths"
            )
        write = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        read = not bool(flags & os.O_WRONLY)
        if flags & os.O_RDWR:
            read = True
        self._access(normalised, read=read, write=write)
        if flags & os.O_APPEND:
            open_mode = "a+b"
        elif flags & os.O_EXCL:
            open_mode = "x+b"
        elif flags & os.O_TRUNC:
            open_mode = "w+b"
        elif flags & os.O_RDWR:
            open_mode = "r+b" if self.isfile(path) else "w+b"
        elif flags & os.O_WRONLY:
            open_mode = "wb" if flags & os.O_CREAT else "r+b"
        else:
            open_mode = "rb"
        handle = self.open(path, open_mode)
        fd = self._next_fd
        self._next_fd += 1
        self._fds[fd] = handle
        return fd

    def close_fd(self, fd: int) -> None:
        handle = self._fds.pop(fd, None)
        if handle is None:
            _ORIGINAL_OS_CLOSE(fd)
            return
        handle.close()

    def read_fd(self, fd: int, n: int) -> bytes:
        handle = self._fds.get(fd)
        if handle is None:
            return _ORIGINAL_OS_READ(fd, n)
        return bytes(handle.read(n))

    def write_fd(self, fd: int, data: bytes) -> int:
        handle = self._fds.get(fd)
        if handle is None:
            return int(_ORIGINAL_OS_WRITE(fd, data))
        return int(handle.write(data))

    def lseek_fd(self, fd: int, pos: int, how: int) -> int:
        handle = self._fds.get(fd)
        if handle is None:
            return int(_ORIGINAL_OS_LSEEK(fd, pos, how))
        return int(handle.seek(pos, how))

    def fstat_fd(self, fd: int) -> os.stat_result:
        handle = self._fds.get(fd)
        if handle is None:
            return _ORIGINAL_OS_FSTAT(fd)
        return self.stat(handle.name)

    def listdir(self, path: object = ".") -> list[str]:
        normalised = self._normalise(path)
        self._access(normalised, read=True)
        if normalised not in self._dirs:
            raise NotADirectoryError(normalised)
        prefix = normalised.rstrip("/") + "/"
        names: set[str] = set()
        for known in list(self._files) + list(self._dirs):
            if known == normalised or not known.startswith(prefix):
                continue
            remainder = known[len(prefix) :]
            if remainder:
                names.add(remainder.split("/", 1)[0])
        return sorted(names)

    def scandir(self, path: object = ".") -> VirtualScandir:
        normalised = self._normalise(path)
        entries = [
            VirtualDirEntry(self, name, posixpath.join(normalised, name))
            for name in self.listdir(normalised)
        ]
        return VirtualScandir(entries)

    def mkdir(self, path: object, mode: int = 0o777, *, dir_fd: Optional[int] = None) -> None:
        if dir_fd is not None:
            self._deny("Sandbox denied os.mkdir() with dir_fd")
        normalised = self._normalise(path)
        self._access(normalised, write=True)
        if self.exists(normalised):
            raise FileExistsError(normalised)
        self._ensure_parents(normalised)
        self._dirs.add(normalised)

    def makedirs(self, name: object, mode: int = 0o777, exist_ok: bool = False) -> None:
        normalised = self._normalise(name)
        self._access(normalised, write=True)
        if self.exists(normalised) and not self.isdir(normalised):
            raise FileExistsError(normalised)
        if self.isdir(normalised) and not exist_ok:
            raise FileExistsError(normalised)
        self._ensure_dir(normalised)

    def rmdir(self, path: object, *, dir_fd: Optional[int] = None) -> None:
        if dir_fd is not None:
            self._deny("Sandbox denied os.rmdir() with dir_fd")
        normalised = self._normalise(path)
        self._access(normalised, write=True)
        if normalised not in self._dirs:
            raise NotADirectoryError(normalised)
        if self.listdir(normalised):
            raise OSError(f"directory not empty: {normalised}")
        if normalised == "/":
            raise OSError("cannot remove virtual root")
        self._dirs.discard(normalised)

    def removedirs(self, name: object) -> None:
        normalised = self._normalise(name)
        while normalised not in ("", "/"):
            self.rmdir(normalised)
            normalised = posixpath.dirname(normalised)
            if normalised in ("", "/") or self.listdir(normalised):
                break

    def remove(self, path: object, *, dir_fd: Optional[int] = None) -> None:
        if dir_fd is not None:
            self._deny("Sandbox denied os.remove() with dir_fd")
        normalised = self._normalise(path)
        self._access(normalised, write=True)
        if normalised in self._dirs:
            raise IsADirectoryError(normalised)
        if normalised not in self._files:
            raise FileNotFoundError(normalised)
        del self._files[normalised]

    unlink = remove

    def _move(self, src: str, dst: str) -> None:
        if src in self._files:
            self._files[dst] = self._files.pop(src)
            return
        prefix = src.rstrip("/") + "/"
        moved_files = {
            dst + "/" + path[len(prefix) :]: data
            for path, data in self._files.items()
            if path.startswith(prefix)
        }
        moved_dirs = {
            dst + "/" + path[len(prefix) :] for path in self._dirs if path.startswith(prefix)
        }
        for path in list(self._files):
            if path == src or path.startswith(prefix):
                del self._files[path]
        for path in list(self._dirs):
            if path == src or path.startswith(prefix):
                self._dirs.discard(path)
        self._files.update(moved_files)
        self._dirs.update(moved_dirs)

    def rename(
        self,
        src: object,
        dst: object,
        *,
        src_dir_fd: Optional[int] = None,
        dst_dir_fd: Optional[int] = None,
    ) -> None:
        if src_dir_fd is not None or dst_dir_fd is not None:
            self._deny("Sandbox denied rename() with dir_fd")
        source = self._normalise(src)
        target = self._normalise(dst)
        self._access(source, write=True)
        self._access(target, write=True)
        if not self.exists(source):
            raise FileNotFoundError(source)
        if target in self._dirs:
            target = posixpath.join(target, posixpath.basename(source))
        self._ensure_parents(target)
        self._move(source, target)

    replace = rename

    def stat(self, path: object, *, dir_fd: Optional[int] = None) -> os.stat_result:
        if dir_fd is not None:
            self._deny("Sandbox denied stat() with dir_fd")
        normalised = self._normalise(path)
        self._access(normalised, read=True)
        if normalised in self._dirs:
            mode = stat.S_IFDIR | 0o755
            size = 0
        elif normalised in self._files:
            mode = stat.S_IFREG | 0o644
            size = len(self._files[normalised])
        else:
            raise FileNotFoundError(normalised)
        return os.stat_result((mode, 0, 0, 1, 0, 0, size, 0, 0, 0))

    def lstat(self, path: object, *, dir_fd: Optional[int] = None) -> os.stat_result:
        return self.stat(path, dir_fd=dir_fd)

    def access(self, path: object, mode: int, **kwargs: object) -> bool:
        normalised = self._normalise(path)
        if not self.exists(normalised):
            return False
        if mode & os.R_OK and not any(
            _under(root, normalised) for root in self.policy.allowed_read_paths
        ):
            return False
        if mode & os.W_OK and not any(
            _under(root, normalised) for root in self.policy.allowed_write_paths
        ):
            return False
        return True

    def chmod(self, path: object, mode: int, **kwargs: object) -> None:
        normalised = self._normalise(path)
        self._access(normalised, write=True)
        if not self.exists(normalised):
            raise FileNotFoundError(normalised)

    def utime(self, path: object, times: object = None, **kwargs: object) -> None:
        normalised = self._normalise(path)
        self._access(normalised, write=True)
        if not self.exists(normalised):
            raise FileNotFoundError(normalised)

    def truncate(self, path: object, length: int) -> None:
        normalised = self._normalise(path)
        self._access(normalised, write=True)
        if normalised not in self._files:
            raise FileNotFoundError(normalised)
        self._files[normalised] = self._files[normalised][:length]

    def getcwd(self) -> str:
        return self._cwd

    def chdir(self, path: object) -> None:
        normalised = self._normalise(path)
        self._access(normalised, read=True)
        if normalised not in self._dirs:
            raise NotADirectoryError(normalised)
        self._cwd = normalised

    def readlink(self, path: object, **kwargs: object) -> str:
        raise OSError("symlinks are not represented in the V5 memory VFS")

    def symlink(self, src: object, dst: object, **kwargs: object) -> None:
        self._deny("symlinks are disabled in the V5 memory VFS")

    def link(self, src: object, dst: object, **kwargs: object) -> None:
        self._deny("hard links are disabled in the V5 memory VFS")

    @contextmanager
    def installed(self) -> Iterator[None]:
        original: dict[tuple[object, str], Any] = {}

        def patch(target: object, name: str, replacement: Any) -> None:
            if hasattr(target, name):
                original[(target, name)] = getattr(target, name)
                setattr(target, name, replacement)

        def path_open(
            instance: object,
            mode: str = "r",
            buffering: int = -1,
            encoding: Optional[str] = None,
            errors: Optional[str] = None,
            newline: Optional[str] = None,
        ) -> MemoryFile:
            return self.open(instance, mode, buffering, encoding, errors, newline)

        patch(builtins, "open", self.open)
        patch(io, "open", self.open)
        patch(io, "FileIO", self.fileio)
        patch(io, "open_code", self.open_code)
        patch(pathlib.Path, "open", path_open)
        for name, replacement in {
            "open": self.os_open,
            "close": self.close_fd,
            "read": self.read_fd,
            "write": self.write_fd,
            "lseek": self.lseek_fd,
            "fstat": self.fstat_fd,
            "remove": self.remove,
            "unlink": self.unlink,
            "rmdir": self.rmdir,
            "mkdir": self.mkdir,
            "makedirs": self.makedirs,
            "removedirs": self.removedirs,
            "rename": self.rename,
            "replace": self.replace,
            "listdir": self.listdir,
            "scandir": self.scandir,
            "stat": self.stat,
            "lstat": self.lstat,
            "access": self.access,
            "chmod": self.chmod,
            "utime": self.utime,
            "truncate": self.truncate,
            "getcwd": self.getcwd,
            "chdir": self.chdir,
            "readlink": self.readlink,
            "symlink": self.symlink,
            "link": self.link,
        }.items():
            patch(os, name, replacement)
        try:
            yield
        finally:
            for (target, name), value in reversed(list(original.items())):
                setattr(target, name, value)


VirtualFileSystem = MemoryFileSystem
VFS = MemoryFileSystem
SafeOpen = MemoryFileSystem
SandboxedOpen = MemoryFileSystem


__all__ = [
    "MemoryFile",
    "MemoryFileSystem",
    "SafeOpen",
    "SandboxedOpen",
    "VFS",
    "VirtualDirEntry",
    "VirtualFileSystem",
    "VirtualScandir",
]
