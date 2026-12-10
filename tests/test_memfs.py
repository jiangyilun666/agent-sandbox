from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

import agent_sandbox.vfs as vfs_module
from agent_sandbox.errors import SandboxViolationError
from agent_sandbox.memfs import MemoryFileSystem, VirtualDirEntry
from agent_sandbox.policy import SandboxPolicy, normalise_virtual_path


def test_vfs_backwards_compatible_aliases() -> None:
    assert vfs_module.VirtualFileSystem is MemoryFileSystem
    assert vfs_module.VFS is MemoryFileSystem
    assert vfs_module.SafeOpen is MemoryFileSystem
    assert vfs_module.SandboxedOpen is MemoryFileSystem


def make_fs(**kwargs) -> MemoryFileSystem:
    kwargs.setdefault("allowed_os_open_paths", ["/workspace"])
    return MemoryFileSystem(SandboxPolicy(**kwargs))


def test_normalise_virtual_path() -> None:
    assert normalise_virtual_path("/workspace/a") == "/workspace/a"
    assert normalise_virtual_path("a/../b") == "/b"
    assert normalise_virtual_path("../../etc/passwd") == "/etc/passwd"
    assert normalise_virtual_path("\\tmp\\x") == "/tmp/x"
    assert normalise_virtual_path("") == "/"
    with pytest.raises(ValueError):
        normalise_virtual_path("bad\x00path")
    with pytest.raises(TypeError):
        normalise_virtual_path(42)  # type: ignore[arg-type]


def test_policy_defaults_and_overrides() -> None:
    policy = SandboxPolicy()
    assert policy.allowed_read_paths == ["/workspace", "/tmp"]
    assert policy.allowed_write_paths == ["/workspace", "/tmp"]
    assert policy.allowed_imports == []
    assert policy.allowed_os_open_paths == []
    assert policy.allow_network is False
    assert policy.allow_shell is False
    assert policy.memory_limit_mb == 256
    assert policy.summary()["allowed_os_open_paths"] == []

    custom = SandboxPolicy(
        allowed_read_paths=["/x"],
        allowed_write_paths=["/y"],
        allowed_imports=["os", "os.path", "socket"],
        allow_network=1,  # type: ignore[arg-type]
        allow_shell=1,  # type: ignore[arg-type]
        initial_files={"/x/a.txt": "hello", "/y/b.bin": b"\x00"},
    )
    assert custom.allowed_imports == ["os", "socket"]
    assert custom.allow_network is True
    assert custom.allow_shell is True
    assert custom.initial_files["/x/a.txt"] == b"hello"

    with pytest.raises(ValueError):
        SandboxPolicy(memory_limit_mb=0)
    with pytest.raises(TypeError):
        SandboxPolicy(initial_files={"/x": 42})  # type: ignore[dict-item]


def test_allow_degraded_default_is_deny_without_env(monkeypatch) -> None:
    monkeypatch.delenv("AGENT_SANDBOX_ALLOW_DEGRADED", raising=False)
    assert SandboxPolicy().allow_degraded is False
    assert SandboxPolicy(allow_degraded=True).allow_degraded is True


def test_policy_normalisation_branches() -> None:
    assert SandboxPolicy(allowed_read_paths=None).allowed_read_paths == []  # type: ignore[arg-type]
    assert SandboxPolicy(allowed_imports=None).allowed_imports == []  # type: ignore[arg-type]
    assert SandboxPolicy(allowed_imports="os").allowed_imports == ["os"]
    with pytest.raises(TypeError):
        SandboxPolicy(allowed_read_paths="/x")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SandboxPolicy(allowed_imports=[object()])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        SandboxPolicy(initial_files=[("/x", "y")])  # type: ignore[arg-type]
    assert SandboxPolicy(allowed_imports=[""]).allowed_imports == []
    assert normalise_virtual_path("//") == "/"
    assert normalise_virtual_path("..") == "/"


def test_write_read_append_and_binary() -> None:
    fs = make_fs()
    with fs.open("/workspace/a.txt", "w", encoding="utf-8") as handle:
        handle.write("hello")
    with fs.open("/workspace/a.txt", "r", encoding="utf-8") as handle:
        assert handle.read() == "hello"
    with fs.open("/workspace/a.txt", "a", encoding="utf-8") as handle:
        handle.write("!")
    with fs.open("/workspace/a.txt", "r", encoding="utf-8") as handle:
        assert handle.read() == "hello!"

    with fs.open("/tmp/b.bin", "wb") as handle:
        handle.write(b"\x00\x01")
    with fs.open("/tmp/b.bin", "rb") as handle:
        assert handle.read() == b"\x00\x01"

    with fs.open("/workspace/a.txt", "r+", encoding="utf-8") as handle:
        assert handle.read() == "hello!"
        handle.seek(0)
        handle.write("H")


def test_temporary_memory_file_survives_read() -> None:
    fs = make_fs(initial_files={"/workspace/in.txt": "seed\n"})
    assert fs.open("/workspace/in.txt").read() == "seed\n"
    fs.open("/workspace/out.txt", "w").write("hello")
    assert fs.open("/workspace/out.txt").read() == "hello"


def test_exclusive_create_and_missing_file() -> None:
    fs = make_fs()
    fs.open("/workspace/x.txt", "w").close()
    with pytest.raises(FileExistsError):
        fs.open("/workspace/x.txt", "x")
    with pytest.raises(FileNotFoundError):
        fs.open("/workspace/missing.txt", "r")
    with pytest.raises(IsADirectoryError):
        fs.open("/workspace", "r")
    with pytest.raises(ValueError):
        fs.open("/workspace/x.txt", "")
    with pytest.raises(TypeError):
        fs.open("/workspace/x.txt", None)  # type: ignore[arg-type]


def test_policy_denies_reads_writes_and_traversal() -> None:
    fs = make_fs(allowed_read_paths=["/read"], allowed_write_paths=["/write"])
    with pytest.raises(SandboxViolationError, match="read access"):
        fs.open("/etc/passwd")
    with pytest.raises(SandboxViolationError, match="write access"):
        fs.open("/read/out.txt", "w")
    with pytest.raises(SandboxViolationError):
        fs.open("/read/../../etc/passwd")


def test_initial_files_and_snapshot() -> None:
    fs = make_fs(initial_files={"/workspace/in.txt": "seed"})
    assert fs.snapshot()["/workspace/in.txt"] == b"seed"
    assert fs.exists("/workspace/in.txt")
    assert fs.isfile("/workspace/in.txt")
    assert fs.isdir("/workspace")


def test_remove_mkdir_rmdir_rename_and_replace() -> None:
    fs = make_fs()
    fs.mkdir("/workspace/dir")
    fs.makedirs("/workspace/a/b")
    assert fs.isdir("/workspace/a/b")
    with pytest.raises(FileExistsError):
        fs.mkdir("/workspace/dir")
    with pytest.raises(FileExistsError):
        fs.makedirs("/workspace/dir")

    fs.open("/workspace/dir/file.txt", "w").close()
    with pytest.raises(OSError):
        fs.rmdir("/workspace/dir")
    fs.remove("/workspace/dir/file.txt")
    assert not fs.exists("/workspace/dir/file.txt")
    fs.rmdir("/workspace/dir")
    assert not fs.exists("/workspace/dir")

    fs.open("/workspace/one.txt", "w").write("1")
    fs.rename("/workspace/one.txt", "/tmp/two.txt")
    assert fs.open("/tmp/two.txt").read() == "1"
    fs.replace("/tmp/two.txt", "/tmp/three.txt")
    assert fs.open("/tmp/three.txt").read() == "1"

    fs.makedirs("/tmp/old/a")
    fs.open("/tmp/old/a/file", "w").write("x")
    fs.rename("/tmp/old", "/tmp/new")
    assert fs.open("/tmp/new/a/file").read() == "x"
    assert not fs.exists("/tmp/old")


def test_removedirs_stops_at_non_empty_parent() -> None:
    fs = make_fs()
    fs.makedirs("/workspace/a/b/c")
    fs.open("/workspace/a/keep", "w").write("x")
    fs.removedirs("/workspace/a/b/c")
    assert not fs.exists("/workspace/a/b")
    assert fs.exists("/workspace/a")


def test_listdir_scandir_stat_access_and_paths() -> None:
    fs = make_fs()
    fs.open("/workspace/file.txt", "w").write("abc")
    assert "file.txt" in fs.listdir("/workspace")
    with fs.scandir("/workspace") as entries:
        items = list(entries)
    names = {entry.name for entry in items}
    assert "file.txt" in names
    entry = next(entry for entry in items if entry.name == "file.txt")
    assert isinstance(entry, VirtualDirEntry)
    assert entry.is_file()
    assert not entry.is_dir()
    assert entry.inode() == 0
    assert entry.stat().st_size == 3

    assert fs.stat("/workspace/file.txt").st_size == 3
    assert fs.lstat("/workspace/file.txt").st_size == 3
    assert fs.access("/workspace/file.txt", os.R_OK)
    assert not fs.access("/workspace/missing", os.F_OK)
    assert fs.getcwd() == "/"
    fs.chdir("/workspace")
    assert fs.getcwd() == "/workspace"
    fs.chdir("/tmp")
    assert fs.getcwd() == "/tmp"
    with pytest.raises(NotADirectoryError):
        fs.chdir("/workspace/missing")
    with pytest.raises(SandboxViolationError):
        fs.listdir("/etc")


def test_metadata_and_unsupported_ops() -> None:
    fs = make_fs()
    target = "/workspace/meta.txt"
    fs.open(target, "w").write("abcdef")
    fs.chmod(target, 0o600)
    fs.utime(target)
    fs.truncate(target, 2)
    assert fs.open(target).read() == "ab"
    with pytest.raises(FileNotFoundError):
        fs.truncate("/workspace/missing", 1)
    with pytest.raises(OSError):
        fs.readlink(target)
    with pytest.raises(SandboxViolationError):
        fs.symlink("x", "/workspace/link")
    with pytest.raises(SandboxViolationError):
        fs.link(target, "/workspace/link")


def test_os_open_requires_explicit_path_allowlist() -> None:
    fs = MemoryFileSystem(SandboxPolicy())
    with pytest.raises(SandboxViolationError, match="allowed_os_open_paths"):
        fs.os_open("/workspace/x", os.O_RDONLY)


def test_virtual_fd_operations() -> None:
    fs = make_fs()
    fd = fs.os_open("/workspace/fd.txt", os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    assert fs.write_fd(fd, b"hello") == 5
    assert fs.lseek_fd(fd, 0, os.SEEK_SET) == 0
    fs.close_fd(fd)
    assert fs.open("/workspace/fd.txt").read() == "hello"

    fd = fs.os_open("/workspace/fd.txt", os.O_RDONLY)
    assert fs.read_fd(fd, 5) == b"hello"
    assert fs.fstat_fd(fd).st_size == 5
    fs.close_fd(fd)

    fd = fs.os_open("/workspace/fd.txt", os.O_RDWR)
    fs.lseek_fd(fd, 1, os.SEEK_SET)
    fs.write_fd(fd, b"i")
    fs.close_fd(fd)
    assert fs.open("/workspace/fd.txt").read() == "hillo"
    with pytest.raises(SandboxViolationError):
        fs.os_open("/workspace/fd.txt", os.O_RDONLY, dir_fd=0)


def test_fileio_open_code_and_memoryfile_api() -> None:
    fs = make_fs()
    handle = fs.fileio("/workspace/raw.bin", "w")
    assert handle.mode == "wb"
    handle.write(b"raw")
    handle.flush()
    assert handle.fileno  # method exists
    with pytest.raises(io.UnsupportedOperation):
        handle.fileno()
    handle.close()
    assert handle.closed

    handle = fs.fileio("/workspace/raw.bin", "r")
    assert handle.read(3) == b"raw"
    handle.close()

    target = "/workspace/code.txt"
    fs.open(target, "w").write("code")
    handle = fs.open_code(target)
    assert handle.read() == b"code"
    handle.close()

    handle = fs.open("/workspace/code.txt", "r", encoding="utf-8")
    assert handle.readable()
    assert handle.writable() is False
    assert handle.seekable()
    assert handle.isatty() is False
    assert handle.name == "/workspace/code.txt"
    assert handle.encoding == "utf-8"
    assert handle.errors == "strict"
    assert handle.newlines in (None, "")
    with pytest.raises(io.UnsupportedOperation):
        handle.fileno()
    assert "MemoryFile" in repr(handle)
    handle.close()


def test_installed_context_redirects_host_modules() -> None:
    fs = make_fs()
    original_open = Path.open
    try:
        with fs.installed():
            Path("/workspace/pathlib.txt").write_text("path", encoding="utf-8")
            assert Path("/workspace/pathlib.txt").read_text(encoding="utf-8") == "path"
            os.mkdir("/workspace/osdir")
            assert os.listdir("/workspace") == ["osdir", "pathlib.txt"]
            assert os.stat("/workspace/pathlib.txt").st_size == 4
            assert os.getcwd() == "/"
    finally:
        assert Path.open is original_open
    assert fs.snapshot()["/workspace/pathlib.txt"] == b"path"


def test_host_disk_is_not_touched(tmp_path: Path) -> None:
    fs = make_fs()
    marker = tmp_path / "host-marker.txt"
    virtual = "/workspace/host-marker.txt"
    fs.open(virtual, "w").write("memory")
    assert fs.open(virtual).read() == "memory"
    assert not marker.exists()


def test_errors_for_bad_paths_and_fd() -> None:
    fs = make_fs()
    with pytest.raises(TypeError):
        fs.open(object())  # type: ignore[arg-type]
    with pytest.raises(SandboxViolationError):
        fs.open(0)  # type: ignore[arg-type]
    with pytest.raises(SandboxViolationError):
        fs.open("/workspace/x.txt", opener=lambda *args: 0)


def test_file_mode_permissions_and_iteration() -> None:
    fs = MemoryFileSystem(SandboxPolicy(allowed_read_paths=["/"], allowed_write_paths=["/"]))
    fs.open("/workspace/data.txt", "w").write("a\nb\n")
    read_only = fs.open("/workspace/data.txt", "r")
    with pytest.raises(io.UnsupportedOperation):
        read_only.write("x")
    with pytest.raises(io.UnsupportedOperation):
        read_only.truncate()
    with pytest.raises(io.UnsupportedOperation):
        read_only.writelines(["x"])
    assert read_only.readline() == "a\n"
    read_only.seek(0)
    assert read_only.readlines() == ["a\n", "b\n"]
    read_only.seek(0)
    assert iter(read_only) is not None
    assert next(read_only) == "a\n"
    read_only.close()
    read_only.flush()

    write_only = fs.open("/workspace/write.txt", "w")
    with pytest.raises(io.UnsupportedOperation):
        write_only.read()
    with pytest.raises(io.UnsupportedOperation):
        write_only.readline()
    with pytest.raises(io.UnsupportedOperation):
        write_only.readlines()
    with pytest.raises(io.UnsupportedOperation):
        write_only.readinto(bytearray(1))
    write_only.close()

    with pytest.raises(ValueError):
        fs.open("/workspace/data.txt", "q")


def test_virtual_dir_entry_and_not_a_directory() -> None:
    fs = make_fs()
    fs.open("/workspace/file", "w").write("x")
    entry = list(fs.scandir("/workspace"))[0]
    assert entry.is_symlink() is False
    with pytest.raises(NotADirectoryError):
        fs.listdir("/workspace/file")


def test_os_open_flag_variants() -> None:
    fs = MemoryFileSystem(
        SandboxPolicy(
            allowed_read_paths=["/"],
            allowed_write_paths=["/"],
            allowed_os_open_paths=["/workspace"],
        )
    )
    fd = fs.os_open("/workspace/a", os.O_WRONLY | os.O_CREAT)
    fs.write_fd(fd, b"a")
    fs.close_fd(fd)

    fd = fs.os_open("/workspace/a", os.O_APPEND)
    fs.write_fd(fd, b"b")
    fs.close_fd(fd)

    fd = fs.os_open("/workspace/a", os.O_RDWR)
    fs.write_fd(fd, b"c")
    fs.close_fd(fd)

    fd = fs.os_open("/workspace/a", os.O_RDONLY)
    assert fs.read_fd(fd, 10) == b"cb"
    fs.close_fd(fd)

    with pytest.raises(FileExistsError):
        fs.os_open("/workspace/a", os.O_WRONLY | os.O_EXCL)


def test_more_error_paths_and_dir_fd() -> None:
    fs = make_fs()
    with pytest.raises(SandboxViolationError):
        fs.mkdir("/workspace/x", dir_fd=0)
    with pytest.raises(SandboxViolationError):
        fs.rmdir("/workspace", dir_fd=0)
    with pytest.raises(SandboxViolationError):
        fs.remove("/workspace/x", dir_fd=0)
    with pytest.raises(SandboxViolationError):
        fs.rename("/workspace/a", "/workspace/b", src_dir_fd=0)
    with pytest.raises(SandboxViolationError):
        fs.stat("/workspace/x", dir_fd=0)
    with pytest.raises(FileNotFoundError):
        fs.stat("/workspace/missing")
    with pytest.raises(FileNotFoundError):
        fs.chmod("/workspace/missing", 0o600)
    with pytest.raises(FileNotFoundError):
        fs.utime("/workspace/missing")
    with pytest.raises(FileNotFoundError):
        fs.rename("/workspace/missing", "/workspace/other")

    fs.open("/workspace/file", "w").write("x")
    with pytest.raises(IsADirectoryError):
        fs.remove("/workspace")
    with pytest.raises(FileNotFoundError):
        fs.remove("/workspace/missing")


def test_access_write_and_unwritable_policy() -> None:
    fs = MemoryFileSystem(
        SandboxPolicy(
            allowed_read_paths=["/workspace"],
            allowed_write_paths=[],
            initial_files={"/workspace/file": "x"},
        )
    )
    assert fs.access("/workspace/file", os.W_OK) is False
    assert fs.access("/workspace/file", os.R_OK) is True


def test_installed_path_open(tmp_path: Path) -> None:
    fs = make_fs()
    with fs.installed():
        with Path("/workspace/direct.txt").open("w", encoding="utf-8") as handle:
            handle.write("direct")
        with Path("/workspace/direct.txt").open("r", encoding="utf-8") as handle:
            assert handle.read() == "direct"


def test_memoryfile_extras_and_real_fds(tmp_path: Path) -> None:
    fs = MemoryFileSystem(
        SandboxPolicy(
            allowed_read_paths=["/"],
            allowed_write_paths=["/"],
            allowed_os_open_paths=["/workspace"],
        )
    )
    assert fs.cwd == "/"
    fs.open("/workspace/a.txt", "w").write("abc")
    read_only = fs.open("/workspace/a.txt", "r")
    read_only.flush()
    assert read_only.tell() == 0
    assert read_only.buffer is read_only._raw
    read_only.close()

    binary = fs.open("/workspace/b.bin", "wb")
    binary.write(b"ab")
    binary.close()
    binary = fs.open("/workspace/b.bin", "rb")
    buffer = bytearray(2)
    assert binary.readinto(buffer) == 2
    binary.close()

    writable = fs.open("/workspace/c.txt", "w")
    writable.writelines(["a", "b"])
    writable.truncate(1)
    writable.close()
    assert fs.open("/workspace/c.txt").read() == "a"

    append = fs.open("/workspace/new.txt", "a")
    append.write("x")
    append.close()

    assert list(fs.open("/workspace/a.txt")) == ["abc"]

    fd = fs.os_open("/workspace/created.txt", os.O_RDWR | os.O_CREAT)
    fs.write_fd(fd, b"created")
    fs.close_fd(fd)
    assert fs.open("/workspace/created.txt").read() == "created"

    real = tmp_path / "real.txt"
    real.write_text("real", encoding="utf-8")
    fd = os.open(str(real), os.O_RDWR)
    try:
        assert fs.read_fd(fd, 1) == b"r"
        assert fs.lseek_fd(fd, 0, os.SEEK_SET) == 0
        assert fs.fstat_fd(fd).st_size == 4
    finally:
        fs.close_fd(fd)

    assert "workspace" in fs.listdir("/")
    with pytest.raises(FileExistsError):
        fs.makedirs("/workspace/a.txt")
    with pytest.raises(NotADirectoryError):
        fs.rmdir("/workspace/missing")
    fs.removedirs("/")
    assert fs.stat("/workspace").st_mode

    fs.mkdir("/workspace/dir")
    fs.open("/workspace/file", "w").write("x")
    fs.rename("/workspace/file", "/workspace/dir")
    assert fs.open("/workspace/dir/file").read() == "x"
