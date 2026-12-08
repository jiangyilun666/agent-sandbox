from __future__ import annotations

from pathlib import Path

import pytest

from agent_sandbox import SandboxPolicy
from agent_sandbox.errors import SandboxViolationError
from agent_sandbox.policy import _normalise_paths
from agent_sandbox.vfs import (
    VFS,
    SafeOpen,
    SandboxedOpen,
    VirtualFileSystem,
    _safe_resolve,
    _within,
)


def make_vfs(tmp_path: Path, **kwargs) -> VirtualFileSystem:
    read_root = tmp_path / "read"
    write_root = tmp_path / "write"
    read_root.mkdir(exist_ok=True)
    write_root.mkdir(exist_ok=True)
    policy = SandboxPolicy(
        allowed_read_paths=[str(read_root)],
        allowed_write_paths=[str(write_root)],
    )
    return VirtualFileSystem(policy, base_dir=tmp_path, **kwargs)


def test_policy_defaults_are_locked_down() -> None:
    policy = SandboxPolicy()
    assert policy.allowed_read_paths == []
    assert policy.allowed_write_paths == []
    assert policy.allow_network is False
    assert policy.allow_shell is False


def test_policy_normalises_paths_and_flags() -> None:
    policy = SandboxPolicy(
        allowed_read_paths=[Path("a"), b"b"],  # type: ignore[list-item]
        allowed_write_paths=None,  # type: ignore[arg-type]
        allow_network=1,  # type: ignore[arg-type]
        allow_shell=0,  # type: ignore[arg-type]
    )
    assert policy.allowed_read_paths == ["a", "b"]
    assert policy.allowed_write_paths == []
    assert policy.allow_network is True
    assert policy.allow_shell is False


def test_policy_rejects_single_path_and_bad_entries() -> None:
    with pytest.raises(TypeError):
        SandboxPolicy(allowed_read_paths="a")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SandboxPolicy(allowed_write_paths="a")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        _normalise_paths([42], "paths")  # type: ignore[list-item]


def test_aliases_are_the_same_class() -> None:
    assert VFS is VirtualFileSystem
    assert SafeOpen is VirtualFileSystem
    assert SandboxedOpen is VirtualFileSystem


def test_allowed_read_and_write(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    read_target = tmp_path / "read" / "input.txt"
    read_target.write_text("hello", encoding="utf-8")

    with vfs.open(read_target, "r", encoding="utf-8") as handle:
        assert handle.read() == "hello"

    write_target = tmp_path / "write" / "output.txt"
    with vfs.open(write_target, "w", encoding="utf-8") as handle:
        handle.write("world")
    assert write_target.read_text(encoding="utf-8") == "world"


def test_pathlike_bytes_and_relative_paths(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    target = tmp_path / "read" / "bytes.txt"
    target.write_text("bytes", encoding="utf-8")

    with vfs(Path("read/bytes.txt"), "r", encoding="utf-8") as handle:
        assert handle.read() == "bytes"
    with vfs.open(bytes(target), "r", encoding="utf-8") as handle:
        assert handle.read() == "bytes"


def test_read_outside_policy_is_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    with pytest.raises(SandboxViolationError, match="read access"):
        vfs.open(outside)

    assert len(vfs.violations) == 1
    assert "allowed_read_paths" in vfs.violations[0]


def test_write_outside_policy_is_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.open(tmp_path / "read" / "nope.txt", "w")


def test_plus_mode_requires_both_capabilities(tmp_path: Path) -> None:
    policy = SandboxPolicy(
        allowed_read_paths=[str(tmp_path)],
        allowed_write_paths=[],
    )
    vfs = VirtualFileSystem(policy, base_dir=tmp_path)
    target = tmp_path / "both.txt"
    target.write_text("x", encoding="utf-8")
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.open(target, "r+")


def test_append_create_and_invalid_modes(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    target = tmp_path / "write" / "append.txt"

    with vfs.open(target, "a", encoding="utf-8") as handle:
        handle.write("a")

    both = VirtualFileSystem(
        SandboxPolicy(
            allowed_read_paths=[str(tmp_path)],
            allowed_write_paths=[str(tmp_path)],
        ),
        base_dir=tmp_path,
    )
    with both.open(target, "a+", encoding="utf-8") as handle:
        handle.write("b")
    created = tmp_path / "write" / "created.txt"
    with vfs.open(created, "x", encoding="utf-8") as handle:
        handle.write("x")

    assert target.read_text(encoding="utf-8") == "ab"
    assert created.read_text(encoding="utf-8") == "x"

    read_target = tmp_path / "read" / "read.txt"
    read_target.write_text("r", encoding="utf-8")
    with pytest.raises(ValueError):
        vfs.open(read_target, "")
    with pytest.raises(TypeError):
        vfs.open(read_target, None)  # type: ignore[arg-type]


def test_traversal_is_resolved_inside_policy(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    target = tmp_path / "read" / "nested" / "file.txt"
    target.parent.mkdir()
    target.write_text("nested", encoding="utf-8")

    with vfs.open("read/nested/../nested/file.txt", encoding="utf-8") as handle:
        assert handle.read() == "nested"
    with pytest.raises(SandboxViolationError):
        vfs.open("read/../../outside.txt")


def test_file_descriptor_open_is_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    with pytest.raises(SandboxViolationError, match="file-descriptor"):
        vfs.open(0)
    assert vfs.violations


def test_nul_byte_path_is_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    with pytest.raises(SandboxViolationError, match="NUL"):
        vfs.open(str(tmp_path / "read" / "bad.txt") + "\x00")


def test_custom_opener_is_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    target = tmp_path / "read" / "input.txt"
    target.write_text("x", encoding="utf-8")
    with pytest.raises(SandboxViolationError, match="custom opener"):
        vfs.open(target, opener=lambda *args: 0)


def test_bad_path_type(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    with pytest.raises(TypeError, match="path must be"):
        vfs.open(object())  # type: ignore[arg-type]


def test_empty_path_delegates_to_real_open(tmp_path: Path) -> None:
    vfs = VirtualFileSystem(
        SandboxPolicy(allowed_read_paths=[str(tmp_path)]),
        base_dir=tmp_path,
    )
    with pytest.raises((IsADirectoryError, PermissionError)):
        vfs.open("")


def test_root_may_be_a_single_file(tmp_path: Path) -> None:
    allowed = tmp_path / "only.txt"
    allowed.write_text("yes", encoding="utf-8")
    policy = SandboxPolicy(allowed_read_paths=[str(allowed)])
    vfs = VirtualFileSystem(policy, base_dir=tmp_path)

    with vfs.open(allowed, encoding="utf-8") as handle:
        assert handle.read() == "yes"
    with pytest.raises(SandboxViolationError):
        vfs.open(tmp_path / "other.txt")


def test_relative_root_and_default_base_dir(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data.txt").write_text("cwd", encoding="utf-8")
    vfs = VirtualFileSystem(SandboxPolicy(allowed_read_paths=["."]))
    assert vfs.base_dir == tmp_path.resolve()
    with vfs.open("data.txt", encoding="utf-8") as handle:
        assert handle.read() == "cwd"


def test_violation_callback(tmp_path: Path) -> None:
    seen: list[str] = []
    vfs = make_vfs(tmp_path, on_violation=seen.append)
    with pytest.raises(SandboxViolationError):
        vfs.open(tmp_path / "outside.txt")
    assert seen == vfs.violations


def test_symlink_escape_is_denied(tmp_path: Path) -> None:
    root = tmp_path / "read"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = root / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")

    vfs = make_vfs(tmp_path)
    with pytest.raises(SandboxViolationError):
        vfs.open(link)


def test_open_os_allows_authorized_file(tmp_path: Path) -> None:
    import os

    vfs = VirtualFileSystem(
        SandboxPolicy(
            allowed_read_paths=[str(tmp_path)],
            allowed_write_paths=[str(tmp_path)],
        ),
        base_dir=tmp_path,
    )
    target = tmp_path / "write" / "os-open.txt"
    target.parent.mkdir()
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = vfs.open_os(target, flags)
    try:
        os.write(fd, b"os")
    finally:
        os.close(fd)

    fd = vfs.open_os(target, os.O_RDONLY)
    try:
        assert os.read(fd, 10) == b"os"
    finally:
        os.close(fd)


def test_open_os_denies_read_and_dir_fd(tmp_path: Path) -> None:
    import os

    policy = SandboxPolicy(
        allowed_read_paths=[],
        allowed_write_paths=[str(tmp_path)],
    )
    vfs = VirtualFileSystem(policy, base_dir=tmp_path)
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")

    with pytest.raises(SandboxViolationError, match="read access"):
        vfs.open_os(target, os.O_RDWR)
    with pytest.raises(SandboxViolationError, match="dir_fd"):
        vfs.open_os(target, os.O_RDONLY, dir_fd=0)


def test_open_os_denies_unauthorized_write(tmp_path: Path) -> None:
    import os

    vfs = make_vfs(tmp_path)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.open_os(tmp_path / "read" / "nope.txt", os.O_WRONLY | os.O_CREAT)


def test_pathlib_open_helper(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    target = tmp_path / "read" / "path.txt"
    target.write_text("p", encoding="utf-8")
    with vfs.pathlib_open(target, encoding="utf-8") as handle:
        assert handle.read() == "p"


def test_fileio_and_open_code_helpers(tmp_path: Path) -> None:
    vfs = VirtualFileSystem(
        SandboxPolicy(
            allowed_read_paths=[str(tmp_path)],
            allowed_write_paths=[str(tmp_path)],
        ),
        base_dir=tmp_path,
    )
    target = tmp_path / "write" / "fileio.bin"
    target.parent.mkdir()
    handle = vfs.fileio(target, "w")
    handle.write(b"fileio")
    handle.close()

    handle = vfs.fileio(target, "r")
    try:
        assert handle.read() == b"fileio"
    finally:
        handle.close()

    target.write_text("code", encoding="utf-8")
    handle = vfs.open_code(target)
    try:
        assert handle.read() == b"code"
    finally:
        handle.close()

    with pytest.raises(SandboxViolationError, match="custom opener"):
        vfs.fileio(target, "r", opener=lambda *args: 0)


def test_check_path_public_api(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    target = tmp_path / "read" / "target.txt"
    assert vfs.check_path(target, read=True) == target.resolve()
    with pytest.raises(SandboxViolationError):
        vfs.check_path(target, write=True)


def both_vfs(tmp_path: Path) -> VirtualFileSystem:
    return VirtualFileSystem(
        SandboxPolicy(
            allowed_read_paths=[str(tmp_path)],
            allowed_write_paths=[str(tmp_path)],
        ),
        base_dir=tmp_path,
    )


def test_remove_unlink_and_rmdir(tmp_path: Path) -> None:
    vfs = both_vfs(tmp_path)
    first = tmp_path / "first.txt"
    first.write_text("x", encoding="utf-8")
    vfs.remove(first)
    assert not first.exists()

    second = tmp_path / "second.txt"
    second.write_text("x", encoding="utf-8")
    vfs.unlink(second)
    assert not second.exists()

    directory = tmp_path / "empty"
    directory.mkdir()
    vfs.rmdir(directory)
    assert not directory.exists()


def test_mkdir_makedirs_and_removedirs(tmp_path: Path) -> None:
    vfs = both_vfs(tmp_path)
    vfs.mkdir(tmp_path / "one")
    vfs.makedirs(tmp_path / "two" / "three")
    assert (tmp_path / "one").is_dir()
    assert (tmp_path / "two" / "three").is_dir()

    (tmp_path / "two" / "keep.txt").write_text("keep", encoding="utf-8")
    vfs.removedirs(tmp_path / "two" / "three")
    assert not (tmp_path / "two" / "three").exists()
    assert (tmp_path / "two").is_dir()


def test_rename_replace_and_renames(tmp_path: Path) -> None:
    vfs = both_vfs(tmp_path)

    source = tmp_path / "source.txt"
    source.write_text("source", encoding="utf-8")
    renamed = tmp_path / "renamed.txt"
    vfs.rename(source, renamed)
    assert renamed.read_text(encoding="utf-8") == "source"

    incoming = tmp_path / "incoming.txt"
    incoming.write_text("incoming", encoding="utf-8")
    target = tmp_path / "target.txt"
    target.write_text("old", encoding="utf-8")
    vfs.replace(incoming, target)
    assert target.read_text(encoding="utf-8") == "incoming"

    old_tree = tmp_path / "old" / "file.txt"
    old_tree.parent.mkdir()
    old_tree.write_text("moved", encoding="utf-8")
    new_tree = tmp_path / "new" / "file.txt"
    vfs.renames(old_tree, new_tree)
    assert new_tree.read_text(encoding="utf-8") == "moved"
    assert not old_tree.exists()


def test_chmod_truncate_and_utime(tmp_path: Path) -> None:
    vfs = both_vfs(tmp_path)
    target = tmp_path / "metadata.txt"
    target.write_text("abcdef", encoding="utf-8")

    vfs.chmod(target, 0o600)
    vfs.utime(target)
    vfs.utime(target, ns=(1_000_000_000, 1_000_000_000))
    vfs.truncate(target, 2)
    assert target.read_text(encoding="utf-8") == "ab"


def test_listdir_and_scandir(tmp_path: Path) -> None:
    vfs = both_vfs(tmp_path)
    (tmp_path / "listed.txt").write_text("x", encoding="utf-8")
    assert "listed.txt" in vfs.listdir(tmp_path)
    with vfs.scandir(tmp_path) as entries:
        assert "listed.txt" in {entry.name for entry in entries}

    restricted = make_vfs(tmp_path)
    with pytest.raises(SandboxViolationError, match="read access"):
        restricted.listdir(tmp_path / "write")
    with pytest.raises(SandboxViolationError, match="read access"):
        restricted.scandir(tmp_path / "write")


def test_symlink_uses_raw_target(tmp_path: Path, monkeypatch) -> None:
    import agent_sandbox.vfs as vfs_module

    calls: list[tuple[str, Path, bool]] = []

    def fake_symlink(
        source: object,
        target: object,
        target_is_directory: bool = False,
    ) -> None:
        calls.append((str(source), Path(target), target_is_directory))

    monkeypatch.setitem(vfs_module._OS_ORIGINALS, "symlink", fake_symlink)
    vfs = both_vfs(tmp_path)
    vfs.symlink("relative-target", tmp_path / "link", target_is_directory=True)
    assert calls == [("relative-target", (tmp_path / "link").resolve(), True)]


def test_hard_link(tmp_path: Path) -> None:
    vfs = both_vfs(tmp_path)
    source = tmp_path / "hard-source.txt"
    source.write_text("hard", encoding="utf-8")
    destination = tmp_path / "hard-link.txt"
    try:
        vfs.link(source, destination)
    except (OSError, NotImplementedError):
        pytest.skip("hard links are not available on this platform")
    assert destination.read_text(encoding="utf-8") == "hard"


def test_hard_link_from_read_only_root_is_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    source = tmp_path / "read" / "source.txt"
    source.write_text("secret", encoding="utf-8")
    destination = tmp_path / "write" / "link.txt"
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.link(source, destination)
    assert not destination.exists()


@pytest.mark.parametrize(
    "operation",
    [
        pytest.param(lambda vfs, path: vfs.remove(path, dir_fd=0), id="remove"),
        pytest.param(lambda vfs, path: vfs.unlink(path, dir_fd=0), id="unlink"),
        pytest.param(lambda vfs, path: vfs.rmdir(path, dir_fd=0), id="rmdir"),
        pytest.param(lambda vfs, path: vfs.mkdir(path, dir_fd=0), id="mkdir"),
        pytest.param(
            lambda vfs, path: vfs.rename(path, path, src_dir_fd=0),
            id="rename-src",
        ),
        pytest.param(
            lambda vfs, path: vfs.rename(path, path, dst_dir_fd=0),
            id="rename-dst",
        ),
        pytest.param(
            lambda vfs, path: vfs.replace(path, path, src_dir_fd=0),
            id="replace-src",
        ),
        pytest.param(
            lambda vfs, path: vfs.replace(path, path, dst_dir_fd=0),
            id="replace-dst",
        ),
        pytest.param(lambda vfs, path: vfs.chmod(path, 0o600, dir_fd=0), id="chmod"),
        pytest.param(lambda vfs, path: vfs.utime(path, dir_fd=0), id="utime"),
        pytest.param(lambda vfs, path: vfs.symlink("x", path, dir_fd=0), id="symlink"),
        pytest.param(
            lambda vfs, path: vfs.link(path, path, src_dir_fd=0),
            id="link-src",
        ),
        pytest.param(
            lambda vfs, path: vfs.link(path, path, dst_dir_fd=0),
            id="link-dst",
        ),
    ],
)
def test_dir_fd_is_rejected_for_mutations(tmp_path: Path, operation) -> None:
    vfs = both_vfs(tmp_path)
    with pytest.raises(SandboxViolationError, match="dir_fd"):
        operation(vfs, tmp_path / "target")


def test_mutations_outside_write_policy_are_denied(tmp_path: Path) -> None:
    vfs = make_vfs(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")

    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.remove(outside)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.mkdir(outside)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.rename(outside, outside)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.chmod(outside, 0o600)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.truncate(outside, 0)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.utime(outside)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.symlink("x", outside)
    with pytest.raises(SandboxViolationError, match="write access"):
        vfs.link(tmp_path / "read" / "source.txt", outside)
    assert outside.exists()


def test_unresolvable_path_is_denied(tmp_path: Path, monkeypatch) -> None:
    vfs = make_vfs(tmp_path)
    monkeypatch.setattr("agent_sandbox.vfs._safe_resolve", lambda path: None)
    with pytest.raises(SandboxViolationError, match="unresolvable"):
        vfs.open(tmp_path / "read" / "x.txt")


def test_unresolvable_roots_are_ignored(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("agent_sandbox.vfs._safe_resolve", lambda path: None)
    vfs = VirtualFileSystem(
        SandboxPolicy(allowed_read_paths=["."], allowed_write_paths=["."]),
        base_dir=tmp_path,
    )
    assert vfs.base_dir == tmp_path.resolve()
    assert vfs._read_roots == ()
    assert vfs._write_roots == ()


def test_resolve_failure_returns_none() -> None:
    class Broken:
        def resolve(self, strict: bool) -> Path:
            raise OSError("boom")

    assert _safe_resolve(Broken()) is None  # type: ignore[arg-type]


def test_within_helper(tmp_path: Path) -> None:
    assert _within(tmp_path, tmp_path / "child")
    assert _within(tmp_path, tmp_path)
    assert not _within(tmp_path, tmp_path.parent)
