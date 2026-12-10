"""Backward-compatible VFS facade for V5.

V5 no longer touches the host filesystem.  The historical ``vfs`` import path
now points at the pure-memory implementation.
"""

from __future__ import annotations

from .memfs import (
    VFS,
    MemoryFile,
    MemoryFileSystem,
    SafeOpen,
    SandboxedOpen,
    VirtualDirEntry,
    VirtualFileSystem,
    VirtualScandir,
)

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
