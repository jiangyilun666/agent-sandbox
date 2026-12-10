"""Observation-only Python audit hook for the V5 logical sandbox.

The hook records security-relevant CPython audit events for the attestation
receipt.  It is deliberately **not** treated as an isolation boundary: an
attacker-controlled native extension can avoid or disable Python-level hooks.
Enforcement lives in the AST/bytecode gates, import policy and virtual FS.
"""

from __future__ import annotations

import sys

_WATCHED_EVENTS = frozenset(
    {
        "os.chdir",
        "os.chroot",
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.kill",
        "os.killpg",
        "os.posix_spawn",
        "os.putenv",
        "os.setuid",
        "os.setgid",
        "os.system",
        "os.unsetenv",
        "pty.spawn",
        "resource.setrlimit",
        "socket.__new__",
        "subprocess.Popen",
        "sys.addaudithook",
        "exec",
    }
)

_MAX_EVENTS = 512


class AuditGuard:
    """Installs an observation-only audit hook in the disposable worker."""

    def __init__(
        self,
        events: list[str] | None = None,
        *,
        allowed_imports: list[str] | None = None,
        allow_network: bool = False,
    ) -> None:
        self.events: list[str] = events if events is not None else []
        self.allowed_imports = frozenset(name.split(".", 1)[0] for name in (allowed_imports or []))
        self.allow_network = allow_network

    def install(self) -> None:
        sys.addaudithook(self._hook)  # noqa: PGH004 - intentional audit hook

    def _record(self, event: str, detail: str = "") -> None:
        if len(self.events) >= _MAX_EVENTS:
            return
        self.events.append(f"{event}: {detail}" if detail else event)

    def _hook(self, event: str, args: tuple[object, ...]) -> None:
        if event.startswith("ctypes."):
            self._record(event, "native symbol loading observed")
            return
        if event == "import":
            module = str(args[0]) if args else ""
            root = module.split(".", 1)[0]
            if root not in self.allowed_imports:
                self._record(event, f"unlisted import {module!r}")
            else:
                self._record(event, module)
            return
        if event == "socket.__new__":
            detail = "allowed by policy" if self.allow_network else "network denied by policy"
            self._record(event, detail)
            return
        if event in _WATCHED_EVENTS:
            self._record(event)


__all__ = ["AuditGuard"]
