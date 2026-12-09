"""Python audit-hook guard for C-extension and process escape attempts."""

from __future__ import annotations

import sys
from contextlib import contextmanager
from typing import Iterator

from .errors import SandboxViolationError
from .interceptor import DANGEROUS_MODULES

_BLOCKED_EVENTS = frozenset(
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
        "subprocess.Popen",
        "sys.addaudithook",
    }
)


class AuditGuard:
    """Irreversibly installs a guard in the disposable worker process."""

    def __init__(
        self,
        violations: list[str],
        *,
        allowed_imports: list[str],
        allow_network: bool,
    ) -> None:
        self.violations = violations
        self.allowed_imports = frozenset(name.split(".", 1)[0] for name in allowed_imports)
        self.allow_network = allow_network
        self._internal = False

    def install(self) -> None:
        sys.addaudithook(self._hook)  # noqa: PGH004 - intentional audit hook

    @contextmanager
    def internal(self) -> Iterator[None]:
        previous = self._internal
        self._internal = True
        try:
            yield
        finally:
            self._internal = previous

    def _deny(self, event: str, detail: str) -> None:
        message = f"Sandbox denied audit event {event!r}: {detail}"
        self.violations.append(message)
        raise SandboxViolationError(message)

    def _hook(self, event: str, args: tuple[object, ...]) -> None:
        if event.startswith("ctypes."):
            self._deny(event, "ctypes symbol loading is forbidden")
        if event == "sys.addaudithook":
            self._deny(event, "installing additional audit hooks is forbidden")
        if event == "import":
            module = str(args[0]) if args else ""
            root = module.split(".", 1)[0]
            if root in DANGEROUS_MODULES or root not in self.allowed_imports:
                self._deny(event, f"import of {module!r} is not allowed")
            return
        if event == "socket.__new__" and not self.allow_network:
            self._deny(event, "network access is disabled by policy")
        if event in _BLOCKED_EVENTS:
            self._deny(event, "process, shell and privileged operations are forbidden")
        if event == "exec" and not self._internal:
            self._deny(event, "dynamic code execution is forbidden")


__all__ = ["AuditGuard"]
