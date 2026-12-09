"""Public result model for V4 executions."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ExecutionResult:
    success: bool
    stdout: str
    stderr: str
    policy_violations: list[str] = field(default_factory=list)
    exit_code: int = 0
    backend: str = "unknown"
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "success": self.success,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "policy_violations": list(self.policy_violations),
            "exit_code": self.exit_code,
            "backend": self.backend,
            "warnings": list(self.warnings),
        }


__all__ = ["ExecutionResult"]
