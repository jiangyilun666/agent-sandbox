"""Public result model for V5 logical-sandbox executions."""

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
    degraded: bool = False
    audit_events: list[str] = field(default_factory=list)
    credentials_masked: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "success": self.success,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "policy_violations": list(self.policy_violations),
            "exit_code": self.exit_code,
            "backend": self.backend,
            "warnings": list(self.warnings),
            "degraded": self.degraded,
            "audit_events": list(self.audit_events),
            "credentials_masked": self.credentials_masked,
        }


__all__ = ["ExecutionResult"]
