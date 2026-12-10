"""Standalone stdio worker used when multiprocessing spawn has no valid main."""

from __future__ import annotations

import pickle
import sys

from .errors import SandboxDegradedError
from .worker import execute_payload, format_exception


def _failure(exc: BaseException) -> dict[str, object]:
    if isinstance(exc, SandboxDegradedError):
        stderr = f"SandboxDegradedError: {exc}\n"
        startup_warning = "worker refused to start without explicit degraded authorization"
    else:
        stderr = format_exception(exc)
        startup_warning = "worker crashed before sandbox startup completed"
    return {
        "success": False,
        "stdout": "",
        "stderr": stderr,
        "policy_violations": [f"backend-error: {exc}"],
        "exit_code": 1,
        "backend": "logical-vfs-fallback",
        "warnings": [startup_warning],
        "degraded": True,
        "audit_events": [],
        "credentials_masked": 0,
    }


def main() -> int:
    payload = pickle.load(sys.stdin.buffer)
    try:
        result = execute_payload(payload)
    except BaseException as exc:
        result = _failure(exc)
    pickle.dump(result, sys.stdout.buffer)
    sys.stdout.buffer.flush()
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
