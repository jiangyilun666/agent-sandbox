"""Standard JSON attestation receipts for the V5 logical sandbox.

The receipt is an unsigned evidence record: it proves what policy was applied
and what the logical checks observed.  It is **not** a cryptographic proof of
kernel isolation.  It is intentionally shaped so a verifier such as
``agent-deal``'s ``SandboxAttestationPredicate`` can consume the nested
``predicate`` object without parsing free-form logs.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .bytecode import scan_code
from .credentials import CredentialVault, merge, scan_text
from .interceptor import check_code
from .policy import HOST_SYSCALL_DENYLIST, SandboxPolicy
from .runtime import SandboxExecutor

SCHEMA = "agent-sandbox.attestation/v5"
PREDICATE_TYPE = "SandboxAttestationPredicate"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest_text(text: str) -> str:
    return _sha256(text.encode("utf-8", "replace"))


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def generate_attestation(
    code_path: str | Path,
    policy: SandboxPolicy,
) -> dict[str, object]:
    """Run the logical checks/execution and return a JSON-serialisable receipt.

    The path is read once as bytes; ``code_sha256`` covers exactly those bytes.
    Secrets found in the source or host environment are masked before the
    logical run, and the receipt never includes raw stdout/stderr.
    """

    path = Path(code_path)
    timestamp = _timestamp()
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return {
            "schema": SCHEMA,
            "timestamp": timestamp,
            "code": {"path": str(path), "sha256": None, "size": 0},
            "verdict": "deny",
            "error": f"unable to read code: {exc}",
            "predicate": {
                "type": PREDICATE_TYPE,
                "version": "v5",
                "verdict": "deny",
                "codeSha256": None,
                "timestamp": timestamp,
            },
        }

    code_sha256 = _sha256(raw)
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {
            "schema": SCHEMA,
            "timestamp": timestamp,
            "code": {
                "path": str(path),
                "sha256": code_sha256,
                "size": len(raw),
            },
            "verdict": "deny",
            "error": f"code is not valid UTF-8: {exc}",
            "predicate": {
                "type": PREDICATE_TYPE,
                "version": "v5",
                "verdict": "deny",
                "codeSha256": code_sha256,
                "timestamp": timestamp,
            },
        }

    vault = merge([CredentialVault.from_environment(), scan_text(source)])
    checked_source = vault.mask_text(source)
    ast_violations = check_code(
        checked_source,
        filename=str(path),
        allowed_imports=policy.allowed_imports,
    )
    ast_payload = [item.to_dict() for item in ast_violations]
    bytecode_payload: list[dict[str, object]] = []
    static_ok = not ast_violations
    if static_ok:
        try:
            compiled = compile(checked_source, str(path), "exec")
        except (SyntaxError, ValueError) as exc:
            static_ok = False
            ast_payload.append(
                {
                    "line": getattr(exc, "lineno", 1) or 1,
                    "column": getattr(exc, "offset", 0) or 0,
                    "code": "syntax-error",
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )
        else:
            bytecode_payload = [
                item.to_dict()
                for item in scan_code(
                    compiled,
                    filename=str(path),
                    allowed_imports=policy.allowed_imports,
                )
            ]
            static_ok = not bytecode_payload

    result = SandboxExecutor().run(
        checked_source,
        policy,
        filename=str(path),
    )
    policy_summary = policy.summary()
    policy_hash = _digest_text(_canonical(policy_summary))
    denied = not static_ok or not result.success
    verdict = "deny" if denied else "allow"
    violation_strings = list(result.policy_violations)

    predicate = {
        "type": PREDICATE_TYPE,
        "version": "v5",
        "verdict": verdict,
        "codeSha256": code_sha256,
        "policyHash": policy_hash,
        "timestamp": timestamp,
        "staticChecksPassed": static_ok,
        "degraded": result.degraded,
        "violations": violation_strings,
        "auditEventCount": len(result.audit_events),
    }
    return {
        "schema": SCHEMA,
        "timestamp": timestamp,
        "predicateType": PREDICATE_TYPE,
        "code_sha256": code_sha256,
        "policy_sha256": policy_hash,
        "checks_passed": static_ok and result.success,
        "violations": violation_strings,
        "code": {
            "path": str(path),
            "sha256": code_sha256,
            "size": len(raw),
            "lines": source.count("\n") + (0 if source.endswith("\n") else 1),
        },
        "policy": {
            "sha256": policy_hash,
            "summary": policy_summary,
        },
        "static": {
            "passed": static_ok,
            "astViolations": ast_payload,
            "bytecodeViolations": bytecode_payload,
        },
        "execution": {
            "success": result.success,
            "exitCode": result.exit_code,
            "backend": result.backend,
            "degraded": result.degraded,
            "policyViolations": violation_strings,
            "auditEvents": list(result.audit_events),
            "credentialsMasked": max(result.credentials_masked, vault.masked_count),
            "stdoutSha256": _digest_text(result.stdout),
            "stderrSha256": _digest_text(result.stderr),
            "stdoutBytes": len(result.stdout.encode("utf-8", "replace")),
            "stderrBytes": len(result.stderr.encode("utf-8", "replace")),
            "warnings": list(result.warnings),
        },
        "hostSyscallDenylist": sorted(HOST_SYSCALL_DENYLIST),
        "verdict": verdict,
        "predicate": predicate,
        "limitations": [
            "logical sandbox only; not a kernel isolation boundary",
            "native-extension memory corruption and host-kernel bugs are out of scope",
            "host syscall denylist is attestation metadata, not enforced by CPython",
        ],
    }


__all__ = ["PREDICATE_TYPE", "SCHEMA", "generate_attestation"]
