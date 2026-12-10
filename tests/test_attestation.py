from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from agent_sandbox import SandboxPolicy
from agent_sandbox.attestation import PREDICATE_TYPE, SCHEMA, generate_attestation


def test_safe_script_receipt(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    receipt = generate_attestation(
        script,
        SandboxPolicy(allow_degraded=True),
    )
    assert receipt["schema"] == SCHEMA
    assert receipt["code"]["sha256"] == hashlib.sha256(script.read_bytes()).hexdigest()
    assert receipt["static"]["passed"] is True
    assert receipt["execution"]["success"] is True
    assert receipt["verdict"] == "allow"
    assert receipt["predicate"]["type"] == PREDICATE_TYPE
    assert receipt["predicate"]["staticChecksPassed"] is True
    assert "openat" in receipt["hostSyscallDenylist"]
    assert "openat2" in receipt["hostSyscallDenylist"]
    json.dumps(receipt)


def test_dangerous_script_receipt_is_denied(tmp_path: Path) -> None:
    script = tmp_path / "danger.py"
    script.write_text("print('before')\neval('1 + 1')\n", encoding="utf-8")
    receipt = generate_attestation(script, SandboxPolicy(allow_degraded=True))
    assert receipt["static"]["passed"] is False
    assert receipt["verdict"] == "deny"
    assert receipt["execution"]["backend"] == "ast-gate"
    assert receipt["static"]["astViolations"]


def test_syntax_error_receipt(tmp_path: Path) -> None:
    script = tmp_path / "broken.py"
    script.write_text("def broken(:\n", encoding="utf-8")
    receipt = generate_attestation(script, SandboxPolicy(allow_degraded=True))
    assert receipt["static"]["passed"] is False
    assert receipt["verdict"] == "deny"


def test_compile_error_receipt_after_ast_monkeypatch(tmp_path: Path, monkeypatch) -> None:
    script = tmp_path / "broken.py"
    script.write_text("def broken(:\n", encoding="utf-8")
    monkeypatch.setattr("agent_sandbox.attestation.check_code", lambda *args, **kwargs: [])
    receipt = generate_attestation(script, SandboxPolicy(allow_degraded=True))
    assert receipt["static"]["passed"] is False
    assert receipt["static"]["astViolations"]


def test_missing_and_invalid_utf8_files(tmp_path: Path) -> None:
    missing = generate_attestation(tmp_path / "missing.py", SandboxPolicy())
    assert missing["verdict"] == "deny"
    assert "unable to read" in missing["error"]

    bad = tmp_path / "bad.py"
    bad.write_bytes(b"\xff\xfe")
    receipt = generate_attestation(bad, SandboxPolicy())
    assert receipt["verdict"] == "deny"
    assert "UTF-8" in receipt["error"]


def test_credentials_are_masked_in_receipt(tmp_path: Path) -> None:
    secret = "sk-proj-abcdefghijklmnop"
    script = tmp_path / "secret.py"
    script.write_text(f"value = {secret!r}\nprint(value)\n", encoding="utf-8")
    receipt = generate_attestation(script, SandboxPolicy(allow_degraded=True))
    serialized = json.dumps(receipt)
    assert secret not in serialized
    assert receipt["execution"]["credentialsMasked"] >= 1
    # The receipt intentionally stores only a stdout hash, never raw output.
    assert "stdoutSha256" in receipt["execution"]


def test_fail_closed_receipt_when_degraded_not_authorized(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    receipt = generate_attestation(script, SandboxPolicy(allow_degraded=False))
    if receipt["execution"]["success"]:
        pytest.skip("namespace mitigation succeeded; fail-closed path cannot be forced here")
    assert receipt["static"]["passed"] is True
    assert receipt["execution"]["success"] is False
    assert receipt["verdict"] == "deny"
    assert any(
        "degraded" in item or "isolation" in item for item in receipt["predicate"]["violations"]
    )


def test_policy_hash_is_stable(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    policy = SandboxPolicy(allow_degraded=True, memory_limit_mb=64)
    first = generate_attestation(script, policy)
    second = generate_attestation(script, policy)
    assert first["policy"]["sha256"] == second["policy"]["sha256"]
    assert first["code"]["sha256"] == second["code"]["sha256"]
    assert first["timestamp"].endswith("Z")
