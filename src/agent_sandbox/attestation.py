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
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path

from .bytecode import scan_code
from .credentials import CredentialVault, merge, scan_text
from .ed25519 import public_key_from_seed
from .ed25519 import sign as _ed25519_sign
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


def _wrap_signed(
    record: dict[str, object],
    *,
    issuer_did: str | None,
    signer: Callable[[bytes], bytes] | None,
    tool: str,
    issued_at: str,
) -> dict[str, object]:
    """Return the unsigned rich record, or the signed envelope deal expects.

    The envelope embeds the record verbatim (integration contract A.7): the
    signed ``receipt`` is exactly ``sign_attestation(record, ...)["receipt"]``,
    so ``generate_attestation(..., signer=...)`` and
    ``sign_attestation(generate_attestation(...), ...)`` build the same envelope.
    An unreadable code path has no ``code_sha256`` and therefore no valid
    ``artifact_sha256``, so ``sign_attestation`` raises instead of signing.
    """
    if signer is None:
        return record
    return sign_attestation(
        record,
        signer=signer,
        issuer_did=issuer_did,
        tool=tool,
        issued_at=issued_at,
    )


def generate_attestation(
    code_path: str | Path,
    policy: SandboxPolicy,
    *,
    issuer_did: str | None = None,
    signer: Callable[[bytes], bytes] | None = None,
    tool: str = "agent-sandbox",
    issued_at: str | None = None,
) -> dict[str, object]:
    """Run the logical checks/execution and return a JSON-serialisable receipt.

    The path is read once as bytes; ``code_sha256`` covers exactly those bytes.
    Secrets found in the source or host environment are masked before the
    logical run, and the receipt never includes raw stdout/stderr.

    With ``signer``/``issuer_did`` supplied, the return value is the signed
    envelope consumed by agent-deal's ``SandboxAttestationPredicate``:
    ``artifact_sha256``, ``issuer_did``, ``tool``, ``receipt``, ``issued_at``
    and ``signature``.  Without a signer the rich unsigned record is returned
    unchanged for backward compatibility.
    """
    if (issuer_did is None) != (signer is None):
        raise ValueError("issuer_did and signer must be supplied together")
    if not tool:
        raise ValueError("tool must not be empty")
    if issued_at is None:
        issued_at = _timestamp()

    path = Path(code_path)
    timestamp = issued_at
    try:
        raw = path.read_bytes()
    except OSError as exc:
        record: dict[str, object] = {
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
        return _wrap_signed(
            record,
            issuer_did=issuer_did,
            signer=signer,
            tool=tool,
            issued_at=timestamp,
        )

    code_sha256 = _sha256(raw)
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        record = {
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
        return _wrap_signed(
            record,
            issuer_did=issuer_did,
            signer=signer,
            tool=tool,
            issued_at=timestamp,
        )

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
    record = {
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
    return _wrap_signed(
        record,
        issuer_did=issuer_did,
        signer=signer,
        tool=tool,
        issued_at=timestamp,
    )


ENVELOPE_SCHEMA = "agent-sandbox.attestation-envelope/v1"

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {char: index for index, char in enumerate(_BASE58_ALPHABET)}
_ED25519_MULTICODEC = b"\xed\x01"
_ED25519_KEY_BYTES = 32
_DID_KEY_PREFIX = "did:key:z"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_DID_LENGTH = 256


def _utf16_key(key: str) -> bytes:
    """RFC 8785 sort key: compare UTF-16 code units, big-endian."""
    return key.encode("utf-16-be")


def _canonical_value(value: object, where: str) -> object:
    """Validate one value and rebuild mappings in canonical key order."""
    # ``bool`` is checked with ``int``/``str`` on purpose: it is a valid JSON
    # scalar, whereas every float is rejected with the same narrowness
    # ``agent_deal.canonical_json`` applies.
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        raise ValueError(f"canonical JSON rejects floats: {where}")
    if isinstance(value, Mapping):
        for key in value:
            if not isinstance(key, str):
                raise ValueError(f"canonical JSON rejects non-string keys: {where}")
        return {
            key: _canonical_value(value[key], f"{where}.{key}")
            for key in sorted(value, key=_utf16_key)
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item, f"{where}[{index}]") for index, item in enumerate(value)]
    raise ValueError(f"canonical JSON cannot encode {type(value).__name__} at {where}")


def canonical_json_bytes(value: object) -> bytes:
    """Encode ``value`` exactly like ``agent_deal.canonical_json`` returns.

    Object keys sort by UTF-16-BE code units, there is no insignificant
    whitespace, output is UTF-8 and the value set is deliberately narrow:
    ``None``/``bool``/``int``/``str``/``list``/``dict`` only, no floats, no
    non-string keys.  Reproduced here (rather than imported) because the
    sandbox package must stay free of any dependency, including on agent-deal.
    """
    return json.dumps(
        _canonical_value(value, "$"),
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=False,  # sorted by UTF-16 code units above (RFC 8785 section 3.2.3)
        separators=(",", ":"),
    ).encode("utf-8")


def _base58_encode(data: bytes) -> str:
    """base58btc: leading zero bytes become leading ``'1'`` characters."""
    number = int.from_bytes(data, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded
    padding = len(data) - len(data.lstrip(b"\x00"))
    return "1" * padding + encoded


def did_key(public_key: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as a ``did:key`` (multicodec 0xed01)."""
    if len(public_key) != _ED25519_KEY_BYTES:
        raise ValueError(f"Ed25519 public key must be {_ED25519_KEY_BYTES} bytes")
    return _DID_KEY_PREFIX + _base58_encode(_ED25519_MULTICODEC + bytes(public_key))


def _public_key_from_did(value: object) -> bytes:
    """Validate a ``did:key`` and return the Ed25519 public key it carries."""
    if not isinstance(value, str):
        raise ValueError("issuer_did must be a string")
    if not value or len(value) > _MAX_DID_LENGTH or value != value.strip():
        raise ValueError("issuer_did must be a did:key of at most 256 characters")
    if not value.startswith(_DID_KEY_PREFIX):
        raise ValueError("issuer_did must be a did:key:z... multibase(base58btc) identifier")
    body = value[len(_DID_KEY_PREFIX) :]
    if not body:
        raise ValueError("issuer_did is missing its base58btc body")
    number = 0
    for char in body:
        index = _BASE58_INDEX.get(char)
        if index is None:
            raise ValueError(f"issuer_did contains invalid base58btc character {char!r}")
        number = number * 58 + index
    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    decoded = b"\x00" * (len(body) - len(body.lstrip("1"))) + decoded
    if len(decoded) != 2 + _ED25519_KEY_BYTES or not decoded.startswith(_ED25519_MULTICODEC):
        raise ValueError("issuer_did must encode an Ed25519 public key (multicodec 0xed01)")
    return decoded[2:]


def _require_code_sha256(receipt: Mapping[str, object]) -> str:
    value = receipt.get("code_sha256")
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError("receipt['code_sha256'] must be a 64-character lowercase hex string")
    return value


def sign_attestation(
    receipt: Mapping[str, object],
    private_key: bytes | None = None,
    *,
    issuer_did: str | None = None,
    tool: str = "agent-sandbox",
    issued_at: str | None = None,
    signer: Callable[[bytes], bytes] | None = None,
) -> dict[str, object]:
    """Wrap a receipt in a signed Envelope consumable by agent-deal.

    The Envelope carries exactly ``artifact_sha256``, ``issuer_did``, ``tool``,
    ``receipt``, ``issued_at`` and ``signature``.  The signature domain is
    :func:`canonical_json_bytes` over every key except ``signature`` -- byte for
    byte the payload ``SandboxAttestationPredicate`` verifies.

    Args:
        receipt: Receipt mapping; ``receipt["code_sha256"]`` becomes
            ``artifact_sha256`` and must be 64 lowercase hex characters.
        private_key: 32-byte Ed25519 seed, required unless ``signer`` is given.
        issuer_did: ``did:key`` of the signer.  Defaults to the DID derived from
            ``private_key`` and must match it when both are supplied.
        tool: Tool identifier the verifier allow-lists.
        issued_at: ISO8601 timestamp; defaults to the current UTC time (``Z``).
        signer: Callable signing the canonical payload bytes, for callers that
            keep the private key elsewhere (for example agent-supply).

    Returns:
        The signed Envelope as a JSON-serialisable dict.

    Raises:
        ValueError: the receipt has no valid ``code_sha256``, the DID/key pair
            disagrees, or the signing inputs are incomplete.
    """
    if not isinstance(receipt, Mapping):
        raise ValueError("receipt must be a mapping")
    artifact_sha256 = _require_code_sha256(receipt)
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool must be a non-empty string")
    if issued_at is not None and not isinstance(issued_at, str):
        raise ValueError("issued_at must be an ISO8601 string")

    if signer is not None:
        if issuer_did is None:
            raise ValueError("issuer_did is required when signer is provided")
        embedded_public = _public_key_from_did(issuer_did)
        if private_key is not None and embedded_public != public_key_from_seed(private_key):
            raise ValueError("issuer_did does not match private_key")
        resolved_issuer = issuer_did
    else:
        if private_key is None:
            raise ValueError("private_key is required when signer is not provided")
        seed_public = public_key_from_seed(private_key)
        if issuer_did is None:
            resolved_issuer = did_key(seed_public)
        else:
            if _public_key_from_did(issuer_did) != seed_public:
                raise ValueError("issuer_did does not match private_key")
            resolved_issuer = issuer_did

    unsigned: dict[str, object] = {
        "artifact_sha256": artifact_sha256,
        "issuer_did": resolved_issuer,
        "tool": tool,
        "receipt": receipt if isinstance(receipt, dict) else dict(receipt),
        "issued_at": _timestamp() if issued_at is None else issued_at,
    }
    payload = canonical_json_bytes(unsigned)
    if signer is not None:
        signature = signer(payload)
    else:
        assert private_key is not None
        signature = _ed25519_sign(private_key, payload)
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise ValueError("signature must be 64 bytes")
    envelope = dict(unsigned)
    envelope["signature"] = bytes(signature).hex()
    return envelope


__all__ = [
    "ENVELOPE_SCHEMA",
    "PREDICATE_TYPE",
    "SCHEMA",
    "canonical_json_bytes",
    "did_key",
    "generate_attestation",
    "public_key_from_seed",
    "sign_attestation",
]
