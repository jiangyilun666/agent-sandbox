"""Signed attestation Envelopes (integration contract A) and the vendored Ed25519.

The canonical-JSON, base58btc and RFC 8032 expectations below are fixed
vectors: ``agent_deal.canonical_json``, ``agent_deal.models.did.DID.from_key``
and ``agent_deal.crypto.ed25519`` produce exactly these bytes/strings, which is
what makes an envelope consumable by ``SandboxAttestationPredicate``.  This
file deliberately does not import agent-deal -- the parity is checked by the
integration owner across repositories; here the vectors pin it down.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import MappingProxyType

import pytest

import agent_sandbox
from agent_sandbox import (
    ENVELOPE_SCHEMA,
    SandboxPolicy,
    did_key,
    generate_attestation,
    public_key_from_seed,
    sign_attestation,
)
from agent_sandbox.attestation import canonical_json_bytes
from agent_sandbox.ed25519 import sign as ed_sign
from agent_sandbox.ed25519 import verify as ed_verify

ZERO_SEED = bytes(32)
ZERO_SEED_PUBLIC = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
ZERO_SEED_DID = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp"

SEED = bytes(range(32))
SEED_PUBLIC = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
SEED_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"

# RFC 8032 section 7.1 — (secret seed, public key, message, signature), hex.
RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e"
        "39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f"
        "3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f"
        "760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# One canonical-JSON document pinned to agent_deal.canonical_json's bytes.
CANONICAL_DOCUMENT = {"b": 1, "a": [True, None, "é 中文"], "A": {"z": 2, "y": []}}
CANONICAL_DOCUMENT_HEX = (
    "7b2241223a7b2279223a5b5d2c227a223a327d2c2261223a5b747275652c6e756c6c2c22c3a9"
    "20e4b8ade69687225d2c2262223a317d"
)

ENVELOPE_KEYS = {
    "artifact_sha256",
    "issuer_did",
    "tool",
    "receipt",
    "issued_at",
    "signature",
}

RECEIPT_SHA256 = "ab" * 32


def _receipt(**overrides: object) -> dict[str, object]:
    receipt: dict[str, object] = {
        "schema": "agent-sandbox.attestation/v5",
        "timestamp": "2024-01-01T00:00:00Z",
        "code_sha256": RECEIPT_SHA256,
        "verdict": "allow",
        "code": {
            "path": "/workspace/safe.py",
            "sha256": RECEIPT_SHA256,
            "size": 12,
            "lines": 1,
        },
        "policy": {
            "sha256": "cd" * 32,
            "summary": {"timeout_seconds": 10, "allow_network": False, "allowed_imports": []},
        },
        "predicate": {
            "type": "SandboxAttestationPredicate",
            "version": "v5",
            "verdict": "allow",
        },
    }
    receipt.update(overrides)
    return receipt


def _payload(envelope: dict[str, object]) -> bytes:
    return canonical_json_bytes(
        {key: value for key, value in envelope.items() if key != "signature"}
    )


def _signature_verifies(envelope: dict[str, object], public_key: bytes) -> bool:
    return ed_verify(
        public_key,
        _payload(envelope),
        bytes.fromhex(str(envelope["signature"])),
    )


def _float_paths(value: object, path: str = "$") -> list[str]:
    if isinstance(value, float):
        return [path]
    if isinstance(value, dict):
        return [
            item for key, child in value.items() for item in _float_paths(child, f"{path}.{key}")
        ]
    if isinstance(value, (list, tuple)):
        return [
            item
            for index, child in enumerate(value)
            for item in _float_paths(child, f"{path}[{index}]")
        ]
    return []


# --------------------------------------------------------------- Ed25519 ----


def test_public_key_from_seed_matches_zero_seed_vector() -> None:
    assert public_key_from_seed(ZERO_SEED).hex() == ZERO_SEED_PUBLIC
    assert public_key_from_seed(SEED).hex() == SEED_PUBLIC


@pytest.mark.parametrize(
    ("seed_hex", "public_hex", "message_hex", "signature_hex"), RFC8032_VECTORS
)
def test_public_key_from_seed_matches_rfc8032(
    seed_hex: str, public_hex: str, message_hex: str, signature_hex: str
) -> None:
    assert public_key_from_seed(bytes.fromhex(seed_hex)).hex() == public_hex


@pytest.mark.parametrize(
    ("seed_hex", "public_hex", "message_hex", "signature_hex"), RFC8032_VECTORS
)
def test_sign_matches_rfc8032(
    seed_hex: str, public_hex: str, message_hex: str, signature_hex: str
) -> None:
    signature = ed_sign(bytes.fromhex(seed_hex), bytes.fromhex(message_hex))
    assert signature.hex() == signature_hex


@pytest.mark.parametrize(
    ("seed_hex", "public_hex", "message_hex", "signature_hex"), RFC8032_VECTORS
)
def test_verify_accepts_rfc8032(
    seed_hex: str, public_hex: str, message_hex: str, signature_hex: str
) -> None:
    assert ed_verify(
        bytes.fromhex(public_hex),
        bytes.fromhex(message_hex),
        bytes.fromhex(signature_hex),
    )


def test_seed_length_is_validated() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        public_key_from_seed(bytes(31))
    with pytest.raises(ValueError, match="32 bytes"):
        ed_sign(bytes(33), b"message")


def test_verify_round_trips_a_sandbox_signature() -> None:
    public_key = public_key_from_seed(SEED)
    signature = ed_sign(SEED, b"receipt payload")
    assert ed_verify(public_key, b"receipt payload", signature)
    assert not ed_verify(public_key, b"receipt payloaD", signature)


def test_verify_rejects_malformed_input_instead_of_raising() -> None:
    public_key = public_key_from_seed(SEED)
    signature = ed_sign(SEED, b"message")
    assert not ed_verify(public_key, b"message", signature[:-1])
    assert not ed_verify(public_key[:-1], b"message", signature)
    assert not ed_verify(b"\xff" * 32, b"message", signature)  # y out of range
    assert not ed_verify(b"\x02" + bytes(31), b"message", signature)  # not on the curve
    assert not ed_verify(public_key, b"message", b"\x02" + bytes(31) + signature[32:])
    # S must be canonical: exactly L is out of range.
    non_canonical = signature[:32] + (2**252 + 27742317777372353535851937790883648493).to_bytes(
        32, "little"
    )
    assert not ed_verify(public_key, b"message", non_canonical)


# --------------------------------------------------------------- did:key ----


def test_did_key_matches_known_vectors() -> None:
    assert did_key(bytes.fromhex(ZERO_SEED_PUBLIC)) == ZERO_SEED_DID
    assert did_key(public_key_from_seed(SEED)) == SEED_DID
    assert did_key(public_key_from_seed(SEED)).startswith("did:key:z")


def test_did_key_rejects_wrong_length() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        did_key(bytes(31))


# --------------------------------------------------------- canonical JSON ----


def test_canonical_json_bytes_matches_fixed_vector() -> None:
    encoded = canonical_json_bytes(CANONICAL_DOCUMENT)
    assert encoded.hex() == CANONICAL_DOCUMENT_HEX
    assert encoded == ('{"A":{"y":[],"z":2},"a":[true,null,"é 中文"],"b":1}'.encode("utf-8"))


def test_canonical_json_sorts_keys_by_utf16_code_units() -> None:
    # U+1F600 is a surrogate pair (D83D DE00) and sorts before U+FF00 under
    # UTF-16 code-unit ordering, even though its code point is larger.
    encoded = canonical_json_bytes({"\uff00": 1, "\U0001f600": 2, "a": 3})
    assert encoded.decode("utf-8") == '{"a":3,"\U0001f600":2,"\uff00":1}'


def test_canonical_json_normalises_tuples_and_preserves_scalars() -> None:
    assert canonical_json_bytes({"t": (1, "two", None, True)}) == b'{"t":[1,"two",null,true]}'
    assert canonical_json_bytes([]) == b"[]"
    assert canonical_json_bytes({}) == b"{}"


def test_canonical_json_rejects_floats_and_non_string_keys() -> None:
    with pytest.raises(ValueError, match="float"):
        canonical_json_bytes({"x": 1.0})
    with pytest.raises(ValueError, match="float"):
        canonical_json_bytes({"nested": [{"deep": 0.5}]})
    with pytest.raises(ValueError, match="non-string"):
        canonical_json_bytes({1: "x"})
    with pytest.raises(ValueError, match="cannot encode"):
        canonical_json_bytes({"x": object()})


# ------------------------------------------------------------- envelope ----


def test_envelope_schema_constant() -> None:
    assert ENVELOPE_SCHEMA == "agent-sandbox.attestation-envelope/v1"


def test_envelope_has_exactly_the_contract_keys() -> None:
    envelope = sign_attestation(_receipt(), SEED, issued_at="2024-01-01T00:00:00.000000Z")
    assert set(envelope) == ENVELOPE_KEYS
    assert envelope["artifact_sha256"] == RECEIPT_SHA256
    assert envelope["issuer_did"] == SEED_DID
    assert envelope["tool"] == "agent-sandbox"
    assert envelope["issued_at"] == "2024-01-01T00:00:00.000000Z"
    assert envelope["receipt"] == _receipt()
    signature = envelope["signature"]
    assert isinstance(signature, str)
    assert len(signature) == 128
    assert signature == signature.lower()
    int(signature, 16)  # must be hex
    json.dumps(envelope)


def test_envelope_signature_verifies_over_the_canonical_payload() -> None:
    envelope = sign_attestation(_receipt(), SEED, issued_at="2024-01-01T00:00:00.000000Z")
    assert _signature_verifies(envelope, public_key_from_seed(SEED))
    assert _payload(envelope) == canonical_json_bytes(
        {key: value for key, value in envelope.items() if key != "signature"}
    )


def test_envelope_signature_covers_every_other_field() -> None:
    envelope = sign_attestation(_receipt(), SEED, issued_at="2024-01-01T00:00:00.000000Z")
    public_key = public_key_from_seed(SEED)
    tampered_fields = [
        ("receipt", lambda item: item["receipt"].__setitem__("verdict", "deny")),
        ("artifact_sha256", lambda item: item.__setitem__("artifact_sha256", "0" * 64)),
        ("tool", lambda item: item.__setitem__("tool", "someone-else")),
        ("issued_at", lambda item: item.__setitem__("issued_at", "2030-01-01T00:00:00Z")),
        ("issuer_did", lambda item: item.__setitem__("issuer_did", ZERO_SEED_DID)),
    ]
    for name, mutate in tampered_fields:
        tampered = json.loads(json.dumps(envelope))
        mutate(tampered)
        assert not _signature_verifies(tampered, public_key), name


def test_issuer_did_defaults_to_the_seed_did() -> None:
    envelope = sign_attestation(_receipt(), SEED)
    assert envelope["issuer_did"] == did_key(public_key_from_seed(SEED)) == SEED_DID


def test_matching_issuer_did_is_accepted() -> None:
    envelope = sign_attestation(_receipt(), SEED, issuer_did=SEED_DID)
    assert envelope["issuer_did"] == SEED_DID


def test_mismatched_issuer_did_is_rejected() -> None:
    with pytest.raises(ValueError, match="issuer_did does not match private_key"):
        sign_attestation(_receipt(), SEED, issuer_did=ZERO_SEED_DID)


def test_default_issued_at_and_tool() -> None:
    envelope = sign_attestation(_receipt(), SEED)
    assert envelope["tool"] == "agent-sandbox"
    issued_at = envelope["issued_at"]
    assert isinstance(issued_at, str)
    assert issued_at.endswith("Z")


def test_explicit_tool_and_issued_at_are_kept() -> None:
    envelope = sign_attestation(
        _receipt(),
        SEED,
        tool="agent-supply",
        issued_at="2024-05-06T07:08:09.000000Z",
    )
    assert envelope["tool"] == "agent-supply"
    assert envelope["issued_at"] == "2024-05-06T07:08:09.000000Z"


def test_receipt_is_embedded_verbatim() -> None:
    receipt = _receipt()
    receipt["extra_field"] = {"nested": [1, 2, 3]}
    envelope = sign_attestation(receipt, SEED)
    assert envelope["receipt"] == receipt
    assert envelope["receipt"]["extra_field"] == {"nested": [1, 2, 3]}


# --------------------------------------------------------- signer= path ----


def test_signer_callable_signs_the_canonical_payload() -> None:
    seen: list[bytes] = []
    fixed = bytes(range(64))

    def signer(message: bytes) -> bytes:
        seen.append(message)
        return fixed

    envelope = sign_attestation(
        _receipt(),
        issuer_did=ZERO_SEED_DID,
        issued_at="2024-01-01T00:00:00.000000Z",
        signer=signer,
    )
    expected_payload = canonical_json_bytes(
        {
            "artifact_sha256": RECEIPT_SHA256,
            "issuer_did": ZERO_SEED_DID,
            "tool": "agent-sandbox",
            "receipt": _receipt(),
            "issued_at": "2024-01-01T00:00:00.000000Z",
        }
    )
    assert seen == [expected_payload]
    assert envelope["signature"] == fixed.hex()


def test_signer_callable_with_a_real_signer_matches_the_seed_path() -> None:
    first = sign_attestation(_receipt(), SEED, issued_at="2024-01-01T00:00:00.000000Z")
    second = sign_attestation(
        _receipt(),
        issued_at="2024-01-01T00:00:00.000000Z",
        issuer_did=SEED_DID,
        signer=lambda message: ed_sign(SEED, message),
    )
    assert first == second


def test_signer_without_issuer_did_is_rejected() -> None:
    with pytest.raises(ValueError, match="issuer_did is required"):
        sign_attestation(_receipt(), signer=lambda message: bytes(64))


def test_signer_signature_must_be_64_bytes() -> None:
    with pytest.raises(ValueError, match="64 bytes"):
        sign_attestation(_receipt(), issuer_did=ZERO_SEED_DID, signer=lambda message: bytes(63))
    with pytest.raises(ValueError, match="64 bytes"):
        sign_attestation(_receipt(), issuer_did=ZERO_SEED_DID, signer=lambda message: "x" * 64)


def test_signer_path_still_checks_the_seed_when_both_are_given() -> None:
    with pytest.raises(ValueError, match="issuer_did does not match private_key"):
        sign_attestation(
            _receipt(),
            SEED,
            issuer_did=ZERO_SEED_DID,
            signer=lambda message: bytes(64),
        )


# ------------------------------------------------------------ error paths ----


def test_missing_code_sha256_is_rejected() -> None:
    receipt = _receipt()
    del receipt["code_sha256"]
    with pytest.raises(ValueError, match="code_sha256"):
        sign_attestation(receipt, SEED)


@pytest.mark.parametrize("code_sha256", ["AB" * 32, "ab" * 31, "zz" * 32, 123, None])
def test_invalid_code_sha256_is_rejected(code_sha256: object) -> None:
    with pytest.raises(ValueError, match="code_sha256"):
        sign_attestation(_receipt(code_sha256=code_sha256), SEED)


def test_private_key_or_signer_is_required() -> None:
    with pytest.raises(ValueError, match="private_key is required"):
        sign_attestation(_receipt())


def test_private_key_length_is_validated() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        sign_attestation(_receipt(), bytes(31))


def test_receipt_must_be_a_mapping() -> None:
    with pytest.raises(ValueError, match="receipt must be a mapping"):
        sign_attestation([("code_sha256", RECEIPT_SHA256)])  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "issuer_did",
    [
        "",
        " did:key:z6Mk",
        "did:web:example.com",
        "did:key:z",
        "did:key:z0OIl",  # 0/O/I/l are not in the base58btc alphabet
        "did:key:z" + "1" * 10,  # valid base58btc, but not an Ed25519 multikey
    ],
)
def test_invalid_issuer_did_is_rejected(issuer_did: str) -> None:
    with pytest.raises(ValueError):
        sign_attestation(_receipt(), SEED, issuer_did=issuer_did)


def test_non_string_issuer_did_is_rejected() -> None:
    with pytest.raises(ValueError, match="must be a string"):
        sign_attestation(_receipt(), SEED, issuer_did=123)  # type: ignore[arg-type]


def test_tool_and_issued_at_are_validated() -> None:
    with pytest.raises(ValueError, match="tool"):
        sign_attestation(_receipt(), SEED, tool="")
    with pytest.raises(ValueError, match="issued_at"):
        sign_attestation(_receipt(), SEED, issued_at=123)  # type: ignore[arg-type]


def test_any_mapping_receipt_is_accepted() -> None:
    envelope = sign_attestation(
        MappingProxyType(_receipt()), SEED, issued_at="2024-01-01T00:00:00.000000Z"
    )
    assert isinstance(envelope["receipt"], dict)
    assert envelope["receipt"] == _receipt()


# ------------------------------------------------- receipt JSON narrowness ----
# The receipt must be RFC-8785-narrow (no floats) at the source: agent-deal
# re-canonicalizes it to verify the signature, and its encoder rejects floats.


def test_policy_summary_timeout_is_json_safe() -> None:
    assert SandboxPolicy().summary()["timeout_seconds"] == 10
    assert isinstance(SandboxPolicy().summary()["timeout_seconds"], int)
    assert SandboxPolicy(timeout_seconds=5).summary()["timeout_seconds"] == 5
    assert SandboxPolicy(timeout_seconds=0.01).summary()["timeout_seconds"] == "0.01"
    assert SandboxPolicy(timeout_seconds=0.1).summary()["timeout_seconds"] == "0.1"
    assert SandboxPolicy(timeout_seconds=2.5).summary()["timeout_seconds"] == "2.5"


@pytest.mark.parametrize(
    ("source", "policy"),
    [
        ("print('ok')\n", SandboxPolicy(allow_degraded=True)),
        ("eval('1 + 1')\n", SandboxPolicy(allow_degraded=True)),
        ("def broken(:\n", SandboxPolicy(allow_degraded=True)),
    ],
)
def test_generated_receipts_contain_no_floats(
    tmp_path: Path, source: str, policy: SandboxPolicy
) -> None:
    script = tmp_path / "script.py"
    script.write_text(source, encoding="utf-8")
    receipt = generate_attestation(script, policy)
    assert _float_paths(receipt) == []


def test_missing_file_receipt_contains_no_floats(tmp_path: Path) -> None:
    receipt = generate_attestation(tmp_path / "missing.py", SandboxPolicy())
    assert _float_paths(receipt) == []


def test_generated_receipt_signs_and_verifies_end_to_end(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    receipt = generate_attestation(script, SandboxPolicy(allow_degraded=True))
    assert _float_paths(receipt) == []
    envelope = sign_attestation(receipt, SEED)
    assert _float_paths(envelope) == []
    assert envelope["artifact_sha256"] == receipt["code_sha256"]
    assert _signature_verifies(envelope, public_key_from_seed(SEED))


# -------------------------------------------------------------- exports ----


def test_public_exports_include_the_envelope_api() -> None:
    expected = {
        "ENVELOPE_SCHEMA",
        "did_key",
        "generate_attestation",
        "public_key_from_seed",
        "sign_attestation",
    }
    assert expected <= set(agent_sandbox.__all__)
    assert len(agent_sandbox.__all__) == len(set(agent_sandbox.__all__))
    for name in agent_sandbox.__all__:
        assert hasattr(agent_sandbox, name), name


def test_generate_attestation_returns_signed_envelope(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    envelope = generate_attestation(
        script,
        SandboxPolicy(allow_degraded=True),
        issuer_did=did_key(public_key_from_seed(SEED)),
        signer=lambda payload: ed_sign(SEED, payload),
        issued_at="2024-01-01T00:00:00.000000Z",
    )
    assert set(envelope) == ENVELOPE_KEYS
    assert envelope["tool"] == "agent-sandbox"
    assert envelope["issued_at"] == "2024-01-01T00:00:00.000000Z"
    assert envelope["artifact_sha256"] == hashlib.sha256(script.read_bytes()).hexdigest()
    receipt = envelope["receipt"]
    assert isinstance(receipt, dict)
    assert "success" not in receipt
    assert receipt["verdict"] == "allow"
    assert receipt["checks_passed"] is True
    assert receipt["code_sha256"] == envelope["artifact_sha256"]
    assert _signature_verifies(envelope, public_key_from_seed(SEED))
    assert not _float_paths(receipt)


def test_generate_attestation_rejects_half_signing_inputs(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    with pytest.raises(ValueError, match="together"):
        generate_attestation(script, SandboxPolicy(), issuer_did=SEED_DID)
    with pytest.raises(ValueError, match="together"):
        generate_attestation(
            script,
            SandboxPolicy(),
            signer=lambda payload: ed_sign(SEED, payload),
        )


def test_generate_attestation_denied_receipt_is_signed(tmp_path: Path) -> None:
    script = tmp_path / "danger.py"
    script.write_text("eval('1 + 1')\n", encoding="utf-8")
    envelope = generate_attestation(
        script,
        SandboxPolicy(allow_degraded=True),
        issuer_did=did_key(public_key_from_seed(SEED)),
        signer=lambda payload: ed_sign(SEED, payload),
    )
    receipt = envelope["receipt"]
    assert isinstance(receipt, dict)
    assert "success" not in receipt
    assert receipt["verdict"] == "deny"
    assert receipt["checks_passed"] is False
    assert _signature_verifies(envelope, public_key_from_seed(SEED))


# ------------------------------------- signed generate_attestation (A.7) ----


def test_signed_generate_embeds_the_full_record_verbatim(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")
    unsigned = generate_attestation(script, SandboxPolicy(allow_degraded=True))
    record_keys = {
        "schema",
        "timestamp",
        "predicateType",
        "code_sha256",
        "policy_sha256",
        "checks_passed",
        "violations",
        "code",
        "policy",
        "static",
        "execution",
        "hostSyscallDenylist",
        "verdict",
        "predicate",
        "limitations",
    }
    assert set(unsigned) == record_keys
    assert not ENVELOPE_KEYS <= set(unsigned)
    assert _float_paths(unsigned) == []

    def signer(message: bytes) -> bytes:
        return ed_sign(ZERO_SEED, message)

    envelope = generate_attestation(
        script,
        SandboxPolicy(allow_degraded=True),
        issuer_did=ZERO_SEED_DID,
        signer=signer,
        issued_at=unsigned["timestamp"],
    )
    assert set(envelope) == ENVELOPE_KEYS
    assert envelope["receipt"] == unsigned
    assert "success" not in envelope["receipt"]
    assert envelope["artifact_sha256"] == unsigned["code_sha256"]
    assert envelope == sign_attestation(
        unsigned,
        issuer_did=ZERO_SEED_DID,
        signer=signer,
        issued_at=unsigned["timestamp"],
    )
    assert _signature_verifies(envelope, public_key_from_seed(ZERO_SEED))


def test_signed_generate_requires_both_signing_arguments(tmp_path: Path) -> None:
    script = tmp_path / "safe.py"
    script.write_text("print('ok')\n", encoding="utf-8")

    def signer(message: bytes) -> bytes:
        return ed_sign(ZERO_SEED, message)

    with pytest.raises(ValueError, match="issuer_did and signer"):
        generate_attestation(script, SandboxPolicy(allow_degraded=True), issuer_did=ZERO_SEED_DID)
    with pytest.raises(ValueError, match="issuer_did and signer"):
        generate_attestation(script, SandboxPolicy(allow_degraded=True), signer=signer)


def test_unreadable_code_receipt_cannot_be_signed(tmp_path: Path) -> None:
    missing = tmp_path / "missing.py"
    unsigned = generate_attestation(missing, SandboxPolicy())
    assert "code_sha256" not in unsigned
    assert unsigned["verdict"] == "deny"
    assert "unable to read" in unsigned["error"]

    def signer(message: bytes) -> bytes:
        return ed_sign(ZERO_SEED, message)

    with pytest.raises(ValueError, match="code_sha256"):
        sign_attestation(unsigned, issuer_did=ZERO_SEED_DID, signer=signer)
    with pytest.raises(ValueError, match="code_sha256"):
        generate_attestation(missing, SandboxPolicy(), issuer_did=ZERO_SEED_DID, signer=signer)
