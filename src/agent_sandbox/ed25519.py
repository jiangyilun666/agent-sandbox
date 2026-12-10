"""Pure-Python Ed25519 (RFC 8032), vendored so the sandbox stays dependency-free.

A signature receipt needs an asymmetric primitive: a shared HMAC key would let
the verifier forge what it is verifying.  Only the three operations the
attestation signer needs are here -- derive the public key from a seed, sign,
verify -- implemented in the straightforward affine "modular inverse" form of
the RFC 8032 reference algorithm rather than a constant-time ref10 port.  It is
easy to audit and correct; it is not side-channel hardened, and the attestation
receipt says as much.

The implementation is checked against the RFC 8032 section 7.1 test vectors in
``tests/test_envelope.py``; the seed of 32 zero bytes derives the public key
``3b6a27bc...59da29`` recorded there.
"""

from __future__ import annotations

import hashlib

__all__ = [
    "PUBLIC_KEY_BYTES",
    "SEED_BYTES",
    "SIGNATURE_BYTES",
    "public_key_from_seed",
    "sign",
    "verify",
]

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

SEED_BYTES = 32
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64

Point = tuple[int, int]


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _invert(value: int) -> int:
    return pow(value, _P - 2, _P)


def _recover_x(y: int) -> int:
    """Recover the canonical (even) x coordinate for a given y."""
    xx = (y * y - 1) * _invert(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _SQRT_M1 % _P
    if x % 2 != 0:
        x = _P - x
    return x


def _add(left: Point, right: Point) -> Point:
    """Twisted-Edwards addition in affine coordinates (a = -1)."""
    x1, y1 = left
    x2, y2 = right
    product = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * _invert(1 + product) % _P
    y3 = (y1 * y2 + x1 * x2) * _invert(1 - product) % _P
    return (x3, y3)


def _multiply(point: Point, scalar: int) -> Point:
    result: Point = (0, 1)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


_BASE = (_recover_x(4 * _invert(5) % _P), 4 * _invert(5) % _P)


def _encode(point: Point) -> bytes:
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(PUBLIC_KEY_BYTES, "little")


def _decode(data: bytes) -> Point:
    value = int.from_bytes(data, "little")
    y = value & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("Ed25519 point y coordinate is out of range")
    x = _recover_x(y)
    if (x & 1) != (value >> 255):
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("Ed25519 point is not on the curve")
    return (x, y)


def _clamp(digest: bytes) -> int:
    raw = bytearray(digest[:SEED_BYTES])
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return int.from_bytes(raw, "little")


def _reduce(digest: bytes) -> int:
    return int.from_bytes(digest, "little") % _L


def _require_seed(seed: bytes) -> None:
    if len(seed) != SEED_BYTES:
        raise ValueError(f"seed must be {SEED_BYTES} bytes")


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte private seed."""
    _require_seed(seed)
    return _encode(_multiply(_BASE, _clamp(_sha512(seed))))


def sign(seed: bytes, message: bytes) -> bytes:
    """Return the 64-byte RFC 8032 signature of ``message`` under ``seed``."""
    _require_seed(seed)
    digest = _sha512(seed)
    scalar = _clamp(digest)
    prefix = digest[SEED_BYTES:]
    public_key = _encode(_multiply(_BASE, scalar))
    nonce = _reduce(_sha512(prefix + message))
    encoded_r = _encode(_multiply(_BASE, nonce))
    challenge = _reduce(_sha512(encoded_r + public_key + message))
    s = (nonce + challenge * scalar) % _L
    return encoded_r + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True iff ``signature`` is a valid Ed25519 signature of ``message``.

    Malformed input returns False instead of raising, so a receipt verifier can
    map it to a single "bad signature" outcome.
    """
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        public_point = _decode(public_key)
        r_point = _decode(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    challenge = _reduce(_sha512(signature[:32] + public_key + message))
    return _multiply(_BASE, s) == _add(r_point, _multiply(public_point, challenge))
