"""Ed25519 signatures in pure Python, following RFC 8032.

Standard library only: hashlib provides SHA-512, and the curve
arithmetic below is plain integer math on the twisted Edwards
curve. Points are carried in extended coordinates, so the only
field inversion in a signing or a verification run is the one
that encodes a point at the end.

Why pure Python here: the whole Provenance server is standard
library only, and a signature anyone can check is the point of
the product. The signer publishes a public key; a verifier needs
that key and this math, and never needs the secret. Signing and
verifying the short messages this product uses (a capsule id is
64 hex characters) takes milliseconds.

Keys: the private key is a 32 byte seed. The public key is the
32 byte encoding of the point seed times the base point. The
key id used across the product is the first 16 hex characters
of the SHA-256 of the public key bytes.
"""

from __future__ import annotations

import hashlib

# Field and curve constants for Ed25519 (RFC 8032 section 5.1).
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _hint(data: bytes) -> int:
    return int.from_bytes(_sha512(data), "little")


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_BX = _xrecover(_BY)
# Base point in extended coordinates (X, Y, Z, T).
_B = (_BX, _BY, 1, (_BX * _BY) % _Q)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _Q
    b = (p[1] + p[0]) * (q[1] + q[0]) % _Q
    c = 2 * _D * p[3] * q[3] % _Q
    d = 2 * p[2] * q[2] % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _point_double(p):
    a = p[0] * p[0] % _Q
    b = p[1] * p[1] % _Q
    c = 2 * p[2] * p[2] % _Q
    d = (-a) % _Q
    e = (p[0] + p[1]) * (p[0] + p[1]) - a - b
    e %= _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _scalarmult(p, e: int):
    result = _IDENTITY
    addend = p
    while e > 0:
        if e & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        e >>= 1
    return result


def _point_encode(p) -> bytes:
    zinv = _inv(p[2])
    x = p[0] * zinv % _Q
    y = p[1] * zinv % _Q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8))
        for i in range(32))


def _point_decode(data: bytes):
    if len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = (data[31] >> 7) & 1
    if y >= _Q:
        raise ValueError("point y coordinate out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point is not on the curve")
    return (x, y, 1, (x * y) % _Q)


def _clamp(h: bytes) -> int:
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32 byte public key for a 32 byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp(h)
    return _point_encode(_scalarmult(_B, a))


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign a message with the key pair derived from a seed.
    Returns the 64 byte signature."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp(h)
    prefix = h[32:]
    public = _point_encode(_scalarmult(_B, a))
    r = _hint(prefix + message) % _L
    r_point = _scalarmult(_B, r)
    r_enc = _point_encode(r_point)
    k = _hint(r_enc + public + message) % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Check a signature. Returns True or False and never raises
    for a malformed signature or key: bad input is just a failed
    verification."""
    try:
        if len(public) != 32 or len(signature) != 64:
            return False
        a_point = _point_decode(public)
        r_enc = signature[:32]
        r_point = _point_decode(r_enc)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = _hint(r_enc + public + message) % _L
        left = _scalarmult(_B, s)
        right = _point_add(r_point, _scalarmult(a_point, k))
        return _point_encode(left) == _point_encode(right)
    except (ValueError, IndexError):
        return False


def key_id(public: bytes) -> str:
    """The short fingerprint used across the product: the first
    16 hex characters of the SHA-256 of the public key."""
    return hashlib.sha256(public).hexdigest()[:16]


def key_fingerprint(public: bytes) -> str:
    """The full SHA-256 fingerprint of a public key."""
    return hashlib.sha256(public).hexdigest()
