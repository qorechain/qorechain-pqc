"""Key structure rule (version 2, as the chain applies it).

Every byte string of the right length decodes as an ML-DSA public key or an
ML-KEM encapsulation key, including vectors no honest key generation produces.
The chain refuses such keys; :func:`is_weak_public_key` applies the same rule.
Only ML-DSA-65, ML-DSA-87 and ML-KEM-1024 are judged, as the chain does.

Version 1, for every polynomial of the public vector:
  - ML-DSA t1 (10-bit coefficients): at least 64 of 256 in [64, 959];
  - ML-KEM t_hat (12-bit coefficients): at least 64 of 256 in [208, 3120].
Version 2 adds:
  - ML-DSA t1: at least 64 of 256 in [64, 447] or [576, 959];
  - ML-DSA-87: the key structure probe (PROBE_MESSAGE) does not verify;
  - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64 of
    256 coefficients whose centred value (in (-q/2, q/2]) is larger than 208
    in absolute value.
An honest key fails any of these with probability below 1e-62.
"""
from __future__ import annotations

import hashlib

import oqs

PROBE_MESSAGE = b"qorechain pqc key structure probe v2"

_MIN = 64
_N = 256
_RHO = 32
_T1_POLY = _N * 10 // 8  # 320
_THAT_POLY = _N * 12 // 8  # 384
_Q = 3329
_KEM1024_K = 4

_SIZES = {"ml-dsa-65": 1952, "ml-dsa-87": 2592, "ml-kem-1024": 1568}


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


_ZETAS = [pow(17, _bitrev7(i), _Q) for i in range(128)]


def _weak_t1(t1: bytes, k: int) -> bool:
    for p in range(k):
        b = t1[p * _T1_POLY:(p + 1) * _T1_POLY]
        mid = band = 0
        for i in range(0, _T1_POLY, 5):
            for v in (
                b[i] | (b[i + 1] & 0x03) << 8,
                b[i + 1] >> 2 | (b[i + 2] & 0x0F) << 6,
                b[i + 2] >> 4 | (b[i + 3] & 0x3F) << 4,
                b[i + 3] >> 6 | b[i + 4] << 2,
            ):
                if 64 <= v <= 959:
                    mid += 1
                    if v <= 447 or v >= 576:
                        band += 1
        if mid < _MIN or band < _MIN:
            return True
    return False


def _inv_ntt(f: list) -> None:
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % _Q
                f[j + length] = zeta * (f[j + length] - t) % _Q
        length <<= 1
    for j in range(_N):
        f[j] = f[j] * 3303 % _Q


def _weak_t_hat(t: bytes, k: int) -> bool:
    for p in range(k):
        b = t[p * _THAT_POLY:(p + 1) * _THAT_POLY]
        f = []
        mid = 0
        for i in range(0, _THAT_POLY, 3):
            c0 = b[i] | (b[i + 1] & 0x0F) << 8
            c1 = b[i + 1] >> 4 | b[i + 2] << 4
            for v in (c0, c1):
                if _Q // 16 <= v <= _Q - 1 - _Q // 16:
                    mid += 1
                f.append(v % _Q)
        if mid < _MIN:
            return True
        _inv_ntt(f)
        n = 0
        for v in f:
            c = v - _Q if v > _Q // 2 else v
            if abs(c) > _Q // 16:
                n += 1
        if n < _MIN:
            return True
    return False


def _shake(n: int, *parts: bytes) -> bytes:
    return hashlib.shake_256(b"".join(parts)).digest(n)


def key_structure_probe_mldsa87(public_key: bytes, message: bytes) -> bytes:
    """The key structure probe for an ML-DSA-87 key and ``message`` (pure
    ML-DSA, empty context): c~ = H(mu || w1Encode(0)), z = 0, h = 0."""
    tr = _shake(64, public_key)
    mu = _shake(64, tr, b"\x00\x00", message)
    c_tilde = _shake(64, mu, bytes(8 * 128))
    return c_tilde + b"\x00\x00\x08\x00\x80" * (7 * 640 // 5) + bytes(83)


def key_structure_probe_verifies_mldsa87(public_key: bytes) -> bool:
    """Whether the key structure probe verifies under ``public_key``
    (liboqs FIPS 204 verifier, empty context)."""
    try:
        with oqs.Signature("ML-DSA-87") as s:
            return bool(s.verify(PROBE_MESSAGE, key_structure_probe_mldsa87(public_key, PROBE_MESSAGE), public_key))
    except Exception:  # noqa: BLE001 - a key liboqs cannot decode does not verify the probe
        return False


def is_weak_public_key(algorithm: str, public_key) -> bool:
    """Whether ``public_key``, a key of ``algorithm`` ("ml-dsa-65",
    "ml-dsa-87" or "ml-kem-1024"), fails the chain's key structure rule
    (version 2, which includes version 1). Any other algorithm, a non-bytes
    value and a key that is not exactly the algorithm's size return False:
    they are not judged here."""
    size = _SIZES.get(algorithm)
    if size is None or not isinstance(public_key, (bytes, bytearray, memoryview)):
        return False
    pk = bytes(public_key)
    if len(pk) != size:
        return False
    if algorithm == "ml-dsa-65":
        return _weak_t1(pk[_RHO:], 6)
    if algorithm == "ml-dsa-87":
        return _weak_t1(pk[_RHO:], 8) or key_structure_probe_verifies_mldsa87(pk)
    return _weak_t_hat(pk[:_KEM1024_K * _THAT_POLY], _KEM1024_K)
