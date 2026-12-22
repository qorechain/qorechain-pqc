"""QoreChain post-quantum cryptography.

Standardized NIST primitives, wrapping liboqs (via the ``oqs`` package) and the
Python standard library:
  - ML-DSA   (FIPS-204) signatures — levels 44 / 65 / 87 (default 87)
  - ML-KEM   (FIPS-203) key encapsulation — levels 512 / 768 / 1024 (default 1024)
  - SHAKE-256 (FIPS-202) extendable-output hash

The API mirrors the other language bindings in this repo and is validated
against the shared vectors in /vectors.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import struct
import threading
from typing import Callable, Optional, Tuple

import oqs  # liboqs-python

from ._keystructure import is_weak_public_key

__version__ = "0.2.6"

# liboqs's ML-DSA signs hedged: it draws the 32-byte FIPS-204 `rnd` from
# OQS_randombytes, and liboqs has no API to pass rnd in. This module signs
# DETERMINISTICALLY by default (rnd = 32 zero bytes) so the same transaction
# always gets the same signature and tx hash, and every binding matches the
# shared /vectors. The chain accepts any valid FIPS-204 signature, hedged or
# deterministic.
#
# liboqs has one process-wide RNG slot. This module installs ONE dispatcher in
# it (on the first deterministic sign or set_rng call) and never swaps it back
# and forth: the dispatcher returns zeros only on the thread that is inside
# MlDsa.sign, and real randomness everywhere else (other threads, other liboqs
# users in the process, this module's keygen / encapsulation / hedged sign),
# from the RNG registered with set_rng or os.urandom. Earlier releases switched
# the global RNG to zeros for each sign and then forced it to "system": other
# liboqs callers inside that window drew zeros, and an app-installed RNG was
# discarded after every sign.
#
# The lock is no longer needed for correctness; it is kept for one release so
# that the change in behaviour is limited to the RNG itself.
_rng_lock = threading.Lock()
_RNG_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
_tls = threading.local()
_upstream_rng: Optional[Callable[[int], bytes]] = None
_install_lock = threading.Lock()
_installed = False


class RngReplacedError(RuntimeError):
    """The liboqs RNG was replaced after this module installed its dispatcher
    (OQS_randombytes_custom_algorithm / oqs.rand.randombytes_switch_algorithm was
    called). Deterministic signing is refused instead of signing with that RNG.
    Register custom RNGs with :func:`set_rng`."""


def _dispatch(buf, n):
    _tls.calls = getattr(_tls, "calls", 0) + 1
    if getattr(_tls, "zero", False):
        ctypes.memset(buf, 0, n)
        return
    fn = _upstream_rng
    try:
        data = os.urandom(n) if fn is None else bytes(fn(n))
        if len(data) != n:
            raise ValueError(f"RNG returned {len(data)} bytes, {n} requested")
    except BaseException as e:  # a callback cannot raise into C: never leave buf unfilled
        _tls.rng_error = e
        data = os.urandom(n)
    ctypes.memmove(buf, data, n)


_DISPATCH = _RNG_CB_TYPE(_dispatch)  # module-level ref: must outlive installation


def _install(force: bool = False) -> None:
    global _installed
    with _install_lock:
        if force or not _installed:
            oqs.native().OQS_randombytes_custom_algorithm(_DISPATCH)
            _installed = True


def _clear_rng_error() -> None:
    # A failure recorded while another liboqs user drew on this thread must not
    # be reported against the next, unrelated operation of this module.
    _tls.rng_error = None


def _raise_rng_error() -> None:
    e = getattr(_tls, "rng_error", None)
    if e is not None:
        _tls.rng_error = None
        raise RuntimeError("qorpqc: the RNG registered with set_rng failed") from e


def set_rng(fn: Optional[Callable[[int], bytes]] = None) -> None:
    """Register the RNG that liboqs uses (HSM, DRBG, test RNG): ``fn(n)`` must
    return ``n`` random bytes and be thread-safe. ``None`` selects os.urandom.

    Register it here, not with liboqs directly: this module owns the liboqs RNG
    slot once deterministic signing is used. Calling set_rng also re-claims the
    slot if something replaced it."""
    global _upstream_rng
    _upstream_rng = fn
    _install(force=True)

MLDSA_LEVELS = {"ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65", "ml-dsa-87": "ML-DSA-87"}
MLKEM_LEVELS = {"ml-kem-512": "ML-KEM-512", "ml-kem-768": "ML-KEM-768", "ml-kem-1024": "ML-KEM-1024"}
# Exact FIPS-204 / FIPS-203 sizes. Every key, signature and ciphertext is checked
# against these BEFORE it reaches liboqs through ctypes: liboqs reads a fixed
# number of bytes from each pointer, so a short buffer would be read past its end
# and a long one silently truncated.
MLDSA_LENGTHS = {  # (public key, secret key, signature)
    "ml-dsa-44": (1312, 2560, 2420),
    "ml-dsa-65": (1952, 4032, 3309),
    "ml-dsa-87": (2592, 4896, 4627),
}
MLKEM_LENGTHS = {  # (public key, secret key, ciphertext)
    "ml-kem-512": (800, 1632, 768),
    "ml-kem-768": (1184, 2400, 1088),
    "ml-kem-1024": (1568, 3168, 1568),
}

_BYTES_LIKE = (bytes, bytearray, memoryview)


def _is_bytes(v) -> bool:
    return isinstance(v, _BYTES_LIKE)


def _require_bytes(fn: str, arg: str, value, length=None) -> bytes:
    """Return ``value`` as bytes, or raise ValueError naming ``arg`` and, when
    fixed, the expected ``length``."""
    if not _is_bytes(value):
        want = f" of {length} bytes" if length is not None else ""
        raise ValueError(f"{fn}: {arg} must be bytes{want}, got {type(value).__name__}")
    value = bytes(value)
    if length is not None and len(value) != length:
        raise ValueError(f"{fn}: {arg} must be exactly {length} bytes, got {len(value)}")
    return value


# ML-DSA public keys start with the 32-byte public-matrix seed rho (all levels);
# the rest is t1.
_MLDSA_RHO_LEN = 32

MLDSA_DEFAULT = "ml-dsa-87"
MLKEM_DEFAULT = "ml-kem-1024"


class MlDsa:
    """ML-DSA (FIPS-204) signatures at a chosen level."""

    def __init__(self, level: str = MLDSA_DEFAULT):
        self.alg = MLDSA_LEVELS[level]
        self.level = level
        self.public_key_len, self.secret_key_len, self.signature_len = MLDSA_LENGTHS[level]

    def keygen(self) -> Tuple[bytes, bytes]:
        _clear_rng_error()
        with _rng_lock, oqs.Signature(self.alg) as s:
            pk = s.generate_keypair()
            sk = s.export_secret_key()
        _raise_rng_error()
        return pk, sk

    def sign(self, secret_key: bytes, message: bytes, *, hedged: bool = False) -> bytes:
        """Sign ``message`` with ``secret_key`` (empty context, FIPS-204 pure).

        DETERMINISTIC (FIPS-204 §3.4) by default: the same (secret_key, message)
        always yields the same signature (and so the same tx hash), matching
        every other language binding and the shared /vectors. The chain accepts
        any valid FIPS-204 signature, hedged or deterministic. Pass
        ``hedged=True`` for randomized signing.

        Raises :class:`RngReplacedError` if the liboqs RNG was replaced after
        this module installed its dispatcher. Raises ValueError if
        ``secret_key`` is not exactly the expanded secret-key size for this
        level or ``message`` is not bytes.
        """
        fn = f"{self.level}.sign"
        secret_key = _require_bytes(fn, "secret_key", secret_key, self.secret_key_len)
        message = _require_bytes(fn, "message", message)
        if hedged:
            _clear_rng_error()
            with _rng_lock, oqs.Signature(self.alg, secret_key) as s:
                sig = s.sign(message)
            _raise_rng_error()
            return sig
        _install()
        with _rng_lock:
            before = getattr(_tls, "calls", 0)
            _tls.zero = True
            try:
                with oqs.Signature(self.alg, secret_key) as s:
                    sig = s.sign(message)
            finally:
                _tls.zero = False
        # ML-DSA signing always draws rnd; if the dispatcher did not run, some
        # other RNG produced it and the signature is not the deterministic one.
        if getattr(_tls, "calls", 0) == before:
            raise RngReplacedError(
                "qorpqc: the liboqs RNG was replaced; register custom RNGs with qorpqc.set_rng")
        return sig

    def is_degenerate_public_key(self, public_key) -> bool:
        """Return True iff ``public_key`` is a key of this level's exact size
        whose t1 part (every byte after the 32-byte rho) is all zero, which
        includes the all-zero key. With t1 = 0 the verification equation no
        longer depends on the challenge, so anyone can produce a signature that
        verifies for any message without a secret key. Every byte string of the
        right length decodes as a public key, so this has to be checked
        explicitly. Keys of any other length and non-bytes values are not judged
        here and return False (:meth:`verify` refuses them). This is the single
        place that decides which keys are degenerate; :meth:`verify` calls it.
        Mirrors the Go binding's ``IsDegeneratePublicKey``."""
        if not _is_bytes(public_key):
            return False
        public_key = bytes(public_key)
        if len(public_key) != self.public_key_len or len(public_key) <= _MLDSA_RHO_LEN:
            return False
        return not any(public_key[_MLDSA_RHO_LEN:])

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Return True iff ``signature`` is valid over ``message`` under
        ``public_key``. Never raises: a wrong-length key or signature, a
        non-bytes argument or any other malformed input returns False, and so
        does a key that :meth:`is_degenerate_public_key` flags."""
        if not (_is_bytes(public_key) and _is_bytes(message) and _is_bytes(signature)):
            return False
        public_key, message, signature = bytes(public_key), bytes(message), bytes(signature)
        if len(public_key) != self.public_key_len or len(signature) != self.signature_len:
            return False
        if self.is_degenerate_public_key(public_key):
            return False
        try:
            with oqs.Signature(self.alg) as s:
                return bool(s.verify(message, signature, public_key))
        except Exception:  # noqa: BLE001 - malformed input is "not valid", never an error
            return False

    def is_weak_public_key(self, public_key) -> bool:
        """Whether ``public_key`` fails the chain's key structure rule (see
        :func:`qorpqc.is_weak_public_key`). Only ML-DSA-65 and ML-DSA-87 keys of
        the exact size are judged; any other key returns False."""
        return is_weak_public_key(self.level, public_key)


# ML-KEM encapsulation keys end with the 32-byte public-matrix seed rho (all levels).
_MLKEM_RHO_LEN = 32


class MlKem:
    """ML-KEM (FIPS-203) key encapsulation at a chosen level."""

    def __init__(self, level: str = MLKEM_DEFAULT):
        self.alg = MLKEM_LEVELS[level]
        self.level = level
        self.public_key_len, self.secret_key_len, self.ciphertext_len = MLKEM_LENGTHS[level]

    def keygen(self) -> Tuple[bytes, bytes]:
        _clear_rng_error()
        with _rng_lock, oqs.KeyEncapsulation(self.alg) as k:
            pk = k.generate_keypair()
            sk = k.export_secret_key()
        _raise_rng_error()
        return pk, sk

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """Encapsulate to ``public_key`` -> ``(ciphertext, shared_secret)``.
        Raises ValueError if ``public_key`` is not exactly the level's size,
        its t_hat part is all zero, or (ML-KEM-1024) it fails the chain's key
        structure rule (see :meth:`_validate_encapsulation_key`); liboqs still
        applies the FIPS 203 modulus check."""
        public_key = self._validate_encapsulation_key(public_key)
        _clear_rng_error()
        with _rng_lock, oqs.KeyEncapsulation(self.alg) as k:
            ct, ss = k.encap_secret(public_key)
        _raise_rng_error()
        return ct, ss

    def _validate_encapsulation_key(self, public_key) -> bytes:
        """The single place that decides which encapsulation keys
        :meth:`encapsulate` refuses before liboqs sees them. An ML-KEM
        encapsulation key is ByteEncode12(t_hat) || rho (rho = the last 32
        bytes). A key whose t_hat part is all zero decodes and passes the
        FIPS 203 modulus check, but the shared secret encapsulated to it can be
        computed from the ciphertext alone, so it is refused. An ML-KEM-1024
        key that fails the chain's key structure rule (:meth:`is_weak_public_key`)
        is refused too; ML-KEM-512 and ML-KEM-768 keys are not judged by it.
        Returns the key as bytes."""
        fn = f"{self.level}.encapsulate"
        public_key = _require_bytes(fn, "public_key", public_key, self.public_key_len)
        if not any(public_key[:-_MLKEM_RHO_LEN]):
            raise ValueError(f"{fn}: public_key refused: its t_hat part is all zero")
        if is_weak_public_key(self.level, public_key):
            raise ValueError(f"{fn}: public_key refused: the key's public vector is not the shape "
                             "an honest key generation produces")
        return public_key

    def is_weak_public_key(self, public_key) -> bool:
        """Whether ``public_key`` fails the chain's key structure rule (see
        :func:`qorpqc.is_weak_public_key`). Only ML-KEM-1024 keys of the exact
        size are judged; any other key returns False."""
        return is_weak_public_key(self.level, public_key)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate ``ciphertext`` with ``secret_key`` -> shared secret. Raises
        ValueError if either is not exactly the level's size."""
        fn = f"{self.level}.decapsulate"
        secret_key = _require_bytes(fn, "secret_key", secret_key, self.secret_key_len)
        ciphertext = _require_bytes(fn, "ciphertext", ciphertext, self.ciphertext_len)
        with oqs.KeyEncapsulation(self.alg, secret_key) as k:
            return k.decap_secret(ciphertext)


# Default handles (security level 5).
mldsa = MlDsa(MLDSA_DEFAULT)
mlkem = MlKem(MLKEM_DEFAULT)


def shake256(data: bytes, out_len: int = 32) -> bytes:
    """SHAKE-256 (FIPS-202) digest of ``data`` with ``out_len`` bytes."""
    return hashlib.shake_256(data).digest(out_len)


def pubkey_hash(public_key: bytes, length: int = 20) -> bytes:
    """SHAKE-256(public_key) truncated to ``length`` bytes (pay-to-pubkey-hash)."""
    return shake256(public_key, length)


# Hybrid sign-bytes: the message a PQC signature covers in QoreChain's
# hybrid-extension scheme (b0 = tx body WITHOUT the PQC extension, auth = AuthInfo
# bytes). Two forms exist and a network accepts exactly ONE at any height:
#   v1 (legacy): BE32(len b0) || b0 || BE32(len auth) || auth
#   v2:          b"qorechain-pqc-hybrid-v2" || BE64(len chain_id) || chain_id || <v1 layout>
# The two networks that existed before v2 (qorechain-vladi, qorechain-diana)
# verify v1 until a switching upgrade is applied on them, v2 afterwards; every
# other chain verifies v2 from genesis. The switch has shipped under TWO plan
# names: testnet took it as "v3.1.98" and mainnet as "v3.2.0", and each network
# keeps its record forever. Ask the network for every name in
# SIGN_BYTES_V2_UPGRADES and pass the answers to sign_bytes_version_for_applied.
# This module is pure: asking a network for its applied heights is left to the
# caller.
HYBRID_SIGN_BYTES_DOMAIN = b"qorechain-pqc-hybrid-v2"
# Every upgrade-plan name that switched a network to v2, newest first. Mirror of
# the chain's x/pqc/types.SignBytesV2Upgrades.
SIGN_BYTES_V2_UPGRADES = ("v3.2.0", "v3.1.98")
# DEPRECATED: the primary (newest) name only. A network may have taken the switch
# under any name in SIGN_BYTES_V2_UPGRADES (testnet applied "v3.1.98", mainnet
# "v3.2.0"); querying only this one misreads testnet as not switched. Use
# SIGN_BYTES_V2_UPGRADES with sign_bytes_version_for_applied.
SIGN_BYTES_V2_UPGRADE = "v3.2.0"
LEGACY_SIGN_BYTES_CHAINS = ("qorechain-vladi", "qorechain-diana")


def _height(v) -> int:
    return 0 if v in (None, "") else int(v)


def sign_bytes_version_for(chain_id: str, v2_applied_height) -> str:
    """Return ``"v2"`` if the switch to v2 was applied (height > 0) or ``chain_id``
    is not a legacy network, else ``"v1"``. Mirror of the chain's
    SignBytesVersionFor. The height is compared numerically (``"0"`` is not
    applied) and must already be the greatest across SIGN_BYTES_V2_UPGRADES;
    prefer :func:`sign_bytes_version_for_applied`, which computes it."""
    if _height(v2_applied_height) > 0 or chain_id not in LEGACY_SIGN_BYTES_CHAINS:
        return "v2"
    return "v1"


def sign_bytes_version_for_applied(chain_id: str, applied_heights) -> str:
    """:func:`sign_bytes_version_for` over every known upgrade name.

    ``applied_heights`` maps a plan name to the height at which the network
    applied it (absent, ``0`` or ``"0"`` = not applied); the greatest height
    across SIGN_BYTES_V2_UPGRADES decides and other names are ignored. Mirror of
    the chain's SignBytesVersionForApplied."""
    applied_heights = applied_heights or {}
    best = 0
    for name in SIGN_BYTES_V2_UPGRADES:
        h = _height(applied_heights.get(name))
        if h > best:
            best = h
    return sign_bytes_version_for(chain_id, best)


def hybrid_sign_bytes_v1(body_without_pqc_ext: bytes, auth_info_bytes: bytes) -> bytes:
    """Legacy v1 form: ``BE32(len b0) || b0 || BE32(len auth) || auth``."""
    return (
        struct.pack(">I", len(body_without_pqc_ext))
        + body_without_pqc_ext
        + struct.pack(">I", len(auth_info_bytes))
        + auth_info_bytes
    )


def hybrid_sign_bytes_v2(chain_id: str, body_without_pqc_ext: bytes, auth_info_bytes: bytes) -> bytes:
    """v2 form, byte-identical to the chain's x/pqc/types.HybridSignBytes:

    ``domain || BE64(len chain_id) || chain_id || BE32(len b0) || b0 || BE32(len auth) || auth``

    The domain tag keeps a signature made in another context from being valid
    transaction sign-bytes; the chain-id keeps it from verifying on another network.
    """
    if not chain_id:
        raise ValueError("hybrid_sign_bytes_v2: chain_id is required")
    cid = chain_id.encode("utf-8")
    return (
        HYBRID_SIGN_BYTES_DOMAIN
        + struct.pack(">Q", len(cid))
        + cid
        + hybrid_sign_bytes_v1(body_without_pqc_ext, auth_info_bytes)
    )


def hybrid_sign_bytes(version: str, chain_id: str, body_without_pqc_ext: bytes, auth_info_bytes: bytes) -> bytes:
    """Hybrid sign-bytes in the given form (``"v1"`` or ``"v2"``). The version is
    required: there is no implicit form, because each network accepts exactly one."""
    if version == "v2":
        return hybrid_sign_bytes_v2(chain_id, body_without_pqc_ext, auth_info_bytes)
    if version == "v1":
        return hybrid_sign_bytes_v1(body_without_pqc_ext, auth_info_bytes)
    raise ValueError(f"hybrid_sign_bytes: version must be 'v1' or 'v2', got {version!r}")
