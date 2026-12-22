# qorechain-pqc (C)

Post-quantum cryptography for [QoreChain](https://github.com/qorechain/qorechain-pqc) — standardized NIST primitives with one consistent API, proven byte-compatible against a shared cross-language test-vector suite.

| Primitive | Standard | Role |
|---|---|---|
| ML-DSA | FIPS-204 | digital signatures (44 · 65 · **87**) |
| ML-KEM | FIPS-203 | key encapsulation (512 · 768 · **1024**) |
| SHAKE-256 | FIPS-202 | extendable-output hash |

Backed by [liboqs](https://github.com/open-quantum-safe/liboqs) (ML-DSA / ML-KEM) and OpenSSL (SHAKE-256).

## Build

Requires `liboqs` and OpenSSL development headers.

```sh
make            # builds libqorechain_pqc.a
make test       # builds + runs the shared-vector, RNG and input-check tests
```

## Use

```c
#include "qorechain_pqc.h"

// ML-DSA-87 signatures (heap-allocated outputs; free with qpqc_free)
uint8_t *pk, *sk; size_t pk_len, sk_len;
qpqc_mldsa_keygen("ml-dsa-87", &pk, &pk_len, &sk, &sk_len);

uint8_t *sig; size_t sig_len;
qpqc_mldsa_sign("ml-dsa-87", sk, sk_len, msg, msg_len, &sig, &sig_len);
int ok = qpqc_mldsa_verify("ml-dsa-87", pk, pk_len, msg, msg_len, sig, sig_len);

// SHAKE-256 + pay-to-pubkey-hash
uint8_t digest[32]; qpqc_shake256(data, data_len, digest, 32);

qpqc_free(pk); qpqc_free(sk); qpqc_free(sig);
```

See [`qorechain_pqc.h`](qorechain_pqc.h) for the full ABI (ML-KEM encapsulate/decapsulate, `qpqc_pubkey_hash`, and the hybrid sign-bytes `qpqc_hybrid_sign_bytes_v1` / `qpqc_hybrid_sign_bytes_v2` / `qpqc_hybrid_sign_bytes(version, …)` / `qpqc_sign_bytes_v2_upgrades` / `qpqc_sign_bytes_version_for_applied`; v1 is legacy, a network accepts exactly one form — see the repo README).

Every `alg` argument must be one of `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (signatures) or
`ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024` (key encapsulation); case is ignored. The library
refuses any other algorithm name, including the other schemes liboqs ships, with `QPQC_ERR`.
The ML-KEM `ss_out` buffer is `QPQC_MLKEM_SHARED_SECRET_LEN` (32) bytes. `qpqc_mlkem_encapsulate`
refuses an encapsulation key whose t_hat part is all zero, and an ML-KEM-1024 key that fails
the chain's key structure rule. `qpqc_is_weak_public_key(alg, pk, len)` applies that rule
(ML-DSA-65, ML-DSA-87, ML-KEM-1024; 1 = refused, 0 = passes or not judged). `qpqc_mldsa_verify`
returns 0 for an ML-DSA public key whose t1 part (every byte after the 32-byte rho) is all zero;
`qpqc_mldsa_is_degenerate_public_key` exposes that check (1 = degenerate, 0 = not, <0 = error).

## RNG

liboqs has a single process-wide RNG. The first `qpqc_mldsa_sign` installs this
library's dispatcher there: zeros only for the calling thread during a
deterministic sign, real randomness (OpenSSL `RAND_bytes`, or your callback) for
everyone else. Register a custom RNG with `qpqc_set_rng(cb)`, not with
`OQS_randombytes_custom_algorithm`; if the RNG is replaced behind the library's
back, `qpqc_mldsa_sign` returns `QPQC_ERR_RNG_REPLACED`.

## Interop

Every binding (JS, Rust, Go, C, Python, Java) verifies the same vectors in [`/vectors`](https://github.com/qorechain/qorechain-pqc/tree/main/vectors). See the [root README](https://github.com/qorechain/qorechain-pqc#readme).

## License

Apache-2.0
