/* qorechain_pqc.h — QoreChain post-quantum cryptography (C binding over liboqs).
 *
 * Standardized NIST primitives:
 *   - ML-DSA   (FIPS-204) signatures — "ML-DSA-44" / "ML-DSA-65" / "ML-DSA-87"
 *   - ML-KEM   (FIPS-203) key encapsulation — "ML-KEM-512" / "ML-KEM-768" / "ML-KEM-1024"
 *   - SHAKE-256 (FIPS-202) extendable-output hash
 *
 * The API mirrors the other language bindings in this repo and is validated
 * against the shared vectors in /vectors.
 */
#ifndef QORECHAIN_PQC_H
#define QORECHAIN_PQC_H

#include <stddef.h>
#include <stdint.h>

#define QPQC_OK 0
#define QPQC_ERR -1
/* Deterministic sign found that the liboqs RNG was replaced after this library
 * installed its dispatcher (someone called OQS_randombytes_custom_algorithm or
 * OQS_randombytes_switch_algorithm). Register your RNG with qpqc_set_rng instead. */
#define QPQC_ERR_RNG_REPLACED -2

#define QPQC_MLDSA_DEFAULT "ML-DSA-87"
#define QPQC_MLKEM_DEFAULT "ML-KEM-1024"

/* Size of the ss_out buffer the ML-KEM functions write (every ML-KEM level). */
#define QPQC_MLKEM_SHARED_SECRET_LEN 32

/* Algorithm names: every `alg` argument must be one of the names above
 * ("ML-DSA-44" / "ML-DSA-65" / "ML-DSA-87" for the qpqc_mldsa_* functions,
 * "ML-KEM-512" / "ML-KEM-768" / "ML-KEM-1024" for the qpqc_mlkem_* functions;
 * case is ignored). Any other name, including the other schemes liboqs ships,
 * is refused with QPQC_ERR (verify: <0) and nothing is allocated or written. */

#ifdef __cplusplus
extern "C" {
#endif

/* ML-DSA: generate a keypair. Caller must qpqc_free() the returned buffers. */
int qpqc_mldsa_keygen(const char *alg, uint8_t **pk, size_t *pk_len, uint8_t **sk, size_t *sk_len);

/* RNG: liboqs has one process-wide RNG slot. The first deterministic sign (or
 * qpqc_set_rng) installs this library's dispatcher in it: zeros for the thread
 * that is inside qpqc_mldsa_sign, real randomness for every other caller. Apps
 * that want their own RNG for liboqs (HSM, DRBG, test RNG) register it here, not
 * with OQS_randombytes_custom_algorithm. cb == NULL selects the default
 * (OpenSSL RAND_bytes). cb must fill all n bytes and be thread-safe. */
int qpqc_set_rng(void (*cb)(uint8_t *out, size_t n));

/* ML-DSA: sign `msg` with `sk`. Caller must qpqc_free() *sig.
 * DETERMINISTIC (FIPS-204 §3.4): same (sk, msg) always yields the same
 * signature (and so the same tx hash), matching the shared /vectors and every
 * other binding. The chain accepts any valid FIPS-204 signature, hedged or
 * deterministic. Thread-safe; other threads and other liboqs users never see
 * the zero RNG. Returns QPQC_ERR_RNG_REPLACED if the liboqs RNG was replaced
 * after the dispatcher was installed. */
int qpqc_mldsa_sign(const char *alg, const uint8_t *sk, size_t sk_len,
                    const uint8_t *msg, size_t msg_len, uint8_t **sig, size_t *sig_len);

/* ML-DSA: randomized (hedged) signing, drawing rnd from the current RNG. The
 * chain accepts it like a deterministic signature. Caller must qpqc_free() *sig. */
int qpqc_mldsa_sign_hedged(const char *alg, const uint8_t *sk, size_t sk_len,
                           const uint8_t *msg, size_t msg_len, uint8_t **sig, size_t *sig_len);

/* ML-DSA: 1 if `pk` is a key of the level's exact size whose t1 part (every
 * byte after the 32-byte rho) is all zero, which includes the all-zero key; 0
 * otherwise (keys of any other length are not judged here; verify refuses them
 * on length); <0 for a NULL or unsupported alg or a NULL pk. With t1 = 0 the
 * verification equation no longer depends on the challenge, so anyone can
 * produce a signature that verifies for any message without a secret key.
 * qpqc_mldsa_verify returns 0 for such a key. */
int qpqc_mldsa_is_degenerate_public_key(const char *alg, const uint8_t *pk, size_t pk_len);

/* ML-DSA: verify. Returns 1 if valid, 0 if invalid (including a key that
 * qpqc_mldsa_is_degenerate_public_key flags), <0 on error. */
int qpqc_mldsa_verify(const char *alg, const uint8_t *pk, size_t pk_len,
                      const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len);

/* ML-KEM: decapsulate `ct` with `sk` into `ss_out`
 * (QPQC_MLKEM_SHARED_SECRET_LEN = 32 bytes). */
int qpqc_mlkem_decapsulate(const char *alg, const uint8_t *sk, size_t sk_len,
                           const uint8_t *ct, size_t ct_len, uint8_t *ss_out, size_t *ss_len);

/* ML-KEM: encapsulate to `pk`. Caller must qpqc_free() *ct. ss_out is
 * QPQC_MLKEM_SHARED_SECRET_LEN (32) bytes. `pk` must be exactly the level's
 * encapsulation key size; a key whose t_hat part (everything before the final
 * 32-byte rho) is all zero is refused, so is an ML-KEM-1024 key that fails the
 * key structure rule (qpqc_is_weak_public_key), and so is a key that fails the
 * FIPS 203 modulus check. On any error *ct is NULL. */
int qpqc_mlkem_encapsulate(const char *alg, const uint8_t *pk, size_t pk_len,
                           uint8_t **ct, size_t *ct_len, uint8_t *ss_out, size_t *ss_len);

/* Key structure rule (version 2, as the chain applies it): whether `pk`, a
 * public key of `alg`, is not the shape an honest key generation produces.
 * Judged: ML-DSA-65 and ML-DSA-87 (t1 coefficient ranges; for ML-DSA-87 also a
 * key structure probe that must not verify) and ML-KEM-1024 (t_hat
 * coefficient range and the inverse NTT of t_hat); version 1 of the rule, which
 * covers all-zero keys, is included. Returns 1 if the key fails the rule, 0 if
 * it passes or is not judged (ML-DSA-44, ML-KEM-512, ML-KEM-768, or a key that
 * is not exactly the level's size), QPQC_ERR for an unsupported `alg` or a
 * NULL `pk` with a non-zero length. qpqc_mlkem_encapsulate refuses every
 * ML-KEM-1024 key this returns 1 for. */
int qpqc_is_weak_public_key(const char *alg, const uint8_t *pk, size_t pk_len);

/* Every function below refuses a NULL buffer with a non-zero length and NULL
 * output pointers with QPQC_ERR (verify: <0) instead of dereferencing them. */

/* SHAKE-256 (FIPS-202) XOF. A NULL out writes nothing; a NULL data with a
 * non-zero data_len zeroes out. */
void qpqc_shake256(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len);

/* pubkey_hash: SHAKE-256(pk) truncated to out_len bytes (e.g. 20). */
void qpqc_pubkey_hash(const uint8_t *pk, size_t pk_len, uint8_t *out, size_t out_len);

/* Hybrid sign-bytes: the message a PQC signature covers in QoreChain's
 * hybrid-extension scheme (b0 = tx body WITHOUT the PQC extension, auth =
 * AuthInfo bytes). Two forms exist and a network accepts exactly ONE at any height:
 *   v1 (legacy): BE32(len b0) || b0 || BE32(len auth) || auth
 *   v2:          "qorechain-pqc-hybrid-v2" || BE64(len chain_id) || chain_id || <v1 layout>
 * The two networks that existed before v2 ("qorechain-vladi", "qorechain-diana")
 * verify v1 until a switching upgrade is applied on them, v2 afterwards; every
 * other chain verifies v2 from genesis. The switch has shipped under TWO plan
 * names: testnet took it as "v3.1.98" and mainnet as "v3.2.0", and each network
 * keeps its record forever. Ask the network for every name in
 * qpqc_sign_bytes_v2_upgrades and pass the answers to
 * qpqc_sign_bytes_version_for_applied. This library is pure: asking a network for
 * its applied heights is left to the caller. */
#define QPQC_HYBRID_SIGN_BYTES_DOMAIN "qorechain-pqc-hybrid-v2"
/* DEPRECATED: the primary (newest) name only. A network may have taken the switch
 * under any name in qpqc_sign_bytes_v2_upgrades (testnet applied "v3.1.98",
 * mainnet "v3.2.0"); querying only this one misreads testnet as not switched.
 * Use qpqc_sign_bytes_v2_upgrades with qpqc_sign_bytes_version_for_applied. */
#define QPQC_SIGN_BYTES_V2_UPGRADE "v3.2.0"
#define QPQC_SIGN_BYTES_V2_UPGRADE_COUNT 2
#define QPQC_SIGN_BYTES_V1 1
#define QPQC_SIGN_BYTES_V2 2

/* Every upgrade-plan name that switched a network to v2, newest first:
 * { "v3.2.0", "v3.1.98" }. Mirror of the chain's x/pqc/types.SignBytesV2Upgrades. */
extern const char *const qpqc_sign_bytes_v2_upgrades[QPQC_SIGN_BYTES_V2_UPGRADE_COUNT];

/* QPQC_SIGN_BYTES_V2 if v2_applied_height > 0 or chain_id is not a legacy network
 * ("qorechain-vladi", "qorechain-diana"), else QPQC_SIGN_BYTES_V1. The height must
 * already be the greatest across qpqc_sign_bytes_v2_upgrades; prefer
 * qpqc_sign_bytes_version_for_applied, which computes it. */
int qpqc_sign_bytes_version_for(const char *chain_id, int64_t v2_applied_height);

/* qpqc_sign_bytes_version_for over every known upgrade name. names[i] /
 * heights[i] (i < n) give the height at which the network applied plan names[i]
 * (0 = not applied); the greatest height across qpqc_sign_bytes_v2_upgrades
 * decides, and names not in that list (or NULL) are ignored. n may be 0. Mirror
 * of the chain's SignBytesVersionForApplied. */
int qpqc_sign_bytes_version_for_applied(const char *chain_id, const char *const *names,
                                        const int64_t *heights, size_t n);

/* Legacy v1 form. Caller frees *out with qpqc_free. */
int qpqc_hybrid_sign_bytes_v1(const uint8_t *b0, size_t b0_len, const uint8_t *auth, size_t auth_len,
                              uint8_t **out, size_t *out_len);

/* v2 form; chain_id is chain_id_len UTF-8 bytes (no terminator needed). Caller frees *out.
 * Returns QPQC_ERR if chain_id is NULL or chain_id_len is 0: v2 binds a signature
 * to one network, and no network has an empty chain-id. */
int qpqc_hybrid_sign_bytes_v2(const char *chain_id, size_t chain_id_len,
                              const uint8_t *b0, size_t b0_len, const uint8_t *auth, size_t auth_len,
                              uint8_t **out, size_t *out_len);

/* Form named by version (QPQC_SIGN_BYTES_V1 / _V2); any other version, or v2 with an
 * empty chain_id -> QPQC_ERR.
 * There is no implicit form. Caller frees *out. */
int qpqc_hybrid_sign_bytes(int version, const char *chain_id, size_t chain_id_len,
                           const uint8_t *b0, size_t b0_len, const uint8_t *auth, size_t auth_len,
                           uint8_t **out, size_t *out_len);

/* Free a buffer returned by this library. */
void qpqc_free(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* QORECHAIN_PQC_H */
