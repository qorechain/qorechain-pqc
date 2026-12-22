/* qorechain_pqc.c — implementation over liboqs (Open Quantum Safe). */
#include "qorechain_pqc.h"
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>

/* liboqs draws all randomness from one process-global RNG slot and has no API
 * to sign ML-DSA with a caller-supplied rnd. Deterministic signing needs
 * rnd = 32 zero bytes, so this library installs ONE dispatcher in that slot
 * (once, and never swaps it back and forth):
 *   - on the thread that is inside qpqc_mldsa_sign, it returns zeros;
 *   - everywhere else (other threads, other liboqs users in the process, this
 *     library's keygen / encapsulation / hedged sign) it returns real
 *     randomness from the app's RNG (qpqc_set_rng) or OpenSSL RAND_bytes.
 * Earlier releases switched the global RNG to a zero filler for the duration
 * of each sign and then forced it back to "system": any other liboqs caller
 * inside that window drew zeros (a reproducible key or KEM secret), and an
 * app-installed RNG was silently discarded after every sign.
 *
 * The lock below is no longer needed for correctness; it is kept for one
 * release so that the change in behaviour is limited to the RNG itself. */
static pthread_mutex_t qpqc_rng_lock = PTHREAD_MUTEX_INITIALIZER;

/* in_ok: an input buffer may be NULL only when its length is zero. Every entry
 * point refuses a NULL buffer with a non-zero length, and NULL output pointers,
 * with QPQC_ERR (verify: <0) before liboqs or OpenSSL dereferences them. */
static int in_ok(const void *p, size_t n) { return p != NULL || n == 0; }

/* Algorithm names this binding supports. Any other name, including the other
 * schemes liboqs ships, is refused with QPQC_ERR (verify: <0) before liboqs is
 * called. Matching ignores case, as liboqs does; the canonical name is what is
 * passed on to liboqs. */
static const char *const qpqc_sig_algs[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
static const char *const qpqc_kem_algs[] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};

static const char *qpqc_lookup(const char *alg, const char *const *list, size_t n) {
    if (!alg) return NULL;
    for (size_t i = 0; i < n; i++) if (!strcasecmp(alg, list[i])) return list[i];
    return NULL;
}

static OQS_SIG *qpqc_sig_new(const char *alg) {
    const char *name = qpqc_lookup(alg, qpqc_sig_algs, sizeof qpqc_sig_algs / sizeof qpqc_sig_algs[0]);
    return name ? OQS_SIG_new(name) : NULL;
}

/* ML-KEM handle for a supported name whose shared secret fits the
 * QPQC_MLKEM_SHARED_SECRET_LEN-byte buffer the header documents for ss_out. */
static OQS_KEM *qpqc_kem_new(const char *alg) {
    const char *name = qpqc_lookup(alg, qpqc_kem_algs, sizeof qpqc_kem_algs / sizeof qpqc_kem_algs[0]);
    OQS_KEM *k = name ? OQS_KEM_new(name) : NULL;
    if (k && k->length_shared_secret > QPQC_MLKEM_SHARED_SECRET_LEN) { OQS_KEM_free(k); return NULL; }
    return k;
}

/* ML-KEM encapsulation keys are ByteEncode12(t_hat) || rho, rho being the last
 * 32 bytes at every level. */
#define QPQC_MLKEM_RHO_LEN 32

/* ---- Key structure rule (version 2, as the chain applies it) ----
 *
 * Every byte string of the right length decodes as an ML-DSA public key or an
 * ML-KEM encapsulation key, including vectors no honest key generation
 * produces. The chain refuses such keys. Only ML-DSA-65, ML-DSA-87 and
 * ML-KEM-1024 are judged, as the chain does.
 *
 * Version 1, for every polynomial of the public vector: ML-DSA t1 (10-bit
 * coefficients) has at least 64 of 256 in [64, 959]; ML-KEM t_hat (12-bit
 * coefficients) has at least 64 of 256 in [208, 3120]. Version 2 adds: ML-DSA
 * t1 has at least 64 of 256 in [64, 447] or [576, 959]; for ML-DSA-87 the
 * key structure probe (QPQC_KS_PROBE) does not verify; for ML-KEM-1024,
 * t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64 of 256
 * coefficients whose centred value (in (-q/2, q/2]) is larger than 208 in
 * absolute value. An honest key fails any of these with probability below
 * 1e-62. */
#define QPQC_KS_MIN 64
#define QPQC_KS_N 256
#define QPQC_KS_T1_POLY 320
#define QPQC_KS_THAT_POLY 384
#define QPQC_KS_Q 3329
#define QPQC_KS_MLDSA87_SIG_LEN (64 + 7 * 640 + 83)
static const char QPQC_KS_PROBE[] = "qorechain pqc key structure probe v2";

static int ks_weak_t1(const uint8_t *t1, int k) {
    for (int p = 0; p < k; p++) {
        const uint8_t *b = t1 + (size_t)p * QPQC_KS_T1_POLY;
        int mid = 0, band = 0;
        for (int i = 0; i < QPQC_KS_T1_POLY; i += 5) {
            unsigned c[4] = {
                b[i] | (unsigned)(b[i + 1] & 0x03) << 8,
                (unsigned)(b[i + 1] >> 2) | (unsigned)(b[i + 2] & 0x0f) << 6,
                (unsigned)(b[i + 2] >> 4) | (unsigned)(b[i + 3] & 0x3f) << 4,
                (unsigned)(b[i + 3] >> 6) | (unsigned)b[i + 4] << 2,
            };
            for (int j = 0; j < 4; j++) {
                if (c[j] >= 64 && c[j] <= 959) {
                    mid++;
                    if (c[j] <= 447 || c[j] >= 576) band++;
                }
            }
        }
        if (mid < QPQC_KS_MIN || band < QPQC_KS_MIN) return 1;
    }
    return 0;
}

/* FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod q, with zetas
 * 17^BitRev7(i) mod q, ending with the factor 128^-1 = 3303 mod q. */
static void ks_inv_ntt(uint32_t f[QPQC_KS_N]) {
    uint32_t zetas[128];
    for (int i = 0; i < 128; i++) {
        int r = 0;
        for (int b = 0; b < 7; b++) if (i & (1 << b)) r |= 1 << (6 - b);
        uint32_t v = 1;
        for (int e = 0; e < r; e++) v = v * 17 % QPQC_KS_Q;
        zetas[i] = v;
    }
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < QPQC_KS_N; start += 2 * len) {
            uint32_t zeta = zetas[i--];
            for (int j = start; j < start + len; j++) {
                uint32_t t = f[j];
                f[j] = (t + f[j + len]) % QPQC_KS_Q;
                f[j + len] = zeta * ((f[j + len] + QPQC_KS_Q - t) % QPQC_KS_Q) % QPQC_KS_Q;
            }
        }
    }
    for (int j = 0; j < QPQC_KS_N; j++) f[j] = f[j] * 3303 % QPQC_KS_Q;
}

static int ks_weak_t_hat(const uint8_t *t, int k) {
    for (int p = 0; p < k; p++) {
        const uint8_t *b = t + (size_t)p * QPQC_KS_THAT_POLY;
        uint32_t f[QPQC_KS_N];
        int mid = 0;
        for (int i = 0, j = 0; i < QPQC_KS_THAT_POLY; i += 3, j += 2) {
            uint32_t c0 = b[i] | (uint32_t)(b[i + 1] & 0x0f) << 8;
            uint32_t c1 = (uint32_t)(b[i + 1] >> 4) | (uint32_t)b[i + 2] << 4;
            if (c0 >= 208 && c0 <= 3120) mid++;
            if (c1 >= 208 && c1 <= 3120) mid++;
            f[j] = c0 % QPQC_KS_Q;
            f[j + 1] = c1 % QPQC_KS_Q;
        }
        if (mid < QPQC_KS_MIN) return 1;
        ks_inv_ntt(f);
        int n = 0;
        for (int j = 0; j < QPQC_KS_N; j++) {
            int32_t c = (int32_t)f[j];
            if (c > QPQC_KS_Q / 2) c -= QPQC_KS_Q;
            if (c > 208 || c < -208) n++;
        }
        if (n < QPQC_KS_MIN) return 1;
    }
    return 0;
}

/* SHAKE-256 over up to three parts; returns 1 on success. */
static int ks_shake(uint8_t *out, size_t n, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                    const uint8_t *c, size_t cl) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1 &&
             (!al || EVP_DigestUpdate(ctx, a, al) == 1) && (!bl || EVP_DigestUpdate(ctx, b, bl) == 1) &&
             (!cl || EVP_DigestUpdate(ctx, c, cl) == 1) && EVP_DigestFinalXOF(ctx, out, n) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* The key structure probe for an ML-DSA-87 key (2592 bytes) and msg (pure
 * ML-DSA, empty context): c~ = H(mu || w1Encode(0)), z = 0, h = 0, written to
 * sig (QPQC_KS_MLDSA87_SIG_LEN bytes). Not part of the public header; the C
 * test checks its bytes against the shared vectors. Returns 1 on success. */
int qpqc_internal_key_structure_probe_mldsa87(const uint8_t *pk, const uint8_t *msg, size_t msg_len, uint8_t *sig) {
    static const uint8_t ctx0[2] = {0, 0}; /* M' = 0x00 || |ctx| = 0 || M */
    static const uint8_t w1zero[8 * 128] = {0};
    uint8_t tr[64], mu[64];
    if (!ks_shake(tr, 64, pk, 2592, NULL, 0, NULL, 0) ||
        !ks_shake(mu, 64, tr, 64, ctx0, 2, msg, msg_len) ||
        !ks_shake(sig, 64, mu, 64, w1zero, sizeof w1zero, NULL, 0)) return 0;
    /* z = 0 is stored as gamma1 = 2^19 in 20 bits: 00 00 08 00 80 per two
     * coefficients. h = 0: 83 zero bytes. */
    memset(sig + 64, 0, QPQC_KS_MLDSA87_SIG_LEN - 64);
    for (size_t i = 64; i < 64 + 7 * 640; i += 5) { sig[i + 2] = 0x08; sig[i + 4] = 0x80; }
    return 1;
}

/* Whether the key structure probe verifies under pk (liboqs FIPS 204
 * verifier, empty context). A failure to build the probe counts as verifying,
 * so the key is refused rather than judged without the probe. */
static int ks_probe_verifies_mldsa87(const uint8_t *pk) {
    static const size_t probe_len = sizeof QPQC_KS_PROBE - 1;
    uint8_t sig[QPQC_KS_MLDSA87_SIG_LEN];
    if (!qpqc_internal_key_structure_probe_mldsa87(pk, (const uint8_t *)QPQC_KS_PROBE, probe_len, sig)) return 1;
    OQS_SIG *s = OQS_SIG_new("ML-DSA-87");
    if (!s) return 1;
    int ok = OQS_SIG_verify(s, (const uint8_t *)QPQC_KS_PROBE, probe_len, sig, sizeof sig, pk) == OQS_SUCCESS;
    OQS_SIG_free(s);
    return ok;
}

/* Key structure verdict for a canonical algorithm name: 1 weak, 0 not judged
 * or not weak. */
static int ks_is_weak(const char *name, const uint8_t *pk, size_t pk_len) {
    if (!strcmp(name, "ML-DSA-65") && pk_len == 1952) return ks_weak_t1(pk + 32, 6);
    if (!strcmp(name, "ML-DSA-87") && pk_len == 2592) return ks_weak_t1(pk + 32, 8) || ks_probe_verifies_mldsa87(pk);
    if (!strcmp(name, "ML-KEM-1024") && pk_len == 1568) return ks_weak_t_hat(pk, 4);
    return 0;
}

/* validate_encapsulation_key is the single place that decides which ML-KEM
 * encapsulation keys qpqc_mlkem_encapsulate refuses before liboqs sees them:
 * a key of the wrong size, and a key whose t_hat part is all zero (it decodes
 * and passes the FIPS 203 modulus check, but the shared secret encapsulated to
 * it can be computed from the ciphertext alone). An ML-KEM-1024 key that fails
 * the key structure rule is refused too; ML-KEM-512 and ML-KEM-768 keys are not
 * judged by it. liboqs still runs the FIPS 203 modulus check afterwards.
 * Returns 1 if the key may be used. */
static int validate_encapsulation_key(const OQS_KEM *k, const uint8_t *pk, size_t pk_len) {
    if (pk_len != k->length_public_key || pk_len <= QPQC_MLKEM_RHO_LEN) return 0;
    uint8_t acc = 0;
    for (size_t i = 0; i < pk_len - QPQC_MLKEM_RHO_LEN; i++) acc |= pk[i];
    if (acc == 0) return 0;
    return !ks_is_weak(k->method_name, pk, pk_len);
}

int qpqc_is_weak_public_key(const char *alg, const uint8_t *pk, size_t pk_len) {
    if (!alg || !in_ok(pk, pk_len)) return QPQC_ERR;
    const char *name = qpqc_lookup(alg, qpqc_sig_algs, sizeof qpqc_sig_algs / sizeof qpqc_sig_algs[0]);
    if (!name) name = qpqc_lookup(alg, qpqc_kem_algs, sizeof qpqc_kem_algs / sizeof qpqc_kem_algs[0]);
    if (!name) return QPQC_ERR;
    return ks_is_weak(name, pk, pk_len);
}

typedef void (*qpqc_rng_fn)(uint8_t *, size_t);
static _Atomic(qpqc_rng_fn) qpqc_upstream_rng = NULL;
static _Thread_local int qpqc_zero_mode = 0;
static _Thread_local unsigned long qpqc_dispatch_calls = 0;
static pthread_once_t qpqc_dispatch_once = PTHREAD_ONCE_INIT;

static void qpqc_default_rng(uint8_t *out, size_t n) {
    while (n > 0) {
        int chunk = n > (size_t)INT_MAX ? INT_MAX : (int)n;
        /* Never hand liboqs anything but real randomness. */
        if (RAND_bytes(out, chunk) != 1) abort();
        out += chunk; n -= (size_t)chunk;
    }
}

static void qpqc_rng_dispatch(uint8_t *out, size_t n) {
    qpqc_dispatch_calls++;
    if (qpqc_zero_mode) { memset(out, 0, n); return; }
    qpqc_rng_fn up = atomic_load(&qpqc_upstream_rng);
    (up ? up : qpqc_default_rng)(out, n);
}

static void qpqc_install_dispatch(void) { OQS_randombytes_custom_algorithm(qpqc_rng_dispatch); }

int qpqc_set_rng(void (*cb)(uint8_t *out, size_t n)) {
    atomic_store(&qpqc_upstream_rng, cb);
    pthread_once(&qpqc_dispatch_once, qpqc_install_dispatch);
    /* An explicit registration also re-claims the slot if something replaced it. */
    OQS_randombytes_custom_algorithm(qpqc_rng_dispatch);
    return QPQC_OK;
}

int qpqc_mldsa_keygen(const char *alg, uint8_t **pk, size_t *pk_len, uint8_t **sk, size_t *sk_len) {
    if (!alg || !pk || !pk_len || !sk || !sk_len) return QPQC_ERR;
    *pk = NULL; *sk = NULL;
    OQS_SIG *s = qpqc_sig_new(alg);
    if (!s) return QPQC_ERR;
    *pk = malloc(s->length_public_key);
    *sk = malloc(s->length_secret_key);
    if (!*pk || !*sk) { free(*pk); free(*sk); *pk = NULL; *sk = NULL; OQS_SIG_free(s); return QPQC_ERR; }
    pthread_mutex_lock(&qpqc_rng_lock);
    int rc = (OQS_SIG_keypair(s, *pk, *sk) == OQS_SUCCESS) ? QPQC_OK : QPQC_ERR;
    pthread_mutex_unlock(&qpqc_rng_lock);
    *pk_len = s->length_public_key; *sk_len = s->length_secret_key;
    OQS_SIG_free(s);
    return rc;
}

/* liboqs's ML-DSA signs hedged: it draws the 32-byte FIPS-204 `rnd` from
 * OQS_randombytes. This binding signs DETERMINISTICALLY by default (rnd = 32
 * zero bytes) so the same transaction always gets the same signature and tx
 * hash, and every binding matches the shared /vectors. The chain accepts any
 * valid FIPS-204 signature, hedged or deterministic.
 *
 * Zero mode is set only on the calling thread, through the dispatcher above.
 * ML-DSA signing always draws rnd, so if the dispatcher did not run during the
 * sign, the RNG slot was replaced after install and the signature is not the
 * deterministic one: it is discarded and QPQC_ERR_RNG_REPLACED returned. */
int qpqc_mldsa_sign(const char *alg, const uint8_t *sk, size_t sk_len,
                    const uint8_t *msg, size_t msg_len, uint8_t **sig, size_t *sig_len) {
    if (!alg || !sk || !in_ok(msg, msg_len) || !sig || !sig_len) return QPQC_ERR;
    OQS_SIG *s = qpqc_sig_new(alg);
    if (!s) return QPQC_ERR;
    if (sk_len != s->length_secret_key) { OQS_SIG_free(s); return QPQC_ERR; }
    *sig = malloc(s->length_signature);
    if (!*sig) { OQS_SIG_free(s); return QPQC_ERR; }
    pthread_once(&qpqc_dispatch_once, qpqc_install_dispatch);
    pthread_mutex_lock(&qpqc_rng_lock);
    unsigned long calls = qpqc_dispatch_calls;
    qpqc_zero_mode = 1;
    int rc = (OQS_SIG_sign(s, *sig, sig_len, msg, msg_len, sk) == OQS_SUCCESS) ? QPQC_OK : QPQC_ERR;
    qpqc_zero_mode = 0;
    int replaced = (qpqc_dispatch_calls == calls);
    pthread_mutex_unlock(&qpqc_rng_lock);
    if (rc == QPQC_OK && replaced) {
        qpqc_free(*sig, s->length_signature);
        *sig = NULL; *sig_len = 0;
        rc = QPQC_ERR_RNG_REPLACED;
    }
    OQS_SIG_free(s);
    return rc;
}

/* Randomized (hedged) signing per FIPS-204, drawing rnd from the current RNG.
 * Opt-in; the chain accepts it like a deterministic signature. */
int qpqc_mldsa_sign_hedged(const char *alg, const uint8_t *sk, size_t sk_len,
                           const uint8_t *msg, size_t msg_len, uint8_t **sig, size_t *sig_len) {
    if (!alg || !sk || !in_ok(msg, msg_len) || !sig || !sig_len) return QPQC_ERR;
    OQS_SIG *s = qpqc_sig_new(alg);
    if (!s) return QPQC_ERR;
    if (sk_len != s->length_secret_key) { OQS_SIG_free(s); return QPQC_ERR; }
    *sig = malloc(s->length_signature);
    if (!*sig) { OQS_SIG_free(s); return QPQC_ERR; }
    pthread_mutex_lock(&qpqc_rng_lock);
    int rc = (OQS_SIG_sign(s, *sig, sig_len, msg, msg_len, sk) == OQS_SUCCESS) ? QPQC_OK : QPQC_ERR;
    pthread_mutex_unlock(&qpqc_rng_lock);
    OQS_SIG_free(s);
    return rc;
}

/* Size of rho, the public-matrix seed at the start of an ML-DSA public key (all
 * levels). The rest of the key is t1. */
#define QPQC_MLDSA_RHO_LEN 32

/* The single place that decides which ML-DSA public keys are degenerate: the
 * level's exact size with every byte after rho zero. Mirrors the Go binding's
 * IsDegeneratePublicKey. */
static int mldsa_degenerate(const OQS_SIG *s, const uint8_t *pk, size_t pk_len) {
    if (pk_len != s->length_public_key || pk_len <= QPQC_MLDSA_RHO_LEN) return 0;
    for (size_t i = QPQC_MLDSA_RHO_LEN; i < pk_len; i++) {
        if (pk[i] != 0) return 0;
    }
    return 1;
}

int qpqc_mldsa_is_degenerate_public_key(const char *alg, const uint8_t *pk, size_t pk_len) {
    if (!alg || !pk) return QPQC_ERR;
    OQS_SIG *s = qpqc_sig_new(alg);
    if (!s) return QPQC_ERR;
    int r = mldsa_degenerate(s, pk, pk_len);
    OQS_SIG_free(s);
    return r;
}

int qpqc_mldsa_verify(const char *alg, const uint8_t *pk, size_t pk_len,
                      const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len) {
    if (!alg || !pk || !in_ok(msg, msg_len) || !in_ok(sig, sig_len)) return QPQC_ERR;
    OQS_SIG *s = qpqc_sig_new(alg);
    if (!s) return QPQC_ERR;
    if (pk_len != s->length_public_key) { OQS_SIG_free(s); return QPQC_ERR; }
    if (mldsa_degenerate(s, pk, pk_len)) { OQS_SIG_free(s); return 0; }
    OQS_STATUS st = OQS_SIG_verify(s, msg, msg_len, sig, sig_len, pk);
    OQS_SIG_free(s);
    return st == OQS_SUCCESS ? 1 : 0;
}

int qpqc_mlkem_decapsulate(const char *alg, const uint8_t *sk, size_t sk_len,
                           const uint8_t *ct, size_t ct_len, uint8_t *ss_out, size_t *ss_len) {
    if (!alg || !sk || !ct || !ss_out || !ss_len) return QPQC_ERR;
    OQS_KEM *k = qpqc_kem_new(alg);
    if (!k) return QPQC_ERR;
    if (sk_len != k->length_secret_key || ct_len != k->length_ciphertext) { OQS_KEM_free(k); return QPQC_ERR; }
    int rc = (OQS_KEM_decaps(k, ss_out, ct, sk) == OQS_SUCCESS) ? QPQC_OK : QPQC_ERR;
    *ss_len = k->length_shared_secret;
    OQS_KEM_free(k);
    return rc;
}

int qpqc_mlkem_encapsulate(const char *alg, const uint8_t *pk, size_t pk_len,
                           uint8_t **ct, size_t *ct_len, uint8_t *ss_out, size_t *ss_len) {
    if (!alg || !pk || !ct || !ct_len || !ss_out || !ss_len) return QPQC_ERR;
    *ct = NULL;
    OQS_KEM *k = qpqc_kem_new(alg);
    if (!k) return QPQC_ERR;
    if (!validate_encapsulation_key(k, pk, pk_len)) { OQS_KEM_free(k); return QPQC_ERR; }
    *ct = malloc(k->length_ciphertext);
    if (!*ct) { OQS_KEM_free(k); return QPQC_ERR; }
    pthread_mutex_lock(&qpqc_rng_lock);
    int rc = (OQS_KEM_encaps(k, *ct, ss_out, pk) == OQS_SUCCESS) ? QPQC_OK : QPQC_ERR;
    pthread_mutex_unlock(&qpqc_rng_lock);
    if (rc != QPQC_OK) { qpqc_free(*ct, k->length_ciphertext); *ct = NULL; }
    *ct_len = k->length_ciphertext; *ss_len = k->length_shared_secret;
    OQS_KEM_free(k);
    return rc;
}

void qpqc_shake256(const uint8_t *data, size_t data_len, uint8_t *out, size_t out_len) {
    /* SHAKE-256 (FIPS-202) via OpenSSL's XOF interface. The function returns
     * nothing, so a NULL output writes nothing, and a NULL input with a
     * non-zero length (or an OpenSSL failure) leaves the output zeroed rather
     * than a digest of memory nobody passed. */
    if (!out || out_len == 0) return;
    if (!in_ok(data, data_len)) { memset(out, 0, out_len); return; }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { memset(out, 0, out_len); return; }
    if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1 ||
        (data_len && EVP_DigestUpdate(ctx, data, data_len) != 1) ||
        EVP_DigestFinalXOF(ctx, out, out_len) != 1) memset(out, 0, out_len);
    EVP_MD_CTX_free(ctx);
}

void qpqc_pubkey_hash(const uint8_t *pk, size_t pk_len, uint8_t *out, size_t out_len) {
    qpqc_shake256(pk, pk_len, out, out_len);
}

static void be32(uint8_t *o, uint32_t n) { o[0]=n>>24; o[1]=n>>16; o[2]=n>>8; o[3]=n; }

static void be64(uint8_t *o, uint64_t n) { for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)n; n >>= 8; } }

const char *const qpqc_sign_bytes_v2_upgrades[QPQC_SIGN_BYTES_V2_UPGRADE_COUNT] = {"v3.2.0", "v3.1.98"};

int qpqc_sign_bytes_version_for(const char *chain_id, int64_t v2_applied_height) {
    if (v2_applied_height > 0 || !chain_id) return QPQC_SIGN_BYTES_V2;
    if (!strcmp(chain_id, "qorechain-vladi") || !strcmp(chain_id, "qorechain-diana")) return QPQC_SIGN_BYTES_V1;
    return QPQC_SIGN_BYTES_V2;
}

int qpqc_sign_bytes_version_for_applied(const char *chain_id, const char *const *names,
                                        const int64_t *heights, size_t n) {
    int64_t best = 0;
    if (names && heights) {
        for (size_t i = 0; i < n; i++) {
            if (!names[i]) continue;
            for (size_t k = 0; k < QPQC_SIGN_BYTES_V2_UPGRADE_COUNT; k++) {
                if (!strcmp(names[i], qpqc_sign_bytes_v2_upgrades[k]) && heights[i] > best) best = heights[i];
            }
        }
    }
    return qpqc_sign_bytes_version_for(chain_id, best);
}

/* add_len adds b to *acc and refuses a sum that does not fit in size_t. */
static int add_len(size_t *acc, size_t b) {
    if (b > SIZE_MAX - *acc) return 0;
    *acc += b;
    return 1;
}

/* Each part is written behind a 4-byte big-endian length, as the chain does: a part longer than
 * UINT32_MAX cannot be encoded and is refused instead of being truncated. */
static int fits_u32(size_t n) { return (uint64_t)n <= UINT32_MAX; }

int qpqc_hybrid_sign_bytes_v1(const uint8_t *b0, size_t b0_len, const uint8_t *auth, size_t auth_len,
                              uint8_t **out, size_t *out_len) {
    if (!out || !out_len) return QPQC_ERR;
    if ((b0_len && !b0) || (auth_len && !auth)) return QPQC_ERR;
    if (!fits_u32(b0_len) || !fits_u32(auth_len)) return QPQC_ERR;
    size_t total = 8;
    if (!add_len(&total, b0_len) || !add_len(&total, auth_len)) return QPQC_ERR;
    uint8_t *buf = malloc(total ? total : 1);
    if (!buf) return QPQC_ERR;
    be32(buf, (uint32_t)b0_len); if (b0_len) memcpy(buf + 4, b0, b0_len);
    be32(buf + 4 + b0_len, (uint32_t)auth_len); if (auth_len) memcpy(buf + 8 + b0_len, auth, auth_len);
    *out = buf; *out_len = total;
    return QPQC_OK;
}

int qpqc_hybrid_sign_bytes_v2(const char *chain_id, size_t chain_id_len,
                              const uint8_t *b0, size_t b0_len, const uint8_t *auth, size_t auth_len,
                              uint8_t **out, size_t *out_len) {
    if (!chain_id || chain_id_len == 0 || !out || !out_len) return QPQC_ERR;
    if ((b0_len && !b0) || (auth_len && !auth)) return QPQC_ERR;
    if (!fits_u32(b0_len) || !fits_u32(auth_len)) return QPQC_ERR;
    const size_t dl = sizeof(QPQC_HYBRID_SIGN_BYTES_DOMAIN) - 1;
    size_t total = dl + 16;
    if (!add_len(&total, chain_id_len) || !add_len(&total, b0_len) || !add_len(&total, auth_len)) return QPQC_ERR;
    uint8_t *buf = malloc(total);
    if (!buf) return QPQC_ERR;
    size_t o = 0;
    memcpy(buf, QPQC_HYBRID_SIGN_BYTES_DOMAIN, dl); o += dl;
    be64(buf + o, (uint64_t)chain_id_len); o += 8;
    if (chain_id_len) memcpy(buf + o, chain_id, chain_id_len);
    o += chain_id_len;
    be32(buf + o, (uint32_t)b0_len); o += 4;
    if (b0_len) memcpy(buf + o, b0, b0_len);
    o += b0_len;
    be32(buf + o, (uint32_t)auth_len); o += 4;
    if (auth_len) memcpy(buf + o, auth, auth_len);
    *out = buf; *out_len = total;
    return QPQC_OK;
}

int qpqc_hybrid_sign_bytes(int version, const char *chain_id, size_t chain_id_len,
                           const uint8_t *b0, size_t b0_len, const uint8_t *auth, size_t auth_len,
                           uint8_t **out, size_t *out_len) {
    if (version == QPQC_SIGN_BYTES_V1) return qpqc_hybrid_sign_bytes_v1(b0, b0_len, auth, auth_len, out, out_len);
    if (version == QPQC_SIGN_BYTES_V2)
        return qpqc_hybrid_sign_bytes_v2(chain_id, chain_id_len, b0, b0_len, auth, auth_len, out, out_len);
    return QPQC_ERR;
}

void qpqc_free(uint8_t *buf, size_t len) { if (buf) { OQS_MEM_cleanse(buf, len); free(buf); } }
