/* test_rng.c - Deterministic signing must not leak the zero RNG
 * to other threads or other liboqs users, must not discard an app RNG, and must
 * report a replaced liboqs RNG instead of signing with it. */
#include "qorechain_pqc.h"
#include <oqs/oqs.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALG "ML-DSA-44"
#define ITERS 3000

static int failures = 0;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL %s\n", m); failures++; } } while (0)

static atomic_ulong counted;
/* Stand-in for an app RNG (HSM, DRBG): counts its calls. Not for real use. */
static void app_rng(uint8_t *out, size_t n) {
    atomic_fetch_add(&counted, 1);
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(rand() ^ (int)i ^ 0x5a);
}
static void zero_rng(uint8_t *out, size_t n) { memset(out, 0, n); }
static void other_rng(uint8_t *out, size_t n) { for (size_t i = 0; i < n; i++) out[i] = 0x42; }

static int all_zero(const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) if (b[i]) return 0; return 1; }

static uint8_t *g_sk; static size_t g_skl;
static uint8_t *zero_pk; static size_t zero_pkl;
static atomic_int signing_done;
static atomic_int sign_errors;

static void *signer(void *arg) {
    (void)arg;
    const uint8_t msg[] = "deterministic under load";
    uint8_t *first = NULL; size_t fl = 0;
    for (int i = 0; i < ITERS; i++) {
        uint8_t *sig = NULL; size_t sl = 0;
        if (qpqc_mldsa_sign(ALG, g_sk, g_skl, msg, sizeof msg, &sig, &sl) != QPQC_OK) { atomic_fetch_add(&sign_errors, 1); continue; }
        if (!first) { first = sig; fl = sl; continue; }
        if (sl != fl || memcmp(sig, first, sl)) atomic_fetch_add(&sign_errors, 1);
        qpqc_free(sig, sl);
    }
    qpqc_free(first, fl);
    atomic_store(&signing_done, 1);
    return NULL;
}

int main(void) {
    uint8_t *pk, *sk; size_t pkl, skl;

    /* Reference: the key a zero RNG would produce. */
    qpqc_set_rng(zero_rng);
    CHECK(qpqc_mldsa_keygen(ALG, &zero_pk, &zero_pkl, &sk, &skl) == QPQC_OK, "zero keygen");
    qpqc_free(sk, skl);
    qpqc_set_rng(NULL);

    CHECK(qpqc_mldsa_keygen(ALG, &pk, &pkl, &g_sk, &g_skl) == QPQC_OK, "keygen");

    /* 1) Other threads, through liboqs directly and through the binding, never
     *    draw zeros while deterministic signing runs. */
    pthread_t t;
    pthread_create(&t, NULL, signer, NULL);
    unsigned long draws = 0, zero_draws = 0, keys = 0, zero_keys = 0, kems = 0;
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-512");
    uint8_t *kpk = malloc(kem->length_public_key), *ksk = malloc(kem->length_secret_key);
    uint8_t *ct = malloc(kem->length_ciphertext), ss[64], ss0[64];
    OQS_KEM_keypair(kem, kpk, ksk);
    while (!atomic_load(&signing_done)) {
        uint8_t buf[32];
        OQS_randombytes(buf, sizeof buf); draws++;
        if (all_zero(buf, sizeof buf)) zero_draws++;
        if ((draws & 1023) == 0) {
            uint8_t *p, *s; size_t pl, sl;
            if (qpqc_mldsa_keygen(ALG, &p, &pl, &s, &sl) == QPQC_OK) {
                keys++;
                if (pl == zero_pkl && !memcmp(p, zero_pk, pl)) zero_keys++;
                qpqc_free(p, pl); qpqc_free(s, sl);
            }
            OQS_KEM_encaps(kem, ct, ss, kpk); kems++;
            memcpy(ss0, ss, kem->length_shared_secret);
            OQS_KEM_encaps(kem, ct, ss, kpk);
            if (!memcmp(ss0, ss, kem->length_shared_secret)) zero_keys++;
        }
    }
    pthread_join(t, NULL);
    printf("concurrent: %lu direct draws, %lu binding keygens, %lu direct encaps during %d signs\n",
           draws, keys, kems, ITERS);
    CHECK(draws > 0 && keys > 0, "concurrency loop did not overlap signing");
    CHECK(zero_draws == 0, "another thread drew zeros from OQS_randombytes");
    CHECK(zero_keys == 0, "another thread produced a zero-RNG key or repeated KEM secret");
    CHECK(atomic_load(&sign_errors) == 0, "deterministic sign failed or varied under load");
    free(kpk); free(ksk); free(ct); OQS_KEM_free(kem);

    /* 2) An app RNG registered with the binding survives deterministic signing. */
    qpqc_set_rng(app_rng);
    atomic_store(&counted, 0);
    uint8_t *sig = NULL; size_t sl = 0;
    const uint8_t m[] = "msg";
    CHECK(qpqc_mldsa_sign(ALG, g_sk, g_skl, m, sizeof m, &sig, &sl) == QPQC_OK, "sign with app rng");
    CHECK(atomic_load(&counted) == 0, "deterministic sign drew from the app RNG");
    qpqc_free(sig, sl); sig = NULL;
    uint8_t *p2, *s2; size_t p2l, s2l;
    CHECK(qpqc_mldsa_keygen(ALG, &p2, &p2l, &s2, &s2l) == QPQC_OK, "keygen after sign");
    CHECK(atomic_load(&counted) > 0, "app RNG was discarded after deterministic sign");
    qpqc_free(p2, p2l); qpqc_free(s2, s2l);
    qpqc_set_rng(NULL);

    /* 3) A liboqs RNG replaced behind the binding's back is reported. */
    OQS_randombytes_custom_algorithm(other_rng);
    CHECK(qpqc_mldsa_sign(ALG, g_sk, g_skl, m, sizeof m, &sig, &sl) == QPQC_ERR_RNG_REPLACED && sig == NULL,
          "replaced RNG not reported");
    OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);
    CHECK(qpqc_mldsa_sign(ALG, g_sk, g_skl, m, sizeof m, &sig, &sl) == QPQC_ERR_RNG_REPLACED,
          "system RNG switch not reported");
    qpqc_set_rng(NULL); /* re-claims the slot */
    uint8_t *d1 = NULL, *d2 = NULL; size_t d1l = 0, d2l = 0;
    CHECK(qpqc_mldsa_sign(ALG, g_sk, g_skl, m, sizeof m, &d1, &d1l) == QPQC_OK &&
          qpqc_mldsa_sign(ALG, g_sk, g_skl, m, sizeof m, &d2, &d2l) == QPQC_OK &&
          d1l == d2l && !memcmp(d1, d2, d1l), "deterministic after re-registering");

    /* 4) Hedged signatures verify and differ. */
    uint8_t *h1 = NULL, *h2 = NULL; size_t h1l = 0, h2l = 0;
    CHECK(qpqc_mldsa_sign_hedged(ALG, g_sk, g_skl, m, sizeof m, &h1, &h1l) == QPQC_OK &&
          qpqc_mldsa_sign_hedged(ALG, g_sk, g_skl, m, sizeof m, &h2, &h2l) == QPQC_OK, "hedged sign");
    CHECK(h1l == h2l && memcmp(h1, h2, h1l) != 0, "hedged signatures identical");
    CHECK(qpqc_mldsa_verify(ALG, pk, pkl, m, sizeof m, h1, h1l) == 1 &&
          qpqc_mldsa_verify(ALG, pk, pkl, m, sizeof m, h2, h2l) == 1 &&
          qpqc_mldsa_verify(ALG, pk, pkl, m, sizeof m, d1, d1l) == 1, "verify");
    CHECK(memcmp(h1, d1, d1l) != 0, "hedged equals deterministic");
    qpqc_free(h1, h1l); qpqc_free(h2, h2l); qpqc_free(d1, d1l); qpqc_free(d2, d2l);

    qpqc_free(pk, pkl); qpqc_free(g_sk, g_skl); qpqc_free(zero_pk, zero_pkl);
    printf("C/liboqs RNG isolation: %s\n", failures ? "FAILED" : "passed");
    return failures ? 1 : 0;
}
