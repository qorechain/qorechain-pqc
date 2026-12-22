/* test_inputs.c: algorithm-name allowlist, shared-secret buffer size and
 * encapsulation-key checks of the C binding. */
#include "qorechain_pqc.h"
#include <oqs/oqs.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define EXPECT(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL %s\n", msg); failures++; } } while (0)

static const char *const SIG_OK[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ml-dsa-87"};
static const char *const KEM_OK[] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ml-kem-1024"};
/* Names liboqs knows (or might know) but this binding does not support. */
static const char *const SIG_BAD[] = {"ML-KEM-1024", "Falcon-512", "SPHINCS+-SHA2-128f-simple",
                                      "SLH_DSA_PURE_SHA2_128S", "Dilithium5", "ML-DSA-87 ", "", "ML-DSA"};
static const char *const KEM_BAD[] = {"ML-DSA-87", "HQC-256", "FrodoKEM-976-AES", "Kyber1024",
                                      "Classic-McEliece-348864", "BIKE-L1", "ML-KEM-1024 ", ""};
#define N(a) (sizeof(a) / sizeof((a)[0]))

int main(void) {
    uint8_t *pk = NULL, *sk = NULL, *sig = NULL, *ct = NULL;
    size_t pkl = 0, skl = 0, sigl = 0, ctl = 0, ssl = 0;
    uint8_t ss[32 + 16], ss2[32 + 16];
    const uint8_t msg[] = "message";

    /* Supported levels work end to end. */
    for (size_t i = 0; i < N(SIG_OK); i++) {
        int ok = qpqc_mldsa_keygen(SIG_OK[i], &pk, &pkl, &sk, &skl) == QPQC_OK &&
                 qpqc_mldsa_sign(SIG_OK[i], sk, skl, msg, sizeof msg, &sig, &sigl) == QPQC_OK &&
                 qpqc_mldsa_verify(SIG_OK[i], pk, pkl, msg, sizeof msg, sig, sigl) == 1;
        EXPECT(ok, SIG_OK[i]);
        qpqc_free(sig, sigl); sig = NULL;
        EXPECT(qpqc_mldsa_sign_hedged(SIG_OK[i], sk, skl, msg, sizeof msg, &sig, &sigl) == QPQC_OK, "hedged sign");
        qpqc_free(sig, sigl); sig = NULL;
        qpqc_free(pk, pkl); qpqc_free(sk, skl); pk = sk = NULL;
    }
    for (size_t i = 0; i < N(KEM_OK); i++) {
        /* This binding has no ML-KEM keygen: make the key pair with liboqs. */
        OQS_KEM *k = OQS_KEM_new(KEM_OK[i]);
        if (!k) { EXPECT(0, KEM_OK[i]); continue; }
        size_t rpkl = k->length_public_key, rskl = k->length_secret_key;
        uint8_t *rpk = malloc(rpkl), *rsk = malloc(rskl);
        int ok = rpk && rsk && OQS_KEM_keypair(k, rpk, rsk) == OQS_SUCCESS &&
                 qpqc_mlkem_encapsulate(KEM_OK[i], rpk, rpkl, &ct, &ctl, ss, &ssl) == QPQC_OK && ssl == 32 &&
                 qpqc_mlkem_decapsulate(KEM_OK[i], rsk, rskl, ct, ctl, ss2, &ssl) == QPQC_OK && ssl == 32 &&
                 memcmp(ss, ss2, 32) == 0;
        EXPECT(ok, KEM_OK[i]);
        qpqc_free(ct, ctl); ct = NULL;
        qpqc_free(rpk, rpkl); qpqc_free(rsk, rskl);
        OQS_KEM_free(k);
    }

    /* Unsupported algorithm names are refused by every entry point, before
     * anything is allocated or written. */
    static uint8_t big[16384];
    for (size_t i = 0; i < N(SIG_BAD); i++) {
        pk = sk = sig = (uint8_t *)1;
        EXPECT(qpqc_mldsa_keygen(SIG_BAD[i], &pk, &pkl, &sk, &skl) == QPQC_ERR && !pk && !sk, SIG_BAD[i]);
        EXPECT(qpqc_mldsa_sign(SIG_BAD[i], big, 4896, msg, sizeof msg, &sig, &sigl) == QPQC_ERR, SIG_BAD[i]);
        EXPECT(qpqc_mldsa_sign_hedged(SIG_BAD[i], big, 4896, msg, sizeof msg, &sig, &sigl) == QPQC_ERR, SIG_BAD[i]);
        EXPECT(qpqc_mldsa_verify(SIG_BAD[i], big, 2592, msg, sizeof msg, big, 4627) < 0, SIG_BAD[i]);
        pk = sk = sig = NULL;
    }
    for (size_t i = 0; i < N(KEM_BAD); i++) {
        memset(ss, 0xA5, sizeof ss);
        ct = (uint8_t *)1;
        EXPECT(qpqc_mlkem_encapsulate(KEM_BAD[i], big, 1568, &ct, &ctl, ss, &ssl) == QPQC_ERR && !ct, KEM_BAD[i]);
        EXPECT(qpqc_mlkem_decapsulate(KEM_BAD[i], big, 3168, big, 1568, ss, &ssl) == QPQC_ERR, KEM_BAD[i]);
        for (size_t j = 0; j < sizeof ss; j++) if (ss[j] != 0xA5) { EXPECT(0, "ss buffer written"); break; }
    }

    /* Encapsulation keys: ByteEncode12(t_hat) || rho. A key whose t_hat part is
     * all zero is refused; a key with one non-zero coefficient is accepted at
     * ML-KEM-512 / 768; a key with a coefficient >= q is still refused by the
     * modulus check. */
    static const struct { const char *alg; size_t len; } KEMS[] = {
        {"ML-KEM-512", 800}, {"ML-KEM-768", 1184}, {"ML-KEM-1024", 1568}};
    for (size_t i = 0; i < N(KEMS); i++) {
        uint8_t ek[1568];
        memset(ek, 0, sizeof ek);
        for (size_t j = KEMS[i].len - 32; j < KEMS[i].len; j++) ek[j] = (uint8_t)j;
        memset(ss, 0xA5, sizeof ss);
        ct = (uint8_t *)1;
        EXPECT(qpqc_mlkem_encapsulate(KEMS[i].alg, ek, KEMS[i].len, &ct, &ctl, ss, &ssl) == QPQC_ERR && !ct,
               "zero t_hat key accepted");
        for (size_t j = 0; j < sizeof ss; j++) if (ss[j] != 0xA5) { EXPECT(0, "ss written for zero t_hat key"); break; }
        memset(ek, 0, sizeof ek);
        EXPECT(qpqc_mlkem_encapsulate(KEMS[i].alg, ek, KEMS[i].len, &ct, &ctl, ss, &ssl) == QPQC_ERR,
               "all-zero key accepted");
        /* One non-zero coefficient: accepted at ML-KEM-512 / 768, refused at
         * ML-KEM-1024 by the key structure rule (test_keystructure.c). */
        ek[0] = 1;
        ct = NULL;
        int is1024 = KEMS[i].len == 1568;
        EXPECT((qpqc_mlkem_encapsulate(KEMS[i].alg, ek, KEMS[i].len, &ct, &ctl, ss, &ssl) == QPQC_OK) == !is1024,
               "key with one non-zero t_hat coefficient");
        qpqc_free(ct, ctl); ct = NULL;
        /* An honest key with its first coefficient set to 4095 >= q: the key
         * structure rule passes it, the FIPS 203 modulus check does not. */
        OQS_KEM *kk = OQS_KEM_new(KEMS[i].alg);
        uint8_t *hsk = kk ? malloc(kk->length_secret_key) : NULL;
        EXPECT(kk && hsk && OQS_KEM_keypair(kk, ek, hsk) == OQS_SUCCESS, "keypair");
        free(hsk); OQS_KEM_free(kk);
        ek[0] = 0xff; ek[1] |= 0x0f;
        EXPECT(qpqc_is_weak_public_key(KEMS[i].alg, ek, KEMS[i].len) == 0, "modulus test key fails the rule");
        EXPECT(qpqc_mlkem_encapsulate(KEMS[i].alg, ek, KEMS[i].len, &ct, &ctl, ss, &ssl) == QPQC_ERR,
               "key with an unreduced coefficient accepted");
        qpqc_free(ct, ctl); ct = NULL;
    }

    if (failures) { printf("C input checks: %d failure(s)\n", failures); return 1; }
    printf("C input checks: passed\n");
    return 0;
}
