/* test_keystructure.c: the key structure rule (version 2) of the C binding
 * against ../vectors/key-structure-v2.flat.txt (derived from
 * key-structure-v2.json; verdicts computed by the chain): the verdict of
 * qpqc_is_weak_public_key, the key structure probe bytes and result for
 * ML-DSA-87, and qpqc_mlkem_encapsulate refusing what the rule refuses
 * (ML-KEM-1024). Also the scope of the rule and its argument checks. */
#include "qorechain_pqc.h"
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Internal to the library (not in the public header). */
int qpqc_internal_key_structure_probe_mldsa87(const uint8_t *pk, const uint8_t *msg, size_t msg_len, uint8_t *sig);

#define SIG87 4627
static const char PROBE[] = "qorechain pqc key structure probe v2";

static int failures = 0, checks = 0;
#define EXPECT(cond, what, name) do { checks++; if (!(cond)) { fprintf(stderr, "FAIL %s: %s\n", name, what); failures++; } } while (0)

static size_t unhex(const char *h, uint8_t *o, size_t cap) {
    size_t n = strlen(h) / 2;
    if (n > cap) return (size_t)-1;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; }
    return n;
}

static void hex(const uint8_t *b, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

static void t1_all_512(uint8_t *pk, size_t len) {
    static const uint8_t g[5] = {0x00, 0x02, 0x08, 0x20, 0x80};
    memset(pk, 0, 32);
    for (size_t i = 32; i < len; i++) pk[i] = g[(i - 32) % 5];
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "../vectors/key-structure-v2.flat.txt";
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); return 2; }
    static char line[16384], kind[16], alg[32], weak[4], probe[4], sha[80], pkh[8192];
    static uint8_t pk[4096], sig[SIG87];
    uint8_t ss[QPQC_MLKEM_SHARED_SECRET_LEN];
    int vectors = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '\n' || line[0] == '#') continue;
        int off = 0;
        if (sscanf(line, "%15s %31s %3s %3s %79s %8191s %n", kind, alg, weak, probe, sha, pkh, &off) != 6 ||
            strcmp(kind, "keystruct")) {
            fprintf(stderr, "bad line: %.60s\n", line); failures++; continue;
        }
        char *name = line + off;
        name[strcspn(name, "\n")] = 0;
        size_t pkl = unhex(pkh, pk, sizeof pk);
        int want = weak[0] == '1';
        EXPECT(qpqc_is_weak_public_key(alg, pk, pkl) == want, "verdict", name);
        if (!strcmp(alg, "ML-KEM-1024")) {
            uint8_t *ct = NULL; size_t ctl = 0, ssl = 0;
            int rc = qpqc_mlkem_encapsulate(alg, pk, pkl, &ct, &ctl, ss, &ssl);
            EXPECT((rc == QPQC_OK) == !want, "encapsulate", name);
            qpqc_free(ct, ctl);
        }
        if (!strcmp(alg, "ML-DSA-87")) {
            uint8_t h[32]; unsigned hl = 0; char hh[65];
            EXPECT(qpqc_internal_key_structure_probe_mldsa87(pk, (const uint8_t *)PROBE, strlen(PROBE), sig), "build probe", name);
            EVP_Digest(sig, sizeof sig, h, &hl, EVP_sha256(), NULL);
            hex(h, 32, hh);
            EXPECT(hl == 32 && !strcmp(hh, sha), "probe bytes", name);
            int verifies = qpqc_mldsa_verify(alg, pk, pkl, (const uint8_t *)PROBE, strlen(PROBE), sig, sizeof sig) == 1;
            /* verify also refuses a degenerate (all-zero t1) key since 0.2.5, whatever
             * a plain FIPS 204 verifier says about the probe. */
            int degenerate = qpqc_mldsa_is_degenerate_public_key(alg, pk, pkl) == 1;
            EXPECT(verifies == (probe[0] == '1' && !degenerate), "probe result", name);
        }
        vectors++;
    }
    fclose(f);
    EXPECT(vectors > 0, "vectors read", path);

    /* Scope: only ML-DSA-65, ML-DSA-87 and ML-KEM-1024 keys of the exact size;
     * names are matched as by every other entry point. */
    static uint8_t k[2592];
    t1_all_512(k, 2592);
    EXPECT(qpqc_is_weak_public_key("ML-DSA-87", k, 2592) == 1, "t1 all 512", "ML-DSA-87");
    EXPECT(qpqc_is_weak_public_key("ml-dsa-87", k, 2592) == 1, "t1 all 512", "ml-dsa-87");
    EXPECT(qpqc_is_weak_public_key("ML-DSA-87", k, 2591) == 0, "other length", "ML-DSA-87");
    t1_all_512(k, 1952);
    EXPECT(qpqc_is_weak_public_key("ML-DSA-65", k, 1952) == 1, "t1 all 512", "ML-DSA-65");
    t1_all_512(k, 1312);
    EXPECT(qpqc_is_weak_public_key("ML-DSA-44", k, 1312) == 0, "not judged", "ML-DSA-44");
    memset(k, 0, sizeof k);
    k[0] = 1;
    EXPECT(qpqc_is_weak_public_key("ML-KEM-768", k, 1184) == 0, "not judged", "ML-KEM-768");
    EXPECT(qpqc_is_weak_public_key("ML-KEM-1024", k, 1568) == 1, "sparse key", "ML-KEM-1024");
    EXPECT(qpqc_is_weak_public_key("Falcon-512", k, 897) == QPQC_ERR, "unsupported name", "Falcon-512");
    EXPECT(qpqc_is_weak_public_key(NULL, k, 1568) == QPQC_ERR, "NULL alg", "NULL");
    EXPECT(qpqc_is_weak_public_key("ML-KEM-1024", NULL, 1568) == QPQC_ERR, "NULL key", "NULL");
    EXPECT(qpqc_is_weak_public_key("ML-KEM-1024", NULL, 0) == 0, "empty key", "NULL");

    /* Honest keys pass. */
    static const char *const SIGS[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    for (int i = 0; i < 3; i++) {
        uint8_t *p = NULL, *s = NULL; size_t pl = 0, sl = 0;
        EXPECT(qpqc_mldsa_keygen(SIGS[i], &p, &pl, &s, &sl) == QPQC_OK && qpqc_is_weak_public_key(SIGS[i], p, pl) == 0,
               "honest key", SIGS[i]);
        qpqc_free(p, pl); qpqc_free(s, sl);
    }
    static const char *const KEMS[] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
    for (int i = 0; i < 3; i++) {
        OQS_KEM *kem = OQS_KEM_new(KEMS[i]);
        uint8_t *p = kem ? malloc(kem->length_public_key) : NULL, *s = kem ? malloc(kem->length_secret_key) : NULL;
        EXPECT(p && s && OQS_KEM_keypair(kem, p, s) == OQS_SUCCESS &&
               qpqc_is_weak_public_key(KEMS[i], p, kem->length_public_key) == 0, "honest key", KEMS[i]);
        free(p); free(s); OQS_KEM_free(kem);
    }

    if (failures) { printf("C key structure: %d of %d checks failed\n", failures, checks); return 1; }
    printf("C key structure: %d vectors, %d checks passed\n", vectors, checks);
    return 0;
}
