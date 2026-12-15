/* test_vectors.c — validates the C/liboqs binding against ../vectors/flat.txt
 * (the same shared cross-language vectors generated from @noble). */
#include "qorechain_pqc.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static size_t unhex(const char *h, uint8_t *o, size_t cap) {
    if (!strcmp(h, "-")) return 0; /* empty message marker */
    size_t n = strlen(h) / 2;
    if (n > cap) return (size_t)-1;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; }
    return n;
}
static void upper(char *s) { for (; *s; s++) *s = (char)toupper((unsigned char)*s); }

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "../vectors/flat.txt";
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); return 2; }

    static char line[40000];
    static uint8_t a[8192], b[8192], c[16384], d[8192], ss[64];
    int total = 0, pass = 0, degenerate_cases = 0;
    static char kind[32], alg[32], h1[20000], h2[20000], h3[20000], h4[20000];

    while (fgets(line, sizeof line, f)) {
        if (line[0] == '\n' || line[0] == '#') continue;
        int nf = sscanf(line, "%31s", kind);
        if (nf < 1) continue;

        if (!strcmp(kind, "mldsa")) {
            /* mldsa <alg> <pk> <msg> <sig> <secretKey> <seed> */
            sscanf(line, "%31s %31s %19999s %19999s %19999s %19999s", kind, alg, h1, h2, h3, h4);
            upper(alg);
            size_t pkl = unhex(h1, a, sizeof a), ml = unhex(h2, b, sizeof b), sl = unhex(h3, c, sizeof c);
            int r = qpqc_mldsa_verify(alg, a, pkl, b, ml, c, sl);
            total++; if (r == 1) pass++; else fprintf(stderr, "FAIL %s verify\n", alg);
            total++;
            if (qpqc_mldsa_is_degenerate_public_key(alg, a, pkl) == 0) pass++;
            else fprintf(stderr, "FAIL %s valid key flagged as degenerate\n", alg);
            /* qpqc_mldsa_sign is DETERMINISTIC (FIPS-204 section 3.4) by default and
             * must reproduce the vector byte-for-byte, like every other binding.
             * (The chain accepts hedged signatures too; this pins the default.) */
            size_t skl = unhex(h4, d, sizeof d);
            uint8_t *sig2 = NULL; size_t sl2 = 0;
            int rs = qpqc_mldsa_sign(alg, d, skl, b, ml, &sig2, &sl2);
            total++;
            if (rs == QPQC_OK && sl2 == sl && memcmp(sig2, c, sl) == 0) pass++;
            else fprintf(stderr, "FAIL %s deterministic sign\n", alg);
            if (sig2) qpqc_free(sig2, sl2);
        } else if (!strcmp(kind, "mldsa_degenerate")) {
            /* mldsa_degenerate <alg> <kind> <pk> <msg> <sig>: a key whose t1 part is
             * all zero. verify must return 0 and the key must be flagged. */
            static char dkind[32];
            sscanf(line, "%31s %31s %31s %19999s %19999s %19999s", kind, alg, dkind, h1, h2, h3);
            upper(alg);
            degenerate_cases++;
            size_t pkl = unhex(h1, a, sizeof a), ml = unhex(h2, b, sizeof b), sl = unhex(h3, c, sizeof c);
            total++;
            if (qpqc_mldsa_verify(alg, a, pkl, b, ml, c, sl) == 0) pass++;
            else fprintf(stderr, "FAIL %s %s: verify accepted a degenerate key\n", alg, dkind);
            total++;
            if (qpqc_mldsa_is_degenerate_public_key(alg, a, pkl) == 1) pass++;
            else fprintf(stderr, "FAIL %s %s: key not flagged as degenerate\n", alg, dkind);
            /* one non-zero t1 byte, or one byte short: not degenerate */
            a[pkl - 1] = 1;
            total++;
            if (qpqc_mldsa_is_degenerate_public_key(alg, a, pkl) == 0 &&
                qpqc_mldsa_is_degenerate_public_key(alg, a, pkl - 1) == 0) pass++;
            else fprintf(stderr, "FAIL %s %s: non-degenerate key flagged\n", alg, dkind);
        } else if (!strcmp(kind, "mlkem")) {
            sscanf(line, "%31s %31s %19999s %19999s %19999s", kind, alg, h1, h2, h3);
            upper(alg);
            size_t skl = unhex(h1, a, sizeof a), ctl = unhex(h2, b, sizeof b), ssl_exp = unhex(h3, c, sizeof c);
            size_t ssl = 0;
            int r = qpqc_mlkem_decapsulate(alg, a, skl, b, ctl, ss, &ssl);
            total++;
            if (r == QPQC_OK && ssl == ssl_exp && memcmp(ss, c, ssl) == 0) pass++;
            else fprintf(stderr, "FAIL %s decaps\n", alg);
        } else if (!strcmp(kind, "hybrid_v2")) {
            /* hybrid_v2 <name> <chainIdHex> <b0Hex> <authHex> <signBytesHex> (chain v3.1.98 KAT) */
            static char name[64], hcid[512];
            static uint8_t cid[256];
            sscanf(line, "%31s %63s %511s %19999s %19999s %19999s", kind, name, hcid, h1, h2, h3);
            size_t cl = unhex(hcid, cid, sizeof cid), bl = unhex(h1, a, sizeof a), al = unhex(h2, b, sizeof b);
            size_t wl = unhex(h3, c, sizeof c);
            uint8_t *o1 = NULL, *o2 = NULL; size_t l1 = 0, l2 = 0;
            int ok = qpqc_hybrid_sign_bytes_v2((const char *)cid, cl, a, bl, b, al, &o1, &l1) == QPQC_OK &&
                     qpqc_hybrid_sign_bytes(QPQC_SIGN_BYTES_V2, (const char *)cid, cl, a, bl, b, al, &o2, &l2) == QPQC_OK &&
                     l1 == wl && l2 == wl && memcmp(o1, c, wl) == 0 && memcmp(o2, c, wl) == 0;
            total++; if (ok) pass++; else fprintf(stderr, "FAIL hybrid_v2 %s\n", name);
            qpqc_free(o1, l1); qpqc_free(o2, l2);
        } else if (!strcmp(kind, "shake")) {
            sscanf(line, "%31s %19999s %19999s %19999s", kind, h1, h2, h3);
            size_t ml = unhex(h1, a, sizeof a), e32 = unhex(h2, b, sizeof b), e64 = unhex(h3, c, sizeof c);
            uint8_t o[64];
            qpqc_shake256(a, ml, o, 32);
            int ok = (memcmp(o, b, 32) == 0);
            qpqc_shake256(a, ml, o, 64);
            ok = ok && (memcmp(o, c, 64) == 0) && e32 == 32 && e64 == 64;
            total++; if (ok) pass++; else fprintf(stderr, "FAIL shake\n");
        }
    }
    fclose(f);
    /* the shared degenerate-key file holds 3 levels x 2 keys */
    if (strstr(path, "degenerate")) {
        total++;
        if (degenerate_cases == 6) pass++;
        else fprintf(stderr, "FAIL expected 6 degenerate cases, read %d\n", degenerate_cases);
    }

    /* roundtrip + helper sanity */
    uint8_t *pk, *sk, *sig = NULL, *hb;
    size_t pkl, skl, sl = 0, hbl;
    int rt = 0, vfa = 1, ecid = 1;
    if (qpqc_mldsa_keygen(QPQC_MLDSA_DEFAULT, &pk, &pkl, &sk, &skl) == QPQC_OK) {
        uint8_t b0[3] = {1, 2, 3}, au[2] = {9, 9};
        qpqc_hybrid_sign_bytes_v1(b0, 3, au, 2, &hb, &hbl);
        uint8_t want[13] = {0,0,0,3,1,2,3,0,0,0,2,9,9};
        if (hbl == 13 && memcmp(hb, want, 13) == 0 &&
            qpqc_mldsa_sign(QPQC_MLDSA_DEFAULT, sk, skl, hb, hbl, &sig, &sl) == QPQC_OK &&
            qpqc_mldsa_verify(QPQC_MLDSA_DEFAULT, pk, pkl, hb, hbl, sig, sl) == 1) rt = 1;
        qpqc_free(sig, sl); sig = NULL;
        /* v2 signature verifies over v2 bytes, not over v1; bad version rejected. */
        uint8_t *v2 = NULL; size_t v2l = 0, sl2 = 0; uint8_t *sig2 = NULL, *bad = NULL; size_t badl = 0;
        const char *cid = "qorechain-vladi";
        if (qpqc_hybrid_sign_bytes(QPQC_SIGN_BYTES_V2, cid, strlen(cid), b0, 3, au, 2, &v2, &v2l) != QPQC_OK ||
            qpqc_mldsa_sign(QPQC_MLDSA_DEFAULT, sk, skl, v2, v2l, &sig2, &sl2) != QPQC_OK ||
            qpqc_mldsa_verify(QPQC_MLDSA_DEFAULT, pk, pkl, v2, v2l, sig2, sl2) != 1 ||
            qpqc_mldsa_verify(QPQC_MLDSA_DEFAULT, pk, pkl, hb, hbl, sig2, sl2) == 1 ||
            qpqc_hybrid_sign_bytes(3, cid, strlen(cid), b0, 3, au, 2, &bad, &badl) != QPQC_ERR) rt = 0;
        /* lengths that wrap size_t or do not fit the 4-byte prefix are refused, nothing is allocated */
        {
            uint8_t *w = NULL; size_t wl = 0;
            if (qpqc_hybrid_sign_bytes_v1(b0, SIZE_MAX - 4, au, 8, &w, &wl) != QPQC_ERR || w ||
                qpqc_hybrid_sign_bytes_v2(cid, strlen(cid), b0, SIZE_MAX - 8, au, 2, &w, &wl) != QPQC_ERR || w ||
                qpqc_hybrid_sign_bytes_v2(cid, SIZE_MAX - 20, b0, 3, au, 2, &w, &wl) != QPQC_ERR || w ||
                qpqc_hybrid_sign_bytes_v1(b0, (size_t)UINT32_MAX + 1, au, 2, &w, &wl) != QPQC_ERR || w ||
                qpqc_hybrid_sign_bytes_v2(cid, strlen(cid), b0, 3, au, (size_t)UINT32_MAX + 1, &w, &wl) != QPQC_ERR || w ||
                qpqc_hybrid_sign_bytes_v1(NULL, 3, au, 2, &w, &wl) != QPQC_ERR || w) rt = 0;
        }
        /* version truth table */
        if (qpqc_sign_bytes_version_for("qorechain-vladi", 0) != QPQC_SIGN_BYTES_V1 ||
            qpqc_sign_bytes_version_for("qorechain-diana", 0) != QPQC_SIGN_BYTES_V1 ||
            qpqc_sign_bytes_version_for("qorechain-vladi", 5746000) != QPQC_SIGN_BYTES_V2 ||
            qpqc_sign_bytes_version_for("qorechain-diana", 5746000) != QPQC_SIGN_BYTES_V2 ||
            qpqc_sign_bytes_version_for("qorechain-other", 0) != QPQC_SIGN_BYTES_V2 ||
            qpqc_sign_bytes_version_for("qorechain-other", 5746000) != QPQC_SIGN_BYTES_V2) rt = 0;
        /* upgrade names: v3.2.0 (primary) and v3.1.98, either one switches to v2 */
        if (strcmp(QPQC_SIGN_BYTES_V2_UPGRADE, "v3.2.0") || QPQC_SIGN_BYTES_V2_UPGRADE_COUNT != 2 ||
            strcmp(qpqc_sign_bytes_v2_upgrades[0], "v3.2.0") || strcmp(qpqc_sign_bytes_v2_upgrades[1], "v3.1.98")) vfa = 0;
        {
            const char *only_new[] = {"v3.2.0", "v3.1.98"};
            const int64_t h_new[] = {2981742, 0}, h_old[] = {0, 5746000}, h_none[] = {0, 0};
            const char *only_old_name[] = {"v3.1.98"};
            const int64_t h_old1[] = {5746000};
            const char *unknown[] = {"v9.9.9", NULL};
            const int64_t h_unknown[] = {100, 100};
            const char *legacy[] = {"qorechain-vladi", "qorechain-diana"};
            for (int i = 0; i < 2; i++) {
                if (qpqc_sign_bytes_version_for_applied(legacy[i], only_new, h_new, 2) != QPQC_SIGN_BYTES_V2 ||
                    qpqc_sign_bytes_version_for_applied(legacy[i], only_new, h_old, 2) != QPQC_SIGN_BYTES_V2 ||
                    qpqc_sign_bytes_version_for_applied(legacy[i], only_old_name, h_old1, 1) != QPQC_SIGN_BYTES_V2 ||
                    qpqc_sign_bytes_version_for_applied(legacy[i], only_new, h_none, 2) != QPQC_SIGN_BYTES_V1 ||
                    qpqc_sign_bytes_version_for_applied(legacy[i], NULL, NULL, 0) != QPQC_SIGN_BYTES_V1 ||
                    qpqc_sign_bytes_version_for_applied(legacy[i], unknown, h_unknown, 2) != QPQC_SIGN_BYTES_V1) {
                    fprintf(stderr, "FAIL version_for_applied %s\n", legacy[i]); vfa = 0;
                }
            }
            if (qpqc_sign_bytes_version_for_applied("qorechain-other", NULL, NULL, 0) != QPQC_SIGN_BYTES_V2 ||
                qpqc_sign_bytes_version_for_applied("qorechain-other", only_new, h_none, 2) != QPQC_SIGN_BYTES_V2) {
                fprintf(stderr, "FAIL version_for_applied other\n"); vfa = 0;
            }
        }
        /* v2 refuses an empty chain-id (direct and via the dispatcher); v1 needs none */
        {
            uint8_t *e = NULL; size_t el = 0;
            if (qpqc_hybrid_sign_bytes_v2("", 0, b0, 3, au, 2, &e, &el) != QPQC_ERR ||
                qpqc_hybrid_sign_bytes_v2(NULL, 0, b0, 3, au, 2, &e, &el) != QPQC_ERR ||
                qpqc_hybrid_sign_bytes(QPQC_SIGN_BYTES_V2, "", 0, b0, 3, au, 2, &e, &el) != QPQC_ERR) {
                fprintf(stderr, "FAIL empty chain-id accepted\n"); ecid = 0;
            }
            if (qpqc_hybrid_sign_bytes(QPQC_SIGN_BYTES_V1, "", 0, b0, 3, au, 2, &e, &el) != QPQC_OK || el != 13) ecid = 0;
            else qpqc_free(e, el);
        }
        /* NULL buffers with a non-zero length and NULL outputs are refused, never dereferenced */
        {
            uint8_t *o = NULL, ss[32], h[8]; size_t ol = 0, ssl = 0;
            int nul = 1;
            if (qpqc_mldsa_keygen(QPQC_MLDSA_DEFAULT, NULL, &ol, &o, &ol) != QPQC_ERR ||
                qpqc_mldsa_keygen(NULL, &o, &ol, &o, &ol) != QPQC_ERR ||
                qpqc_mldsa_sign(QPQC_MLDSA_DEFAULT, NULL, skl, hb, hbl, &o, &ol) != QPQC_ERR ||
                qpqc_mldsa_sign(QPQC_MLDSA_DEFAULT, sk, skl, NULL, 5, &o, &ol) != QPQC_ERR ||
                qpqc_mldsa_sign(QPQC_MLDSA_DEFAULT, sk, skl, hb, hbl, NULL, &ol) != QPQC_ERR ||
                qpqc_mldsa_sign(QPQC_MLDSA_DEFAULT, sk, skl, hb, hbl, &o, NULL) != QPQC_ERR ||
                qpqc_mldsa_sign_hedged(QPQC_MLDSA_DEFAULT, sk, skl, NULL, 5, &o, &ol) != QPQC_ERR ||
                qpqc_mldsa_verify(QPQC_MLDSA_DEFAULT, NULL, pkl, hb, hbl, hb, 4627) >= 0 ||
                qpqc_mldsa_verify(QPQC_MLDSA_DEFAULT, pk, pkl, NULL, 5, hb, hbl) >= 0 ||
                qpqc_mldsa_verify(QPQC_MLDSA_DEFAULT, pk, pkl, hb, hbl, NULL, 4627) >= 0 ||
                qpqc_mldsa_verify(NULL, pk, pkl, hb, hbl, hb, hbl) >= 0 ||
                qpqc_mldsa_is_degenerate_public_key(NULL, pk, pkl) >= 0 ||
                qpqc_mldsa_is_degenerate_public_key("ML-KEM-1024", pk, pkl) >= 0 ||
                qpqc_mldsa_is_degenerate_public_key(QPQC_MLDSA_DEFAULT, NULL, pkl) >= 0 ||
                qpqc_mldsa_is_degenerate_public_key(QPQC_MLDSA_DEFAULT, pk, pkl) != 0 ||
                qpqc_mlkem_encapsulate(QPQC_MLKEM_DEFAULT, NULL, 1568, &o, &ol, ss, &ssl) != QPQC_ERR ||
                qpqc_mlkem_encapsulate(QPQC_MLKEM_DEFAULT, pk, 1568, &o, &ol, NULL, &ssl) != QPQC_ERR ||
                qpqc_mlkem_decapsulate(QPQC_MLKEM_DEFAULT, sk, 3168, NULL, 1568, ss, &ssl) != QPQC_ERR ||
                qpqc_mlkem_decapsulate(QPQC_MLKEM_DEFAULT, NULL, 3168, hb, 1568, ss, &ssl) != QPQC_ERR ||
                o != NULL) nul = 0;
            memset(h, 0xAA, sizeof h);
            qpqc_shake256(NULL, 3, h, sizeof h);
            for (size_t i = 0; i < sizeof h; i++) if (h[i]) nul = 0;
            qpqc_shake256(b0, 3, NULL, 8);
            qpqc_pubkey_hash(NULL, 7, h, sizeof h);
            for (size_t i = 0; i < sizeof h; i++) if (h[i]) nul = 0;
            qpqc_shake256(NULL, 0, h, sizeof h); /* SHAKE-256 of the empty string: not all zero */
            int nz = 0; for (size_t i = 0; i < sizeof h; i++) nz |= h[i];
            if (!nz) nul = 0;
            if (!nul) { fprintf(stderr, "FAIL NULL argument checks\n"); rt = 0; }
        }
        qpqc_free(v2, v2l); qpqc_free(sig2, sl2);
        qpqc_free(pk, pkl); qpqc_free(sk, skl); qpqc_free(hb, hbl);
    }
    total++; if (rt) pass++; else fprintf(stderr, "FAIL roundtrip\n");
    total++; if (rt && vfa) pass++; else fprintf(stderr, "FAIL sign-bytes upgrade names / version_for_applied\n");
    total++; if (rt && ecid) pass++; else fprintf(stderr, "FAIL v2 empty chain-id\n");

    printf("C/liboqs vectors: %d/%d passed\n", pass, total);
    return pass == total ? 0 : 1;
}
