package network.qorechain.pqc;

import java.nio.charset.StandardCharsets;

import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

/**
 * Key structure rule (version 2, as the chain applies it). Used through
 * {@link Pqc#isWeakPublicKey}.
 *
 * <p>Every byte string of the right length decodes as an ML-DSA public key or
 * an ML-KEM encapsulation key, including vectors no honest key generation
 * produces. The chain refuses such keys. Only ML-DSA-65, ML-DSA-87 and
 * ML-KEM-1024 are judged, as the chain does.
 *
 * <p>Version 1, for every polynomial of the public vector: ML-DSA t1 (10-bit
 * coefficients) has at least 64 of 256 in [64, 959]; ML-KEM t_hat (12-bit
 * coefficients) has at least 64 of 256 in [208, 3120]. Version 2 adds: ML-DSA
 * t1 has at least 64 of 256 in [64, 447] or [576, 959]; for ML-DSA-87 the
 * key structure probe ({@link #PROBE_MESSAGE}) does not verify; for
 * ML-KEM-1024, t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64 of 256
 * coefficients whose centred value (in (-q/2, q/2]) is larger than 208 in
 * absolute value. An honest key fails any of these with probability below
 * 1e-62.
 */
final class KeyStructure {
    private KeyStructure() {}

    static final byte[] PROBE_MESSAGE = "qorechain pqc key structure probe v2".getBytes(StandardCharsets.US_ASCII);

    private static final int MIN = 64;
    private static final int N = 256;
    private static final int RHO = 32;
    private static final int T1_POLY = N * 10 / 8; // 320
    private static final int THAT_POLY = N * 12 / 8; // 384
    private static final int Q = 3329;

    private static final int[] ZETAS = new int[128];

    static {
        for (int i = 0; i < 128; i++) {
            int r = Integer.reverse(i) >>> 25; // BitRev7
            int v = 1;
            for (int e = 0; e < r; e++) v = v * 17 % Q;
            ZETAS[i] = v;
        }
    }

    static boolean isWeak(String algorithm, byte[] pk) {
        if (algorithm == null || pk == null) return false;
        switch (algorithm) {
            case "ml-dsa-65":
                return pk.length == 1952 && weakT1(pk, 6);
            case "ml-dsa-87":
                return pk.length == 2592 && (weakT1(pk, 8) || keyStructureProbeVerifiesMlDsa87(pk));
            case "ml-kem-1024":
                return pk.length == 1568 && weakTHat(pk, 4);
            default:
                return false;
        }
    }

    /** pk = rho || t1; t1 coefficients are 10 bits, 4 per 5 bytes, little-endian. */
    private static boolean weakT1(byte[] pk, int k) {
        for (int p = 0; p < k; p++) {
            int o = RHO + p * T1_POLY;
            int mid = 0, band = 0;
            for (int i = o; i < o + T1_POLY; i += 5) {
                int b0 = pk[i] & 0xff, b1 = pk[i + 1] & 0xff, b2 = pk[i + 2] & 0xff;
                int b3 = pk[i + 3] & 0xff, b4 = pk[i + 4] & 0xff;
                int[] c = {
                    b0 | (b1 & 0x03) << 8,
                    b1 >> 2 | (b2 & 0x0f) << 6,
                    b2 >> 4 | (b3 & 0x3f) << 4,
                    b3 >> 6 | b4 << 2,
                };
                for (int v : c) {
                    if (v >= 64 && v <= 959) {
                        mid++;
                        if (v <= 447 || v >= 576) band++;
                    }
                }
            }
            if (mid < MIN || band < MIN) return true;
        }
        return false;
    }

    /** FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod q. */
    private static void invNtt(int[] f) {
        int i = 127;
        for (int len = 2; len <= 128; len <<= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                int zeta = ZETAS[i--];
                for (int j = start; j < start + len; j++) {
                    int t = f[j];
                    f[j] = (t + f[j + len]) % Q;
                    f[j + len] = zeta * ((f[j + len] + Q - t) % Q) % Q;
                }
            }
        }
        for (int j = 0; j < N; j++) f[j] = f[j] * 3303 % Q;
    }

    /** t_hat = the first k x 384 bytes; coefficients are 12 bits, 2 per 3 bytes. */
    private static boolean weakTHat(byte[] pk, int k) {
        for (int p = 0; p < k; p++) {
            int o = p * THAT_POLY;
            int[] f = new int[N];
            int mid = 0;
            for (int i = o, j = 0; i < o + THAT_POLY; i += 3, j += 2) {
                int b0 = pk[i] & 0xff, b1 = pk[i + 1] & 0xff, b2 = pk[i + 2] & 0xff;
                int c0 = b0 | (b1 & 0x0f) << 8;
                int c1 = b1 >> 4 | b2 << 4;
                if (c0 >= 208 && c0 <= 3120) mid++;
                if (c1 >= 208 && c1 <= 3120) mid++;
                f[j] = c0 % Q;
                f[j + 1] = c1 % Q;
            }
            if (mid < MIN) return true;
            invNtt(f);
            int n = 0;
            for (int v : f) {
                int c = v > Q / 2 ? v - Q : v;
                if (c > 208 || c < -208) n++;
            }
            if (n < MIN) return true;
        }
        return false;
    }

    private static byte[] shake(int n, byte[]... parts) {
        SHAKEDigest d = new SHAKEDigest(256);
        for (byte[] p : parts) d.update(p, 0, p.length);
        byte[] out = new byte[n];
        d.doFinal(out, 0, n);
        return out;
    }

    /**
     * The key structure probe for an ML-DSA-87 key and {@code message} (pure
     * ML-DSA, empty context): c~ = H(mu || w1Encode(0)), z = 0, h = 0.
     */
    static byte[] keyStructureProbeMlDsa87(byte[] pk, byte[] message) {
        byte[] tr = shake(64, pk);
        byte[] mu = shake(64, tr, new byte[] {0, 0}, message);
        byte[] cTilde = shake(64, mu, new byte[8 * 128]);
        byte[] sig = new byte[64 + 7 * 640 + 83];
        System.arraycopy(cTilde, 0, sig, 0, 64);
        // z = 0 is stored as gamma1 = 2^19 in 20 bits: 00 00 08 00 80 per two
        // coefficients. h = 0 leaves the hint bytes zero.
        for (int i = 64; i < 64 + 7 * 640; i += 5) {
            sig[i + 2] = 0x08;
            sig[i + 4] = (byte) 0x80;
        }
        return sig;
    }

    /** Whether the key structure probe verifies under {@code pk} (Bouncy Castle FIPS 204 verifier, empty context). */
    static boolean keyStructureProbeVerifiesMlDsa87(byte[] pk) {
        try {
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, pk));
            signer.update(PROBE_MESSAGE, 0, PROBE_MESSAGE.length);
            return signer.verifySignature(keyStructureProbeMlDsa87(pk, PROBE_MESSAGE));
        } catch (RuntimeException e) {
            return false;
        }
    }
}
