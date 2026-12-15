package network.qorechain.pqc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * ML-DSA public keys whose t1 part (every byte after the 32-byte rho) is all
 * zero: mldsaVerify refuses them and mldsaIsDegeneratePublicKey flags them,
 * using the shared cases in ../vectors/ml-dsa-degenerate.flat.txt. Valid keys
 * are unaffected.
 */
class DegeneratePublicKeyTest {

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    private static Path file(String name) {
        for (String p : new String[] {"../vectors/" + name, "vectors/" + name}) {
            Path candidate = Path.of(p);
            if (Files.exists(candidate)) return candidate;
        }
        throw new IllegalStateException("vectors/" + name + " not found");
    }

    /** Fields: mldsa_degenerate alg kind publicKey message signature. */
    private static List<String[]> cases() throws Exception {
        List<String[]> out = new ArrayList<>();
        for (String line : Files.readAllLines(file("ml-dsa-degenerate.flat.txt"))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] f = line.trim().split("\\s+");
            if (f[0].equals("mldsa_degenerate")) out.add(f);
        }
        return out;
    }

    @Test
    void vectorsCoverEveryLevel() throws Exception {
        List<String[]> cs = cases();
        assertEquals(6, cs.size());
        for (String lvl : new String[] {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}) {
            List<String> kinds = new ArrayList<>();
            for (String[] f : cs) if (f[1].equals(lvl)) kinds.add(f[2]);
            kinds.sort(null);
            assertEquals(List.of("all-zero", "zero-t1"), kinds, lvl);
        }
    }

    @Test
    void verifyRefuses() throws Exception {
        for (String[] f : cases()) {
            assertFalse(Pqc.mldsaVerify(f[1], hex(f[3]), hex(f[4]), hex(f[5])), f[1] + " " + f[2]);
        }
    }

    @Test
    void isDegeneratePublicKeyFlags() throws Exception {
        for (String[] f : cases()) {
            assertTrue(Pqc.mldsaIsDegeneratePublicKey(f[1], hex(f[3])), f[1] + " " + f[2]);
        }
    }

    @Test
    void validKeysUnaffected() throws Exception {
        for (String line : Files.readAllLines(file("flat.txt"))) {
            String[] f = line.trim().split("\\s+");
            if (!f[0].equals("mldsa")) continue;
            assertFalse(Pqc.mldsaIsDegeneratePublicKey(f[1], hex(f[2])), f[1]);
            assertTrue(Pqc.mldsaVerify(f[1], hex(f[2]), hex(f[3]), hex(f[4])), f[1]);
        }
        for (String[] f : cases()) {
            if (!f[2].equals("zero-t1")) continue;
            byte[] zero = hex(f[3]);
            assertFalse(Pqc.mldsaIsDegeneratePublicKey(f[1], Pqc.mldsaKeygen(f[1])[0]), f[1]);
            // Wrong length is not judged here: mldsaVerify refuses it on length.
            assertFalse(Pqc.mldsaIsDegeneratePublicKey(f[1], Arrays.copyOf(zero, zero.length - 1)), f[1]);
            byte[] one = zero.clone();
            one[one.length - 1] = 1;
            assertFalse(Pqc.mldsaIsDegeneratePublicKey(f[1], one), f[1]);
            assertFalse(Pqc.mldsaIsDegeneratePublicKey(f[1], null), f[1]);
            assertFalse(Pqc.mldsaIsDegeneratePublicKey("ml-dsa-99", zero), f[1]);
            assertFalse(Pqc.mldsaIsDegeneratePublicKey(null, zero), f[1]);
        }
    }
}
