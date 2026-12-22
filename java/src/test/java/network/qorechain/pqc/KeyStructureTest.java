package network.qorechain.pqc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Key structure rule (version 2): Pqc.isWeakPublicKey against the shared
 * vectors in ../vectors/key-structure-v2.flat.txt (derived from
 * key-structure-v2.json; verdicts computed by the chain), the key structure probe
 * bytes, and mlkemEncapsulate refusing what the rule refuses (ML-KEM-1024).
 */
class KeyStructureTest {

    private static Path vectorsFile() {
        for (String p : new String[] {"../vectors/key-structure-v2.flat.txt", "vectors/key-structure-v2.flat.txt"}) {
            Path candidate = Path.of(p);
            if (Files.exists(candidate)) return candidate;
        }
        throw new IllegalStateException("vectors/key-structure-v2.flat.txt not found");
    }

    @Test
    void sharedVectors() throws Exception {
        List<String> lines = Files.readAllLines(vectorsFile());
        HexFormat hx = HexFormat.of();
        int total = 0;
        for (String line : lines) {
            if (line.isBlank() || line.startsWith("#")) continue;
            // keystruct <algorithm> <weak> <probeVerifies|-> <probeSha256|-> <publicKey> <name...>
            String[] f = line.trim().split("\\s+", 7);
            assertEquals("keystruct", f[0]);
            String alg = f[1].toLowerCase();
            boolean weak = f[2].equals("1");
            byte[] pk = hx.parseHex(f[5]);
            String name = f[6];
            assertEquals(weak, Pqc.isWeakPublicKey(alg, pk), name);
            if (alg.equals("ml-kem-1024")) {
                if (weak) {
                    assertThrows(IllegalArgumentException.class, () -> Pqc.mlkemEncapsulate(alg, pk), name);
                } else {
                    assertEquals(32, Pqc.mlkemEncapsulate(alg, pk)[1].length, name);
                }
            }
            if (alg.equals("ml-dsa-87")) {
                byte[] probeSig = KeyStructure.keyStructureProbeMlDsa87(pk, KeyStructure.PROBE_MESSAGE);
                byte[] sum = MessageDigest.getInstance("SHA-256").digest(probeSig);
                assertEquals(f[4], hx.formatHex(sum), name + ": probe bytes");
                assertEquals(f[3].equals("1"), KeyStructure.keyStructureProbeVerifiesMlDsa87(pk), name + ": probe");
            }
            total++;
        }
        assertTrue(total > 0, "no key structure vectors");
    }

    private static byte[] t1All512(int len) {
        byte[] pk = new byte[len];
        byte[] g = {0x00, 0x02, 0x08, 0x20, (byte) 0x80};
        for (int i = 32; i < len; i++) pk[i] = g[(i - 32) % 5];
        return pk;
    }

    @Test
    void onlyJudgedLevels() {
        assertTrue(Pqc.isWeakPublicKey("ml-dsa-87", t1All512(2592)));
        assertTrue(Pqc.isWeakPublicKey("ml-dsa-65", t1All512(1952)));
        assertFalse(Pqc.isWeakPublicKey("ml-dsa-44", t1All512(1312)));
        assertFalse(Pqc.isWeakPublicKey("ml-dsa-87", t1All512(2591)));
        assertFalse(Pqc.isWeakPublicKey("ML-DSA-99", t1All512(2592)));
        assertFalse(Pqc.isWeakPublicKey(null, t1All512(2592)));
        assertFalse(Pqc.isWeakPublicKey("ml-dsa-87", null));
        byte[] ek = new byte[1184];
        ek[0] = 1;
        assertFalse(Pqc.isWeakPublicKey("ml-kem-768", ek));
    }

    @Test
    void honestKeysAreNotWeak() {
        for (String l : new String[] {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87"}) {
            assertFalse(Pqc.isWeakPublicKey(l, Pqc.mldsaKeygen(l)[0]), l);
        }
        for (String l : new String[] {"ml-kem-512", "ml-kem-768", "ml-kem-1024"}) {
            assertFalse(Pqc.isWeakPublicKey(l, Pqc.mlkemKeygen(l)[0]), l);
        }
    }
}
