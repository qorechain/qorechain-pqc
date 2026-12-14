package network.qorechain.pqc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.Security;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * ML-KEM encapsulation keys: ByteEncode12(t_hat) || rho. mlkemEncapsulate
 * refuses a key whose t_hat part is all zero; the FIPS 203 modulus check still
 * applies, and a key with any non-zero t_hat byte is accepted.
 */
class EncapsulationKeyTest {

    private static final String[][] LEVELS = {{"ml-kem-512", "800"}, {"ml-kem-768", "1184"}, {"ml-kem-1024", "1568"}};

    @BeforeAll
    static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static byte[] zeroTHatKey(int len) {
        byte[] ek = new byte[len];
        for (int i = len - 32; i < len; i++) ek[i] = (byte) i; // arbitrary rho
        return ek;
    }

    @Test
    void refusesZeroTHat() {
        for (String[] l : LEVELS) {
            int len = Integer.parseInt(l[1]);
            String m = assertThrows(IllegalArgumentException.class,
                () -> Pqc.mlkemEncapsulate(l[0], zeroTHatKey(len))).getMessage();
            assertTrue(m.contains("t_hat"), m);
            assertThrows(IllegalArgumentException.class, () -> Pqc.mlkemEncapsulate(l[0], new byte[len]));
        }
    }

    @Test
    void acceptsOneNonZeroCoefficient() {
        for (String[] l : LEVELS) {
            byte[] ek = zeroTHatKey(Integer.parseInt(l[1]));
            ek[0] = 1;
            byte[][] r = Pqc.mlkemEncapsulate(l[0], ek);
            assertEquals(32, r[1].length);
        }
    }

    @Test
    void keepsModulusCheck() {
        byte[] ek = zeroTHatKey(1568);
        ek[0] = (byte) 0xff;
        ek[1] = 0x0f; // first coefficient 4095 >= q
        assertThrows(RuntimeException.class, () -> Pqc.mlkemEncapsulate("ml-kem-1024", ek));
    }

    @Test
    void roundTrip() {
        byte[][] kp = Pqc.mlkemKeygen("ml-kem-1024");
        byte[][] enc = Pqc.mlkemEncapsulate("ml-kem-1024", kp[0]);
        assertArrayEquals(enc[1], Pqc.mlkemDecapsulate("ml-kem-1024", kp[1], enc[0]));
    }
}
