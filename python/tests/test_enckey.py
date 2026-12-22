"""ML-KEM encapsulation keys: ByteEncode12(t_hat) || rho. encapsulate refuses a
key whose t_hat part is all zero; the FIPS 203 modulus check still applies, and
a key with any non-zero t_hat byte is accepted. Unknown levels are refused."""
import unittest

import qorpqc as pqc


def zero_t_hat_key(length):
    ek = bytearray(length)
    for i in range(length - 32, length):  # arbitrary rho
        ek[i] = i & 0xFF
    return ek


class EncapsulationKey(unittest.TestCase):
    def test_refuses_zero_t_hat(self):
        for level, (pk_len, _, _) in pqc.MLKEM_LENGTHS.items():
            with self.subTest(level=level):
                k = pqc.MlKem(level)
                with self.assertRaises(ValueError):
                    k.encapsulate(bytes(zero_t_hat_key(pk_len)))
                with self.assertRaises(ValueError):
                    k.encapsulate(bytes(pk_len))

    def test_accepts_one_non_zero_coefficient(self):
        # ML-KEM-512 / 768 keys are judged only by the all-zero check. At
        # ML-KEM-1024 the key structure rule refuses such a key
        # (test_keystructure.py).
        for level in ("ml-kem-512", "ml-kem-768"):
            k = pqc.MlKem(level)
            ek = zero_t_hat_key(k.public_key_len)
            ek[0] = 1
            ct, ss = k.encapsulate(bytes(ek))
            self.assertEqual(len(ct), k.ciphertext_len)
            self.assertEqual(len(ss), 32)

    def test_keeps_modulus_check(self):
        # An honest key with its first coefficient set to 4095 >= q: the key
        # structure rule passes it, the FIPS 203 modulus check does not.
        k = pqc.MlKem("ml-kem-1024")
        ek = bytearray(k.keygen()[0])
        ek[0], ek[1] = 0xFF, ek[1] | 0x0F
        self.assertFalse(k.is_weak_public_key(bytes(ek)))
        with self.assertRaises(Exception):
            k.encapsulate(bytes(ek))

    def test_round_trip(self):
        k = pqc.MlKem("ml-kem-1024")
        pk, sk = k.keygen()
        ct, ss = k.encapsulate(pk)
        self.assertEqual(k.decapsulate(sk, ct), ss)


class UnknownLevels(unittest.TestCase):
    def test_refuses_unsupported_names(self):
        for name in ["HQC-256", "Kyber1024", "ML-KEM-1024", "ml-dsa-87", "", "FrodoKEM-976-AES"]:
            with self.subTest(name=name):
                with self.assertRaises(KeyError):
                    pqc.MlKem(name)
        for name in ["Falcon-512", "ML-DSA-87", "ml-kem-1024", "", "Dilithium5"]:
            with self.subTest(name=name):
                with self.assertRaises(KeyError):
                    pqc.MlDsa(name)


if __name__ == "__main__":
    unittest.main()
