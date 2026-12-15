"""ML-DSA public keys whose t1 part (every byte after the 32-byte rho) is all
zero: verify refuses them and is_degenerate_public_key flags them, using the
shared cases in vectors/ml-dsa-degenerate.json. Valid keys are unaffected."""
import json
import os
import unittest

import qorpqc as pqc

VDIR = os.path.join(os.path.dirname(__file__), "..", "..", "vectors")


def load(n):
    with open(os.path.join(VDIR, n)) as f:
        return json.load(f)


def hb(s):
    return bytes.fromhex(s)


CASES = load("ml-dsa-degenerate.json")["cases"]


class DegeneratePublicKey(unittest.TestCase):
    def test_vectors_cover_every_level(self):
        self.assertEqual(len(CASES), 6)
        for lvl in pqc.MLDSA_LEVELS:
            kinds = sorted(c["kind"] for c in CASES if c["algorithm"] == lvl)
            self.assertEqual(kinds, ["all-zero", "zero-t1"], lvl)

    def test_verify_refuses(self):
        for c in CASES:
            with self.subTest(alg=c["algorithm"], kind=c["kind"]):
                s = pqc.MlDsa(c["algorithm"])
                self.assertFalse(s.verify(hb(c["publicKey"]), hb(c["message"]), hb(c["signature"])))

    def test_is_degenerate_public_key(self):
        for c in CASES:
            with self.subTest(alg=c["algorithm"], kind=c["kind"]):
                s = pqc.MlDsa(c["algorithm"])
                self.assertTrue(s.is_degenerate_public_key(hb(c["publicKey"])))
                self.assertTrue(s.is_degenerate_public_key(bytearray(hb(c["publicKey"]))))

    def test_valid_keys_unaffected(self):
        for lvl in pqc.MLDSA_LEVELS:
            with self.subTest(alg=lvl):
                s = pqc.MlDsa(lvl)
                for v in load(f"{lvl}.json")["cases"]:
                    self.assertFalse(s.is_degenerate_public_key(hb(v["publicKey"])))
                    self.assertTrue(s.verify(hb(v["publicKey"]), hb(v["message"]), hb(v["signature"])))
                pk, _ = s.keygen()
                self.assertFalse(s.is_degenerate_public_key(pk))
                zero = hb(next(c for c in CASES if c["algorithm"] == lvl and c["kind"] == "zero-t1")["publicKey"])
                self.assertFalse(s.is_degenerate_public_key(zero[:-1]))  # wrong length: not judged here
                one = bytearray(zero)
                one[-1] = 1
                self.assertFalse(s.is_degenerate_public_key(bytes(one)))
                self.assertFalse(s.is_degenerate_public_key("not bytes"))


if __name__ == "__main__":
    unittest.main()
