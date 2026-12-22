"""Key structure rule (version 2): is_weak_public_key against the shared
vectors (verdicts computed by the chain), the key structure probe, and
encapsulate refusing what the rule refuses (ML-KEM-1024)."""
import hashlib
import json
import os
import unittest

import qorpqc as pqc
from qorpqc import _keystructure as ks

VDIR = os.path.join(os.path.dirname(__file__), "..", "..", "vectors")


def load():
    with open(os.path.join(VDIR, "key-structure-v2.json")) as f:
        return json.load(f)


class KeyStructureVectors(unittest.TestCase):
    def test_vectors(self):
        data = load()
        self.assertEqual(data["probeMessage"].encode(), ks.PROBE_MESSAGE)
        self.assertTrue(data["vectors"])
        for v in data["vectors"]:
            with self.subTest(name=v["Name"]):
                pk = bytes.fromhex(v["PublicKey"])
                alg = v["Algorithm"].lower()
                self.assertEqual(pqc.is_weak_public_key(alg, pk), v["WeakV2"])
                if alg.startswith("ml-dsa"):
                    self.assertEqual(pqc.MlDsa(alg).is_weak_public_key(pk), v["WeakV2"])
                else:
                    k = pqc.MlKem(alg)
                    self.assertEqual(k.is_weak_public_key(pk), v["WeakV2"])
                    if v["WeakV2"]:
                        with self.assertRaises(ValueError):
                            k.encapsulate(pk)
                    else:
                        ct, ss = k.encapsulate(pk)
                        self.assertEqual(len(ss), 32)
                if alg == "ml-dsa-87":
                    probe_sig = ks.key_structure_probe_mldsa87(pk, ks.PROBE_MESSAGE)
                    self.assertEqual(hashlib.sha256(probe_sig).hexdigest(), v["ProbeSignatureSha256"])
                    self.assertEqual(ks.key_structure_probe_verifies_mldsa87(pk), v["ProbeSignatureVerifies"])


class KeyStructureScope(unittest.TestCase):
    @staticmethod
    def t1_all_512(length):
        return bytes(32) + b"\x00\x02\x08\x20\x80" * ((length - 32) // 5)

    def test_judged_levels_only(self):
        self.assertTrue(pqc.is_weak_public_key("ml-dsa-87", self.t1_all_512(2592)))
        self.assertTrue(pqc.is_weak_public_key("ml-dsa-65", self.t1_all_512(1952)))
        self.assertFalse(pqc.is_weak_public_key("ml-dsa-44", self.t1_all_512(1312)))
        self.assertFalse(pqc.MlDsa("ml-dsa-44").is_weak_public_key(self.t1_all_512(1312)))
        self.assertFalse(pqc.is_weak_public_key("ml-dsa-87", self.t1_all_512(2592)[:-1]))
        self.assertFalse(pqc.is_weak_public_key("ML-DSA-99", self.t1_all_512(2592)))
        self.assertFalse(pqc.is_weak_public_key("ml-dsa-87", None))

    def test_sparse_kem_key(self):
        for level, (pk_len, _, _) in pqc.MLKEM_LENGTHS.items():
            with self.subTest(level=level):
                ek = bytearray(pk_len)
                ek[0] = 1
                k = pqc.MlKem(level)
                if level == "ml-kem-1024":
                    self.assertTrue(k.is_weak_public_key(bytes(ek)))
                    with self.assertRaises(ValueError) as cm:
                        k.encapsulate(bytes(ek))
                    self.assertIn("honest key generation", str(cm.exception))
                else:
                    self.assertFalse(k.is_weak_public_key(bytes(ek)))
                    k.encapsulate(bytes(ek))

    def test_honest_keys(self):
        for level in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
            s = pqc.MlDsa(level)
            pk, sk = s.keygen()
            self.assertFalse(s.is_weak_public_key(pk))
            self.assertTrue(s.verify(pk, b"m", s.sign(sk, b"m")))
        for level in pqc.MLKEM_LENGTHS:
            k = pqc.MlKem(level)
            pk, sk = k.keygen()
            self.assertFalse(k.is_weak_public_key(pk))


if __name__ == "__main__":
    unittest.main()
