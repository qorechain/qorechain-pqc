"""Deterministic signing must not leak the zero RNG to other
threads or other liboqs users, must not discard an app RNG, and must report a
replaced liboqs RNG instead of signing with it."""
import ctypes
import os
import threading
import unittest

import oqs
import oqs.rand
import qorpqc as pqc

ALG = "ml-dsa-44"


class RngIsolation(unittest.TestCase):
    def tearDown(self):
        pqc.set_rng(None)

    def test_other_threads_never_draw_zeros(self):
        s = pqc.MlDsa(ALG)
        pqc.set_rng(lambda n: bytes(n))  # zero RNG: reference key a zero draw would give
        zero_pk, _ = s.keygen()
        pqc.set_rng(None)
        pk, sk = s.keygen()
        want = s.sign(sk, b"load")
        done = threading.Event()
        errors = []

        def signer():
            try:
                for _ in range(1500):
                    if s.sign(sk, b"load") != want:
                        errors.append("deterministic sign varied under load")
            except Exception as e:  # pragma: no cover - reported below
                errors.append(repr(e))
            finally:
                done.set()

        t = threading.Thread(target=signer)
        t.start()
        draws = zero_draws = keys = 0
        while not done.is_set():
            draws += 1
            if oqs.rand.randombytes(32) == bytes(32):  # liboqs directly, no module lock
                zero_draws += 1
            if draws % 64 == 0:
                keys += 1
                if s.keygen()[0] == zero_pk:
                    zero_draws += 1
        t.join()
        self.assertEqual(errors, [])
        self.assertGreater(draws, 0)
        self.assertEqual(zero_draws, 0, "another thread drew zeros or a zero-RNG key")

    def test_app_rng_is_kept_after_deterministic_sign(self):
        s = pqc.MlDsa(ALG)
        _, sk = s.keygen()
        calls = []

        def app_rng(n):
            calls.append(n)
            return os.urandom(n)

        pqc.set_rng(app_rng)
        s.sign(sk, b"m")
        self.assertEqual(calls, [], "deterministic sign drew from the app RNG")
        s.keygen()
        self.assertGreater(len(calls), 0, "app RNG was discarded after deterministic sign")
        n = len(calls)
        oqs.rand.randombytes(16)  # other liboqs users get it too
        self.assertEqual(len(calls), n + 1)

    def test_failing_app_rng_is_reported(self):
        pqc.set_rng(lambda n: b"short")
        with self.assertRaises(RuntimeError):
            pqc.MlDsa(ALG).keygen()

    def test_rng_failure_outside_module_is_not_reported_later(self):
        pqc.set_rng(lambda n: b"short")
        oqs.rand.randombytes(16)  # another liboqs user on this thread hits the failure
        pqc.set_rng(None)
        pqc.MlDsa(ALG).keygen()  # must not raise the earlier, unrelated failure

    def test_replaced_rng_is_reported(self):
        s = pqc.MlDsa(ALG)
        _, sk = s.keygen()
        want = s.sign(sk, b"m")
        cb = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)(
            lambda buf, n: ctypes.memset(buf, 0x42, n))
        oqs.native().OQS_randombytes_custom_algorithm(cb)
        with self.assertRaises(pqc.RngReplacedError):
            s.sign(sk, b"m")
        oqs.rand.randombytes_switch_algorithm("system")
        with self.assertRaises(pqc.RngReplacedError):
            s.sign(sk, b"m")
        pqc.set_rng(None)  # re-claims the slot
        self.assertEqual(s.sign(sk, b"m"), want)

    def test_hedged_differs_and_verifies(self):
        s = pqc.MlDsa(ALG)
        pk, sk = s.keygen()
        a, b, d = s.sign(sk, b"m", hedged=True), s.sign(sk, b"m", hedged=True), s.sign(sk, b"m")
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, d)
        for sig in (a, b, d):
            self.assertTrue(s.verify(pk, b"m", sig))


if __name__ == "__main__":
    unittest.main()
