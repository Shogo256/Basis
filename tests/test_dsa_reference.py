# SPDX-License-Identifier: AGPL-3.0-only
"""The FIPS 204 transcription against NIST's ACVP vectors, every case: the
oracle the ML-DSA kernels are held to must itself be the standard."""

import unittest

from rhodium import dsa_reference as ref
from tests.acvp import groups, h


def message_of(g, t):
    """(M', μ) for a sigGen or sigVer case, by its group's interface."""
    if g["signatureInterface"] == "internal":
        if g.get("externalMu"):
            return None, h(t["mu"])
        return h(t["message"]), None
    ph = None if g["preHash"] == "pure" else t["hashAlg"]
    return ref.message(h(t["message"]), h(t["context"]), ph), None


class ACVP(unittest.TestCase):
    def test_key_generation(self):
        n = 0
        for g in groups("ML-DSA-keyGen-FIPS204"):
            for t in g["tests"]:
                pk, sk = ref.keygen_internal(g["parameterSet"], h(t["seed"]))
                self.assertEqual(pk, h(t["pk"]), (g["parameterSet"], t["tcId"]))
                self.assertEqual(sk, h(t["sk"]), (g["parameterSet"], t["tcId"]))
                n += 1
        self.assertEqual(n, 75)

    def test_signing(self):
        n = 0
        for g in groups("ML-DSA-sigGen-FIPS204"):
            for t in g["tests"]:
                m_prime, mu = message_of(g, t)
                rnd = bytes(32) if g["deterministic"] else h(t["rnd"])
                sigma = ref.sign_internal(g["parameterSet"], h(t["sk"]), m_prime, rnd, mu)
                self.assertEqual(sigma, h(t["signature"]), (g["tgId"], t["tcId"]))
                n += 1
        self.assertEqual(n, 360)

    def test_verification(self):
        n = 0
        for g in groups("ML-DSA-sigVer-FIPS204"):
            for t in g["tests"]:
                m_prime, mu = message_of(g, t)
                ok = ref.verify_internal(g["parameterSet"], h(t["pk"]), m_prime, h(t["signature"]), mu)
                self.assertEqual(ok, t["testPassed"], (g["tgId"], t["tcId"], t.get("reason")))
                n += 1
        self.assertEqual(n, 180)


class Algebra(unittest.TestCase):
    def test_the_ntt_inverts_and_multiplies(self):
        import random
        rng = random.Random(204)
        for _ in range(20):
            f = [rng.randrange(ref.Q) for _ in range(ref.N)]
            g = [rng.randrange(ref.Q) for _ in range(ref.N)]
            self.assertEqual(ref.ntt_inv(ref.ntt(f)), f)
            # The product in R_q = Z_q[X]/(X^256 + 1), schoolbook.
            prod = [0] * ref.N
            for i, a in enumerate(f):
                for j, b in enumerate(g):
                    if i + j < ref.N:
                        prod[i + j] = (prod[i + j] + a * b) % ref.Q
                    else:
                        prod[i + j - ref.N] = (prod[i + j - ref.N] - a * b) % ref.Q
            self.assertEqual(ref.ntt_inv(ref.mul(ref.ntt(f), ref.ntt(g))), prod)


if __name__ == "__main__":
    unittest.main()
