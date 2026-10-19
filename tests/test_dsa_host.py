# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 2 for ML-DSA: the Python host on the ρ core against NIST's ACVP
vectors for FIPS 204, every case of every parameter set, byte for byte."""

import unittest

from rhodium.mldsa import MLDSA
from tests.acvp import groups, h
from tests.test_dsa_reference import message_of


class ACVP(unittest.TestCase):
    core = "rho"

    def test_key_generation(self):
        n = 0
        for g in groups("ML-DSA-keyGen-FIPS204"):
            dsa = MLDSA(g["parameterSet"], self.core)
            for t in g["tests"]:
                pk, sk = dsa.keygen_internal(h(t["seed"]))
                self.assertEqual(pk, h(t["pk"]), (g["parameterSet"], t["tcId"]))
                self.assertEqual(sk, h(t["sk"]), (g["parameterSet"], t["tcId"]))
                n += 1
        self.assertEqual(n, 75)

    def test_signing(self):
        n = 0
        for g in groups("ML-DSA-sigGen-FIPS204"):
            dsa = MLDSA(g["parameterSet"], self.core)
            for t in g["tests"]:
                m_prime, mu = message_of(g, t)
                rnd = bytes(32) if g["deterministic"] else h(t["rnd"])
                self.assertEqual(dsa.sign_internal(h(t["sk"]), m_prime, rnd, mu), h(t["signature"]), (g["tgId"], t["tcId"]))
                n += 1
        self.assertEqual(n, 360)

    def test_verification(self):
        n = 0
        for g in groups("ML-DSA-sigVer-FIPS204"):
            dsa = MLDSA(g["parameterSet"], self.core)
            for t in g["tests"]:
                m_prime, mu = message_of(g, t)
                ok = dsa.verify_internal(h(t["pk"]), m_prime, h(t["signature"]), mu)
                self.assertEqual(ok, t["testPassed"], (g["tgId"], t["tcId"], t.get("reason")))
                n += 1
        self.assertEqual(n, 180)

    def test_a_round_trip(self):
        for params in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            dsa = MLDSA(params, self.core)
            pk, sk = dsa.keygen()
            sig = dsa.sign(sk, b"Rhodium", b"ctx")
            self.assertTrue(dsa.verify(pk, b"Rhodium", sig, b"ctx"))
            self.assertFalse(dsa.verify(pk, b"Rhodium!", sig, b"ctx"))
            self.assertFalse(dsa.verify(pk, b"Rhodium", sig, b"ctz"))
            sig = dsa.sign(sk, b"Rhodium", b"", "SHA2-256")
            self.assertTrue(dsa.verify(pk, b"Rhodium", sig, b"", "SHA2-256"))
            self.assertFalse(dsa.verify(pk, b"Rhodium", sig))


class ACVPOnTheReference(ACVP):
    """The same host on dsa_reference.py: the vectors judge the host too."""

    core = "reference"


if __name__ == "__main__":
    unittest.main()
