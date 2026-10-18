# SPDX-License-Identifier: AGPL-3.0-only
"""The oracle itself against NIST: reference.py must pass every ACVP vector
before anything is held to it."""

import unittest

from rhodium import reference as ref
from tests.acvp import groups, h


class Reference(unittest.TestCase):
    def test_every_acvp_vector(self):
        n = 0
        for g in groups("ML-KEM-keyGen-FIPS203"):
            for t in g["tests"]:
                ek, dk = ref.keygen_internal(g["parameterSet"], h(t["d"]), h(t["z"]))
                self.assertEqual((ek, dk), (h(t["ek"]), h(t["dk"])), t["tcId"])
                n += 1
        for g in groups("ML-KEM-encapDecap-FIPS203"):
            p, f = g["parameterSet"], g["function"]
            for t in g["tests"]:
                if f == "encapsulation":
                    self.assertEqual(ref.encaps_internal(p, h(t["ek"]), h(t["m"])), (h(t["k"]), h(t["c"])), t["tcId"])
                elif f == "decapsulation":
                    self.assertEqual(ref.decaps_internal(p, h(t["dk"]), h(t["c"])), h(t["k"]), t["tcId"])
                else:
                    continue
                n += 1
        self.assertEqual(n, 180)


if __name__ == "__main__":
    unittest.main()
