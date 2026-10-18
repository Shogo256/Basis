# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 2 (spec §9): the Python host on the ρ core against NIST's ACVP
vectors for FIPS 203, every test case of every parameter set, byte for byte."""

import unittest

from rhodium import mlkem, reference as ref
from rhodium.mlkem import MLKEM
from tests.acvp import groups, h


class ACVP(unittest.TestCase):
    core = "rho"

    def test_key_generation(self):
        n = 0
        for g in groups("ML-KEM-keyGen-FIPS203"):
            kem = MLKEM(g["parameterSet"], self.core)
            for t in g["tests"]:
                ek, dk = kem.keygen_internal(h(t["d"]), h(t["z"]))
                self.assertEqual(ek, h(t["ek"]), (g["parameterSet"], t["tcId"]))
                self.assertEqual(dk, h(t["dk"]), (g["parameterSet"], t["tcId"]))
                n += 1
        self.assertEqual(n, 75)

    def test_encapsulation_and_decapsulation(self):
        counts = {"encapsulation": 0, "decapsulation": 0}
        for g in groups("ML-KEM-encapDecap-FIPS203"):
            kem, f = MLKEM(g["parameterSet"], self.core), g["function"]
            for t in g["tests"]:
                where = (g["parameterSet"], f, t["tcId"])
                if f == "encapsulation":
                    key, ct = kem.encaps_internal(h(t["ek"]), h(t["m"]))
                    self.assertEqual(ct, h(t["c"]), where)
                    self.assertEqual(key, h(t["k"]), where)
                elif f == "decapsulation":
                    self.assertEqual(kem.decaps_internal(h(t["dk"]), h(t["c"])), h(t["k"]), where)
                else:
                    continue
                counts[f] += 1
        self.assertEqual(counts, {"encapsulation": 75, "decapsulation": 30})

    def test_the_input_checks(self):
        # Sections 7.2 and 7.3: host checks on bytes, no arithmetic in ρ;
        # the host's own and the transcription's must both agree with NIST.
        n = 0
        for g in groups("ML-KEM-encapDecap-FIPS203"):
            f, p = g["function"], g["parameterSet"]
            for t in g["tests"]:
                if f == "encapsulationKeyCheck":
                    for check in (mlkem.ek_check, ref.ek_check):
                        self.assertEqual(check(p, h(t["ek"])), t["testPassed"], (p, t["tcId"]))
                elif f == "decapsulationKeyCheck":
                    for check in (mlkem.dk_check, ref.dk_check):
                        self.assertEqual(check(p, h(t["dk"])), t["testPassed"], (p, t["tcId"]))
                else:
                    continue
                n += 1
        self.assertEqual(n, 60)


class Zeroize(unittest.TestCase):
    def test_the_kernels_work_after_zeroize(self):
        # The scratch stays allocated and is refilled by the next call.
        g = groups("ML-KEM-encapDecap-FIPS203")[1]
        kem = MLKEM(g["parameterSet"], "rho")
        t = g["tests"][0]
        for _ in range(2):
            self.assertEqual(kem.encaps_internal(h(t["ek"]), h(t["m"])), (h(t["k"]), h(t["c"])))
            kem.zeroize()


class ACVPOnTheReference(ACVP):
    """The same host on reference.py: the vectors judge the host too."""

    core = "reference"


if __name__ == "__main__":
    unittest.main()
