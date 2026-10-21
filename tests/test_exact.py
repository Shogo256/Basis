# SPDX-License-Identifier: AGPL-3.0-only
"""The step from whole numbers to floating point (formal/z3/exact.py):
every intermediate value of every scalar function bounded from the source,
under 2^53 for ML-DSA's binary64 and 2^24 for ML-KEM's single precision,
with the reductions' ranges and every call's arguments proved by Z3 over
the integers; ML-KEM's red24, Compress and Decompress on every input in
IEEE single precision; and the quick direct proofs, IEEE arithmetic
against the integers by Z3. The slow direct proofs (bitwuzla, up to an
hour each) are run by hand: python3 formal/z3/exact.py. Skipped without
z3 (the dev shell's python has it)."""

import importlib.util
import subprocess
import sys
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "formal" / "z3" / "exact.py"
QUICK = ["red_sub", "centred", "ipick", "p2r_high", "quot_32", "high_32", "rfix",
         "decompress_d1", "decompress_d4", "decompress_d5", "decompress_d10", "decompress_d11",
         "compress_d1", "compress_d10"]


def run(*args):
    r = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=3600)
    return r.returncode, r.stdout + r.stderr


@unittest.skipUnless(importlib.util.find_spec("z3") and importlib.util.find_spec("numpy"), "needs z3 and numpy")
class FloatingPointIsExact(unittest.TestCase):
    def test_every_value_is_a_whole_number_the_format_holds(self):
        rc, out = run("--bounds", "--timeout", "600")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 over", out)
        self.assertNotIn("FAIL", out, out)
        self.assertGreaterEqual(out.count("ok  "), 48, out)

    def test_red24_compress_and_decompress_on_every_input(self):
        rc, out = run("--exhaustive")
        self.assertEqual(rc, 0, out)
        self.assertIn("red24          all 16777216 inputs in single precision: 0 differ", out)

    def test_the_quick_direct_proofs(self):
        rc, out = run(*QUICK, "--z3-timeout", "120", "--timeout", "300")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 not proved", out)


if __name__ == "__main__":
    unittest.main()
