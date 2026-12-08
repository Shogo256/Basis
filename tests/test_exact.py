# SPDX-License-Identifier: AGPL-3.0-only
"""The step from whole numbers to floating point (formal/z3/exact.py):
every intermediate value of every scalar function bounded from the source,
under 2^53 for ML-DSA's binary64 and 2^24 for ML-KEM's single precision,
with the reductions' ranges and every call's arguments proved by Z3 over
the integers; ML-KEM's red24, Compress and Decompress on every input in
IEEE single precision; and the quick direct proofs, IEEE arithmetic
against the integers by Z3. The slow direct proofs (bitwuzla, up to an
hour each) are run weekly (.github/workflows/heavy.yml) and by hand:
python3 formal/z3/exact.py. Skipped without z3 (the dev shell's python
has it)."""

import importlib.util
import os
import shutil
import tempfile
import subprocess
import sys
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "formal" / "z3" / "exact.py"
QUICK = ["red_sub", "centred", "ipick", "p2r_high", "quot_32", "high_32", "rfix",
         "decompress_d1", "decompress_d4", "decompress_d5", "decompress_d10", "decompress_d11",
         "compress_d1", "compress_d10"]


def run(*args, env=None):
    r = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=3600, env=env)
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

    def test_a_proof_recorded_as_unsettled_is_reported_open_not_failed(self):
        rc, out = run("red46", "--z3-timeout", "2", "--open-timeout", "4")
        self.assertEqual(rc, 0, out)
        self.assertIn("open  ML-DSA  red46", out)
        self.assertIn("0 not proved; 1 left open", out)

    def test_any_other_proof_left_unknown_fails(self):
        rc, out = run("fold23", "--z3-timeout", "2", "--timeout", "4")
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL  ML-DSA  fold23", out)

    @unittest.skipUnless(shutil.which("bitwuzla"), "needs bitwuzla")
    def test_a_solver_that_gives_no_verdict_is_an_error_not_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            fake = pathlib.Path(d) / "bitwuzla"
            fake.write_text("#!/bin/sh\necho \"[error] undefined symbol\" >&2\nexit 1\n")
            fake.chmod(0o755)
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"])
            rc, out = run("red46", "--z3-timeout", "2", "--open-timeout", "4", env=env)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("bitwuzla gave no verdict", out)
        self.assertNotIn("open  ", out)

    def test_the_query_bitwuzla_is_given_has_only_smt_lib_symbols(self):
        # Z3 rewrites a remainder by a constant to its own bvurem_i once it
        # has tried the query; red24's must reach bitwuzla as bvurem.
        with tempfile.TemporaryDirectory() as d:
            fake = pathlib.Path(d) / "bitwuzla"
            fake.write_text("#!/bin/sh\ngrep -q bvurem \"$1\" && ! grep -q _i \"$1\" && echo unknown\n")
            fake.chmod(0o755)
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"])
            rc, out = run("red24", "--z3-timeout", "2", "--timeout", "4", env=env)
        self.assertIn("unknown by bitwuzla", out)
        self.assertNotIn("no verdict", out)


if __name__ == "__main__":
    unittest.main()
