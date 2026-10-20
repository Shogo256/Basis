# SPDX-License-Identifier: AGPL-3.0-only
"""M7: the Lean proofs are of the kernels' sources as rhoc reads them.

formal/lean/Rhodium/Gen holds what `rhoc --emit-lean` writes from
kernels/mldsa.rho and kernels/mlkem.rho; the proofs link those definitions
to the theorems. A kernel source changed without writing them again would
leave the proofs about the old one, so this fails until they are.

With RHODIUM_LEAN=1 it also builds the proofs (`lake build`, about two
minutes and 7 GB): `lake` on the path, or $LAKE.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEAN = ROOT / "formal" / "lean"


class GeneratedDefinitions(unittest.TestCase):
    def test_generated_lean_is_current(self):
        run = subprocess.run([sys.executable, str(LEAN / "generate.py"), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    @unittest.skipUnless(os.environ.get("RHODIUM_LEAN") == "1", "RHODIUM_LEAN=1 builds the proofs")
    def test_proofs_build(self):
        lake = os.environ.get("LAKE") or shutil.which("lake")
        self.assertIsNotNone(lake, "lake not found")
        run = subprocess.run([lake, "build"], cwd=LEAN, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("sorry", run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
