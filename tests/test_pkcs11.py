# SPDX-License-Identifier: AGPL-3.0-only
"""The PKCS#11 module (pkcs11/): built, loaded by a C application written
against p11-kit's 3.2 header alone (pkcs11/tests/client.c), and driven
through every ML-KEM and ML-DSA parameter set, with OpenSSL encapsulating
to the token's keys and verifying its signatures. Skipped without cargo,
a C compiler, p11-kit's header or OpenSSL."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULE_DIR = ROOT / "pkcs11"
HEADER_DIR = pathlib.Path(os.environ.get("PKCS11_INCLUDE", "/usr/include/p11-kit-1"))
# The environment's own compiler first: a system compiler run inside a Nix
# shell takes the system's libc headers but links the shell's libc, and the
# client it builds dies in its stack checks.
CC = (shutil.which(os.environ.get("CC", "")) if os.environ.get("CC") else None) \
    or shutil.which("cc") or shutil.which("clang-22") or shutil.which("clang")


@unittest.skipUnless(shutil.which("cargo") and CC and shutil.which("openssl")
                     and (HEADER_DIR / "p11-kit" / "pkcs11.h").exists(), "needs cargo, cc, openssl, p11-kit")
class Pkcs11Module(unittest.TestCase):
    def test_an_application_uses_the_token(self):
        build = subprocess.run(["cargo", "build", "--release", "--offline", "--quiet"], cwd=MODULE_DIR,
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        module = MODULE_DIR / "target" / "release" / "libbasis_pkcs11.so"
        with tempfile.TemporaryDirectory() as tmp:
            client = pathlib.Path(tmp) / "client"
            cc = subprocess.run([CC, "-Wall", "-Wextra", "-Werror", "-O1", f"-I{HEADER_DIR}",
                                 str(MODULE_DIR / "tests" / "client.c"), "-o", str(client), "-ldl"],
                                capture_output=True, text=True)
            self.assertEqual(cc.returncode, 0, cc.stderr)
            run = subprocess.run([str(client), str(module), tmp], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("\n0 failures", run.stdout)
            self.assertGreaterEqual(run.stdout.count("\nok "), 90, run.stdout)


if __name__ == "__main__":
    unittest.main()
