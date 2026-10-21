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

PROVIDER = pathlib.Path(os.environ.get("PKCS11_PROVIDER", "/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so"))
OPENSSL_CNF = """openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect
[default_sect]
activate = 1
[pkcs11_sect]
module = {provider}
pkcs11-module-path = {module}
activate = 1
"""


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

    @unittest.skipUnless(PROVIDER.exists() and pathlib.Path("/usr/include/openssl/evp.h").exists(),
                         "needs pkcs11-provider ($PKCS11_PROVIDER) and OpenSSL's headers")
    def test_openssl_uses_the_token_through_pkcs11_provider(self):
        build = subprocess.run(["cargo", "build", "--release", "--offline", "--quiet"], cwd=MODULE_DIR,
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        module = MODULE_DIR / "target" / "release" / "libbasis_pkcs11.so"
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            # An application of the system's OpenSSL, so built by the
            # system's compiler alone, out of any Nix shell's environment.
            app = tmp / "via_openssl"
            cc = subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-O1",
                                 str(MODULE_DIR / "tests" / "via_openssl.c"), "-o", str(app), "-lcrypto"],
                                capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
            self.assertEqual(cc.returncode, 0, cc.stderr)
            (tmp / "openssl.cnf").write_text(OPENSSL_CNF.format(provider=PROVIDER, module=module))
            log = tmp / "debug.log"
            env = dict(os.environ, OPENSSL_CONF=str(tmp / "openssl.cnf"),
                       PKCS11_PROVIDER_DEBUG=f"file:{log},level:2")
            run = subprocess.run([str(app)], capture_output=True, text=True, env=env)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("\n0 failures", run.stdout)
            # The private operations reached the token, not OpenSSL's own.
            calls = log.read_text()
            for call, n in [("C_GenerateKeyPair", 6), ("C_Sign", 3), ("C_DecapsulateKey", 3)]:
                self.assertEqual(calls.count(f"Calling {call}\n"), n, call)


if __name__ == "__main__":
    unittest.main()
