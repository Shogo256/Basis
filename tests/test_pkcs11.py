# SPDX-License-Identifier: AGPL-3.0-only
"""The PKCS#11 module (pkcs11/): built, loaded by a C application written
against p11-kit's 3.2 header alone (pkcs11/tests/client.c), and driven
through every ML-KEM and ML-DSA parameter set, with OpenSSL encapsulating
to the token's keys and verifying its signatures; the token's PINs, and
its keys kept from one process to the next. Skipped without cargo, a C
compiler, p11-kit's header or OpenSSL; the part through OpenSSL's
pkcs11-provider, without it."""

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

OPENSSL_CFLAGS = os.environ.get("OPENSSL_CFLAGS")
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
pkcs11-module-token-pin = file:{pin}
pkcs11-module-encode-provider-uri-to-pem = true
activate = 1
"""
SO_PIN, USER_PIN = "so-pin-1234", "user-pin-1"


def build():
    """The module and basis-token, built; the module's path."""
    run = subprocess.run(["cargo", "build", "--release", "--offline", "--quiet"], cwd=MODULE_DIR,
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    return MODULE_DIR / "target" / "release" / "libbasis_pkcs11.so"


def basis_token(token, *args, stdin=""):
    return subprocess.run([str(MODULE_DIR / "target" / "release" / "basis-token"), *args], input=stdin,
                          capture_output=True, text=True, env=dict(os.environ, BASIS_TOKEN_DIR=str(token)))


@unittest.skipUnless(shutil.which("cargo") and CC and shutil.which("openssl")
                     and (HEADER_DIR / "p11-kit" / "pkcs11.h").exists(), "needs cargo, cc, openssl, p11-kit")
class Pkcs11Module(unittest.TestCase):
    def test_an_application_uses_the_token(self):
        module = build()
        with tempfile.TemporaryDirectory() as tmp:
            token = pathlib.Path(tmp) / "token"
            client = pathlib.Path(tmp) / "client"
            cc = subprocess.run([CC, "-Wall", "-Wextra", "-Werror", "-O1", f"-I{HEADER_DIR}",
                                 str(MODULE_DIR / "tests" / "client.c"), "-o", str(client), "-ldl"],
                                capture_output=True, text=True)
            self.assertEqual(cc.returncode, 0, cc.stderr)
            tool = MODULE_DIR / "target" / "release" / "basis-token"
            run = subprocess.run([str(client), str(module), tmp], capture_output=True, text=True,
                                 env=dict(os.environ, BASIS_TOKEN_DIR=str(token), BASIS_TOKEN_TOOL=str(tool)))
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("\n0 failures", run.stdout)
            # Among them, basis-token as another process on the same token:
            # it sees what this one stored, and initialises the token again
            # under this one's login (formal/tla/Token.tla's cases).
            self.assertGreaterEqual(run.stdout.count("\nok "), 125, run.stdout)
            self.assertIn("ok    a destroyed key does not sign", run.stdout)

    @unittest.skipUnless(PROVIDER.exists() and (OPENSSL_CFLAGS or pathlib.Path("/usr/include/openssl/evp.h").exists()),
                         "needs pkcs11-provider ($PKCS11_PROVIDER) and OpenSSL's headers")
    def test_openssl_uses_the_token_through_pkcs11_provider(self):
        module = build()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            token = tmp / "token"
            init = basis_token(token, "init", "openssl test", stdin=f"{SO_PIN}\n{USER_PIN}\n")
            self.assertEqual(init.returncode, 0, init.stderr)
            (tmp / "pin").write_text(USER_PIN)
            # An application of an OpenSSL 3.5 or later: the one
            # $OPENSSL_CFLAGS and $OPENSSL_LIBS name, built with the
            # environment's compiler; else the system's, built by the
            # system's compiler alone, out of any Nix shell's environment.
            app = tmp / "via_openssl"
            src = [str(MODULE_DIR / "tests" / "via_openssl.c"), "-o", str(app)]
            if OPENSSL_CFLAGS:
                cc = subprocess.run([CC, "-Wall", "-Wextra", "-Werror", "-O1", *OPENSSL_CFLAGS.split(), *src,
                                     *os.environ.get("OPENSSL_LIBS", "-lcrypto").split()], capture_output=True, text=True)
            else:
                cc = subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-O1", *src, "-lcrypto"],
                                    capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
            self.assertEqual(cc.returncode, 0, cc.stderr)
            (tmp / "openssl.cnf").write_text(OPENSSL_CNF.format(provider=PROVIDER, module=module, pin=tmp / "pin"))
            log = tmp / "debug.log"
            env = dict(os.environ, OPENSSL_CONF=str(tmp / "openssl.cnf"), BASIS_TOKEN_DIR=str(token),
                       PKCS11_PROVIDER_DEBUG=f"file:{log},level:2")
            run = subprocess.run([str(app)], capture_output=True, text=True, env=env)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("\n0 failures", run.stdout)
            # The private operations reached the token, not OpenSSL's own.
            calls = log.read_text()
            for call, n in [("C_GenerateKeyPair", 6), ("C_Sign", 3), ("C_DecapsulateKey", 3)]:
                self.assertEqual(calls.count(f"Calling {call}\n"), n, call)

            # The openssl command, one process a step: a key made on the
            # token is there for the next command to use.
            def openssl(*args, conf=True):
                e = env if conf else {k: v for k, v in env.items() if k != "OPENSSL_CONF"}
                r = subprocess.run(["openssl", *args], capture_output=True, cwd=tmp, env=e)
                self.assertEqual(r.returncode, 0, f"openssl {' '.join(args)}: {r.stderr.decode()}")
                return r
            (tmp / "msg").write_bytes(b"signed in one process, by a key made in another")
            for alg, label in [("ML-DSA-65", "sig"), ("ML-KEM-768", "kem")]:
                openssl("genpkey", "-propquery", "?provider=pkcs11", "-algorithm", alg,
                        "-pkeyopt", f"pkcs11_uri:pkcs11:object={label}")
                openssl("pkey", "-pubin", "-in", f"pkcs11:object={label};type=public", "-out", f"{label}.pub.pem")
            # Signed on the token (in parts: -rawin streams the message),
            # verified by OpenSSL alone.
            openssl("pkeyutl", "-sign", "-inkey", "pkcs11:object=sig;type=private", "-rawin", "-in", "msg",
                    "-out", "sig.bin")
            openssl("pkeyutl", "-verify", "-pubin", "-inkey", "sig.pub.pem", "-rawin", "-in", "msg",
                    "-sigfile", "sig.bin", conf=False)
            # OpenSSL alone encapsulates; the token decapsulates.
            openssl("pkeyutl", "-encap", "-pubin", "-inkey", "kem.pub.pem", "-out", "ct.bin", "-secret", "ss1.bin",
                    conf=False)
            openssl("pkeyutl", "-decap", "-inkey", "pkcs11:object=kem;type=private", "-in", "ct.bin",
                    "-secret", "ss2.bin")
            self.assertEqual(len((tmp / "ss1.bin").read_bytes()), 32)
            self.assertEqual((tmp / "ss1.bin").read_bytes(), (tmp / "ss2.bin").read_bytes())
            # Without the PIN, the private key is not there.
            (tmp / "pin").write_text("not-the-pin")
            r = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", "pkcs11:object=sig;type=private", "-rawin",
                                "-in", "msg", "-out", "sig2.bin"], capture_output=True, cwd=tmp, env=env)
            self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
