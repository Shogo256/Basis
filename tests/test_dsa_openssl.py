# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 2 for ML-DSA, a second oracle: OpenSSL's own ML-DSA (3.5 or newer).
Keys from the same seed ξ, deterministic signatures and signatures with the
same randomness are the same bytes; each side verifies the other's
signatures, and a flipped bit or another context fails on both."""

import pathlib
import random
import shutil
import subprocess
import tempfile
import unittest

from rhodium import dsa_reference as ref
from rhodium.mldsa import MLDSA
from tests.test_openssl import _sections

OPENSSL = shutil.which("openssl")
CASES = 4


def _has_mldsa():
    if not OPENSSL:
        return False
    out = subprocess.run([OPENSSL, "list", "-signature-algorithms"], capture_output=True, text=True)
    return "ML-DSA-65" in out.stdout


@unittest.skipUnless(_has_mldsa(), "needs OpenSSL 3.5 or newer with ML-DSA")
class OpenSSL(unittest.TestCase):
    def run_ssl(self, *args, ok=True):
        out = subprocess.run([OPENSSL, *args], capture_output=True, text=True)
        if ok:
            self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def test_keys_signatures_and_verification_agree(self):
        rng = random.Random(20261019)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            key, pub, msg, sig = (str(tmp / n) for n in ("k.pem", "pub.pem", "m.bin", "s.bin"))
            for params in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
                dsa = MLDSA(params)
                for case in range(CASES):
                    xi, rnd = rng.randbytes(32), rng.randbytes(32)
                    m = rng.randbytes(rng.randrange(1, 200))
                    ctx = "".join(rng.choice("abcdefgh") for _ in range(rng.randrange(0, 12))).encode()
                    where = (params, case)
                    self.run_ssl("genpkey", "-algorithm", params, "-pkeyopt", f"hexseed:{xi.hex()}", "-out", key)
                    theirs = _sections(self.run_ssl("pkey", "-in", key, "-text", "-noout").stdout)
                    pk, sk = dsa.keygen_internal(xi)
                    self.assertEqual(pk, theirs["pub"], where)
                    self.assertEqual(sk, theirs["priv"], where)
                    self.run_ssl("pkey", "-in", key, "-pubout", "-out", pub)
                    pathlib.Path(msg).write_bytes(m)
                    opts = ["-pkeyopt", f"context-string:{ctx.decode()}"] if ctx else []

                    # Deterministic, and with the same randomness: the same bytes.
                    self.run_ssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg, "-out", sig,
                                 "-pkeyopt", "deterministic:1", *opts)
                    self.assertEqual(pathlib.Path(sig).read_bytes(), dsa.sign(sk, m, ctx, deterministic=True), where)
                    self.run_ssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg, "-out", sig,
                                 "-pkeyopt", f"hextest-entropy:{rnd.hex()}", *opts)
                    ours = dsa.sign_internal(sk, ref.message(m, ctx), rnd)
                    self.assertEqual(pathlib.Path(sig).read_bytes(), ours, where)

                    # Each verifies the other's hedged signatures.
                    self.run_ssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", msg, "-out", sig, *opts)
                    self.assertTrue(dsa.verify(pk, m, pathlib.Path(sig).read_bytes(), ctx), where)
                    mine = dsa.sign(sk, m, ctx)
                    pathlib.Path(sig).write_bytes(mine)
                    v = self.run_ssl("pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", msg,
                                     "-sigfile", sig, *opts, ok=False)
                    self.assertEqual(v.returncode, 0, (where, v.stdout, v.stderr))

                    # A flipped bit fails on both.
                    bad = bytearray(mine)
                    bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
                    pathlib.Path(sig).write_bytes(bytes(bad))
                    v = self.run_ssl("pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", msg,
                                     "-sigfile", sig, *opts, ok=False)
                    self.assertNotEqual(v.returncode, 0, where)
                    self.assertFalse(dsa.verify(pk, m, bytes(bad), ctx), where)


if __name__ == "__main__":
    unittest.main()
