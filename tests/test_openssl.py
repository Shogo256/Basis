# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 2, a second oracle: OpenSSL's own ML-KEM (3.5 or newer), which
shares nothing with this code. Keys from the same (d, z) seed, ciphertexts
from the same message m, and the implicit-rejection key for a tampered
ciphertext must all agree byte for byte."""

import pathlib
import random
import re
import shutil
import subprocess
import tempfile
import unittest

from rhodium.mlkem import MLKEM

OPENSSL = shutil.which("openssl")
CASES = 8


def _has_mlkem():
    if not OPENSSL:
        return False
    out = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True)
    return "ML-KEM-768" in out.stdout


def _sections(text):
    """The hex blocks of `openssl pkey -text`, by label (seed, dk, ek)."""
    found, label = {}, None
    for line in text.splitlines():
        m = re.match(r"^([a-z]+):\s*$", line)
        if m:
            label = m.group(1)
            found[label] = ""
        elif label and re.match(r"^\s+[0-9a-f:]+$", line):
            found[label] += line.strip().replace(":", "")
    return {k: bytes.fromhex(v) for k, v in found.items()}


@unittest.skipUnless(_has_mlkem(), "needs OpenSSL 3.5 or newer with ML-KEM")
class OpenSSL(unittest.TestCase):
    def run_ssl(self, *args):
        out = subprocess.run([OPENSSL, *args], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_keys_ciphertexts_and_rejection_agree(self):
        rng = random.Random(20261018)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            key, pub, ct, ss = (str(tmp / n) for n in ("k.pem", "pub.pem", "ct.bin", "ss.bin"))
            for params in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
                kem = MLKEM(params, "rho")
                for case in range(CASES):
                    d, z, m = rng.randbytes(32), rng.randbytes(32), rng.randbytes(32)
                    where = (params, case)
                    self.run_ssl("genpkey", "-algorithm", params, "-pkeyopt", f"hexseed:{(d + z).hex()}", "-out", key)
                    theirs = _sections(self.run_ssl("pkey", "-in", key, "-text", "-noout"))
                    ek, dk = kem.keygen_internal(d, z)
                    self.assertEqual(ek, theirs["ek"], where)
                    self.assertEqual(dk, theirs["dk"], where)

                    self.run_ssl("pkey", "-in", key, "-pubout", "-out", pub)
                    self.run_ssl("pkeyutl", "-encap", "-inkey", pub, "-pubin",
                                 "-pkeyopt", f"hexikme:{m.hex()}", "-out", ct, "-secret", ss)
                    shared, c = kem.encaps_internal(ek, m)
                    self.assertEqual(c, pathlib.Path(ct).read_bytes(), where)
                    self.assertEqual(shared, pathlib.Path(ss).read_bytes(), where)
                    self.assertEqual(kem.decaps_internal(dk, c), shared, where)

                    # Flip one bit: both must reject implicitly, to J(z || c').
                    bad = bytearray(c)
                    bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
                    pathlib.Path(ct).write_bytes(bytes(bad))
                    self.run_ssl("pkeyutl", "-decap", "-inkey", key, "-in", ct, "-secret", ss)
                    rejected = kem.decaps_internal(dk, bytes(bad))
                    self.assertNotEqual(rejected, shared, where)
                    self.assertEqual(rejected, pathlib.Path(ss).read_bytes(), where)


if __name__ == "__main__":
    unittest.main()
