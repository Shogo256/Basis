# SPDX-License-Identifier: AGPL-3.0-only
"""The crate's hand-written hashes (host/src/hash.rs) against Python's
hashlib, an implementation they share nothing with: SHA-224 to SHA-512,
SHA-512/224 and /256, SHA3-224 to -512 and SHAKE128 and SHAKE256, on
messages of every length to 600 bytes (every block boundary of every rate),
longer ones, and SHAKE outputs of many lengths."""

import hashlib
import pathlib
import random
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALGORITHMS = ["sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256",
              "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256"]


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class Hashes(unittest.TestCase):
    def test_every_hash_agrees_with_hashlib(self):
        build = subprocess.run(["cargo", "build", "--release", "--offline", "--quiet", "--example", "hashcheck"],
                               cwd=ROOT / "host", capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        rng = random.Random(20261023)
        lengths = list(range(600)) + [1000, 4095, 4096, 4097, 65537]
        cases = []
        for n in lengths:
            m = rng.randbytes(n)
            for alg in ALGORITHMS:
                out = rng.randrange(1, 700) if alg.startswith("shake") else 0
                cases.append((alg, out, m))
        lines = "".join(f"{a} {o} {m.hex()}\n" for a, o, m in cases)
        run = subprocess.run([str(ROOT / "host" / "target" / "release" / "examples" / "hashcheck")],
                             input=lines, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        got = run.stdout.split("\n")
        for (alg, out, m), digest in zip(cases, got):
            h = hashlib.new(alg, m)
            want = h.hexdigest(out) if alg.startswith("shake") else h.hexdigest()
            self.assertEqual(digest, want, f"{alg}, {len(m)} bytes")
        self.assertEqual(len([g for g in got if g]), len(cases))


if __name__ == "__main__":
    unittest.main()
