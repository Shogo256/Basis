# SPDX-License-Identifier: AGPL-3.0-only
"""The host's numpy byte coding and sampling against reference.py, which
follows FIPS 203 Algorithms 5-8 line by line."""

import random
import unittest

import numpy as np

from rhodium import mlkem, reference as ref


class Host(unittest.TestCase):
    def test_byte_coding(self):
        rng = random.Random(5)
        for d in (1, 4, 5, 10, 11, 12):
            m = ref.Q if d == 12 else 1 << d
            for _ in range(20):
                poly = [rng.randrange(m) for _ in range(256)]
                b = mlkem.byte_encode(d, np.array(poly))
                self.assertEqual(b, ref.byte_encode(d, poly), d)
                self.assertEqual(mlkem.byte_decode(d, b).reshape(-1).tolist(), ref.byte_decode(d, b), d)
        # 12-bit values at or above q decode reduced, as Algorithm 6 says.
        raw = bytes(rng.randrange(256) | 0xF0 for _ in range(384))
        self.assertEqual(mlkem.byte_decode(12, raw).reshape(-1).tolist(), ref.byte_decode(12, raw))

    def test_sampling(self):
        rng = random.Random(6)
        for k in (2, 3, 4):
            rho = rng.randbytes(32)
            want = [[ref.sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
            self.assertTrue(np.array_equal(mlkem.matrix(rho, k), np.array(want, dtype=np.float64)), k)
        for eta in (2, 3):
            for _ in range(20):
                b = rng.randbytes(64 * eta)
                self.assertEqual(mlkem.sample_cbd(eta, b).tolist(), ref.sample_poly_cbd(eta, b), eta)


if __name__ == "__main__":
    unittest.main()
