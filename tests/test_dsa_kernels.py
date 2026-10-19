# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 1 for ML-DSA: every kernel against the FIPS 204 transcription, on
random inputs and at the extremes; the high and low bits and Power2Round
over every coefficient in [0, q)."""

import unittest

import numpy as np

from rhodium import dsa_kernels as dk
from rhodium import dsa_reference as ref

Q = ref.Q
RNG = np.random.default_rng(204)


def rows(r, top=Q):
    return RNG.integers(0, top, (r, 256)).astype(np.float64)


def run(name, **inputs):
    return dk.kernel(name)(**inputs)


class Arithmetic(unittest.TestCase):
    def test_the_ntt_and_its_inverse(self):
        for r in (1, 4, 5, 6, 7, 8):
            f = rows(r)
            f[0, :4] = [0, 1, Q - 1, Q - 2]
            got = run(f"dsa_ntt_r{r}", F=f)
            self.assertEqual(got.tolist(), [ref.ntt([int(x) for x in p]) for p in f])
            if r == 1:
                continue  # c, the one polynomial alone, is only taken forward
            back = run(f"dsa_intt_r{r}", F=got)
            self.assertEqual(back.tolist(), f.tolist())
            self.assertEqual(run(f"dsa_intt_r{r}", F=f).tolist(), [ref.ntt_inv([int(x) for x in p]) for p in f])

    def test_t1_scaled_by_2_to_the_d(self):
        for k in (4, 6, 8):
            t = rows(k, 1 << 10)
            t[0, 0] = 1023
            got = run(f"dsa_ntt13_r{k}", T=t)
            self.assertEqual(got.tolist(), [ref.ntt([(int(x) << 13) % Q for x in p]) for p in t])

    def test_products_sums_and_differences(self):
        for k, l, g in dk.SHAPES.values():
            c = rows(1)
            c[0, :2] = [Q - 1, Q - 1]
            for r in (k, l):
                s = rows(r)
                s[0, :2] = [Q - 1, 1]
                self.assertEqual(run(f"dsa_pmul_r{r}", C=c, S=s).tolist(), [ref.mul([int(x) for x in c[0]], [int(x) for x in p]) for p in s])
                a, b = rows(r), rows(r)
                self.assertEqual(run(f"dsa_add_r{r}", A=a, B=b).tolist(), [ref.add([int(x) for x in p], [int(y) for y in q]) for p, q in zip(a, b)])
            a, b = rows(k), rows(k)
            self.assertEqual(run(f"dsa_sub_r{k}", A=a, B=b).tolist(), [ref.sub([int(x) for x in p], [int(y) for y in q]) for p, q in zip(a, b)])
            A = RNG.integers(0, Q, (k, l, 256)).astype(np.float64)
            v = rows(l)
            A[:, :, 0] = Q - 1
            v[:, 0] = Q - 1
            want = ref.matvec([[[int(x) for x in A[i, j]] for j in range(l)] for i in range(k)], [[int(x) for x in p] for p in v])
            columns = {f"A{j}": A[:, j, :] for j in range(l)} | {f"V{j}": v[j:j + 1] for j in range(l)}
            self.assertEqual(run(f"dsa_matvec_k{k}_l{l}", **columns).tolist(), want)

    def test_norms_and_counts(self):
        for k, l, g in dk.SHAPES.values():
            for r in (k, l):
                x = rows(r)
                self.assertEqual(run(f"dsa_norm_r{r}", X=x).tolist(), [ref.norm([[int(v) for v in p] for p in x])])
            h = RNG.integers(0, 2, (k, 256)).astype(np.float64)
            self.assertEqual(run(f"dsa_count_r{k}", H=h).tolist(), [int(h.sum())])
            w = rows(k)
            gamma2 = (Q - 1) // g
            want = max(abs(ref.low_bits(int(v), gamma2)) for v in w.ravel())
            self.assertEqual(run(f"dsa_lownorm{g}_r{k}", R=w).tolist(), [want])

    def test_hints(self):
        for k, l, g in dk.SHAPES.values():
            gamma2 = (Q - 1) // g
            w, c = rows(k), rows(k)
            want = [[ref.make_hint((-int(b)) % Q, (int(a) + int(b)) % Q, gamma2) for a, b in zip(pw, pc)] for pw, pc in zip(w, c)]
            self.assertEqual(run(f"dsa_makehint{g}_r{k}", W=w, C=c).tolist(), want)
            h = RNG.integers(0, 2, (k, 256)).astype(np.float64)
            want = [[ref.use_hint(int(a), int(b), gamma2) for a, b in zip(ph, pr)] for ph, pr in zip(h, w)]
            self.assertEqual(run(f"dsa_usehint{g}_r{k}", H=h, R=w).tolist(), want)


class EveryCoefficient(unittest.TestCase):
    """Power2Round and Decompose over all of [0, q), against the standard's
    definitions (mod±), each kernel called on k x 256 coefficients at a time."""

    def sweep(self, name, k, want):
        r = np.arange(Q, dtype=np.int64)
        cells = k * 256
        padded = np.concatenate([r, np.zeros((-Q) % cells, dtype=np.int64)]).astype(np.float64)
        out = np.concatenate([run(name, R=chunk.reshape(k, 256)).ravel() for chunk in padded.reshape(-1, cells)])[:Q]
        np.testing.assert_array_equal(out, want(r))

    def test_power2round(self):
        r0 = ((np.arange(Q) + 4095) % 8192) - 4095
        self.sweep("dsa_p2rhigh_r4", 4, lambda r: (r - r0) >> 13)
        self.sweep("dsa_p2rlow_r4", 4, lambda r: r0)

    def test_high_and_low_bits(self):
        for g, k in ((88, 4), (32, 6)):
            gamma2 = (Q - 1) // g
            r = np.arange(Q, dtype=np.int64)
            r0 = ((r + gamma2 - 1) % (2 * gamma2)) - (gamma2 - 1)
            wrap = (r - r0) == Q - 1
            r1 = np.where(wrap, 0, (r - r0) // (2 * gamma2))
            r0 = np.where(wrap, r0 - 1, r0)
            self.sweep(f"dsa_high{g}_r{k}", k, lambda _: r1)
            self.sweep(f"dsa_low{g}_r{k}", k, lambda _: r0)


if __name__ == "__main__":
    unittest.main()
