# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 1 (spec §9): every ρ kernel against the FIPS 203 transcription, and
the algebra the NTT must satisfy, with a schoolbook product as the oracle."""

import unittest

import numpy as np
from hypothesis import HealthCheck, given, settings, strategies as st

from rhodium import reference as ref
from rhodium.kernels import kernel

Q = ref.Q
coeff = st.integers(min_value=0, max_value=Q - 1)
poly = st.lists(coeff, min_size=256, max_size=256)


def polys(n):
    return st.lists(poly, min_size=n, max_size=n)


def arr(p):
    return np.array(p, dtype=np.float64)


def same(got, want):
    return np.array_equal(np.asarray(got).reshape(-1), np.asarray(want, dtype=np.float64).reshape(-1))


def schoolbook(f, g):
    """f · g in Z_q[X]/(X^256 + 1), straight from the definition."""
    out = [0] * 512
    for i, a in enumerate(f):
        for j, b in enumerate(g):
            out[i + j] += a * b
    return [(out[i] - out[i + 256]) % Q for i in range(256)]


# A polynomial is 256 coefficients however small it is drawn, which the
# health checks take for a strategy that could be smaller.
LARGE = [HealthCheck.large_base_example, HealthCheck.data_too_large, HealthCheck.too_slow]
SETTINGS = settings(max_examples=40, deadline=None, suppress_health_check=LARGE)


class Kernels(unittest.TestCase):
    """Each kernel gives the transcription's coefficients, bit for bit."""

    @SETTINGS
    @given(st.sampled_from([2, 3, 4]), st.data())
    def test_ntt_and_its_inverse(self, k, data):
        f = data.draw(polys(k))
        self.assertTrue(same(kernel(f"ntt_k{k}")(F=arr(f)), [ref.ntt(p) for p in f]))
        self.assertTrue(same(kernel(f"intt_k{k}")(F=arr(f)), [ref.ntt_inv(p) for p in f]))

    @SETTINGS
    @given(poly)
    def test_the_single_inverse(self, f):
        self.assertTrue(same(kernel("intt_k1")(F=arr([f])), [ref.ntt_inv(f)]))

    @SETTINGS
    @given(st.sampled_from([2, 3, 4]), st.data())
    def test_base_case_products(self, k, data):
        f, g = data.draw(polys(k)), data.draw(polys(k))
        want = [ref.multiply_ntts(a, b) for a, b in zip(f, g)]
        self.assertTrue(same(kernel(f"basemul_k{k}")(A=arr(f), B=arr(g)), want))

    @SETTINGS
    @given(st.sampled_from([2, 3, 4]), st.data())
    def test_matrix_vector_and_inner_products(self, k, data):
        a = [data.draw(polys(k)) for _ in range(k)]
        s, e = data.draw(polys(k)), data.draw(polys(k))
        want = []
        for i in range(k):
            acc = e[i]
            for j in range(k):
                acc = ref.poly_add(acc, ref.multiply_ntts(a[i][j], s[j]))
            want.append(acc)
        self.assertTrue(same(kernel(f"matvec_k{k}")(A=arr(a), S=arr(s), E=arr(e)), want))
        acc = e[0]
        for i in range(k):
            acc = ref.poly_add(acc, ref.multiply_ntts(s[i], a[0][i]))
        self.assertTrue(same(kernel(f"inner_k{k}")(T=arr(s), R=arr(a[0]), E=arr([e[0]])), [acc]))

    @SETTINGS
    @given(st.sampled_from([1, 2, 3, 4]), st.data())
    def test_sums_and_differences(self, k, data):
        f, g = data.draw(polys(k)), data.draw(polys(k))
        self.assertTrue(same(kernel(f"add_k{k}")(A=arr(f), B=arr(g)), [ref.poly_add(a, b) for a, b in zip(f, g)]))
        if k == 1:
            self.assertTrue(same(kernel("sub_k1")(A=arr(f), B=arr(g)), [ref.poly_sub(f[0], g[0])]))

    def test_compression_over_every_coefficient(self):
        # Exhaustive: every x in [0, q) through every width, every y in
        # [0, 2^d) back. The rows are padded with zeros to fill the shape.
        for d, rows in ((10, 2), (10, 3), (11, 4), (4, 1), (5, 1), (1, 1)):
            cells = rows * 256
            for lo in range(0, Q, cells):
                xs = [lo + i if lo + i < Q else 0 for i in range(cells)]
                got = kernel(f"compress_d{d}_k{rows}")(X=arr(xs))
                self.assertTrue(same(got, [ref.compress(d, x) for x in xs]), (d, rows, lo))
            for lo in range(0, 1 << d, cells):
                ys = [lo + i if lo + i < (1 << d) else 0 for i in range(cells)]
                got = kernel(f"decompress_d{d}_k{rows}")(Y=arr(ys))
                self.assertTrue(same(got, [ref.decompress(d, y) for y in ys]), (d, rows, lo))


class Red24EveryInput(unittest.TestCase):
    """red24 multiplies by 1/q in single precision, so its rounding is part
    of what it computes: the compiled kernel, as the host calls it, is run
    on every X < 2^24 and each cell compared with X mod q."""

    def test_the_compiled_kernel_on_every_input(self):
        from rhodium import kernels as base
        text = base.DEFINITIONS.read_text(encoding="utf-8") + "{\n    X:◯ □ 4096 4096\n    (red24 X) → =\n}\n"
        k = base.Kernel("red24_every_input", text=text, extra=("--f32",))
        self.assertEqual(k.dtype, np.float32)
        x = np.arange(1 << 24, dtype=np.int64)
        out = k(X=x.astype(np.float32)).reshape(-1)
        self.assertTrue(np.array_equal(out.astype(np.int64), x % Q))


class Algebra(unittest.TestCase):
    """What the transform is for, checked on the ρ kernels alone."""

    @SETTINGS
    @given(st.sampled_from([2, 3, 4]), st.data())
    def test_the_inverse_undoes_the_transform(self, k, data):
        f = data.draw(polys(k))
        self.assertTrue(same(kernel(f"intt_k{k}")(F=kernel(f"ntt_k{k}")(F=arr(f))), f))

    @settings(max_examples=15, deadline=None, suppress_health_check=LARGE)
    @given(polys(2), polys(2))
    def test_the_transform_turns_products_into_base_case_products(self, f, g):
        # NTT(f · g) = NTT(f) ∘ NTT(g), with f · g the schoolbook product.
        prod = kernel("basemul_k2")(A=kernel("ntt_k2")(F=arr(f)), B=kernel("ntt_k2")(F=arr(g)))
        want = [schoolbook(a, b) for a, b in zip(f, g)]
        self.assertTrue(same(kernel("intt_k2")(F=prod), want))

    def test_edges(self):
        # All zeros and all q - 1: the extremes every bound in §5.7 is about.
        for k in (2, 3, 4):
            for v in (0, Q - 1):
                f = [[v] * 256 for _ in range(k)]
                self.assertTrue(same(kernel(f"ntt_k{k}")(F=arr(f)), [ref.ntt(p) for p in f]))
                self.assertTrue(same(kernel(f"intt_k{k}")(F=arr(f)), [ref.ntt_inv(p) for p in f]))
                a = [[[v] * 256] * k] * k
                want = [[(v + k * c) % Q for c in ref.multiply_ntts([v] * 256, [v] * 256)] for _ in range(k)]
                self.assertTrue(same(kernel(f"matvec_k{k}")(A=arr(a), S=arr(f), E=arr(f)), want))


if __name__ == "__main__":
    unittest.main()
