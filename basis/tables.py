# SPDX-License-Identifier: AGPL-3.0-only
"""The public tables the kernels read, built once by the host.

ρ has no array literals, so the twiddles and the butterfly wiring come in as
input spaces. Each is a public constant of FIPS 203; nothing here depends on
a secret. Layer l of the forward NTT has blocks of 2*len cells, len = 128 >> l;
layer l of the inverse runs len = 2 << l, which is forward layer 6 - l, so the
inverse reuses PARTNER and UPPER in reverse order and needs only its own ζ.
"""

import numpy as np

Q = 3329
N = 256


def _bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


def _zeta(i):
    return pow(17, _bitrev7(i), Q)


def build():
    zeta = np.zeros((7, N))
    izeta = np.zeros((7, N))
    partner = np.zeros((7, N))
    upper = np.zeros((7, N))
    for layer in range(7):
        length = 128 >> layer
        for j in range(N):
            block = j // (2 * length)
            # Algorithm 9 numbers its ζ from 1, a block at a time: layer l
            # has 2^l blocks and starts at index 2^l.
            zeta[layer, j] = _zeta((1 << layer) + block)
            hi = (j % (2 * length)) >= length
            upper[layer, j] = 1.0 if hi else 0.0
            partner[layer, j] = j - length if hi else j + length
        # Algorithm 10 counts down from 127: the inverse layer with blocks of
        # 2*len (len = 2 << layer) has nb = 128 / len blocks and uses
        # indices 2nb - 1 down to nb.
        ilen = 2 << layer
        nb = 128 // ilen
        for j in range(N):
            izeta[layer, j] = _zeta(2 * nb - 1 - j // (2 * ilen))
    pair = np.array([float(j ^ 1) for j in range(N)])
    odd = np.array([float(j & 1) for j in range(N)])
    gamma = np.array([float(pow(17, 2 * _bitrev7(j // 2) + 1, Q)) for j in range(N)])
    return {
        "ZETA": zeta,
        "IZETA": izeta,
        "PARTNER": partner,
        "UPPER": upper,
        "PAIR": pair,
        "ODD": odd,
        "GAMMA": gamma,
    }


TABLES = build()

# Each layer's row of the four 7 x 256 tables as an input of its own (ZETA0
# .. ZETA6, and so on): a row is then a declared space a layer reads as it
# is, where slicing it inside the kernel would cost two sweeps per table per
# layer (a take applies to a declared space only, so `1 ↑0 (l ↓0 ZETA)` must
# be flowed through a space first).
ROWS = {f"{name}{layer}": TABLES[name][layer]
        for name in ("ZETA", "IZETA", "PARTNER", "UPPER") for layer in range(7)}
ROWS.update({name: TABLES[name] for name in ("PAIR", "ODD", "GAMMA")})
