# SPDX-License-Identifier: AGPL-3.0-only
"""The ρ kernels of ML-DSA: generated per shape, compiled by rhoc, called by
the host, as rhodium/kernels.py does for ML-KEM (whose loader they share).

Every kernel is kernels/mldsa.rho (the functions) followed by a block of
declarations and calls written here; its name starts with `dsa_`. The
tables are public constants of FIPS 204, built once below.
"""

import pathlib

import numpy as np

from . import kernels as base

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFINITIONS = ROOT / "kernels" / "mldsa.rho"

Q = 8380417
N = 256
LAYERS = 8

# name: (k, l, the divisor of q - 1 that gives γ2), Table 1 of FIPS 204.
SHAPES = {"ML-DSA-44": (4, 4, 88), "ML-DSA-65": (6, 5, 32), "ML-DSA-87": (8, 7, 32)}


# --- the tables ---------------------------------------------------------------------

def _bitrev8(m):
    return int(f"{m:08b}"[::-1], 2)


def build_tables():
    """Each NTT layer's row of ζ (forward: Algorithm 41's ζ^BitRev8(m); inverse:
    Algorithm 42's, its sign folded into the upper half's difference), of
    partners and of halves. Forward layer l has blocks of 2·len cells, len =
    128 >> l; inverse layer l runs len = 1 << l, which is forward layer 7 - l,
    so the inverse reuses PARTNER and UPPER in reverse order."""
    zetas = [pow(1753, _bitrev8(m), Q) for m in range(N)]
    rows = {}
    for layer in range(LAYERS):
        length = 128 >> layer
        z, partner, upper = np.zeros(N), np.zeros(N), np.zeros(N)
        for j in range(N):
            z[j] = zetas[(1 << layer) + j // (2 * length)]
            hi = (j % (2 * length)) >= length
            upper[j] = 1.0 if hi else 0.0
            partner[j] = j - length if hi else j + length
        ilen = 1 << layer
        nb = 128 // ilen
        iz = np.array([float(zetas[2 * nb - 1 - j // (2 * ilen)]) for j in range(N)])
        rows[f"ZETA{layer}"] = z
        rows[f"IZETA{layer}"] = iz
        rows[f"PARTNER{layer}"] = partner
        rows[f"UPPER{layer}"] = upper
    return rows


ROWS = build_tables()


# --- the programs ----------------------------------------------------------------------

def _declare(name, *shape):
    return f"    {name}:◯ □ {' '.join(str(d) for d in shape)}"


def _layer_rows(*tables):
    return [_declare(f"{t}{l}", 1, N) for t in tables for l in range(LAYERS)]


def ntt(rows, scaled=False):
    """Algorithm 41 on each row; `scaled` first multiplies by 2^d, for t1 in
    Verify (t1 < 2^10, so t1·2^13 < q)."""
    lines = [_declare("T" if scaled else "F", rows, N)] + _layer_rows("ZETA", "PARTNER", "UPPER")
    if scaled:
        lines.append("    (T × 8192.0) → F")
    src = "F"
    for l in range(LAYERS):
        dst = "=" if l == LAYERS - 1 else f"F{l + 1}"
        lines.append(f"    (layer {src} ZETA{l} PARTNER{l} UPPER{l}) → {dst}")
        src = dst
    return lines


def intt(rows):
    """Algorithm 42 on each row, then times 256^-1 = 8347681 mod q."""
    lines = [_declare("F", rows, N)] + _layer_rows("IZETA", "PARTNER", "UPPER")
    src = "F"
    for l in range(LAYERS):
        dst = f"G{l + 1}"
        lines.append(f"    (ilayer {src} IZETA{l} PARTNER{LAYERS - 1 - l} UPPER{LAYERS - 1 - l}) → {dst}")
        src = dst
    lines.append(f"    (red46 ({src} × 8347681.0)) → =")
    return lines


def pmul(rows):
    """ĉ ∘ v̂: one polynomial (1 × 256, stretched) times each row, pointwise."""
    return [_declare("C", 1, N), _declare("S", rows, N), "    (red46 (C × S)) → ="]


def matvec(k, l):
    """Â ∘ v̂ (Algorithm 48): column j of Â (A_j, k x 256) times entry j of v̂
    (V_j, 1 x 256, stretched over the k rows), reduced, summed over j; a sum
    of l ≤ 7 residues is under 7q < 2^27. The columns come in one by one so
    that nothing of k x l x 256 is made: for ML-DSA-87 that is 112 KB, which
    ρ would keep between calls, and the kernel would not be reentrant."""
    terms = [f"(red46 (A{j} × V{j}))" for j in range(l)]
    total = terms[0]
    for term in terms[1:]:
        total = f"({total} + {term})"
    return ([_declare(f"A{j}", k, N) for j in range(l)] + [_declare(f"V{j}", 1, N) for j in range(l)]
            + [f"    (red27 {total}) → ="])


def add(rows):
    return [_declare("A", rows, N), _declare("B", rows, N), "    (red_sub (A + B)) → ="]


def sub(rows):
    return [_declare("A", rows, N), _declare("B", rows, N), "    (red_sub ((A - B) + 8380417.0)) → ="]


def p2r(rows, part):
    """Algorithm 35's r1 (`high`) or r0 (`low`, in (-4096, 4096])."""
    return [_declare("R", rows, N), f"    (p2r_{part} R) → ="]


def high(rows, g):
    """Algorithm 37, HighBits, for γ2 = (q - 1) / g."""
    return [_declare("R", rows, N), f"    (high_{g} R) → ="]


def low(rows, g):
    """Algorithm 38, LowBits, in (-γ2, γ2]: for the checks (the host takes
    only its norm)."""
    return [_declare("R", rows, N), f"    (low_{g} R) → ="]


def lownorm(rows, g):
    """||LowBits(r)||∞ over every row (Algorithm 38): one value."""
    return [_declare("R", rows, N), f"    (abs (low_{g} R)) → A", "    (◇>0 (◇>1 A)) → ="]


def makehint(rows, g):
    """Algorithm 39 as Sign calls it, MakeHint(-ct0, w - cs2 + ct0): with
    W = w - cs2 and C = ct0, r + z = W, so the hint is whether HighBits of
    W + C and of W differ."""
    return [_declare("W", rows, N), _declare("C", rows, N),
            f"    (high_{g} W) → H0",
            f"    (high_{g} (red_sub (W + C))) → H1",
            "    ((ind ((H1 - H0) > 0.5)) + (ind ((H0 - H1) > 0.5))) → ="]


def usehint(rows, g):
    """Algorithm 40: r1 moved up (r0 > 0) or down where the hint is 1, mod
    m = (q - 1) / 2γ2."""
    m = {88: 44, 32: 16}[g]
    return [_declare("H", rows, N), _declare("R", rows, N),
            f"    (high_{g} R) → R1",
            f"    (low_{g} R) → R0",
            "    ((R1 + (H × (ind (R0 > 0.0)))) - (H × (ind (R0 < 0.5)))) → V",
            f"    ((V + ({m}.0 × (ind (V < -0.5)))) - ({m}.0 × (ind (V > {m - 0.5})))) → ="]


def norm(rows):
    """||v||∞ of a vector of polynomials mod q: one value."""
    return [_declare("X", rows, N), "    (centred X) → A", "    (◇>0 (◇>1 A)) → ="]


def count(rows):
    """The number of 1s in a hint vector: one value."""
    return [_declare("H", rows, N), "    (◇+0 (◇+1 H)) → ="]


def catalogue():
    """Every kernel the three parameter sets use, by name."""
    progs = {}
    for k, l, g in SHAPES.values():
        for r in (1, k, l):
            progs[f"dsa_ntt_r{r}"] = ntt(r)
            progs[f"dsa_intt_r{r}"] = intt(r)
        for r in (k, l):
            progs[f"dsa_pmul_r{r}"] = pmul(r)
            progs[f"dsa_add_r{r}"] = add(r)
            progs[f"dsa_norm_r{r}"] = norm(r)
        progs[f"dsa_ntt13_r{k}"] = ntt(k, scaled=True)
        progs[f"dsa_matvec_k{k}_l{l}"] = matvec(k, l)
        progs[f"dsa_sub_r{k}"] = sub(k)
        progs[f"dsa_p2rhigh_r{k}"] = p2r(k, "high")
        progs[f"dsa_p2rlow_r{k}"] = p2r(k, "low")
        progs[f"dsa_high{g}_r{k}"] = high(k, g)
        progs[f"dsa_low{g}_r{k}"] = low(k, g)
        progs[f"dsa_lownorm{g}_r{k}"] = lownorm(k, g)
        progs[f"dsa_makehint{g}_r{k}"] = makehint(k, g)
        progs[f"dsa_usehint{g}_r{k}"] = usehint(k, g)
        progs[f"dsa_count_r{k}"] = count(k)
    return progs


def source(name):
    body = catalogue()[name]
    return DEFINITIONS.read_text(encoding="utf-8") + "{\n" + "\n".join(body) + "\n}\n"


def build(name, extra=()):
    return base.build(name, extra, text=source(name))


_loaded = {}


def kernel(name):
    if name not in _loaded:
        _loaded[name] = base.Kernel(name, text=source(name), rows=ROWS)
    return _loaded[name]


def zeroize():
    for k in _loaded.values():
        k.zeroize()
