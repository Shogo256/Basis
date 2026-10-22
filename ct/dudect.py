# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 5 of the spec (§9), dynamic part: is a kernel's time independent of
its secret inputs? A dudect-style test: each kernel is run N times per
class, class 0 with one fixed secret, class 1 with a fresh random one, the
classes interleaved at random. The inputs are written ahead in batches of
64 by one pass for both classes, and a call only points the kernel at its
own, so nothing just before a call depends on its class; every call is
timed alone with rdtscp (ct/dudect.c). --same runs A/A: class 1 gets the
fixed value too, which shows the t this machine gives when nothing differs. Welch's t is computed on all measurements
and, as dudect does, on the measurements below a range of percentiles
(cropping the long tail that interrupts and frequency changes put there). The test fails when
any |t| reaches 4.5. Public inputs (the matrix, the tables) are fixed.

    python3 ct/dudect.py [--n 1000000] [KERNEL ...]
"""

import argparse
import ctypes
import pathlib
import subprocess
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from basis import dsa_kernels, kernels  # noqa: E402

Q = 3329
DQ = 8380417
BATCH = 64  # as in ct/dudect.c

# kernel: (secret inputs, value range of each: q for coefficients, else 2^d)
SECRETS = {
    "ntt_k3": {"F": Q},
    "intt_k3": {"F": Q},
    "matvec_k3": {"S": Q, "E": Q},
    "inner_k3": {"T": Q, "R": Q},
    "compress_d10_k3": {"X": Q},
    "compress_d1_k1": {"X": Q},
    "decompress_d10_k3": {"Y": 1 << 10},
    "add_k3": {"A": Q, "B": Q},
    # ML-DSA (FIPS 204): s1 and t0 through the NTTs, the mask y through the
    # matrix product, w through HighBits, LowBits and the hint, z's norm.
    "dsa_ntt_r4": {"F": DQ},
    "dsa_intt_r4": {"F": DQ},
    "dsa_pmul_r4": {"S": DQ},
    "dsa_matvec_k4_l4": {"V0": DQ, "V1": DQ, "V2": DQ, "V3": DQ},
    "dsa_add_r4": {"A": DQ, "B": DQ},
    "dsa_p2rlow_r4": {"R": DQ},
    "dsa_high88_r4": {"R": DQ},
    "dsa_lownorm88_r4": {"R": DQ},
    "dsa_makehint88_r4": {"W": DQ, "C": DQ},
    "dsa_norm_r4": {"X": DQ},
}


def harness():
    so = ROOT / "build" / "ct" / "dudect.so"
    so.parent.mkdir(parents=True, exist_ok=True)
    src = ROOT / "ct" / "dudect.c"
    if not so.exists() or so.stat().st_mtime < src.stat().st_mtime:
        subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-o", str(so), str(src)], check=True)
    lib = ctypes.CDLL(str(so))
    lib.measure.restype = None
    lib.measure_f32.restype = None
    return lib


def welch(a, b):
    va, vb = a.var(ddof=1), b.var(ddof=1)
    return (a.mean() - b.mean()) / np.sqrt(va / len(a) + vb / len(b))


def test(name, n, lib, rng, same=False):
    dsa = name.startswith("dsa_")
    k = (dsa_kernels if dsa else kernels).kernel(name)
    secrets = SECRETS[name]
    top = DQ if dsa else Q
    table = k._table
    # The kernel's own precision: ML-KEM's single, ML-DSA's binary64.
    dt = k.dtype
    single = dt == np.float32
    # Public data inputs (the matrix A of matvec) are drawn once and fixed.
    keep = []
    for space, (slot, cells) in k.inputs.items():
        if space not in secrets:
            buf = rng.integers(0, top, cells).astype(dt)
            keep.append(buf)
            table[slot] = buf.ctypes.data
    slots, batch, fixed, cells, bounds = [], [], [], [], []
    for space, bound in secrets.items():
        slot, c = k.inputs[space]
        slots.append(slot)
        cells.append(c)
        bounds.append(bound)
        batch.append(np.zeros(BATCH * c, dtype=dt))
        fixed.append(rng.integers(0, bound, c).astype(dt))
    out = np.empty(k.output_shape, dtype=dt)
    table[k._out] = out.ctypes.data
    classes = rng.integers(0, 2, n).astype(np.uint8)
    cycles = np.empty(n, dtype=np.uint64)
    ns = len(slots)
    P = ctypes.POINTER(ctypes.c_float if single else ctypes.c_double)
    (lib.measure_f32 if single else lib.measure)(ctypes.cast(k.lib.rho_kernel_exec_spaces, ctypes.c_void_p), table, ctypes.c_long(ns),
                (ctypes.c_long * ns)(*slots), (P * ns)(*[b.ctypes.data_as(P) for b in batch]),
                (P * ns)(*[f.ctypes.data_as(P) for f in fixed]), (ctypes.c_long * ns)(*cells), (ctypes.c_long * ns)(*bounds), ctypes.c_long(n),
                classes.ctypes.data_as(ctypes.c_void_p), ctypes.c_uint64(int(rng.integers(1, 2**63))),
                ctypes.c_int(int(same)), cycles.ctypes.data_as(ctypes.c_void_p))
    c = cycles.astype(np.float64)
    a, b = c[classes == 0], c[classes == 1]
    ts = {"all": welch(a, b)}
    for p in (50, 75, 90, 95, 99):
        cut = np.percentile(c, p)
        ts[f"<p{p}"] = welch(a[a < cut], b[b < cut])
    worst = max(abs(t) for t in ts.values())
    return worst, ts, np.median(a), np.median(b)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("names", nargs="*", default=list(SECRETS))
    parser.add_argument("--n", type=int, default=1_000_000)
    parser.add_argument("--same", action="store_true",
                        help="an A/A run: class 1 gets the fixed value too, to see what t the machine gives alone")
    args = parser.parse_args()
    lib = harness()
    rng = np.random.default_rng(20261018)
    failed = 0
    for name in args.names:
        worst, ts, med0, med1 = test(name, args.n, lib, rng, args.same)
        verdict = "pass" if worst < 4.5 else "FAIL"
        detail = ", ".join(f"{k} {v:+.2f}" for k, v in ts.items())
        print(f"{name:18s} {verdict}: max |t| {worst:.2f} over {args.n} calls "
              f"(median cycles fixed {med0:.0f}, random {med1:.0f}; t: {detail})", flush=True)
        failed += verdict != "pass"
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
