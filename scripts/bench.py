# SPDX-License-Identifier: AGPL-3.0-only
"""The numbers of the spec's §10, measured: each kernel called through
rho_kernel_exec_spaces in a tight loop (the pointer table built once, as a C
caller would; best of 20 batches), and the host's KeyGen, Encaps and Decaps
for each parameter set (best and median of 300). Run it on a quiet machine.

    python3 scripts/bench.py
"""

import ctypes
import pathlib
import sys
import time

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rhodium import kernels  # noqa: E402
from rhodium.mlkem import MLKEM  # noqa: E402

Q = 3329


def kernel_us(name, rng, batches=20, per=200):
    k = kernels.kernel(name)
    keep = []
    for space, (slot, cells) in k.inputs.items():
        top = 2 if space == "Y" else Q
        buf = rng.integers(0, top, cells).astype(k.dtype)
        keep.append(buf)
        k._table[slot] = buf.ctypes.data
    out = np.empty(k.output_shape, dtype=k.dtype)
    k._table[k._out] = out.ctypes.data
    run = k.lib.rho_kernel_exec_spaces
    table = k._table
    for _ in range(per):
        run(table)
    best = float("inf")
    for _ in range(batches):
        t = time.perf_counter()
        for _ in range(per):
            run(table)
        best = min(best, (time.perf_counter() - t) / per)
    return best * 1e6


def main():
    rng = np.random.default_rng(1)
    print("kernel, at the C ABI (best of 20 x 200 calls):")
    for name in ("ntt_k3", "intt_k3", "intt_k1", "basemul_k3", "matvec_k3", "inner_k3",
                 "add_k3", "compress_d10_k3", "decompress_d10_k3"):
        print(f"  {name:18s} {kernel_us(name, rng):8.1f} us", flush=True)
    print("host, Python (best / median of 300):")
    for params in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        kem = MLKEM(params)
        ek, dk = kem.keygen()
        _, ct = kem.encaps(ek)
        for _ in range(30):
            kem.encaps(ek)
        cells = []
        for op, f in (("KeyGen", kem.keygen), ("Encaps", lambda: kem.encaps(ek)), ("Decaps", lambda: kem.decaps(dk, ct))):
            ts = []
            for _ in range(300):
                t = time.perf_counter()
                f()
                ts.append(time.perf_counter() - t)
            cells.append(f"{op} {min(ts) * 1e3:.2f} / {np.median(ts) * 1e3:.2f} ms")
        print(f"  {params:12s} " + ", ".join(cells), flush=True)


if __name__ == "__main__":
    main()
