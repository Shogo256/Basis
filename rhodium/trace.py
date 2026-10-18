# SPDX-License-Identifier: AGPL-3.0-only
"""Record every kernel call the ACVP vectors make, for layer 3 of §9.

Running all NIST vectors through the host on the ρ core calls each kernel
with real inputs; this keeps those inputs and what the compiled kernel
returned, so the interpreter, the fixed-point interpreter, the circuit and
the JAX module can each be run on exactly the same cells.

For a kernel NAME the recording is two files in the output directory:
NAME.json lists the input spaces in the kernel's order, with their cells,
which of them are tables (their values stored once, in the JSON), and how
many calls were recorded; NAME.bin holds, per call, the data inputs in that
order and then OUTPUT, as little-endian doubles.
"""

import json
import pathlib
import sys

import numpy as np

from . import kernels
from .mlkem import MLKEM, RhoCore
from .tables import ROWS


class Recorder:
    def __init__(self):
        self.calls = {}

    def kernel(self, name):
        real = kernels.kernel(name)
        recorder = self

        class Recording:
            def __call__(self, **given):
                out = real(**given)
                recorder.calls.setdefault(name, []).append(
                    ({n: np.ascontiguousarray(v, dtype=np.float64).copy() for n, v in given.items()}, out.copy()))
                return out

        return Recording()

    def write(self, directory):
        directory = pathlib.Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        for name, calls in sorted(self.calls.items()):
            k = kernels.kernel(name)
            spaces = [(n, int(np.prod(shape))) for n, shape, role in k.spaces if role == "input"]
            index = {
                "kernel": name,
                "source": str(k.rho),
                "inputs": [{"name": n, "cells": c, "table": n in ROWS} for n, c in spaces],
                "tables": {n: ROWS[n].tolist() for n, _ in spaces if n in ROWS},
                "output_cells": int(np.prod(k.output_shape)),
                "calls": len(calls),
            }
            (directory / f"{name}.json").write_text(json.dumps(index))
            with open(directory / f"{name}.bin", "wb") as f:
                for given, out in calls:
                    for n, _ in spaces:
                        if n not in ROWS:
                            f.write(given[n].astype("<f8").tobytes())
                    f.write(out.astype("<f8").tobytes())


class RecordingCore(RhoCore):
    """RhoCore whose kernel calls go through a Recorder."""

    def __init__(self, recorder):
        self.recorder = recorder

    def ntt(self, f):
        return self.recorder.kernel(f"ntt_k{len(f)}")(F=f)

    def intt(self, f):
        return self.recorder.kernel(f"intt_k{len(f)}")(F=f)

    def matvec(self, a, s, e):
        return self.recorder.kernel(f"matvec_k{len(s)}")(A=a, S=s, E=e)

    def inner(self, t, r, e):
        return self.recorder.kernel(f"inner_k{len(t)}")(T=t, R=r, E=e)

    def add(self, a, b):
        return self.recorder.kernel(f"add_k{len(a)}")(A=a, B=b)

    def sub(self, a, b):
        return self.recorder.kernel(f"sub_k{len(a)}")(A=a, B=b)

    def compress(self, d, x):
        return self.recorder.kernel(f"compress_d{d}_k{len(x)}")(X=x)

    def decompress(self, d, y):
        return self.recorder.kernel(f"decompress_d{d}_k{len(y)}")(Y=y)


def record_acvp(directory):
    """Run every ACVP key generation, encapsulation and decapsulation
    through the ρ core, check each against NIST, and write the calls."""
    from tests.acvp import groups, h

    recorder = Recorder()
    core = RecordingCore(recorder)
    checked = 0
    for g in groups("ML-KEM-keyGen-FIPS203"):
        kem = MLKEM(g["parameterSet"], core)
        for t in g["tests"]:
            assert kem.keygen_internal(h(t["d"]), h(t["z"])) == (h(t["ek"]), h(t["dk"]))
            checked += 1
    for g in groups("ML-KEM-encapDecap-FIPS203"):
        kem, f = MLKEM(g["parameterSet"], core), g["function"]
        for t in g["tests"]:
            if f == "encapsulation":
                assert kem.encaps_internal(h(t["ek"]), h(t["m"])) == (h(t["k"]), h(t["c"]))
            elif f == "decapsulation":
                assert kem.decaps_internal(h(t["dk"]), h(t["c"])) == h(t["k"])
            else:
                continue
            checked += 1
    # basemul is in the kernel list but no ML-KEM step calls it alone (the
    # matrix and inner products contain it); give it the NTT-domain values
    # those products saw, pairing each recorded NTT output with the next.
    for k in (2, 3, 4):
        outs = [out for _, out in recorder.calls.get(f"ntt_k{k}", [])]
        bm = recorder.kernel(f"basemul_k{k}")
        for a, b in zip(outs, outs[1:]):
            bm(A=a, B=b)
    recorder.write(directory)
    return checked, {name: len(c) for name, c in recorder.calls.items()}


if __name__ == "__main__":
    checked, counts = record_acvp(sys.argv[1] if len(sys.argv) > 1 else "build/trace")
    print(f"{checked} ACVP cases matched; calls recorded: {counts}")
