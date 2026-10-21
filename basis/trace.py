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

ML-DSA's vectors (FIPS 204) are run the same way, through the ML-DSA host
on the ρ core, every case checked against NIST. Signing makes far more
calls than ML-KEM (a round of a dozen kernels, four or five rounds a
signature), so for ML-DSA's kernels (`dsa_`) the first DSA_CALLS calls of
each are kept.
"""

import json
import pathlib
import sys

import numpy as np

from . import dsa_kernels, kernels, mldsa
from .mlkem import MLKEM, RhoCore
from .tables import ROWS

DSA_CALLS = 100


def _circuit_source(name, rho):
    """Where a circuit's source is: ML-KEM's has red24 as red24_int (see
    kernels.circuit_text), written beside the kernel's; ML-DSA's is the
    kernel's own."""
    if name.startswith("dsa_"):
        return rho
    path = rho.with_name(f"{name}.circuit.rho")
    path.write_text(kernels.circuit_text(rho.read_text(encoding="utf-8")), encoding="utf-8")
    return path


def _family(name):
    """(the kernel loader, the tables) of ML-KEM or of ML-DSA."""
    if name.startswith("dsa_"):
        return dsa_kernels.kernel, dsa_kernels.ROWS
    return kernels.kernel, ROWS


class Recorder:
    def __init__(self):
        self.calls = {}
        self.made = {}

    def kernel(self, name):
        real = _family(name)[0](name)
        recorder = self
        keep = DSA_CALLS if name.startswith("dsa_") else None

        class Recording:
            def __call__(self, **given):
                out = real(**given)
                recorder.made[name] = recorder.made.get(name, 0) + 1
                calls = recorder.calls.setdefault(name, [])
                if keep is None or len(calls) < keep:
                    calls.append(({n: np.ascontiguousarray(v, dtype=np.float64).copy() for n, v in given.items()}, out.copy()))
                return out

        return Recording()

    def write(self, directory):
        directory = pathlib.Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        for name, calls in sorted(self.calls.items()):
            load, ROWS = _family(name)
            k = load(name)
            spaces = [(n, int(np.prod(shape))) for n, shape, role in k.spaces if role == "input"]
            index = {
                "kernel": name,
                "source": str(k.rho),
                "circuit_source": str(_circuit_source(name, k.rho)),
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
    checked += record_dsa(recorder)
    recorder.write(directory)
    return checked, {name: len(c) for name, c in recorder.calls.items()}, recorder.made


def record_dsa(recorder):
    """Every ML-DSA ACVP case through the ML-DSA host on a recording core,
    each checked against NIST."""
    from tests.acvp import groups, h
    from tests.test_dsa_reference import message_of

    def dsa(params):
        return mldsa.MLDSA(params, mldsa.RhoCore(params, recorder.kernel))

    checked = 0
    for g in groups("ML-DSA-keyGen-FIPS204"):
        d = dsa(g["parameterSet"])
        for t in g["tests"]:
            assert d.keygen_internal(h(t["seed"])) == (h(t["pk"]), h(t["sk"]))
            checked += 1
    for g in groups("ML-DSA-sigGen-FIPS204"):
        d = dsa(g["parameterSet"])
        for t in g["tests"]:
            m_prime, mu = message_of(g, t)
            rnd = bytes(32) if g["deterministic"] else h(t["rnd"])
            assert d.sign_internal(h(t["sk"]), m_prime, rnd, mu) == h(t["signature"])
            checked += 1
    for g in groups("ML-DSA-sigVer-FIPS204"):
        d = dsa(g["parameterSet"])
        for t in g["tests"]:
            m_prime, mu = message_of(g, t)
            assert d.verify_internal(h(t["pk"]), m_prime, h(t["signature"]), mu) == t["testPassed"]
            checked += 1
    # LowBits alone is no step of ML-DSA (Sign takes its norm); give it the
    # values the norm kernels saw.
    for name, calls in list(recorder.calls.items()):
        if name.startswith("dsa_lownorm"):
            low = recorder.kernel(name.replace("lownorm", "low"))
            for given, _ in calls:
                low(**given)
    return checked


if __name__ == "__main__":
    checked, counts, made = record_acvp(sys.argv[1] if len(sys.argv) > 1 else "build/trace")
    dsa_made = sum(n for name, n in made.items() if name.startswith("dsa_"))
    print(f"{checked} ACVP cases matched; ML-DSA's kernels were called {dsa_made} times, "
          f"the first {DSA_CALLS} of each kept; calls recorded: {counts}")
