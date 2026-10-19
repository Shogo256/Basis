# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 3, the JAX leg: each kernel's JAX module (`rhoc --emit-jax`), jitted,
on every call the ACVP vectors made (see trace.py), against what the
compiled kernel returned — bit for bit. The compiled kernel is held to the
interpreter by check/ (threeway), so this holds JAX to the interpreter too.

    python3 -m rhodium.jaxcheck [TRACE_DIR] [OUT_DIR]
"""

import importlib.util
import json
import pathlib
import subprocess
import sys

import numpy as np

from . import dsa_kernels, kernels


def emit(name, out_dir):
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rho, _ = (dsa_kernels if name.startswith("dsa_") else kernels).build(name)
    module = out_dir / f"{name}_jax.py"
    run = subprocess.run([kernels.rhoc(), str(rho), "-o", str(out_dir / f"{name}.so"),
                          *kernels.RHOC_FLAGS, "--emit-jax", str(module)], capture_output=True, text=True)
    if run.returncode != 0:
        raise RuntimeError(f"rhoc --emit-jax failed on {name}:\n{run.stdout}\n{run.stderr}")
    spec = importlib.util.spec_from_file_location(f"{name}_jax", module)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check(trace_dir, name, out_dir):
    trace_dir = pathlib.Path(trace_dir)
    index = json.loads((trace_dir / f"{name}.json").read_text())
    raw = np.fromfile(trace_dir / f"{name}.bin", dtype="<f8")
    mod = emit(name, out_dir)
    tables = {n: np.array(v) for n, v in index["tables"].items()}
    at, same = 0, 0
    for _ in range(index["calls"]):
        given = dict(tables)
        for space in index["inputs"]:
            if not space["table"]:
                given[space["name"]] = raw[at:at + space["cells"]]
                at += space["cells"]
        want = raw[at:at + index["output_cells"]]
        at += index["output_cells"]
        got = np.asarray(mod.rho_jit(**given)["OUTPUT"], dtype=np.float64).reshape(-1)
        same += int(np.array_equal(got.view(np.uint64), want.view(np.uint64)))
    assert at == len(raw)
    return same, index["calls"]


def main():
    trace_dir = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build/trace")
    out_dir = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "build/jax")
    failed = 0
    for path in sorted(trace_dir.glob("*.json")):
        same, calls = check(trace_dir, path.stem, out_dir)
        print(f"{path.stem}: JAX = kernel {same}/{calls}")
        failed += same != calls
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
