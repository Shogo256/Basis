# SPDX-License-Identifier: AGPL-3.0-only
"""Write Rhodium/Gen/Mldsa.lean and Rhodium/Gen/Mlkem.lean from the kernels'
.rho files with `rhoc --emit-lean`: the functions the proofs are about, as
the compiler reads them, not as a person transcribed them. `--check`
writes them afresh to a temporary directory and fails if they differ from
the files here (tests/test_formal.py runs it).

    python3 formal/lean/generate.py [--check]
"""

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from rhodium.kernels import rhoc  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
SOURCES = {"Mldsa": "mldsa.rho", "Mlkem": "mlkem.rho"}


def generate(out_dir):
    for module, source in SOURCES.items():
        out = out_dir / f"{module}.lean"
        subprocess.run([str(rhoc()), str(ROOT / "kernels" / source), "--emit-lean", str(out),
                        "--lean-namespace", f"Rhodium.Gen.{module}"],
                       check=True, capture_output=True)
        yield module, out


def main():
    if "--check" in sys.argv[1:]:
        with tempfile.TemporaryDirectory() as tmp:
            stale = [m for m, out in generate(pathlib.Path(tmp))
                     if out.read_bytes() != (HERE / "Rhodium" / "Gen" / f"{m}.lean").read_bytes()]
        if stale:
            sys.exit(f"stale: {', '.join(stale)}; run python3 formal/lean/generate.py")
        print("Rhodium/Gen is what rhoc writes from kernels/")
        return
    for module, out in generate(HERE / "Rhodium" / "Gen"):
        print(f"wrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
