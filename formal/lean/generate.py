# SPDX-License-Identifier: AGPL-3.0-only
"""Write Rhodium/Gen/Mldsa.lean and Rhodium/Gen/Mlkem.lean from the kernels'
.rho files with `rhoc --emit-lean`: the functions the proofs are about, as
the compiler reads them, not as a person transcribed them; and
Rhodium/Gen/MldsaKernels.lean and MlkemKernels.lean, every kernel whose
program works cell by cell (rhodium/kernels.py and dsa_kernels.py write the
programs), each as `kernel` in a namespace of its own name below its
functions'. `--check` writes them afresh to a temporary directory and fails
if they differ from the files here (tests/test_formal.py runs it).

    python3 formal/lean/generate.py [--check]
"""

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from rhodium import dsa_kernels, kernels  # noqa: E402
from rhodium.kernels import rhoc  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
SOURCES = {"Mldsa": "mldsa.rho", "Mlkem": "mlkem.rho"}


# The programs: by family, the generator of each kernel's source.
PROGRAMS = {"Mlkem": kernels, "Mldsa": dsa_kernels}


def emit(source_path, out, namespace, *extra):
    subprocess.run([str(rhoc()), str(source_path), "--emit-lean", str(out),
                    "--lean-namespace", namespace, *extra], check=True, capture_output=True)


def kernel_programs(module, generator, out_dir):
    """Every cellwise kernel of a family, in one file below its functions."""
    out = out_dir / f"{module}Kernels.lean"
    parts = [f"import Rhodium.Gen.{module}\n",
             f"/-\nWritten by formal/lean/generate.py with `rhoc --emit-lean --lean-program-only`:\n"
             f"the kernels of {module} whose programs work cell by cell. Not to be edited.\n-/\n"]
    left_out = []
    with tempfile.TemporaryDirectory() as tmp:
        for name in sorted(generator.catalogue()):
            src = pathlib.Path(tmp) / f"{name}.rho"
            src.write_text(generator.source(name), encoding="utf-8")
            lean = pathlib.Path(tmp) / f"{name}.lean"
            emit(src, lean, f"Rhodium.Gen.{module}.{name}", "--lean-program-only")
            text = lean.read_text(encoding="utf-8")
            if "def «kernel»" in text:
                body = text[text.index("namespace "):]
                parts.append("\n" + body)
            else:
                left_out.append(name)
    parts.append(f"\n-- Not cell by cell (a gather, a fold), so not here: {', '.join(left_out)}.\n")
    out.write_text("".join(parts), encoding="utf-8")
    return out


def generate(out_dir):
    for module, source in SOURCES.items():
        out = out_dir / f"{module}.lean"
        emit(ROOT / "kernels" / source, out, f"Rhodium.Gen.{module}")
        yield module, out
    for module, generator in PROGRAMS.items():
        yield f"{module}Kernels", kernel_programs(module, generator, out_dir)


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
