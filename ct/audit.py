# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 5 of the spec (§9), static parts.

(a) `rhoc --constant-time` on every kernel, with the tables named public:
    no division or residue by a non-constant, no transcendental, no `⇒`,
    and `⌷` only at positions made of `⍳`, constants and the tables.
(b) The code the compiler produced, read back:
    - in the LLVM IR, no call to sqrt, exp, log, sin, cos or pow, and every
      `fdiv` by a constant;
    - in the machine code, which division and square-root instructions
      remain, floating point of either width, scalar or packed, and
      integer (a division by a constant power of two becomes a product;
      compression's division by q stays a division, measured in (c)). The
      runtime's split of a sweep over threads (`rho_rt_run`) divides the
      cell count by the thread count, public sizes, and is counted apart.

ML-DSA's kernels (`dsa_`) are held to more: every constant they divide by
is a power of two (Decompose's quotient is a product and a shift), so no
division instruction may remain at all.

    python3 ct/audit.py
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from basis import dsa_kernels, kernels  # noqa: E402
from basis.tables import ROWS  # noqa: E402

TRANSCENDENTAL = re.compile(r"call [^@]*@(llvm\.)?(sqrt|exp|exp2|log|log2|log10|sin|cos|pow)\b")
FDIV = re.compile(r"= fdiv (?:fast )?(?:<\d+ x )?(?:double|float)>? (%[\w.]+|[-\w.]+), (.+)$")
FUNCTION = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
DIVIDE = re.compile(r"\s(v?div[sp][sd]|v?sqrt[sp][sd]|i?div[bwlq]?)\s")


def constant(operand):
    operand = operand.strip()
    return bool(re.fullmatch(r"(0x[0-9A-Fa-f]+|-?[0-9.]+(e[-+]?[0-9]+)?|<[^%]*>)", operand))


def audit(name):
    dsa = name.startswith("dsa_")
    rho, so = (dsa_kernels if dsa else kernels).build(name)
    public = dsa_kernels.ROWS if dsa else ROWS
    run = subprocess.run([kernels.rhoc(), str(rho), "-o", str(so.with_suffix(".audit.so")), *kernels.RHOC_FLAGS,
                          "--constant-time", "--public", ",".join(sorted(public)), "--dump-llvm"],
                         capture_output=True, text=True)
    lint = "pass" if run.returncode == 0 else "REFUSED: " + " / ".join(
        l.strip() for l in run.stderr.splitlines() if l.strip().startswith("line"))
    ir = run.stdout
    calls = sorted(set(m.group(2) for m in TRANSCENDENTAL.finditer(ir)))
    divisors = []
    for line in ir.splitlines():
        m = FDIV.search(line.strip())
        if m:
            divisors.append(m.group(2))
    variable = [d for d in divisors if not constant(d)]
    asm = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(so)], capture_output=True, text=True).stdout
    divides, split = {}, 0
    function = None
    for line in asm.splitlines():
        head = FUNCTION.match(line)
        if head:
            function = head.group(1)
            continue
        m = DIVIDE.search(line)
        if m:
            if function == "rho_rt_run":
                split += 1
            else:
                divides[m.group(1)] = divides.get(m.group(1), 0) + 1
    ok = lint == "pass" and not calls and not variable and not (dsa and divides)
    return ok, lint, calls, len(divisors), variable, divides, split


def main():
    failed = 0
    for name in list(kernels.catalogue()) + list(dsa_kernels.catalogue()):
        ok, lint, calls, fdivs, variable, divides, split = audit(name)
        machine = ", ".join(f"{k} x{v}" for k, v in sorted(divides.items())) or "none"
        print(f"{name:22s} lint {lint}; transcendental calls {calls or 'none'}; "
              f"fdiv {fdivs} (by a variable: {len(variable)}); division in machine code: {machine}"
              f"{f' (and {split} in the thread split)' if split else ''}", flush=True)
        failed += not ok
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
