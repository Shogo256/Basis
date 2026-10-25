# SPDX-License-Identifier: AGPL-3.0-only
"""Layer 5 for the Rust host (host/), static part: no division instruction
in the code that handles secrets. A division's latency can depend on its
operands (KyberSlash was a division of a secret); the host reduces mod q by a
masked subtraction and sizes its buffers without dividing. Every function of
the host, which since it depends on no crate includes its own hashes,
constant-time comparison and wiping, is disassembled from the release build of host/'s bench,
which runs ML-KEM's KeyGen, Encaps and Decaps and ML-DSA's KeyGen, Sign and
Verify; a div or idiv, or a floating-point division of either width,
scalar or packed (divss, divsd, divps, divpd, and their v- forms), in one of
them fails the audit, except in the functions that build the public tables
and load the kernels (with what they instantiate: rustc 1.98 keeps the
sort that orders the table rows by name, and its division, out of line),
which see no secret, and each linked kernel's
runtime split of a sweep into parts (`basis_NAME_rt_run`: the cell count,
a shape, over the thread count), which divides public sizes only.

    python3 ct/host_audit.py [BINARY]
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OURS = re.compile(r"basis|sha3|keccak|subtle|zeroize")
PUBLIC = re.compile(r"basis::tables|basis::catalogue|basis::kernels::Kernels>::load|"
                    r"basis::kernels::Kernels>::tables|"
                    r"basis::kernels::Kernel>::load|basis::sample_ntt|basis::matrix|"
                    r"basis::mldsa::expand_a|basis::mldsa::hint_unpack|"
                    r"^basis_\w+_rt_run$")
DIVISION = re.compile(r"\s(v?i?div[a-z]*)\s")


def main():
    binary = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "host" / "target" / "release" / "bench"
    if len(sys.argv) == 1:
        subprocess.run(["cargo", "build", "--release", "--offline", "--quiet", "--bin", "bench"],
                       cwd=ROOT / "host", check=True)
    asm = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", str(binary)],
                         capture_output=True, text=True, check=True).stdout
    inspected, public, bad = 0, 0, []
    for body in re.split(r"\n(?=[0-9a-f]+ <)", asm):
        m = re.match(r"[0-9a-f]+ <(.*)>:", body)
        if not m or not OURS.search(m.group(1)):
            continue
        name = m.group(1)
        inspected += 1
        divisions = [line.strip() for line in body.splitlines() if DIVISION.search(line)]
        if not divisions:
            continue
        if PUBLIC.search(name):
            public += 1
        else:
            bad.append((name, divisions))
    for name, divisions in bad:
        print(f"DIVISION in {name}:\n    " + "\n    ".join(divisions))
    print(f"host audit: {inspected} functions of the host (its hashes, comparisons and wiping among them); "
          f"{len(bad)} with a division on the secret path, {public} on public tables only")
    sys.exit(1 if bad or inspected == 0 else 0)


if __name__ == "__main__":
    main()
